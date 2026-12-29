"""Publishing the "tested" signal over the cached map view.

The record of answered probes lives in the session's ``cartographer.db``
(:mod:`pwnproxy.services.cartographer.route_tests` wrote it). This module is
the READING side: ONE rule function, :func:`pair_tested`, pairs what was
recorded against the rows of the merged endpoint view, and everything else
here is plumbing around it — reading the record read-only, caching the
result, and handing the transports plain published dicts they only paint.

The pairing rules:

- A row SEEN IN TRAFFIC (``evidence`` other than ``none``, old-format rows
  deriving it from their statuses) joins an annotation by EXACT key: host,
  normalized path, operation (compared by its last dotted part, like the
  matcher) and method. An annotation recorded with ``UNKNOWN`` (a marked
  Intruder request line names no method) matches ANY method.
- A row that ONLY THE JS MENTIONS (``evidence`` ``none``) is a
  :class:`~pwnproxy.services.cartographer.route_match.RoutePattern`: its own
  hosts are its ``candidate_hosts`` when grouped and its host otherwise, with
  the same host rules as ``mention_pattern``. ALL view rows compete as
  patterns — hidden and discarded ones included, so hiding a branch never
  changes what another row counts as tested — while the concrete side is
  EVERY annotated route, ``confirmed`` = ``evidence_from_statuses`` of its
  ``last_status`` (a 404 on a foreign host proves nothing). Matching goes
  through ``match_routes`` — never another matcher — and the matcher's method rule
  applies to mentions; an ``UNKNOWN`` annotation additionally copies itself
  onto every method the mentions use, so its method really does not count.
- One send can mark several rows. A row's ``tools`` lists the tools in the
  ``scan``/``repeater``/``intruder`` order, ``count`` sums their sends, and
  ``last_status``/``last_at`` belong to the most recent send (ties broken by
  the first tool of that order).

Probes never touch ``evidence`` or ``kind``: those come from captured
traffic, and a Repeater send does not pass through the proxy.

Reads are READ-ONLY (no table creation, no writes) and cheap: the pairing
runs once per ``(view cache key, tested_version)`` and the result is cached
per engine, so a new annotation shows up on the next read (the version went
up with the write) without re-pairing an unchanged view.
"""

from __future__ import annotations

import asyncio
import functools
import logging
from collections import OrderedDict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import Any
from weakref import WeakKeyDictionary

from sqlalchemy import select
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from pwnproxy.services.cartographer.merge import MergeRecord, record_identity
from pwnproxy.services.cartographer.route_evidence import evidence_from_statuses
from pwnproxy.services.cartographer.route_match import (
    ConcreteRoute,
    RoutePattern,
    match_routes,
    mention_pattern,
)
from pwnproxy.services.cartographer.route_tests import (
    META_TESTED_SINCE,
    META_TESTED_TRUNCATED,
    META_TESTED_VERSION,
    RouteTestMetaORM,
    RouteTestORM,
)
from pwnproxy.services.cartographer.traffic_diff import normalize_path_template
from pwnproxy.services.cartographer.tree import compact_evidence

logger = logging.getLogger(__name__)

#: The publishing order of the tools of one row's ``tested.tools``.
TOOL_ORDER: tuple[str, ...] = ("scan", "repeater", "intruder")

#: Cached overlays per engine (LRU eviction beyond it), same spirit as the
#: view cache: small, bounded, never retaining another engine's data.
MAX_OVERLAYS_PER_ENGINE = 4


def _operation_tail(operation_key: str) -> str:
    """Comparison form of an ``operation_key`` (its last dotted part).

    Same rule as the matcher's: the slicer publishes the full RPC suffix
    (``sessions.signIn``) while the traffic extractor keeps only the method
    after the last dot (``signIn``), so both sides compare their tail.
    """
    return operation_key.rsplit(".", 1)[-1]


@dataclass(frozen=True)
class RecordedRouteTest:
    """One stored row of ``cartographer_route_tests`` (reading shape)."""

    host: str
    method: str
    path_template: str
    operation_key: str
    tool: str
    request_count: int
    last_status: int
    first_at: str
    last_at: str


@dataclass(frozen=True)
class ProbeSignal:
    """What one view row knows about the probes it received.

    ``tools`` follows :data:`TOOL_ORDER`; ``count`` sums the answered sends
    of every tool that marked the row; ``last_status``/``last_at`` belong to
    the most recent send (first tool of the order on a tie).
    """

    tools: tuple[str, ...]
    count: int
    last_status: int
    last_at: str

    def to_dict(self) -> dict[str, Any]:
        """The published JSON shape (field names shared by REST/MCP/CLI)."""
        return {
            "tools": list(self.tools),
            "count": self.count,
            "last_status": self.last_status,
            "last_at": self.last_at,
        }


def _tool_rank(tool: str) -> tuple[int, str]:
    """Sort key of a tool name: :data:`TOOL_ORDER` first, then alphabetical."""
    try:
        return (TOOL_ORDER.index(tool), "")
    except ValueError:
        return (len(TOOL_ORDER), tool)


def _signal_from(entries: Sequence[RecordedRouteTest]) -> ProbeSignal | None:
    """Aggregate the annotations marking ONE row, or ``None`` for none."""
    if not entries:
        return None
    tools = sorted({entry.tool for entry in entries}, key=_tool_rank)
    newest = max(entry.last_at for entry in entries)
    tied = [entry for entry in entries if entry.last_at == newest]
    latest = min(tied, key=lambda entry: _tool_rank(entry.tool))
    return ProbeSignal(
        tools=tuple(tools),
        count=sum(entry.request_count for entry in entries),
        last_status=latest.last_status,
        last_at=latest.last_at,
    )


def _row_method(data: Mapping[str, Any]) -> str:
    """Uppercased method of a view row (empty stays empty)."""
    return str(data.get("method") or "").strip().upper()


def _mention_pattern(data: Mapping[str, Any]) -> RoutePattern:
    """A JS-only row as its matcher pattern, with the ``mention_pattern`` rules.

    The host branch comes from :func:`~pwnproxy.services.cartographer.route_match.mention_pattern`
    (the ONE definition both the run and this reader use). Grouped rows carry
    more possible hosts than ``host`` alone: for them ONLY ``hosts`` is
    replaced by their ``candidate_hosts`` — every other rule stays the
    matcher's.
    """
    pattern = mention_pattern(
        str(data.get("path_template") or ""),
        _row_method(data),
        str(data.get("operation_key") or ""),
        str(data.get("host") or ""),
        str(data.get("host_source") or ""),
    )
    candidates = data.get("candidate_hosts")
    if isinstance(candidates, list) and candidates:
        return replace(pattern, hosts=tuple(str(candidate) for candidate in candidates))
    return pattern


def _matcher_inputs(
    patterns: Sequence[RoutePattern],
    recorded: Sequence[RecordedRouteTest],
) -> tuple[list[ConcreteRoute], list[int]]:
    """The matcher's concrete routes plus each one's origin index.

    Every annotation becomes a :class:`ConcreteRoute` whose ``confirmed`` is
    ``evidence_from_statuses`` of its ``last_status`` (a 404 answer is NOT
    confirmed: on a foreign host it proves nothing). An annotation recorded
    with ``UNKNOWN`` also copies itself onto every method the mentions
    actually use — the matcher compares methods, so the copies are what make
    "an UNKNOWN annotation matches any method" true for POST/PUT/... too.
    """
    mention_methods = {pattern.method for pattern in patterns if pattern.method not in ("", "UNKNOWN", "OPTIONS")}
    routes: list[ConcreteRoute] = []
    origins: list[int] = []
    for index, entry in enumerate(recorded):
        method = entry.method.strip().upper() or "UNKNOWN"
        confirmed = evidence_from_statuses([entry.last_status]) == "confirmed"
        names = (method,) if method != "UNKNOWN" else (method, *sorted(mention_methods))
        for name in names:
            routes.append(
                ConcreteRoute(
                    host=entry.host,
                    path_template=entry.path_template,
                    method=name,
                    operation_key=entry.operation_key,
                    confirmed=confirmed,
                )
            )
            origins.append(index)
    return routes, origins


def pair_tested(
    rows: Sequence[Mapping[str, Any]],
    recorded: Sequence[RecordedRouteTest],
) -> list[ProbeSignal | None]:
    """THE rule: which view rows got an answered probe, and what it proved.

    Args:
        rows: the view rows (their ``data`` dicts), in view order. Read for
            ``method``, ``host``, ``path_template``, ``operation_key``,
            ``candidate_hosts``, ``host_source`` and the evidence (stored or
            derived from ``observed_statuses``). Never mutated.
        recorded: every annotation of the session database.

    Returns:
        One :class:`ProbeSignal` (or ``None``) per row, in order. A row is
        untested when no annotation joins it — including when the session
        has no annotations at all.
    """
    signals: list[ProbeSignal | None] = [None] * len(rows)
    if not recorded:
        return signals

    # Exact-key indexes for the rows seen in traffic (host, path, op tail,
    # method); the UNKNOWN annotations get their own per-route index because
    # they match ANY method.
    exact: dict[tuple[str, str, str, str], list[int]] = {}
    unknown_by_route: dict[tuple[str, str, str], list[int]] = {}
    for index, entry in enumerate(recorded):
        path = normalize_path_template(entry.path_template)
        tail = _operation_tail(entry.operation_key)
        method = entry.method.strip().upper() or "UNKNOWN"
        if method == "UNKNOWN":
            unknown_by_route.setdefault((entry.host, path, tail), []).append(index)
        else:
            exact.setdefault((entry.host, path, tail, method), []).append(index)

    # JS-only rows compete as patterns (ALL of them, hidden/discarded
    # included); traffic rows are never patterns.
    evidences = [compact_evidence(data) for data in rows]
    patterns: list[RoutePattern] = []
    pattern_rows: list[int] = []
    joined: dict[int, list[int]] = {}
    for position, evidence in enumerate(evidences):
        if evidence == "none":
            patterns.append(_mention_pattern(rows[position]))
            pattern_rows.append(position)
    if patterns:
        routes, origins = _matcher_inputs(patterns, recorded)
        matches = match_routes(patterns, routes)
        for pattern_index, position in enumerate(pattern_rows):
            route_indices = matches[pattern_index]
            if route_indices:
                joined[position] = list(dict.fromkeys(origins[i] for i in route_indices))

    for position, data in enumerate(rows):
        if evidences[position] == "none":
            indices = joined.get(position)
        else:
            key_host = str(data.get("host") or "")
            key_path = normalize_path_template(str(data.get("path_template") or ""))
            key_tail = _operation_tail(str(data.get("operation_key") or ""))
            indices = [
                *exact.get((key_host, key_path, key_tail, _row_method(data)), ()),
                *unknown_by_route.get((key_host, key_path, key_tail), ()),
            ]
        if indices:
            signals[position] = _signal_from([recorded[index] for index in indices])
    return signals


@dataclass(frozen=True)
class ProbeMeta:
    """The session-level ``tested`` keys of one read (never written here).

    ``version`` is ``None`` for a database without the tables (a session
    that never had route testing created): every row then publishes ``null``
    and ``since`` stays ``None`` — old session database, honest answer,
    never a 500.
    """

    version: int | None
    since: str | None
    truncated: bool


async def load_tested_meta(session: AsyncSession) -> ProbeMeta:
    """Read ONLY the meta keys of the record. READ-ONLY.

    Always read BEFORE the annotation rows: a write landing between the two
    reads must never leave stale rows pinned under a newer version (the
    conservative direction — rows at-or-after the version they are cached
    under — can only re-pair early, never hide an annotation).
    """
    try:
        result = await session.execute(select(RouteTestMetaORM.key, RouteTestMetaORM.value))
    except OperationalError as exc:
        if "no such table" in str(exc).lower():
            return ProbeMeta(version=None, since=None, truncated=False)
        raise
    meta = {str(key): str(value or "") for key, value in result.all()}
    since = meta.get(META_TESTED_SINCE) or None
    truncated = meta.get(META_TESTED_TRUNCATED) == "1"
    raw_version = meta.get(META_TESTED_VERSION, "")
    version = int(raw_version) if raw_version.lstrip("-").isdigit() else 0
    return ProbeMeta(version=version, since=since, truncated=truncated)


async def load_tested_rows(session: AsyncSession) -> tuple[tuple[Any, ...], ...]:
    """Read ONLY the annotation rows, as RAW database rows. READ-ONLY.

    A database without the tables yields no rows (never an error); any
    OTHER database error propagates. The rows stay raw on purpose: turning
    them into :class:`RecordedRouteTest` shapes is CPU work that belongs to
    the pairing's worker thread, never to the event loop.
    """
    try:
        result = await session.execute(
            select(
                RouteTestORM.host,
                RouteTestORM.method,
                RouteTestORM.path_template,
                RouteTestORM.operation_key,
                RouteTestORM.tool,
                RouteTestORM.request_count,
                RouteTestORM.last_status,
                RouteTestORM.first_at,
                RouteTestORM.last_at,
            )
        )
    except OperationalError as exc:
        if "no such table" in str(exc).lower():
            return ()
        raise
    return tuple(result.all())


@dataclass(frozen=True)
class ProbeOverlay:
    """The published signal of one cached view, ready for the transports.

    ``published`` maps :func:`~pwnproxy.services.cartographer.merge.record_identity`
    of every view row to its public ``tested`` dict (or ``None``). Treat the
    dicts as read-only: consumers copy before mutating (nobody does — they
    serialize them).
    """

    published: Mapping[tuple[int, int], dict[str, Any] | None]
    version: int | None
    since: str | None
    truncated: bool


@dataclass
class _OverlayCache:
    #: ``(view_key, tested_version)`` -> the pairing, IN FLIGHT or done.
    #: A future (not the result) so two concurrent readers of the same cold
    #: key join ONE pairing instead of starting a second one.
    entries: OrderedDict[tuple[tuple, int | None], Any] = field(default_factory=OrderedDict)


_overlays: WeakKeyDictionary[Any, _OverlayCache] = WeakKeyDictionary()


def _pairing_cache(engine: Any) -> _OverlayCache:
    """The engine's overlay cache, created on first use."""
    cache = _overlays.get(engine)
    if cache is None:
        cache = _OverlayCache()
        _overlays[engine] = cache
    return cache


def _pair_and_publish(
    records: Sequence[MergeRecord],
    raw_rows: Sequence[tuple[Any, ...]],
) -> dict[tuple[int, int], dict[str, Any] | None]:
    """THE CPU work of one cold pairing, entirely in a worker thread.

    Builds the :class:`RecordedRouteTest` shapes of the stored rows, runs
    :func:`pair_tested` and assembles the published dict in ONE go — none
    of it ever touches the event loop (the loop only awaits the queries).
    """
    recorded = tuple(RecordedRouteTest(*row) for row in raw_rows)
    signals = pair_tested([record.data for record in records], recorded)
    return {
        record_identity(record): signal.to_dict() if signal is not None else None
        for record, signal in zip(records, signals, strict=True)
    }


async def _pair_records(
    engine: Any,
    records: Sequence[MergeRecord],
    version: int | None,
) -> dict[tuple[int, int], dict[str, Any] | None]:
    """Read the annotation rows over the task's OWN session; pair off the loop.

    The shared task opens and closes its OWN session on *engine*: a reader
    that cancels (or whose request ends) closes ITS session while this task
    may still be reading, and borrowing the reader's would strand a pooled
    connection. The reader's session only ever read the meta keys.

    A ``version`` of ``None`` means the session database has no route-test
    tables: every row publishes ``null`` without touching the row table.
    The row query runs on the loop; building the shapes, pairing
    (:func:`pair_tested`) and assembling the published dict run together in
    a worker thread — potentially thousands of rows never freeze the loop.
    """
    if version is None:
        return {record_identity(record): None for record in records}
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with factory() as session:
        raw_rows = await load_tested_rows(session)
    return await asyncio.to_thread(_pair_and_publish, records, raw_rows)


async def resolve_tested_overlay(
    engine: Any,
    view_key: tuple,
    records: Sequence[MergeRecord],
    session: AsyncSession,
) -> ProbeOverlay:
    """The overlay of *records* under ``(view_key, tested_version)``, cached.

    The meta keys are read first and ALWAYS on the caller's session (they
    are tiny); the annotation rows are read only on a cache miss, by the
    shared pairing task over its OWN session, and :func:`pair_tested` runs in
    a worker thread — a warm read costs one small query, whatever the size
    of the record, and the loop never blocks on the pairing. Two concurrent
    readers of the same cold key share ONE pairing (the cache holds the
    future; ``shield`` keeps a cancelling reader from killing it for the
    others). The view key pins the run set and the write generation, and
    ``tested_version`` goes up with every write that changed the record — so
    an unchanged view with an unchanged record never re-pairs, and a NEW
    annotation is picked up on the very next read (its version differs).
    Identities are stable DB facts (``row_id``/``run_ordinal``), so placement
    copies resolve too. Reads write nothing.

    A FAILED or cancelled pairing leaves the cache at that moment (only when
    the entry is still that future): whoever already waited receives the
    error and the NEXT read tries again — one locked read ("database is
    locked" while a scan writes) must never break every later read of the
    same view. A CANCELLED WAITER alone never touches the cache: the shared
    pairing keeps running for everyone else (``shield``).
    """
    meta = await load_tested_meta(session)
    cache = _pairing_cache(engine)
    key = (view_key, meta.version)
    future = cache.entries.get(key)
    if future is None:
        future = asyncio.ensure_future(_pair_records(engine, records, meta.version))
        cache.entries[key] = future
        future.add_done_callback(
            functools.partial(_forget_finished_pairing, cache, key)
        )
    cache.entries.move_to_end(key)
    _prune_overlay_cache(cache)
    published = await asyncio.shield(future)
    return ProbeOverlay(
        published=published,
        version=meta.version,
        since=meta.since,
        truncated=meta.truncated,
    )


def _forget_finished_pairing(
    cache: _OverlayCache,
    key: tuple,
    future: asyncio.Future,
) -> None:
    """Retire a finished pairing's exception; evict it when it FAILED.

    Runs the moment the shared task ends — BEFORE any waiter of ``shield``
    can react (this callback is registered first). Retrieving the exception
    here is what retires it: an orphaned failure (every waiter gone before
    it landed) must not log "Task exception was never retrieved" even on
    Python 3.12, whose ``shield`` does NOT retrieve it itself. Only a
    FAILED/CANCELLED pairing leaves the cache (and only while the entry is
    still this future); successful pairings STAY cached — that is what the
    cache is for (:func:`_prune_overlay_cache` evicts the old ones). A mere
    cancelled waiter never gets here as a failure: the task ran on.
    """
    failed = future.cancelled() or future.exception() is not None
    if failed and cache.entries.get(key) is future:
        del cache.entries[key]


def _prune_overlay_cache(cache: _OverlayCache) -> None:
    """LRU eviction: drop the oldest DONE entries beyond the cap.

    An in-flight pairing is never evicted mid-flight (its readers hold it);
    it leaves the cache as soon as it completes and the cap forces room.
    """
    for key in list(cache.entries):
        if len(cache.entries) <= MAX_OVERLAYS_PER_ENGINE:
            break
        if cache.entries[key].done():
            del cache.entries[key]


__all__ = [
    "MAX_OVERLAYS_PER_ENGINE",
    "TOOL_ORDER",
    "ProbeMeta",
    "ProbeOverlay",
    "ProbeSignal",
    "RecordedRouteTest",
    "load_tested_meta",
    "load_tested_rows",
    "pair_tested",
    "resolve_tested_overlay",
]
