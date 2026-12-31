"""Cross-run fusion for cartographer map reads — monotonicity (Bug A).

WHY THIS LIVES ON THE READ SIDE (decision, 23-dic-2026): ``save_run`` keeps
writing pure per-run snapshots (history preserved, writes stay atomic and
untouched), and ``CartographerStorage.get_map`` coalesces the runs of a
session at read time instead of anchoring exclusively to the latest run.
Carry-forward at WRITE time was rejected: it would mutate snapshot semantics
(a run row would no longer describe only that run) and every future reader
would have to re-derive what was inherited; coalescing here fixes REST, MCP
and any direct consumer in one place with ZERO schema changes.

Fusion contract (field level, per stable entity key):

- a fresh NON-empty value replaces the previous one (new observation wins);
- an empty/nullish value NEVER erases stored history;
- set-like collections (gates, sink tags, keys, statuses, actions) UNION;
- ``semantic_notes`` accumulate line-wise (deduped, oldest first);
- ``risk``/``classification`` only ever move UP (a degraded re-run must never
  make the visible map less dangerous than it was);
- counters (``hit_count``, ``priority_score``): a fresh positive value wins,
  0 means "not observed this run" and keeps history;
- run-history flags (``Chunk.fetched``, ``Boundary.war_exposed``) are sticky
  OR — harvesting/exposure happened once is knowledge that stays;
- every other deterministic fact (booleans, offsets, hops) takes the freshest
  observation (they are recomputed from content-hashed bundles each run).

Endpoint specifics:

- ``category`` is recomputed every run: the freshest non-empty observation
  wins (a legacy row without one keeps the new run's);
- ``host_source`` merges by PRECEDENCE (``literal`` > ``config`` > ``page`` >
  ``asset`` > ``""``), never newest-wins: a later guess never degrades a fact;
- ``bundle_offset`` keeps a known (>= 0) position over ``-1`` (unknown);
- when ANY run of the read is non-legacy (rules version >= 2.0 — the LLM
  rules floor, not the current version, so a rules bump never turns a 2.x run
  into a legacy one), rows of legacy runs stay in the view but contribute no
  LLM annotations: empty ``semantic_notes`` and the base risk from the shared
  table (:func:`route_evidence.base_risk`). Nothing is ever dropped;
- a JS-only shadow row WITHOUT traffic evidence from a run below rules 2.1
  does not reach the merged view when its ``source_asset`` was analysed by a
  run at 2.1 or above (:func:`is_older_rules`, applied read-side by
  ``storage._build_endpoint_view``); nothing is deleted from the database and
  a traffic-backed row of any rules version is never retired;
- the merged view is ordered by the sort tuple (:func:`endpoint_sort_key`),
  replacing the retired risk -> blocked -> hits order;
- :func:`group_inferred_hosts` collapses inferred-host duplicates of one
  endpoint AFTER the fold and before filters, counters, rarity and pagination.

Provenance ("which run last touched the data") is kept by the rows themselves:
every child row still carries its own ``run_id``, so the full history stays
queryable. When more than one run contributes, ``get_map`` exposes the
additive envelope key ``merged_run_ids``.

Division of labour: this module owns the contract, :class:`MergeRecord`, the
fold algorithm (:func:`merge_section`), the endpoint ordering / grouping
helpers and the public per-section helpers; the per-section stable keys, field
policies and read-side orderings live in
:mod:`pwnproxy.services.cartographer.merge_sections`.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from pwnproxy.services.cartographer.classification import is_targetable_host
from pwnproxy.services.cartographer.merge_sections import (
    boundary_key,
    boundary_policies,
    boundary_sort,
    category_rank,
    chunk_key,
    chunk_policies,
    chunk_sort,
    endpoint_key,
    endpoint_policies,
    endpoint_sort_key,
    ghost_key,
    ghost_policies,
    is_visible_category,
    lines_union,
    list_union,
    max_risk,
    row_id_sort,
    signal_frequencies,
    websocket_key,
    websocket_policies,
)
from pwnproxy.services.cartographer.route_evidence import base_risk

#: Host sources that mark an INFERRED host (grouping eligibility). A
#: ``literal``/``config`` host is a fact of the bundle and never grouped.
_INFERRED_HOST_SOURCES = frozenset({"page", "asset"})
_FACT_HOST_SOURCES = frozenset({"literal", "config"})

#: Fields UNIONED across a grouped inferred-host row.
_GROUP_UNION_FIELDS = (
    "required_gates",
    "sink_tags",
    "body_keys",
    "query_keys",
    "observed_statuses",
)


@dataclass
class MergeRecord:
    """One persisted child row reduced to what fusion needs.

    ``run_ordinal`` is the chronological position of the contributing run
    (oldest = 0); ``row_id`` is the ORM row id, used as the insertion-order
    tie-break exactly like the SQL ordering it replaces; ``run_rules_version``
    is the ``rules_version`` of the run that produced the row (``""`` for
    legacy runs) and defaults to empty so a caller that does not know it yet
    keeps the legacy contract.

    ``first_run_ordinal`` is the earliest run ordinal among the raw rows that
    produced this record: ``run_ordinal`` keeps deciding sort order, while
    ``first_run_ordinal`` answers "was this route seen before discard X was
    decided?". It defaults to ``run_ordinal`` (sentinel ``-1``) so existing
    constructors keep working. ``alternatives`` is the ordered tuple of
    ``(host, host_source, category, source_asset)`` aligned with
    ``candidate_hosts``: the candidate list alone is not enough to place
    a row on a remaining host or open a discarded branch.
    """

    data: dict[str, Any]
    row_id: int
    run_ordinal: int
    run_rules_version: str = ""
    first_run_ordinal: int = -1
    alternatives: tuple[tuple[str, str, str, str], ...] = ()

    def __post_init__(self) -> None:
        if self.first_run_ordinal < 0:
            self.first_run_ordinal = self.run_ordinal


def record_identity(record: MergeRecord) -> tuple[int, int]:
    """Stable identity of a view record: ``(row_id, run_ordinal)``.

    A placement copy (:func:`pwnproxy.services.cartographer.discards.place_rows`)
    is a NEW object over the SAME stored row, so ``id(record)`` dies with the
    copy while this pair survives every pass over the cached view. Anything
    that annotates view rows once and looks them up after placement or
    filtering (the published ``tested`` signal) keys on it.
    """
    return (record.row_id, record.run_ordinal)


def merge_section(
    records: Iterable[MergeRecord],
    *,
    key: Callable[[dict[str, Any]], tuple],
    policies: dict[str, Callable[[Any, Any], Any]],
    sort_key: Callable[[MergeRecord], tuple],
) -> list[MergeRecord]:
    """Group *records* by stable key and fold each group oldest run first."""
    groups: dict[tuple, list[MergeRecord]] = {}
    for record in records:
        groups.setdefault(key(record.data), []).append(record)
    merged: list[MergeRecord] = []
    for members in groups.values():
        members.sort(key=lambda r: (r.run_ordinal, r.row_id))
        data = dict(members[0].data)
        for record in members[1:]:
            for field_name, strategy in policies.items():
                if field_name in data or field_name in record.data:
                    data[field_name] = strategy(data.get(field_name), record.data.get(field_name))
        merged.append(
            MergeRecord(
                data=data,
                row_id=members[0].row_id,
                run_ordinal=members[0].run_ordinal,
                first_run_ordinal=min(member.first_run_ordinal for member in members),
                alternatives=members[0].alternatives if "candidate_hosts" in data else (),
            )
        )
    merged.sort(key=sort_key)
    return merged


# ── Endpoint ordering and grouping ──────────────────────────────────


def _without_legacy_llm(record: MergeRecord) -> MergeRecord:
    """Legacy row as seen from a merged view with a current run: no LLM notes, base risk."""
    data = dict(record.data)
    data["semantic_notes"] = ""
    data["risk"] = base_risk(str(data.get("kind") or ""), data.get("observed_statuses") or ())
    return MergeRecord(
        data=data,
        row_id=record.row_id,
        run_ordinal=record.run_ordinal,
        run_rules_version=record.run_rules_version,
        first_run_ordinal=record.first_run_ordinal,
        alternatives=record.alternatives,
    )


#: Oldest view-rules version that carried the LLM-annotation rules (D9): a run
#: BELOW it (legacy, ``""`` included) contributes no notes and base risk while
#: a run at or above it (every ``2.x``) keeps its own.
_LEGACY_LLM_MIN_RULES = (2, 0)


def _rules_tuple(version: str) -> tuple[int, ...]:
    """Comparable tuple of a rules version string; ``()`` when unparsable."""
    if not version:
        return ()
    try:
        return tuple(int(piece) for piece in version.split("."))
    except ValueError:
        return ()


def is_legacy_rules(version: str) -> bool:
    """Whether *version* is a pre-rules run (``""`` or below 2.0).

    A bump of ``CART_RULES_VERSION`` (2.0 -> 2.1) must NOT turn a 2.0 run into
    a legacy one: the suppression compares against the rules floor, never
    against the current version.
    """
    parsed = _rules_tuple(version)
    return not parsed or parsed < _LEGACY_LLM_MIN_RULES


def _drop_legacy_llm_when_any_current(records: list[MergeRecord]) -> list[MergeRecord]:
    """Apply the legacy suppression only when a non-legacy run is in the read."""
    if not any(not is_legacy_rules(r.run_rules_version) for r in records):
        return records
    return [
        r if not is_legacy_rules(r.run_rules_version) else _without_legacy_llm(r)
        for r in records
    ]


#: Rules version from which a run's JS analysis supersedes older-rules shadow
#: rows of the same ``source_asset`` in the merged view (read-side rule, no
#: migration and no delete): "2.0" runs took the method from a merged anchor
#: window, so a JS-only row of a bundle that a 2.1+ run analysed again is not
#: shown next to the 2.1 rows. Fixed at (2, 1) on purpose: a later rules bump
#: does not make a 2.1 analysis stale.
STALE_SHADOW_MIN_RULES = (2, 1)


def is_current_analysis_rules(version: str) -> bool:
    """Whether a run's JS analysis supersedes older shadow rows (rules >= 2.1)."""
    parsed = _rules_tuple(version)
    return bool(parsed) and parsed >= STALE_SHADOW_MIN_RULES


def is_older_rules(version: str) -> bool:
    """Whether *version* predates the per-call attribution (rules < 2.1)."""
    return not is_current_analysis_rules(version)


def sort_endpoints(
    records: Iterable[MergeRecord],
    frequencies: Mapping[str, int] | None = None,
) -> list[MergeRecord]:
    """Order endpoint rows with the sort tuple.

    When *frequencies* is omitted they are computed from the rows received:
    callers pass ALL the already grouped view rows and ``signal_frequencies``
    picks the population itself — the VISIBLE LEADS (``shadow``, ``blocked``
    and access-varying ``observed``) among them, AFTER grouping and BEFORE
    filtering by host, kind or risk. Normal rows borrow those frequencies
    without adding to them.
    """
    items = list(records)
    if frequencies is None:
        frequencies = signal_frequencies([r.data for r in items])
    return sorted(items, key=lambda record: endpoint_sort_key(record, frequencies))


def _host_of(data: dict[str, Any]) -> str:
    host = data.get("host")
    return host if isinstance(host, str) else ""


def _is_groupable(data: dict[str, Any]) -> bool:
    """Shadow without hits whose host was inferred (or is missing)."""
    if data.get("kind") != "shadow":
        return False
    hits = data.get("hit_count")
    if isinstance(hits, int) and not isinstance(hits, bool) and hits > 0:
        return False
    host_source = data.get("host_source")
    source = host_source if isinstance(host_source, str) else ""
    if source in _FACT_HOST_SOURCES:
        return False
    return source in _INFERRED_HOST_SOURCES or _host_of(data) == ""


def _inferred_group_key(data: dict[str, Any]) -> tuple:
    """Group key: visibility bucket + method + operation_key + path.

    The bucket keeps a visible group from taking candidates from hidden rows;
    the pair ``(operation_key, path_template)`` always travels together, like
    in :func:`endpoint_key`.
    """
    visibility = "visible" if is_visible_category(data.get("category")) else "hidden"
    return (
        visibility,
        data.get("method") or "",
        data.get("operation_key") or "",
        data.get("path_template") or "",
    )


def _candidate_rank(record: MergeRecord) -> tuple:
    """Best-candidate ranking (host source and evidence adjust it).

    A host with a value comes before a hostless row, then ``in_scope`` >
    ``related`` > ``unknown``, then a targetable host (no ``{param}``, well
    formed) before one that is not, then the most recent run and the smallest
    ``row_id``.
    """
    host = _host_of(record.data)
    return (
        0 if host else 1,
        category_rank(record.data.get("category")),
        0 if is_targetable_host(host) else 1,
        -record.run_ordinal,
        record.row_id,
    )


def _alternative(record: MergeRecord, host: str) -> tuple[str, str, str, str]:
    """``(host, host_source, category, source_asset)`` of one candidate host.

    Uses the aligned ``alternatives`` tuple when present and falls back to the
    record's own attributes (the only candidate of a non-grouped row).
    """
    candidates = record.data.get("candidate_hosts")
    alternatives = record.alternatives
    if isinstance(candidates, list):
        for index, candidate in enumerate(candidates):
            if (
                candidate == host
                and index < len(alternatives)
                and alternatives[index][0] == host
            ):
                return alternatives[index]
    data = record.data
    host_source = data.get("host_source")
    category = data.get("category")
    source_asset = data.get("source_asset")
    return (
        host,
        host_source if isinstance(host_source, str) else "",
        category if isinstance(category, str) else "",
        source_asset if isinstance(source_asset, str) else "",
    )


def with_candidate_hosts(record: MergeRecord) -> MergeRecord:
    """Rows outside any group still publish ``candidate_hosts`` and ``alternatives``."""
    data = dict(record.data)
    host = _host_of(data)
    data["candidate_hosts"] = [host] if host else []
    alternatives = (_alternative(record, host),) if host else ()
    return MergeRecord(
        data=data,
        row_id=record.row_id,
        run_ordinal=record.run_ordinal,
        run_rules_version=record.run_rules_version,
        first_run_ordinal=record.first_run_ordinal,
        alternatives=alternatives,
    )


def _merge_inferred_group(members: list[MergeRecord]) -> MergeRecord:
    """Collapse one inferred-host group into a single row."""
    ranked = sorted(members, key=_candidate_rank)
    best = ranked[0]
    data = dict(best.data)
    chronological = sorted(members, key=lambda r: (r.run_ordinal, r.row_id))
    for member in chronological:
        data["risk"] = max_risk(data.get("risk"), member.data.get("risk"))
        for field_name in _GROUP_UNION_FIELDS:
            data[field_name] = list_union(data.get(field_name), member.data.get(field_name))
        data["semantic_notes"] = lines_union(
            data.get("semantic_notes"), member.data.get("semantic_notes")
        )
    candidates: list[str] = []
    alternatives: list[tuple[str, str, str, str]] = []
    for member in ranked:
        host = _host_of(member.data)
        if host and host not in candidates:
            candidates.append(host)
            alternatives.append(_alternative(member, host))
    data["candidate_hosts"] = candidates
    return MergeRecord(
        data=data,
        row_id=best.row_id,
        run_ordinal=best.run_ordinal,
        first_run_ordinal=min(member.first_run_ordinal for member in members),
        alternatives=tuple(alternatives),
    )


def group_inferred_hosts(records: Iterable[MergeRecord]) -> list[MergeRecord]:
    """Collapse inferred-host duplicates of one endpoint into ONE row.

    Runs AFTER the normal merge and BEFORE filters, counters, rarity and
    pagination. Eligible rows are ``kind="shadow"`` with no hits whose host is
    inferred (``host_source`` ``page``/``asset``) or empty; they group by
    ``(visibility, method, operation_key, path_template)`` so a visible group
    never borrows candidates from hidden rows.

    NEVER grouped: ``literal``/``config`` rows, rows that already carry a host
    with no known source (host non-empty and ``host_source`` empty) and
    ``kind="blocked"`` rows (observed in traffic).

    The resulting row takes ``host``, ``category`` and ``host_source`` from
    the BEST candidate (``in_scope`` > ``related`` > ``unknown``; ties go to
    the most recent run and then the smallest ``row_id``), the MAXIMUM risk,
    unions of ``required_gates``, ``sink_tags``, ``body_keys``,
    ``query_keys``, ``observed_statuses`` and ``semantic_notes`` (lines
    deduped, oldest run first), and ``candidate_hosts``: the group's
    non-empty hosts, deduped, ordered by the same candidate ranking (best
    candidate first). Every returned row carries ``candidate_hosts``
    (``[]`` when the group is hostless, ``[host]`` for a non-grouped row).
    """
    grouped: dict[tuple, list[MergeRecord]] = {}
    output: list[MergeRecord] = []
    for record in records:
        if not _is_groupable(record.data):
            output.append(with_candidate_hosts(record))
            continue
        grouped.setdefault(_inferred_group_key(record.data), []).append(record)
    for members in grouped.values():
        output.append(_merge_inferred_group(members))
    return output


# ── Public per-section helpers (imported by ``storage.get_map``) ─────────────


def merge_endpoints(
    records: Iterable[MergeRecord],
    *,
    frequencies: Mapping[str, int] | None = None,
) -> list[MergeRecord]:
    """Fold endpoint rows across runs and order them with the sort tuple.

    When ANY run of the read is non-legacy (rules >= 2.0), rows from legacy
    runs keep their place in the view but lose their LLM annotations (empty
    ``semantic_notes`` and deterministic base risk); nothing is ever dropped.
    An explicit ``run_id`` read passes a single run, so its rows describe
    themselves as stored.
    """
    items = _drop_legacy_llm_when_any_current(list(records))
    merged = merge_section(items, key=endpoint_key, policies=endpoint_policies, sort_key=row_id_sort)
    return sort_endpoints(merged, frequencies)


def merge_ghost_fields(records: Iterable[MergeRecord]) -> list[MergeRecord]:
    return merge_section(records, key=ghost_key, policies=ghost_policies, sort_key=row_id_sort)


def merge_chunks(records: Iterable[MergeRecord]) -> list[MergeRecord]:
    return merge_section(records, key=chunk_key, policies=chunk_policies, sort_key=chunk_sort)


def merge_websockets(records: Iterable[MergeRecord]) -> list[MergeRecord]:
    return merge_section(records, key=websocket_key, policies=websocket_policies, sort_key=row_id_sort)


def merge_boundaries(records: Iterable[MergeRecord]) -> list[MergeRecord]:
    return merge_section(records, key=boundary_key, policies=boundary_policies, sort_key=boundary_sort)
