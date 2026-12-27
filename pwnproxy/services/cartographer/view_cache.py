"""Per-engine cache of the merged endpoint view (D17, J1).

``get_map`` and ``get_tree`` share one pipeline: light persisted rows ->
cross-run merge -> inferred-host grouping -> ``can_target``. Recomputing it
costs seconds on real sessions (tens of thousands of rows); opening a tree
branch or re-reading the map must not pay that cost again.

Cache contract:

- **One cache per SQLAlchemy engine**, held in a ``WeakKeyDictionary``: a
  closed session's engine is never retained by this module and two engines
  never share data. Entries hold plain Python values only (never an engine,
  session or connection).
- **Small and bounded**: a few entries per engine, least-recently-used
  entries evicted first.
- **Key = exact set of runs read**: every ``(run_id, rules_version)`` of the
  runs in the query, in query order, plus the explicit ``run_id`` (or its
  absence), a per-engine write generation and the total number of runs stored
  in the database.
- **Generation invalidation**: every write that can change rows already
  stored bumps the generation — ``CartographerStorage.save_run`` (new rows
  AND the D9 write-back it applies to older rows in the same transaction) and
  an additive migration that adds columns to pre-existing tables. The
  generation is captured BEFORE the run set is read and re-checked on insert,
  so a concurrent write can never leave a view cached under the newer
  generation.
- **Cross-process writes**: the cartographer worker may write the same SQLite
  file from another process; its ``save_run`` cannot bump this process's
  generation. Every ``save_run`` inserts a run row (the D9 write-back runs in
  the same transaction and there is no run deletion or in-place run rewrite),
  so the run set already changes for coalesced reads, and ``run_total`` — the
  ``COUNT(*)`` of ``cartographer_runs``, read on every lookup — changes the
  key for an explicit ``run_id`` read too.
- **Derived work is cached too**: ``EndpointView`` carries the D12 signal
  frequencies, each row's sort key of the visible view, each row's canonical
  path segments and the connection evidence of the run set (merged ghost
  fields and the ``chunk_url -> from_asset`` map), so both ``get_map`` and
  ``get_tree`` filter, order, branch and connect without recomputing them or
  re-reading those tables on every read.
- **One build at a time per engine**: each engine has a build lock living
  with its cache; a reader that waited re-checks the cache before building, so
  simultaneous cold reads build the view once.
- **Immutable for readers**: consumers copy each row's dict (and its list
  fields) before returning or modifying anything; nothing may mutate a row or
  an evidence dict stored in the view.
"""

from __future__ import annotations

import asyncio
from collections import OrderedDict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any
from weakref import WeakKeyDictionary

from pwnproxy.services.cartographer.merge import MergeRecord

#: Maximum cached views per engine (LRU eviction beyond it).
MAX_ENTRIES_PER_ENGINE = 4

#: Stable endpoint identity, same shape as ``merge_sections.endpoint_key``.
EndpointKey = tuple[str, str, str, str]


@dataclass(frozen=True)
class EndpointView:
    """Snapshot of the merged endpoint pipeline for one run set.

    ``rows`` is the grouped (or raw, for an explicit ``run_id``) pipeline with
    ``candidate_hosts`` and ``can_target`` already computed. ``key_rows`` maps
    each stable endpoint key to the ``(run_ordinal, row_id)`` of the raw rows
    that produced it, so the page's snippets can be fetched by primary key
    without scanning the table again. ``frequencies`` is the D12 signal
    frequency map of the visible rows, ``sort_keys`` maps ``id(row)`` of each
    record in ``rows`` to its D12 sort tuple and ``segments`` maps the same
    ids to their canonical path segments (tree branching). ``ghost_fields``
    holds the merged ghost-field dicts of the same run set and
    ``chunk_loaded_from`` maps each merged chunk URL to the asset that loaded
    it — the evidence tree connections are built from (D17.5). Treat every
    dict inside ``rows``, ``ghost_fields`` and ``chunk_loaded_from`` as
    read-only: copy it before touching or returning it.
    """

    rows: tuple[MergeRecord, ...]
    key_rows: Mapping[EndpointKey, tuple[tuple[int, int], ...]]
    frequencies: Mapping[str, int]
    sort_keys: Mapping[int, tuple]
    segments: Mapping[int, tuple[str, ...]]
    ghost_fields: tuple[dict[str, Any], ...]
    chunk_loaded_from: Mapping[str, str | None]


@dataclass
class _EngineCache:
    generation: int = 0
    entries: OrderedDict[tuple, EndpointView] = field(default_factory=OrderedDict)
    build_lock: asyncio.Lock | None = None


_caches: WeakKeyDictionary[Any, _EngineCache] = WeakKeyDictionary()


def _cache_for(engine: Any) -> _EngineCache:
    cache = _caches.get(engine)
    if cache is None:
        cache = _EngineCache()
        _caches[engine] = cache
    return cache


def cache_generation(engine: Any) -> int:
    """Current write generation of *engine*'s cache."""
    return _cache_for(engine).generation


def engine_build_lock(engine: Any) -> asyncio.Lock:
    """Lock that serializes view builds of *engine* (D17.4).

    Lives with the engine's cache so a closed engine's lock is never retained
    either. A caller acquires it, re-checks the cache and only then builds.
    """
    cache = _cache_for(engine)
    if cache.build_lock is None:
        cache.build_lock = asyncio.Lock()
    return cache.build_lock


def bump_generation(engine: Any) -> None:
    """Invalidate every cached view of *engine*.

    Called by every write that can change rows already stored (see the module
    docstring). Clearing the entries is belt-and-braces: the generation is in
    the key, so old entries could never be hit again.
    """
    cache = _cache_for(engine)
    cache.generation += 1
    cache.entries.clear()


def make_view_key(
    *,
    generation: int,
    run_total: int,
    explicit_run_id: str | None,
    run_versions: Sequence[tuple[str, str]],
) -> tuple:
    """Cache key: write generation + stored run count + explicit run + runs read."""
    return (
        generation,
        run_total,
        explicit_run_id is not None,
        explicit_run_id or "",
        tuple(run_versions),
    )


def get_cached_view(engine: Any, key: tuple) -> EndpointView | None:
    """Cached view for *key*, refreshing its LRU position, or ``None``."""
    cache = _caches.get(engine)
    if cache is None:
        return None
    view = cache.entries.get(key)
    if view is not None:
        cache.entries.move_to_end(key)
    return view


def put_cached_view(engine: Any, key: tuple, view: EndpointView) -> None:
    """Store *view* under *key* unless the engine was written meanwhile."""
    cache = _cache_for(engine)
    if key[0] != cache.generation:
        # A write landed while this view was being built: it describes a mix
        # of old and new rows, so it must never be served.
        return
    cache.entries[key] = view
    cache.entries.move_to_end(key)
    while len(cache.entries) > MAX_ENTRIES_PER_ENGINE:
        cache.entries.popitem(last=False)


def cached_engine_count() -> int:
    """Number of engines currently tracked by the cache (tests/diagnostics)."""
    return len(_caches)


def clear_engine_cache(engine: Any) -> None:
    """Drop the cache of *engine* (tests; a live engine just re-reads)."""
    _caches.pop(engine, None)
