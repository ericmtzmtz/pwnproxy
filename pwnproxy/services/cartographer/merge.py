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

Provenance ("which run last touched the data") is kept by the rows themselves:
every child row still carries its own ``run_id``, so the full history stays
queryable. The merged view deliberately does NOT add per-entry provenance
fields (response-shape stability for Web UI/MCP); when more than one run
contributes, ``get_map`` exposes the additive envelope key ``merged_run_ids``.

Division of labour: this module owns the contract, :class:`MergeRecord`, the
fold algorithm (:func:`merge_section`) and the five public helpers; the
per-section stable keys, field policies and read-side orderings live in
:mod:`pwnproxy.services.cartographer.merge_sections`.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any

from pwnproxy.services.cartographer.merge_sections import (
    boundary_key,
    boundary_policies,
    boundary_sort,
    chunk_key,
    chunk_policies,
    chunk_sort,
    endpoint_key,
    endpoint_policies,
    endpoint_sort,
    ghost_key,
    ghost_policies,
    row_id_sort,
    websocket_key,
    websocket_policies,
)


@dataclass
class MergeRecord:
    """One persisted child row reduced to what fusion needs.

    ``run_ordinal`` is the chronological position of the contributing run
    (oldest = 0); ``row_id`` is the ORM row id, used as the insertion-order
    tie-break exactly like the SQL ordering it replaces.
    """

    data: dict[str, Any]
    row_id: int
    run_ordinal: int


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
            MergeRecord(data=data, row_id=members[0].row_id, run_ordinal=members[0].run_ordinal)
        )
    merged.sort(key=sort_key)
    return merged


# ── Public per-section helpers (imported by ``storage.get_map``) ─────────────


def merge_endpoints(records: Iterable[MergeRecord]) -> list[MergeRecord]:
    return merge_section(records, key=endpoint_key, policies=endpoint_policies, sort_key=endpoint_sort)


def merge_ghost_fields(records: Iterable[MergeRecord]) -> list[MergeRecord]:
    return merge_section(records, key=ghost_key, policies=ghost_policies, sort_key=row_id_sort)


def merge_chunks(records: Iterable[MergeRecord]) -> list[MergeRecord]:
    return merge_section(records, key=chunk_key, policies=chunk_policies, sort_key=chunk_sort)


def merge_websockets(records: Iterable[MergeRecord]) -> list[MergeRecord]:
    return merge_section(records, key=websocket_key, policies=websocket_policies, sort_key=row_id_sort)


def merge_boundaries(records: Iterable[MergeRecord]) -> list[MergeRecord]:
    return merge_section(records, key=boundary_key, policies=boundary_policies, sort_key=boundary_sort)
