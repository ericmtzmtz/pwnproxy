"""Cross-run fusion of the endpoint rows of ONE session (D20).

WHY: the newest run re-read ALL the traffic, so what IT says about traffic
wins; from older runs only what their JS mentioned still matters. Fusing
anything else fills the map with false leads (the literal paths of old
traffic rows would out-specify the marker mentions that touch them, reviving
them as leads).

Pure module: no database, no network. Input and output are :class:`MergeRecord`
lists exactly as stored (``evidence``/``in_js`` present in new-format rows,
null in old-format ones; ``first_run_ordinal`` already set); NO input record
or list is ever mutated. It also works with the rows of a single run.

The pipeline, in order:

1. the D9 legacy suppression on notes and LLM uplifts of non-current runs
   (:func:`merge._drop_legacy_llm_when_any_current`), looking at each row AS
   STORED — before any status or kind is stripped;
2. the rows of the newest run N fold among themselves by key with today's
   endpoint policies, plus ``in_js`` = any and ``evidence`` = the strongest in
   table order;
3. from the older runs only the traffic rows WITH ``in_js`` and the mentions
   enter; the rest is withdrawn. Entrants lose statuses, hits and evidence
   (they become ``shadow``/``none`` with ``in_js``): what traffic says, N says;
4. an old TRAFFIC row goes straight to its key, whether or not N has it, and
   never serves as a pattern (its literal path would steal the place of the
   marker mention that touched it);
5. old mentions fold among themselves by key; if N carries that key as a
   mention they go to it, otherwise they pair with the traffic rows of N
   (``confirmed`` = their ``evidence`` is ``confirmed``) and join ALL the rows
   the matcher returns. Without a partner they go to their key, whether or not
   N has it (an ``OPTIONS`` row, for example);
6. every mention competes for specificity AS STORED (before folding) — the
   ones of N and the old ones, including the direct-to-key ones. A traffic
   row of N with ``in_js`` does not compete: nobody knows whether a literal
   mention or a marked one touched it;
7. what reaches a traffic row of N adds lists and notes with today's policies,
   oldest run first (N last); method, host, ``host_source``, path, operation,
   category, statuses and hits stay its own, and ``source_asset`` (with THAT
   row's ``bundle_offset``) is backfilled from the newest arriver carrying
   one when the destination lacks it. What reaches a mention of N, or a key N
   does not carry, folds with today's policies for every field;
8. then ``in_js`` is true if anything reached the row, ``evidence`` is the
   settled strongest value, ``kind`` comes from the D20 table and risk = max
   between the ``base_risk`` of that kind and the LLM uplifts of the rows
   forming it (an uplift exists when a stored risk exceeds the ``base_risk``
   of ITS OWN kind and statuses);
9. ``first_run_ordinal`` = the minimum over ALL the forming rows; ``row_id``
   and ``run_ordinal`` (and ``run_rules_version``) come from the OLDEST
   same-key forming row — a withdrawn one never counts.

``joined`` maps every key of N to the ``(run_ordinal, row_id)`` of the rows
that arrived by PAIRING (not by key): the view adds them to ``key_rows``,
which is where the ``slice_snippet`` comes from. The order of ``records`` does
not matter (the view sorts afterwards) but the same input always gives the
same output: the result is sorted by provenance ``(run_ordinal, row_id)``.

Guarantee: the fused view is what N would give if its JS also carried the old
mentions. Accepted differences, all rare: an old traffic row with ``in_js``
keeps the mark on its route even when today the mention joins elsewhere (or
stays ``shadow`` if the traffic was deleted); a marked mention N no longer
carries may join the route of a literal N absorbed; an N row the JS saved
from ``generic_block`` counts as confirmed when pairing; and whatever the cap
cut is not available for pairing.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any, cast, get_args

from pwnproxy.services.cartographer.merge import MergeRecord, _drop_legacy_llm_when_any_current
from pwnproxy.services.cartographer.merge_sections import (
    bool_or,
    endpoint_key,
    endpoint_policies,
    lines_union,
    list_union,
    max_risk,
)
from pwnproxy.services.cartographer.route_evidence import base_risk, route_kind, settle_evidence
from pwnproxy.services.cartographer.route_match import (
    ConcreteRoute,
    RoutePattern,
    match_routes,
    mention_pattern,
)
from pwnproxy.services.cartographer.schemas import EndpointEvidence, RiskLevel

#: Evidence strengths, strongest first — the order of the vocabulary tuple.
_EVIDENCE_ORDER: dict[str, int] = {name: index for index, name in enumerate(get_args(EndpointEvidence))}


def _strongest_evidence(prev: Any, incoming: Any) -> EndpointEvidence:
    """Strongest evidence in table order; unusable values lose to real ones."""
    candidates = [value for value in (prev, incoming) if isinstance(value, str) and value in _EVIDENCE_ORDER]
    if candidates:
        best = min(candidates, key=lambda value: _EVIDENCE_ORDER[value])
        return cast(EndpointEvidence, best)
    return "none"


#: Fields ADDED (list union) when arrivals reach a traffic row of N.
_ADDED_LIST_FIELDS = ("body_keys", "query_keys", "required_gates", "sink_tags")

#: Today's endpoint fold policies plus the two fields the rows now carry.
_FOLD_POLICIES: dict[str, Any] = {
    **endpoint_policies,
    "in_js": bool_or,
    "evidence": _strongest_evidence,
}


@dataclass(frozen=True)
class MergedRows:
    """Result of :func:`merge_session_rows`.

    ``records`` are the fused rows (sorted by provenance); ``joined`` maps
    EVERY key of N to the ``(run_ordinal, row_id)`` pairs of the rows that
    joined it through the matcher instead of through the key (empty when
    nothing joined it).
    """

    records: list[MergeRecord]
    joined: dict[tuple, list[tuple[int, int]]]


@dataclass
class _Part:
    """One contributing row with its preserved LLM uplift (None = none)."""

    record: MergeRecord
    boost: str | None = None


@dataclass
class _Arrival:
    """An old row reaching an output row, and how it got there."""

    part: _Part
    via_pairing: bool


@dataclass
class _Out:
    """One output row under construction."""

    key: tuple
    #: The constituents born at this key (N side, or an old-only landing).
    native_parts: list[_Part] = field(default_factory=list)
    #: Everything that reached the row from another run/key.
    arrivals: list[_Arrival] = field(default_factory=list)
    #: True when the N row it belongs to is a traffic row (additive rule).
    is_traffic_dest: bool = False
    dest: MergeRecord | None = None


# ── Row classification (as stored) ───────────────────────────────────────────


def _is_new_format(data: dict[str, Any]) -> bool:
    """New format carries ``evidence``; old-format rows do not."""
    return data.get("evidence") is not None


def _is_mention(data: dict[str, Any]) -> bool:
    """Mention = new format with ``evidence = none``, or old format ``kind = shadow``."""
    if _is_new_format(data):
        return data.get("evidence") == "none"
    return data.get("kind") == "shadow"


def _part_in_js(part: _Part) -> bool:
    """Whether a part carries the JS mark.

    N's rows are always new format and every entering old row arrives already
    normalized (the mark set there), so the stored flag is all there is to
    read — old rows carry ``in_js`` null, never a missing key.
    """
    return bool(part.record.data.get("in_js"))


def _stored_boost(record: MergeRecord) -> str | None:
    """The LLM uplift of a row AS STORED: risk above its own kind's base risk.

    Computed AFTER the D9 suppression and BEFORE any stripping, so a legacy
    row whose notes were cleared contributes no uplift while a current-rules
    row keeps the one the LLM wrote.
    """
    data = record.data
    kind = str(data.get("kind") or "")
    statuses = data.get("observed_statuses") or ()
    base = base_risk(kind, statuses)
    risk = data.get("risk")
    if isinstance(risk, str) and risk != base and max_risk(base, risk) == risk:
        return risk
    return None


def _make_part(record: MergeRecord) -> _Part:
    return _Part(record=record, boost=_stored_boost(record))


def _normalize_entrant(part: _Part) -> _Part:
    """An entering old row becomes mention-shaped: no statuses, no hits, no evidence.

    What traffic says, N says — the entrant only carries the JS mention. The
    copy never touches the input record.
    """
    data = dict(part.record.data)
    data["observed_statuses"] = []
    data["hit_count"] = 0
    data["evidence"] = "none"
    data["kind"] = "shadow"
    data["in_js"] = True
    record = MergeRecord(
        data=data,
        row_id=part.record.row_id,
        run_ordinal=part.record.run_ordinal,
        run_rules_version=part.record.run_rules_version,
        first_run_ordinal=part.record.first_run_ordinal,
        alternatives=(),
    )
    return _Part(record=record, boost=part.boost)


def _enters_old_row(data: dict[str, Any]) -> bool:
    """Only traffic rows WITH ``in_js`` and the mentions enter from old runs."""
    return _is_mention(data) or (_is_new_format(data) and bool(data.get("in_js")))


# ── Folding helpers ──────────────────────────────────────────────────────────


def _strongest_across(parts: Iterable[_Part]) -> EndpointEvidence:
    """The strongest stored evidence among the parts (no evidence value = none)."""
    best: EndpointEvidence = "none"
    for part in parts:
        value = part.record.data.get("evidence")
        if isinstance(value, str) and value in _EVIDENCE_ORDER:
            best = _strongest_evidence(best, value)
    return best


def _chronological(parts: Iterable[_Part]) -> list[_Part]:
    return sorted(parts, key=lambda part: (part.record.run_ordinal, part.record.row_id))


def _fold_parts(parts: list[_Part], *, policies: dict[str, Any]) -> dict[str, Any]:
    """Fold the parts of ONE row oldest-first with *policies* (no mutation)."""
    ordered = _chronological(parts)
    data = dict(ordered[0].record.data)
    for part in ordered[1:]:
        for name, strategy in policies.items():
            if name in data or name in part.record.data:
                data[name] = strategy(data.get(name), part.record.data.get(name))
    return data


def _add_onto_traffic(dest_data: dict[str, Any], parts: list[_Part]) -> dict[str, Any]:
    """Lists and notes grow oldest->newest (N last); identity fields stay the destination's.

    Statuses, hits, method, host, ``host_source``, path, operation and category
    are NOT added. ``source_asset`` (with THAT row's ``bundle_offset``) is
    backfilled from the newest arriver carrying one when the destination lacks
    it, and ``in_js`` is the OR over everything.
    """
    merged = dict(dest_data)
    ordered = _chronological(parts)
    for name in (*_ADDED_LIST_FIELDS, "semantic_notes"):
        strategy = lines_union if name == "semantic_notes" else list_union
        accumulated: Any = ordered[0].record.data.get(name)
        for part in ordered[1:]:
            accumulated = strategy(accumulated, part.record.data.get(name))
        merged[name] = accumulated
    merged["in_js"] = bool(dest_data.get("in_js")) or any(_part_in_js(part) for part in parts)
    if not merged.get("source_asset"):
        carriers = [part for part in reversed(ordered) if part.record.data.get("source_asset")]
        if carriers:
            newest = carriers[0]
            merged["source_asset"] = newest.record.data["source_asset"]
            # The offset travels WITH its asset, even when it is -1 (unknown):
            # a backfilled reference points at THAT donor row's bundle spot.
            merged["bundle_offset"] = newest.record.data.get("bundle_offset", -1)
    return merged


# ── Matching (step 6: every mention competes AS STORED) ─────────────────────


def _pattern_of(part: _Part) -> RoutePattern:
    data = part.record.data
    return mention_pattern(
        data.get("path_template") or "",
        data.get("method") or "",
        data.get("operation_key") or "",
        data.get("host") or "",
        data.get("host_source") or "",
    )


def _unique_patterns(patterns: Iterable[RoutePattern]) -> tuple[list[RoutePattern], dict[RoutePattern, int]]:
    unique: list[RoutePattern] = []
    index_of: dict[RoutePattern, int] = {}
    for pattern in patterns:
        if pattern not in index_of:
            index_of[pattern] = len(unique)
            unique.append(pattern)
    return unique, index_of


# ── The fusion ───────────────────────────────────────────────────────────────


def merge_session_rows(records: Iterable[MergeRecord], *, newest_ordinal: int) -> MergedRows:
    """Fuse the endpoint rows of one session; the module docstring carries the steps."""
    staged = _drop_legacy_llm_when_any_current(list(records))
    parts = [_make_part(record) for record in staged]
    current = [part for part in parts if part.record.run_ordinal == newest_ordinal]
    older = [part for part in parts if part.record.run_ordinal != newest_ordinal]

    # Step 2 — the rows of N fold among themselves by key.
    outputs: dict[tuple, _Out] = {}
    n_groups: dict[tuple, list[_Part]] = {}
    for part in current:
        n_groups.setdefault(endpoint_key(part.record.data), []).append(part)
    for key, group in n_groups.items():
        ordered = _chronological(group)
        outputs[key] = _Out(
            key=key,
            native_parts=ordered,
            is_traffic_dest=not all(_is_mention(part.record.data) for part in group),
            dest=MergeRecord(
                data=_fold_parts(group, policies=_FOLD_POLICIES),
                row_id=ordered[0].record.row_id,
                run_ordinal=ordered[0].record.run_ordinal,
                run_rules_version=ordered[0].record.run_rules_version,
                first_run_ordinal=min(part.record.first_run_ordinal for part in group),
                alternatives=(),
            ),
        )
    n_keys = list(outputs)
    traffic_keys = [key for key in n_keys if outputs[key].is_traffic_dest]

    # Step 3 — old rows split into entrants (normalized) and withdrawn. The
    # role is read BEFORE normalizing: an entrant loses its evidence, so after
    # the copy every row would look like a mention.
    entering = [part for part in older if _enters_old_row(part.record.data)]
    traffic_entrants = [_normalize_entrant(part) for part in entering if not _is_mention(part.record.data)]
    mention_entrants = [_normalize_entrant(part) for part in entering if _is_mention(part.record.data)]

    # Step 4 — old traffic rows go straight to their key, never as patterns.
    landing_groups: dict[tuple, list[_Part]] = {}
    for part in traffic_entrants:
        key = endpoint_key(part.record.data)
        out = outputs.get(key)
        if out is not None:
            out.arrivals.append(_Arrival(part, via_pairing=False))
        else:
            landing_groups.setdefault(key, []).append(part)

    # Steps 5-6 — old mentions fold by key; ONE matcher call with every mention
    # AS STORED (N's included, so specificity competes exactly like the run).
    old_mention_groups: dict[tuple, list[_Part]] = {}
    for part in mention_entrants:
        old_mention_groups.setdefault(endpoint_key(part.record.data), []).append(part)
    paired_routes: dict[tuple, tuple[int, ...]] = {}
    if old_mention_groups:
        competitor_parts = [part for part in current if _is_mention(part.record.data)]
        competitor_parts += [part for group in old_mention_groups.values() for part in group]
        patterns = [_pattern_of(part) for part in competitor_parts]
        unique, index_of = _unique_patterns(patterns)
        routes: list[ConcreteRoute] = []
        for key in traffic_keys:
            dest = outputs[key].dest
            assert dest is not None  # every N row carries its own folded record
            data = dest.data
            routes.append(
                ConcreteRoute(
                    host=str(data.get("host") or ""),
                    path_template=str(data.get("path_template") or ""),
                    method=str(data.get("method") or ""),
                    operation_key=str(data.get("operation_key") or ""),
                    confirmed=bool(data.get("evidence") == "confirmed"),
                )
            )
        results = match_routes(unique, routes)
        for key, group in old_mention_groups.items():
            joined_routes: set[int] = set()
            for part in group:
                joined_routes.update(results[index_of[_pattern_of(part)]])
            paired_routes[key] = tuple(sorted(joined_routes))

    # Apply the results: a mention of N carrying the key wins FIRST; otherwise
    # the paired traffic rows take every member of the group; without a
    # partner the group goes to its key, whether or not N holds it.
    for key, group in old_mention_groups.items():
        n_out = outputs.get(key)
        if n_out is not None and not n_out.is_traffic_dest:
            n_out.arrivals.extend(_Arrival(part, via_pairing=False) for part in group)
            continue
        joined = paired_routes.get(key, ())
        if joined:
            for route_position in joined:
                target = outputs[traffic_keys[route_position]]
                target.arrivals.extend(_Arrival(part, via_pairing=True) for part in group)
            continue
        if n_out is not None:
            # An unmatched mention whose key N holds as traffic (an OPTIONS
            # row, for example) adds onto it.
            n_out.arrivals.extend(_Arrival(part, via_pairing=False) for part in group)
            continue
        landing_groups.setdefault(key, []).extend(group)

    # Rows born from old runs only: they fold among themselves by key.
    for key, group in landing_groups.items():
        ordered = _chronological(group)
        outputs[key] = _Out(key=key, native_parts=ordered)

    # Steps 7-9 — settle every output row; ``joined`` covers the keys of N.
    merged_records = [_settle_row(outputs[key]) for key in outputs]
    joined_view = {key: _pairing_of(outputs[key]) for key in n_keys}
    merged_records.sort(key=lambda record: (record.run_ordinal, record.row_id))
    return MergedRows(records=merged_records, joined=joined_view)


def _settle_row(out: _Out) -> MergeRecord:
    """Steps 7-9 for one output row: fold/add, then evidence, kind, risk, provenance."""
    all_parts = out.native_parts + [arrival.part for arrival in out.arrivals]
    if out.is_traffic_dest and out.dest is not None:
        data = _add_onto_traffic(out.dest.data, all_parts)
    else:
        data = _fold_parts(all_parts, policies=_FOLD_POLICIES)

    in_js = bool(data.get("in_js")) or any(_part_in_js(part) for part in all_parts)
    evidence = settle_evidence(_strongest_across(all_parts), in_js)
    statuses = data.get("observed_statuses") or ()
    kind = route_kind(evidence, statuses, in_js)
    risk: RiskLevel = base_risk(kind, statuses)
    for part in all_parts:
        if part.boost is not None:
            risk = max_risk(risk, part.boost)
    data["in_js"] = in_js
    data["evidence"] = evidence
    data["kind"] = kind
    data["risk"] = risk

    same_key = [part for part in all_parts if endpoint_key(part.record.data) == out.key]
    origin = _chronological(same_key or all_parts)[0]
    return MergeRecord(
        data=data,
        row_id=origin.record.row_id,
        run_ordinal=origin.record.run_ordinal,
        run_rules_version=origin.record.run_rules_version,
        first_run_ordinal=min(part.record.first_run_ordinal for part in all_parts),
        # Alternatives stay empty: hosts are grouped AFTER the fusion.
        alternatives=(),
    )


def _pairing_of(out: _Out) -> list[tuple[int, int]]:
    """The ``(run_ordinal, row_id)`` pairs that reached the row by PAIRING only."""
    return sorted(
        (arrival.part.record.run_ordinal, arrival.part.record.row_id)
        for arrival in out.arrivals
        if arrival.via_pairing
    )