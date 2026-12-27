"""Per-section fusion configuration for :mod:`pwnproxy.services.cartographer.merge`.

Owns the WHAT of cross-run fusion; ``merge.py`` owns the HOW (the fold
algorithm and the public per-section helpers):

- field strategies ``(previous, incoming) -> merged`` implementing the
  contract bullets documented in ``merge.py``;
- one stable entity **key** per section;
- one field-**policies** table per section (every schema field covered);
- one read-side **sort** per section (the D12 tuple for endpoints, replacing
  the retired risk -> blocked -> hits order).

Import direction is deliberate: this module only TYPE-checks :class in
``merge``, never imports it at runtime, so ``merge`` -> ``merge_sections``
stays acyclic.
"""

from __future__ import annotations

import math
from collections.abc import Callable, Iterable, Mapping
from typing import TYPE_CHECKING, Any

from pwnproxy.services.cartographer.route_evidence import is_lead
from pwnproxy.services.cartographer.schemas import (
    HOST_SOURCE_PRECEDENCE,
    INTEREST_WORDS,
    is_visible_category,
)

if TYPE_CHECKING:  # pragma: no cover - typing only, breaks the import cycle
    from pwnproxy.services.cartographer.merge import MergeRecord

_RISK_ORDER = {"low": 0, "medium": 1, "high": 2}


# ── Field strategies: (previous, incoming) -> merged --------------------------


def _is_empty(value: Any) -> bool:
    return value is None or value == "" or value == [] or value == {}


def latest_nonempty(prev: Any, incoming: Any) -> Any:
    """Newest non-empty value wins; empty/nullish never erases history."""
    return prev if _is_empty(incoming) else incoming


def _latest_except(placeholders: tuple[str, ...]) -> Callable[[Any, Any], Any]:
    """Like :func:`latest_nonempty` but placeholder strings count as empty."""

    def strategy(prev: Any, incoming: Any) -> Any:
        if incoming is None or (isinstance(incoming, str) and incoming in placeholders):
            return prev
        return incoming

    return strategy


#: ``inferred_value_type="unknown"`` is absence of information, not a value.
latest_known_type = _latest_except(("unknown",))
#: ``sourcemap_status="none"`` means no harvest happened this run.
latest_real_status = _latest_except(("none",))


def lines_union(prev: Any, incoming: Any) -> str:
    """``semantic_notes`` accumulate line-wise (deduped, oldest first)."""
    lines: list[str] = []
    for block in (prev, incoming):
        if not isinstance(block, str):
            continue
        for line in block.splitlines():
            if line and line not in lines:
                lines.append(line)
    return "\n".join(lines)


def list_union(prev: Any, incoming: Any) -> list:
    """Set-like collections grow; order keeps the oldest sighting first."""
    merged = list(prev) if isinstance(prev, list) else []
    if isinstance(incoming, list):
        for item in incoming:
            if item not in merged:
                merged.append(item)
    return merged


def max_risk(prev: Any, incoming: Any) -> Any:
    """Risk/classification only ever move UP across runs."""
    if not isinstance(incoming, str) or incoming not in _RISK_ORDER:
        return prev
    if not isinstance(prev, str) or prev not in _RISK_ORDER:
        return incoming
    return incoming if _RISK_ORDER[incoming] > _RISK_ORDER[prev] else prev


def latest_positive_int(prev: Any, incoming: Any) -> Any:
    """Counters: a fresh positive observation replaces; 0 keeps history."""
    return incoming if isinstance(incoming, int) and not isinstance(incoming, bool) and incoming > 0 else prev


def latest_present(prev: Any, incoming: Any) -> Any:
    """Fresh non-null value wins; ``None`` keeps the stored history.

    Single body shared by both nullable-ish intents (see aliases below):
    "null means no information, never overwrite with it".
    """
    return prev if incoming is None else incoming


#: Deterministic facts recomputed every run: the freshest observation wins —
#: same body as :func:`latest_present`, different intent at the call site.
latest_observation = latest_present


def bool_or(prev: Any, incoming: Any) -> Any:
    """Run-history flags (harvest/exposure): once true, stays true."""
    return bool(prev) or bool(incoming)


#: Host-source strength, strongest first, derived from the single vocabulary
#: tuple in ``schemas``; a missing/unknown source ranks after ``""``.
_HOST_SOURCE_RANK: dict[str, int] = {
    name: index for index, name in enumerate(HOST_SOURCE_PRECEDENCE)
}
_HOST_SOURCE_UNKNOWN_RANK = len(_HOST_SOURCE_RANK)


def _host_source_rank(value: Any) -> int:
    if isinstance(value, str) and value in _HOST_SOURCE_RANK:
        return _HOST_SOURCE_RANK[value]
    return _HOST_SOURCE_UNKNOWN_RANK


def host_source_strongest(prev: Any, incoming: Any) -> Any:
    """``host_source`` merges by PRECEDENCE, never "newest wins" (D9/D6).

    ``literal`` > ``config`` > ``page`` > ``asset`` > ``""``: a later guess
    never degrades a fact, so an old ``literal`` host stays ``literal`` even
    when a newer run says ``page``. Equal strengths keep the oldest sighting.
    """
    return incoming if _host_source_rank(incoming) < _host_source_rank(prev) else prev


def latest_known_offset(prev: Any, incoming: Any) -> Any:
    """``bundle_offset``: a known (>= 0) offset wins; ``-1`` means unknown."""
    if isinstance(incoming, int) and not isinstance(incoming, bool) and incoming >= 0:
        return incoming
    return prev


# ── Endpoints ─────────────────────────────────────────────────────────────────


def endpoint_key(data: dict[str, Any]) -> tuple:
    """Stable endpoint identity: ``(method, host, operation_key, path_template)``.

    ``path_template`` ALWAYS travels in the key (27-dic-2026). The retired
    ``operation_key or path_template`` key merged different routes that
    happened to share one RPC key (bogus keys such as ``string``, ``is`` or an
    ``.exe`` name): 10 real keys swallowed distinct paths and 19 rows vanished
    from the merged view. With both fields in the key, two paths sharing an
    ``operation_key`` stay two rows.
    """
    return (
        data.get("method") or "",
        data.get("host") or "",
        data.get("operation_key") or "",
        data.get("path_template") or "",
    )


endpoint_policies = {
    "kind": latest_nonempty,
    "method": latest_nonempty,
    "host": latest_nonempty,
    "path_template": latest_nonempty,
    "operation_key": latest_nonempty,
    "source_asset": latest_nonempty,
    "risk": max_risk,
    "body_keys": list_union,
    "query_keys": list_union,
    "required_gates": list_union,
    "sink_tags": list_union,
    "observed_statuses": list_union,
    "hit_count": latest_positive_int,
    "slice_snippet": latest_nonempty,
    "semantic_notes": lines_union,
    # D9/D6: the view category is recomputed every run (freshest non-empty
    # observation wins); host provenance by precedence, never newest-wins;
    # a known bundle offset survives a later "-1 = unknown".
    "category": latest_nonempty,
    "host_source": host_source_strongest,
    "bundle_offset": latest_known_offset,
}


#: D12 category order; every hidden category sorts after the visible ones with
#: its own deterministic rank (they only show up when explicitly requested).
_CATEGORY_RANK: dict[str, int] = {
    "in_scope": 0,
    "related": 1,
    "unknown": 2,
    "third_party": 3,
    "out_of_scope": 4,
    "static": 5,
    "noise": 6,
    "unconfirmed": 7,
}

#: Risk rank of D12 (``high`` = 0); an absent/unknown risk sorts after ``low``.
_RISK_RANK: dict[str, int] = {"high": 0, "medium": 1, "low": 2}
_RISK_UNKNOWN_RANK = len(_RISK_RANK)


def category_rank(category: Any) -> int:
    """D12 category rank; absent/blank counts as ``unknown`` (visible)."""
    value = category if isinstance(category, str) and category else "unknown"
    return _CATEGORY_RANK.get(value, _CATEGORY_RANK["unknown"])


def row_signals(data: dict[str, Any]) -> frozenset[str]:
    """Interest words and sink tags carried by one row (the D12 signals).

    ``INTEREST_WORDS`` is the single list in ``schemas``; each word matches
    case-insensitively as a substring of ``path_template + host +
    operation_key``. The row's ``sink_tags`` join the same signal vocabulary.
    """
    haystack = (
        f"{data.get('path_template') or ''}"
        f"{data.get('host') or ''}"
        f"{data.get('operation_key') or ''}"
    ).lower()
    signals = {word for word in INTEREST_WORDS if word in haystack}
    for tag in data.get("sink_tags") or ():
        if isinstance(tag, str) and tag:
            signals.add(tag)
    return frozenset(signals)


def signal_frequencies(rows: Iterable[dict[str, Any]]) -> dict[str, int]:
    """Per signal, how many VISIBLE LEAD rows carry it (D12 rarity population).

    Callers pass ALL the already grouped rows, visible and hidden alike; this
    counts only the visible ones that are signal leads (:func:`is_lead`:
    ``shadow``, ``blocked`` or an access-varying ``observed``). Normal rows
    use these same frequencies without adding to them: hundreds of normal
    routes carrying a word must never erase the rarity of the single lead
    that carries it.
    """
    counts: dict[str, int] = {}
    for data in rows:
        if not is_visible_category(data.get("category")):
            continue
        if not is_lead(data):
            continue
        for signal in row_signals(data):
            counts[signal] = counts.get(signal, 0) + 1
    return counts


def signal_rarity(data: dict[str, Any], frequencies: Mapping[str, int]) -> float:
    """Fewest visible LEAD rows sharing any of the row's signals; none = ``inf``.

    A signal missing from *frequencies* (e.g. one only hidden or normal rows
    carry) counts as 0: no lead shares it.
    """
    signals = row_signals(data)
    if not signals:
        return math.inf
    return float(min(frequencies.get(signal, 0) for signal in signals))


def endpoint_sort_key(record: MergeRecord, frequencies: Mapping[str, int] | None = None) -> tuple:
    """D12 deterministic order tuple (smaller sorts first):

    1. risk: ``high``=0, ``medium``=1, ``low``=2 (anything else after ``low``);
    2. signal rarity: fewest visible rows sharing any interest word or sink
       tag, no signal last (``infinity``) — *frequencies* come from the
       visible, already grouped set;
    3. category: ``in_scope``=0, ``related``=1, ``unknown``=2, hidden
       categories follow with their own ranks;
    4. observed before mentioned: ``kind == "blocked"`` or ``hit_count > 0``
       before a shadow row without hits;
    5. ``hit_count`` descending;
    6. ``row_id`` as the stable tie-break.
    """
    data = record.data
    risk = data.get("risk")
    risk_rank = _RISK_RANK.get(risk if isinstance(risk, str) else "", _RISK_UNKNOWN_RANK)
    rarity = signal_rarity(data, frequencies or {})
    category = category_rank(data.get("category"))
    hits = data.get("hit_count")
    hit_count = hits if isinstance(hits, int) and not isinstance(hits, bool) else 0
    observed_rank = 0 if data.get("kind") == "blocked" or hit_count > 0 else 1
    return (risk_rank, rarity, category, observed_rank, -hit_count, record.row_id)


# ── Ghost fields ──────────────────────────────────────────────────────────────


def ghost_key(data: dict[str, Any]) -> tuple:
    return (
        data.get("write_host", ""),
        data.get("write_path_template", ""),
        data.get("read_host", ""),
        data.get("read_path_template", ""),
        data.get("field_key", ""),
    )


ghost_policies = {
    "direction": latest_nonempty,
    "entity_family": latest_nonempty,
    "write_method": latest_nonempty,
    "write_host": latest_nonempty,
    "write_path_template": latest_nonempty,
    "read_host": latest_nonempty,
    "read_path_template": latest_nonempty,
    "field_key": latest_nonempty,
    "operation_key": latest_nonempty,
    "inferred_value_type": latest_known_type,
    "classification": max_risk,
    "sample_write_flow_id": latest_present,
    "sample_read_flow_id": latest_present,
}


# ── Chunks ────────────────────────────────────────────────────────────────────


def chunk_key(data: dict[str, Any]) -> tuple:
    return (data.get("chunk_url", ""),)


chunk_policies = {
    "chunk_url": latest_nonempty,
    "from_asset": latest_nonempty,
    "chunk_label": latest_nonempty,
    "priority_score": latest_positive_int,
    "loaded_in_traffic": latest_observation,
    "fetched": bool_or,
    "truncated_in_traffic": latest_observation,
    "sourcemap_status": latest_real_status,
}


def chunk_sort(record: MergeRecord) -> tuple:
    score = record.data.get("priority_score")
    return (-(score if isinstance(score, int) else 0), record.row_id)


# ── Websockets ────────────────────────────────────────────────────────────────


def websocket_key(data: dict[str, Any]) -> tuple:
    return (data.get("scheme", ""), data.get("url_template", ""))


websocket_policies = {
    "scheme": latest_nonempty,
    "url_template": latest_nonempty,
    "source_asset": latest_nonempty,
    "inband_actions": list_union,
    "auth_mode": latest_nonempty,
    "slice_snippet": latest_nonempty,
}


# ── Boundaries ────────────────────────────────────────────────────────────────


def boundary_key(data: dict[str, Any]) -> tuple:
    return (data.get("boundary_type", ""), data.get("source_asset", ""), data.get("offset", 0))


boundary_policies = {
    "boundary_type": latest_nonempty,
    "source_asset": latest_nonempty,
    "offset": latest_observation,
    "callback_name": latest_nonempty,
    "callback_resolved_hops": latest_observation,
    "war_exposed": bool_or,
    "checks_origin": latest_observation,
    "forwards_to_ipc": latest_observation,
    "nullable_strict_equality_risk": latest_observation,
    "risk": max_risk,
    "slice_snippet": latest_nonempty,
    "semantic_notes": lines_union,
}


def boundary_sort(record: MergeRecord) -> tuple:
    """Risk tier, then exposure severity, insertion order last.

    Risk-first ordering, same idea as endpoints: the map is consumed top-down,
    so the most dangerous boundaries must survive pagination. Within the risk
    tier: web-exposed first, then origin-unchecked (False/0 sorts first), then
    IPC-forwarding, then nullable-equality risk; row id keeps it stable.
    """
    data = record.data
    risk_rank = {"high": 0, "medium": 1}.get(data.get("risk"), 2)
    return (
        risk_rank,
        0 if data.get("war_exposed") else 1,
        1 if data.get("checks_origin") else 0,  # unchecked origin first (ASC)
        0 if data.get("forwards_to_ipc") else 1,
        0 if data.get("nullable_strict_equality_risk") else 1,
        record.row_id,
    )


def row_id_sort(record: MergeRecord) -> tuple:
    """Insertion-order tie-break for sections without a risk dimension."""
    return (record.row_id,)
