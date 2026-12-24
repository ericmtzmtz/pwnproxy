"""Per-section fusion configuration for :mod:`pwnproxy.services.cartographer.merge`.

Owns the WHAT of cross-run fusion; ``merge.py`` owns the HOW (the fold
algorithm and the public per-section helpers):

- field strategies ``(previous, incoming) -> merged`` implementing the
  contract bullets documented in ``merge.py``;
- one stable entity **key** per section;
- one field-**policies** table per section (every schema field covered);
- one read-side **sort** per section reproducing the SQL ordering it replaced.

Import direction is deliberate: this module only TYPE-checks :class in
``merge``, never imports it at runtime, so ``merge`` -> ``merge_sections``
stays acyclic.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING, Any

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


# ── Endpoints ─────────────────────────────────────────────────────────────────


def endpoint_key(data: dict[str, Any]) -> tuple:
    return (
        data.get("method", ""),
        data.get("host", ""),
        data.get("operation_key") or data.get("path_template", ""),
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
}


def endpoint_sort(record: MergeRecord) -> tuple:
    """Risk tier, blocked-before-shadow, most-hit first, insertion order last.

    Risk-first ordering: the map is consumed top-down, so the most dangerous
    endpoints must survive pagination and reach the top of the list. Tiers:
    high < medium < everything else (low/unknown); within a tier, blocked
    (observed in traffic) before shadow; then most-hit first; row id keeps it
    stable.
    """
    data = record.data
    risk_rank = {"high": 0, "medium": 1}.get(data.get("risk"), 2)
    kind_rank = 0 if data.get("kind") == "blocked" else 1
    hits = data.get("hit_count")
    return (risk_rank, kind_rank, -(hits if isinstance(hits, int) else 0), record.row_id)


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
