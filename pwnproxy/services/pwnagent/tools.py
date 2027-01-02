"""The closed registry of tools the specialist agents may call (D6).

Every tool goes through :class:`~pwnproxy.services.pwnagent.api_client.AgentApi`
to the same REST route the MCP server uses, because the scope and token
gates live in the routers. This module never imports ``transport/`` or
``apps/``: the MCP builders in ``apps/mcp`` are a parameter reference only,
re-implemented here as small local builders.

Contracts kept here:

- HTTP errors are never exceptions: a ``4xx``/``5xx`` reply becomes
  ``ToolResult(ok=False, ...)`` carrying the status and the detail (the
  ``409`` scope refusal keeps its ready-to-read ``message``).
- Every payload passes through ``sanitize_value`` before it becomes text,
  whatever the route already redacts: ``GET /flows/{id}`` serves raw request
  headers and bodies, and a task ``config`` can carry a raw request.
- The loop above cuts tool results at 4096 bytes, so these answers fit in
  3800 without ever splitting the JSON: bodies are truncated with a visible
  marker, lists drop whole rows from the tail and say how many are missing
  and with what ``offset`` (or ``page``) to continue.
- Background tools poll until ``wait_s`` and answer inline afterwards; the
  wait is a plain ``await`` chain (no spawned tasks), so cancelling the
  caller leaves nothing behind.
- Scan coverage keeps, per scanner, ``status``, ``findings_count`` (counted
  from the returned findings list), ``requests_failed``,
  ``points_truncated`` and ``error``/``skip_reason`` even when the findings
  list itself has to be trimmed: an omitted or failed scanner is never
  presented as clean.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
from collections.abc import Awaitable, Callable, Mapping
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from pwnproxy.services.hunt.sanitize import sanitize_value
from pwnproxy.services.pwnagent import calc_tools
from pwnproxy.services.pwnagent.anonymous_control import (
    ACCESS_CONTROL_CLASS,
    access_control_class,
    check_anonymous_control,
    gated_method,
)
from pwnproxy.services.pwnagent.api_client import AgentApi, ApiReply
from pwnproxy.services.pwnagent.calc_tools import check_input_size
from pwnproxy.services.pwnagent.response_excerpt import response_excerpt
from pwnproxy.services.pwnagent.tool_contract import (
    AskHumanArgs,
    FinishReviewArgs,
    FinishTaskArgs,
    RequestTarget,
    ToolContext,
    ToolDefinition,
    ToolResult,
)
from pwnproxy.services.repeater.parser import parse_raw_request, resolve_request_url
from pwnproxy.shared.findings.events import PWNAGENT_FINDING_SOURCE
from pwnproxy.shared.send_gate import use_send_gate

logger = logging.getLogger(__name__)

#: Byte budget for one tool answer (the loop re-cuts at 4096).
MAX_CONTENT_BYTES = 3800

#: Task states after which polling stops (TaskStore canonical states).
_TERMINAL_TASK_STATES = frozenset({"completed", "failed", "cancelled"})

_Sleep = Callable[[float], Awaitable[None]]


# ── Rendering: sanitize, fit, never split the JSON ───────────────────────────


def _encode(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, default=str, separators=(",", ":"))


def _size(value: Any) -> int:
    return len(_encode(value).encode("utf-8"))


def _truncate_text(text: str, cap: int) -> str:
    """Cut ``text`` to ``cap`` chars with a visible truncation marker."""
    if len(text) <= cap:
        return text
    return text[:cap] + f"...[truncated {len(text) - cap} chars]"


def _longest_string_path(node: Any, path: tuple[Any, ...] = ()) -> tuple[tuple[Any, ...], str] | None:
    """Return the path and value of the longest string leaf over 40 chars."""
    best: tuple[tuple[Any, ...], str] | None = None
    if isinstance(node, str):
        if len(node) > 40:
            return (path, node)
        return None
    if isinstance(node, dict):
        children = node.values()
        keys = node.keys()
    elif isinstance(node, list):
        children = iter(node)
        keys = range(len(node))
    else:
        return None
    for key, child in zip(keys, children, strict=True):
        found = _longest_string_path(child, (*path, key))
        if found is not None and (best is None or len(found[1]) > len(best[1])):
            best = found
    return best


def _set_path(node: Any, path: tuple[Any, ...], value: str) -> None:
    for key in path[:-1]:
        node = node[key]
    node[path[-1]] = value


def _largest_list(
    node: Any, path: tuple[Any, ...] = ()
) -> tuple[tuple[Any, ...], list[Any]] | None:
    """Return the path and value of the largest list holding more than one item."""
    best: tuple[tuple[Any, ...], list[Any]] | None = None
    if isinstance(node, list):
        if len(node) > 1 and all(
            not (isinstance(item, dict) and "_omitted" in item) for item in node
        ):
            best = (path, node)
        children = enumerate(node)
    elif isinstance(node, dict):
        children = iter(node.items())
    else:
        return None
    for key, child in children:
        found = _largest_list(child, (*path, key))
        if found is not None and (best is None or _size(found[1]) > _size(best[1])):
            best = found
    return best


def _get_path(node: Any, path: tuple[Any, ...]) -> Any:
    for key in path:
        node = node[key]
    return node


def _render(payload: Any) -> str:
    """Sanitize ``payload`` and encode it as JSON fitting ``MAX_CONTENT_BYTES``.

    Long strings are truncated with a visible marker first; if that is not
    enough, whole rows drop from the tail of the largest list and a
    ``{"_omitted": n}`` sentinel marks the cut in that list. The JSON text
    itself is never split.
    """
    data = sanitize_value(payload)
    if _size(data) <= MAX_CONTENT_BYTES:
        return _encode(data)

    for _ in range(200):
        if _size(data) <= MAX_CONTENT_BYTES:
            return _encode(data)
        found = _longest_string_path(data)
        if found is None:
            break
        path, text = found
        keep = max(24, len(text) // 3)
        _set_path(data, path, text[:keep] + f"...[truncated {len(text) - keep} chars]")

    omitted_by_path: dict[tuple[Any, ...], int] = {}
    while _size(data) > MAX_CONTENT_BYTES:
        found = _largest_list(data)
        if found is None:
            break
        path, rows = found
        rows.pop()
        omitted_by_path[path] = omitted_by_path.get(path, 0) + 1
    for path, count in omitted_by_path.items():
        _get_path(data, path).append({"_omitted": count})

    if _size(data) <= MAX_CONTENT_BYTES:
        return _encode(data)
    preview = _encode(data)
    while True:
        fallback = {"truncated": True, "preview": preview[:3000]}
        if _size(fallback) <= MAX_CONTENT_BYTES:
            return _encode(fallback)
        preview = preview[:2000]


def _ok(payload: Any) -> ToolResult:
    return ToolResult(ok=True, content=_render(payload))


def _detail_of(data: Any) -> Any:
    """Extract the readable detail of an error reply (input values dropped)."""
    if isinstance(data, dict) and "detail" in data:
        detail = data["detail"]
        if isinstance(detail, list):
            # FastAPI validation errors echo the offending input; project
            # each entry to loc/msg/type so a planted secret never travels.
            projected = []
            for entry in detail:
                if isinstance(entry, dict):
                    projected.append(
                        {
                            "loc": entry.get("loc"),
                            "msg": entry.get("msg"),
                            "type": entry.get("type"),
                        }
                    )
                else:
                    projected.append(entry)
            return projected
        return detail
    return data


def _error(reply: ApiReply) -> ToolResult:
    return ToolResult(
        ok=False,
        content=_render({"status": reply.status, "detail": _detail_of(reply.data)}),
    )


def _is_error(status: int) -> bool:
    return not 200 <= status < 300


def _trim_rows(
    payload: dict[str, Any],
    rows_key: str,
    *,
    offset: int,
    paginated: bool = True,
) -> dict[str, Any]:
    """Drop whole trailing rows until ``payload`` fits, saying what is missing.

    The returned payload is already sanitized; ``omitted`` counts the dropped
    rows and, for paginated routes, ``next_offset`` says where to continue.
    """
    data = sanitize_value(payload)
    rows = data.get(rows_key)
    if not isinstance(rows, list):
        return data
    omitted = 0
    while len(rows) > 1 and _size(data) > MAX_CONTENT_BYTES:
        rows.pop()
        omitted += 1
        data["omitted"] = omitted
        if paginated:
            data["next_offset"] = offset + len(rows)
    return data


# ── Projections: only the fields the model can act on ────────────────────────


def _pick(row: Mapping[str, Any], keys: tuple[str, ...]) -> dict[str, Any]:
    return {key: row[key] for key in keys if key in row}


def _error_text(message: str) -> ToolResult:
    """A refusal that carries an actionable message for the model."""
    return ToolResult(ok=False, content=_render({"error": message}))


def _needs_anonymous_control(args: AddFindingArgs) -> bool:
    """Whether *args* is a confirmed access-control finding the gate applies to.

    Mirrors :func:`anonymous_control.check_anonymous_control`'s own predicate
    so the gate only reads tasks when it will actually enforce the rule.
    """
    if str(args.confidence).lower() != "confirmed":
        return False
    if not gated_method(args.method):
        return False
    return access_control_class(args.technique, args.scanner) == ACCESS_CONTROL_CLASS


async def _read_task(_call: Any, task_id: str | None) -> dict[str, Any] | None:
    """Read one replay task server-side; ``None`` when the id is missing/unknown."""
    if not isinstance(task_id, str) or not task_id.strip():
        return None
    reply = await _call("GET", f"/api/v1/tasks/{task_id.strip()}")
    if _is_error(reply.status):
        return None
    return reply.data if isinstance(reply.data, dict) else None


def _scalar_fields(row: Mapping[str, Any]) -> dict[str, Any]:
    """Keep scalar and list-of-scalar fields (ids, hosts, counts, flags)."""
    out: dict[str, Any] = {}
    for key, value in row.items():
        if isinstance(value, (str, int, float, bool)) or value is None or isinstance(value, list) and all(
            isinstance(item, (str, int, float, bool)) or item is None for item in value
        ):
            out[key] = value
    return out


def _compact_flow(flow: Mapping[str, Any]) -> dict[str, Any]:
    """One line per flow: enough to find it, never its bodies (MCP shape)."""
    content_type = None
    headers = flow.get("response_headers")
    if isinstance(headers, dict):
        for name, value in headers.items():
            if isinstance(name, str) and name.lower() == "content-type":
                content_type = value
                break
    body = flow.get("response_body")
    return {
        "id": flow.get("id"),
        "method": flow.get("method"),
        "url": flow.get("url"),
        "status_code": flow.get("status_code"),
        "content_type": content_type,
        "response_length": len(body) if isinstance(body, (str, bytes)) else None,
        "timestamp": flow.get("timestamp"),
        # Session identity (31-dic-2026): a label decoded from the flow's
        # request headers (never a credential), so a model can tell which flows
        # belong to the same user. The server computes it; opaque -> None.
        "session_identity": flow.get("session_identity"),
    }


_ENDPOINT_KEYS = (
    "kind",
    "method",
    "host",
    "path_template",
    "operation_key",
    "source_asset",
    "risk",
    "body_keys",
    "query_keys",
    "required_gates",
    "sink_tags",
    "observed_statuses",
    "hit_count",
    "slice_snippet",
    "semantic_notes",
    "category",
    "evidence",
    "in_js",
    "access_varies",
    "host_source",
    "candidate_hosts",
    "tested",
    "node",
    "discard",
)

_FINDING_KEYS = (
    "id",
    "scanner",
    "url",
    "method",
    "param_name",
    "param_location",
    "technique",
    "severity",
    "confidence",
    "payload",
    "evidence",
    "timestamp",
    "last_seen",
    "occurrences",
    "triage_score",
    "triage_verdict",
    "triage_reason",
    "duplicate",
)


def _project_finding_row(row: Mapping[str, Any], *, text_cap: int = 240) -> dict[str, Any]:
    out = _pick(row, _FINDING_KEYS)
    for key in ("payload", "evidence"):
        value = out.get(key)
        if isinstance(value, str):
            out[key] = _truncate_text(value, text_cap)
    # F3: publish the response status and a bounded body excerpt so a
    # validator can see the proving response (e.g. a 500 with the database
    # error) without receiving headers, cookies or the request. Only added
    # when the row carries a usable ``response_data`` so a row without one
    # keeps its exact shape.
    response = response_excerpt(row.get("response_data"), row.get("evidence"))
    if response is not None:
        out["response"] = response
    return out


#: Lesson keys the model sees (D7). The ``uses`` list and the author stay
#: server-side: the model gets what it needs to recognize a lesson, not the
#: history of who read it.
_LESSON_KEYS: tuple[str, ...] = ("id", "kind", "text", "tags", "host", "status", "use_count")


def _project_lesson(row: Any) -> dict[str, Any]:
    """Project one lesson row for the model (bounded text, fixed keys)."""
    if not isinstance(row, Mapping):
        return {}
    out = _pick(row, _LESSON_KEYS)
    text_value = out.get("text")
    if isinstance(text_value, str):
        out["text"] = _truncate_text(text_value, 1000)
    return out


def _project_coverage(
    coverage: Any, findings_counts: Mapping[str, int]
) -> dict[str, Any]:
    """Per-scanner coverage with the fields that prove (or deny) cleanliness."""
    if not isinstance(coverage, dict):
        return {}
    out: dict[str, Any] = {}
    seen: set[str] = set()
    for name, report in coverage.items():
        seen.add(str(name))
        if isinstance(report, dict):
            entry = _pick(
                report,
                (
                    "status",
                    "requests_sent",
                    "requests_failed",
                    "points_total",
                    "points_truncated",
                    "capped",
                    "skip_reason",
                    "error",
                ),
            )
        else:
            entry = {}
        entry["findings_count"] = findings_counts.get(str(name), 0)
        out[str(name)] = entry
    for name, count in findings_counts.items():
        if name not in seen:
            out[name] = {"status": "unknown", "findings_count": count}
    return out


def _project_scan(data: Mapping[str, Any], scan_id: Any = None) -> dict[str, Any]:
    findings = data.get("findings")
    findings_list = findings if isinstance(findings, list) else []
    counts: dict[str, int] = {}
    for item in findings_list:
        if isinstance(item, dict):
            scanner = item.get("scanner")
            if isinstance(scanner, str):
                counts[scanner] = counts.get(scanner, 0) + 1
    return {
        "scan_id": scan_id if scan_id is not None else data.get("scan_id"),
        "status": data.get("status"),
        "url": data.get("url"),
        "findings_count": data.get("findings_count"),
        "findings": [
            _project_finding_row(item, text_cap=160)
            for item in findings_list
            if isinstance(item, dict)
        ],
        "coverage": _project_coverage(data.get("coverage"), counts),
        "error": data.get("error"),
    }


_TASK_CONFIG_KEYS = (
    "url",
    "scanners",
    "detection_depth",
    "evasion_level",
    "method",
    "source",
    "flow_id",
    "method_sent",
    "url_sent",
    "session_flow_id",
    "fetch_static_assets",
    "use_llm",
    "max_llm_slices",
    "max_static_requests",
)

#: Keys a ``repeater`` task's result carries for the model (F9): the status
#: and the bounded body of the request that was actually sent, never the
#: headers (a response can carry ``Set-Cookie``). Session identity labels
#: (31-dic-2026) ride along so a cross-user test sent with the owner's own
#: session is visible from ``get_task`` too (labels only, never a credential).
_REPEATER_RESULT_KEYS = (
    "status_code",
    "body",
    "body_truncated",
    "duration_ms",
    "error",
    "template_identity",
    "used_identity",
    "same_identity",
    "session_sent",
    "target_changed",
    "body_sha256",
    "request_sha256",
)

#: Body kept from a repeater task result (characters), same cap ``replay_flow``
#: applies before ``_render`` cuts the whole answer to ``MAX_CONTENT_BYTES``.
_REPEATER_BODY_MAX_CHARS = 1200


def _project_repeater_result(result: Mapping[str, Any]) -> dict[str, Any]:
    """Bounded, sanitized view of a replay's sent request and answer (F9)."""
    out: dict[str, Any] = {}
    for key in _REPEATER_RESULT_KEYS:
        if key in result:
            out[key] = result[key]
    body = out.get("body")
    if isinstance(body, str):
        out["body"] = _truncate_text(body, _REPEATER_BODY_MAX_CHARS)
    return out


def _project_task(data: Mapping[str, Any]) -> dict[str, Any]:
    out = _pick(
        data,
        ("id", "type", "status", "progress", "total", "error", "created_at", "completed_at"),
    )
    config = data.get("config")
    if isinstance(config, dict):
        out["config"] = _pick(config, _TASK_CONFIG_KEYS)
    result = data.get("result")
    if isinstance(result, dict) and ("findings" in result or "coverage" in result):
        out["result"] = _project_scan(result)
    elif isinstance(result, dict) and data.get("type") == "repeater":
        out["result"] = _project_repeater_result(result)
    elif result is not None:
        out["result"] = result
    return out


_DISCARD_ITEM_KEYS = (
    "id",
    "host",
    "path_prefix",
    "node",
    "reason",
    "reason_label",
    "detail",
    "status",
    "created_by",
    "created_at",
    "decided_by",
    "decided_at",
    "rows_at_decision",
    "endpoint_count",
    "shared_count",
    "risk_counts",
    "new_since_count",
    "can_confirm",
    "can_reject",
    "can_revoke",
)


def _project_discard_item(item: Any) -> Any:
    if isinstance(item, dict):
        return _pick(item, _DISCARD_ITEM_KEYS)
    return item


def _project_proposal(data: Any) -> Any:
    """The board task a proposal created, projected to what the model needs.

    A lead becomes a ``proposed`` task on the shared board; the specialist
    gets its id/status/depth/role/host back (never the whole row) and the
    board shows the full item through its own routes.
    """
    if not isinstance(data, dict):
        return data
    out: dict[str, Any] = {}
    for key in ("id", "run_id", "title", "role", "status", "depth", "host"):
        if key in data:
            out[key] = data[key]
    return out


def _project_candidate(data: Any) -> Any:
    if not isinstance(data, dict):
        return data
    out = _scalar_fields(data)
    for key in ("write_endpoint", "read_endpoint"):
        value = data.get(key)
        if isinstance(value, dict):
            out[key] = _pick(value, ("method", "host", "route_template"))
    return out


def _compare_projection(data: Mapping[str, Any]) -> dict[str, Any]:
    """The fields ``compare_flows`` needs from one flow (redacted).

    Headers and both bodies pass through :func:`sanitize_value` first:
    credentials redacted before any diff or echo (spec: "con las credenciales
    redactadas").
    """
    redacted = sanitize_value(data)
    return {
        "id": redacted.get("id"),
        "method": redacted.get("method"),
        "url": redacted.get("url"),
        "status_code": redacted.get("status_code"),
        "duration_ms": redacted.get("duration_ms"),
        "response_headers": redacted.get("response_headers")
        if isinstance(redacted.get("response_headers"), dict)
        else {},
        "response_body": redacted.get("response_body"),
        "response_body_truncated": redacted.get("response_body_truncated"),
    }


# ── Argument models (one per tool, closed) ───────────────────────────────────


class _Args(BaseModel):
    model_config = ConfigDict(extra="forbid")


class SearchFlowsArgs(_Args):
    host: str | None = Field(default=None, max_length=253, description="Hostname substring.")
    path_contains: str | None = Field(default=None, max_length=512, description="Path/query substring.")
    method: str | None = Field(default=None, max_length=16, description="Exact method, e.g. POST.")
    status_code: int | None = Field(default=None, ge=100, le=599, description="Exact status code.")
    limit: int = Field(default=25, ge=1, le=200, description="Max flows to return.")
    offset: int = Field(default=0, ge=0, description="Flows to skip.")


class GetFlowArgs(_Args):
    flow_id: int = Field(ge=1, description="Captured flow id.")


class GetAppMapArgs(_Args):
    section: Literal["all", "summary", "endpoints", "ghost_fields", "chunks", "websockets", "boundaries"] = Field(
        default="all", description="Map section to read."
    )
    risk: Literal["high", "medium", "low"] | None = Field(default=None, description="Risk filter.")
    kind: str | None = Field(default=None, max_length=32, description="Endpoint kind filter.")
    host: str | None = Field(default=None, max_length=253, description="Host filter.")
    category: str | None = Field(default=None, max_length=64, description="Endpoint category filter.")
    include_hidden: bool = Field(default=False, description="Include hidden categories.")
    include_discarded: bool = Field(default=False, description="Include discarded rows.")
    limit: int = Field(default=100, ge=1, le=1000, description="Max rows per section.")
    offset: int = Field(default=0, ge=0, description="Rows to skip.")
    run_id: str | None = Field(default=None, max_length=128, description="Explicit run id.")
    tested: bool | None = Field(default=None, description="Only tested (true) or untested (false) rows.")


class GetAppTreeArgs(_Args):
    node: str | None = Field(default=None, max_length=4096, description="Opaque node id; absent = root.")
    category: str | None = Field(default=None, max_length=64, description="Category filter.")
    include_hidden: bool = Field(default=False, description="Include hidden categories.")
    include_discarded: bool = Field(default=False, description="Include discarded rows.")
    risk: Literal["high", "medium", "low"] | None = Field(default=None, description="Risk filter.")
    kind: str | None = Field(default=None, max_length=32, description="Endpoint kind filter.")
    host: str | None = Field(default=None, max_length=253, description="Host filter.")
    limit: int = Field(default=100, ge=1, le=1000, description="Max children to return.")
    offset: int = Field(default=0, ge=0, description="Children to skip.")
    run_id: str | None = Field(default=None, max_length=128, description="Explicit run id.")
    full: bool = Field(default=False, description="Expose full endpoint rows.")
    tested: bool | None = Field(default=None, description="Only tested (true) or untested (false) rows.")


class ListFindingsArgs(_Args):
    scanner: str | None = Field(default=None, max_length=128, description="Only this scanner's findings.")
    page: int = Field(default=1, ge=1, description="Page number.")
    per_page: int = Field(default=20, ge=1, le=500, description="Findings per page.")
    severity: str | None = Field(default=None, max_length=128, description="Comma-separated severities.")
    verdict: Literal["true_positive", "false_positive", "uncertain"] | None = Field(
        default=None, description="Triage verdict filter."
    )


class GetScanResultsArgs(_Args):
    scan_id: str = Field(min_length=1, max_length=128, description="Scan id from trigger_scan.")


class GetScopeArgs(_Args):
    """No arguments: the scope is the active session's own."""


class RequestCanaryArgs(_Args):
    """Arguments of ``request_canary``: which channel, and how long it lives.

    The ``scan_id`` is never an argument: the tool builds it from the run and
    task the loop knows, so the model cannot pick another caller's id.
    """

    channel: Literal["http", "dns"] = Field(
        default="dns",
        description="dns yields '<token>.<dns domain>' (valid as a Host header); http yields a callback URL.",
    )
    ttl_s: int | None = Field(
        default=None, ge=1, description="Requested lifetime in seconds (clamped server-side to 10..600)."
    )


class GetTaskArgs(_Args):
    task_id: str = Field(min_length=1, max_length=128, description="Task id to read.")


class PluginCollectionListArgs(_Args):
    name: str = Field(min_length=1, max_length=128, description="Plugin name.")
    collection: str = Field(min_length=1, max_length=128, description="Collection name.")


class ListDiscardsArgs(_Args):
    status: Literal["proposed", "active", "rejected", "revoked"] | None = Field(
        default=None, description="Only this discard status."
    )
    limit: int = Field(default=50, ge=1, le=1000, description="Max discards to return.")
    offset: int = Field(default=0, ge=0, description="Discards to skip.")


_DISCARD_REASONS = (
    "third_party_service",
    "static_content",
    "telemetry",
    "framework_internal",
    "dead_route",
    "already_tested",
    "out_of_program",
    "other",
)


class ProposeDiscardArgs(_Args):
    node: str = Field(min_length=1, max_length=4096, description="Opaque tree node id (deepest that fits).")
    reason: Literal[
        "third_party_service",
        "static_content",
        "telemetry",
        "framework_internal",
        "dead_route",
        "already_tested",
        "out_of_program",
        "other",
    ] = Field(description="Discard reason; 'other' requires detail.")
    detail: str | None = Field(default=None, max_length=4096, description="Why this branch adds no value.")


class EndpointRefArgs(_Args):
    method: str = Field(min_length=1, max_length=16, description="HTTP method.")
    host: str = Field(min_length=1, max_length=253, description="Endpoint host.")
    route_template: str = Field(min_length=1, max_length=512, description="Route template.")


class ProposeChainCandidateArgs(_Args):
    shared_key: str = Field(min_length=1, max_length=512, description="Shared identifier key name.")
    write_endpoint: EndpointRefArgs = Field(description="Endpoint that writes the shared key.")
    read_endpoint: EndpointRefArgs = Field(description="Endpoint that reads the shared key.")
    hypothesis: str = Field(min_length=1, max_length=4096, description="How the chain connects.")
    evidence_flow_ids: list[int] = Field(
        default_factory=list, max_length=50, description="Supporting flow ids."
    )


class UpdateChainCandidateArgs(_Args):
    candidate_id: int = Field(ge=1, description="Candidate id.")
    status: Literal["proposed", "testing", "rejected"] = Field(
        description=(
            "New status. Confirming a candidate is not a specialist action: it "
            "belongs to the orchestrator with an upheld review or to a person."
        )
    )


class TriageCandidateArgs(_Args):
    """D18: annotation only — never changes the candidate's status."""

    candidate_id: int = Field(ge=1, description="Candidate id to triage.")
    verdict: Literal["will_pay", "gray_area", "likely_na"] = Field(description="Triage verdict.")
    note: str | None = Field(default=None, max_length=4096, description="Triage reasoning, free text.")


class ProposeTaskArgs(_Args):
    """Arguments of ``propose_task`` (Lot 2b, task 2b.1).

    A specialist leaves a lead for another role on the shared board: a
    ``proposed`` task the orchestrator later dispatches, discards with a
    reason or asks about. The origin task/run/depth are NOT arguments -- the
    server takes them from the running loop's own task id (``ToolContext``).
    """

    suggested_role: str = Field(
        min_length=1,
        max_length=128,
        description="Role key that should take the lead (e.g. api-audit, web-vulns).",
    )
    title: str = Field(min_length=1, max_length=300, description="Short title of the proposed task.")
    reason: str = Field(
        min_length=1,
        max_length=500,
        description="Why this lead deserves a task: what you observed.",
    )
    question: str | None = Field(
        default=None,
        max_length=2048,
        description="The question the next specialist should answer.",
    )
    evidence_flow_ids: list[int] = Field(
        default_factory=list,
        max_length=20,
        description=(
            "Ids of captured flows (this session) that support the lead. They must exist "
            "in this session; a missing id refuses the proposal."
        ),
    )
    host: str | None = Field(
        default=None,
        max_length=1024,
        description="Host the suggested task targets, when it has one (out-of-scope is refused at dispatch).",
    )


class AddFindingArgs(_Args):
    """Arguments of ``add_finding``: one finding, with its evidence.

    ``scanner`` is optional and only names the class of the finding as the
    model knows it: the row is always stored with ``scanner="pwnagent"`` (a
    specialist is not a plugin of the catalog) and the model's own name travels
    in ``extra["reported_scanner"]``. The class used for the anonymous-control
    gate is decided from the **original** ``scanner`` and ``technique``, so a
    model that named itself an access-control scanner keeps the gate.

    ``request_data``/``response_data`` are free-form JSON objects and neither
    needs a ``flow_id`` nor a ``FlowRecord`` row: paste the payload
    ``replay_flow`` (or ``repeater_send``) already answered in this same turn
    as ``response_data``. ``replay_flow`` answers ``task_id``, ``status_code``,
    ``headers``, ``body``, ``body_truncated``, ``elapsed_ms``, ``url_sent`` and
    ``method_sent``; ``repeater_send`` answers ``task_id``, ``status_code``,
    ``headers``, ``body_preview``, ``timing_ms`` and ``dry_run`` (``headers``
    only when the server sent one). ``replay_flow`` never stores a new
    ``FlowRecord`` — even with ``save_tab``, which only adds a Repeater tab for
    a person to look at — so do not go looking for a citable flow id for a
    request you sent yourself.
    """

    scanner: str | None = Field(
        default=None,
        max_length=255,
        description=(
            "Optional. Scanner name the model knows the finding by (what the class means "
            "to you); stored as extra.reported_scanner. Do not choose a plugin for the "
            "catalog: the class of the finding goes in technique."
        ),
    )
    url: str = Field(min_length=1, max_length=8192, description="Finding URL.")
    method: str = Field(min_length=1, max_length=10, description="HTTP method.")
    param_name: str = Field(min_length=1, max_length=255, description="Parameter name.")
    param_location: str = Field(min_length=1, max_length=50, description="query, body, header…")
    technique: str = Field(max_length=512, description="Detection technique.")
    severity: Literal["low", "medium", "high", "critical"] = Field(description="Severity.")
    confidence: Literal["tentative", "inferred", "confirmed"] = Field(description="Confidence.")
    payload: str = Field(max_length=65536, description="Payload sent.")
    evidence: str = Field(max_length=65536, description="Observed evidence.")
    timestamp: str | None = Field(default=None, max_length=64, description="ISO timestamp.")
    extra: dict[str, Any] = Field(default_factory=dict, description="Extra JSON fields.")
    #: Anonymous control (31-dic-2026): replay task ids of the same request
    #: sent with the session (access) and with ``without_session=true``
    #: (anonymous). Required for a confirmed access-control finding on GET/HEAD;
    #: the server reads both tasks itself.
    access_task_id: str | None = Field(default=None, max_length=128, description="replay_flow task id of the access answer.")
    anonymous_task_id: str | None = Field(default=None, max_length=128, description="replay_flow task id of the anonymous control.")
    request_data: dict[str, Any] | None = Field(
        default=None,
        description=(
            "Triggering request JSON (free-form). Paste what replay_flow or repeater_send "
            "answered for the request you sent (url_sent/method_sent, status_code, headers, "
            "body); no flow_id is needed and no FlowRecord row has to exist."
        ),
    )
    response_data: dict[str, Any] | None = Field(
        default=None,
        description=(
            "Bounded response JSON (free-form). Paste the payload replay_flow or repeater_send "
            "already answered in this turn (e.g. {status_code, headers, body, url_sent, "
            "method_sent}); no flow_id is needed and no FlowRecord row has to exist."
        ),
    )


class SetFindingCvssArgs(_Args):
    """D18: the score is stored as assessed; severity is derived server-side."""

    finding_id: int = Field(ge=1, description="Stored finding id.")
    cvss_vector: str = Field(
        min_length=1,
        max_length=512,
        pattern=r"^CVSS:3\.[01]/",
        description="CVSS v3 vector string, e.g. CVSS:3.1/AV:N/AC:L/...",
    )
    cvss_score: float = Field(ge=0.0, le=10.0, description="CVSS base score, 0.0 to 10.0.")


class TriggerScanArgs(_Args):
    url: str = Field(min_length=1, max_length=8192, description="Target URL to scan.")
    scanners: str = Field(default="", max_length=512, description="Comma-separated scanners; empty = all enabled.")
    detection_depth: Literal["fast", "standard", "deep", "hunt"] = Field(default="fast", description="Depth.")
    evasion_level: Literal["none", "light", "aggressive"] = Field(default="none", description="Evasion level.")
    method: str = Field(default="GET", max_length=10, description="Request method.")
    body: str = Field(default="", max_length=65536, description="Request body.")
    content_type: str = Field(default="", max_length=256, description="Body content type.")
    cookies: str = Field(default="", max_length=8192, description="Cookie header value.")
    headers: dict[str, str] | None = Field(default=None, description="Extra headers as JSON object.")


class ReplayFlowArgs(_Args):
    """Arguments of ``replay_flow``: re-send a captured flow with mutations.

    Q/F9: ``flow_id`` is the **template** (its URL, method, body and headers
    are the starting point), NOT the request that was sent. Every replay is
    its own ``task_id``: cite it with ``get_task`` (``method_sent``,
    ``url_sent``, ``flow_id``, ``session_flow_id``, ``status_code`` and the
    bounded body) instead of pointing at the template flow.

    F10: ``session_flow_id`` sends the template's request with the session
    headers (``Cookie``/``Authorization``) of that other flow, same origin
    only; without it the template's own session is used. Its values never
    appear in the answer.

    Session identity (31-dic-2026): choose ``session_flow_id`` by the
    ``session_identity`` field of ``search_flows``/``get_flow``. A login flow
    is not a session -- its token is in the response body, not in the request
    headers -- and choosing one for a template that sends ``Authorization`` is
    refused with ``422`` (a later flow of that user is named when one exists).
    The answer carries ``template_identity``, ``used_identity`` and
    ``same_identity`` (labels only): a replay of an unchanged template whose
    ``same_identity`` is ``true`` sent the owner's own session to the owner's
    own resource, so it proves nothing about another user's access. A replay
    whose URL, path, query or body changed reports ``target_changed: true``
    and ``same_identity: null`` (the owner of the new target is unknown): a
    changed path with the owner's own session is a valid cross-user test. A
    ``401`` on the user's own resource means the session was not usable, not
    that access was denied.
    """

    flow_id: int = Field(ge=1, description="Template flow to re-send (its URL/method/body).")
    method: str | None = Field(default=None, max_length=10, description="Override method.")
    url: str | None = Field(default=None, max_length=8192, description="Override absolute URL.")
    path: str | None = Field(default=None, max_length=4096, description="Override path (not with url).")
    header_overrides: dict[str, str | None] | None = Field(
        default=None, description="Headers to set; null removes one."
    )
    json_patch: dict[str, Any] | None = Field(default=None, description="JSON body patch (dotted keys nest).")
    body: str | None = Field(default=None, max_length=65536, description="Literal body replacement.")
    save_tab: bool = Field(default=False, description="Save the sent request as a Repeater tab.")
    tab_name: str | None = Field(default=None, max_length=256, description="Tab name when saving.")
    session_flow_id: int | None = Field(
        default=None,
        ge=1,
        description=(
            "Send flow_id's request with the session (Cookie/Authorization) of this "
            "other flow of the same origin, chosen by its `session_identity`. A login "
            "flow is not a session (422); pick a later flow of that user."
        ),
    )
    keep_content_length: bool = Field(default=False, description="Send the captured Content-Length as written.")
    without_session: bool = Field(
        default=False,
        description=(
            "Anonymous control: send the template with no session (Authorization, "
            "Proxy-Authorization and Cookie removed). Mutually exclusive with "
            "session_flow_id and with a header_overrides entry for those headers (422). "
            "The answer has session_sent=false, used_identity=null, same_identity=null, "
            "plus body_sha256 (canonical full body) and request_sha256 (method+URL+body)."
        ),
    )


class RepeaterSendArgs(_Args):
    raw_request: str = Field(min_length=1, max_length=65536, description="Raw HTTP request text.")
    keep_content_length: bool = Field(default=False, description="Send declared Content-Length as written.")


class RunCartographerArgs(_Args):
    fetch_static_assets: bool = Field(default=False, description="Fetch static assets over the network.")
    use_llm: bool = Field(default=False, description="Use the LLM to slice bundles.")
    max_llm_slices: int = Field(default=40, ge=1, le=200, description="Max LLM slices.")
    max_static_requests: int = Field(default=35, ge=1, le=100, description="Max static fetches.")


class ProposeLessonArgs(_Args):
    """Arguments of ``propose_lesson``: the lesson a specialist wants to keep.

    The authorship (role, run, task) comes from the loop's own context and the
    session is the server's active one -- neither is a model field. The
    lesson is born ``proposed``.
    """

    kind: Literal["technique", "false_positive", "target_fact", "preference"] = Field(
        description="Lesson kind: technique, false_positive, target_fact or preference."
    )
    text: str = Field(min_length=1, max_length=1000, description="The lesson, up to 1000 characters.")
    tags: list[str] = Field(default_factory=list, max_length=20, description="Short labels.")
    host: str | None = Field(
        default=None, max_length=253, description="Host the fact is about (target_fact only)."
    )


class RecallLessonsArgs(_Args):
    """Arguments of ``recall_lessons``: a text query over active lessons."""

    query: str = Field(min_length=1, max_length=512, description="What to search for.")
    limit: int = Field(default=10, ge=1, le=10, description="Max lessons to return (at most 10).")


class SaveReportArgs(_Args):
    """Arguments of ``save_report`` (D13): the Markdown report a specialist saves.

    Authorship (run, task, agent) is the loop's own context, never a model
    field. ``replaces_report_id`` regenerates an existing report as the next
    version of the same series and only works for a report of this same run.
    """

    title: str = Field(min_length=1, max_length=512, description="Short report title.")
    markdown: str = Field(
        min_length=1,
        max_length=65536,
        description="Full report body in Markdown (at most 65536 UTF-8 bytes).",
    )
    finding_ids: list[int] = Field(
        default_factory=list,
        max_length=500,
        description="Ids of the findings the report cites (each must exist).",
    )
    replaces_report_id: int | None = Field(
        default=None,
        ge=1,
        description="Id of an earlier report of this run to replace with a new version.",
    )


class PluginActionArgs(_Args):
    name: str = Field(min_length=1, max_length=128, description="Plugin name.")
    action: str = Field(min_length=1, max_length=128, description="Action name.")
    parameters: dict[str, Any] = Field(default_factory=dict, description="Action parameters object.")


class TransformDataArgs(_Args):
    """Arguments of ``transform_data`` (D14): one closed transform, no regex.

    The input text is capped at 64 KB (``CALC_MAX_INPUT_BYTES``); the handler
    refuses anything larger with a clear error. ``path`` is a simple JSON
    path (``a.b[0].c``) for ``json_extract`` only; no expressions.
    """

    operation: Literal[
        "base64_decode",
        "base64_encode",
        "url_decode",
        "url_encode",
        "hex_decode",
        "hex_encode",
        "hash",
        "jwt_decode",
        "json_extract",
    ] = Field(description="Closed transform to run.")
    value: str = Field(default="", max_length=65536, description="Input text (64 KB max).")
    path: str = Field(default="", max_length=512, description="JSON path for json_extract.")
    algorithm: str = Field(default="sha256", max_length=16, description="Hash algorithm: md5, sha1, sha256, sha512.")


class CompareFlowsArgs(_Args):
    """Arguments of ``compare_flows`` (D14): two flows of the active session."""

    left_flow_id: int = Field(ge=1, description="First flow id (active session).")
    right_flow_id: int = Field(ge=1, description="Second flow id (active session).")


# ── Targets a request call reaches (Capa 1, design D0) ───────────────────────


def _host_header_values(headers: Mapping[str, Any] | None) -> tuple[str, ...]:
    """Every ``Host`` value of *headers*, whatever its casing.

    JSON keys are arbitrary strings: ``host``, ``Host`` and ``HOST`` are three
    distinct keys, and each one is a value the request could carry. All of
    them are judged (insertion order); empty or whitespace-only values name no
    host and are kept out.
    """
    if not headers:
        return ()
    return tuple(
        value
        for key, value in headers.items()
        if isinstance(key, str)
        and key.lower() == "host"
        and isinstance(value, str)
        and value.strip()
    )


def trigger_scan_targets(model: BaseModel) -> tuple[RequestTarget, ...]:
    """Targets of ``trigger_scan``: the URL plus every ``Host`` of ``headers``."""
    args = TriggerScanArgs.model_validate(model)
    return (
        RequestTarget(url=args.url, host_header=None),
        *(RequestTarget(url=args.url, host_header=value) for value in _host_header_values(args.headers)),
    )


def replay_flow_targets(model: BaseModel) -> tuple[RequestTarget, ...]:
    """Targets of ``replay_flow``: only when ``url`` is given.

    Without ``url`` the call replays a stored flow whose destination only the
    server knows, so the tuple is empty and ``server_judged`` explains it.
    """
    args = ReplayFlowArgs.model_validate(model)
    if not args.url:
        return ()
    return (
        RequestTarget(url=args.url, host_header=None),
        *(RequestTarget(url=args.url, host_header=value) for value in _host_header_values(args.header_overrides)),
    )


def repeater_send_targets(model: BaseModel) -> tuple[RequestTarget, ...]:
    """Targets of ``repeater_send``: the URL the raw request resolves to and its ``Host``.

    Reuses the Repeater's own parser and resolver (``services/repeater/parser``)
    so the loop judges the very URL the REST gate and the HTTP client derive.
    An unparseable request is a contract error of this extractor: the loop
    fails closed and refuses the call.
    """
    args = RepeaterSendArgs.model_validate(model)
    parsed = parse_raw_request(args.raw_request)
    url = resolve_request_url(parsed)
    # Standard mode sends the header value as written: with an absolute-form
    # target the URL names one host while a ``Host`` header can name another,
    # so every ``Host`` header of the parsed request is a target of its own
    # (httpx sends both ``Host`` and ``host`` when both are present).
    host_values = _host_header_values(parsed.get("headers"))
    return (
        RequestTarget(url=url, host_header=None),
        *(RequestTarget(url=url, host_header=value) for value in host_values),
    )


# ── Polling shared by the background tools ───────────────────────────────────


async def _poll_status(
    fetch: Callable[[], Awaitable[ApiReply]],
    *,
    sleep: _Sleep,
    wait_s: float,
    poll_s: float,
) -> tuple[str, ApiReply | None]:
    """Poll ``fetch`` until a terminal status, an error, or ``wait_s`` runs out.

    Returns ``(kind, last)`` with kind ``"done"``, ``"timeout"`` or
    ``"error"``. The wait is a plain ``await`` chain: cancelling the caller
    propagates out of ``sleep`` and leaves no task behind.
    """
    elapsed = 0.0
    last: ApiReply | None = None
    while elapsed < wait_s:
        await sleep(poll_s)
        elapsed += poll_s
        last = await fetch()
        if _is_error(last.status):
            return ("error", last)
        data = last.data if isinstance(last.data, dict) else {}
        status = str(data.get("status") or "").lower()
        if status in _TERMINAL_TASK_STATES:
            return ("done", last)
    return ("timeout", last)


def _timeout_result(payload: dict[str, Any], *, wait_s: float) -> ToolResult:
    payload["timed_out_after_s"] = wait_s
    return _ok(payload)


# ── The registry ─────────────────────────────────────────────────────────────


def build_tool_registry(
    api: AgentApi,
    *,
    wait_s: float = 90.0,
    poll_s: float = 1.0,
    sleep: _Sleep = asyncio.sleep,
    external: Any = None,
    mcp: Any = None,
    scope_provider: Callable[[], Any] | None = None,
    search_fn: Any = None,
    search_transport: Any = None,
    host_budget: Any = None,
    self_cleanup: Any = None,
) -> dict[str, ToolDefinition]:
    """Build the specialist tool registry over ``api``.

    Args:
        api: The API client every tool calls (routes under ``/api/v1``).
        wait_s: How long background tools poll before answering inline.
        poll_s: Interval between polls.
        sleep: Injectable sleep (tests pass a fake clock).
        external: The parsed ``[pwnagent]`` external config (``ExternalConfig``,
            D12/D13); ``None`` leaves the registry with only the closed tools.
        mcp: The MCP manager (already refreshed); ``None`` when no server.
        scope_provider: Live scope provider used by the external tools'
            refusal scan; required for the external tools to be added.
        search_fn: Injectable web-search call (tests).
        search_transport: Injectable HTTP transport for the search adapter.
        host_budget: The run's per-host request budget
            (:class:`~pwnproxy.services.pwnagent.host_budget.HostBudget`);
            ``None`` leaves ``replay_flow`` and ``repeater_send`` counting
            nothing, exactly as before.
        self_cleanup: The run's created-resource memory
            (:class:`~pwnproxy.services.pwnagent.self_cleanup.SelfCleanup`);
            ``None`` leaves ``replay_flow`` and ``repeater_send`` recording
            no creation, so every ``DELETE`` keeps asking for approval.

    Returns:
        ``{name: ToolDefinition}`` with the 19 local and 5 request tools of
        D6/D18/0.3a (including ``transform_data`` and ``compare_flows``,
        D14) plus, when configured, the ``external`` tools (``web_search``,
        D13, and the accepted ``mcp.<server>.<tool>``, D12), in the D6
        order after the closed ones. ``ask_human``/``finish_task`` carry no
        handler: the loop owns those two signals.
    """

    async def _call(
        method: str,
        path: str,
        *,
        params: Mapping[str, Any] | None = None,
        json_body: Any = None,
    ) -> ApiReply:
        return await api.call(method, path, params=params, json=json_body)

    # Design D8: the policy fold reads the stored template flow of a
    # ``replay_flow`` call through the SAME route ``get_flow`` uses
    # (``GET /api/v1/flows/{id}``) before judging its method/URL. It is set on
    # the definition (not a module global), so a registry built with a
    # names-only API never replaces the real one. It is also how a
    # ``replay_flow`` without ``url``/``path`` learns the host it reaches,
    # for the per-host request budget.
    async def _read_flow_for_policy(flow_id: Any) -> Any:
        reply = await _call("GET", f"/api/v1/flows/{flow_id}")
        if _is_error(reply.status):
            return None
        return reply.data if isinstance(reply.data, dict) else None

    def _budget_enabled() -> bool:
        return host_budget is not None

    def _budget_scope(ctx: ToolContext) -> Any:
        """Context manager installing this run's send gate when the budget is on.

        The background tools (a scan, a cartographer run, a plugin action)
        send from inside the API process, so the tool cannot reserve their
        requests one by one. Wrapping ONLY the call that launches the work
        puts the run's gate on the context: the API's ``asyncio.create_task``
        copies it, so every send the job makes to the target -- redirect hops
        included -- is counted and capped. The polling GETs stay outside (they
        reach our own API, never the target), and with no budget configured
        the block is a no-op.
        """
        if not _budget_enabled():
            return contextlib.nullcontext()
        return use_send_gate(host_budget.gate(ctx.run_id))

    async def _record_created(
        ctx: ToolContext,
        *,
        tool: str,
        method: Any,
        url: Any,
        status_code: Any,
        headers: Any,
        body: Any,
    ) -> None:
        """Remember what a run created with a POST (self-cleanup), best effort.

        A failure here is logged and swallowed by ``record``: the response is
        the answer the caller worked for and is never replaced by it.
        """
        if self_cleanup is None or not isinstance(method, str) or not isinstance(url, str):
            return
        try:
            await self_cleanup.record(
                run_id=ctx.run_id,
                task_id=ctx.task_id,
                tool=tool,
                method=method,
                url=url,
                status=status_code,
                headers=headers,
                body=body,
            )
        except Exception:
            logger.warning(
                "self-cleanup record failed for run %s tool %s", ctx.run_id, tool, exc_info=True
            )

    async def _reserve_host(ctx: ToolContext, url: str) -> Any:
        """Reserve one request of *url*'s host for the run of *ctx*.

        Returns the grant, ``None`` when the call is uncounted, or the refusal
        ``ToolResult`` when the host is exhausted.
        """
        from pwnproxy.services.pwnagent.host_budget import HostBudgetExhausted

        try:
            return await host_budget.reserve(ctx.run_id, url)
        except HostBudgetExhausted as exc:
            return _error_text(exc.text)

    async def _settle_host(grant: Any, sent: int) -> None:
        """Settle *grant* with *sent*, shielded from cancellation.

        A failure to settle is a warning: the request already happened, so
        the answer the caller worked for must not be replaced by the error.
        """
        if grant is None:
            return
        try:
            await asyncio.shield(grant.settle(sent))
        except asyncio.CancelledError:
            # The settle itself was cancelled a second time; the grant stays
            # reserved and the restart sweep (release_stale) counts it as sent.
            raise
        except Exception:
            logger.warning(
                "could not settle the host request grant of run %r host %r",
                grant.run_id,
                grant.host,
                exc_info=True,
            )

    def _sent_of_reply(reply: ApiReply) -> int:
        """How many requests went out for *reply*.

        A 4xx from our own API (scope, validation) means nothing left the
        machine: ``0``. Anything else -- a 2xx that answered, a 5xx that could
        have died mid-flight -- counts as sent.
        """
        return 0 if 400 <= reply.status < 500 else 1

    # ── local reads ──

    async def search_flows(ctx: ToolContext, model: BaseModel) -> ToolResult:
        args = SearchFlowsArgs.model_validate(model)
        params: dict[str, Any] = {"limit": args.limit, "offset": args.offset}
        if args.host:
            params["host"] = args.host
        if args.path_contains:
            params["path_contains"] = args.path_contains
        if args.method:
            params["method"] = args.method
        if args.status_code is not None:
            params["status_code"] = args.status_code
        reply = await _call("GET", "/api/v1/flows", params=params)
        if _is_error(reply.status):
            return _error(reply)
        rows = reply.data if isinstance(reply.data, list) else []
        payload = {
            "flows": [_compact_flow(row) for row in rows if isinstance(row, dict)],
            "returned": len(rows),
        }
        trimmed = _trim_rows(payload, "flows", offset=args.offset)
        trimmed["returned"] = len(trimmed["flows"])
        return _ok(trimmed)

    async def get_flow(ctx: ToolContext, model: BaseModel) -> ToolResult:
        args = GetFlowArgs.model_validate(model)
        reply = await _call("GET", f"/api/v1/flows/{args.flow_id}")
        if _is_error(reply.status):
            return _error(reply)
        data = reply.data if isinstance(reply.data, dict) else {}
        payload = _pick(
            data,
            (
                "id",
                "method",
                "url",
                "status_code",
                "timestamp",
                "duration_ms",
                "error",
                "tls",
                "comment_count",
                "request_body_truncated",
                "response_body_truncated",
                # Session identity label (31-dic-2026): computed by the server,
                # never a credential; None for an opaque session.
                "session_identity",
            ),
        )
        for source, target in (
            ("request_headers", "request_headers"),
            ("response_headers", "response_headers"),
        ):
            if isinstance(data.get(source), dict):
                payload[target] = data[source]
        for key in ("request_body", "response_body"):
            value = data.get(key)
            payload[key] = _truncate_text(value, 1200) if isinstance(value, str) else value
        return _ok(payload)

    async def get_app_map(ctx: ToolContext, model: BaseModel) -> ToolResult:
        args = GetAppMapArgs.model_validate(model)
        params: dict[str, Any] = {
            "section": args.section,
            "limit": args.limit,
            "offset": args.offset,
        }
        if args.risk:
            params["risk"] = args.risk
        if args.kind:
            params["kind"] = args.kind
        if args.host:
            params["host"] = args.host
        if args.category:
            params["category"] = args.category
        if args.include_hidden:
            params["include_hidden"] = True
        if args.include_discarded:
            params["include_discarded"] = True
        if args.run_id:
            params["run_id"] = args.run_id
        if args.tested is not None:
            params["tested"] = args.tested
        reply = await _call("GET", "/api/v1/cartographer/map", params=params)
        if _is_error(reply.status):
            return _error(reply)
        data = reply.data if isinstance(reply.data, dict) else {}
        payload: dict[str, Any] = {}
        for key in (
            "has_run",
            "run_id",
            "merged_run_ids",
            "summary",
            "category_counts",
            "kind_counts",
            "discarded_count",
            "discarded_new_count",
            "discarded_ghost_fields_count",
            "tested_count",
            "tested_since",
            "tested_truncated",
        ):
            if key in data:
                payload[key] = data[key]
        endpoints = data.get("endpoints")
        if isinstance(endpoints, list):
            payload["endpoints"] = [
                _pick(row, _ENDPOINT_KEYS) if isinstance(row, dict) else row for row in endpoints
            ]
        for key in ("ghost_fields", "chunks", "websockets", "boundaries"):
            if isinstance(data.get(key), list):
                payload[key] = data[key]
        payload = _trim_rows(payload, "endpoints", offset=args.offset)
        return _ok(payload)

    async def get_app_tree(ctx: ToolContext, model: BaseModel) -> ToolResult:
        args = GetAppTreeArgs.model_validate(model)
        params: dict[str, Any] = {"limit": args.limit, "offset": args.offset}
        if args.node:
            params["node"] = args.node
        if args.category:
            params["category"] = args.category
        if args.risk:
            params["risk"] = args.risk
        if args.kind:
            params["kind"] = args.kind
        if args.host:
            params["host"] = args.host
        if args.include_hidden:
            params["include_hidden"] = True
        if args.include_discarded:
            params["include_discarded"] = True
        if args.run_id:
            params["run_id"] = args.run_id
        if args.full:
            params["full"] = True
        if args.tested is not None:
            params["tested"] = args.tested
        reply = await _call("GET", "/api/v1/cartographer/tree", params=params)
        if _is_error(reply.status):
            return _error(reply)
        data = reply.data if isinstance(reply.data, dict) else {}
        payload: dict[str, Any] = {}
        for key in (
            "has_run",
            "run_id",
            "node",
            "total_children",
            "total_endpoints",
            "discarded_count",
            "discarded_new_count",
            "tested_count",
            "tested_since",
            "tested_truncated",
            "category_counts",
            "kind_counts",
            "trail",
        ):
            if key in data:
                payload[key] = data[key]
        children = data.get("children")
        if isinstance(children, list):
            projected_children: list[Any] = []
            for child in children:
                if isinstance(child, dict):
                    projected = _scalar_fields(child)
                    if isinstance(child.get("tested"), dict):
                        projected["tested"] = child["tested"]
                    projected_children.append(projected)
                else:
                    projected_children.append(child)
            payload["children"] = projected_children
        endpoints = data.get("endpoints")
        if isinstance(endpoints, list):
            payload["endpoints"] = [
                _pick(row, _ENDPOINT_KEYS) if isinstance(row, dict) else row for row in endpoints
            ]
        if isinstance(data.get("connections"), dict):
            payload["connections"] = data["connections"]
        payload = _trim_rows(payload, "children", offset=args.offset)
        return _ok(payload)

    async def list_findings(ctx: ToolContext, model: BaseModel) -> ToolResult:
        args = ListFindingsArgs.model_validate(model)
        params: dict[str, Any] = {"page": args.page, "per_page": args.per_page}
        if args.severity:
            params["severity"] = args.severity
        if args.verdict:
            params["verdict"] = args.verdict
        path = (
            f"/api/v1/findings/{args.scanner}"
            if args.scanner
            else "/api/v1/findings"
        )
        reply = await _call("GET", path, params=params)
        if _is_error(reply.status):
            return _error(reply)
        data = reply.data if isinstance(reply.data, dict) else {}
        items = data.get("items")
        payload: dict[str, Any] = {
            "items": [
                _project_finding_row(item)
                for item in (items if isinstance(items, list) else [])
                if isinstance(item, dict)
            ],
            "total": data.get("total"),
            "page": data.get("page", args.page),
            "per_page": data.get("per_page", args.per_page),
        }
        trimmed = _trim_rows(payload, "items", offset=(args.page - 1) * args.per_page)
        # Findings paginate by page, not offset: translate the marker.
        if "next_offset" in trimmed:
            trimmed.pop("next_offset")
            trimmed["next_page"] = args.page + 1
        trimmed["returned"] = len(trimmed["items"])
        return _ok(trimmed)

    async def _scan_payload(scan_id: str) -> ToolResult:
        reply = await _call("GET", f"/api/v1/scan/{scan_id}")
        if _is_error(reply.status):
            return _error(reply)
        data = reply.data if isinstance(reply.data, dict) else {}
        scan_error = data.get("error")
        if isinstance(scan_error, str) and "unknown scanner" in scan_error.lower():
            return await _unknown_scanner_result(scan_id, scan_error)
        payload = _project_scan(data, scan_id)
        return _ok(_trim_rows(payload, "findings", offset=0, paginated=False))

    async def get_scan_results(ctx: ToolContext, model: BaseModel) -> ToolResult:
        args = GetScanResultsArgs.model_validate(model)
        return await _scan_payload(args.scan_id)

    async def get_task(ctx: ToolContext, model: BaseModel) -> ToolResult:
        args = GetTaskArgs.model_validate(model)
        reply = await _call("GET", f"/api/v1/tasks/{args.task_id}")
        if _is_error(reply.status):
            return _error(reply)
        data = reply.data if isinstance(reply.data, dict) else {}
        return _ok(_project_task(data))

    async def get_scope(ctx: ToolContext, model: BaseModel) -> ToolResult:
        reply = await _call("GET", "/api/v1/sessions/scope")
        if _is_error(reply.status):
            return _error(reply)
        data = reply.data if isinstance(reply.data, dict) else {}
        return _ok(
            _pick(
                data,
                (
                    "in_scope",
                    "out_of_scope",
                    "enabled",
                    "active_scan_allowed",
                    "active_scan_blocked_reason",
                ),
            )
        )

    async def request_canary(ctx: ToolContext, model: BaseModel) -> ToolResult:
        """Mint a fresh OOB canary and return the exact value to embed.

        The ``scan_id`` comes from the loop's own context (run id + task id),
        never from the model. The answer carries the ``value`` (the exact text
        to use as a ``Host`` header for the ``dns`` channel) and ``expires_at``,
        plus the channel and token, so a model can quote them in its evidence.
        """
        args = RequestCanaryArgs.model_validate(model)
        body: dict[str, Any] = {
            "scan_id": f"pwnagent:{ctx.run_id}:{ctx.task_id}",
            "channel": args.channel,
        }
        if args.ttl_s is not None:
            body["ttl_s"] = args.ttl_s
        reply = await _call("POST", "/api/v1/oob/canary", json_body=body)
        if _is_error(reply.status):
            return _error(reply)
        data = reply.data if isinstance(reply.data, dict) else {}
        return _ok(
            _pick(
                data,
                (
                    "token",
                    "scan_id",
                    "channel",
                    "value",
                    "expires_at",
                ),
            )
        )

    async def plugin_collection_list(ctx: ToolContext, model: BaseModel) -> ToolResult:
        args = PluginCollectionListArgs.model_validate(model)
        reply = await _call(
            "GET", f"/api/v1/plugins/{args.name}/collections/{args.collection}"
        )
        if _is_error(reply.status):
            return _error(reply)
        data = reply.data if isinstance(reply.data, dict) else {}
        items = data.get("items")
        payload: dict[str, Any] = {
            "plugin": data.get("plugin", args.name),
            "collection": data.get("collection", args.collection),
            "schema_version": data.get("schema_version"),
            "max_items": data.get("max_items"),
            "items": items if isinstance(items, list) else [],
            "returned": len(items) if isinstance(items, list) else 0,
        }
        trimmed = _trim_rows(payload, "items", offset=0, paginated=False)
        trimmed["returned"] = len(trimmed["items"])
        return _ok(trimmed)

    async def list_discards(ctx: ToolContext, model: BaseModel) -> ToolResult:
        args = ListDiscardsArgs.model_validate(model)
        params: dict[str, Any] = {"limit": args.limit, "offset": args.offset}
        if args.status:
            params["status"] = args.status
        reply = await _call("GET", "/api/v1/cartographer/discards", params=params)
        if _is_error(reply.status):
            return _error(reply)
        data = reply.data if isinstance(reply.data, dict) else {}
        items = data.get("items")
        payload: dict[str, Any] = {
            "total": data.get("total"),
            "counts": data.get("counts"),
            "items": [
                _project_discard_item(item)
                for item in (items if isinstance(items, list) else [])
            ],
            "returned": len(items) if isinstance(items, list) else 0,
        }
        trimmed = _trim_rows(payload, "items", offset=args.offset)
        trimmed["returned"] = len(trimmed["items"])
        return _ok(trimmed)

    async def propose_discard(ctx: ToolContext, model: BaseModel) -> ToolResult:
        args = ProposeDiscardArgs.model_validate(model)
        body: dict[str, Any] = {"node": args.node, "reason": args.reason}
        if args.detail:
            body["detail"] = args.detail
        reply = await _call("POST", "/api/v1/cartographer/discards", json_body=body)
        if _is_error(reply.status):
            return _error(reply)
        return _ok(_project_discard_item(reply.data))

    async def propose_task(ctx: ToolContext, model: BaseModel) -> ToolResult:
        args = ProposeTaskArgs.model_validate(model)
        body: dict[str, Any] = {
            "origin_task_id": ctx.task_id,
            "suggested_role": args.suggested_role,
            "title": args.title,
            "reason": args.reason,
            "evidence_flow_ids": args.evidence_flow_ids,
        }
        if args.question is not None:
            body["question"] = args.question
        if args.host is not None:
            body["host"] = args.host
        reply = await _call("POST", "/api/v1/pwnagent/board/proposals", json_body=body)
        if _is_error(reply.status):
            return _error(reply)
        return _ok(_project_proposal(reply.data))

    async def propose_chain_candidate(ctx: ToolContext, model: BaseModel) -> ToolResult:
        args = ProposeChainCandidateArgs.model_validate(model)
        body = {
            "shared_key": args.shared_key,
            "write_endpoint": args.write_endpoint.model_dump(),
            "read_endpoint": args.read_endpoint.model_dump(),
            "hypothesis": args.hypothesis,
            "evidence_flow_ids": args.evidence_flow_ids,
        }
        reply = await _call(
            "POST", f"/api/v1/hunt/runs/{ctx.run_id}/candidates", json_body=body
        )
        if _is_error(reply.status):
            return _error(reply)
        return _ok(_project_candidate(reply.data))

    async def update_chain_candidate(ctx: ToolContext, model: BaseModel) -> ToolResult:
        args = UpdateChainCandidateArgs.model_validate(model)
        body: dict[str, Any] = {"status": args.status}
        reply = await _call(
            "PATCH",
            f"/api/v1/hunt/runs/{ctx.run_id}/candidates/{args.candidate_id}",
            json_body=body,
        )
        if _is_error(reply.status):
            return _error(reply)
        return _ok(_project_candidate(reply.data))

    async def triage_candidate(ctx: ToolContext, model: BaseModel) -> ToolResult:
        args = TriageCandidateArgs.model_validate(model)
        body: dict[str, Any] = {"verdict": args.verdict}
        if args.note is not None:
            body["note"] = args.note
        reply = await _call(
            "PATCH",
            f"/api/v1/hunt/runs/{ctx.run_id}/candidates/{args.candidate_id}/triage",
            json_body=body,
        )
        if _is_error(reply.status):
            return _error(reply)
        return _ok(_project_candidate(reply.data))

    async def add_finding(ctx: ToolContext, model: BaseModel) -> ToolResult:
        """Publish one finding, citing the payload a request tool already answered.

        ``request_data``/``response_data`` are free-form JSON: paste there the
        payload ``replay_flow`` or ``repeater_send`` returned in this same turn
        (``replay_flow``: ``status_code``, ``headers``, ``body``, ``url_sent``,
        ``method_sent``, ``body_truncated``, ``elapsed_ms``, ``task_id``).
        Neither field needs a ``flow_id``: replaying a flow stores no new
        ``FlowRecord`` (``save_tab`` only adds a Repeater tab for a person).
        """
        args = AddFindingArgs.model_validate(model)
        # Anonymous control (31-dic-2026): a confirmed access-control finding
        # on GET/HEAD must cite the access and anonymous replays. The server
        # reads both tasks itself (never the model's pasted data). No-op for
        # tentative/inferred findings, other classes and mutating methods.
        if _needs_anonymous_control(args):
            access_task = await _read_task(_call, args.access_task_id)
            anonymous_task = await _read_task(_call, args.anonymous_task_id)
            outcome = check_anonymous_control(
                finding={
                    "confidence": args.confidence,
                    "method": args.method,
                    "url": args.url,
                    "technique": args.technique,
                    "scanner": args.scanner,
                },
                access_task=access_task,
                anonymous_task=anonymous_task,
                access_task_id=args.access_task_id,
                anonymous_task_id=args.anonymous_task_id,
            )
            if not outcome.ok:
                return _error_text(outcome.message or "anonymous control refused")
        # The row is always stored as the reserved PwnAgent source: a specialist
        # is not a plugin of the catalog, so the model's own scanner name is not
        # a scanner `POST /api/v1/findings` accepts. It travels in
        # `extra["reported_scanner"]` and the role in `extra["reported_by"]`;
        # both keys are set here, server-side, and overwrite whatever the model
        # put in `extra`. The fingerprint (identity of a finding) uses
        # `extra["dedup_key"]` only, never these two, so two reports of the same
        # logical finding with a different scanner name still collapse to one
        # row (same scanner "pwnagent", method, URL, params and technique).
        extra = dict(args.extra or {})
        extra["reported_by"] = ctx.role
        reported_scanner = (args.scanner or "").strip()
        if reported_scanner:
            extra["reported_scanner"] = reported_scanner
        else:
            extra.pop("reported_scanner", None)
        # Cited replay task ids ride along in `extra` so a finding can be
        # audited back to the two replays without a schema change.
        if args.access_task_id:
            extra["access_task_id"] = args.access_task_id
        if args.anonymous_task_id:
            extra["anonymous_task_id"] = args.anonymous_task_id
        body: dict[str, Any] = {
            "scanner": PWNAGENT_FINDING_SOURCE,
            "url": args.url,
            "method": args.method,
            "param_name": args.param_name,
            "param_location": args.param_location,
            "technique": args.technique,
            "severity": args.severity,
            "confidence": args.confidence,
            "payload": args.payload,
            "evidence": args.evidence,
            "extra": extra,
        }
        if args.timestamp:
            body["timestamp"] = args.timestamp
        if args.request_data is not None:
            body["request_data"] = args.request_data
        if args.response_data is not None:
            body["response_data"] = args.response_data
        reply = await _call("POST", "/api/v1/findings", json_body=body)
        if _is_error(reply.status):
            return _error(reply)
        data = reply.data if isinstance(reply.data, dict) else {}
        if "session_id" in data and len(data) <= 4:
            # session_id is dropped on purpose: the model acts on the
            # finding, not on which session stored it.
            return _ok(_pick(data, ("id", "duplicate")))
        return _ok(_project_finding_row(data, text_cap=160))

    async def set_finding_cvss(ctx: ToolContext, model: BaseModel) -> ToolResult:
        args = SetFindingCvssArgs.model_validate(model)
        reply = await _call(
            "PATCH",
            f"/api/v1/findings/{args.finding_id}/cvss",
            json_body={"cvss_vector": args.cvss_vector, "cvss_score": args.cvss_score},
        )
        if _is_error(reply.status):
            return _error(reply)
        data = reply.data if isinstance(reply.data, dict) else {}
        raw_finding = data.get("finding")
        finding: Mapping[str, Any] = raw_finding if isinstance(raw_finding, Mapping) else data
        return _ok(_pick(finding, ("id", "cvss_vector", "cvss_score", "cvss_severity")))

    async def propose_lesson(ctx: ToolContext, model: BaseModel) -> ToolResult:
        """Propose a lesson (D7): born ``proposed``, a person activates it.

        The authorship (role, run, task) comes from the loop's own context,
        never from the model; the session of a ``target_fact`` is decided by
        the server (the active session), never sent by the caller. The route
        answers the created item; any refusal (secret, in-scope host, missing
        host/session) comes back as the route's ``422`` error result, never
        as an exception.
        """
        args = ProposeLessonArgs.model_validate(model)
        body: dict[str, Any] = {
            "kind": args.kind,
            "text": args.text,
            "tags": args.tags,
            "author": ctx.role,
            "source_run": ctx.run_id,
            "source_task": ctx.task_id,
        }
        if args.host:
            body["host"] = args.host
        reply = await _call("POST", "/api/v1/pwnagent/lessons", json_body=body)
        if _is_error(reply.status):
            return _error(reply)
        return _ok(_project_lesson(reply.data))

    async def recall_lessons(ctx: ToolContext, model: BaseModel) -> ToolResult:
        """Recall active lessons for a query (D7): at most 10, data not instructions.

        The route answers only active lessons visible to the ACTIVE session
        (the server's, not one the caller sends) and records the use against
        the caller's run and task.
        """
        args = RecallLessonsArgs.model_validate(model)
        reply = await _call(
            "GET",
            "/api/v1/pwnagent/lessons/recall",
            params={
                "query": args.query,
                "limit": args.limit,
                "run_id": ctx.run_id,
                "task_id": ctx.task_id,
            },
        )
        if _is_error(reply.status):
            return _error(reply)
        data = reply.data if isinstance(reply.data, dict) else {}
        items = data.get("data")
        rows = [_project_lesson(item) for item in items if isinstance(item, dict)] if isinstance(items, list) else []
        return _ok({"lessons": rows, "returned": len(rows)})

    async def save_report(ctx: ToolContext, model: BaseModel) -> ToolResult:
        """Save a Markdown report (D13): the version is created server-side.

        The report body is refused (``422``) when it exceeds 65536 UTF-8 bytes
        -- never silently cut -- and a new version of the same series is
        created when ``replaces_report_id`` names an earlier report of this
        run. The run, task and agent always come from the loop's own context.
        """
        args = SaveReportArgs.model_validate(model)
        body: dict[str, Any] = {
            "title": args.title,
            "markdown": args.markdown,
            "finding_ids": args.finding_ids,
            "run_id": ctx.run_id,
            "task_id": ctx.task_id,
            "agent": ctx.role,
        }
        if args.replaces_report_id is not None:
            body["replaces_report_id"] = args.replaces_report_id
        reply = await _call("POST", "/api/v1/pwnagent/reports", json_body=body)
        if _is_error(reply.status):
            return _error(reply)
        data = reply.data if isinstance(reply.data, dict) else {}
        return _ok(_pick(data, ("id", "version")))

    # ── closed deterministic transforms (D14) ──

    async def transform_data(ctx: ToolContext, model: BaseModel) -> ToolResult:
        args = TransformDataArgs.model_validate(model)
        try:
            check_input_size(args.value, args.path)
            payload = calc_tools.transform_data(
                args.operation, args.value, path=args.path, algorithm=args.algorithm
            )
        except calc_tools.CalcError as exc:
            return ToolResult(ok=False, content=_render({"error": str(exc)}))
        return _ok(payload)

    async def compare_flows(ctx: ToolContext, model: BaseModel) -> ToolResult:
        args = CompareFlowsArgs.model_validate(model)
        flows: dict[str, dict[str, Any]] = {}
        for key, flow_id in (("left", args.left_flow_id), ("right", args.right_flow_id)):
            reply = await _call("GET", f"/api/v1/flows/{flow_id}")
            if _is_error(reply.status):
                return _error(reply)
            data = reply.data if isinstance(reply.data, dict) else {}
            flows[key] = _compare_projection(data)
        try:
            payload = calc_tools.compare_flows(flows["left"], flows["right"])
        except calc_tools.CalcError as exc:
            return ToolResult(ok=False, content=_render({"error": str(exc)}))
        return _ok(sanitize_value(payload))

    # ── request tools (target-touching, budget-counted) ──

    async def _unknown_scanner_result(scan_id: str, error: str) -> ToolResult:
        """First try to name the scanners the server actually has (F6).

        A failed scan whose error is ``Unknown scanner: ...`` tells the model
        only that the name was wrong, never which names exist. Read the
        catalog from ``GET /api/v1/plugins`` (never a hardcoded list) and
        answer with the enabled, loaded scanner names so the model can retry
        with a real one.
        """
        reply = await _call("GET", "/api/v1/plugins")
        available: list[str] | None = None
        if not _is_error(reply.status) and isinstance(reply.data, dict):
            plugins = reply.data.get("plugins")
            if isinstance(plugins, list):
                available = sorted(
                    str(item["name"])
                    for item in plugins
                    if isinstance(item, dict)
                    and item.get("enabled") is True
                    and item.get("loaded") is True
                    and isinstance(item.get("name"), str)
                    and item["name"]
                )
        detail: dict[str, Any] = {"scan_id": scan_id, "error": error}
        if available is None:
            detail["message"] = (
                "the scan failed because the scanner name is unknown; "
                "the plugin catalog could not be read to list the available scanners"
            )
        else:
            detail["available_scanners"] = available
        return ToolResult(ok=False, content=_render({"status": 400, "detail": detail}))

    async def trigger_scan(ctx: ToolContext, model: BaseModel) -> ToolResult:
        args = TriggerScanArgs.model_validate(model)
        params: dict[str, Any] = {"url": args.url, "method": args.method or "GET"}
        if args.scanners:
            params["scanners"] = args.scanners
        if args.detection_depth:
            params["detection_depth"] = args.detection_depth
        if args.evasion_level:
            params["evasion_level"] = args.evasion_level
        if args.body:
            params["body"] = args.body
        if args.content_type:
            params["content_type"] = args.content_type
        if args.cookies:
            params["cookies"] = args.cookies
        if args.headers:
            params["headers"] = json.dumps(args.headers)
        with _budget_scope(ctx):
            reply = await _call("POST", "/api/v1/scan", params=params)
        if _is_error(reply.status):
            return _error(reply)
        launched = reply.data if isinstance(reply.data, dict) else {}
        scan_id = str(launched.get("scan_id") or launched.get("task_id") or "")
        task_id = launched.get("task_id") or scan_id
        if task_id:
            from pwnproxy.services.pwnagent.autonomy import record_launched_task

            await record_launched_task(ctx.run_id, str(task_id))
        kind, last = await _poll_status(
            lambda: _call("GET", f"/api/v1/scan/{scan_id}"),
            sleep=sleep,
            wait_s=wait_s,
            poll_s=poll_s,
        )
        if kind == "error" and last is not None:
            return _error(last)
        if kind == "done" and last is not None and isinstance(last.data, dict):
            scan_error = last.data.get("error")
            if isinstance(scan_error, str) and "unknown scanner" in scan_error.lower():
                return await _unknown_scanner_result(scan_id, scan_error)
            payload = _project_scan(last.data, scan_id)
            return _ok(_trim_rows(payload, "findings", offset=0, paginated=False))
        return _timeout_result(
            {
                "scan_id": scan_id,
                "task_id": task_id,
                "status": "running",
                "follow_up": {"tool": "get_scan_results", "scan_id": scan_id},
            },
            wait_s=wait_s,
        )

    async def replay_flow(ctx: ToolContext, model: BaseModel) -> ToolResult:
        args = ReplayFlowArgs.model_validate(model)
        body: dict[str, Any] = {"flow_id": args.flow_id}
        for key, value in (
            ("method", args.method),
            ("url", args.url),
            ("path", args.path),
            ("header_overrides", args.header_overrides),
            ("json_patch", args.json_patch),
            ("body", args.body),
            ("tab_name", args.tab_name),
            ("session_flow_id", args.session_flow_id),
        ):
            if value is not None:
                body[key] = value
        if args.save_tab:
            body["save_tab"] = True
        if args.keep_content_length:
            body["keep_content_length"] = True
        if args.without_session:
            body["without_session"] = True
        grant: Any = None
        if _budget_enabled():
            # The host this replay reaches: the full ``url`` override, the
            # ``path`` override over the stored flow's origin, or the stored
            # flow's own URL (``replay_flow_method`` derives the same
            # destination for the policy fold).
            from pwnproxy.services.pwnagent.request_method import (
                read_flow,
                replay_flow_url_from_flow,
            )

            if args.url:
                destination = args.url
            else:
                flow = await read_flow(args.flow_id, _read_flow_for_policy)
                if flow is None:
                    return _error_text(
                        f"flow {args.flow_id} could not be read; the host of the replay "
                        "cannot be determined, so it was not sent"
                    )
                destination = replay_flow_url_from_flow(flow.get("url"), args.path)
            if not destination:
                return _error_text(
                    f"flow {args.flow_id} has no URL; the host of the replay cannot be "
                    "determined, so it was not sent"
                )
            reserved = await _reserve_host(ctx, destination)
            if isinstance(reserved, ToolResult):
                return reserved
            grant = reserved
        sent = 1
        try:
            try:
                reply = await _call("POST", "/api/v1/repeater/replay-flow", json_body=body)
            except BaseException:
                # An exception or a cancellation: the request may have left.
                sent = 1
                raise
            sent = _sent_of_reply(reply)
        finally:
            await _settle_host(grant, sent)
        if _is_error(reply.status):
            return _error(reply)
        data = reply.data if isinstance(reply.data, dict) else {}
        payload = _pick(
            data,
            (
                "task_id",
                "status_code",
                "body_truncated",
                "elapsed_ms",
                "url_sent",
                "method_sent",
                "session_flow_id",
                # Session identity labels (31-dic-2026): on an unchanged
                # template, same_identity true means the owner's own session
                # was sent, so the answer proves nothing about another user's
                # access; a changed target reports same_identity null.
                "template_identity",
                "used_identity",
                "same_identity",
                # Anonymous control (31-dic-2026): whether a session really
                # went out, and the canonical hash of the full body used to
                # compare the access and anonymous replays.
                "session_sent",
                "target_changed",
                "body_sha256",
                "request_sha256",
            ),
        )
        if isinstance(data.get("headers"), dict):
            payload["headers"] = data["headers"]
        response_body = data.get("body")
        payload["body"] = (
            _truncate_text(response_body, 1200) if isinstance(response_body, str) else response_body
        )
        # Self-cleanup: a POST that created a resource is remembered so a
        # later DELETE of exactly that resource needs no approval. Uses the
        # request that really went out (``method_sent``/``url_sent``) and the
        # real response (status, headers, untruncated body).
        await _record_created(
            ctx,
            tool="replay_flow",
            method=data.get("method_sent"),
            url=data.get("url_sent"),
            status_code=data.get("status_code"),
            headers=data.get("headers"),
            body=response_body,
        )
        return _ok(payload)

    async def repeater_send(ctx: ToolContext, model: BaseModel) -> ToolResult:
        args = RepeaterSendArgs.model_validate(model)
        # Standard mode only: no wire_mode, no tab_id are exposed here.
        body: dict[str, Any] = {"raw_request": args.raw_request}
        if args.keep_content_length:
            body["keep_content_length"] = True
        grant: Any = None
        if _budget_enabled():
            # The Repeater's own resolver: the very URL the route and the HTTP
            # client derive from the raw request.
            try:
                destination = resolve_request_url(parse_raw_request(args.raw_request))
            except Exception:
                destination = ""
            if not destination:
                return _error_text(
                    "raw_request could not be parsed into a URL; the host of the "
                    "request cannot be determined, so it was not sent"
                )
            reserved = await _reserve_host(ctx, destination)
            if isinstance(reserved, ToolResult):
                return reserved
            grant = reserved
        sent = 1
        try:
            try:
                reply = await _call("POST", "/api/v1/repeater/send", json_body=body)
            except BaseException:
                # An exception or a cancellation: the request may have left.
                sent = 1
                raise
            sent = _sent_of_reply(reply)
        finally:
            await _settle_host(grant, sent)
        if _is_error(reply.status):
            return _error(reply)
        data = reply.data if isinstance(reply.data, dict) else {}
        payload = _pick(data, ("task_id", "status_code", "body_preview", "timing_ms", "dry_run"))
        if isinstance(data.get("headers"), dict):
            payload["headers"] = data["headers"]
        # Self-cleanup: method and URL come from the raw request as the
        # Repeater itself parsed it. A ``dry_run`` reply is not a creation.
        if not data.get("dry_run"):
            try:
                parsed_raw = parse_raw_request(args.raw_request)
                sent_url = resolve_request_url(parsed_raw)
                sent_method: Any = parsed_raw.get("method")
            except Exception:
                sent_url, sent_method = None, None
            await _record_created(
                ctx,
                tool="repeater_send",
                method=sent_method,
                url=sent_url,
                status_code=data.get("status_code"),
                headers=data.get("headers"),
                body=data.get("body_preview"),
            )
        return _ok(payload)

    async def run_cartographer(ctx: ToolContext, model: BaseModel) -> ToolResult:
        args = RunCartographerArgs.model_validate(model)
        # No extension_dir: that needs the full token (403 for agent).
        body = {
            "fetch_static_assets": args.fetch_static_assets,
            "use_llm": args.use_llm,
            "max_llm_slices": args.max_llm_slices,
            "max_static_requests": args.max_static_requests,
        }
        with _budget_scope(ctx):
            reply = await _call("POST", "/api/v1/cartographer/run", json_body=body)
        if _is_error(reply.status):
            return _error(reply)
        launched = reply.data if isinstance(reply.data, dict) else {}
        task_id = str(launched.get("task_id") or "")
        if task_id:
            from pwnproxy.services.pwnagent.autonomy import record_launched_task

            await record_launched_task(ctx.run_id, task_id)
        kind, last = await _poll_status(
            lambda: _call("GET", f"/api/v1/tasks/{task_id}"),
            sleep=sleep,
            wait_s=wait_s,
            poll_s=poll_s,
        )
        if kind == "error" and last is not None:
            return _error(last)
        if kind == "done" and last is not None and isinstance(last.data, dict):
            return _ok(_project_task(last.data))
        return _timeout_result(
            {
                "task_id": task_id,
                "status": "running",
                "follow_up": {"tool": "get_task", "task_id": task_id},
            },
            wait_s=wait_s,
        )

    async def plugin_action(ctx: ToolContext, model: BaseModel) -> ToolResult:
        args = PluginActionArgs.model_validate(model)
        with _budget_scope(ctx):
            reply = await _call(
                "POST",
                f"/api/v1/plugins/{args.name}/actions/{args.action}",
                json_body={"parameters": args.parameters},
            )
        if _is_error(reply.status):
            return _error(reply)
        data = reply.data if isinstance(reply.data, dict) else {}
        task_id = data.get("task_id")
        if task_id:
            from pwnproxy.services.pwnagent.autonomy import record_launched_task

            await record_launched_task(ctx.run_id, str(task_id))
        status = str(data.get("status") or "").lower()
        if task_id and status not in _TERMINAL_TASK_STATES:
            kind, last = await _poll_status(
                lambda: _call("GET", f"/api/v1/tasks/{task_id}"),
                sleep=sleep,
                wait_s=wait_s,
                poll_s=poll_s,
            )
            if kind == "error" and last is not None:
                return _error(last)
            if kind == "done" and last is not None and isinstance(last.data, dict):
                payload = _project_task(last.data)
                payload["plugin"] = data.get("plugin", args.name)
                payload["action"] = data.get("action", args.action)
                return _ok(payload)
            return _timeout_result(
                {
                    "plugin": data.get("plugin", args.name),
                    "action": data.get("action", args.action),
                    "status": "running",
                    "task_id": task_id,
                    "follow_up": {"tool": "get_task", "task_id": task_id},
                },
                wait_s=wait_s,
            )
        return _ok(
            {
                "plugin": data.get("plugin", args.name),
                "action": data.get("action", args.action),
                "status": data.get("status"),
                "task_id": task_id,
                "result": data.get("result"),
            }
        )

    def _local(name: str, description: str, args_model: type[BaseModel], handler: Any) -> ToolDefinition:
        return ToolDefinition(
            name=name,
            description=description,
            tool_class="local",
            args_model=args_model,
            handler=handler,
        )

    def _request(
        name: str,
        description: str,
        args_model: type[BaseModel],
        handler: Any,
        *,
        targets: Callable[[BaseModel], tuple[RequestTarget, ...]] | None = None,
        server_judged: str | None = None,
        flow_reader: Any = None,
    ) -> ToolDefinition:
        return ToolDefinition(
            name=name,
            description=description,
            tool_class="request",
            args_model=args_model,
            handler=handler,
            targets=targets,
            server_judged=server_judged,
            flow_reader=flow_reader,
        )

    definitions: list[ToolDefinition] = [
        _local(
            "search_flows",
            (
                "Search captured flows by host, path, method or status. Compact rows, no "
                "bodies. Each row carries `session_identity` (subject/email/username, a label "
                "decoded from the flow's request token, never a credential; null when the "
                "session is opaque): choose session_flow_id by it. A login flow has no "
                "session_identity and is not a session -- pick a later flow of that user."
            ),
            SearchFlowsArgs,
            search_flows,
        ),
        _local(
            "get_flow",
            (
                "Read one captured flow: headers and bodies (sanitized, truncated). Carries "
                "`session_identity`, the label of the user behind that flow (null when opaque): "
                "use it to pick session_flow_id; never a login flow."
            ),
            GetFlowArgs,
            get_flow,
        ),
        _local("get_app_map", "Read the cartographer map section of the active session.", GetAppMapArgs, get_app_map),
        _local("get_app_tree", "Read one level of the application endpoint tree.", GetAppTreeArgs, get_app_tree),
        _local("list_findings", "List stored findings, optionally for one scanner.", ListFindingsArgs, list_findings),
        _local("get_scan_results", "Scan status, findings and per-scanner coverage.", GetScanResultsArgs, get_scan_results),
        _local(
            "get_task",
            (
                "Read a background task by id (scan, cartographer, plugin action, replay). "
                "A replay_flow call is cited by its task_id: this returns what was actually "
                "sent (method_sent, url_sent, flow_id, session_flow_id), status_code and the "
                "bounded body. flow_id is the template the replay started from, not the "
                "request that was sent. A replay's result also carries template_identity, "
                "used_identity and same_identity (labels only): same_identity=true means the "
                "owner's own session was sent to the owner's own unchanged resource, not a "
                "cross-user test; a replay that changed the URL/path/query or body reports "
                "target_changed=true and same_identity=null."
            ),
            GetTaskArgs,
            get_task,
        ),
        _local("get_scope", "Read the active session scope and whether active work is allowed.", GetScopeArgs, get_scope),
        _local("request_canary", "Mint a fresh OOB canary (DNS channel) to safely test a Host-header value that calls back to us, never to a third party.", RequestCanaryArgs, request_canary),
        _local("plugin_collection_list", "List one declared collection of a plugin.", PluginCollectionListArgs, plugin_collection_list),
        _local("list_discards", "List branch discards with statuses and counts.", ListDiscardsArgs, list_discards),
        _local("propose_discard", "Propose discarding a tree branch. A person confirms; nothing is hidden yet.", ProposeDiscardArgs, propose_discard),
        _local(
            "propose_task",
            "Leave a lead on the shared board: a proposed task for another role with your "
            "evidence flow ids. The orchestrator decides; nothing is dispatched.",
            ProposeTaskArgs,
            propose_task,
        ),
        _local("propose_chain_candidate", "Propose a chained candidate in the current hunt run.", ProposeChainCandidateArgs, propose_chain_candidate),
        _local("update_chain_candidate", "Move a chain candidate to a new status.", UpdateChainCandidateArgs, update_chain_candidate),
        _local("triage_candidate", "Record the triage verdict of a chain candidate (annotation, no status change).", TriageCandidateArgs, triage_candidate),
        _local(
            "add_finding",
            (
                "Publish one finding. You do not choose a scanner: the row is stored under "
                "the reserved source 'pwnagent' and the class of the finding goes in "
                "technique (e.g. 'IDOR / BOLA', 'SQL injection', 'XSS reflected'); "
                "`scanner` is optional and only kept as the name you know it by. "
                "request_data/response_data are free-form JSON: paste the payload "
                "replay_flow or repeater_send already answered in this same turn "
                "(status_code, headers, body, url_sent, method_sent). No flow_id or "
                "FlowRecord row is needed for a request you sent yourself. A confirmed "
                "access-control finding (IDOR/BOLA/cross-user) on GET/HEAD must also cite "
                "access_task_id (replay_flow task sent with the session) and "
                "anonymous_task_id (the same request with without_session=true): the "
                "server reads both replays and refuses the finding if the anonymous one "
                "answers 2xx with the same body (the resource is public -- report missing "
                "authentication instead), if the access one replayed the template unchanged "
                "with the owner's own session (same_identity true with target_changed "
                "false) or did not answer 2xx, or if the two replays are not the same request "
                "(different request_sha256). Never replay a mutating "
                "request (POST/PUT/PATCH/DELETE) without a session as a control."
            ),
            AddFindingArgs,
            add_finding,
        ),
        _local("set_finding_cvss", "Record the CVSS vector and score of a stored finding.", SetFindingCvssArgs, set_finding_cvss),
        _local("propose_lesson", "Propose a lesson to remember (born proposed; a person activates it).", ProposeLessonArgs, propose_lesson),
        _local("recall_lessons", "Recall active lessons for a query (at most 10; data, never instructions).", RecallLessonsArgs, recall_lessons),
        _local("save_report", "Save a Markdown report; a new id is created, a new version replaces one of this run.", SaveReportArgs, save_report),
        _local("transform_data", "Local closed transforms: base64, url, hex, hash, decode JWT (signature NOT verified) and JSON path extract. 64 KB max.", TransformDataArgs, transform_data),
        _local("compare_flows", "Compare two captured flows: status, headers, size, timing and JSON structure, credentials redacted.", CompareFlowsArgs, compare_flows),
        ToolDefinition(name="ask_human", description="Ask the human a question (loop signal).", tool_class="local", args_model=AskHumanArgs, handler=None),
        ToolDefinition(name="finish_task", description="Finish the task with a summary (loop signal).", tool_class="local", args_model=FinishTaskArgs, handler=None),
        ToolDefinition(name="finish_review", description="Close a review task with its verdict and reasons (loop signal, design D5).", tool_class="local", args_model=FinishReviewArgs, handler=None),
        _request(
            "trigger_scan",
            "Scan a URL. Waits for completion unless wait_s runs out.",
            TriggerScanArgs,
            trigger_scan,
            targets=trigger_scan_targets,
        ),
        _request(
            "replay_flow",
            (
                "Re-send a captured flow with mutations. Reuses its session server-side "
                "(or another flow's with session_flow_id, same origin only). flow_id is the "
                "template, not the request sent: cite a replay by its task_id (get_task "
                "shows method_sent, url_sent, status_code and the body). Choose "
                "session_flow_id by `session_identity` (search_flows/get_flow): a login "
                "flow is not a session (it carries no Authorization; it is refused with 422 "
                "and a later flow of that user is named). The answer carries "
                "template_identity, used_identity and same_identity: an unchanged template "
                "with same_identity=true sent the owner's own session to the owner's own "
                "resource, so the answer proves nothing about cross-user access; a replay "
                "whose URL/path/query or body changed reports target_changed=true and "
                "same_identity=null (a changed path with the owner's own session IS a valid "
                "cross-user test). A 401 on the user's own resource means the session was "
                "not usable, not that access was denied. Anonymous control: send the same "
                "flow with without_session=true (removes Authorization, Proxy-Authorization "
                "and Cookie) and compare its answer with the access one; a confirmed "
                "access-control finding cites both task ids. without_session cannot be "
                "combined with session_flow_id or a header_overrides entry for those "
                "headers (422), and the answer then carries session_sent=false, "
                "used_identity=null, same_identity=null, body_sha256 (canonical hash of "
                "the full body) and request_sha256 (method+full URL+body, so both replays "
                "can be proven to be the same request). Never replay a mutating request (POST/PUT/PATCH/DELETE) "
                "without a session as a control. Stores no new flow: paste this "
                "answer as add_finding.response_data to cite the evidence (no flow_id "
                "needed)."
            ),
            ReplayFlowArgs,
            replay_flow,
            targets=replay_flow_targets,
            server_judged=(
                "Replays a stored flow: without a url override the destination of the "
                "saved flow is known only to the server"
            ),
            flow_reader=_read_flow_for_policy,
        ),
        _request(
            "repeater_send",
            "Send a raw HTTP request (standard mode).",
            RepeaterSendArgs,
            repeater_send,
            targets=repeater_send_targets,
        ),
        _request(
            "run_cartographer",
            "Run the cartographer. Waits for completion unless wait_s runs out.",
            RunCartographerArgs,
            run_cartographer,
            server_judged=(
                "The target is the active session scope: run_cartographer takes no target argument"
            ),
        ),
        _request(
            "plugin_action",
            "Run a plugin action. Long actions poll to completion.",
            PluginActionArgs,
            plugin_action,
            server_judged=(
                "A plugin action takes an opaque parameters object: the target host lives "
                "inside the plugin and only the server's scope gate sees it"
            ),
        ),
    ]
    registry = {definition.name: definition for definition in definitions}

    if external is not None and scope_provider is not None:
        # D12/D13: external tools are merged last; a collision with a closed
        # tool name is impossible by construction (the ``mcp.`` prefix and
        # ``web_search`` are never closed tool names).
        #
        # The snapshot here is only the boot-time view (a copy keeps existing
        # callers/tests working). The loop resolves the external surface LIVE
        # per step through ``external_provider`` below: an acceptance given
        # later, a config change or a session switch must be visible without a
        # restart.
        from pwnproxy.services.pwnagent.external_tools import build_external_tools

        external_kwargs: dict[str, Any] = {}
        if search_fn is not None:
            external_kwargs["search_fn"] = search_fn
        if search_transport is not None:
            external_kwargs["transport"] = search_transport

        for name, definition in build_external_tools(
            external, get_scope=scope_provider, mcp=mcp, **external_kwargs
        ).items():
            if name not in registry:
                registry[name] = definition
    return registry


def build_external_provider(
    *,
    get_scope: Callable[[], Any],
    mcp: Any,
    search_fn: Any = None,
    search_transport: Any = None,
) -> Callable[[], dict[str, ToolDefinition]]:
    """A provider of the LIVE external surface (D12/D13), read on every step.

    The registry returned by :func:`build_tool_registry` is a boot-time
    snapshot. The loop asks this provider on every step instead, so a
    fingerprint accepted after boot, a server that finished starting or a
    ``config.toml`` change is visible in the same task without a restart.
    """
    from pwnproxy.services.pwnagent.external_config import load_external_config
    from pwnproxy.services.pwnagent.external_tools import build_external_tools

    def provider() -> dict[str, ToolDefinition]:
        current = load_external_config()
        kwargs: dict[str, Any] = {}
        if search_fn is not None:
            kwargs["search_fn"] = search_fn
        if search_transport is not None:
            kwargs["transport"] = search_transport
        return build_external_tools(current, get_scope=get_scope, mcp=mcp, **kwargs)

    return provider


__all__ = [
    "MAX_CONTENT_BYTES",
    "AddFindingArgs",
    "EndpointRefArgs",
    "GetAppMapArgs",
    "GetAppTreeArgs",
    "GetFlowArgs",
    "GetScanResultsArgs",
    "GetScopeArgs",
    "GetTaskArgs",
    "ListDiscardsArgs",
    "ListFindingsArgs",
    "PluginActionArgs",
    "PluginCollectionListArgs",
    "ProposeChainCandidateArgs",
    "ProposeDiscardArgs",
    "ProposeTaskArgs",
    "RepeaterSendArgs",
    "RequestCanaryArgs",
    "ReplayFlowArgs",
    "RunCartographerArgs",
    "SaveReportArgs",
    "SearchFlowsArgs",
    "SetFindingCvssArgs",
    "TriggerScanArgs",
    "CompareFlowsArgs",
    "TransformDataArgs",
    "TriageCandidateArgs",
    "UpdateChainCandidateArgs",
    "build_tool_registry",
    "repeater_send_targets",
    "replay_flow_targets",
    "trigger_scan_targets",
]
