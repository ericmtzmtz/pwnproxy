"""Hunt run-tracking builders shared by both MCP paths.

Split out of ``server.py``: the eleven hunt tools (FastMCP) and ``handle_call``
(JSON-RPC) build their bodies/params through these functions, so they can
never drift apart. ``hunt_tools.py`` holds the registrations. The REST
contract they target is ``pwnproxy/transport/rest/hunt.py`` (13 routes).
"""

from __future__ import annotations

from typing import Any

# -- Hunt run tracking (D1-D12): external agent clients' own runs ------------
# Builders shared by the ``@mcp.tool()`` wrappers and ``handle_call`` (design
# D10), mirroring the cartographer builders above. The REST contract they
# target is ``pwnproxy/transport/rest/hunt.py`` (D7, 13 routes); ``docs/api.md``
# has the full "Hunt" section.


def build_hunt_run_create_body(
    *,
    model_policy: dict[str, Any] | None = None,
    host_request_budget: int | None = None,
) -> dict[str, Any]:
    """Build the ``POST /hunt/runs`` body shared by both MCP paths.

    Both keys always travel, ``None`` when not given: the server's own
    defaults for an absent key and an explicit JSON ``null`` are identical
    (``model_policy: dict | None = None``, ``host_request_budget: int | None
    = None``), so there is no conditional omission to get wrong.
    """
    return {"model_policy": model_policy, "host_request_budget": host_request_budget}


def build_hunt_run_list_params(
    *, status: str = "", limit: int = 50, offset: int = 0
) -> dict[str, Any]:
    """Build the ``GET /hunt/runs`` query params shared by both MCP paths.

    ``limit``/``offset`` always travel; ``status`` is omitted when empty (all
    statuses). The API does NOT vocabulary-check ``status`` here — any value
    it does not recognize just answers an empty page, never ``400``/``422``.
    """
    params: dict[str, Any] = {"limit": limit, "offset": offset}
    if status:
        params["status"] = status
    return params


def build_hunt_event_body(
    *,
    role: str,
    event_type: str,
    target_host: str = "",
    payload: dict[str, Any] | None = None,
    model_used: str = "",
    request_count: int = 0,
) -> dict[str, Any]:
    """Build the ``POST /hunt/runs/{run_id}/events`` body shared by both MCP paths.

    ``role``, ``event_type`` and ``request_count`` always travel (the API
    rejects a role/event_type outside the CLIENT vocabularies with ``422``,
    not this builder); ``target_host``, ``payload`` and ``model_used`` are
    omitted when empty. ``request_count > 0`` with no ``target_host`` is a
    server-side ``422`` (D6) — this builder does not pre-check it, so the
    caller sees the server's own message.
    """
    body: dict[str, Any] = {
        "role": role,
        "event_type": event_type,
        "request_count": request_count,
    }
    if target_host:
        body["target_host"] = target_host
    if payload:
        body["payload"] = payload
    if model_used:
        body["model_used"] = model_used
    return body


def build_hunt_event_list_params(
    *, after_id: int = 0, run_id: str = "", limit: int = 100
) -> dict[str, Any]:
    """Build the ``GET /hunt/events`` query params shared by both MCP paths.

    ``after_id``/``limit`` always travel; ``run_id`` is omitted when empty
    (the session-wide cursor, every run). This is the ONLY events route —
    there is no per-run version (D5).
    """
    params: dict[str, Any] = {"after_id": after_id, "limit": limit}
    if run_id:
        params["run_id"] = run_id
    return params


def build_hunt_candidate_body(
    *,
    shared_key: str,
    write_endpoint: dict[str, str],
    read_endpoint: dict[str, str],
    hypothesis: str,
    evidence_flow_ids: list[int] | None = None,
) -> dict[str, Any]:
    """Build the ``POST /hunt/runs/{run_id}/candidates`` body shared by both MCP paths.

    ``write_endpoint``/``read_endpoint`` are each ``{method, host,
    route_template}``. ``evidence_flow_ids`` defaults to an empty list (never
    validated against pwnproxy's own flows — the ids travel as given).
    """
    return {
        "shared_key": shared_key,
        "write_endpoint": write_endpoint,
        "read_endpoint": read_endpoint,
        "hypothesis": hypothesis,
        "evidence_flow_ids": evidence_flow_ids or [],
    }


def build_hunt_candidate_update_body(
    *, status: str, outcome_finding_id: str = ""
) -> dict[str, Any]:
    """Build the ``PATCH .../candidates/{candidate_id}`` body shared by both MCP paths.

    ``status`` always travels; ``outcome_finding_id`` is omitted when empty —
    it is optional even on ``confirmed`` (Q3): the finding may live entirely
    outside pwnproxy.
    """
    body: dict[str, Any] = {"status": status}
    if outcome_finding_id:
        body["outcome_finding_id"] = outcome_finding_id
    return body


def build_hunt_approval_body(
    *, method: str, host: str, route_template: str, reason: str
) -> dict[str, Any]:
    """Build the ``POST /hunt/runs/{run_id}/approvals`` body shared by both MCP paths.

    Wraps the four flat arguments into the ``{"action": {method, host,
    route_template, reason}}`` shape the API expects (D4, D7).
    """
    return {
        "action": {
            "method": method,
            "host": host,
            "route_template": route_template,
            "reason": reason,
        }
    }


def build_hunt_run_close_body(*, status: str, summary: str = "") -> dict[str, Any]:
    """Build the ``POST /hunt/runs/{run_id}/close`` body shared by both MCP paths.

    ``status`` always travels; ``summary`` is omitted when empty — it is
    written here and ONLY here (D3, D7).
    """
    body: dict[str, Any] = {"status": status}
    if summary:
        body["summary"] = summary
    return body
