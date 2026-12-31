"""HTTP routes of the Interceptor (queue, review, edit-and-forward).

Reads answer with the queue (`GET /interceptor/pending`, one row per held
flow with its phase) and the full detail of one held flow
(`GET /interceptor/pending/{flow_id}`, headers as `[name, value]` pairs and
the decoded body). `POST /interceptor/forward/{flow_id}/edited` is the only
way to change a held flow: it validates everything, applies the edits and
only then resumes, so a rejected edit leaves the flow held and intact. Every
write (resume, drop, edit) requires a `full` token, like the other sensitive
writes of the API.
"""
from typing import Any
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict

from pwnproxy.services.proxy.interceptor.controller import (
    ERROR_INVALID,
    ERROR_NOT_FOUND,
    ERROR_PHASE_MISMATCH,
    InterceptorError,
)
from pwnproxy.services.proxy.interceptor.editing import Phase, payload_from
from pwnproxy.services.session.target_policy import (
    TARGET_OUT_OF_SCOPE,
    TARGET_SCOPE_OFF,
)
from pwnproxy.shared.api_token import SCOPE_FULL
from pwnproxy.transport.rest.auth import require_scope
from pwnproxy.transport.rest.crawler import (
    _raise_target_blocked,
    _target_policy_scope,
    enforce_single_target_policy,
)
from pwnproxy.transport.rest.plugin_config import _scope
from pwnproxy.transport.rest.repeater import _enforce_host_header

router = APIRouter(prefix="/api/v1", tags=["interceptor"])


class InterceptorStatusResponse(BaseModel):
    model_config = ConfigDict(extra="allow")

    enabled: bool = False
    pending_count: int = 0


class PendingFlow(BaseModel):
    model_config = ConfigDict(extra="allow")

    id: Any = None
    phase: str = Phase.REQUEST
    method: str | None = None
    url: str | None = None
    status_code: int | None = None
    timestamp: Any = None


class PendingFlowDetail(BaseModel):
    """One held flow as the editor shows it. Headers are `[name, value]` pairs."""

    model_config = ConfigDict(extra="allow")

    id: str
    phase: str
    method: str
    url: str
    status_code: int | None = None
    request_headers: list[list[str]] = []
    request_body: str | None = None
    response_headers: list[list[str]] | None = None
    response_body: str | None = None
    body_editable: bool = False
    body_size: int = 0
    body_truncated: bool = False


class InterceptorActionResponse(BaseModel):
    model_config = ConfigDict(extra="allow")

    status: str | None = None


class InterceptorActionCountResponse(BaseModel):
    model_config = ConfigDict(extra="allow")

    status: str | None = None
    count: int = 0


def _get_controller(request: Request):
    controller = request.app.state.interceptor_controller
    if not controller:
        raise HTTPException(status_code=503, detail="Interceptor not available")
    return controller


def _raise_edit_error(exc: InterceptorError) -> None:
    status = {
        ERROR_NOT_FOUND: 404,
        ERROR_PHASE_MISMATCH: 409,
        ERROR_INVALID: 422,
    }[exc.code]
    raise HTTPException(status_code=status, detail=exc.detail)


@router.get("/interceptor/status", response_model=InterceptorStatusResponse)
async def interceptor_status(request: Request):
    controller = _get_controller(request)
    return {
        "enabled": controller.enabled,
        "pending_count": controller.pending_count,
    }


@router.put("/interceptor/toggle", response_model=InterceptorStatusResponse)
async def interceptor_toggle(request: Request):
    controller = _get_controller(request)
    controller.toggle()
    mgr = getattr(request.app.state, "session_manager", None)
    if mgr:
        mgr.mark_unsaved()
    return {"enabled": controller.enabled, "pending_count": controller.pending_count}


@router.get("/interceptor/pending", response_model=list[PendingFlow])
async def interceptor_pending(request: Request):
    controller = _get_controller(request)
    summaries = getattr(controller, "pending_summaries", None)
    if callable(summaries):
        return summaries()
    flows = []
    for flow in controller.pending.values():
        flows.append({
            "id": flow.id,
            "phase": Phase.REQUEST,
            "method": flow.method,
            "url": flow.url,
            "status_code": flow.status_code,
            "timestamp": flow.timestamp if hasattr(flow, "timestamp") else None,
        })
    return flows


@router.get("/interceptor/pending/{flow_id}", response_model=PendingFlowDetail)
async def interceptor_pending_detail(flow_id: str, request: Request):
    """The full detail of one held flow: headers as pairs, body decoded.

    ``404`` once the flow is no longer held (another tab forwarded it, the
    interceptor was turned off, a timeout fired).
    """
    controller = _get_controller(request)
    try:
        return controller.describe(flow_id)
    except InterceptorError as exc:
        _raise_edit_error(exc)


@router.post("/interceptor/forward/{flow_id}", response_model=InterceptorActionResponse)
async def interceptor_forward(
    flow_id: str,
    request: Request,
    _full: None = Depends(require_scope("full")),
):
    controller = _get_controller(request)
    if flow_id not in controller.pending:
        raise HTTPException(status_code=404, detail=f"Flow {flow_id} not found")
    controller.forward(flow_id)
    return {"status": "forwarded"}


@router.post("/interceptor/drop/{flow_id}", response_model=InterceptorActionResponse)
async def interceptor_drop(
    flow_id: str,
    request: Request,
    _full: None = Depends(require_scope("full")),
):
    controller = _get_controller(request)
    if flow_id not in controller.pending:
        raise HTTPException(status_code=404, detail=f"Flow {flow_id} not found")
    controller.drop(flow_id)
    return {"status": "dropped"}


@router.post("/interceptor/forward-all", response_model=InterceptorActionCountResponse)
async def interceptor_forward_all(
    request: Request,
    _full: None = Depends(require_scope("full")),
):
    controller = _get_controller(request)
    count = controller.pending_count
    controller.forward_all()
    return {"status": "forwarded", "count": count}


@router.post("/interceptor/drop-all", response_model=InterceptorActionCountResponse)
async def interceptor_drop_all(
    request: Request,
    _full: None = Depends(require_scope("full")),
):
    controller = _get_controller(request)
    count = controller.pending_count
    controller.drop_all()
    return {"status": "dropped", "count": count}


def _host_headers(request_headers: list[list[str]] | None, held: Any) -> list[str | None]:
    """Every ``Host`` header value the flow will carry, in wire order.

    An edited header list is read line by line: two ``Host`` lines are two
    destinations, not one (a server may route on the second). Without a
    header edit the flow keeps its current ``Host`` header (all of its
    lines, read from the held request). ``None``/empty when there is none.
    """
    values: list[str | None]
    if request_headers is None:
        values = [
            value for name, value in held.request.headers.items(multi=True)
            if name.lower() == "host"
        ]
        return values or [None]
    values = [value for name, value in request_headers if name.lower() == "host"]
    return values or [None]


def _check_target(request: Request, url: str, host_headers: list[str | None]) -> None:
    """The same target gate Repeater applies, for an edited interceptor URL.

    A ``full`` token gets the session scope verdict (``409`` with the
    structured detail when the scope is off, has no rules or the URL is out
    of scope) plus the ``Host`` verdict of
    :func:`judge_host_header` -- the connector name -- a ``Host`` header that
    diverges from the URL is judged as its own URL, exactly like
    :func:`enforce_scan_scope` does for the scan gate. Any other token gets
    the strict single-target policy (``409``/``422``). Both are the existing
    helpers -- the policy is reused, not re-implemented.

    Every ``Host`` line of the edit is judged: one out-of-scope ``Host`` in
    the list refuses the whole edit (the flow stays held), so a second line
    cannot smuggle a destination past the first.
    """
    if _scope(request) != SCOPE_FULL:
        enforce_single_target_policy(request, url, "repeater")
        for host_header in host_headers:
            _enforce_host_header(request, url, host_header)
        return
    scope = _target_policy_scope(request)
    if scope is None:
        _raise_target_blocked(request, "repeater", TARGET_SCOPE_OFF, [])
        return
    from pwnproxy.services.session.host_judgment import judge_host_header
    from pwnproxy.transport.rest.plugins import _dns_domain

    dns_domain = _dns_domain()
    for host_header in host_headers:
        reason = judge_host_header(scope, url, host_header, dns_domain)
        if reason is None:
            continue
        blocked: list[str] = []
        if reason == TARGET_OUT_OF_SCOPE:
            blocked = [url]
            if host_header and host_header.strip() and scope.target_blocked_reason(url) is None:
                blocked = [f"{urlparse(url).scheme}://{host_header.strip()}{urlparse(url).path}"]
        _raise_target_blocked(request, "repeater", reason, blocked)


@router.post("/interceptor/forward/{flow_id}/edited", response_model=InterceptorActionResponse)
async def interceptor_forward_edited(
    flow_id: str,
    request: Request,
    _full: None = Depends(require_scope("full")),
):
    """Validate, apply the edits and only then resume the held flow.

    Body: ``{phase, method?, url?, request_headers?, request_body?,
    status_code?, response_headers?, response_body?}``. Only fields of the
    current phase are accepted (``422`` for the other phase's), an absent
    field is left untouched and ``""`` is an empty body. Errors:
    ``404`` flow no longer held, ``409`` ``phase`` is not the held phase,
    ``422`` invalid method/URL/status/headers (including CR/LF) or a body
    field when the phase's body is not editable. If the URL is edited, the
    target it names must pass the same scope gate Repeater applies
    (``409``/``422`` with the structured detail).
    """
    controller = _get_controller(request)
    try:
        data = await request.json()
    except Exception as exc:
        raise HTTPException(status_code=422, detail="Body must be a JSON object") from exc
    if not isinstance(data, dict):
        raise HTTPException(status_code=422, detail="Body must be a JSON object")
    phase = data.get("phase")
    if phase not in (Phase.REQUEST, Phase.RESPONSE):
        raise HTTPException(status_code=422, detail="phase must be 'request' or 'response'")
    try:
        payload = payload_from(data)
    except Exception as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    # The queue comes first: a 404/409 here is about the flow, not the body.
    held = getattr(controller, "held_flow", lambda _id: None)(flow_id)
    if held is None:
        raise HTTPException(status_code=404, detail=f"Flow {flow_id} is no longer held")
    current = controller.phase(flow_id)
    if current != phase:
        raise HTTPException(
            status_code=409,
            detail=f"Flow {flow_id} is now held in its {current} phase, not {phase}",
        )

    # A URL or header change can name a new destination or a new ``Host``:
    # gate what the flow will actually send before touching it, after the
    # payload itself is valid (a malformed URL is a 422 about the URL, not a
    # scope verdict about a URL that cannot be used anyway).
    try:
        controller.check_payload(flow_id, phase, payload)
    except InterceptorError as exc:
        _raise_edit_error(exc)
    if phase == Phase.REQUEST and (payload.url is not None or payload.request_headers is not None):
        url = payload.url if payload.url is not None else held.request.pretty_url
        _check_target(request, url, _host_headers(payload.request_headers, held))

    try:
        controller.apply_edits(flow_id, phase, payload)
    except InterceptorError as exc:
        _raise_edit_error(exc)
    return {"status": "forwarded"}
