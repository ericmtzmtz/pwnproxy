"""REST surface of the cartographer "capture flow" action.

Two routes, both reserved to the ``full`` token (a person operating the Web
UI; an ``agent`` token - the MCP's - never sends traffic on the person's
behalf through this surface):

- ``GET /api/v1/cartographer/capture-session?url=``: is there a captured
  flow of the EXACT same origin (scheme, host, port) carrying ``Cookie`` or
  ``Authorization``? Answers the header NAMES, the flow id and its date -
  never a header value.
- ``POST /api/v1/cartographer/capture``: send ONE request for one persisted
  endpoint row, store the pair as a normal flow, recompute the row's
  ``evidence``/``kind``/``risk`` with the ONE table of
  :mod:`pwnproxy.services.cartographer.route_evidence`, and answer the
  outcome (``flow_id``, status, kind, evidence, observed statuses, whether
  the captured session was used and whether the row was updated).

Order of the gates on the POST, before any credential is read, any flow is
saved and any socket opens:

1. token scope ``full`` (``403``, ``Depends(require_scope("full"))``);
2. body shape (``422``) and the request itself: method, absolute http(s)
   URL, no CR/LF in headers, no ``{placeholder}`` left unfilled (``422``);
3. active session and storage engines (``409``/``503``);
4. the strict target-policy gate on the FINAL URL **and** the ``Host``
   header verdict - for EVERY token, ``full`` included (``409``/``422``
   with :class:`TargetBlockedDetail`);
5. the endpoint row exists (``404``);
6. send (``502`` when there is no answer; nothing is stored then).
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field

from pwnproxy.services.cartographer.capture import (
    CaptureBadRequest,
    CaptureError,
    CaptureNotFound,
    CaptureRequest,
    CaptureSendError,
    find_captured_session,
    run_capture,
    validate_headers,
    validate_method,
    validate_url,
)
from pwnproxy.services.cartographer.storage import CartographerStorage
from pwnproxy.transport.rest.auth import require_scope
from pwnproxy.transport.rest.cartographer import (
    _NO_ENGINE_DETAIL,
    _NO_SESSION_DETAIL,
    _resolve_session,
)
from pwnproxy.transport.rest.crawler import (
    TargetBlockedDetail,
    enforce_single_target_policy,
)
from pwnproxy.transport.rest.scope_gate import SCOPE_GATE_RESPONSES

router = APIRouter(prefix="/api/v1/cartographer", tags=["cartographer"])

#: The URL query too long is refused before parsing.
_MAX_URL_LENGTH = 8192

#: Structured refusal detail tags of this surface (never echo the input).
_DETAIL_BAD_REQUEST = "invalid_request"


class CaptureSessionResponse(BaseModel):
    """What ``GET /cartographer/capture-session`` answers (never a value)."""

    model_config = ConfigDict(extra="allow")

    available: bool
    flow_id: int | None = None
    captured_at: str | None = None
    header_names: list[str] = Field(default_factory=list)


class CaptureRequestModel(BaseModel):
    """Body of ``POST /cartographer/capture`` (strict: extra fields 422).

    The route is named by its row identity (what a map row publishes):
    ``row_method``, ``row_host``, ``row_path_template`` and
    ``row_operation_key``. The request actually sent has its own ``method``,
    ``url``, ``headers`` and ``body`` (the person may edit them).
    """

    model_config = ConfigDict(extra="forbid")

    row_method: str = Field(min_length=1, max_length=16)
    row_host: str = Field(min_length=1, max_length=512)
    row_path_template: str = Field(min_length=1, max_length=_MAX_URL_LENGTH)
    row_operation_key: str = Field(default="", max_length=512)
    method: str = Field(min_length=1, max_length=16)
    url: str = Field(min_length=1, max_length=_MAX_URL_LENGTH)
    headers: dict[str, str] = Field(default_factory=dict)
    body: str | None = None
    use_captured_session: bool = False


class CaptureResponse(BaseModel):
    """Answer of ``POST /cartographer/capture`` (published fields only)."""

    model_config = ConfigDict(extra="allow")

    flow_id: int
    status_code: int
    elapsed_ms: float
    kind: str
    evidence: str
    observed_statuses: list[int]
    used_session: bool
    route_updated: bool


def _resolve_capture_storage(request: Request) -> tuple[CartographerStorage, Any, Any, str]:
    """``(cartographer storage, traffic engine, hook bus, session name)``.

    Same session/engine gates as ``/map``: ``409`` without an active session,
    ``503`` when either engine is missing (the capture stores the flow in the
    session traffic database, so both are required).
    """
    mgr, session_name = _resolve_session(request)
    get_cartographer_engine = getattr(mgr, "get_cartographer_engine", None)
    cartographer_engine: Any = (
        get_cartographer_engine()
        if callable(get_cartographer_engine)
        else getattr(request.app.state, "cartographer_engine", None)
    )
    if cartographer_engine is None:
        raise HTTPException(status_code=503, detail=_NO_ENGINE_DETAIL)
    get_traffic_engine = getattr(mgr, "get_traffic_engine", None)
    traffic_engine: Any = (
        get_traffic_engine()
        if callable(get_traffic_engine)
        else getattr(request.app.state, "traffic_engine", None)
    )
    if traffic_engine is None:
        raise HTTPException(status_code=503, detail=_NO_ENGINE_DETAIL)
    hook_bus = getattr(request.app.state, "hook_bus", None)
    return (
        CartographerStorage(cartographer_engine),
        traffic_engine,
        hook_bus,
        session_name,
    )


def _host_header(headers: dict[str, str]) -> str | None:
    """Value of the ``Host`` header (any case), or ``None`` when absent."""
    for name, value in headers.items():
        if name.lower() == "host":
            return value
    return None


def _enforce_capture_host_header(request: Request, url: str, host_header: str | None) -> None:
    """Refuse a ``Host`` header that violates the scope (``409``/``422``).

    Mirrors :func:`pwnproxy.transport.rest.repeater._enforce_host_header` with
    this surface's own job label: the verdict runs for EVERY token (a ``full``
    token included), after the URL verdict, and a live OOB DNS canary ``Host``
    is the only allowed divergence.
    """
    from pwnproxy.services.session.host_judgment import judge_host_header
    from pwnproxy.services.session.target_policy import TARGET_OUT_OF_SCOPE, TARGET_SCOPE_OFF
    from pwnproxy.transport.rest.crawler import _raise_target_blocked, _target_policy_scope
    from pwnproxy.transport.rest.plugins import _dns_domain

    if not host_header or not host_header.strip():
        return
    scope = _target_policy_scope(request)
    if scope is None:
        _raise_target_blocked(request, "cartographer_capture", TARGET_SCOPE_OFF, [])
        return
    reason = judge_host_header(scope, url, host_header, _dns_domain())
    if reason is None:
        return
    blocked: list[str] = []
    if reason == TARGET_OUT_OF_SCOPE:
        parsed = urlsplit(url)
        blocked = [f"{parsed.scheme}://{host_header.strip()}{parsed.path}"]
    _raise_target_blocked(request, "cartographer_capture", reason, blocked)


def _raise_bad_request(message: str) -> None:
    raise HTTPException(
        status_code=422,
        detail={"reason": _DETAIL_BAD_REQUEST, "message": message},
    )


@router.get(
    "/capture-session",
    response_model=CaptureSessionResponse,
    dependencies=[Depends(require_scope("full"))],
)
async def get_capture_session(
    request: Request,
    url: str = Query(..., min_length=1, max_length=_MAX_URL_LENGTH),
) -> CaptureSessionResponse:
    """Captured credentials of the exact origin of *url* (names only)."""
    try:
        parsed_url = validate_url(url)
    except CaptureBadRequest as exc:
        _raise_bad_request(str(exc))
        raise  # unreachable; keeps type checkers happy
    traffic_engine = await _resolve_traffic_engine(request)
    captured = await find_captured_session(traffic_engine, parsed_url)
    if captured is None:
        return CaptureSessionResponse(available=False)
    public = captured.public()
    return CaptureSessionResponse(**public)


async def _resolve_traffic_engine(request: Request) -> Any:
    """Traffic engine of the active session (``409``/``503`` on the gate)."""
    mgr = getattr(request.app.state, "session_manager", None)
    if mgr is not None and not mgr.has_active_session:
        raise HTTPException(status_code=409, detail=_NO_SESSION_DETAIL)
    get_traffic_engine = getattr(mgr, "get_traffic_engine", None)
    traffic_engine: Any = (
        get_traffic_engine()
        if callable(get_traffic_engine)
        else getattr(request.app.state, "traffic_engine", None)
    )
    if traffic_engine is None:
        raise HTTPException(status_code=503, detail=_NO_ENGINE_DETAIL)
    return traffic_engine


@router.post(
    "/capture",
    response_model=CaptureResponse,
    responses=SCOPE_GATE_RESPONSES,
    dependencies=[Depends(require_scope("full"))],
)
async def capture_flow(request: Request, body: CaptureRequestModel) -> CaptureResponse:
    """Send one route's request, store it as a flow and update the row.

    Validation order (see the module docstring): token scope, request shape
    (``422``), session/engines (``409``/``503``), strict target-policy gate on
    the FINAL URL and the ``Host`` header for every token (``409``/``422``),
    the row exists (``404``), then the send (``502`` on a transport error -
    nothing is stored).
    """
    try:
        method = validate_method(body.method)
        url = validate_url(body.url)
        headers = validate_headers(body.headers)
    except CaptureBadRequest as exc:
        _raise_bad_request(str(exc))
        raise  # unreachable

    storage, traffic_engine, hook_bus, session_name = _resolve_capture_storage(request)

    # Scope gate on the FINAL URL and on the Host header, for ALL tokens (a
    # full token included): the capture is self-generated traffic and must
    # stay in scope, and a Host header may not name another host.
    enforce_single_target_policy(request, url, "cartographer_capture")
    _enforce_capture_host_header(request, url, _host_header(headers))

    capture_request = CaptureRequest(
        row_method=body.row_method.strip().upper(),
        row_host=body.row_host.strip(),
        row_path_template=body.row_path_template,
        row_operation_key=body.row_operation_key,
        method=method,
        url=url,
        headers=headers,
        body=body.body,
        use_captured_session=body.use_captured_session,
    )
    try:
        result = await run_capture(
            request=capture_request,
            storage=storage,
            traffic_engine=traffic_engine,
            hook_bus=hook_bus,
            session_id=session_name or None,
        )
    except CaptureNotFound as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except CaptureBadRequest as exc:
        _raise_bad_request(str(exc))
        raise  # unreachable
    except CaptureSendError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except CaptureError as exc:  # pragma: no cover - defensive
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    return CaptureResponse(**result.public())


# Re-export for the OpenAPI response list: the capture answers the same
# structured TargetBlockedDetail as the other scope-gated routes.
__all__ = ["router", "TargetBlockedDetail"]
