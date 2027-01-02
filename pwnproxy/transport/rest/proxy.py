import logging

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, StrictBool

from pwnproxy.shared.flow_filter import FlowFilter
from pwnproxy.shared.worker_process import WorkerStartCancelled, WorkerStartError
from pwnproxy.transport.rest.auth import require_scope

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1", tags=["proxy"])


class ProxyStatusResponse(BaseModel):
    model_config = ConfigDict(extra="allow")

    capture_enabled: bool = False
    running: bool = False
    starting: bool = False
    last_error: str | None = None
    host: str | None = None
    port: int | None = None
    ssl_insecure: bool | None = None
    upstream: str | None = None
    auto_scan_enabled: bool = False
    auto_scan_allowed: bool = False
    auto_scan_blocked_reason: str | None = None


class ProxyAutoScanRequest(BaseModel):
    """Body of ``PUT /api/v1/proxy/auto-scan``: a JSON boolean, nothing else."""

    enabled: StrictBool


class ProxyAutoScanResponse(BaseModel):
    model_config = ConfigDict(extra="allow")

    enabled: bool = False
    allowed: bool = False
    blocked_reason: str | None = None


class ProxyToggleResponse(BaseModel):
    model_config = ConfigDict(extra="allow")

    capture_enabled: bool = False


class ProxyStopResponse(BaseModel):
    model_config = ConfigDict(extra="allow")

    success: bool = True
    running: bool = False


def _get_session_manager(request: Request):
    sm = getattr(request.app.state, "session_manager", None)
    if not sm:
        raise HTTPException(status_code=503, detail="Session manager not available")
    return sm


def _get_proxy(request: Request):
    sm = _get_session_manager(request)
    proxy = sm.get_proxy_engine()
    if not proxy:
        raise HTTPException(status_code=503, detail="Proxy not available")
    return proxy


def _auto_scan_verdict(sm) -> tuple[bool, str | None]:
    """``(allowed, reason)`` for the auto-scan, from the main-process filter.

    The filter is the one holder that knows the whole rule (env brake, the
    per-session switch and the scope), so the answer is asked there and never
    recomputed here. When the boot wiring left no filter, a filter over the
    live scope with the manager's switch is built on the spot (not cached:
    there is no holder to keep in sync); a manager that cannot even be asked
    claims nothing is blocked, the same defensive edge ``/workers`` uses.
    """
    flow_filter = getattr(sm, "flow_filter", None)
    if not isinstance(flow_filter, FlowFilter):
        try:
            flow_filter = FlowFilter(
                sm.scope,
                scope_provider=sm.get_scope,
                auto_scan_provider=lambda: sm.proxy_config.auto_scan_enabled,
            )
        except (AttributeError, TypeError) as exc:
            logger.warning("proxy: could not read the auto-scan rule: %s", exc)
            return False, None
    # ``active_scan_blocked_reason`` is the global gate (env brake, switch,
    # scope sentences) and ``active_scan_allowed`` is its shorthand — never
    # ``allow_active_scan(url)``: that one also judges a concrete URL, which
    # a status endpoint does not have.
    try:
        blocked_reason = flow_filter.active_scan_blocked_reason()
    except (AttributeError, TypeError) as exc:
        logger.warning("proxy: could not read the auto-scan rule: %s", exc)
        return False, None
    if blocked_reason is not None and not isinstance(blocked_reason, str):
        # A stand-in scope answered a non-sentence: claim nothing.
        return False, None
    return blocked_reason is None, blocked_reason


@router.get("/proxy/status", response_model=ProxyStatusResponse)
async def proxy_status(request: Request):
    proxy = _get_proxy(request)
    sm = _get_session_manager(request)
    starting = getattr(proxy, "starting", False)
    last_error = getattr(proxy, "last_error", None)
    auto_scan_allowed, auto_scan_blocked_reason = _auto_scan_verdict(sm)
    return {
        "capture_enabled": sm.proxy_config.capture_enabled,
        "running": proxy.running,
        "starting": starting if isinstance(starting, bool) else False,
        "last_error": last_error if isinstance(last_error, str) else None,
        "host": sm.proxy_config.host,
        "port": sm.proxy_config.port,
        "ssl_insecure": sm.proxy_config.ssl_insecure,
        "upstream": sm.proxy_config.upstream,
        "auto_scan_enabled": bool(sm.proxy_config.auto_scan_enabled),
        "auto_scan_allowed": auto_scan_allowed,
        "auto_scan_blocked_reason": auto_scan_blocked_reason,
    }


def _propagate_capture(request: Request, sm, enabled: bool) -> None:
    """Apply a capture toggle to every live holder, without a restart.

    The subprocess worker receives ``capture.updated`` over its stdin
    control channel (``ProxyProcess.send_capture_update``); the embedded
    engine and the main-process filter hot-swap via
    ``FlowFilter.set_capture_enabled``. The persisted ``proxy_config``
    value is the fallback for the next start, so a toggle issued while
    the worker is down is not lost.
    """
    filters: list = []

    def _add_filter(candidate) -> None:
        if candidate is not None and candidate not in filters:
            filters.append(candidate)

    _add_filter(getattr(sm, "flow_filter", None))
    proxy = None
    get_proxy = getattr(sm, "get_proxy_engine", None)
    if callable(get_proxy):
        proxy = get_proxy()
    if proxy is not None:
        _add_filter(getattr(proxy, "flow_filter", None))
        send_capture = getattr(proxy, "send_capture_update", None)
        if callable(send_capture):
            send_capture(enabled)
        set_capture = getattr(proxy, "set_capture_enabled", None)
        if callable(set_capture):
            set_capture(enabled)
    intercept = getattr(request.app.state, "interceptor_controller", None)
    addon = getattr(intercept, "_addon", None) if intercept is not None else None
    _add_filter(getattr(addon, "_flow_filter", None) if addon is not None else None)
    for flow_filter in filters:
        set_enabled = getattr(flow_filter, "set_capture_enabled", None)
        if callable(set_enabled):
            set_enabled(enabled)


@router.put("/proxy/toggle", response_model=ProxyToggleResponse)
async def proxy_toggle(request: Request):
    sm = _get_session_manager(request)
    sm.proxy_config.capture_enabled = not sm.proxy_config.capture_enabled
    sm.mark_unsaved()
    _propagate_capture(request, sm, bool(sm.proxy_config.capture_enabled))
    return {"capture_enabled": sm.proxy_config.capture_enabled}


def _propagate_auto_scan(request: Request, sm, enabled: bool) -> None:
    """Apply the auto-scan switch to every live holder, without a restart.

    Mirrors ``_propagate_capture``: the subprocess worker receives
    ``auto_scan.updated`` over its stdin control channel
    (``ProxyProcess.send_auto_scan_update``); the main-process filter, the
    embedded engine's filter and the interceptor addon hot-swap via
    ``FlowFilter.set_auto_scan_enabled`` (a holder wired with an
    ``auto_scan_provider`` already reads the switch from the manager, and the
    local field is ignored then). Nothing here needs the proxy to be running.
    """
    filters: list = []

    def _add_filter(candidate) -> None:
        if candidate is not None and candidate not in filters:
            filters.append(candidate)

    _add_filter(getattr(sm, "flow_filter", None))
    proxy = None
    get_proxy = getattr(sm, "get_proxy_engine", None)
    if callable(get_proxy):
        proxy = get_proxy()
    if proxy is not None:
        _add_filter(getattr(proxy, "flow_filter", None))
        send_auto_scan = getattr(proxy, "send_auto_scan_update", None)
        if callable(send_auto_scan):
            send_auto_scan(enabled)
        set_auto_scan = getattr(proxy, "set_auto_scan_enabled", None)
        if callable(set_auto_scan):
            set_auto_scan(enabled)
    intercept = getattr(request.app.state, "interceptor_controller", None)
    addon = getattr(intercept, "_addon", None) if intercept is not None else None
    _add_filter(getattr(addon, "_flow_filter", None) if addon is not None else None)
    for flow_filter in filters:
        set_enabled = getattr(flow_filter, "set_auto_scan_enabled", None)
        if callable(set_enabled):
            set_enabled(enabled)


@router.put(
    "/proxy/auto-scan",
    response_model=ProxyAutoScanResponse,
    dependencies=[Depends(require_scope("full"))],
)
async def proxy_auto_scan(request: Request, body: ProxyAutoScanRequest):
    """Turn the per-session proxy auto-scan switch on or off.

    Works with the proxy stopped (it only writes the config every next start
    reads and notifies whatever holder is live). The value is persisted to the
    session's ``proxy.json`` right away, so a switch turned off never comes
    back on after a crash or a kill; with no active session there is no file,
    it is only remembered until a session is created or loaded.
    """
    sm = _get_session_manager(request)
    enabled = bool(body.enabled)
    sm.proxy_config.auto_scan_enabled = enabled
    sm.mark_unsaved()
    if getattr(sm, "has_active_session", False):
        await sm.save()
    _propagate_auto_scan(request, sm, enabled)
    allowed, blocked_reason = _auto_scan_verdict(sm)
    return {
        "enabled": bool(sm.proxy_config.auto_scan_enabled),
        "allowed": allowed,
        "blocked_reason": blocked_reason,
    }


def _build_proxy_params(sm):
    """Build parameters for proxy start/restart, passing full scope config as JSON."""
    return sm.proxy_launch_params()


@router.post("/proxy/start", response_model=ProxyStatusResponse)
async def proxy_start(request: Request):
    sm = _get_session_manager(request)
    proxy = _get_proxy(request)
    db_path, scope_json = _build_proxy_params(sm)
    try:
        await proxy.start(sm.proxy_config, db_path=db_path, scope_json=scope_json)
    except WorkerStartCancelled as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except WorkerStartError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    return await proxy_status(request)


@router.post("/proxy/stop", response_model=ProxyStopResponse)
async def proxy_stop(request: Request):
    proxy = _get_proxy(request)
    await proxy.stop()
    return {"success": True, "running": False}


@router.post("/proxy/restart", response_model=ProxyStatusResponse)
async def proxy_restart(request: Request):
    sm = _get_session_manager(request)
    proxy = _get_proxy(request)
    db_path, scope_json = _build_proxy_params(sm)
    try:
        await proxy.restart(sm.proxy_config, db_path=db_path, scope_json=scope_json)
    except WorkerStartCancelled as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except WorkerStartError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    return await proxy_status(request)
