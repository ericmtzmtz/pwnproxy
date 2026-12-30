from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ConfigDict

from pwnproxy.shared.worker_process import WorkerStartCancelled, WorkerStartError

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


@router.get("/proxy/status", response_model=ProxyStatusResponse)
async def proxy_status(request: Request):
    proxy = _get_proxy(request)
    sm = _get_session_manager(request)
    starting = getattr(proxy, "starting", False)
    last_error = getattr(proxy, "last_error", None)
    return {
        "capture_enabled": sm.proxy_config.capture_enabled,
        "running": proxy.running,
        "starting": starting if isinstance(starting, bool) else False,
        "last_error": last_error if isinstance(last_error, str) else None,
        "host": sm.proxy_config.host,
        "port": sm.proxy_config.port,
        "ssl_insecure": sm.proxy_config.ssl_insecure,
        "upstream": sm.proxy_config.upstream,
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
