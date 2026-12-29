import logging
from typing import Any

from fastapi import APIRouter, Request
from pydantic import BaseModel, ConfigDict, Field

from pwnproxy.plugins.core.loader import PluginLoader
from pwnproxy.shared.ports import DEFAULT_PROXY_PORT

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1", tags=["health"])


class HealthResponse(BaseModel):
    model_config = ConfigDict(extra="allow")

    status: str = "ok"
    version: str | None = None
    checks: dict[str, Any] = Field(default_factory=dict)


def _get_version() -> str:
    try:
        from importlib.metadata import version
        return version("pwnproxy")
    except Exception:
        return "0.1.0"


def _registered_proxy_engine(request: Request):
    """The proxy engine the session manager registered, if any."""
    sm = getattr(request.app.state, "session_manager", None)
    if sm is not None:
        getter = getattr(sm, "get_proxy_engine", None)
        if callable(getter):
            return getter()
    return getattr(request.app.state, "proxy_engine", None)


@router.get("/health", response_model=HealthResponse)
async def health_check(request: Request):
    proxy_port = getattr(request.app.state, "proxy_port", DEFAULT_PROXY_PORT)

    # The engine's own state is the truth; /health is public, so it only
    # ever says whether the proxy accepts connections, is starting, or is
    # not running — never the failure reason (that lives in /proxy/status).
    proxy_engine = _registered_proxy_engine(request)
    if proxy_engine is not None and getattr(proxy_engine, "running", False) is True:
        proxy_check = {
            "status": "ok",
            "message": "Proxy is accepting connections",
            "port": proxy_port,
        }
    elif proxy_engine is not None and getattr(proxy_engine, "starting", False) is True:
        proxy_check = {
            "status": "down",
            "message": "Proxy is starting",
            "port": proxy_port,
        }
    else:
        proxy_check = {
            "status": "down",
            "message": "Proxy is not running",
            "port": proxy_port,
        }

    loader: PluginLoader | None = getattr(request.app.state, "plugin_loader", None)
    scanner_names = []
    plugin_names = []
    if loader is not None:
        active = loader.list_active()
        scanner_names = [p["name"] for p in active if p.get("category") == "scanner" and not p.get("disabled")]
        plugin_names = [p["name"] for p in active]

    checks = {
        "api": {"status": "ok", "message": "API is running"},
        "proxy": proxy_check,
        "scanners": {
            "status": "ok" if scanner_names else "degraded",
            "count": len(scanner_names),
            "active": scanner_names,
            "message": f"{len(scanner_names)} scanner(s) loaded" if scanner_names else "No scanners loaded",
        },
        "plugins": {
            "status": "ok",
            "count": len(plugin_names),
            "active": plugin_names,
            "message": f"{len(plugin_names)} plugin(s) loaded",
        },
    }

    overall = "ok"
    for _name, check in checks.items():
        if check["status"] == "down":
            overall = "degraded"
            break

    return {
        "status": overall,
        "version": _get_version(),
        "checks": checks,
    }
