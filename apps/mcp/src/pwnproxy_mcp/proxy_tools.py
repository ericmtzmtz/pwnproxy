"""Proxy engine tools: status traffic toggle and listener control.

Split out of ``server.py`` following the ``flow_tools.py`` pattern:
``get_client``/``_ok`` are injected so this module never imports ``server``."""

from __future__ import annotations


def register_proxy_tools(mcp, *, get_client, _ok) -> None:
    """Register the proxy tools on a FastMCP instance."""
    @mcp.tool()
    async def proxy_status() -> str:
        """Get proxy engine state (running) and capture status."""
        return _ok(await get_client().get("/proxy/status"))

    @mcp.tool()
    async def proxy_toggle() -> str:
        """Toggle traffic capture on/off (does NOT start the proxy engine; use proxy_start)."""
        return _ok(await get_client().put("/proxy/toggle"))

    @mcp.tool()
    async def proxy_start() -> str:
        """Start the proxy engine (listener) with the active session's config and scope."""
        return _ok(await get_client().post("/proxy/start"))

    @mcp.tool()
    async def proxy_stop() -> str:
        """Stop the proxy engine (listener)."""
        return _ok(await get_client().post("/proxy/stop"))

    @mcp.tool()
    async def proxy_restart() -> str:
        """Restart the proxy engine (listener) with the active session's config and scope."""
        return _ok(await get_client().post("/proxy/restart"))
