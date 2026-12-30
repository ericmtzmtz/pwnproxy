"""Session and scope tools.

Split out of ``server.py`` following the ``flow_tools.py`` pattern:
``get_client``/``_ok`` are injected so this module never imports ``server``."""

from __future__ import annotations


def register_session_tools(mcp, *, get_client, _ok) -> None:
    """Register the session/scope tools on a FastMCP instance."""
    @mcp.tool()
    async def list_sessions() -> str:
        return _ok(await get_client().get("/sessions"))

    @mcp.tool()
    async def create_session(name: str) -> str:
        return _ok(await get_client().post("/sessions/manage", json={"action": "create", "name": name}))

    @mcp.tool()
    async def switch_session(name: str) -> str:
        return _ok(await get_client().post("/sessions/manage", json={"action": "load", "name": name}))

    @mcp.tool()
    async def get_active_session() -> str:
        """The session currently active ({"name": ...}; name is null when none is loaded)."""
        return _ok(await get_client().get("/sessions/active"))

    @mcp.tool()
    async def get_scope() -> str:
        return _ok(await get_client().get("/sessions/scope"))

    @mcp.tool()
    async def update_scope(in_scope: list[str] | None = None, out_of_scope: list[str] | None = None, enabled: bool = True) -> str:
        return _ok(await get_client().put("/sessions/scope", json={"in_scope": in_scope or [], "out_of_scope": out_of_scope or [], "enabled": enabled}))
