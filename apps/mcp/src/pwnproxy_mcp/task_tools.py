"""Task tools: list, read and cancel background tasks.

Split out of ``server.py`` following the ``flow_tools.py`` pattern:
``get_client``/``_ok`` are injected so this module never imports ``server``."""

from __future__ import annotations


def register_task_tools(mcp, *, get_client, _ok) -> None:
    """Register the task tools on a FastMCP instance."""
    @mcp.tool()
    async def list_tasks(type: str = "") -> str:
        params = {"type": type} if type else {}
        return _ok(await get_client().get("/tasks", params=params))

    @mcp.tool()
    async def get_task(task_id: str) -> str:
        return _ok(await get_client().get(f"/tasks/{task_id}"))

    @mcp.tool()
    async def cancel_task(task_id: str) -> str:
        return _ok(await get_client().post(f"/tasks/{task_id}/cancel"))
