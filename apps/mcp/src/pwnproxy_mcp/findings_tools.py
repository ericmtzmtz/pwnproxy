"""Findings tools: list and delete scanner findings.

Split out of ``server.py`` following the ``flow_tools.py`` pattern:
``get_client``/``_ok`` are injected so this module never imports ``server``."""

from __future__ import annotations


def register_findings_tools(mcp, *, get_client, _ok) -> None:
    """Register the findings tools on a FastMCP instance."""
    @mcp.tool()
    async def list_findings(scanner: str = "", severity: str = "", limit: int = 50, offset: int = 0) -> str:
        if scanner:
            return _ok(await get_client().get(f"/findings/{scanner}", params={"severity": severity, "limit": limit, "offset": offset}))
        return _ok(await get_client().get("/findings", params={"severity": severity, "limit": limit, "offset": offset}))

    @mcp.tool()
    async def delete_finding(scanner: str, finding_id: str) -> str:
        return _ok(await get_client().delete(f"/findings/{scanner}/{finding_id}"))
