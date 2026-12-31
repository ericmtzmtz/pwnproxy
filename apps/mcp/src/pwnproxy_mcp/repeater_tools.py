"""Repeater tools: send a raw request and list tabs.

Split out of ``server.py`` following the ``flow_tools.py`` pattern:
``get_client``/``_ok`` are injected so this module never imports ``server``
(the raw-wire probe lives in ``raw_tools.py``)."""

from __future__ import annotations


def register_repeater_tools(mcp, *, get_client, _ok) -> None:
    """Register the repeater tools on a FastMCP instance."""
    @mcp.tool()
    async def repeater_send(raw_request: str, tab_id: int = 0) -> str:
        """Send a raw HTTP request via the Repeater (standard httpx mode).

        Scope rule: this server's token is never ``full``, so the request
        only goes out when the session scope is ON with at least one
        include rule covering the resolved target URL and every ``Host``
        header of the request (judged as ``<scheme>://<Host><path>`` through
        the same rule; only a live OOB DNS canary ``Host`` is exempt).
        Otherwise the API refuses before creating any task or opening a
        connection: ``409`` (scope off / no include rules) or ``422`` (target
        or ``Host`` out of scope), with the refusal sentence in the detail.
        """
        return _ok(await get_client().post("/repeater/send", json={"raw_request": raw_request, "tab_id": tab_id}))

    @mcp.tool()
    async def list_repeater_tabs() -> str:
        return _ok(await get_client().get("/repeater/tabs"))
