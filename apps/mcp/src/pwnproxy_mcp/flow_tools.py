"""Tactical flow tools: surgical search and captured-flow replay.

Kept out of ``server.py`` (already big) on purpose: the FastMCP registration,
the JSON-RPC builders and the compact view live here, and ``server.py`` only
wires them. Both MCP paths — the FastMCP tool and ``handle_call`` — go through
the same functions, so they can never drift apart.
"""

from __future__ import annotations

from typing import Any


def build_flow_search_params(
    *,
    host: str | None = None,
    path_contains: str | None = None,
    method: str | None = None,
    status_code: int | None = None,
    limit: int = 50,
    offset: int = 0,
) -> dict[str, Any]:
    """Build the ``GET /flows`` query params shared by both MCP paths.

    Empty optionals are omitted, so an unfiltered request carries no empty
    filter values and ``since_id``/``limit``/``offset`` behave as before.
    """
    params: dict[str, Any] = {"limit": limit, "offset": offset}
    if host:
        params["host"] = host
    if path_contains:
        params["path_contains"] = path_contains
    if method:
        params["method"] = method
    if status_code is not None:
        params["status_code"] = status_code
    return params


def build_replay_flow_body(
    *,
    flow_id: int,
    method: str | None = None,
    url: str | None = None,
    path: str | None = None,
    header_overrides: dict | None = None,
    json_patch: dict | None = None,
    body: str | None = None,
    save_tab: bool = False,
    tab_name: str | None = None,
    keep_content_length: bool = False,
) -> dict[str, Any]:
    """Build the ``POST /repeater/replay-flow`` body shared by both MCP paths.

    Only the mutations the agent actually sent travel on the wire: every
    other key is omitted, so the API replays the captured flow untouched.
    ``keep_content_length`` is additive (change ``raw-wire-transport``):
    the default ``False`` leaves the payload byte-identical to the
    pre-change contract (the API drops or recomputes the Content-Length);
    the flag rides only when opted into.
    """
    payload: dict[str, Any] = {"flow_id": flow_id}
    for key, value in (
        ("method", method),
        ("url", url),
        ("path", path),
        ("header_overrides", header_overrides),
        ("json_patch", json_patch),
        ("body", body),
        ("tab_name", tab_name),
    ):
        if value is not None:
            payload[key] = value
    if save_tab:
        payload["save_tab"] = True
    if keep_content_length:
        payload["keep_content_length"] = True
    return payload


def compact_flow(flow: dict) -> dict:
    """One line per flow: enough to *find* the flow, never its bodies.

    ``content_type`` comes from the response headers; ``response_length`` is
    the captured response body length (a hint, not the content).
    """
    content_type = None
    for name, value in (flow.get("response_headers") or {}).items():
        if name.lower() == "content-type":
            content_type = value
            break
    response_body = flow.get("response_body")
    return {
        "id": flow.get("id"),
        "method": flow.get("method"),
        "url": flow.get("url"),
        "status_code": flow.get("status_code"),
        "content_type": content_type,
        "response_length": len(response_body) if response_body is not None else None,
        "timestamp": flow.get("timestamp"),
    }


def compact_flows(flows: Any) -> Any:
    """Compact a ``GET /flows`` list; an API error dict passes through as-is."""
    if isinstance(flows, list):
        return [compact_flow(flow) for flow in flows]
    return flows


async def call_search_flows(client, arguments: dict) -> Any:
    """``search_flows`` for both MCP paths: filtered fetch + compact view."""
    result = await client.get(
        "/flows",
        params=build_flow_search_params(
            host=arguments.get("host"),
            path_contains=arguments.get("path_contains"),
            method=arguments.get("method"),
            status_code=arguments.get("status_code"),
            limit=arguments.get("limit", 25),
            offset=arguments.get("offset", 0),
        ),
    )
    return compact_flows(result)


async def call_replay_flow(client, arguments: dict) -> Any:
    """``replay_flow`` for both MCP paths: mutation body -> replay endpoint."""
    return await client.post(
        "/repeater/replay-flow", json=build_replay_flow_body(
            flow_id=arguments["flow_id"],
            method=arguments.get("method"),
            url=arguments.get("url"),
            path=arguments.get("path"),
            header_overrides=arguments.get("header_overrides"),
            json_patch=arguments.get("json_patch"),
            body=arguments.get("body"),
            save_tab=arguments.get("save_tab", False),
            tab_name=arguments.get("tab_name"),
            keep_content_length=arguments.get("keep_content_length", False),
        )
    )


def register_flow_tools(mcp, *, get_client, ok) -> None:
    """Register the tactical flow tools on a FastMCP instance.

    ``get_client``/``ok`` are injected so this module never imports ``server``
    (no circular import) and the tools resolve the client when they run, like
    every other tool in ``_register_tools``.
    """

    @mcp.tool()
    async def list_flows(
        limit: int = 50,
        offset: int = 0,
        host: str | None = None,
        path_contains: str | None = None,
        method: str | None = None,
        status_code: int | None = None,
    ) -> str:
        """List proxied flows (full detail). Use search_flows for the compact tactical view."""
        return ok(
            await get_client().get(
                "/flows",
                params=build_flow_search_params(
                    host=host,
                    path_contains=path_contains,
                    method=method,
                    status_code=status_code,
                    limit=limit,
                    offset=offset,
                ),
            )
        )

    @mcp.tool()
    async def get_flow(flow_id: int) -> str:
        return ok(await get_client().get(f"/flows/{flow_id}"))

    @mcp.tool()
    async def delete_flow(flow_id: int) -> str:
        return ok(await get_client().delete(f"/flows/{flow_id}"))

    @mcp.tool()
    async def search_flows(
        host: str | None = None,
        path_contains: str | None = None,
        method: str | None = None,
        status_code: int | None = None,
        limit: int = 25,
        offset: int = 0,
    ) -> str:
        """Search captured flows surgically — the entry point into millions of flows.

        Filters (all optional, combinable): ``host`` (case-insensitive hostname
        substring, e.g. "studio.arc.io"), ``path_contains`` (case-insensitive
        path/query substring, e.g. "/api/sandbox"), ``method`` (exact, e.g.
        "POST"), ``status_code`` (exact, e.g. 401).

        Returns a compact view per flow (id, method, url, status_code,
        content_type, response_length, timestamp) — never full bodies, so the
        context window stays free. Use ``get_flow(flow_id)`` for the full
        request/response of one hit.

        Examples:
        - search_flows(host="arc.io", method="POST")
        - search_flows(path_contains="/api/sandbox", status_code=401, limit=10)
        """
        return ok(
            await call_search_flows(
                get_client(),
                {
                    "host": host,
                    "path_contains": path_contains,
                    "method": method,
                    "status_code": status_code,
                    "limit": limit,
                    "offset": offset,
                },
            )
        )

    @mcp.tool()
    async def replay_flow(
        flow_id: int,
        method: str | None = None,
        url: str | None = None,
        path: str | None = None,
        header_overrides: dict | None = None,
        json_patch: dict | None = None,
        body: str | None = None,
        save_tab: bool = False,
        tab_name: str | None = None,
        keep_content_length: bool = False,
    ) -> str:
        """Re-send a captured flow with surgical mutations — the exploitation workhorse.

        The captured session (cookies, Authorization, CSRF headers) is re-sent
        server-side: you never see or touch the raw secrets, and the answer
        never echoes them. Only the mutations you pass are applied; the rest
        of the captured request travels untouched.

        Examples:
        - IDOR: replay_flow(flow_id=42, path="/api/users/other_id")
        - Shadow route on the captured host (keeps scheme://netloc and all
          captured headers): replay_flow(flow_id=42, path="/api/entity-secret")
        - Auth bypass: replay_flow(flow_id=42,
          header_overrides={"Authorization": None, "Cookie": None})
        - Mass assignment / ghost field: replay_flow(flow_id=42,
          json_patch={"isPro": True}) or nested: json_patch={"data.urlId": "victim"}

        ``method``/``url`` replace the request line (``url`` must be http(s));
        ``path`` replaces only path+query. ``header_overrides`` maps a header
        name (case-insensitive) to a new value or ``None`` to delete it.
        ``json_patch`` clones the captured JSON body and applies dotted keys
        ("data.urlId"); it is mutually exclusive with ``body`` (422).
        ``save_tab=True`` also stores the request in a Repeater tab so the
        user sees the evidence in the Web UI. ``keep_content_length=True``
        lets the captured Content-Length travel as written instead of being
        dropped or recomputed (additive flag, default keeps today's
        behaviour). 404 = unknown ``flow_id``.

        Scope rule (no exceptions, every token): the session scope must be
        ON with at least one include rule covering the FINAL url (after
        your ``url``/``path`` mutation). Otherwise the API refuses with
        ``409`` (scope off / no include rules) or ``422`` (out of scope)
        before creating any task or tab and before the captured cookies or
        Authorization are sent anywhere.
        """
        return ok(
            await call_replay_flow(
                get_client(),
                {
                    "flow_id": flow_id,
                    "method": method,
                    "url": url,
                    "path": path,
                    "header_overrides": header_overrides,
                    "json_patch": json_patch,
                    "body": body,
                    "save_tab": save_tab,
                    "tab_name": tab_name,
                    "keep_content_length": keep_content_length,
                },
            )
        )