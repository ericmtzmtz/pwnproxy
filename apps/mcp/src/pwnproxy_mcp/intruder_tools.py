"""Intruder tools: launch an attack and read its results.

Split out of ``server.py`` following the ``flow_tools.py`` pattern: the
FastMCP registration, the JSON-RPC body builder and the call live here, and
``server.py`` only wires them. Both MCP paths go through
:func:`build_intruder_body`, which is exactly the ``POST /intruder/run``
contract the REST API declares (``raw_request`` with its ``§markers§``,
``wordlist_path``, ``mode``, ``concurrency``) — the shape the Web UI sends.
The old ``{url, payload_positions, wordlist}`` body never validated (422).
"""

from __future__ import annotations

from typing import Any


def build_intruder_body(
    *,
    raw_request: str,
    wordlist_path: str,
    mode: str = "sniper",
    concurrency: int = 10,
) -> dict[str, Any]:
    """Build the ``POST /intruder/run`` body shared by both MCP paths.

    ``raw_request`` is the marked raw HTTP request (``§value§`` around each
    position the payloads replace); ``wordlist_path`` names a wordlist
    inside the server's wordlists folder (relative name or path under it —
    the API enforces the containment and answers ``400`` outside it).
    """
    return {
        "raw_request": raw_request,
        "mode": mode,
        "wordlist_path": wordlist_path,
        "concurrency": concurrency,
    }


async def call_intruder_run(client, arguments: dict) -> Any:
    """``intruder_run`` for both MCP paths: body builder -> intruder endpoint."""
    return await client.post(
        "/intruder/run",
        json=build_intruder_body(
            raw_request=arguments["raw_request"],
            wordlist_path=arguments["wordlist_path"],
            mode=arguments.get("mode", "sniper"),
            concurrency=arguments.get("concurrency", 10),
        ),
    )


def register_intruder_tools(mcp, *, get_client, _ok) -> None:
    """Register the intruder tools on a FastMCP instance.

    ``get_client``/``_ok`` are injected so this module never imports ``server``
    (no circular import) and the tools resolve the client when they run, like
    every other tool family.
    """

    @mcp.tool()
    async def intruder_run(raw_request: str, wordlist_path: str, mode: str = "sniper", concurrency: int = 10) -> str:
        """Launch an Intruder attack.

        ``raw_request`` is the full raw HTTP request with ``§markers§``
        around each position the wordlist payloads replace, e.g.
        ``"GET /?user=§admin§ HTTP/1.1\r\nHost: target\r\n\r\n"``.
        ``wordlist_path`` is a wordlist inside the server's wordlists
        folder: a bare file name (``"passwords.txt"``) or a path under
        that folder. ``mode`` is ``"sniper"`` (default) or
        ``"cluster_bomb"``. Answers ``{"attack_id", "task_id",
        "status": "running", "total"}``; poll ``get_intruder_results``.

        Scope rule: an attack only starts when the session scope is ON
        with at least one include rule covering the template target URL —
        for every token, no exceptions. The API refuses before reading any
        wordlist or creating the task (``409`` scope off / no include
        rules, ``422`` target out of scope), and each rendered payload is
        re-checked against the live scope at send time: a payload that
        lands outside the scope is reported blocked and never sent.
        """
        return _ok(await call_intruder_run(get_client(), {"raw_request": raw_request, "wordlist_path": wordlist_path, "mode": mode, "concurrency": concurrency}))

    @mcp.tool()
    async def get_intruder_results(attack_id: str) -> str:
        return _ok(await get_client().get(f"/intruder/attack/{attack_id}"))
