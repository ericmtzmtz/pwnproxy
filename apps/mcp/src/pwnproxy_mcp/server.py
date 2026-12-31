"""The pwnproxy MCP server: the agent's tools, backed by the local REST API.

The API requires ``Authorization: Bearer <token>`` on every route except
``/api/v1/health``. This package is standalone (its only requirements are ``mcp``
and ``httpx``, see ``pyproject.toml``), so it cannot import
``pwnproxy.shared.api_token``; it mirrors the two rules that matter:

* the token is the **agent** one — ``PWNPROXY_MCP_TOKEN`` when defined and
  non-empty, else ``mcp-token`` in the pwnproxy config dir (``PWNPROXY_CONFIG_DIR``
  or ``~/.pwnproxy``). ``PWNPROXY_API_TOKEN`` (``full`` scope) is never read:
  when it is the only token present the ``401`` message says the MCP ignores it;
* a ``401`` is translated into a message that names the file, the environment
  variable and the command that shows the token, never into a bare "401" or a
  connection error.

The token is read when a client is built, so rotating it is followed by
``configure(api_base=...)`` (which rebuilds the client) or a restart. Every
handler resolves the client when it runs, so ``configure`` applies to the tools
and resources registered before it.

A plugin publishes its own configuration (settings, collections, actions) and
this server exposes it through **generic** tools —one set for every plugin, no
tool per plugin—: ``plugin_schema``, ``plugin_config_get``, ``plugin_config_set``,
``plugin_collection_list``, ``plugin_collection_create``,
``plugin_collection_update``, ``plugin_collection_delete`` and ``plugin_action``.
These tools neither filter nor decide anything: they return the API's body as it
came, and an error keeps the server's ``detail`` verbatim. Because the token is
the ``agent`` one, the API answers ``403`` to a write that carries a ``secret``
field and to an action declared ``requires_scope: "full"`` — that is a scope
answer, not a business rule. Secrets are therefore never read or written from
here: ``GET`` renders them as ``{"set": true|false}`` and the ``403`` explains
where a human has to do it (the Web UI or the CLI).

Layout (split out of this module, which only wires): the transport seam is
``client.py``, the JSON-RPC declarations are ``definitions.py``, the dispatch
is ``dispatch.py``, the stdio fallback is ``stdio.py`` and the tools live in
one module per family (``proxy_tools``, ``flow_tools``, ``scan_tools``,
``task_tools``, ``cartographer_tools``, ``hunt_tools``, …), each registering
through an injected ``get_client``/``_ok`` pair like ``flow_tools`` always
did. The names below are re-exported on purpose: existing clients and tests
import the client, the builders and ``handle_call`` from here.
"""

from __future__ import annotations

import logging
import sys
from typing import Any

import httpx

from . import client as _client_module
from .cartographer_builders import (
    build_cartographer_map_params,
    build_cartographer_run_body,
    build_cartographer_tree_params,
    build_discard_body,
    build_discard_list_params,
)
from .cartographer_tools import register_cartographer_tools
from .client import (
    API_BASE,
    FULL_TOKEN_ENV,
    MCP_TOKEN_FILE,
    SESSION_NAME,
    TIMEOUT,
    TOKEN_ENV,
    MCPApiClient,
    _ok,
    auth_headers,
    config_dir,
    read_agent_token,
    token_file,
    unauthorized_message,
)
from .definitions import RESOURCE_DEFINITIONS, TOOL_DEFINITIONS
from .dispatch import dispatch_call
from .findings_tools import register_findings_tools
from .flow_tools import build_flow_search_params, register_flow_tools
from .hunt_builders import (
    build_hunt_approval_body,
    build_hunt_candidate_body,
    build_hunt_candidate_update_body,
    build_hunt_event_body,
    build_hunt_event_list_params,
    build_hunt_run_close_body,
    build_hunt_run_create_body,
    build_hunt_run_list_params,
)
from .hunt_tools import register_hunt_tools
from .instructions import MCP_INSTRUCTIONS
from .intruder_tools import register_intruder_tools
from .plugin_tools import register_plugin_tools
from .proxy_tools import register_proxy_tools
from .pwnagent_tools import register_pwnagent_tools
from .raw_tools import register_raw_tools
from .repeater_tools import register_repeater_tools
from .scan_tools import build_scan_params, register_scan_tools
from .session_tools import register_session_tools
from .stdio import run_stdio_repl
from .task_tools import register_task_tools

__all__ = [
    "API_BASE",
    "DEFAULT_API_BASE",
    "DEFAULT_API_PORT",
    "FULL_TOKEN_ENV",
    "MCP_TOKEN_FILE",
    "SESSION_NAME",
    "TIMEOUT",
    "TOKEN_ENV",
    "MCPApiClient",
    "RESOURCE_DEFINITIONS",
    "TOOL_DEFINITIONS",
    "auth_headers",
    "build_cartographer_map_params",
    "build_cartographer_run_body",
    "build_cartographer_tree_params",
    "build_discard_body",
    "build_discard_list_params",
    "build_flow_search_params",
    "build_hunt_approval_body",
    "build_hunt_candidate_body",
    "build_hunt_candidate_update_body",
    "build_hunt_event_body",
    "build_hunt_event_list_params",
    "build_hunt_run_close_body",
    "build_hunt_run_create_body",
    "build_hunt_run_list_params",
    "build_scan_params",
    "config_dir",
    "get_client",
    "handle_call",
    "main",
    "read_agent_token",
    "token_file",
    "unauthorized_message",
]

logger = logging.getLogger(__name__)

# Default API location. This package is standalone (its only requirements are
# `mcp` and `httpx`), so it cannot import `pwnproxy.shared.ports`; keep these two
# numbers in sync with DEFAULT_API_PORT there. The guard
# `tests/architecture/test_ports.py` fails if the old ports come back (it reads
# this literal from this file), and `client.py` mirrors the same default.
DEFAULT_API_PORT = 17171
DEFAULT_API_BASE = f"http://127.0.0.1:{DEFAULT_API_PORT}/api/v1"

_client: MCPApiClient | None = None


def get_client() -> MCPApiClient:
    """Return this module's client, building the shared singleton on first use.

    The families receive this function (never ``client.get_client``) so the
    ``_client`` global above — the one ``configure`` replaces and the test
    fixtures patch — is the one every tool resolves when it runs.
    """
    global _client
    if _client is None:
        _client = _client_module.get_client()
    return _client


def _handle_configure(arguments: dict) -> dict:
    """``configure`` for the JSON-RPC path: rebuild the client and keep both singletons in sync."""
    global _client
    api_base = arguments.get("api_base", DEFAULT_API_BASE)
    session = arguments.get("session", "") or None
    _client = MCPApiClient(base_url=api_base, session=session)
    _client_module.set_client(_client)
    return {"status": "configured", "api_base": api_base}


def main():
    logging.basicConfig(level=logging.INFO, format="%(levelname)s:%(name)s:%(message)s")

    if SESSION_NAME:
        try:
            resp = httpx.get(f"{API_BASE}/sessions", headers=auth_headers(), timeout=5)
            if resp.status_code == 200:
                names = [s["name"] for s in resp.json()]
                if SESSION_NAME not in names:
                    logger.error("Session '%s' not found. Available: %s", SESSION_NAME, ", ".join(names))
                    sys.exit(1)
            else:
                logger.warning("Could not verify session '%s': API unavailable", SESSION_NAME)
        except Exception as e:
            logger.warning("Could not verify session '%s': %s", SESSION_NAME, e)

    try:
        from mcp.server.fastmcp import FastMCP
        mcp = FastMCP("pwnproxy", instructions=MCP_INSTRUCTIONS)
        _register_tools(mcp)
        _register_resources(mcp)
        mcp.run(transport="stdio")
    except ImportError:
        logger.warning("mcp SDK not installed, falling back to JSON-RPC stdio")
        _stdio_repl()


def _register_tools(mcp):
    @mcp.tool()
    async def configure(api_base: str = DEFAULT_API_BASE, session: str = "") -> str:
        """Point the client at another API URL/session (the agent token is re-read)."""
        global _client
        _client = MCPApiClient(base_url=api_base, session=session or None)
        _client_module.set_client(_client)
        return _ok({"status": "configured", "api_base": api_base})

    register_proxy_tools(mcp, get_client=get_client, _ok=_ok)
    # ``flow_tools`` registers list/get/delete flows plus the tactical
    # search/replay pair; ``raw_tools`` the raw-wire probe. Same pattern.
    register_flow_tools(mcp, get_client=get_client, ok=_ok)
    register_raw_tools(mcp, get_client=get_client, ok=_ok)
    register_findings_tools(mcp, get_client=get_client, _ok=_ok)
    register_session_tools(mcp, get_client=get_client, _ok=_ok)
    register_repeater_tools(mcp, get_client=get_client, _ok=_ok)
    register_intruder_tools(mcp, get_client=get_client, _ok=_ok)
    register_task_tools(mcp, get_client=get_client, _ok=_ok)
    register_plugin_tools(mcp, get_client=get_client, _ok=_ok)
    register_scan_tools(mcp, get_client=get_client, _ok=_ok)
    register_cartographer_tools(mcp, get_client=get_client, _ok=_ok)
    register_hunt_tools(mcp, get_client=get_client, _ok=_ok)
    # ``pwnagent_tools``: five tools over /pwnagent (state/chat/board/coverage
    # read-only + the one external message write). No kick/answer/decide/stop.
    register_pwnagent_tools(mcp, get_client=get_client, _ok=_ok)

    @mcp.tool()
    async def health_check() -> str:
        return _ok(await get_client().get("/health"))


def _register_resources(mcp):
    @mcp.resource("flows://{flow_id}")
    async def flow_resource(flow_id: str) -> str:
        return _ok(await get_client().get(f"/flows/{flow_id}"))

    @mcp.resource("findings://{scanner}/{finding_id}")
    async def finding_resource(scanner: str, finding_id: str) -> str:
        return _ok(await get_client().get(f"/findings/{scanner}/{finding_id}"))

    @mcp.resource("sessions://{name}")
    async def session_resource(name: str) -> str:
        result = await get_client().get("/sessions")
        if isinstance(result, list):
            for s in result:
                if s.get("name") == name:
                    return _ok(s)
            return _ok({"error": f"Session '{name}' not found"})
        return _ok(result)


async def handle_call(tool_name: str, arguments: dict) -> Any:
    """Dispatch one JSON-RPC ``call_tool`` (see ``dispatch.dispatch_call``)."""
    return await dispatch_call(tool_name, arguments, get_client=get_client, configure=_handle_configure)


def _stdio_repl() -> None:
    """Run the JSON-RPC stdio fallback with this module's wiring."""
    run_stdio_repl(
        get_client=get_client,
        handle_call=handle_call,
        tool_definitions=TOOL_DEFINITIONS,
        resource_definitions=RESOURCE_DEFINITIONS,
    )


if __name__ == "__main__":
    main()
