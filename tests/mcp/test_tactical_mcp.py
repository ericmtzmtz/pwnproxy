"""Tactical MCP package tests: search_flows, replay_flow, get_active_session.

Covers the JSON-RPC path (``handle_call``), the tool-declaration parity
(signatures vs ``TOOL_DEFINITIONS``, plus the real FastMCP surface when the
optional SDK is installed), and the auto-injected playbook
(``MCP_INSTRUCTIONS``). Expected values come from the contract, not from code.
"""

import importlib.util
import inspect
import json
import sys
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlparse

import httpx
import pytest

_REPO_ROOT = Path(__file__).resolve().parent.parent.parent
_MCP_SRC = _REPO_ROOT / "apps/mcp/src"
for p in (_REPO_ROOT, _MCP_SRC):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from pwnproxy_mcp import server  # noqa: E402
from pwnproxy_mcp.instructions import MCP_INSTRUCTIONS  # noqa: E402

AGENT_TOKEN = "agent-token-tactical-77"

#: One full flow as GET /flows would return it: bodies and headers included.
FULL_FLOWS = [
    {
        "id": 7, "method": "GET", "url": "http://studio.arc.io/api/orders/10",
        "request_headers": {"Cookie": "session=SECRET-COOKIE"}, "request_body": '{"a": 1}',
        "status_code": 200, "response_headers": {"Content-Type": "application/json"},
        "response_body": '{"ok": true}', "timestamp": "2026-12-23T10:00:00",
    },
]

#: The compact view the contract promises for that flow.
COMPACT_FLOW = {
    "id": 7, "method": "GET", "url": "http://studio.arc.io/api/orders/10",
    "status_code": 200, "content_type": "application/json",
    "response_length": 12, "timestamp": "2026-12-23T10:00:00",
}


class FakeApi:
    """In-memory API behind ``httpx.MockTransport`` (same shape as the MCP suite)."""

    def __init__(self) -> None:
        self.replies: dict[tuple[str, str], tuple[int, object]] = {}
        self.seen: list[dict[str, object]] = []

    def handler(self, request):
        body = json.loads(request.content) if request.content else None
        self.seen.append(
            {
                "method": request.method,
                "url": str(request.url),
                "body": body,
                "authorization": request.headers.get("Authorization"),
            }
        )
        status, reply = self.replies.get((request.method, request.url.path), (200, {"ok": True}))
        if status == 204:
            return httpx.Response(204, request=request)
        return httpx.Response(status, json=reply, request=request)


@pytest.fixture
def api(tmp_path, monkeypatch):
    """Point the MCP at :class:`FakeApi` with the agent token in a temp config dir."""
    from pwnproxy_mcp import server as server_mod

    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(tmp_path))
    monkeypatch.delenv("PWNPROXY_API_TOKEN", raising=False)
    monkeypatch.delenv("PWNPROXY_MCP_TOKEN", raising=False)
    (tmp_path / "mcp-token").write_text(AGENT_TOKEN, encoding="utf-8")

    fake = FakeApi()
    client = server_mod.MCPApiClient(base_url="http://api.test/api/v1", session=None)
    client._client._transport = httpx.MockTransport(fake.handler)
    monkeypatch.setattr(server_mod, "_client", client)
    return fake


def _query(url: str) -> dict[str, str]:
    return dict(parse_qsl(urlparse(url).query))


class TestSearchFlows:
    @pytest.mark.asyncio
    async def test_filters_reach_the_query_and_result_is_compact(self, api):
        api.replies[("GET", "/api/v1/flows")] = (200, FULL_FLOWS)

        result = await server.handle_call("search_flows", {
            "host": "studio.arc.io", "path_contains": "/api/orders",
            "method": "GET", "status_code": 200, "limit": 10,
        })

        assert api.seen[0]["method"] == "GET"
        assert api.seen[0]["url"].startswith("http://api.test/api/v1/flows?")
        assert _query(api.seen[0]["url"]) == {
            "limit": "10", "offset": "0", "host": "studio.arc.io",
            "path_contains": "/api/orders", "method": "GET", "status_code": "200",
        }
        # The compact view: no bodies, no headers — the agent's context stays free.
        assert result == [COMPACT_FLOW]
        assert "SECRET-COOKIE" not in json.dumps(result)

    @pytest.mark.asyncio
    async def test_defaults_send_no_filters_and_limit_25(self, api):
        await server.handle_call("search_flows", {})
        assert _query(api.seen[0]["url"]) == {"limit": "25", "offset": "0"}

    @pytest.mark.asyncio
    async def test_api_error_passes_through_untouched(self, api):
        # 401 is special (the MCP rewrites it into the token explanation);
        # any other >=400 keeps the API's own detail verbatim.
        api.replies[("GET", "/api/v1/flows")] = (404, {"detail": "not found"})
        result = await server.handle_call("search_flows", {})
        assert result == {"error": "not found", "status_code": 404}


class TestReplayFlow:
    @pytest.mark.asyncio
    async def test_body_carries_only_the_sent_mutations(self, api):
        result = await server.handle_call("replay_flow", {
            "flow_id": 7, "path": "/api/users/other_id",
            "header_overrides": {"Authorization": None},
            "json_patch": {"data.urlId": "victim"},
            "save_tab": True, "tab_name": "idor-proof",
        })

        assert result == {"ok": True}
        seen = api.seen[0]
        assert seen["method"] == "POST"
        assert seen["url"] == "http://api.test/api/v1/repeater/replay-flow"
        assert seen["authorization"] == f"Bearer {AGENT_TOKEN}"
        assert seen["body"] == {
            "flow_id": 7, "path": "/api/users/other_id",
            "header_overrides": {"Authorization": None},
            "json_patch": {"data.urlId": "victim"},
            "save_tab": True, "tab_name": "idor-proof",
        }

    @pytest.mark.asyncio
    async def test_minimal_replay_sends_only_flow_id(self, api):
        await server.handle_call("replay_flow", {"flow_id": 3})
        assert api.seen[0]["body"] == {"flow_id": 3}

    @pytest.mark.asyncio
    async def test_missing_flow_id_raises(self, api):
        with pytest.raises(KeyError):
            await server.handle_call("replay_flow", {})


class TestActiveSession:
    @pytest.mark.asyncio
    async def test_get_active_session_hits_the_route(self, api):
        await server.handle_call("get_active_session", {})
        assert (api.seen[0]["method"], api.seen[0]["url"]) == (
            "GET", "http://api.test/api/v1/sessions/active",
        )


class _ToolRecorder:
    """Minimal stand-in for ``FastMCP``: records every tool declared.

    ``tools`` keeps the registered functions so a test can call them directly —
    the client they resolve when they run is the one the fixture patched.
    """

    def __init__(self) -> None:
        self.tools: dict[str, Any] = {}

    def tool(self):
        def register(fn):
            self.tools[fn.__name__] = fn
            return fn

        return register


class TestToolParity:
    """The declaration sites (signatures, TOOL_DEFINITIONS, FastMCP) agree.

    Parity runs on the light ``_ToolRecorder`` (no optional ``mcp`` SDK needed,
    as in the root CI); with the SDK present the real FastMCP surface too.
    """

    @pytest.mark.asyncio
    async def test_fastmcp_and_tool_definitions_declare_the_same_tools(self):
        recorder = _ToolRecorder()
        server._register_tools(recorder)
        declared = {t["name"] for t in server.TOOL_DEFINITIONS}
        assert set(recorder.tools) == declared
        try:
            has_fastmcp = importlib.util.find_spec("mcp.server.fastmcp") is not None
        except ModuleNotFoundError:  # find_spec imports the parent package: absent in root CI
            has_fastmcp = False
        if has_fastmcp:
            from mcp.server.fastmcp import FastMCP
            mcp = FastMCP("pwnproxy-parity", instructions=MCP_INSTRUCTIONS)
            server._register_tools(mcp)
            registered = {tool.name for tool in await mcp.list_tools()}
            assert registered == declared

    def test_input_schemas_match_the_signatures(self):
        recorder = _ToolRecorder()
        server._register_tools(recorder)
        defs = {t["name"]: t for t in server.TOOL_DEFINITIONS}
        for name in ("search_flows", "replay_flow", "list_flows", "get_active_session"):
            params = set(inspect.signature(recorder.tools[name]).parameters)
            assert params == set(defs[name]["inputSchema"]["properties"]), name
        # replay_flow: only flow_id is required, on both declaration sites.
        sig = inspect.signature(recorder.tools["replay_flow"]).parameters
        required = [p for p, v in sig.items() if v.default is inspect.Parameter.empty]
        assert required == ["flow_id"]
        assert defs["replay_flow"]["inputSchema"]["required"] == ["flow_id"]

    @pytest.mark.asyncio
    async def test_registered_search_flows_end_to_end(self, api):
        api.replies[("GET", "/api/v1/flows")] = (200, FULL_FLOWS)
        recorder = _ToolRecorder()
        server._register_tools(recorder)
        raw = await recorder.tools["search_flows"](host="arc.io")
        assert json.loads(raw) == [COMPACT_FLOW]
        assert _query(api.seen[0]["url"]) == {"limit": "25", "offset": "0", "host": "arc.io"}

    @pytest.mark.asyncio
    async def test_registered_replay_flow_end_to_end(self, api):
        recorder = _ToolRecorder()
        server._register_tools(recorder)
        raw = await recorder.tools["replay_flow"](flow_id=7, path="/api/x")
        assert json.loads(raw) == {"ok": True}
        assert api.seen[0]["body"] == {"flow_id": 7, "path": "/api/x"}


class TestPlaybook:
    """MCP_INSTRUCTIONS: the 6-step flow, the scope rules and the tool names."""

    def test_contains_the_six_steps_and_the_scope_rules(self):
        text = MCP_INSTRUCTIONS
        for step in range(1, 7):
            assert f"Step {step}" in text, f"Step {step} missing from the playbook"
        # Auth: 401 command and the 403-by-design rules (secrets, full actions).
        assert "401" in text
        assert "pwnproxy api token --scope agent" in text
        assert "403" in text
        assert "dry_run" in text
        # The tools the playbook names must exist on the MCP surface.
        defs = {t["name"] for t in server.TOOL_DEFINITIONS}
        for tool in (
            "get_active_session", "get_scope", "run_cartographer", "get_app_map",
            "plugin_collection_list", "plugin_action", "search_flows",
            "trigger_scan", "get_scan_results", "replay_flow", "list_findings",
        ):
            assert tool in defs, f"playbook names {tool} but the MCP does not have it"
        # Coverage semantics and plugin names the playbook teaches.
        assert "points_truncated" in text
        assert "authorization-matrix" in text
        assert "save_tab" in text

    def test_playbook_is_concise(self):
        assert len(MCP_INSTRUCTIONS.splitlines()) <= 70

    def test_main_wires_the_playbook_into_fastmcp(self):
        source = inspect.getsource(server.main)
        assert "instructions=MCP_INSTRUCTIONS" in source
        # The old inline instructions must be gone, not duplicated.
        assert "FastMCP(\"pwnproxy\", instructions=\"\"\"" not in source


def test_replay_route_exists_in_the_real_router():
    """The route the MCP calls is declared by the real API, not by memory.

    Checked on the router module (the established pattern of the MCP suite):
    the app wraps included routers, so ``app.routes`` does not flatten them.
    """
    from pwnproxy.transport.rest.flow_replay import router

    declared = {(method, route.path) for route in router.routes for method in route.methods}
    assert ("POST", "/api/v1/repeater/replay-flow") in declared


@pytest.mark.asyncio
async def test_handle_call_dispatches_the_new_tools(api):
    """``handle_call`` answers for every new tool (no 'Unknown tool')."""
    calls = {
        "search_flows": {},
        "replay_flow": {"flow_id": 1},
        "get_active_session": {},
    }
    results = {name: await server.handle_call(name, args) for name, args in calls.items()}
    assert results == {name: {"ok": True} for name in calls}
    assert len(api.seen) == 3