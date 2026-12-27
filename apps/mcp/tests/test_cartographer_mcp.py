"""Cartographer tools of the MCP server: FastMCP/JSON-RPC parity and the D6 rule.

``run_cartographer`` and ``get_app_map`` live in three places at once (the
FastMCP registration, ``TOOL_DEFINITIONS`` and the ``handle_call`` dispatch),
so the interesting cases are: the two transports emit byte-identical requests
(one shared builder each), and ``extension_dir`` never reaches the wire — the
MCP holds the ``agent`` token and the API rejects an extension directory from
any scope but ``full`` (design D6), so even an ``arguments`` dict that carries
it must be ignored, not forwarded.

The API is an ``httpx.MockTransport`` behind the real :class:`MCPApiClient`, so
the Bearer token, the URLs and the bodies are the ones the server really builds.
"""

import inspect
import json
import sys
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlparse

import httpx
import pytest

_REPO_ROOT = Path(__file__).resolve().parent.parent.parent.parent
_MCP_SRC = _REPO_ROOT / "apps/mcp/src"
for _p in (_REPO_ROOT, _MCP_SRC):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

#: Token written to the temporary config dir: the ``agent`` one the MCP uses.
AGENT_TOKEN = "agent-token-4c1d9f7a"

RUN_PATH = "/api/v1/cartographer/run"
MAP_PATH = "/api/v1/cartographer/map"

#: The blocked-target sentence the API sends with a policy ``409``.
BLOCKED_MESSAGE = "Static fetching is blocked: the scope gate is closed for this session."


class FakeApi:
    """An in-memory API behind ``httpx.MockTransport``.

    Records every request (method, full URL, decoded body, ``Authorization``)
    and answers from a route table keyed by ``(method, path)``; an unknown
    route answers ``200 {"ok": true}`` so a dispatch test does not need an
    entry per tool.
    """

    def __init__(self) -> None:
        self.replies: dict[tuple[str, str], tuple[int, object]] = {}
        self.seen: list[dict[str, Any]] = []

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
    """Install :class:`FakeApi` as the API the MCP talks to.

    The agent token goes to a **temporary** config dir, so the real
    ``~/.pwnproxy`` is never read and the ``PWNPROXY_API_TOKEN`` /
    ``PWNPROXY_MCP_TOKEN`` of the session cannot mask what this package sends.
    """
    from pwnproxy_mcp import server

    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(tmp_path))
    monkeypatch.delenv("PWNPROXY_API_TOKEN", raising=False)
    monkeypatch.delenv("PWNPROXY_MCP_TOKEN", raising=False)
    (tmp_path / "mcp-token").write_text(AGENT_TOKEN, encoding="utf-8")

    fake = FakeApi()
    client = server.MCPApiClient(base_url="http://api.test/api/v1", session=None)
    client._client._transport = httpx.MockTransport(fake.handler)
    monkeypatch.setattr(server, "_client", client)
    return fake


class _ToolRecorder:
    """Minimal stand-in for ``FastMCP``: records every tool declared.

    ``tools`` keeps the registered functions so a test can call them directly —
    the client they resolve when they run is the one the fixture patched.
    """

    def __init__(self) -> None:
        self.names: list[str] = []
        self.tools: dict[str, Any] = {}

    def tool(self):
        def register(fn):
            self.names.append(fn.__name__)
            self.tools[fn.__name__] = fn
            return fn

        return register

    def resource(self, uri: str):
        def register(fn):
            return fn

        return register


def _query(url: str) -> dict[str, str]:
    return dict(parse_qsl(urlparse(url).query))


class TestCartographerToolDeclarations:
    """A tool lives in three places at once; a mismatch is a tool that lies."""

    def test_the_two_tools_exist_in_the_three_sites(self, api):
        from pwnproxy_mcp import server

        recorder = _ToolRecorder()
        server._register_tools(recorder)
        defined = {tool["name"] for tool in server.TOOL_DEFINITIONS}

        assert "run_cartographer" in recorder.names
        assert "get_app_map" in recorder.names
        assert {"run_cartographer", "get_app_map"} <= defined

    def test_run_cartographer_has_no_extension_dir_anywhere(self, api):
        """D6: the ``agent`` token cannot scan an extension dir, so the tool
        must not even offer the argument — schema and signature alike."""
        from pwnproxy_mcp import server

        recorder = _ToolRecorder()
        server._register_tools(recorder)
        definition = next(t for t in server.TOOL_DEFINITIONS if t["name"] == "run_cartographer")
        fn = recorder.tools["run_cartographer"]

        assert "extension_dir" not in definition["inputSchema"]["properties"]
        assert "extension_dir" not in inspect.signature(fn).parameters

    def test_definitions_match_the_signatures(self, api):
        """Scenario «El esquema JSON-RPC coincide»: properties and defaults."""
        from pwnproxy_mcp import server

        recorder = _ToolRecorder()
        server._register_tools(recorder)

        run_definition = next(t for t in server.TOOL_DEFINITIONS if t["name"] == "run_cartographer")
        map_definition = next(t for t in server.TOOL_DEFINITIONS if t["name"] == "get_app_map")

        assert run_definition["inputSchema"] == {
            "type": "object",
            "properties": {
                "fetch_static_assets": {"type": "boolean"},
                "use_llm": {"type": "boolean"},
                "max_llm_slices": {"type": "integer"},
                "max_static_requests": {"type": "integer"},
            },
        }
        assert map_definition["inputSchema"] == {
            "type": "object",
            "properties": {
                "section": {"type": "string"},
                "risk": {"type": "string"},
                "host": {"type": "string"},
                "category": {"type": "string"},
                "include_hidden": {"type": "boolean"},
                "limit": {"type": "integer"},
                "offset": {"type": "integer"},
                "run_id": {"type": "string"},
            },
        }

        run_fn = recorder.tools["run_cartographer"]
        map_fn = recorder.tools["get_app_map"]
        assert list(inspect.signature(run_fn).parameters) == list(
            run_definition["inputSchema"]["properties"]
        )
        assert {
            name: param.default
            for name, param in inspect.signature(run_fn).parameters.items()
            if param.default is not inspect.Parameter.empty
        } == {
            "fetch_static_assets": False,
            "use_llm": False,
            "max_llm_slices": 40,
            "max_static_requests": 35,
        }
        assert list(inspect.signature(map_fn).parameters) == list(
            map_definition["inputSchema"]["properties"]
        )
        assert {
            name: param.default
            for name, param in inspect.signature(map_fn).parameters.items()
            if param.default is not inspect.Parameter.empty
        } == {
            "section": "all",
            "risk": "",
            "host": "",
            "category": "",
            "include_hidden": False,
            "limit": 100,
            "offset": 0,
            "run_id": "",
        }


class TestCartographerParity:
    """Scenario «Los tres transportes entregan el mismo mapa»: the FastMCP tool
    and the JSON-RPC ``handle_call`` send the same method, URL and payload,
    because both go through the one shared builder."""

    @pytest.mark.asyncio
    async def test_run_cartographer_sends_the_same_body_through_both_paths(self, api):
        from pwnproxy_mcp import server

        recorder = _ToolRecorder()
        server._register_tools(recorder)

        await recorder.tools["run_cartographer"](use_llm=True, max_llm_slices=10)
        await server.handle_call("run_cartographer", {"use_llm": True, "max_llm_slices": 10})

        assert len(api.seen) == 2
        assert [(r["method"], r["url"]) for r in api.seen] == [
            ("POST", f"http://api.test{RUN_PATH}"),
            ("POST", f"http://api.test{RUN_PATH}"),
        ]
        assert api.seen[0]["body"] == api.seen[1]["body"] == {
            "fetch_static_assets": False,
            "use_llm": True,
            "max_llm_slices": 10,
            "max_static_requests": 35,
        }
        assert all(r["authorization"] == f"Bearer {AGENT_TOKEN}" for r in api.seen)

    @pytest.mark.asyncio
    async def test_minimal_run_cartographer_sends_the_defaults(self, api):
        from pwnproxy_mcp import server

        recorder = _ToolRecorder()
        server._register_tools(recorder)

        await recorder.tools["run_cartographer"]()
        await server.handle_call("run_cartographer", {})

        assert api.seen[0]["body"] == api.seen[1]["body"] == {
            "fetch_static_assets": False,
            "use_llm": False,
            "max_llm_slices": 40,
            "max_static_requests": 35,
        }

    @pytest.mark.asyncio
    async def test_extension_dir_in_arguments_is_ignored_not_forwarded(self, api):
        """D6 enforced on the wire: an attacker-supplied ``extension_dir`` in
        the JSON-RPC ``arguments`` never travels in the body."""
        from pwnproxy_mcp import server

        await server.handle_call(
            "run_cartographer",
            {"extension_dir": "C:/extensions/evil", "use_llm": True},
        )

        assert api.seen[0]["body"] == {
            "fetch_static_assets": False,
            "use_llm": True,
            "max_llm_slices": 40,
            "max_static_requests": 35,
        }
        assert "extension_dir" not in api.seen[0]["body"]

    @pytest.mark.asyncio
    async def test_get_app_map_sends_the_same_params_through_both_paths(self, api):
        from pwnproxy_mcp import server

        recorder = _ToolRecorder()
        server._register_tools(recorder)
        arguments = {
            "section": "endpoints",
            "risk": "high",
            "host": "api.app.test",
            "category": "third_party",
            "include_hidden": True,
            "limit": 10,
            "offset": 5,
            "run_id": "run-1",
        }

        await recorder.tools["get_app_map"](**arguments)
        await server.handle_call("get_app_map", dict(arguments))

        assert len(api.seen) == 2
        assert all(r["method"] == "GET" for r in api.seen)
        assert all(urlparse(r["url"]).path == MAP_PATH for r in api.seen)
        # The two paths build the same query (one shared builder).
        first_query = _query(api.seen[0]["url"])
        assert first_query == _query(api.seen[1]["url"]) == {
            "section": "endpoints",
            "limit": "10",
            "offset": "5",
            "risk": "high",
            "host": "api.app.test",
            "category": "third_party",
            "include_hidden": "true",
            "run_id": "run-1",
        }

    @pytest.mark.asyncio
    async def test_minimal_get_app_map_omits_the_empty_filters(self, api):
        from pwnproxy_mcp import server

        recorder = _ToolRecorder()
        server._register_tools(recorder)

        await recorder.tools["get_app_map"]()
        await server.handle_call("get_app_map", {})

        assert _query(api.seen[0]["url"]) == _query(api.seen[1]["url"]) == {
            "section": "all",
            "limit": "100",
            "offset": "0",
        }

    @pytest.mark.asyncio
    async def test_get_app_map_category_and_include_hidden_are_optional(self, api):
        """Category/include_hidden travel only when passed (both paths alike)."""
        from pwnproxy_mcp import server

        recorder = _ToolRecorder()
        server._register_tools(recorder)

        await recorder.tools["get_app_map"](category="related")
        await server.handle_call("get_app_map", {"category": "related"})
        await recorder.tools["get_app_map"]()
        await server.handle_call("get_app_map", {})

        assert [_query(r["url"]) for r in api.seen] == [
            {"section": "all", "limit": "100", "offset": "0", "category": "related"},
            {"section": "all", "limit": "100", "offset": "0", "category": "related"},
            {"section": "all", "limit": "100", "offset": "0"},
            {"section": "all", "limit": "100", "offset": "0"},
        ]

    @pytest.mark.asyncio
    async def test_get_app_map_propagates_host_and_candidate_hosts_verbatim(self, api):
        """The server's row fields are returned as-is; the MCP recalculates nothing."""
        from pwnproxy_mcp import server

        payload = {
            "has_run": True,
            "run_id": "run-1",
            "summary": None,
            "endpoints": [
                {
                    "kind": "shadow",
                    "method": "GET",
                    "host": "app.acme.example",
                    "path_template": "/api/items",
                    "risk": "medium",
                    "category": "in_scope",
                    "host_source": "page",
                    "candidate_hosts": ["app.acme.example", "acme.saashost.test"],
                    "can_target": True,
                },
                {
                    "kind": "shadow",
                    "method": "GET",
                    "host": "www.{param}",
                    "path_template": "/api/items",
                    "risk": "medium",
                    "category": "unknown",
                    "host_source": "literal",
                    "candidate_hosts": ["www.{param}"],
                    "can_target": False,
                },
            ],
            "ghost_fields": [],
            "chunks": [],
            "websockets": [],
            "boundaries": [],
            "category_counts": {
                "in_scope": 1,
                "related": 0,
                "unknown": 0,
                "third_party": 0,
                "static": 0,
                "noise": 0,
                "out_of_scope": 0,
            },
        }
        api.replies[("GET", MAP_PATH)] = (200, payload)

        recorder = _ToolRecorder()
        server._register_tools(recorder)
        fastmcp_result = json.loads(
            await recorder.tools["get_app_map"](host="acme.saashost.test")
        )
        rpc_result = await server.handle_call(
            "get_app_map", {"host": "acme.saashost.test"}
        )

        assert fastmcp_result == rpc_result == payload
        assert [_query(r["url"]) for r in api.seen] == [
            {
                "section": "all",
                "limit": "100",
                "offset": "0",
                "host": "acme.saashost.test",
            },
            {
                "section": "all",
                "limit": "100",
                "offset": "0",
                "host": "acme.saashost.test",
            },
        ]

    @pytest.mark.asyncio
    async def test_handle_call_dispatches_both_tools(self, api):
        """No "Unknown tool": both names resolve through the fallback path."""
        from pwnproxy_mcp import server

        assert await server.handle_call("run_cartographer", {}) == {"ok": True}
        assert await server.handle_call("get_app_map", {}) == {"ok": True}
        assert [(r["method"], urlparse(r["url"]).path) for r in api.seen] == [
            ("POST", RUN_PATH),
            ("GET", MAP_PATH),
        ]


class TestCartographerBuilders:
    """The two pure builders are the contract: defaults and omitted empties."""

    def test_run_body_defaults_and_no_extension_dir(self):
        from pwnproxy_mcp.server import build_cartographer_run_body

        assert build_cartographer_run_body() == {
            "fetch_static_assets": False,
            "use_llm": False,
            "max_llm_slices": 40,
            "max_static_requests": 35,
        }
        assert "extension_dir" not in build_cartographer_run_body(
            fetch_static_assets=True, use_llm=True, max_llm_slices=1, max_static_requests=2
        )

    def test_map_params_omit_empty_optionals(self):
        from pwnproxy_mcp.server import build_cartographer_map_params

        assert build_cartographer_map_params() == {"section": "all", "limit": 100, "offset": 0}
        # ``None`` counts as empty too: an unfiltered request carries no
        # empty filter values.
        assert build_cartographer_map_params(risk=None, host=None, run_id=None) == {
            "section": "all",
            "limit": 100,
            "offset": 0,
        }
        assert build_cartographer_map_params(risk="high", run_id="run-1") == {
            "section": "all",
            "limit": 100,
            "offset": 0,
            "risk": "high",
            "run_id": "run-1",
        }
        # Empty category and default include_hidden are omitted; an explicit
        # category or include_hidden travels.
        assert build_cartographer_map_params(category="", include_hidden=False) == {
            "section": "all",
            "limit": 100,
            "offset": 0,
        }
        assert build_cartographer_map_params(category="third_party", include_hidden=True) == {
            "section": "all",
            "limit": 100,
            "offset": 0,
            "category": "third_party",
            "include_hidden": True,
        }


class TestCartographerErrors:
    """A ``401`` is the MCP's own explanation; a ``409`` keeps the server's words."""

    @pytest.mark.asyncio
    async def test_401_is_translated_into_the_agent_token_message(self, api, tmp_path):
        from pwnproxy_mcp import server

        api.replies[("POST", RUN_PATH)] = (401, {"detail": "Missing or invalid API token"})

        result = await server.handle_call("run_cartographer", {})

        assert result["status_code"] == 401
        assert "pwnproxy api token --scope agent" in result["error"]
        assert str(tmp_path / "mcp-token") in result["error"]
        assert "Missing or invalid API token" not in result["error"]

    @pytest.mark.asyncio
    async def test_409_keeps_the_server_detail_verbatim(self, api):
        from pwnproxy_mcp import server

        detail = "A cartographer run is already queued for this session"
        api.replies[("POST", RUN_PATH)] = (409, {"detail": detail})

        result = await server.handle_call("run_cartographer", {})

        assert result == {"error": detail, "status_code": 409}

    @pytest.mark.asyncio
    async def test_409_with_a_structured_detail_keeps_the_message(self, api):
        """``TargetBlockedDetail`` arrives as a dict: published as JSON, so the
        display-ready ``message`` survives for the agent to read."""
        from pwnproxy_mcp import server

        api.replies[("POST", RUN_PATH)] = (
            409,
            {"detail": {"reason": "scope_off", "message": BLOCKED_MESSAGE, "urls": []}},
        )

        result = await server.handle_call("run_cartographer", {})

        assert result["status_code"] == 409
        assert BLOCKED_MESSAGE in result["error"]

    @pytest.mark.asyncio
    async def test_map_401_is_translated_too(self, api, tmp_path):
        from pwnproxy_mcp import server

        api.replies[("GET", MAP_PATH)] = (401, {"detail": "Missing or invalid API token"})

        result = await server.handle_call("get_app_map", {})

        assert result["status_code"] == 401
        assert "pwnproxy api token --scope agent" in result["error"]


# ── D17 (J1): get_app_tree ──────────────────────────────────────────────────

TREE_PATH = "/api/v1/cartographer/tree"

TREE_PAYLOAD = {
    "has_run": True,
    "run_id": "run-1",
    "category_counts": {
        "in_scope": 1,
        "related": 0,
        "unknown": 0,
        "third_party": 0,
        "static": 0,
        "noise": 0,
        "out_of_scope": 0,
    },
    "node": None,
    "children": [
        {
            "id": "in_scope",
            "level": "category",
            "label": "in_scope",
            "category": "in_scope",
            "host": "",
            "path_prefix": "",
            "endpoint_count": 1,
            "not_found_only_count": 0,
            "kind_counts": {"shadow": 1, "blocked": 0},
            "risk_counts": {"high": 1, "medium": 0, "low": 0},
            "expandable": True,
        }
    ],
    "total_children": 1,
    "endpoints": [],
    "total_endpoints": 0,
    "connections": {
        "source_assets": [],
        "entities": [],
        "shared_id_keys": [],
        "totals": {"source_assets": 0, "entities": 0, "shared_id_keys": 0},
    },
}


class TestGetAppTree:
    def test_tool_exists_in_the_three_sites(self, api):
        from pwnproxy_mcp import server

        recorder = _ToolRecorder()
        server._register_tools(recorder)
        defined = {tool["name"] for tool in server.TOOL_DEFINITIONS}

        assert "get_app_tree" in recorder.names
        assert "get_app_tree" in defined

    def test_definition_matches_the_signature(self, api):
        from pwnproxy_mcp import server

        recorder = _ToolRecorder()
        server._register_tools(recorder)
        definition = next(t for t in server.TOOL_DEFINITIONS if t["name"] == "get_app_tree")
        fn = recorder.tools["get_app_tree"]

        assert definition["inputSchema"] == {
            "type": "object",
            "properties": {
                "node": {"type": "string"},
                "category": {"type": "string"},
                "include_hidden": {"type": "boolean"},
                "risk": {"type": "string"},
                "host": {"type": "string"},
                "limit": {"type": "integer"},
                "offset": {"type": "integer"},
                "run_id": {"type": "string"},
            },
        }
        assert list(inspect.signature(fn).parameters) == list(
            definition["inputSchema"]["properties"]
        )
        assert {
            name: param.default
            for name, param in inspect.signature(fn).parameters.items()
            if param.default is not inspect.Parameter.empty
        } == {
            "node": "",
            "category": "",
            "include_hidden": False,
            "risk": "",
            "host": "",
            "limit": 100,
            "offset": 0,
            "run_id": "",
        }

    @pytest.mark.asyncio
    async def test_same_params_through_both_paths_and_verbatim_answer(self, api):
        from pwnproxy_mcp import server

        api.replies[("GET", TREE_PATH)] = (200, TREE_PAYLOAD)
        recorder = _ToolRecorder()
        server._register_tools(recorder)
        arguments = {
            "node": "in_scope",
            "category": "in_scope",
            "include_hidden": True,
            "risk": "high",
            "host": "app.acme.example",
            "limit": 10,
            "offset": 5,
            "run_id": "run-1",
        }

        fastmcp_result = json.loads(await recorder.tools["get_app_tree"](**arguments))
        rpc_result = await server.handle_call("get_app_tree", dict(arguments))

        assert len(api.seen) == 2
        assert all(r["method"] == "GET" for r in api.seen)
        assert all(urlparse(r["url"]).path == TREE_PATH for r in api.seen)
        assert _query(api.seen[0]["url"]) == _query(api.seen[1]["url"]) == {
            "node": "in_scope",
            "category": "in_scope",
            "include_hidden": "true",
            "risk": "high",
            "host": "app.acme.example",
            "limit": "10",
            "offset": "5",
            "run_id": "run-1",
        }
        assert all(r["authorization"] == f"Bearer {AGENT_TOKEN}" for r in api.seen)
        assert fastmcp_result == rpc_result == TREE_PAYLOAD

    @pytest.mark.asyncio
    async def test_minimal_tree_sends_no_node_and_no_filters(self, api):
        from pwnproxy_mcp import server

        recorder = _ToolRecorder()
        server._register_tools(recorder)

        await recorder.tools["get_app_tree"]()
        await server.handle_call("get_app_tree", {})

        assert _query(api.seen[0]["url"]) == _query(api.seen[1]["url"]) == {
            "limit": "100",
            "offset": "0",
        }

    @pytest.mark.asyncio
    async def test_tree_errors_keep_the_server_detail(self, api):
        from pwnproxy_mcp import server

        api.replies[("GET", TREE_PATH)] = (404, {"detail": "node not found"})
        missing = await server.handle_call("get_app_tree", {"node": "in_scope|gone.acme.example"})
        assert missing == {"error": "node not found", "status_code": 404}

        api.replies[("GET", TREE_PATH)] = (400, {"detail": "node must be a tree node id"})
        malformed = await server.handle_call("get_app_tree", {"node": "banana"})
        assert malformed == {"error": "node must be a tree node id", "status_code": 400}

    def test_tree_params_omit_empty_optionals(self):
        from pwnproxy_mcp.server import build_cartographer_tree_params

        assert build_cartographer_tree_params() == {"limit": 100, "offset": 0}
        assert build_cartographer_tree_params(node=None, category=None, risk=None, host=None, run_id=None) == {
            "limit": 100,
            "offset": 0,
        }
        assert build_cartographer_tree_params(
            node="in_scope|app.acme.example", risk="high", host="app.acme.example"
        ) == {
            "limit": 100,
            "offset": 0,
            "node": "in_scope|app.acme.example",
            "risk": "high",
            "host": "app.acme.example",
        }
        assert build_cartographer_tree_params(category="", include_hidden=False) == {
            "limit": 100,
            "offset": 0,
        }
        assert build_cartographer_tree_params(
            category="third_party", include_hidden=True, run_id="run-1", limit=25, offset=2
        ) == {
            "limit": 25,
            "offset": 2,
            "category": "third_party",
            "include_hidden": True,
            "run_id": "run-1",
        }

    def test_playbook_names_the_tree_tool(self):
        from pwnproxy_mcp.instructions import MCP_INSTRUCTIONS

        assert "get_app_tree" in MCP_INSTRUCTIONS
        assert len(MCP_INSTRUCTIONS.splitlines()) <= 70

def _normalized_text(text: str) -> str:
    return " ".join(text.replace("`", "").split()).lower()


class TestTreeToolDocumentation:
    """D17.3/D17.7: the agent-facing docs state the tree contract."""

    PHRASES = (
        "expandable: false means no child nodes, not that the node is empty: open it and read endpoints",
        "not_found_only_count counts rows whose only observed status is 404; they sort last and are never hidden",
        "filters repeat on every call",
        "a hidden-category node opens without include_hidden",
    )

    def test_tool_definition_docstring_and_mcp_doc_state_the_contract(self, api):
        from pwnproxy_mcp import server

        recorder = _ToolRecorder()
        server._register_tools(recorder)
        definition = next(
            t for t in server.TOOL_DEFINITIONS if t["name"] == "get_app_tree"
        )
        docstring = recorder.tools["get_app_tree"].__doc__ or ""
        doc = (_REPO_ROOT / "docs" / "mcp.md").read_text(encoding="utf-8")

        for source in (docstring, definition["description"], doc):
            normalized = _normalized_text(source)
            for phrase in self.PHRASES:
                assert phrase in normalized, phrase

    def test_mcp_doc_examples_work_without_project_dependencies(self):
        doc = (_REPO_ROOT / "docs" / "mcp.md").read_text(encoding="utf-8")

        assert '"-m", "apps.mcp.src.pwnproxy_mcp.server"' not in doc
        assert '"command": "poetry"' in doc
        assert '"args": ["-C", "/path/to/pwnproxy", "run", "pwnproxy-mcp"]' in doc
        assert "poetry run python -m pip install -e apps/mcp" in doc
        assert "poetry run pwnproxy-mcp" in doc
        assert "~26 tools" not in doc
        assert '{"method":"list_tools","id":1}' not in doc
        assert "44 tools" in doc
