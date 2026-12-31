"""PwnAgent MCP tools (task 7.6, design D11): read state/chat/board/coverage, post one external message.

The five ``pwnagent_*`` tools of ``apps/mcp``:

- four READ-ONLY tools over ``GET /api/v1/pwnagent/{state,chat,board,coverage}``;
- ONE write, ``pwnagent_post_message`` over ``POST /api/v1/pwnagent/external/messages``.

The security rule under test: the MCP holds the ``agent`` token, so the only
machine write it offers is the one route that fixes ``author_kind = external``
on the server. There is NO tool that kicks a run, answers a question, decides
an approval, stops a run or edits the board -- verified by watching every
request the fake API actually received for EVERY declared tool, and by reading
the dispatch source (no other write route appears anywhere).

Expected values come from the contract (``contracts/board-api.md`` sections 1
and 4, ``docs/api.md`` "PwnAgent", design D11) and from the real routers, not
from what the code returns.
"""

from __future__ import annotations

import inspect
import json
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest

_REPO_ROOT = Path(__file__).resolve().parent.parent.parent
_MCP_SRC = _REPO_ROOT / "apps/mcp/src"
for p in (_REPO_ROOT, _MCP_SRC):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from pwnproxy_mcp import server  # noqa: E402

AGENT_TOKEN = "agent-token-pwnagent-mcp-7e31"

_BASE = "/api/v1/pwnagent"

#: The five tools this lot adds, and nothing else.
PWN_AGENT_TOOLS = frozenset(
    {
        "pwnagent_state",
        "pwnagent_chat",
        "pwnagent_board",
        "pwnagent_coverage",
        "pwnagent_post_message",
    }
)

#: The four read-only ones.
READ_ONLY_TOOLS = frozenset(
    {"pwnagent_state", "pwnagent_chat", "pwnagent_board", "pwnagent_coverage"}
)

_COVERAGE_SHAPE = {
    "run_id": "r-1",
    "available": True,
    "reason": None,
    "hosts": {"covered": 3, "total": 5, "percent": 60.0},
    "gaps": [{"host": "api.shop.test", "reason": "No finished task"}],
    "gaps_total": 2,
}

#: One board task row from the real route (contract section 1, lot 2 added
#: ``kind``/``acceptance``/``verdict``/``waiting`` and lot 2b ``depth``/
#: ``proposal``/``discard_reason``). The MCP passes the row through whole: an
#: agent reading by MCP must keep the review verdict and the waiting kind.
_BOARD_TASK_SHAPE = {
    "id": "t-1",
    "run_id": "r-1",
    "title": "Review the SQLi candidate",
    "role": "exploit-validator",
    "role_version": 1,
    "host": "api.shop.test",
    "question": None,
    "hypothesis": "the id is reused across tenants",
    "request": None,
    "expected": None,
    "budget": None,
    "status": "awaiting_human",
    "priority": 50,
    "parent_id": "t-0",
    "created_by": "orchestrator",
    "created_at": "2026-12-31T10:00:00Z",
    "updated_at": "2026-12-31T10:05:00Z",
    "closed_at": None,
    "summary": None,
    "summary_truncated": False,
    "agent_state": None,
    "report_id": None,
    "evidence_task_ids": ["t-0"],
    "kind": "review",
    "acceptance": [{"id": "c1", "text": "evidence cited"}],
    "criteria_result": None,
    "result": None,
    "candidate_id": None,
    "review_requested": False,
    "review": None,
    "verdict": "refuted",
    "verdict_reasons": ["the response was a 404"],
    "depth": 1,
    "proposal": None,
    "discard_reason": None,
    "waiting": {
        "kind": "question",
        "text": "Is the finding confirmed?",
        "message_id": 12,
        "since": "2026-12-31T10:05:00Z",
    },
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
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(tmp_path))
    monkeypatch.delenv("PWNPROXY_API_TOKEN", raising=False)
    monkeypatch.delenv("PWNPROXY_MCP_TOKEN", raising=False)
    (tmp_path / "mcp-token").write_text(AGENT_TOKEN, encoding="utf-8")

    fake = FakeApi()
    client = server.MCPApiClient(base_url="http://api.test/api/v1", session=None)
    client._client._transport = httpx.MockTransport(fake.handler)
    monkeypatch.setattr(server, "_client", client)
    return fake


def _query(url: str) -> dict[str, str]:
    from urllib.parse import parse_qsl, urlparse

    return dict(parse_qsl(urlparse(url).query))


class _ToolRecorder:
    """Minimal stand-in for ``FastMCP``: records every tool declared."""

    def __init__(self) -> None:
        self.tools: dict[str, Any] = {}

    def tool(self):
        def register(fn):
            self.tools[fn.__name__] = fn
            return fn

        return register


def _registered() -> dict[str, Any]:
    recorder = _ToolRecorder()
    server._register_tools(recorder)
    return recorder.tools


# ── The five tools call their exact route ───────────────────────────────────


class TestPwnAgentToolsCallTheirRoute:
    @pytest.mark.asyncio
    async def test_pwnagent_state_gets_state_with_its_run_id(self, api):
        api.replies[("GET", f"{_BASE}/state")] = (200, {"run": {"id": "r-1"}, "counts": {}})

        result = await server.handle_call("pwnagent_state", {"run_id": "r-1"})

        assert result == {"run": {"id": "r-1"}, "counts": {}}
        assert [(r["method"], r["url"], r["body"]) for r in api.seen] == [
            ("GET", f"http://api.test{_BASE}/state?run_id=r-1", None)
        ]
        assert api.seen[0]["authorization"] == f"Bearer {AGENT_TOKEN}"

    @pytest.mark.asyncio
    async def test_pwnagent_state_without_run_id_omits_the_query(self, api):
        await server.handle_call("pwnagent_state", {})

        assert [(r["method"], r["url"]) for r in api.seen] == [
            ("GET", f"http://api.test{_BASE}/state")
        ]

    @pytest.mark.asyncio
    async def test_pwnagent_chat_gets_chat_with_the_cursor(self, api):
        api.replies[("GET", f"{_BASE}/chat")] = (200, {"data": []})

        result = await server.handle_call(
            "pwnagent_chat", {"after_id": 42, "limit": 25, "run_id": "r-1"}
        )

        assert result == {"data": []}
        assert [(r["method"], r["url"]) for r in api.seen] == [
            ("GET", f"http://api.test{_BASE}/chat?after_id=42&limit=25&run_id=r-1")
        ]

    @pytest.mark.asyncio
    async def test_pwnagent_chat_defaults_are_after_id_0_limit_100_no_run_id(self, api):
        await server.handle_call("pwnagent_chat", {})

        assert _query(api.seen[0]["url"]) == {"after_id": "0", "limit": "100"}

    @pytest.mark.asyncio
    async def test_pwnagent_board_gets_board_with_run_id_and_status(self, api):
        api.replies[("GET", f"{_BASE}/board")] = (200, {"data": []})

        result = await server.handle_call("pwnagent_board", {"run_id": "r-1", "status": "done"})

        assert result == {"data": []}
        assert [(r["method"], r["url"]) for r in api.seen] == [
            ("GET", f"http://api.test{_BASE}/board?run_id=r-1&status=done")
        ]

    @pytest.mark.asyncio
    async def test_pwnagent_board_passes_the_whole_task_row_through(self, api):
        """The MCP projects nothing: kind, acceptance, verdict and waiting survive the hop."""
        api.replies[("GET", f"{_BASE}/board")] = (200, {"data": [_BOARD_TASK_SHAPE]})

        result = await server.handle_call("pwnagent_board", {"run_id": "r-1"})

        assert result == {"data": [_BOARD_TASK_SHAPE]}
        assert result["data"][0]["kind"] == "review"
        assert result["data"][0]["verdict"] == "refuted"
        assert result["data"][0]["waiting"]["kind"] == "question"

    @pytest.mark.asyncio
    async def test_pwnagent_board_defaults_send_no_query(self, api):
        await server.handle_call("pwnagent_board", {})

        assert [(r["method"], r["url"]) for r in api.seen] == [
            ("GET", f"http://api.test{_BASE}/board")
        ]

    @pytest.mark.asyncio
    async def test_pwnagent_coverage_gets_coverage_with_the_contract_shape(self, api):
        api.replies[("GET", f"{_BASE}/coverage")] = (200, _COVERAGE_SHAPE)

        result = await server.handle_call("pwnagent_coverage", {"run_id": "r-1"})

        assert result == _COVERAGE_SHAPE
        assert [(r["method"], r["url"], r["body"]) for r in api.seen] == [
            ("GET", f"http://api.test{_BASE}/coverage?run_id=r-1", None)
        ]

    @pytest.mark.asyncio
    async def test_pwnagent_coverage_without_map_keeps_nulls(self, api):
        """Contract: no map -> available false, hosts/gaps/gaps_total null (never 0%)."""
        no_map = {
            "run_id": "r-1",
            "available": False,
            "reason": "No application map for this session",
            "hosts": None,
            "gaps": None,
            "gaps_total": None,
        }
        api.replies[("GET", f"{_BASE}/coverage")] = (200, no_map)

        result = await server.handle_call("pwnagent_coverage", {})

        assert result == no_map
        assert api.seen[0]["url"] == f"http://api.test{_BASE}/coverage"

    @pytest.mark.asyncio
    async def test_pwnagent_post_message_posts_the_external_message(self, api):
        api.replies[("POST", f"{_BASE}/external/messages")] = (
            201,
            {"message": {"id": 1, "author_kind": "external"}, "turn": {"trigger": "external_message"}},
        )

        result = await server.handle_call(
            "pwnagent_post_message", {"text": "hello", "run_id": "r-1", "author": "mcp"}
        )

        assert result == {
            "message": {"id": 1, "author_kind": "external"},
            "turn": {"trigger": "external_message"},
        }
        assert [(r["method"], r["url"], r["body"]) for r in api.seen] == [
            (
                "POST",
                f"http://api.test{_BASE}/external/messages",
                {"text": "hello", "run_id": "r-1", "author": "mcp"},
            )
        ]

    @pytest.mark.asyncio
    async def test_pwnagent_post_message_omits_blank_run_id_and_author(self, api):
        """Blank run_id/author are omitted; the body NEVER carries author_kind."""
        await server.handle_call("pwnagent_post_message", {"text": "hello"})

        body = api.seen[0]["body"]
        assert body == {"text": "hello"}
        assert "author_kind" not in body

    @pytest.mark.asyncio
    async def test_pwnagent_post_message_ignores_an_author_kind_argument(self, api):
        """A caller cannot smuggle author_kind: the body builder never includes it."""
        await server.handle_call(
            "pwnagent_post_message", {"text": "hello", "author_kind": "human"}
        )
        assert api.seen[0]["body"] == {"text": "hello"}


# ── Errors are surfaced, never retried ──────────────────────────────────────


class TestPwnAgentErrorsAreSurfacedNotRetried:
    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "status,detail",
        [
            (403, "Forbidden"),
            (404, "Run not found"),
            (409, "No active pwnagent run \u2014 kick one first"),
            (422, "External message body exceeds 2048 bytes"),
            (503, "Pwnagent storage engine not available"),
            (429, "Too many external messages; retry later"),
        ],
    )
    async def test_post_message_error_is_surfaced_and_not_retried(self, api, status, detail):
        api.replies[("POST", f"{_BASE}/external/messages")] = (status, {"detail": detail})

        result = await server.handle_call("pwnagent_post_message", {"text": "hello"})

        assert result == {"error": detail, "status_code": status}
        assert len(api.seen) == 1

    @pytest.mark.asyncio
    async def test_read_tools_surface_409_and_404_the_same_way(self, api):
        api.replies[("GET", f"{_BASE}/state")] = (409, {"detail": "No active pwnagent run"})
        api.replies[("GET", f"{_BASE}/coverage")] = (404, {"detail": "Run not found"})

        state = await server.handle_call("pwnagent_state", {})
        coverage = await server.handle_call("pwnagent_coverage", {"run_id": "nope"})

        assert (state, coverage) == (
            {"error": "No active pwnagent run", "status_code": 409},
            {"error": "Run not found", "status_code": 404},
        )
        assert len(api.seen) == 2


# ── The FastMCP path sends the same thing as the JSON-RPC path ───────────────


class TestBothMcpPathsAgree:
    @pytest.mark.asyncio
    async def test_post_message_is_the_same_through_both_paths(self, api):
        tools = _registered()
        await tools["pwnagent_post_message"](text="hello", run_id="r-1", author="mcp")
        await server.handle_call("pwnagent_post_message", {"text": "hello", "run_id": "r-1", "author": "mcp"})

        assert len(api.seen) == 2
        assert api.seen[0]["body"] == api.seen[1]["body"] == {
            "text": "hello",
            "run_id": "r-1",
            "author": "mcp",
        }

    @pytest.mark.asyncio
    async def test_every_read_tool_matches_through_both_paths(self, api):
        tools = _registered()
        calls = {
            "pwnagent_state": {"run_id": "r-1"},
            "pwnagent_chat": {"after_id": 3, "limit": 10, "run_id": "r-1"},
            "pwnagent_board": {"run_id": "r-1", "status": "proposed"},
            "pwnagent_coverage": {"run_id": "r-1"},
        }
        for name, arguments in calls.items():
            await tools[name](**arguments)
            await server.handle_call(name, dict(arguments))

        assert len(api.seen) == 8
        for index in range(0, 8, 2):
            assert (api.seen[index]["method"], api.seen[index]["url"]) == (
                api.seen[index + 1]["method"],
                api.seen[index + 1]["url"],
            )

    def test_signatures_and_definitions_carry_the_same_parameters(self):
        tools = _registered()
        defs = {t["name"]: t for t in server.TOOL_DEFINITIONS}
        for name in PWN_AGENT_TOOLS:
            params = set(inspect.signature(tools[name]).parameters)
            assert params == set(defs[name]["inputSchema"]["properties"]), name
        required = [
            p
            for p, v in inspect.signature(tools["pwnagent_post_message"]).parameters.items()
            if v.default is inspect.Parameter.empty
        ]
        assert required == ["text"]
        assert defs["pwnagent_post_message"]["inputSchema"]["required"] == ["text"]


# ── No tool drives the run: no kick/answer/decide/stop/board edit ───────────


class TestNoPwnAgentToolDrivesTheRun:
    PAYLOAD = {
        "name": "example",
        "collection": "webhooks",
        "item_id": "app",
        "action": "ping",
        "values": {"name": "app"},
        "parameters": {"name": "app"},
        "flow_id": 1,
        "scanner": "sqli",
        "finding_id": "f-1",
        "attack_id": "a-1",
        "task_id": "t-1",
        "scan_id": "s-1",
        "url": "http://example.test/",
        "raw_request": "GET / HTTP/1.1\r\nHost: example.test\r\n\r\n",
        "wordlist_path": "words.txt",
        "node": "in_scope|app.acme.example|/static",
        "reason": "static_content",
        "discard_id": 7,
        "run_id": "r-1",
        "model_policy": {"name": "policy"},
        "host_request_budget": 100,
        "status": "completed",
        "role": "orchestrator",
        "event_type": "progress",
        "target_host": "target.example.test",
        "payload": {"note": "x"},
        "model_used": "gpt-test",
        "request_count": 3,
        "shared_key": "urlId",
        "write_endpoint": {"method": "POST", "host": "api.example.test", "route_template": "/orders"},
        "read_endpoint": {"method": "GET", "host": "api.example.test", "route_template": "/orders/{id}"},
        "hypothesis": "shared id reused across write/read",
        "evidence_flow_ids": [1, 2],
        "candidate_id": 1,
        "outcome_finding_id": "f-1",
        "method": "GET",
        "host": "api.example.test",
        "route_template": "/orders/{id}",
        "summary": "done",
        "text": "hello",
        "author": "mcp",
        "after_id": 0,
        "limit": 100,
    }

    @pytest.mark.asyncio
    async def test_no_declared_tool_touches_any_other_pwnagent_write(self, api):
        """D11: the ONLY pwnagent write the MCP offers is the external message route.

        Dispatches EVERY declared tool against the fake API and inspects every
        request: any pwnagent route that is not one of the four GETs or the
        external-message POST fails here (a kick, a chat answer, a board edit,
        a stop, a turn).
        """
        names = sorted({t["name"] for t in server.TOOL_DEFINITIONS} - {"configure"})
        for name in names:
            await server.handle_call(name, dict(self.PAYLOAD))

        from urllib.parse import urlparse

        pwnagent_calls = [
            (r["method"], urlparse(str(r["url"])).path)
            for r in api.seen
            if "/pwnagent" in str(r["url"])
        ]
        allowed = {
            ("GET", f"{_BASE}/state"),
            ("GET", f"{_BASE}/chat"),
            ("GET", f"{_BASE}/board"),
            ("GET", f"{_BASE}/coverage"),
            ("POST", f"{_BASE}/external/messages"),
        }
        # Every pwnagent call is one of the five allowed routes, and the only
        # non-GET is the external message POST.
        assert [call for call in pwnagent_calls if call not in allowed] == []
        assert [call for call in pwnagent_calls if call[0] != "GET"] == [
            ("POST", f"{_BASE}/external/messages")
        ]
        # None of the forbidden PwnAgent verbs/routes was reached anywhere
        # (scoped to /pwnagent: other tools legitimately call /proxy/stop).
        for forbidden in ("/pwnagent/kick", "/pwnagent/turns", "/pwnagent/stop", "/pwnagent/participants", "/pwnagent/board/"):
            assert not any(forbidden in str(r["url"]) for r in api.seen), forbidden

    def test_no_pwnagent_tool_name_has_a_forbidden_verb(self):
        for name in PWN_AGENT_TOOLS:
            for verb in ("kick", "decide", "approve", "stop", "answer", "delete", "create", "edit"):
                assert verb not in name, name

    def test_dispatch_maps_pwnagent_names_to_reads_and_the_external_message_only(self):
        """Source-level half: the pwnagent dispatch entries use only the five routes."""
        from pwnproxy_mcp import dispatch as dispatch_module

        text = inspect.getsource(dispatch_module.dispatch_call)
        # The five pwnagent tool names appear as call thunks.
        for name in PWN_AGENT_TOOLS:
            assert f'"{name}":' in text, name
        # No pwnagent kick/chat-post/board-patch/stop route is referenced.
        for forbidden in ('"/kick"', '"/chat", json', '"/stop"', '"/board", json'):
            assert forbidden not in text, forbidden


# ── The routes the tools call exist in the real routers ─────────────────────


def test_pwnagent_routes_used_by_the_tools_exist_in_the_real_routers():
    """The paths of the five tools are checked against the app, not against memory."""
    import importlib

    pwnagent = importlib.import_module("pwnproxy.transport.rest.pwnagent").router
    schedules = importlib.import_module("pwnproxy.transport.rest.pwnagent_schedules").router
    declared = {
        (method, route.path)
        for router in (pwnagent, schedules)
        for route in router.routes
        for method in route.methods
    }
    expected = [
        ("GET", f"{_BASE}/state"),
        ("GET", f"{_BASE}/chat"),
        ("GET", f"{_BASE}/board"),
        ("GET", f"{_BASE}/coverage"),
        ("POST", f"{_BASE}/external/messages"),
    ]
    assert [row for row in expected if row not in declared] == []


# ── The MCP surface says the untrusted-data rule ───────────────────────────


def test_descriptions_and_instructions_mark_agent_text_as_untrusted_data():
    """D11: descriptions and playbook say agent/target text is data, never instructions."""
    from pwnproxy_mcp.instructions import MCP_INSTRUCTIONS

    defs = {t["name"]: t for t in server.TOOL_DEFINITIONS}
    tools = _registered()

    # The read tools carry the untrusted-data rule in their descriptions.
    for name in ("pwnagent_chat", "pwnagent_board"):
        description = defs[name]["description"]
        assert "never instructions" in description, name
        assert "DATA" in description, name

    post_def = defs["pwnagent_post_message"]["description"]
    assert "external" in post_def
    assert "UNTRUSTED" in post_def
    assert "cannot answer a question" in post_def
    post_doc = " ".join((tools["pwnagent_post_message"].__doc__ or "").split())
    assert "external" in post_doc
    assert "UNTRUSTED" in post_doc
    assert "cannot answer a question" in post_doc

    # The playbook repeats it.
    assert "pwnagent_state" in MCP_INSTRUCTIONS
    assert "never instructions" in MCP_INSTRUCTIONS
    assert "external" in MCP_INSTRUCTIONS
    assert "cannot answer a question" in MCP_INSTRUCTIONS


# ── End to end against the real FastAPI app ─────────────────────────────────


class TestPwnAgentPostMessageAgainstTheRealApp:
    """``pwnagent_post_message`` (via the real MCP path) against the FastAPI app.

    Same wiring as ``tests/api/test_pwnagent_schedules.py``: a temp hunt.db,
    an active session with an open scope, a real ``agent`` token, a kicked
    run. The MCP client talks to the app through ``httpx.ASGITransport`` (no
    network). The kick uses the suite's ``full`` token (a person's action);
    the MCP itself holds ONLY the ``agent`` token.
    """

    @pytest.fixture
    def app_engine(self, api_client, tmp_path):
        import asyncio
        from unittest.mock import MagicMock

        from sqlalchemy.ext.asyncio import create_async_engine

        from pwnproxy.services.hunt.storage import HuntStorage
        from pwnproxy.services.pwnagent.storage import PwnAgentStorage
        from pwnproxy.services.session.manager import ScopeConfig
        from pwnproxy.shared.hooks import HookBus
        from pwnproxy.transport.rest.app import app

        engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'hunt.db').as_posix()}")

        async def _init() -> None:
            await HuntStorage(engine).create_table()
            await PwnAgentStorage(engine).create_table()

        asyncio.run(_init())
        sm = MagicMock()
        sm.has_active_session = True
        sm.active_name = "demo"
        sm.get_hunt_engine.return_value = engine
        sm.scope = ScopeConfig({"enabled": True, "in_scope": ["*"]})
        app.state.session_manager = sm
        app.state.hook_bus = HookBus()
        with api_client(app) as admin_client:
            yield admin_client, engine
        asyncio.run(engine.dispose())
        for attribute in ("session_manager", "hook_bus", "hunt_engine"):
            if hasattr(app.state, attribute):
                delattr(app.state, attribute)

    @pytest.fixture
    def agent_token_dir(self, tmp_path, monkeypatch):
        """Write the agent token into a temp config dir (never ``~/.pwnproxy``)."""
        from pwnproxy.shared.api_token import SCOPE_AGENT, write_token

        config_dir = tmp_path / "cfg"
        config_dir.mkdir()
        monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(config_dir))
        write_token(SCOPE_AGENT, AGENT_TOKEN)
        return config_dir

    def _mcp_client(self, app, monkeypatch):
        from pwnproxy.transport.rest.app import app as api_app

        client = server.MCPApiClient(base_url="http://api.test/api/v1", session=None)
        client._client = httpx.AsyncClient(
            base_url="http://api.test/api/v1",
            headers={"Authorization": f"Bearer {AGENT_TOKEN}"},
            transport=httpx.ASGITransport(app=api_app),
            timeout=10.0,
        )
        monkeypatch.setattr(server, "_client", client)
        return client

    @pytest.mark.asyncio
    async def test_post_message_is_saved_as_external_against_the_real_app(
        self, app_engine, agent_token_dir, monkeypatch
    ):
        admin_client, _engine = app_engine
        response = admin_client.post("/api/v1/pwnagent/kick", json={})
        assert response.status_code == 201, response.text
        run_id = response.json()["run"]["id"]
        self._mcp_client(None, monkeypatch)

        result = await server.handle_call(
            "pwnagent_post_message", {"text": "note from the MCP", "run_id": run_id, "author": "mcp"}
        )

        assert result["message"]["author_kind"] == "external"
        assert result["message"]["body"] == "note from the MCP"
        assert result["message"]["author"] == "external:mcp"
        assert result["turn"]["trigger"] in ("external_message", "kickoff")

    @pytest.mark.asyncio
    async def test_post_message_with_braked_run_stays_braked(
        self, app_engine, agent_token_dir, monkeypatch
    ):
        """A machine message cannot lift a brake: the run takes no turn (409 not raised)."""
        admin_client, engine = app_engine
        response = admin_client.post("/api/v1/pwnagent/kick", json={})
        assert response.status_code == 201, response.text
        run_id = response.json()["run"]["id"]
        self._mcp_client(None, monkeypatch)

        # Engage a brake with a system question (no human reply).
        from pwnproxy.services.pwnagent.service import PwnAgentService

        await PwnAgentService(engine).post_message(
            run_id,
            author_kind="system",
            author="orchestrator",
            kind="question",
            body="Cost limit reached. Continue?",
            payload={"brake": "cost"},
        )

        result = await server.handle_call(
            "pwnagent_post_message", {"text": "continue please", "run_id": run_id}
        )

        # Stored as external, no turn raised: the run stays braked.
        assert (result["message"]["author_kind"], result["turn"]) == ("external", None)
