"""Raw wire MCP tests (unit level): ``raw_send`` + ``replay_flow``'s new flag.

Covers the MCP half of «MCP raw_send tool with scope gating» (change
``raw-wire-transport``, lote D) against ``httpx.MockTransport``: the body
builder, the verbatim ``403``/``409``/``400`` pass-through, the ``dry_run``
plan and the real-send response, the declaration parity of both MCP paths,
and ``replay_flow``'s additive ``keep_content_length`` flag. The real
endpoint (auth middleware, scope gates, zero sockets) is covered in
``test_raw_send_integration.py``. Expected values come from the contract.
"""

import inspect
import json
import sys
from pathlib import Path

import httpx
import pytest

_REPO_ROOT = Path(__file__).resolve().parent.parent.parent
_MCP_SRC = _REPO_ROOT / "apps/mcp/src"
for p in (_REPO_ROOT, _MCP_SRC):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from pwnproxy_mcp import server  # noqa: E402

from pwnproxy.services.session.target_policy import (  # noqa: E402
    TARGET_OUT_OF_SCOPE,
    build_target_blocked_message,
)

AGENT_TOKEN = "agent-token-raw-send-42"

#: The API's own 403 wording (``RAW_SEND_SCOPE_REQUIRED_DETAIL``).
SCOPE_403_DETAIL = (
    "Real raw sending requires a token of scope 'full'; "
    "dry_run=true returns the validated plan without sending anything."
)

RAW = "GET / HTTP/1.1\r\nHost: 127.0.0.1:9\r\n\r\n"


class FakeApi:
    """In-memory API behind ``httpx.MockTransport`` (same shape as the suite)."""

    def __init__(self) -> None:
        self.replies: dict[tuple[str, str], tuple[int, object]] = {}
        self.seen: list[dict[str, object]] = []

    def handler(self, request):
        body = json.loads(request.content) if request.content else None
        self.seen.append({"method": request.method, "url": str(request.url), "body": body})
        status, reply = self.replies.get((request.method, request.url.path), (200, {"ok": True}))
        return httpx.Response(status, json=reply, request=request)


@pytest.fixture
def api(tmp_path, monkeypatch):
    """Point the MCP at :class:`FakeApi` with the agent token in a temp dir."""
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


class _ToolRecorder:
    """Minimal ``FastMCP`` stand-in: records every registered tool."""

    def __init__(self) -> None:
        self.tools: dict[str, object] = {}

    def tool(self):
        def register(fn):
            self.tools[fn.__name__] = fn
            return fn

        return register


class TestRawSendBody:
    @pytest.mark.asyncio
    async def test_body_carries_raw_mode_and_only_what_was_set(self, api):
        await server.handle_call("raw_send", {"raw_request": RAW})
        assert api.seen[0]["url"] == "http://api.test/api/v1/repeater/send"
        assert api.seen[0]["body"] == {
            "raw_request": RAW, "wire_mode": "raw_http1", "dry_run": False,
        }
        follow_up = "GET /next HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
        await server.handle_call("raw_send", {
            "raw_request": RAW, "url": "http://127.0.0.1:9/p", "pause_offset": 12,
            "pause_ms": 400, "detect_early_response": True,
            "abort_on_early_response": False, "follow_up_raw_request": follow_up,
            "dry_run": True,
        })
        assert api.seen[1]["body"] == {
            "raw_request": RAW, "wire_mode": "raw_http1", "dry_run": True,
            "url": "http://127.0.0.1:9/p", "pause_offset": 12, "pause_ms": 400,
            "detect_early_response": True, "abort_on_early_response": False,
            "follow_up_raw_request": follow_up,
        }


class TestRawSendScopeGating:
    @pytest.mark.asyncio
    async def test_agent_real_send_is_refused_with_the_clear_message(self, api):
        api.replies[("POST", "/api/v1/repeater/send")] = (403, {"detail": SCOPE_403_DETAIL})

        result = await server.handle_call("raw_send", {"raw_request": RAW})

        assert result == {"error": SCOPE_403_DETAIL, "status_code": 403}
        assert "full" in result["error"]
        assert "dry_run=true" in result["error"]

    @pytest.mark.asyncio
    async def test_out_of_scope_target_answers_the_409_target_gate_verbatim(self, api):
        target_url = "http://outside.test"
        detail = {
            "reason": TARGET_OUT_OF_SCOPE,
            "message": build_target_blocked_message(TARGET_OUT_OF_SCOPE, urls=[target_url]),
            "urls": [target_url],
        }
        api.replies[("POST", "/api/v1/repeater/send")] = (409, {"detail": detail})

        result = await server.handle_call("raw_send", {"raw_request": RAW})

        assert result["status_code"] == 409
        assert json.loads(result["error"]) == detail


class TestRawSendPlanAndResponse:
    @pytest.mark.asyncio
    async def test_dry_run_plan_passes_through_as_the_only_call(self, api):
        plan = {
            "task_id": None, "wire_mode": "raw_http1", "dry_run": True,
            "target_url": "http://127.0.0.1:9", "byte_length": len(RAW.encode("utf-8")),
            "pause_offset": None, "pause_ms": 0, "detect_early_response": False,
            "abort_on_early_response": True, "has_follow_up": False,
            "redacted_preview": RAW,
        }
        api.replies[("POST", "/api/v1/repeater/send")] = (200, plan)

        result = await server.handle_call("raw_send", {"raw_request": RAW, "dry_run": True})

        assert result == plan
        assert len(api.seen) == 1  # the plan is the only request: nothing sent

    @pytest.mark.asyncio
    async def test_real_send_returns_the_server_response_and_timings(self, api):
        evidence = {
            "task_id": "t1", "status_code": 200, "body_preview": "ok",
            "timing_ms": 12.3, "wire_mode": "raw_http1", "ttfb_ms": 5.1,
            "total_ms": 12.3, "early_response_detected": False,
            "protocol": "http/1.1", "bytes_written": 32,
        }
        api.replies[("POST", "/api/v1/repeater/send")] = (200, evidence)

        result = await server.handle_call("raw_send", {"raw_request": RAW})

        assert result == evidence


class TestRawSendRegistration:
    def test_both_declaration_sites_agree_on_raw_send(self):
        recorder = _ToolRecorder()
        server._register_tools(recorder)
        defs = {t["name"]: t for t in server.TOOL_DEFINITIONS}
        assert "raw_send" in recorder.tools and "raw_send" in defs
        sig = inspect.signature(recorder.tools["raw_send"]).parameters
        assert set(sig) == set(defs["raw_send"]["inputSchema"]["properties"])
        required = [p for p, v in sig.items() if v.default is inspect.Parameter.empty]
        assert required == ["raw_request"]
        assert defs["raw_send"]["inputSchema"]["required"] == ["raw_request"]

    @pytest.mark.asyncio
    async def test_registered_raw_send_tool_end_to_end(self, api):
        recorder = _ToolRecorder()
        server._register_tools(recorder)

        raw = await recorder.tools["raw_send"](raw_request=RAW, dry_run=True)

        assert json.loads(raw) == {"ok": True}
        assert api.seen[0]["body"] == {
            "raw_request": RAW, "wire_mode": "raw_http1", "dry_run": True,
        }


class TestReplayFlowKeepContentLength:
    @pytest.mark.asyncio
    async def test_default_body_is_byte_identical_to_the_pre_change_contract(self, api):
        await server.handle_call("replay_flow", {"flow_id": 7, "path": "/api/x"})

        assert api.seen[0]["body"] == {"flow_id": 7, "path": "/api/x"}
        assert "keep_content_length" not in api.seen[0]["body"]

    @pytest.mark.asyncio
    async def test_opting_in_rides_the_flag(self, api):
        await server.handle_call("replay_flow", {"flow_id": 7, "keep_content_length": True})

        assert api.seen[0]["body"] == {"flow_id": 7, "keep_content_length": True}

    def test_signature_and_schema_declare_the_additive_flag(self):
        recorder = _ToolRecorder()
        server._register_tools(recorder)
        sig = inspect.signature(recorder.tools["replay_flow"]).parameters
        assert sig["keep_content_length"].default is False
        defs = {t["name"]: t for t in server.TOOL_DEFINITIONS}
        schema = defs["replay_flow"]["inputSchema"]
        assert schema["properties"]["keep_content_length"] == {"type": "boolean"}
        assert "keep_content_length" not in schema["required"]