"""MCP ``intruder_run`` against the real ``POST /intruder/run`` contract.

Regression for the always-422 tool: it sent ``{url, payload_positions,
wordlist}`` while the REST API requires ``{raw_request, wordlist_path,
mode, concurrency}`` (the shape the Web UI sends). Expected bodies come
from that REST contract — and are validated against the real
``IntruderRunRequest`` model — never from what the tool happened to send.
"""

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
from pwnproxy_mcp.intruder_tools import build_intruder_body  # noqa: E402

AGENT_TOKEN = "agent-token-intruder-77"

RAW_REQUEST = "GET /?user=§admin§ HTTP/1.1\r\nHost: example.test\r\n\r\n"

RUNNING_REPLY = {"attack_id": "t-1", "task_id": "t-1", "status": "running", "total": 3}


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


class _ToolRecorder:
    """Minimal stand-in for ``FastMCP``: records every tool declared."""

    def __init__(self) -> None:
        self.tools: dict[str, Any] = {}

    def tool(self):
        def register(fn):
            self.tools[fn.__name__] = fn
            return fn

        return register


class TestIntruderRunContract:
    @pytest.mark.asyncio
    async def test_both_paths_send_the_rest_body_and_pass_the_running_reply(self, api):
        api.replies[("POST", "/api/v1/intruder/run")] = (200, RUNNING_REPLY)
        recorder = _ToolRecorder()
        server._register_tools(recorder)

        fastmcp_result = await recorder.tools["intruder_run"](
            raw_request=RAW_REQUEST, wordlist_path="words.txt"
        )
        rpc_result = await server.handle_call(
            "intruder_run",
            {
                "raw_request": RAW_REQUEST,
                "wordlist_path": "words.txt",
                "mode": "cluster_bomb",
                "concurrency": 3,
            },
        )

        assert json.loads(fastmcp_result) == RUNNING_REPLY
        assert rpc_result == RUNNING_REPLY
        assert [(r["method"], r["url"], r["body"]) for r in api.seen] == [
            (
                "POST",
                "http://api.test/api/v1/intruder/run",
                {
                    "raw_request": RAW_REQUEST,
                    "mode": "sniper",
                    "wordlist_path": "words.txt",
                    "concurrency": 10,
                },
            ),
            (
                "POST",
                "http://api.test/api/v1/intruder/run",
                {
                    "raw_request": RAW_REQUEST,
                    "mode": "cluster_bomb",
                    "wordlist_path": "words.txt",
                    "concurrency": 3,
                },
            ),
        ]

    def test_the_body_validates_against_the_real_rest_model(self):
        """The exact body both paths send is accepted by the API's own schema."""
        from pwnproxy.transport.rest.intruder import IntruderRunRequest

        body = build_intruder_body(
            raw_request=RAW_REQUEST, wordlist_path="words.txt", mode="sniper", concurrency=10
        )

        request = IntruderRunRequest(**body)
        assert (
            request.raw_request,
            request.wordlist_path,
            request.mode,
            request.concurrency,
        ) == (RAW_REQUEST, "words.txt", "sniper", 10)
        assert body == {
            "raw_request": RAW_REQUEST,
            "mode": "sniper",
            "wordlist_path": "words.txt",
            "concurrency": 10,
        }

    def test_signature_and_declaration_carry_the_rest_fields(self, api):
        recorder = _ToolRecorder()
        server._register_tools(recorder)
        definition = next(t for t in server.TOOL_DEFINITIONS if t["name"] == "intruder_run")

        params = list(inspect.signature(recorder.tools["intruder_run"]).parameters)
        assert params == ["raw_request", "wordlist_path", "mode", "concurrency"]
        assert list(definition["inputSchema"]["properties"]) == params
        assert definition["inputSchema"]["required"] == ["raw_request", "wordlist_path"]
        # The old, always-422 fields are gone from both declaration sites.
        assert "url" not in definition["inputSchema"]["properties"]
        assert "payload_positions" not in definition["inputSchema"]["properties"]
        assert "wordlist" not in definition["inputSchema"]["properties"]

    @pytest.mark.asyncio
    async def test_missing_wordlist_path_raises(self, api):
        with pytest.raises(KeyError):
            await server.handle_call("intruder_run", {"raw_request": RAW_REQUEST})


class TestIntruderRunScopeRefusals:
    """Out-of-scope launches keep the API's 409/422 verdict, with its reason."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "status,detail",
        [
            (
                409,
                {
                    "reason": "scope_off",
                    "message": "Session scope is off: enable it before sending",
                    "urls": [],
                },
            ),
            (
                422,
                {
                    "reason": "out_of_scope",
                    "message": "Target out of scope: http://example.test/",
                    "urls": ["http://example.test/"],
                },
            ),
        ],
    )
    async def test_the_refusal_reaches_the_agent_verbatim(self, api, status, detail):
        api.replies[("POST", "/api/v1/intruder/run")] = (status, {"detail": detail})

        result = await server.handle_call(
            "intruder_run", {"raw_request": RAW_REQUEST, "wordlist_path": "words.txt"}
        )

        assert result == {"error": json.dumps(detail), "status_code": status}
        assert len(api.seen) == 1
