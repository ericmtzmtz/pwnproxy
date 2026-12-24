"""Raw wire MCP tests (integration level): the REAL endpoint end to end.

The integration half of «MCP raw_send tool with scope gating» (change
``raw-wire-transport``, lote D): the MCP client talks to the REAL FastAPI
app over ``httpx.ASGITransport`` — real auth middleware, real scope gates,
no port. An agent real send is refused by the endpoint with the clear
message; an agent ``dry_run`` on an in-scope target returns the validated
plan with zero sockets open; a full-scope out-of-scope target answers the
``409`` target gate verbatim and opens no socket. The unit-level pass-through
lives in ``test_raw_send.py``.
"""

import asyncio
import contextlib
import json
import os
import socket
import sys
import threading
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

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


class _SocketCounter:
    """Loopback listener counting every connection that arrives (0 = sent)."""

    def __init__(self) -> None:
        self.count = 0
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(4)
        self._running = True
        self._thread = threading.Thread(target=self._loop, daemon=True)

    @property
    def port(self) -> int:
        return self._sock.getsockname()[1]

    def start(self):
        self._thread.start()
        return self

    def stop(self):
        self._running = False
        with contextlib.suppress(OSError):
            self._sock.close()
        self._thread.join(timeout=2)

    def _loop(self):
        while self._running:
            try:
                conn, _ = self._sock.accept()
            except OSError:
                return
            self.count += 1
            conn.close()


@pytest.fixture
def listener():
    counter = _SocketCounter().start()
    yield counter
    counter.stop()


@pytest.fixture
def integration(tmp_path, monkeypatch, listener):
    """The REAL endpoint over ASGI: agent token, task store, live scope."""
    from pwnproxy_mcp import server as server_mod

    from pwnproxy.services.session.manager import ScopeConfig
    from pwnproxy.services.session.store import TaskStore
    from pwnproxy.shared.api_token import SCOPE_AGENT, write_token
    from pwnproxy.shared.task_model import create_task_engine, init_task_db
    from pwnproxy.transport.rest.app import app

    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(tmp_path))
    monkeypatch.delenv("PWNPROXY_MCP_TOKEN", raising=False)
    write_token(SCOPE_AGENT, AGENT_TOKEN)
    task_engine = create_task_engine(str(tmp_path))
    asyncio.run(init_task_db(task_engine))
    task_store = TaskStore(task_engine)
    asyncio.run(task_store.init())
    session_mgr = MagicMock()
    session_mgr.active_name = "default"
    session_mgr.task_store = task_store
    session_mgr.scope = None
    app.state.task_store = task_store
    app.state.session_manager = session_mgr
    client = server_mod.MCPApiClient(base_url="http://integration.test/api/v1", session=None)
    client._client._transport = httpx.ASGITransport(app=app)
    monkeypatch.setattr(server_mod, "_client", client)
    yield SimpleNamespace(
        app=app, session_mgr=session_mgr, scope_config=ScopeConfig, listener=listener
    )
    asyncio.run(task_engine.dispose())


class TestRawSendAgainstTheRealEndpoint:
    @pytest.mark.asyncio
    async def test_agent_real_send_is_refused_by_the_real_endpoint(self, integration):
        result = await server.handle_call("raw_send", {"raw_request": RAW})

        assert result == {"error": SCOPE_403_DETAIL, "status_code": 403}
        assert "full" in result["error"]
        assert "dry_run=true" in result["error"]

    @pytest.mark.asyncio
    async def test_agent_dry_run_in_scope_returns_the_validated_plan(self, integration):
        integration.session_mgr.scope = integration.scope_config(
            {"enabled": True, "in_scope": ["127.0.0.1:*"]}
        )
        host = f"127.0.0.1:{integration.listener.port}"
        raw = f"GET / HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer SECRET-9999\r\n\r\n"

        result = await server.handle_call(
            "raw_send", {"raw_request": raw, "dry_run": True, "pause_ms": 400,
                        "detect_early_response": True}
        )

        assert result["dry_run"] is True
        assert result["task_id"] is None
        assert result["target_url"] == f"http://{host}"
        assert result["byte_length"] == len(raw.encode("utf-8"))
        assert result["pause_ms"] == 400
        assert result["detect_early_response"] is True
        assert result["abort_on_early_response"] is True
        assert result["has_follow_up"] is False
        # Design D5 at the wire boundary: the preview carries no secret.
        assert "SECRET-9999" not in result["redacted_preview"]
        assert "[redacted]" in result["redacted_preview"]
        assert integration.listener.count == 0  # zero sockets open

    @pytest.mark.asyncio
    async def test_full_scope_out_of_scope_answers_409_and_opens_no_socket(
        self, integration, monkeypatch
    ):
        from pwnproxy_mcp import server as server_mod

        # The MCP normally holds the agent token; PWNPROXY_MCP_TOKEN lets the
        # client carry the suite's full token through the real middleware.
        monkeypatch.setenv("PWNPROXY_MCP_TOKEN", os.environ["PWNPROXY_API_TOKEN"])
        client = server_mod.MCPApiClient(base_url="http://integration.test/api/v1")
        client._client._transport = httpx.ASGITransport(app=integration.app)
        monkeypatch.setattr(server_mod, "_client", client)
        integration.session_mgr.scope = integration.scope_config(
            {"enabled": True, "in_scope": ["example.com"]}
        )
        host = f"127.0.0.1:{integration.listener.port}"

        result = await server.handle_call(
            "raw_send", {"raw_request": f"GET / HTTP/1.1\r\nHost: {host}\r\n\r\n"}
        )

        assert result["status_code"] == 409
        assert json.loads(result["error"]) == {
            "reason": TARGET_OUT_OF_SCOPE,
            "message": build_target_blocked_message(
                TARGET_OUT_OF_SCOPE, urls=[f"http://{host}"]
            ),
            "urls": [f"http://{host}"],
        }
        assert integration.listener.count == 0  # the gate fired before any socket