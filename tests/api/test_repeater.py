import asyncio
import tempfile
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.services.repeater.engine import RepeaterEngine
from pwnproxy.services.session.store import TaskStore
from pwnproxy.shared.db import Base as CoreBase
from pwnproxy.shared.hooks import HookBus
from pwnproxy.shared.task_model import create_task_engine, init_task_db
from pwnproxy.transport.rest.app import app


@pytest.fixture
def test_app(api_client):
    hook_bus = HookBus()

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        traffic_engine = create_async_engine(f"sqlite+aiosqlite:///{Path(tmp)/'traffic.db'}")
        scanner_engine = create_async_engine(f"sqlite+aiosqlite:///{Path(tmp)/'scanner.db'}")
        task_engine = create_task_engine(str(tmp))

        async def _init():
            async with traffic_engine.begin() as conn:
                await conn.run_sync(CoreBase.metadata.create_all)
            await init_task_db(task_engine)
        asyncio.run(_init())

        task_store = TaskStore(task_engine)
        asyncio.run(task_store.init())

        session_mgr = MagicMock()
        session_mgr.active_name = "default"
        session_mgr.task_store = task_store

        app.state.hook_bus = hook_bus
        app.state.traffic_engine = traffic_engine
        app.state.scanner_engine = scanner_engine
        app.state.token_storage = None
        app.state.interceptor_controller = None
        app.state.repeater_engine = None
        app.state.intruder_engine = None
        app.state.task_store = task_store
        app.state.session_manager = session_mgr
        app.state.plugin_loader = None

        with api_client(app) as client:
            yield client, task_store

        asyncio.run(traffic_engine.dispose())
        asyncio.run(scanner_engine.dispose())
        asyncio.run(task_engine.dispose())


class TestRepeater:
    def test_send_request(self, test_app):
        client, task_store = test_app

        mock_resp = AsyncMock()
        mock_resp.status_code = 200
        mock_resp.headers = {"content-type": "text/plain"}
        mock_resp.text = "Hello World"

        mock_engine = MagicMock()
        mock_engine.send = AsyncMock(return_value=mock_resp)
        mock_engine.close = AsyncMock()

        with patch("pwnproxy.transport.rest.repeater.RepeaterEngine", return_value=mock_engine):
            r = client.post("/api/v1/repeater/send", json={
                "raw_request": "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
            })

        assert r.status_code == 200
        body = r.json()
        assert body["status_code"] == 200
        assert "Hello World" in body["body_preview"]
        assert body["task_id"]


class TestEngineContentLength:
    """Replayed bodies may be edited after capture; the stale captured
    ``Content-Length`` must not reach the wire (h11 LocalProtocolError:
    'Too much data for declared Content-Length')."""

    @staticmethod
    def _make_engine(captured):
        def handler(request: httpx.Request) -> httpx.Response:
            captured.append(request)
            return httpx.Response(200, text="ok")

        engine = RepeaterEngine()
        engine._client = httpx.AsyncClient(transport=httpx.MockTransport(handler), verify=False)
        return engine

    @pytest.mark.parametrize("case", ["larger", "smaller", "equal"])
    def test_stale_content_length_dropped(self, case):
        original_body = '{"id": 1}'
        new_bodies = {
            "larger": '{"id": 1, "isPro": true}',   # longer than declared length
            "smaller": '{"id": 9}',                  # shorter
            "equal": '{"id": 5}',                     # same byte length
        }
        final_body = new_bodies[case]
        stale_len = str(len(original_body))
        captured: list[httpx.Request] = []
        engine = self._make_engine(captured)
        parsed = {
            "method": "POST",
            "url": "https://example.com/api/item",
            "path": "/api/item",
            "headers": {"Host": "example.com", "Content-Length": stale_len},
            "body": final_body,
        }

        async def run():
            try:
                resp = await engine.send(parsed)
            finally:
                await engine.close()
            return resp

        resp = asyncio.run(run())

        assert resp.status_code == 200
        assert len(captured) == 1
        sent = captured[0]
        sent_bytes = sent.content
        expected_cl = str(len(sent_bytes)).encode()
        # Single Content-Length header, equal to the final body size on the wire.
        cl_values = [v for k, v in sent.headers.raw if k.lower() == b"content-length"]
        assert cl_values == [expected_cl]
        assert sent_bytes == final_body.encode("utf-8")

    def test_no_body_gets_no_content_length(self):
        captured: list[httpx.Request] = []
        engine = self._make_engine(captured)
        parsed = {
            "method": "GET",
            "url": "https://example.com/",
            "path": "/",
            "headers": {"Host": "example.com", "Content-Length": "42"},
            "body": "",
        }

        async def run():
            try:
                return await engine.send(parsed)
            finally:
                await engine.close()

        resp = asyncio.run(run())
        assert resp.status_code == 200
        sent = captured[0]
        cl_values = [v for k, v in sent.headers.raw if k.lower() == b"content-length"]
        # The stale "42" must not survive; whatever httpx derives is fine.
        assert b"42" not in cl_values
