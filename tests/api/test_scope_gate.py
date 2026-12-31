"""Scope gate of the Repeater, flow replay and Intruder endpoints.

Every scenario runs against a real loopback HTTP server that records the
requests it receives (or counts the connections, for the raw socket mode), so
a rejection is proven by the absence of traffic, not by a mocked send. The
TaskStore used here records its creates, so "no task row" is asserted directly.
"""

# ruff: noqa: F811

from __future__ import annotations

import asyncio
import contextlib
import http.server
import importlib
import itertools
import threading
import time
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi import HTTPException
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import sessionmaker

from pwnproxy.services.intruder.engine import IntruderEngine
from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.services.session.target_policy import (
    TARGET_OUT_OF_SCOPE,
    TARGET_SCOPE_NO_RULES,
    TARGET_SCOPE_OFF,
    build_target_blocked_message,
)
from pwnproxy.shared.config_dir import config_dir
from pwnproxy.shared.db import Base as CoreBase
from pwnproxy.shared.db import FlowRecord
from pwnproxy.shared.hooks import HookBus
from pwnproxy.shared.task_model import create_task_engine, init_task_db
from pwnproxy.transport.rest.app import app
from pwnproxy.transport.rest.repeater import RepeaterSendRequest, repeater_send
from pwnproxy.transport.rest.tasks import _run_intruder

from ._repeater_raw_fakes import RecordingTaskStore, agent_app, loopback, raw_app, scene  # noqa: F401


def _detail(reason: str, job: str, urls: list[str]) -> dict:
    return {
        "reason": reason,
        "message": build_target_blocked_message(reason, job=job, urls=urls),
        "urls": urls,
    }


def _scope(enabled: bool, in_scope: list[str]) -> ScopeConfig:
    return ScopeConfig({"enabled": enabled, "in_scope": in_scope})


class _CountingHandler(http.server.BaseHTTPRequestHandler):
    """Answers every request and records it on the server object."""

    protocol_version = "HTTP/1.1"

    def _record(self, with_body: bool = False) -> None:
        body = b""
        if with_body:
            length = int(self.headers.get("Content-Length", "0") or 0)
            body = self.rfile.read(length) if length else b""
        self.server.received.append((self.command, self.path, body))  # type: ignore[attr-defined]
        on_request = getattr(self.server, "on_request", None)
        if callable(on_request):
            on_request()
        if getattr(self.server, "redirect_to", None):
            self.send_response(302)
            self.send_header("Location", self.server.redirect_to)  # type: ignore[attr-defined]
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    do_GET = lambda self: _CountingHandler._record(self)  # noqa: E731
    do_POST = lambda self: _CountingHandler._record(self, with_body=True)  # noqa: E731

    def log_message(self, *args: object) -> None:
        """Keep the test output free of per-request logging."""


class _CountingServer:
    def __enter__(self) -> http.server.ThreadingHTTPServer:
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _CountingHandler)
        self.server.received = []  # type: ignore[attr-defined]
        self.server.redirect_to = None  # type: ignore[attr-defined]
        self.server.on_request = None  # type: ignore[attr-defined]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        return self.server

    def __exit__(self, *exc: object) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    @property
    def port(self) -> int:
        return int(self.server.server_address[1])


def _poll_attack(client: Any, task_id: str, timeout: float = 30.0) -> dict:
    deadline = time.monotonic() + timeout
    poll: dict = {}
    while time.monotonic() < deadline:
        poll = client.get(f"/api/v1/intruder/attack/{task_id}").json()
        if poll["status"] in ("completed", "failed", "cancelled"):
            return poll
        time.sleep(0.1)
    raise AssertionError(f"attack {task_id} did not finish in time: {poll!r}")


@pytest.fixture
def intruder_scene(api_client):
    """Full-token client with a real Intruder engine and recording store."""
    with contextlib.closing(scene(api_client)) as gen:
        client, store, mgr = next(gen)
        app.state.intruder_engine = IntruderEngine(concurrency=1)
        yield client, store, mgr


_WORDLIST_COUNTER = itertools.count(1)


def _wordlist(tmp_path: Path, words: list[str]) -> str:
    root = config_dir() / "wordlists"
    root.mkdir(parents=True, exist_ok=True)
    path = root / f"{tmp_path.name}-{next(_WORDLIST_COUNTER)}.txt"
    path.write_text("\n".join(words))
    return str(path)


def _intruder_body(raw: str, wordlist_path: str) -> dict:
    return {"raw_request": raw, "mode": "sniper", "wordlist_path": wordlist_path, "concurrency": 1}


# --- POST /repeater/send, standard mode, agent token ------------------------


class TestRepeaterStandardAgentGate:
    def test_scope_off_answers_409_without_task_or_traffic(self, agent_app):
        client, store, mgr = agent_app
        mgr.scope = _scope(False, ["127.0.0.1:*"])
        with loopback() as server:
            raw = f"GET / HTTP/1.1\r\nHost: 127.0.0.1:{server.port}\r\n\r\n"
            r = client.post("/api/v1/repeater/send", json={"raw_request": raw})
            assert r.status_code == 409
            assert r.json()["detail"] == _detail(TARGET_SCOPE_OFF, "Repeater", [])
            assert server.connection_count == 0
            assert store.creates == []

    def test_scope_without_rules_answers_409(self, agent_app):
        client, store, mgr = agent_app
        mgr.scope = _scope(True, [])
        with loopback() as server:
            raw = f"GET / HTTP/1.1\r\nHost: 127.0.0.1:{server.port}\r\n\r\n"
            r = client.post("/api/v1/repeater/send", json={"raw_request": raw})
            assert r.status_code == 409
            assert r.json()["detail"] == _detail(TARGET_SCOPE_NO_RULES, "Repeater", [])
            assert server.connection_count == 0
            assert store.creates == []

    def test_unavailable_scope_fails_closed(self, agent_app):
        client, store, mgr = agent_app
        mgr.scope = None  # no live ScopeConfig at all
        with loopback() as server:
            raw = f"GET / HTTP/1.1\r\nHost: 127.0.0.1:{server.port}\r\n\r\n"
            r = client.post("/api/v1/repeater/send", json={"raw_request": raw})
            assert r.status_code == 409
            assert r.json()["detail"] == _detail(TARGET_SCOPE_OFF, "Repeater", [])
            assert server.connection_count == 0
            assert store.creates == []

    def test_out_of_scope_host_answers_422_with_the_resolved_url(self, agent_app):
        client, store, mgr = agent_app
        mgr.scope = _scope(True, ["acme.example"])
        with loopback() as server:
            raw = f"GET /path?q=1 HTTP/1.1\r\nHost: 127.0.0.1:{server.port}\r\n\r\n"
            r = client.post("/api/v1/repeater/send", json={"raw_request": raw})
            url = f"http://127.0.0.1:{server.port}/path?q=1"
            assert r.status_code == 422
            assert r.json()["detail"] == _detail(TARGET_OUT_OF_SCOPE, "Repeater", [url])
            assert server.connection_count == 0
            assert store.creates == []

    def test_userinfo_absolute_form_cannot_smuggle_the_host(self, agent_app):
        client, store, mgr = agent_app
        mgr.scope = _scope(True, ["*.acme.example"])
        with loopback() as server:
            raw = (
                f"GET https://api.acme.example@127.0.0.1:{server.port}/ HTTP/1.1\r\n"
                "Host: api.acme.example\r\n\r\n"
            )
            r = client.post("/api/v1/repeater/send", json={"raw_request": raw})
            url = f"https://api.acme.example@127.0.0.1:{server.port}/"
            assert r.status_code == 422
            assert r.json()["detail"] == _detail(TARGET_OUT_OF_SCOPE, "Repeater", [url])
            assert server.connection_count == 0
            assert store.creates == []

    def test_in_scope_send_goes_through(self, agent_app):
        client, store, mgr = agent_app
        mgr.scope = _scope(True, ["127.0.0.1:*"])
        with loopback() as server:
            raw = f"GET / HTTP/1.1\r\nhost: 127.0.0.1:{server.port}\r\nx-forwarded-proto: http\r\n\r\n"
            r = client.post("/api/v1/repeater/send", json={"raw_request": raw})
            assert r.status_code == 200, r.text
            assert r.json()["status_code"] == 200
            assert server.connection_count == 1
            assert len(store.creates) == 1

    def test_redirect_is_not_followed(self, agent_app):
        client, store, mgr = agent_app
        mgr.scope = _scope(True, ["127.0.0.1:*"])
        with loopback() as landed, loopback() as redirector:
            # Rebuild the redirector with a Location pointing at the second server.
            redirector.stop()
            response = (
                "HTTP/1.1 302 Found\r\n"
                f"Location: http://127.0.0.1:{landed.port}/landed\r\n"
                "Content-Length: 0\r\n\r\n"
            ).encode()
            with loopback(response=response) as redir:
                raw = f"GET / HTTP/1.1\r\nHost: 127.0.0.1:{redir.port}\r\n\r\n"
                r = client.post("/api/v1/repeater/send", json={"raw_request": raw})
                assert r.status_code == 200, r.text
                assert r.json()["status_code"] == 302
                assert landed.connection_count == 0
                assert redir.connection_count == 1

    def test_unknown_token_scope_is_treated_as_not_full(self, raw_app):
        _, store, mgr = raw_app
        mgr.scope = _scope(False, ["127.0.0.1:*"])
        fake_request = SimpleNamespace(
            app=SimpleNamespace(
                state=SimpleNamespace(session_manager=mgr, task_store=store)
            ),
            state=SimpleNamespace(scope="some-unknown-scope"),
        )
        body = RepeaterSendRequest(
            raw_request="GET / HTTP/1.1\r\nHost: 127.0.0.1:9\r\n\r\n"
        )
        with pytest.raises(HTTPException) as raised:
            asyncio.run(repeater_send(fake_request, body))  # type: ignore[arg-type]
        assert raised.value.status_code == 409
        assert raised.value.detail == _detail(TARGET_SCOPE_OFF, "Repeater", [])
        assert store.creates == []


# --- POST /repeater/send, raw mode, agent token -----------------------------


class TestRepeaterRawAgentGate:
    def test_agent_dry_run_scope_off_answers_409(self, agent_app):
        client, store, mgr = agent_app
        mgr.scope = _scope(False, ["127.0.0.1:*"])
        with loopback() as server:
            raw = f"GET / HTTP/1.1\r\nHost: 127.0.0.1:{server.port}\r\n\r\n"
            r = client.post(
                "/api/v1/repeater/send",
                json={"raw_request": raw, "wire_mode": "raw_http1", "dry_run": True},
            )
            assert r.status_code == 409
            assert r.json()["detail"] == _detail(TARGET_SCOPE_OFF, "Repeater", [])
            assert server.connection_count == 0
            assert store.creates == []

    def test_agent_dry_run_out_of_scope_answers_422(self, agent_app):
        client, store, mgr = agent_app
        mgr.scope = _scope(True, ["acme.example"])
        with loopback() as server:
            raw = f"GET / HTTP/1.1\r\nHost: 127.0.0.1:{server.port}\r\n\r\n"
            r = client.post(
                "/api/v1/repeater/send",
                json={"raw_request": raw, "wire_mode": "raw_http1", "dry_run": True},
            )
            url = f"http://127.0.0.1:{server.port}"
            assert r.status_code == 422
            assert r.json()["detail"] == _detail(TARGET_OUT_OF_SCOPE, "Repeater", [url])
            assert server.connection_count == 0
            assert store.creates == []

    def test_full_token_manual_send_is_unchanged(self, raw_app):
        # A full token keeps today's behaviour in standard mode: no gate even
        # with the scope on and the host not covered.
        client, store, mgr = raw_app
        mgr.scope = _scope(True, ["acme.example"])
        with loopback() as server:
            raw = f"GET / HTTP/1.1\r\nHost: 127.0.0.1:{server.port}\r\n\r\n"
            r = client.post("/api/v1/repeater/send", json={"raw_request": raw})
            assert r.status_code == 200, r.text
            assert server.connection_count == 1
            assert len(store.creates) == 1


# --- POST /repeater/replay-flow ----------------------------------------------


@pytest.fixture
def flow_scene(api_client):
    """Seeded traffic DB with one authenticated flow and a recording store."""
    hook_bus = HookBus()
    app.state.hook_bus = hook_bus
    import tempfile

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        traffic_engine = create_async_engine(f"sqlite+aiosqlite:///{Path(tmp) / 'traffic.db'}")
        task_engine = create_task_engine(str(tmp))

        async def _init() -> None:
            async with traffic_engine.begin() as conn:
                await conn.run_sync(CoreBase.metadata.create_all)
            await init_task_db(task_engine)

        asyncio.run(_init())
        store = RecordingTaskStore(task_engine)
        asyncio.run(store.init())

        mgr = MagicMock()
        mgr.active_name = "default"
        mgr.task_store = store
        mgr.scope = None
        mgr.get_traffic_engine.return_value = traffic_engine
        app.state.session_manager = mgr
        app.state.task_store = store
        app.state.traffic_engine = traffic_engine
        app.state.scanner_engine = None
        app.state.intruder_engine = None
        app.state.plugin_loader = None

        factory = sessionmaker(traffic_engine, class_=AsyncSession, expire_on_commit=False)

        async def _seed() -> None:
            async with factory() as session:
                session.add(
                    FlowRecord(
                        method="GET",
                        url="http://studio.acme.example/api/orders/10",
                        status_code=200,
                        request_headers={
                            "Host": "studio.acme.example",
                            "Cookie": "session=SECRET-COOKIE-VALUE",
                            "Authorization": "Bearer SECRET-TOKEN-VALUE",
                            "Content-Type": "application/json",
                        },
                        request_body=b'{"data": {"urlId": "own-42"}}',
                        response_headers={},
                        response_body=None,
                        timestamp=datetime.utcnow(),
                    )
                )
                await session.commit()

        asyncio.run(_seed())
        with api_client(app) as client:
            yield client, store, mgr
        asyncio.run(traffic_engine.dispose())
        asyncio.run(task_engine.dispose())


def _mock_engine(captured: list) -> MagicMock:
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.headers = {"content-type": "text/plain"}
    mock_resp.text = "RESPONSE-OK"
    engine = MagicMock()
    engine.send = AsyncMock(side_effect=lambda parsed: captured.append(parsed) or mock_resp)
    engine.close = AsyncMock()
    return engine


class TestReplayFlowGate:
    def test_full_token_scope_off_blocks_before_task_tab_and_send(self, flow_scene, monkeypatch):
        client, store, mgr = flow_scene
        mgr.scope = _scope(False, ["studio.acme.example"])
        flow_mod = importlib.import_module("pwnproxy.transport.rest.flow_replay")
        saved_tabs: list = []
        monkeypatch.setattr(flow_mod, "_save_tabs", lambda name, tabs: saved_tabs.append(tabs))
        captured: list = []
        with patch(
            "pwnproxy.transport.rest.flow_replay.RepeaterEngine",
            return_value=_mock_engine(captured),
        ):
            r = client.post(
                "/api/v1/repeater/replay-flow",
                json={"flow_id": 1, "save_tab": True},
            )
        assert r.status_code == 409
        assert r.json()["detail"] == _detail(TARGET_SCOPE_OFF, "Replay", [])
        assert captured == []  # the captured credentials never left
        assert store.creates == []
        assert saved_tabs == []

    def test_other_host_url_blocked_with_real_engine_and_counted_server(self, flow_scene):
        client, store, mgr = flow_scene
        mgr.scope = _scope(True, ["studio.acme.example"])
        with loopback() as server:
            url = f"http://127.0.0.1:{server.port}/admin"
            r = client.post(
                "/api/v1/repeater/replay-flow",
                json={"flow_id": 1, "url": url},
            )
            assert r.status_code == 422
            assert r.json()["detail"] == _detail(TARGET_OUT_OF_SCOPE, "Replay", [url])
            assert server.connection_count == 0
            assert store.creates == []

    def test_in_scope_replay_still_sends(self, flow_scene):
        client, store, mgr = flow_scene
        mgr.scope = _scope(True, ["studio.acme.example"])
        captured: list = []
        with patch(
            "pwnproxy.transport.rest.flow_replay.RepeaterEngine",
            return_value=_mock_engine(captured),
        ):
            r = client.post(
                "/api/v1/repeater/replay-flow",
                json={"flow_id": 1, "path": "/api/orders/11"},
            )
        assert r.status_code == 200, r.text
        assert captured[0]["url"] == "http://studio.acme.example/api/orders/11"
        assert len(store.creates) == 1


# --- POST /intruder/run and POST /tasks ---------------------------------------


class TestIntruderGate:
    def test_scope_off_full_token_rejected_before_wordlist_and_task(
        self, intruder_scene, tmp_path
    ):
        client, store, mgr = intruder_scene
        mgr.scope = _scope(False, ["127.0.0.1:*"])
        wl = _wordlist(tmp_path, ["admin"])
        with _CountingServer() as server:
            raw = (
                f"GET /?u=§x§ HTTP/1.1\r\nHost: 127.0.0.1:{server.server_address[1]}\r\n"
                "X-Forwarded-Proto: http\r\n\r\n"
            )
            r = client.post("/api/v1/intruder/run", json=_intruder_body(raw, wl))
            assert r.status_code == 409
            assert r.json()["detail"] == _detail(TARGET_SCOPE_OFF, "Intruder", [])
            assert server.received == []
            assert store.creates == []

    def test_scope_off_wins_over_a_missing_wordlist(self, intruder_scene):
        client, store, mgr = intruder_scene
        mgr.scope = _scope(False, ["127.0.0.1:*"])
        raw = "GET /?u=§x§ HTTP/1.1\r\nHost: 127.0.0.1:9\r\nX-Forwarded-Proto: http\r\n\r\n"
        r = client.post(
            "/api/v1/intruder/run",
            json=_intruder_body(raw, "/definitely/not/here.txt"),
        )
        assert r.status_code == 409
        assert r.json()["detail"] == _detail(TARGET_SCOPE_OFF, "Intruder", [])
        assert store.creates == []

    def test_scope_without_rules_answers_409(self, intruder_scene, tmp_path):
        client, store, mgr = intruder_scene
        mgr.scope = _scope(True, [])
        wl = _wordlist(tmp_path, ["admin"])
        with _CountingServer() as server:
            raw = (
                f"GET /?u=§x§ HTTP/1.1\r\nHost: 127.0.0.1:{server.server_address[1]}\r\n"
                "X-Forwarded-Proto: http\r\n\r\n"
            )
            r = client.post("/api/v1/intruder/run", json=_intruder_body(raw, wl))
            assert r.status_code == 409
            assert r.json()["detail"] == _detail(TARGET_SCOPE_NO_RULES, "Intruder", [])
            assert server.received == []
            assert store.creates == []

    def test_out_of_scope_template_answers_422(self, intruder_scene, tmp_path):
        client, store, mgr = intruder_scene
        mgr.scope = _scope(True, ["acme.example"])
        wl = _wordlist(tmp_path, ["admin"])
        with _CountingServer() as server:
            port = server.server_address[1]
            raw = (
                f"GET /?u=§x§ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                "X-Forwarded-Proto: http\r\n\r\n"
            )
            r = client.post("/api/v1/intruder/run", json=_intruder_body(raw, wl))
            url = f"http://127.0.0.1:{port}/?u=x"
            assert r.status_code == 422
            assert r.json()["detail"] == _detail(TARGET_OUT_OF_SCOPE, "Intruder", [url])
            assert server.received == []
            assert store.creates == []

    def test_tasks_route_gives_the_same_verdict_as_intruder_run(
        self, intruder_scene, tmp_path
    ):
        client, store, mgr = intruder_scene
        wl = _wordlist(tmp_path, ["admin"])
        raw = "GET /?u=§x§ HTTP/1.1\r\nHost: 127.0.0.1:9\r\nX-Forwarded-Proto: http\r\n\r\n"
        config = _intruder_body(raw, wl)

        mgr.scope = _scope(False, ["127.0.0.1:*"])
        run_off = client.post("/api/v1/intruder/run", json=config)
        task_off = client.post("/api/v1/tasks", json={"type": "intruder", "config": config})
        assert (task_off.status_code, task_off.json()) == (run_off.status_code, run_off.json())
        assert task_off.status_code == 409

        mgr.scope = _scope(True, ["acme.example"])
        run_out = client.post("/api/v1/intruder/run", json=config)
        task_out = client.post("/api/v1/tasks", json={"type": "intruder", "config": config})
        assert (task_out.status_code, task_out.json()) == (run_out.status_code, run_out.json())
        assert task_out.status_code == 422
        assert store.creates == []

    def test_in_scope_attack_runs_and_counts_requests(self, intruder_scene, tmp_path):
        client, store, mgr = intruder_scene
        mgr.scope = _scope(True, ["127.0.0.1:*"])
        wl = _wordlist(tmp_path, ["admin", "root"])
        with _CountingServer() as server:
            port = server.server_address[1]
            raw = (
                f"GET /?u=§x§ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                "X-Forwarded-Proto: http\r\n\r\n"
            )
            r = client.post("/api/v1/intruder/run", json=_intruder_body(raw, wl))
            assert r.status_code == 200, r.text
            poll = _poll_attack(client, r.json()["task_id"])
            assert poll["status"] == "completed", poll.get("error")
            results = sorted(poll["results"], key=lambda item: item["request_id"])
            assert [(i["payload"], i["status_code"], i["error"]) for i in results] == [
                ("admin", 200, None),
                ("root", 200, None),
            ]
            assert [path for _, path, _ in server.received] == ["/?u=admin", "/?u=root"]


# --- Per-payload gate inside the Intruder engine ------------------------------


class TestIntruderPerPayload:
    def test_host_payload_cannot_change_the_target(self, intruder_scene, tmp_path):
        client, store, mgr = intruder_scene
        with _CountingServer() as good, _CountingServer() as evil:
            good_port = good.server_address[1]
            evil_port = evil.server_address[1]
            mgr.scope = _scope(True, [f"127.0.0.1:{good_port}"])
            wl = _wordlist(
                tmp_path,
                [f"127.0.0.1:{good_port}", f"127.0.0.1:{evil_port}"],
            )
            raw = (
                f"GET /x HTTP/1.1\r\nHost: §127.0.0.1:{good_port}§\r\n"
                "X-Forwarded-Proto: http\r\n\r\n"
            )
            r = client.post("/api/v1/intruder/run", json=_intruder_body(raw, wl))
            assert r.status_code == 200, r.text
            poll = _poll_attack(client, r.json()["task_id"])
            assert poll["status"] == "completed", poll.get("error")
            by_payload = {i["payload"]: i for i in poll["results"]}
            assert by_payload[f"127.0.0.1:{good_port}"]["status_code"] == 200
            assert by_payload[f"127.0.0.1:{good_port}"]["error"] is None
            blocked = by_payload[f"127.0.0.1:{evil_port}"]
            assert (blocked["status_code"], blocked["error"]) == (
                0,
                "Blocked: target outside the session scope",
            )
            assert [path for _, path, _ in good.received] == ["/x"]
            assert evil.received == []

    def test_absolute_form_payload_cannot_change_the_target(
        self, intruder_scene, tmp_path
    ):
        client, store, mgr = intruder_scene
        with _CountingServer() as good, _CountingServer() as evil:
            good_port = good.server_address[1]
            evil_port = evil.server_address[1]
            mgr.scope = _scope(True, [f"127.0.0.1:{good_port}"])
            wl = _wordlist(tmp_path, ["/ok", f"http://127.0.0.1:{evil_port}/evil"])
            raw = (
                f"GET §/x§ HTTP/1.1\r\nHost: 127.0.0.1:{good_port}\r\n"
                "X-Forwarded-Proto: http\r\n\r\n"
            )
            r = client.post("/api/v1/intruder/run", json=_intruder_body(raw, wl))
            assert r.status_code == 200, r.text
            poll = _poll_attack(client, r.json()["task_id"])
            assert poll["status"] == "completed", poll.get("error")
            by_payload = {i["payload"]: i for i in poll["results"]}
            assert by_payload["/ok"]["status_code"] == 200
            blocked = by_payload[f"http://127.0.0.1:{evil_port}/evil"]
            assert (blocked["status_code"], blocked["error"]) == (
                0,
                "Blocked: target outside the session scope",
            )
            assert [path for _, path, _ in good.received] == ["/ok"]
            assert evil.received == []

    def test_scope_turned_off_mid_attack_blocks_the_rest(
        self, intruder_scene, tmp_path
    ):
        client, store, mgr = intruder_scene
        mgr.scope = _scope(True, ["127.0.0.1:*"])
        wl = _wordlist(tmp_path, ["one", "two", "three"])
        with _CountingServer() as server:
            server.on_request = lambda: setattr(mgr.scope, "enabled", False)  # type: ignore[attr-defined]
            port = server.server_address[1]
            raw = (
                f"GET /?u=§x§ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                "X-Forwarded-Proto: http\r\n\r\n"
            )
            r = client.post("/api/v1/intruder/run", json=_intruder_body(raw, wl))
            assert r.status_code == 200, r.text
            poll = _poll_attack(client, r.json()["task_id"])
            assert poll["status"] == "completed", poll.get("error")
            results = sorted(poll["results"], key=lambda item: item["request_id"])
            assert [(i["payload"], i["status_code"], i["error"]) for i in results] == [
                ("one", 200, None),
                ("two", 0, "Blocked: target outside the session scope"),
                ("three", 0, "Blocked: target outside the session scope"),
            ]
            assert [path for _, path, _ in server.received] == ["/?u=one"]

    def test_lowercase_host_header_never_reaches_the_wrong_host(
        self, intruder_scene, tmp_path
    ):
        # The engine reads the host header case-sensitively and falls back to
        # localhost; the per-payload gate judges that exact URL, so nothing
        # is sent to the loopback server either.
        client, store, mgr = intruder_scene
        mgr.scope = _scope(True, ["127.0.0.1:*"])
        wl = _wordlist(tmp_path, ["one"])
        with _CountingServer() as server:
            port = server.server_address[1]
            raw = (
                f"GET /?u=§x§ HTTP/1.1\r\nhost: 127.0.0.1:{port}\r\n"
                "x-forwarded-proto: http\r\n\r\n"
            )
            r = client.post("/api/v1/intruder/run", json=_intruder_body(raw, wl))
            assert r.status_code == 200, r.text
            poll = _poll_attack(client, r.json()["task_id"])
            assert poll["status"] == "completed", poll.get("error")
            assert [(i["payload"], i["status_code"], i["error"]) for i in poll["results"]] == [
                ("one", 0, "Blocked: target outside the session scope")
            ]
            assert server.received == []

    def test_redirect_is_not_followed(self, tmp_path):
        async def run() -> tuple[list, list]:
            with _CountingServer() as good, _CountingServer() as evil:
                good_port = good.server_address[1]
                evil_port = evil.server_address[1]
                good.redirect_to = f"http://127.0.0.1:{evil_port}/landed"  # type: ignore[attr-defined]

                async def gen():
                    yield (
                        "p",
                        f"GET / HTTP/1.1\r\nHost: 127.0.0.1:{good_port}\r\n"
                        "X-Forwarded-Proto: http\r\n\r\n",
                    )

                engine = IntruderEngine(concurrency=1)
                try:
                    results = [
                        r
                        async for r in engine.execute(
                            gen(), 1, target_allowed=lambda url, host=None: True
                        )
                    ]
                finally:
                    await engine.close()
                return (
                    [(r.status_code, r.error) for r in results],
                    list(evil.received),  # type: ignore[attr-defined]
                )

        assert asyncio.run(run()) == ([(302, None)], [])

    def test_crlf_host_payload_and_route_recording(self, monkeypatch):
        recorded: list[tuple] = []
        monkeypatch.setattr(
            "pwnproxy.services.intruder.engine.record_tested",
            lambda *args, **kwargs: recorded.append((args, kwargs)),
        )

        async def run() -> tuple[list, list, list]:
            with _CountingServer() as good, _CountingServer() as evil:
                good_port = good.server_address[1]
                evil_port = evil.server_address[1]
                scope = _scope(True, [f"127.0.0.1:{good_port}"])
                allowed = lambda url, host=None: scope.target_blocked_reason(url) is None  # noqa: E731
                marked = (
                    f"GET /?u=§x§ HTTP/1.1\r\nHost: 127.0.0.1:{good_port}\r\n"
                    "X-Forwarded-Proto: http\r\n\r\n"
                )
                good_raw = (
                    f"GET /ok HTTP/1.1\r\nHost: 127.0.0.1:{good_port}\r\n"
                    "X-Forwarded-Proto: http\r\n\r\n"
                )
                evil_raw = (
                    f"GET /ok HTTP/1.1\r\nHost: 127.0.0.1:{good_port}\r\n"
                    f"Host: 127.0.0.1:{evil_port}\r\n"
                    "X-Forwarded-Proto: http\r\n\r\n"
                )

                async def gen():
                    yield ("good", good_raw)
                    yield ("evil", evil_raw)

                engine = IntruderEngine(concurrency=1)
                try:
                    results = [
                        r
                        async for r in engine.execute(
                            gen(), 2, marked_request=marked, target_allowed=allowed
                        )
                    ]
                finally:
                    await engine.close()
                mixed = (list(good.received), list(evil.received), results)  # type: ignore[attr-defined]
                return mixed[0], mixed[1], [(r.payload, r.status_code, r.error) for r in mixed[2]]

        good_received, evil_received, results = asyncio.run(run())
        assert evil_received == []
        assert [path for _, path, _ in good_received] == ["/ok"]
        assert sorted(results) == [
            ("evil", 0, "Blocked: target outside the session scope"),
            ("good", 200, None),
        ]
        # Exactly one answered send: one route annotation, from the good payload.
        assert len(recorded) == 1
        assert recorded[0][0][3] == 200

    def test_no_session_manager_blocks_every_payload(self, tmp_path):
        async def run() -> tuple[list, list]:
            with _CountingServer() as server:
                port = server.server_address[1]
                wl = config_dir() / "wordlists" / f"{tmp_path.name}.txt"
                wl.parent.mkdir(parents=True, exist_ok=True)
                wl.write_text("one\ntwo")
                engine = create_task_engine(str(tmp_path / "tasksdb"))
                await init_task_db(engine)
                from pwnproxy.services.session.store import TaskStore

                store = TaskStore(engine)
                await store.init()
                raw = (
                    f"GET /?u=§x§ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                    "X-Forwarded-Proto: http\r\n\r\n"
                )
                config = {
                    "raw_request": raw,
                    "mode": "sniper",
                    "wordlist_path": str(wl),
                    "concurrency": 1,
                }
                task_id = await store.create("intruder", config, session_name="default")
                intruder_engine = IntruderEngine(concurrency=1)
                request = SimpleNamespace(
                    app=SimpleNamespace(
                        state=SimpleNamespace(intruder_engine=intruder_engine)
                    )
                )
                try:
                    await _run_intruder(config, task_id, store, request)  # type: ignore[arg-type]
                finally:
                    await intruder_engine.close()
                    await engine.dispose()
                task = await store.get(task_id)
                results = task["result"]["results"] if task and task["result"] else []
                return (
                    [(r["status_code"], r["error"]) for r in results],
                    list(server.received),  # type: ignore[attr-defined]
                )

        results, received = asyncio.run(run())
        assert sorted(results) == [
            (0, "Blocked: target outside the session scope"),
            (0, "Blocked: target outside the session scope"),
        ]
        assert received == []


# --- OpenAPI declarations ------------------------------------------------------


class TestOpenApiDeclaresTheGate:
    @pytest.mark.parametrize(
        "path",
        [
            "/api/v1/repeater/send",
            "/api/v1/repeater/replay-flow",
            "/api/v1/intruder/run",
            "/api/v1/tasks",
        ],
    )
    def test_409_and_422_are_declared(self, intruder_scene, path):
        client, _, _ = intruder_scene
        spec = client.get("/openapi.json").json()
        responses = spec["paths"][path]["post"]["responses"]
        assert "409" in responses
        assert "scope" in responses["409"]["description"].lower()
        assert "422" in responses
        assert "out of scope" in responses["422"]["description"].lower()

    def test_the_four_routes_publish_the_one_shared_declaration(self):
        import importlib

        from pwnproxy.transport.rest.scope_gate import SCOPE_GATE_RESPONSES

        spec = app.openapi()
        published = {}
        for path in (
            "/api/v1/repeater/send",
            "/api/v1/repeater/replay-flow",
            "/api/v1/intruder/run",
            "/api/v1/tasks",
        ):
            responses = spec["paths"][path]["post"]["responses"]
            published[path] = {
                code: (
                    responses[code]["description"],
                    responses[code]["content"]["application/json"]["schema"],
                )
                for code in ("409", "422")
            }
        expected = {
            code: (
                SCOPE_GATE_RESPONSES[int(code)]["description"],
                {"$ref": "#/components/schemas/TargetBlockedDetail"},
            )
            for code in ("409", "422")
        }
        assert published == {path: expected for path in published}
        # One definition: none of the four route modules carries its own copy.
        for module_name in (
            "pwnproxy.transport.rest.repeater",
            "pwnproxy.transport.rest.flow_replay",
            "pwnproxy.transport.rest.intruder",
            "pwnproxy.transport.rest.tasks",
        ):
            module = importlib.import_module(module_name)
            assert not hasattr(module, "_SCOPE_GATE_RESPONSES")
