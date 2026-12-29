import asyncio
import contextlib
import http.server
import tempfile
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from sqlalchemy.ext.asyncio import create_async_engine
from starlette.requests import Request as StarletteRequest

from pwnproxy.services.intruder.engine import IntruderEngine
from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.services.session.store import TaskStore
from pwnproxy.shared.config_dir import config_dir
from pwnproxy.shared.db import Base as CoreBase
from pwnproxy.shared.hooks import HookBus
from pwnproxy.shared.task_model import create_task_engine, init_task_db
from pwnproxy.transport.rest.app import app
from pwnproxy.transport.rest.intruder import IntruderResultItem
from pwnproxy.transport.rest.tasks import _run_intruder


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

        wordlist_root = config_dir() / "wordlists"
        wordlist_root.mkdir(parents=True, exist_ok=True)
        wordlist = str(wordlist_root / "words.txt")
        Path(wordlist).write_text("admin\nroot\ntest")

        session_mgr = MagicMock()
        session_mgr.active_name = "default"
        session_mgr.task_store = task_store
        # Intruder requires the strict scope gate for every token: enable it
        # with the loopback host these attacks run against.
        session_mgr.scope = ScopeConfig({"enabled": True, "in_scope": ["127.0.0.1:*"]})

        app.state.hook_bus = hook_bus
        app.state.traffic_engine = traffic_engine
        app.state.scanner_engine = scanner_engine
        app.state.token_storage = None
        app.state.interceptor_controller = None
        app.state.repeater_engine = None
        app.state.intruder_engine = IntruderEngine(concurrency=1)
        app.state.task_store = task_store
        app.state.session_manager = session_mgr
        app.state.plugin_loader = None

        with api_client(app) as client:
            yield client, wordlist

        asyncio.run(traffic_engine.dispose())
        asyncio.run(scanner_engine.dispose())
        asyncio.run(task_engine.dispose())


class _FixedResponseHandler(http.server.BaseHTTPRequestHandler):
    """Minimal handler answering every request with the fixed ``200`` of ``_FIXED_RESPONSE``."""

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *args):
        """Keep the attack's per-request log out of the test output."""


class _BodyRecordingHandler(http.server.BaseHTTPRequestHandler):
    """Answers ``200 ok`` and records the body of every request received."""

    protocol_version = "HTTP/1.1"

    def _record(self):
        length = int(self.headers.get("Content-Length", "0") or 0)
        body = self.rfile.read(length) if length else b""
        self.server.received.append((self.command, self.path, body))
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    do_GET = do_POST = _record

    def log_message(self, *args):
        """Keep the attack's per-request log out of the test output."""


class TestIntruder:
    def test_run_sniper(self, test_app):
        """The attack runs against a loopback server this test starts — no network.

        ``ThreadingHTTPServer`` on ``127.0.0.1:0``, **not** the asyncio helper of
        this file: this test is synchronous and uses ``TestClient(app)``, whose
        anyio portal runs in another thread while the main thread blocks, so an
        asyncio server outside that portal would not pump events while
        ``IntruderEngine`` connects. A closed port would instead let the runner
        pass the body retrying failed connections without exercising the send
        path. The runner is cancelled when the ``with`` of the client exits
        (before the fixture's ``dispose()``); the cancel at the end runs
        through the app's own loop, and nothing is asserted about its result
        (the task may already be done).
        """
        client, wl = test_app
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _FixedResponseHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            port = server.server_address[1]
            r = client.post("/api/v1/intruder/run", json={
                "raw_request": (
                    f"GET /?user=§admin§ HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{port}\r\n"
                    "X-Forwarded-Proto: http\r\n"
                    "\r\n"
                ),
                "mode": "sniper",
                "wordlist_path": wl,
                "concurrency": 1,
            })
            data = r.json()
            assert (
                r.status_code,
                data["total"],
                data["status"],
                bool(data["task_id"]),
                data["task_id"] == data["attack_id"],
            ) == (200, 3, "running", True, True)
            client.post(f"/api/v1/tasks/{data['task_id']}/cancel")
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)

    def test_no_markers_error(self, test_app):
        client, wl = test_app
        r = client.post("/api/v1/intruder/run", json={
            "raw_request": "GET / HTTP/1.1\r\nHost: x.com\r\n\r\n",
            "mode": "sniper",
            "wordlist_path": wl,
        })
        assert r.status_code == 400

    def test_run_sniper_json_body(self, test_app):
        """End to end through the API: a JSON body with markers survives the run.

        The captured request carries the ``Content-Length`` of its original
        body; every payload changes its size, so this only completes when the
        engine recomputes the header instead of forwarding the stale one.
        Same loopback rationale as ``test_run_sniper`` above.
        """
        client, wl = test_app
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _BodyRecordingHandler)
        server.received = []
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            port = server.server_address[1]
            original_body = '{"user":"admin"}'
            r = client.post("/api/v1/intruder/run", json={
                "raw_request": (
                    "POST /login HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{port}\r\n"
                    "X-Forwarded-Proto: http\r\n"
                    "Content-Type: application/json\r\n"
                    f"Content-Length: {len(original_body)}\r\n"
                    "\r\n"
                    '{"user":"§admin§"}'
                ),
                "mode": "sniper",
                "wordlist_path": wl,
                "concurrency": 1,
            })
            assert r.status_code == 200
            task_id = r.json()["task_id"]

            deadline = time.monotonic() + 30
            poll = {}
            while time.monotonic() < deadline:
                poll = client.get(f"/api/v1/intruder/attack/{task_id}").json()
                if poll["status"] in ("completed", "failed", "cancelled"):
                    break
                time.sleep(0.2)
            else:
                pytest.fail("attack did not reach a terminal status in time")

            assert poll["status"] == "completed", poll.get("error")
            results = sorted(poll["results"], key=lambda item: item["request_id"])
            assert [(item["payload"], item["status_code"], item["error"]) for item in results] == [
                ("admin", 200, None),
                ("root", 200, None),
                ("test", 200, None),
            ]
            expected_bodies = [b'{"user":"admin"}', b'{"user":"root"}', b'{"user":"test"}']
            assert [body for _, _, body in sorted(server.received, key=lambda row: row[2])] == sorted(expected_bodies)
            for item in results:
                sent_body = f'{{"user":"{item["payload"]}"}}'.encode()
                # The reported request carries the length really sent: the
                # operator replays it in the Repeater.
                assert f"Content-Length: {len(sent_body)}" in item["raw_request"]
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)


_FIXED_RESPONSE = (
    b"HTTP/1.1 200 OK\r\n"
    b"Content-Type: text/plain\r\n"
    b"Content-Length: 2\r\n"
    b"\r\n"
    b"ok"
)


async def _start_local_server() -> asyncio.AbstractServer:
    """Loopback HTTP server answering every request with a fixed response."""

    async def _handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        with contextlib.suppress(Exception):
            await reader.readuntil(b"\r\n\r\n")
        writer.write(_FIXED_RESPONSE)
        with contextlib.suppress(Exception):
            await writer.drain()
        writer.close()

    return await asyncio.start_server(_handle, "127.0.0.1", 0)


class TestIntruderResultRawRequest:
    """Each intruder result reports the HTTP request that was actually sent."""

    @pytest.mark.asyncio
    async def test_results_carry_the_request_sent_for_each_payload(self, tmp_path):
        wordlist_root = config_dir() / "wordlists"
        wordlist_root.mkdir(parents=True, exist_ok=True)
        wordlist = wordlist_root / f"{tmp_path.name}.txt"
        wordlist.write_text("alice\nbob")

        engine = create_task_engine(str(tmp_path / "tasks.db"))
        await init_task_db(engine)
        store = TaskStore(engine)
        await store.init()

        server = await _start_local_server()
        port = server.sockets[0].getsockname()[1]
        raw_request = (
            f"GET /?user=§x§ HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            "X-Forwarded-Proto: http\r\n"
            "\r\n"
        )
        config = {
            "raw_request": raw_request,
            "mode": "sniper",
            "wordlist_path": str(wordlist),
            "concurrency": 1,
        }
        task_id = await store.create("intruder", config, session_name="default")

        intruder_engine = IntruderEngine(concurrency=1)
        # The per-payload gate reads the live session scope: provide a real
        # one covering the loopback target, as production does.
        session_manager = SimpleNamespace(
            active_name="default",
            scope=ScopeConfig({"enabled": True, "in_scope": ["127.0.0.1:*"]}),
        )
        request = StarletteRequest(
            {"type": "http", "app": SimpleNamespace(state=SimpleNamespace(
                intruder_engine=intruder_engine, session_manager=session_manager))}
        )

        try:
            await _run_intruder(config, task_id, store, request)
        finally:
            await intruder_engine.close()
            server.close()
            await server.wait_closed()
            await engine.dispose()

        task = await store.get(task_id)
        assert task["status"] == "completed", task.get("error")
        results = sorted(task["result"]["results"], key=lambda r: r["request_id"])
        sent = [
            {
                **r,
                # Wall-clock measurement, irrelevant to the contract under test.
                "timing_ms": "<ms>",
            }
            for r in results
        ]
        assert sent == [
            {
                "request_id": 1,
                "payload": "alice",
                "status_code": 200,
                "response_length": 2,
                "timing_ms": "<ms>",
                "response_headers": {"content-type": "text/plain", "content-length": "2"},
                "response_body": "ok",
                "error": None,
                "raw_request": (
                    f"GET /?user=alice HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                    "X-Forwarded-Proto: http\r\n\r\n"
                ),
            },
            {
                "request_id": 2,
                "payload": "bob",
                "status_code": 200,
                "response_length": 2,
                "timing_ms": "<ms>",
                "response_headers": {"content-type": "text/plain", "content-length": "2"},
                "response_body": "ok",
                "error": None,
                "raw_request": (
                    f"GET /?user=bob HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                    "X-Forwarded-Proto: http\r\n\r\n"
                ),
            },
        ]

    def test_result_saved_without_raw_request_reads_empty(self):
        """Tasks persisted before the field existed must still deserialize."""
        legacy = {
            "request_id": 1,
            "payload": "admin",
            "status_code": 200,
            "response_length": 5,
            "timing_ms": 1.0,
        }

        assert IntruderResultItem(**legacy).raw_request == ""


class TestIntruderWordlistContainment:
    """Wordlists are confined to ``config_dir()/wordlists`` (no host file read).

    Every path used here is synthetic (``tmp_path`` or the session's isolated
    ``PWNPROXY_CONFIG_DIR``), never a real file of the machine's OS user.
    """

    @staticmethod
    def _raw() -> str:
        return (
            "GET /?u=§x§ HTTP/1.1\r\n"
            "Host: 127.0.0.1:9\r\n"
            "X-Forwarded-Proto: http\r\n"
            "\r\n"
        )

    def test_run_rejects_absolute_wordlist_outside_root(self, test_app, tmp_path):
        client, _wl = test_app
        secret = tmp_path / "secret.txt"
        secret.write_text("topsecret-first-line\n")
        r = client.post("/api/v1/intruder/run", json={
            "raw_request": self._raw(),
            "mode": "sniper",
            "wordlist_path": str(secret),
            "concurrency": 1,
        })
        assert (
            r.status_code,
            r.json(),
            "topsecret-first-line" in r.text,
        ) == (
            400,
            {"detail": f"Wordlist path must stay inside the wordlists folder: {secret}"},
            False,
        )

    def test_run_rejects_relative_traversal_wordlist(self, test_app):
        client, _wl = test_app
        outside = config_dir() / "outside-wordlist.txt"
        outside.write_text("hidden-outside-line\n")
        r = client.post("/api/v1/intruder/run", json={
            "raw_request": self._raw(),
            "mode": "sniper",
            "wordlist_path": "../outside-wordlist.txt",
            "concurrency": 1,
        })
        assert (
            r.status_code,
            r.json(),
            "hidden-outside-line" in r.text,
        ) == (
            400,
            {"detail": "Wordlist path must stay inside the wordlists folder: ../outside-wordlist.txt"},
            False,
        )

    def test_run_accepts_relative_name_inside_root(self, test_app):
        client, _wl = test_app
        root = config_dir() / "wordlists"
        root.mkdir(parents=True, exist_ok=True)
        name = "relative-inside.txt"
        (root / name).write_text("one\ntwo\n")
        r = client.post("/api/v1/intruder/run", json={
            "raw_request": self._raw(),
            "mode": "sniper",
            "wordlist_path": name,
            "concurrency": 1,
        })
        data = r.json()
        assert (r.status_code, data["total"], data["status"], bool(data["task_id"])) == (
            200, 2, "running", True,
        )
        client.post(f"/api/v1/tasks/{data['task_id']}/cancel")

    def test_run_accepts_absolute_path_inside_root(self, test_app):
        client, wl = test_app
        r = client.post("/api/v1/intruder/run", json={
            "raw_request": self._raw(),
            "mode": "sniper",
            "wordlist_path": wl,
            "concurrency": 1,
        })
        data = r.json()
        assert (r.status_code, data["total"], data["status"], bool(data["task_id"])) == (
            200, 3, "running", True,
        )
        client.post(f"/api/v1/tasks/{data['task_id']}/cancel")

    def test_tasks_route_rejects_wordlist_outside_root(self, test_app, tmp_path):
        client, _wl = test_app
        secret = tmp_path / "tasks-secret.txt"
        secret.write_text("tasks-secret-line\n")
        r = client.post("/api/v1/tasks", json={
            "type": "intruder",
            "config": {
                "raw_request": self._raw(),
                "mode": "sniper",
                "wordlist_path": str(secret),
                "concurrency": 1,
            },
        })
        assert (
            r.status_code,
            r.json(),
            "tasks-secret-line" in r.text,
        ) == (
            400,
            {"detail": f"Wordlist path must stay inside the wordlists folder: {secret}"},
            False,
        )

    def test_runner_refuses_wordlist_outside_root(self, tmp_path):
        """The background runner re-validates: a forged task config cannot read."""
        async def run() -> dict:
            secret = tmp_path / "runner-secret.txt"
            secret.write_text("runner-secret-line\n")
            engine = create_task_engine(str(tmp_path / "tasks.db"))
            await init_task_db(engine)
            store = TaskStore(engine)
            await store.init()
            config = {
                "raw_request": self._raw(),
                "mode": "sniper",
                "wordlist_path": str(secret),
                "concurrency": 1,
            }
            task_id = await store.create("intruder", config, session_name="default")
            intruder_engine = IntruderEngine(concurrency=1)
            request = StarletteRequest(
                {"type": "http", "app": SimpleNamespace(state=SimpleNamespace(
                    intruder_engine=intruder_engine, session_manager=None))}
            )
            try:
                await _run_intruder(config, task_id, store, request)
            finally:
                await intruder_engine.close()
                await engine.dispose()
            return await store.get(task_id)

        task = asyncio.run(run())
        assert (task["status"], task["error"], task["result"]) == (
            "failed",
            f"Wordlist path must stay inside the wordlists folder: {tmp_path / 'runner-secret.txt'}",
            None,
        )

    def test_list_default_only_shows_root(self, test_app, tmp_path):
        client, _wl = test_app
        root = config_dir() / "wordlists"
        root.mkdir(parents=True, exist_ok=True)
        inside = root / "containment-listed.txt"
        inside.write_text("a\nb\nc\n")
        outside_dir = tmp_path / "list-secret-dir"
        outside_dir.mkdir()
        (outside_dir / "outside.txt").write_text("x\n")
        r = client.get("/api/v1/intruder/wordlists")
        entries = r.json()
        entry = {
            "name": "containment-listed.txt",
            "path": str(inside.resolve()),
            "size_bytes": inside.stat().st_size,
            "line_count": 3,
        }
        assert (
            r.status_code,
            entry in entries,
            any(e["name"] == "outside.txt" for e in entries),
        ) == (200, True, False)

    def test_list_rejects_dir_outside_root(self, test_app, tmp_path):
        client, _wl = test_app
        outside_dir = tmp_path / "list-secret-dir"
        outside_dir.mkdir()
        (outside_dir / "outside.txt").write_text("x\n")
        r = client.get("/api/v1/intruder/wordlists", params={"dir": str(outside_dir)})
        assert (
            r.status_code,
            r.json(),
            "outside.txt" in r.text,
        ) == (
            400,
            {"detail": f"Wordlist directory must stay inside the wordlists folder: {outside_dir}"},
            False,
        )

    def test_list_rejects_relative_traversal_dir(self, test_app, tmp_path):
        client, _wl = test_app
        r = client.get("/api/v1/intruder/wordlists", params={"dir": "../sessions"})
        assert (r.status_code, r.json()) == (
            400,
            {"detail": "Wordlist directory must stay inside the wordlists folder: ../sessions"},
        )

    def test_list_accepts_subdirectory_inside_root(self, test_app):
        client, _wl = test_app
        sub = config_dir() / "wordlists" / "nested"
        sub.mkdir(parents=True, exist_ok=True)
        (sub / "nested.txt").write_text("n\n")
        r = client.get("/api/v1/intruder/wordlists", params={"dir": "nested"})
        assert (
            r.status_code,
            r.json(),
        ) == (
            200,
            [{
                "name": "nested.txt",
                "path": str((sub / "nested.txt").resolve()),
                "size_bytes": (sub / "nested.txt").stat().st_size,
                "line_count": 1,
            }],
        )
