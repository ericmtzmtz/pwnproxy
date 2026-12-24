"""Shared fakes for the raw-wire Repeater tests (``test_repeater_raw.py``).

Imported relatively (``from ._repeater_raw_fakes import ...``), never from a
conftest — the guard ``test_no_conftest_imports`` forbids the latter, same
pattern as ``_plugin_config_fakes.py``.

The loopback server is thread-based on purpose: the API tests are synchronous
(``TestClient``), whose anyio portal runs in another thread while the main
thread blocks, so an asyncio server outside that portal would not pump events
(same reasoning as ``test_intruder.py``).
"""

from __future__ import annotations

import asyncio
import contextlib
import socket
import tempfile
import threading
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.services.session.store import TaskStore
from pwnproxy.shared.api_token import SCOPE_AGENT, write_token
from pwnproxy.shared.db import Base as CoreBase
from pwnproxy.shared.hooks import HookBus
from pwnproxy.shared.task_model import create_task_engine, init_task_db
from pwnproxy.transport.rest.app import app

#: Token of the ``agent`` client (the MCP's); same value as the suite's
#: ``tests/api/conftest.py`` (importing conftest is forbidden by a guard).
AGENT_TOKEN = "test-agent-token-8f2b6c1d4e7a"

DEFAULT_RESPONSE = (
    b"HTTP/1.1 200 OK\r\n"
    b"Content-Type: text/plain\r\n"
    b"Set-Cookie: session=live-cookie-value; Path=/\r\n"
    b"Content-Length: 2\r\n"
    b"\r\n"
    b"ok"
)


class RecordingLoopback:
    """Threaded loopback server recording the exact bytes per connection."""

    def __init__(self, mode: str = "fixed", response: bytes = DEFAULT_RESPONSE) -> None:
        self.mode = mode  # "fixed" answers the head, then drains; "pair" keeps serving
        self.response = response
        self._records: list[bytearray] = []
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(8)
        self._running = True
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)

    @property
    def port(self) -> int:
        return self._sock.getsockname()[1]

    @property
    def records(self) -> list[bytes]:
        return [bytes(record) for record in self._records]

    @property
    def connection_count(self) -> int:
        return len(self._records)

    def start(self) -> RecordingLoopback:
        self._thread.start()
        return self

    def stop(self) -> None:
        self._running = False
        with contextlib.suppress(OSError):
            self._sock.close()
        self._thread.join(timeout=5)

    def _accept_loop(self) -> None:
        while self._running:
            try:
                conn, _ = self._sock.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn: socket.socket) -> None:
        record = bytearray()
        self._records.append(record)
        conn.settimeout(10)
        try:
            end = self._read_until(conn, record, 0, b"\r\n\r\n")
            if end is None:
                return
            conn.sendall(self.response)
            if self.mode == "pair":
                # Each subsequent request is searched AFTER the previous
                # separator: the buffer accumulates, so the old separator is
                # already present and must not match again.
                while True:
                    end = self._read_until(conn, record, end, b"\r\n\r\n")
                    if end is None:
                        return
                    conn.sendall(self.response)
            else:
                self._drain(conn, record)
        except (OSError, TimeoutError):
            pass
        finally:
            with contextlib.suppress(OSError):
                conn.close()

    @staticmethod
    def _read_until(conn: socket.socket, record: bytearray, start: int, sep: bytes):
        """Read until *sep* appears after *start*; return the position past it."""
        while True:
            found = record.find(sep, start)
            if found != -1:
                return found + len(sep)
            try:
                chunk = conn.recv(65536)
            except (OSError, TimeoutError):
                return None
            if not chunk:
                return None
            record.extend(chunk)

    @staticmethod
    def _drain(conn: socket.socket, record: bytearray) -> None:
        while True:
            try:
                chunk = conn.recv(65536)
            except (OSError, TimeoutError):
                return
            if not chunk:
                return
            record.extend(chunk)


class RecordingTaskStore(TaskStore):
    """TaskStore that remembers every create/update call in-process.

    Reading the persisted rows back through a second ``asyncio.run`` would
    cross event loops on the same engine; the calls themselves are what the
    endpoint persisted, so recording them here keeps the test on one loop.
    """

    def __init__(self, engine) -> None:
        super().__init__(engine)
        self.creates: list[tuple[str, dict]] = []
        self.updates: list[tuple[str, dict]] = []

    async def create(self, task_type, config, session_name=""):
        task_id = await super().create(task_type, config, session_name=session_name)
        self.creates.append((task_id, config))
        return task_id

    async def update(self, task_id, **kwargs):
        self.updates.append((task_id, kwargs))
        await super().update(task_id, **kwargs)


def scene(api_client, headers: dict[str, str] | None = None):
    """Mount the app state the repeater needs and yield a started client.

    Yields ``(client, task_store, session_mgr)``; ``session_mgr.scope`` starts
    as ``None`` (no live scope: the allow-all checker applies) so a test can
    install a real ``ScopeConfig`` to exercise the gate.
    """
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

        task_store = RecordingTaskStore(task_engine)
        asyncio.run(task_store.init())

        session_mgr = MagicMock()
        session_mgr.active_name = "default"
        session_mgr.task_store = task_store
        session_mgr.scope = None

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

        with api_client(app, headers=headers) as client:
            yield client, task_store, session_mgr

        asyncio.run(traffic_engine.dispose())
        asyncio.run(scanner_engine.dispose())
        asyncio.run(task_engine.dispose())


@contextlib.contextmanager
def loopback(mode: str = "fixed", response: bytes = DEFAULT_RESPONSE):
    """Start a :class:`RecordingLoopback`, yield it, stop it on exit."""
    server = RecordingLoopback(mode, response).start()
    try:
        yield server
    finally:
        server.stop()


def completed_result(store: RecordingTaskStore, task_id: str) -> dict:
    """The ``result`` of a task's ``completed`` update, as the endpoint sent it."""
    for tid, kwargs in reversed(store.updates):
        if tid == task_id and kwargs.get("status") == "completed":
            return kwargs.get("result") or {}
    raise AssertionError(f"no completed update for task {task_id}")


@pytest.fixture
def raw_app(api_client):
    """Full-scope client (the suite token) over the mounted repeater app."""
    yield from scene(api_client)


@pytest.fixture
def agent_app(tmp_path, monkeypatch, api_client):
    """Client whose token has scope ``agent`` (the token the MCP uses)."""
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(tmp_path))
    write_token(SCOPE_AGENT, AGENT_TOKEN)
    yield from scene(api_client, headers={"Authorization": f"Bearer {AGENT_TOKEN}"})