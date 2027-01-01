"""Cancelling a running scan through ``TaskStore`` really stops its requests.

A pause cancels its run's background ``TaskStore`` tasks (scans) so the target
stops receiving traffic. This test drives the real scan runner (``_run_scan``
over a real counting loopback server) and cancels the task through
``TaskStore.cancel``: after the cancel the server receives no further request.
"""

from __future__ import annotations

import asyncio
import http.server
import threading
import time
from types import SimpleNamespace

import pytest
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.services.session.store import TaskStore
from pwnproxy.transport.rest.tasks import _run_scan


class _SlowHandler(http.server.BaseHTTPRequestHandler):
    """Counts every request and answers slowly so a scan is still in flight."""

    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:  # noqa: N802
        self.server.received.append((self.command, self.path))  # type: ignore[attr-defined]
        time.sleep(0.08)
        body = b"<html><body>ok</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args: object) -> None:
        """No per-request logging."""


class _SlowLab:
    def __init__(self) -> None:
        self._server: http.server.ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def __enter__(self) -> _SlowLab:
        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _SlowHandler)
        self._server.received = []  # type: ignore[attr-defined]
        self._thread = threading.Thread(
            target=self._server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )
        self._thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5)

    @property
    def received(self) -> list[tuple[str, str]]:
        assert self._server is not None
        return self._server.received  # type: ignore[attr-defined]

    def url(self, path: str = "/?q=1&id=2&name=3") -> str:
        assert self._server is not None
        port = int(self._server.server_address[1])
        return f"http://127.0.0.1:{port}{path}"


def _request(store: TaskStore) -> object:
    scope = ScopeConfig({"enabled": True, "in_scope": ["127.0.0.1:*"]})
    mgr = SimpleNamespace(active_name="default", task_store=store, scope=scope)
    return SimpleNamespace(
        app=SimpleNamespace(
            state=SimpleNamespace(
                session_manager=None, task_store=store, hook_bus=None, plugin_loader=None
            )
        ),
        state=SimpleNamespace(),
        _mgr=mgr,
    )


@pytest.mark.asyncio
async def test_cancelling_a_running_scan_stops_its_requests(tmp_path):
    engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'tasks.db').as_posix()}")
    store = TaskStore(engine)
    await store.init()
    try:
        with _SlowLab() as lab:
            task_id = await store.create(
                "scan",
                {"url": lab.url(), "scanners": ["xss"], "detection_depth": "fast"},
            )
            request = _request(store)
            store.track(
                task_id,
                _run_scan(
                    {"url": lab.url(), "scanners": ["xss"], "detection_depth": "fast"},
                    task_id,
                    store,
                    request,  # type: ignore[arg-type]
                ),
            )
            # Wait for the scan to make real traffic, then cancel it.
            deadline = asyncio.get_running_loop().time() + 15.0
            while not lab.received and asyncio.get_running_loop().time() < deadline:
                await asyncio.sleep(0.02)
            assert lab.received, "scan never reached the target"
            still_running = (await store.get(task_id))["status"] == "running"

            cancelled = await store.cancel(task_id)
            after_cancel = len(lab.received)
            await asyncio.sleep(0.6)
            # A request already in flight when the runner was cancelled may
            # complete, but the scan must not keep sending new ones: the count
            # is exactly the one at cancel (the runner waited for its own
            # task to stop before cancel() returned).
            settled = await store.get(task_id)

            assert (
                cancelled,
                still_running,
                settled["status"],
                len(lab.received),
            ) == (True, True, "cancelled", after_cancel)
    finally:
        await store.cancel_all()
        await engine.dispose()
