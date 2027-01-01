"""Renaming/deleting the ACTIVE session while the proxy WORKER subprocess runs.

The worker is a SEPARATE PROCESS with its own connection to
``<session>/traffic.db`` (from the first flow it stores): closing this
process's engines does not release it, so on Windows the folder move is
refused while the worker lives, and on Linux the worker would keep writing
to the old path. The rule these tests pin:

* rename of the active session with the proxy running: the worker is
  stopped, the folder moves, the worker comes back on the NEW path and the
  SAME port, and the old folder is never recreated;
* delete of the active session with the proxy running: the folder is
  deleted, the worker stays alive on the same port (no db path, like a
  no-session start) and opening another session keeps that port;
* a refused move: the worker comes back on the INTACT folder;
* a proxy that was not running is never started;
* a worker restart that fails is recorded, never raised (no 500): the
  session operation already happened and stands.

Every test runs against a temporary sessions root, config dir, backup
folder and HOME: nothing touches ``~/.pwnproxy`` and no listener binds the
17170-17180 range (the proxy port is a free port from 20000-29999, see
``_free_port``).
"""

from __future__ import annotations

import asyncio
import contextlib
import http.server
import json
import random
import socket
import sqlite3
import threading
import time
from pathlib import Path

import pytest

from pwnproxy.services.proxy.proxy_process import ProxyProcess
from pwnproxy.services.session.manager import SessionBusyError, SessionManager
from pwnproxy.services.session.storage import TokenStorage


def _free_port() -> int:
    """A bindable port for the worker, from a static range OUTSIDE the ephemeral ones.

    An ephemeral port (``bind(..., 0)``) is lent by the kernel to this process
    and released again while the worker restarts under test; the kernel is
    then free to hand the same number to another process (another pytest
    worker sharing the machine), which is how "Port 36325 is already in use"
    happened. So pick at random inside 20000-29999: outside Linux's ephemeral
    range (32768-60999), outside Windows' (49152-65535) and away from the
    product's 17170-17180, and try candidates until one binds on 127.0.0.1.
    """
    tried: list[int] = []
    for candidate in random.sample(range(20000, 30000), 50):
        with socket.socket() as sock:
            try:
                sock.bind(("127.0.0.1", candidate))
            except OSError:
                tried.append(candidate)
                continue
            return candidate
    raise AssertionError(f"no free port in 20000-29999 after 50 tries (tried {tried})")


class _QuietHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802 (http.server naming)
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *args: object) -> None:
        pass


def _start_target_server() -> http.server.ThreadingHTTPServer:
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _QuietHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def _fetch_via_proxy(proxy_port: int, target_port: int) -> None:
    """One plain HTTP request through the proxy, retrying while it binds.

    ``httpx`` on purpose: ``urllib``'s ``ProxyHandler`` consults the system
    bypass list and on this machine sends 127.0.0.1 targets DIRECTLY (the
    request never reaches the proxy). The worker prints its event port
    before the master binds the listen port, so the first attempts can hit
    a refused connection right after a (re)start; the retry absorbs that
    race instead of failing the test.
    """
    import httpx

    deadline = time.monotonic() + 20.0
    last: Exception | None = None
    while time.monotonic() < deadline:
        try:
            with httpx.Client(proxy=f"http://127.0.0.1:{proxy_port}", timeout=10.0) as client:
                resp = client.get(f"http://127.0.0.1:{target_port}/")
                assert resp.status_code == 200
                return
        except (httpx.HTTPError, OSError) as exc:
            last = exc
            time.sleep(0.25)
    raise AssertionError(f"the proxy never served a request: {last}")


def _check_listening(port: int) -> None:
    """The worker accepts connections on *port*, retrying the restart race.

    Same race as ``_fetch_via_proxy``: the worker can print its event port
    before the master (re)binds the listen port, so right after a restart a
    connection attempt can be refused for a short window. A single attempt
    with no retry is what made this flaky on a slower CI runner (Linux,
    shared CPU): it ran inside that window and never got a second try.
    """
    deadline = time.monotonic() + 20.0
    last: OSError | None = None
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=3):
                return
        except OSError as exc:
            last = exc
            time.sleep(0.25)
    raise AssertionError(f"the proxy never listened on {port}: {last}")


def _flow_count(db_path: Path) -> int:
    conn = sqlite3.connect(str(db_path))
    try:
        return int(conn.execute("SELECT COUNT(*) FROM flows").fetchone()[0])
    finally:
        conn.close()


async def _wait_for_flow(db_path: Path, timeout: float = 20.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if db_path.exists():
            try:
                if _flow_count(db_path) >= 1:
                    return
            except sqlite3.Error:
                pass
        await asyncio.sleep(0.2)
    pytest.fail(f"no flow landed in {db_path}")


@pytest.fixture
def home(monkeypatch, tmp_path):
    """Temporary sessions root, config dir and backup folder (and HOME)."""
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "home"))
    sessions = tmp_path / "data" / "sessions"
    sessions.mkdir(parents=True)
    config = tmp_path / ".pwnproxy"
    config.mkdir()
    backups = tmp_path / ".pwnproxy-backup"
    monkeypatch.setattr("pwnproxy.services.session.manager.SESSIONS_ROOT", sessions)
    monkeypatch.setattr(
        "pwnproxy.services.session.manager.LAST_SESSION_FILE", sessions / ".last_session"
    )
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(config))
    monkeypatch.setenv("PWNPROXY_BACKUP_DIR", str(backups))
    return sessions, config, backups


async def _make_manager(tmp_path: Path) -> SessionManager:
    from sqlalchemy.ext.asyncio import create_async_engine

    return SessionManager(
        traffic_engine=create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'traffic_root.db'}"),
        scanner_engine=create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'scanner_root.db'}"),
        token_storage=TokenStorage(db_path=str(tmp_path / "tokens_root.db")),
    )


async def _dispose_manager(mgr: SessionManager) -> None:
    with contextlib.suppress(asyncio.CancelledError):
        await mgr.stop()
    for engine in (
        mgr.get_traffic_engine(),
        mgr.get_scanner_engine(),
        mgr.get_crawler_engine(),
        mgr.get_cartographer_engine(),
    ):
        if engine is not None:
            await engine.dispose()
    if mgr.task_store is not None:
        await mgr.task_store.dispose()
    await mgr.get_token_storage().engine.dispose()


async def _start_worker(
    mgr: SessionManager, proxy: ProxyProcess, session_path: Path, port: int
) -> None:
    mgr.proxy_config.port = port
    await mgr.create(session_path.name)
    await proxy.start(
        mgr.proxy_config,
        db_path=str(session_path / "traffic.db"),
        scope_json=json.dumps(mgr.scope.to_dict()),
    )


class TestActiveRenameDeleteWithRealWorker:
    @pytest.mark.asyncio
    async def test_rename_active_with_proxy_running_restarts_worker_on_new_path(
        self, home, tmp_path
    ):
        sessions, _config, _backups = home
        mgr = await _make_manager(tmp_path)
        proxy = ProxyProcess()
        mgr.set_proxy_engine(proxy)
        server = _start_target_server()
        port = _free_port()
        try:
            s1 = sessions / "s1"
            s2 = sessions / "s2"
            await _start_worker(mgr, proxy, s1, port)
            assert proxy.running
            # The first flow through the proxy opens the worker's OWN
            # connection to s1/traffic.db (the handle that blocks the move).
            _fetch_via_proxy(port, server.server_address[1])
            await _wait_for_flow(s1 / "traffic.db")

            await mgr.rename_session("s1", "s2")

            assert mgr.active_name == "s2"
            assert s1.exists() is False
            # The worker came back, on the same port, capturing into the
            # NEW folder: a second flow lands in s2/traffic.db.
            assert proxy.running
            _check_listening(port)
            _fetch_via_proxy(port, server.server_address[1])
            await _wait_for_flow(s2 / "traffic.db")
            # ...and the old folder was never recreated.
            assert s1.exists() is False
        finally:
            server.shutdown()
            await proxy.stop()
            await _dispose_manager(mgr)

    @pytest.mark.asyncio
    async def test_delete_active_with_proxy_running_keeps_worker_on_same_port(
        self, home, tmp_path
    ):
        sessions, _config, _backups = home
        mgr = await _make_manager(tmp_path)
        proxy = ProxyProcess()
        mgr.set_proxy_engine(proxy)
        server = _start_target_server()
        port = _free_port()
        try:
            s1 = sessions / "s1"
            s3 = sessions / "s3"
            await _start_worker(mgr, proxy, s1, port)
            _fetch_via_proxy(port, server.server_address[1])
            await _wait_for_flow(s1 / "traffic.db")

            await mgr.delete("s1")

            # Deleted, and the worker is alive on the SAME port (no db
            # path — like a startup without a session).
            assert (mgr.has_active_session, s1.exists()) == (False, False)
            assert proxy.running
            _check_listening(port)

            # Opening another session keeps that port (host/port survive the
            # delete): the worker restarts on the new folder and captures
            # into it. Do NOT re-assign the port here: that would mask the
            # regression.
            await mgr.create("s3")
            assert proxy.running
            _check_listening(port)
            _fetch_via_proxy(port, server.server_address[1])
            await _wait_for_flow(s3 / "traffic.db")
            assert s1.exists() is False
        finally:
            server.shutdown()
            await proxy.stop()
            await _dispose_manager(mgr)

    @pytest.mark.asyncio
    async def test_refused_move_brings_the_worker_back_on_the_intact_folder(
        self, home, tmp_path, monkeypatch
    ):
        sessions, _config, _backups = home
        mgr = await _make_manager(tmp_path)
        proxy = ProxyProcess()
        mgr.set_proxy_engine(proxy)
        server = _start_target_server()
        port = _free_port()
        try:
            s1 = sessions / "s1"
            await _start_worker(mgr, proxy, s1, port)
            _fetch_via_proxy(port, server.server_address[1])
            await _wait_for_flow(s1 / "traffic.db")

            real_rename = Path.rename

            def _blocked(self: Path, target):
                if self == s1:
                    raise PermissionError("the folder is in use by another process")
                return real_rename(self, target)

            with monkeypatch.context() as mp:
                mp.setattr(Path, "rename", _blocked)
                with pytest.raises(SessionBusyError):
                    await mgr.delete("s1")

            # Nothing was deleted and the worker is back on the intact
            # folder, still on the same port.
            assert (mgr.active_name, s1.is_dir()) == ("s1", True)
            assert _flow_count(s1 / "traffic.db") >= 1
            assert proxy.running
            _check_listening(port)
        finally:
            server.shutdown()
            await proxy.stop()
            await _dispose_manager(mgr)


class TestProxyNotRunningAndFailingRestarts:
    @pytest.mark.asyncio
    async def test_proxy_that_was_not_running_stays_stopped(self, home, tmp_path):
        sessions, _config, _backups = home
        mgr = await _make_manager(tmp_path)
        proxy = ProxyProcess()
        mgr.set_proxy_engine(proxy)
        try:
            await mgr.create("s1")
            assert proxy.running is False

            await mgr.rename_session("s1", "s2")
            assert proxy.running is False

            await mgr.delete("s2")
            assert proxy.running is False
            assert mgr.has_active_session is False
        finally:
            await proxy.stop()
            await _dispose_manager(mgr)

    @pytest.mark.asyncio
    async def test_failed_worker_restart_is_recorded_not_raised(self, home, tmp_path, caplog):
        import logging

        class _BrokenProxy:
            """A worker whose restart always fails (port taken, etc.)."""

            def __init__(self) -> None:
                self.running = True
                self.active = True
                self.restarts = 0

            async def stop(self) -> None:
                self.running = False
                self.active = False

            async def restart(self, config, db_path=None, scope_json=None) -> None:
                self.restarts += 1
                raise RuntimeError("address already in use")

        sessions, _config, _backups = home
        mgr = await _make_manager(tmp_path)
        broken = _BrokenProxy()
        mgr.set_proxy_engine(broken)
        try:
            with caplog.at_level(logging.ERROR, logger="pwnproxy.services.session.manager"):
                await mgr.create("s1")
                await mgr.rename_session("s1", "s2")
                # The rename happened; only the restart failed (logged).
                assert (mgr.active_name, broken.restarts >= 1) == ("s2", True)
                await mgr.delete("s2")
                assert mgr.has_active_session is False
                assert (sessions / "s2").exists() is False
            # Every restart failure was recorded (create, rename, delete).
            assert caplog.text.count("Error restarting proxy") >= 2
        finally:
            await _dispose_manager(mgr)
