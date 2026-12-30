"""Tests for scripts/dev_reload.py (the hot-reload supervisor shared by dev.ps1/dev.sh)."""

import importlib.util
import os
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]


def _load_dev_reload():
    spec = importlib.util.spec_from_file_location("dev_reload", REPO_ROOT / "scripts" / "dev_reload.py")
    module = importlib.util.module_from_spec(spec)
    # Register before exec: @dataclass resolves cls.__module__ through sys.modules.
    import sys

    sys.modules["dev_reload"] = module
    spec.loader.exec_module(module)
    return module


dev_reload = _load_dev_reload()


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


# ── Route filter ────────────────────────────────────────────────────────────

class TestIsWatchedFile:
    def test_backend_and_terminal_python_files_are_watched(self, tmp_path):
        (tmp_path / "pwnproxy").mkdir()
        (tmp_path / "apps" / "terminal" / "cli").mkdir(parents=True)
        backend = tmp_path / "pwnproxy" / "main.py"
        terminal = tmp_path / "apps" / "terminal" / "cli" / "start.py"
        backend.touch()
        terminal.touch()
        assert dev_reload.is_watched_file(backend, tmp_path)
        assert dev_reload.is_watched_file(terminal, tmp_path)

    def test_excluded_paths_are_not_watched(self, tmp_path):
        for rel in (
            "apps/web/src/app.py",              # the Web UI has its own HMR
            "pwnproxy/__pycache__/cached.py",
            "pwnproxy/services/crawler/tests/helper.py",
            ".dev-logs/script.py",
            "pwnproxy/README.md",               # not Python
            "docs/guide.py",                    # outside the watched trees
            "tests/unit/test_x.py",
        ):
            path = tmp_path / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.touch()
            assert not dev_reload.is_watched_file(path, tmp_path), rel

    def test_paths_outside_the_repo_are_not_watched(self, tmp_path):
        elsewhere = tmp_path.parent / "other_repo" / "pwnproxy" / "main.py"
        elsewhere.parent.mkdir(parents=True, exist_ok=True)
        elsewhere.touch()
        assert not dev_reload.is_watched_file(elsewhere, tmp_path)

    def test_relative_to_repo_reports_repo_relative_paths(self, tmp_path):
        path = tmp_path / "pwnproxy" / "services" / "x.py"
        assert dev_reload.relative_to_repo(path, tmp_path) == os.path.join("pwnproxy", "services", "x.py")


# ── Ports ───────────────────────────────────────────────────────────────────

class TestParsePorts:
    def test_parses_dedupes_and_ignores_blank_chunks(self):
        assert dev_reload.parse_ports("17170, 17171 ,17170,,17173") == [17170, 17171, 17173]


class TestWaitPortsFree:
    def test_returns_still_busy_ports_when_they_never_free(self):
        busy = dev_reload.wait_ports_free([7001, 7002], timeout=0.2, interval=0.05, checker=lambda p: False)
        assert busy == [7001, 7002]

    def test_waits_for_a_real_socket_to_be_released(self):
        port = _free_port()
        holder = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        holder.bind(("127.0.0.1", port))
        holder.listen(1)
        try:
            assert not dev_reload.port_is_free(port)

            def release():
                time.sleep(0.4)
                holder.close()

            threading.Thread(target=release, daemon=True).start()
            busy = dev_reload.wait_ports_free([port], timeout=5.0, interval=0.1)
            assert busy == []
            assert dev_reload.port_is_free(port)
        finally:
            holder.close()


# ── Debounce (restart decision grouping) ────────────────────────────────────

class TestDebouncer:
    def test_groups_a_burst_into_one_batch_and_resets(self):
        now = [0.0]
        debouncer = dev_reload.Debouncer(1.0, clock=lambda: now[0])
        debouncer.add(["b.py", "a.py"])
        now[0] = 0.5
        debouncer.add(["a.py", "c.py"])  # another save inside the window: pushes the deadline
        assert not debouncer.due()
        assert debouncer.remaining() == pytest.approx(1.0)  # deadline moved to t=1.5
        now[0] = 1.6  # 1.1 s after the last save
        assert debouncer.due()
        assert debouncer.take() == ["a.py", "b.py", "c.py"]
        assert debouncer.take() == []  # reset: nothing left to restart for

    def test_remaining_is_zero_without_changes(self):
        debouncer = dev_reload.Debouncer(1.0, clock=lambda: 0.0)
        assert debouncer.remaining() == 0.0
        assert not debouncer.due()


# ── Health polling ──────────────────────────────────────────────────────────

class _HealthHandler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802 - http.server API
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *args):
        pass


class TestPollHealth:
    def test_returns_elapsed_when_the_server_answers(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), _HealthHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            url = f"http://127.0.0.1:{server.server_address[1]}/api/v1/health"
            elapsed = dev_reload.poll_health(url, timeout=3.0, interval=0.1)
            assert elapsed is not None
            assert elapsed >= 0.0
        finally:
            server.shutdown()
            server.server_close()

    def test_poll_health_bypasses_the_system_proxy(self, monkeypatch):
        """A dead system/env proxy must not inflate (or break) the probe:
        the health URL is loopback, so it is polled with no proxy at all."""
        monkeypatch.setenv("http_proxy", "http://127.0.0.1:9")
        monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")
        monkeypatch.delenv("no_proxy", raising=False)
        monkeypatch.delenv("NO_PROXY", raising=False)
        server = ThreadingHTTPServer(("127.0.0.1", 0), _HealthHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            url = f"http://127.0.0.1:{server.server_address[1]}/api/v1/health"
            elapsed = dev_reload.poll_health(url, timeout=3.0, interval=0.1)
            assert elapsed is not None
        finally:
            server.shutdown()
            server.server_close()

    def test_returns_none_when_nothing_answers(self):
        port = _free_port()  # nothing listens there
        elapsed = dev_reload.poll_health(f"http://127.0.0.1:{port}/health", timeout=0.3, interval=0.1)
        assert elapsed is None


# ── Process tree kill (child + grandchild listening on a port) ─────────────

_GRANDCHILD_CODE = """
import socket, sys, time
port = int(sys.argv[1])
sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
sock.bind(("127.0.0.1", port))
sock.listen(1)
print("READY", port, flush=True)
time.sleep(30)
"""

_CHILD_CODE = (
    "import subprocess, sys, time\n"
    "port = sys.argv[1]\n"
    "grand = subprocess.Popen([sys.executable, \"-c\", " + repr(_GRANDCHILD_CODE) + ", port])\n"
    "print(\"GRAND\", grand.pid, port, flush=True)\n"
    "time.sleep(30)\n"
)


@pytest.mark.skipif(os.name == "nt", reason="POSIX-only assertion on the grandchild pid")
class TestKillProcessTreePosix:
    def test_killpg_takes_down_child_and_grandchild(self):
        import subprocess
        import sys

        port = _free_port()
        child = subprocess.Popen(
            [sys.executable, "-c", _CHILD_CODE, str(port)],
            stdout=subprocess.PIPE,
            text=True,
            # Own session, exactly like dev_reload._spawn: kill_process_tree
            # signals the child's process group, and a child sharing the test
            # runner's group would take the runner down with it (CI run
            # 51307242547 died here: "The operation was canceled." at ~53%).
            start_new_session=True,
        )
        try:
            line = child.stdout.readline().split()
            assert line[0] == "GRAND"
            grand_pid = int(line[1])
            # The guarantee: the kill target group is NOT the runner's group.
            assert os.getpgid(child.pid) != os.getpgid(0)
            assert dev_reload.kill_process_tree(child, timeout=5.0)
            assert child.poll() is not None
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline and not dev_reload.port_is_free(port):
                time.sleep(0.1)
            assert dev_reload.port_is_free(port), "grandchild still holds the port"
            with pytest.raises(ProcessLookupError):
                os.kill(grand_pid, 0)
        finally:
            if child.poll() is None:
                child.kill()

    def test_same_group_child_is_terminated_without_signalling_our_group(self, monkeypatch):
        # Regression for CI run 51307242547: killpg on a child that shares the
        # test runner's process group killed the whole runner. kill_process_tree
        # must refuse to signal its own group and terminate the child directly.
        # os.killpg is stubbed to RECORD calls instead of firing, so a regression
        # fails this test instead of destroying the test run.
        import subprocess
        import sys

        calls: list = []
        monkeypatch.setattr(dev_reload.os, "killpg", lambda pgid, sig: calls.append((pgid, sig)))
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
        try:
            assert dev_reload.kill_process_tree(child, timeout=5.0)
            assert calls == [], "killpg fired on a same-group child: it would kill the test runner"
        finally:
            if child.poll() is None:
                child.kill()


class TestKillProcessTreeWindows:
    def test_taskkill_tree_takes_down_child_and_frees_the_port(self):
        if os.name != "nt":
            pytest.skip("Windows-only")
        import subprocess
        import sys

        port = _free_port()
        child = subprocess.Popen(
            [sys.executable, "-c", _CHILD_CODE, str(port)],
            stdout=subprocess.PIPE,
            text=True,
        )
        try:
            line = child.stdout.readline().split()
            assert line[0] == "GRAND"
            assert dev_reload.kill_process_tree(child, timeout=8.0)
            assert child.poll() is not None
            deadline = time.monotonic() + 8.0
            while time.monotonic() < deadline and not dev_reload.port_is_free(port):
                time.sleep(0.1)
            # taskkill /T also reaps the grandchild, so its port ends up free.
            assert dev_reload.port_is_free(port), "grandchild still holds the port"
        finally:
            if child.poll() is None:
                child.kill()