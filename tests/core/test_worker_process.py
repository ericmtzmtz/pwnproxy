"""WorkerProcess against real child processes.

The children are small scripts whose only job is to follow the announcement
and stdin protocol faithfully (or break it in one named way), so each test
fails if the launcher lets a process leak, loses output, or misreports why
a start ended.
"""

import asyncio
import contextlib
import ctypes
import json
import logging
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

from pwnproxy.shared.worker_process import (
    WorkerProcess,
    WorkerStartCancelled,
    WorkerStartError,
)

_LOGGER_NAME = "pwnproxy.shared.worker_process"
_REPO_ROOT = Path(__file__).resolve().parents[2]

_CHILD_SCRIPT = r'''
import asyncio
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, __REPO_ROOT__)

from pwnproxy.shared.parent_channel import ParentChannel


async def main():
    mode = sys.argv[1]

    if mode == "failed":
        print("START_FAILED=" + json.dumps("synthetic start failed sentence"), flush=True)
        return 4
    if mode == "die":
        sys.stderr.write("synthetic fatal line\n")
        sys.stderr.flush()
        return 3
    if mode == "die_quiet":
        return 7
    if mode == "mute":
        channel = ParentChannel()
        await channel.first()
        await asyncio.sleep(30)
        return 0
    if mode == "wait_eof":
        channel = ParentChannel()
        await channel.first()
        await channel.run(lambda topic, data: None)
        return 0
    if mode == "ignore_eof":
        channel = ParentChannel()
        await channel.first()
        print("EVENT_PORT=54323", flush=True)
        await asyncio.sleep(30)
        return 0
    if mode == "announce_then_die":
        channel = ParentChannel()
        await channel.first()
        print("EVENT_PORT=54324", flush=True)
        sys.stderr.write("after announce boom\n")
        sys.stderr.flush()
        return 5
    if mode == "announce_then_die_quiet":
        channel = ParentChannel()
        await channel.first()
        print("EVENT_PORT=54325", flush=True)
        return 6
    if mode == "loud":
        channel = ParentChannel()
        await channel.first()
        err = sys.stderr.buffer
        err.write(b"\xff\xfe broken \x80\n")
        err.write(b"x" * 200000 + b"\n")
        err.write(b"z" * 1000000 + b"\n")
        err.flush()
        print("EVENT_PORT=54322", flush=True)
        await channel.run(lambda topic, data: None)
        Path(sys.argv[2]).write_text("eof", encoding="utf-8")
        return 0

    channel = ParentChannel()
    first = await channel.first()
    scope_path = Path(sys.argv[2])
    messages_path = Path(sys.argv[3])
    done_path = Path(sys.argv[4])
    scope_path.write_text(
        json.dumps({"first": first, "pid": os.getpid()}), encoding="utf-8"
    )
    print("noise before announcement", flush=True)
    print("EVENT_PORT=54321", flush=True)

    def on_message(topic, data):
        with messages_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps({"topic": topic, "data": data}) + "\n")

    await channel.run(on_message)
    done_path.write_text("eof", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
'''


def _write_child(tmp_path):
    path = tmp_path / "worker_child.py"
    path.write_text(
        _CHILD_SCRIPT.replace("__REPO_ROOT__", repr(str(_REPO_ROOT))),
        encoding="utf-8",
    )
    return path


async def _wait_until(predicate, *, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        await asyncio.sleep(0.02)
    raise AssertionError("condition was not met within the timeout")


def _pid_alive(pid):
    if pid is None:
        return False
    if os.name == "nt":
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.OpenProcess(0x1000, False, pid)
        if not handle:
            return False
        try:
            code = ctypes.c_ulong()
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                return False
            return code.value == 259
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    return True


def _kill_pid(pid):
    if pid is None or not _pid_alive(pid):
        return
    if os.name == "nt":
        with contextlib.suppress(Exception):
            subprocess.run(
                ["taskkill", "/F", "/PID", str(pid)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
                check=False,
            )
    else:
        with contextlib.suppress(OSError):
            os.kill(pid, signal.SIGKILL)


async def _cleanup(worker):
    with contextlib.suppress(Exception):
        await asyncio.wait_for(worker.stop(grace=0.5), timeout=3)


def _read_messages(path):
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return None
    parsed = []
    for line in lines:
        if not line:
            continue
        try:
            parsed.append(json.loads(line))
        except ValueError:
            return None
    return parsed


@pytest.mark.asyncio
async def test_good_announcement_states_scope_and_stdout_noise(tmp_path, caplog):
    script = _write_child(tmp_path)
    scope_record = tmp_path / "scope.json"
    messages = tmp_path / "messages.jsonl"
    done = tmp_path / "done.txt"
    exits = []
    worker = WorkerProcess("proxy", on_exit=exits.append)
    scope = {"enabled": True, "rules": ["a.example", "b.example"]}

    assert (worker.pid, worker.alive, worker.running) == (None, False, False)
    try:
        with caplog.at_level(logging.INFO, logger=_LOGGER_NAME):
            port = await worker.start(
                [str(script), "good", str(scope_record), str(messages), str(done)],
                scope=scope,
                timeout=5,
            )
        assert port == 54321
        assert worker.alive is True
        assert worker.running is True

        record = json.loads(scope_record.read_text(encoding="utf-8"))
        # The pid the child reports is its own interpreter pid, which may
        # differ from the launcher pid on Windows venv shims, so only its
        # shape is checked here; the scope line itself must match exactly.
        assert record["first"] == ["scope.updated", scope]
        assert isinstance(record["pid"], int) and record["pid"] > 0
        assert worker.pid is not None and worker.pid > 0
        assert any(
            "noise before announcement" in record_.getMessage()
            for record_ in caplog.records
        )

        await worker.stop(grace=2)
        assert (worker.alive, worker.running) == (False, False)
        assert done.read_text(encoding="utf-8") == "eof"
        assert exits == []
    finally:
        await _cleanup(worker)


@pytest.mark.asyncio
async def test_send_in_order_large_payload_and_false_after_end(tmp_path):
    script = _write_child(tmp_path)
    scope_record = tmp_path / "scope.json"
    messages = tmp_path / "messages.jsonl"
    done = tmp_path / "done.txt"
    worker = WorkerProcess("proxy")
    try:
        await worker.start(
            [str(script), "good", str(scope_record), str(messages), str(done)],
            scope={},
            timeout=5,
        )
        big = {"payload": "x" * (3 * 1024 * 1024)}
        assert worker.send("first", {"n": 1}) is True
        assert worker.send("big", big) is True
        assert worker.send("last", {"n": 2}) is True

        def _three_messages_ready() -> bool:
            parsed = _read_messages(messages)
            return parsed is not None and len(parsed) == 3

        await _wait_until(_three_messages_ready, timeout=10)
        assert _read_messages(messages) == [
            {"topic": "first", "data": {"n": 1}},
            {"topic": "big", "data": big},
            {"topic": "last", "data": {"n": 2}},
        ]

        await worker.stop(grace=2)
        assert done.read_text(encoding="utf-8") == "eof"
        assert worker.send("after.end", {"n": 3}) is False
    finally:
        await _cleanup(worker)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("mode", "expected"),
    [
        ("failed", "synthetic start failed sentence"),
        ("die", "The proxy ended while starting (exit code 3): synthetic fatal line"),
        ("die_quiet", "The proxy ended while starting (exit code 7)."),
    ],
)
async def test_failed_starts_report_their_sentence_and_leave_nothing(tmp_path, mode, expected):
    script = _write_child(tmp_path)
    exits = []
    worker = WorkerProcess("proxy", on_exit=exits.append)
    try:
        with pytest.raises(WorkerStartError) as excinfo:
            await worker.start([str(script), mode], scope={}, timeout=5)
        assert type(excinfo.value) is WorkerStartError
        assert str(excinfo.value) == expected
        assert worker.alive is False
        assert worker.running is False
        assert worker.pid is not None and not _pid_alive(worker.pid)
        assert exits == []
    finally:
        await _cleanup(worker)


@pytest.mark.asyncio
async def test_mute_worker_times_out_and_is_killed(tmp_path):
    script = _write_child(tmp_path)
    worker = WorkerProcess("proxy")
    try:
        started = time.monotonic()
        with pytest.raises(WorkerStartError) as excinfo:
            await worker.start([str(script), "mute"], scope={}, timeout=0.6)
        elapsed = time.monotonic() - started
        assert str(excinfo.value) == "The proxy did not start within 0.6 seconds."
        assert elapsed < 3
        assert worker.pid is not None and not _pid_alive(worker.pid)
    finally:
        await _cleanup(worker)


@pytest.mark.asyncio
async def test_cancelling_start_kills_the_child_then_reraises(tmp_path):
    script = _write_child(tmp_path)
    worker = WorkerProcess("proxy")
    try:
        task = asyncio.create_task(
            worker.start([str(script), "mute"], scope={}, timeout=30)
        )
        await _wait_until(lambda: worker.pid is not None, timeout=5)
        pid = worker.pid
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task
        assert task.cancelled() is True
        await _wait_until(lambda: not _pid_alive(pid), timeout=5)
        assert worker.alive is False
    finally:
        await _cleanup(worker)


@pytest.mark.asyncio
async def test_request_stop_during_start_wins_as_cancelled(tmp_path):
    script = _write_child(tmp_path)
    exits = []
    worker = WorkerProcess("proxy", on_exit=exits.append)
    try:
        task = asyncio.create_task(
            worker.start([str(script), "wait_eof"], scope={}, timeout=30)
        )
        await _wait_until(lambda: worker.pid is not None, timeout=5)
        pid = worker.pid
        worker.request_stop()
        await _wait_until(lambda: task.done(), timeout=5)
        with pytest.raises(WorkerStartCancelled) as excinfo:
            await task
        assert str(excinfo.value) == "The proxy was stopped while it was starting."
        await _wait_until(lambda: not _pid_alive(pid), timeout=5)
        assert exits == []
    finally:
        await _cleanup(worker)


@pytest.mark.asyncio
async def test_stop_during_start_wins_as_cancelled(tmp_path):
    script = _write_child(tmp_path)
    worker = WorkerProcess("proxy")
    try:
        task = asyncio.create_task(
            worker.start([str(script), "wait_eof"], scope={}, timeout=30)
        )
        await _wait_until(lambda: worker.pid is not None, timeout=5)
        pid = worker.pid
        await asyncio.wait_for(worker.stop(grace=1), timeout=5)
        with pytest.raises(WorkerStartCancelled) as excinfo:
            await task
        assert str(excinfo.value) == "The proxy was stopped while it was starting."
        assert not _pid_alive(pid)
    finally:
        await _cleanup(worker)


@pytest.mark.asyncio
async def test_stop_requested_before_start_cancels_without_spawning(tmp_path):
    script = _write_child(tmp_path)

    requested = WorkerProcess("proxy")
    requested.request_stop()
    with pytest.raises(WorkerStartCancelled) as excinfo:
        await requested.start([str(script), "mute"], scope={}, timeout=30)
    assert str(excinfo.value) == "The proxy was stopped while it was starting."
    assert (requested.pid, requested.alive, requested.running) == (None, False, False)

    stopped = WorkerProcess("proxy")
    await stopped.stop(grace=0.1)
    with pytest.raises(WorkerStartCancelled) as excinfo:
        await stopped.start([str(script), "mute"], scope={}, timeout=30)
    assert str(excinfo.value) == "The proxy was stopped while it was starting."
    assert (stopped.pid, stopped.alive, stopped.running) == (None, False, False)


@pytest.mark.asyncio
async def test_loud_stderr_neither_blocks_nor_breaks_decoding(tmp_path, caplog):
    script = _write_child(tmp_path)
    done = tmp_path / "done.txt"
    worker = WorkerProcess("proxy")
    try:
        with caplog.at_level(logging.WARNING, logger=_LOGGER_NAME):
            port = await worker.start(
                [str(script), "loud", str(done)], scope={}, timeout=5
            )
            assert port == 54322
            await worker.stop(grace=2)
        assert done.read_text(encoding="utf-8") == "eof"

        stderr_records = [
            record
            for record in caplog.records
            if record.name == _LOGGER_NAME
            and record.levelno == logging.WARNING
            and "[proxy stderr]" in record.getMessage()
        ]
        assert stderr_records, "expected the child's stderr to be logged"
        assert any("\ufffd" in record.getMessage() for record in stderr_records)
        assert all(len(record.getMessage()) <= 2020 for record in stderr_records)
    finally:
        await _cleanup(worker)


@pytest.mark.asyncio
async def test_stop_kills_a_child_that_ignores_eof_after_grace(tmp_path):
    script = _write_child(tmp_path)
    worker = WorkerProcess("proxy")
    try:
        await worker.start([str(script), "ignore_eof"], scope={}, timeout=5)
        pid = worker.pid
        await asyncio.wait_for(worker.stop(grace=0.3), timeout=3)
        assert pid is not None and not _pid_alive(pid)
        assert (worker.alive, worker.running) == (False, False)
    finally:
        await _cleanup(worker)


@pytest.mark.asyncio
async def test_on_exit_fires_once_with_last_stderr_line(tmp_path):
    script = _write_child(tmp_path)
    exits = []
    worker = WorkerProcess("proxy", on_exit=exits.append)
    try:
        port = await worker.start(
            [str(script), "announce_then_die"], scope={}, timeout=5
        )
        assert port == 54324
        await _wait_until(lambda: exits, timeout=5)
        pid = worker.pid
        await _wait_until(lambda: not _pid_alive(pid), timeout=5)
        assert worker.send("after.end", {}) is False
        await asyncio.sleep(0.25)
        assert exits == [
            "The proxy ended unexpectedly (exit code 5): after announce boom"
        ]
    finally:
        await _cleanup(worker)


@pytest.mark.asyncio
async def test_on_exit_callback_failure_is_logged_and_harmless(tmp_path, caplog):
    script = _write_child(tmp_path)
    sentences = []

    def bad_on_exit(sentence):
        sentences.append(sentence)
        raise RuntimeError("synthetic on_exit failure")

    worker = WorkerProcess("proxy", on_exit=bad_on_exit)
    try:
        with caplog.at_level(logging.WARNING, logger=_LOGGER_NAME):
            port = await worker.start(
                [str(script), "announce_then_die_quiet"], scope={}, timeout=5
            )
            assert port == 54325
            await _wait_until(lambda: sentences, timeout=5)
            pid = worker.pid
            await _wait_until(lambda: not _pid_alive(pid), timeout=5)
        assert sentences == ["The proxy ended unexpectedly (exit code 6)."]
        assert any(
            "on_exit callback failed" in record.message
            for record in caplog.records
            if record.name == _LOGGER_NAME
        )
        await worker.stop(grace=0.5)
        assert not _pid_alive(pid)
    finally:
        await _cleanup(worker)


def test_child_ends_when_its_launcher_parent_is_killed(tmp_path):
    """Killing the process that owns a WorkerProcess closes the worker's
    stdin pipe, and a worker following the channel ends on that EOF."""
    child = _write_child(tmp_path)
    parent_script = tmp_path / "parent_of_worker.py"
    parent_script.write_text(
        "import asyncio\n"
        "import sys\n"
        f"sys.path.insert(0, {str(_REPO_ROOT)!r})\n"
        "from pwnproxy.shared.worker_process import WorkerProcess\n"
        "\n"
        "async def main():\n"
        "    child, ready, scope_record, messages, done = sys.argv[1:6]\n"
        "    worker = WorkerProcess('proxy')\n"
        "    port = await worker.start(\n"
        "        [child, 'good', scope_record, messages, done],\n"
        "        scope={'enabled': True},\n"
        "        timeout=10,\n"
        "    )\n"
        "    from pathlib import Path\n"
        "    Path(ready).write_text(f'{worker.pid} {port}', encoding='utf-8')\n"
        "    await asyncio.sleep(3600)\n"
        "\n"
        "asyncio.run(main())\n",
        encoding="utf-8",
    )
    ready = tmp_path / "ready.txt"
    scope_record = tmp_path / "scope.json"
    messages = tmp_path / "messages.jsonl"
    done = tmp_path / "done.txt"

    parent = subprocess.Popen(
        [
            sys.executable,
            str(parent_script),
            str(child),
            str(ready),
            str(scope_record),
            str(messages),
            str(done),
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    worker_pid = None
    try:
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline and not ready.exists():
            time.sleep(0.02)
        assert ready.exists(), "launcher parent never announced its worker"
        pid_text, port_text = ready.read_text(encoding="utf-8").split()
        worker_pid = int(pid_text)
        assert int(port_text) == 54321
        assert _pid_alive(worker_pid)

        parent.kill()
        parent.wait(timeout=5)
        assert parent.poll() is not None

        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and _pid_alive(worker_pid):
            time.sleep(0.02)
        assert not _pid_alive(worker_pid)
        assert done.read_text(encoding="utf-8") == "eof"
    finally:
        if parent.poll() is None:
            parent.kill()
            with contextlib.suppress(Exception):
                parent.wait(timeout=5)
        _kill_pid(worker_pid)
