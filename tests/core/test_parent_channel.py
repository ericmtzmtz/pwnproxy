"""ParentChannel over a real pipe: order, splits, large lines and EOF.

fd=None is exercised in a real child process, never in the pytest process
itself, because taking over stdin would hijack the test runner's input.
"""

import asyncio
import contextlib
import json
import logging
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from pwnproxy.shared.parent_channel import ParentChannel

_LOGGER_NAME = "pwnproxy.shared.parent_channel"
_REPO_ROOT = Path(__file__).resolve().parents[2]


def _line(topic, data):
    return (json.dumps({"topic": topic, "data": data}) + "\n").encode("utf-8")


def _write_all(fd, payload):
    view = memoryview(payload)
    while view:
        written = os.write(fd, view)
        view = view[written:]


class _Pipe:
    def __init__(self):
        self.read_fd, self.write_fd = os.pipe()

    def close_write(self):
        if self.write_fd is not None:
            with contextlib.suppress(OSError):
                os.close(self.write_fd)
            self.write_fd = None

    def close_read(self):
        if self.read_fd is not None:
            with contextlib.suppress(OSError):
                os.close(self.read_fd)
            self.read_fd = None

    def close(self):
        self.close_write()
        self.close_read()


@pytest.mark.asyncio
async def test_first_then_run_deliver_in_order_and_eof_ends_run():
    pipe = _Pipe()
    try:
        channel = ParentChannel(fd=pipe.read_fd)
        _write_all(pipe.write_fd, _line("one", {"n": 1}))
        _write_all(pipe.write_fd, _line("two", {"n": 2}))
        _write_all(pipe.write_fd, _line("three", {"n": 3}))

        assert await asyncio.wait_for(channel.first(), timeout=5) == ("one", {"n": 1})

        received = []
        run_task = asyncio.create_task(
            channel.run(lambda topic, data: received.append((topic, data)))
        )
        pipe.close_write()
        await asyncio.wait_for(run_task, timeout=5)
    finally:
        pipe.close()

    assert received == [("two", {"n": 2}), ("three", {"n": 3})]


@pytest.mark.asyncio
async def test_line_split_across_chunks_is_reassembled():
    pipe = _Pipe()
    try:
        channel = ParentChannel(fd=pipe.read_fd)
        payload = _line("split", {"text": "áéíóú"})
        cut1 = len(payload) // 3
        cut2 = 2 * len(payload) // 3

        first_task = asyncio.create_task(channel.first())
        _write_all(pipe.write_fd, payload[:cut1])
        await asyncio.sleep(0.1)
        assert not first_task.done()
        _write_all(pipe.write_fd, payload[cut1:cut2])
        await asyncio.sleep(0.1)
        assert not first_task.done()
        _write_all(pipe.write_fd, payload[cut2:])

        assert await asyncio.wait_for(first_task, timeout=5) == (
            "split",
            {"text": "áéíóú"},
        )
    finally:
        pipe.close()


@pytest.mark.asyncio
async def test_line_of_3mb_and_accented_text_arrive_whole():
    pipe = _Pipe()
    try:
        channel = ParentChannel(fd=pipe.read_fd)
        big = {"payload": "x" * (3 * 1024 * 1024), "label": "áéíóú ñ"}
        writer = threading.Thread(
            target=_write_all, args=(pipe.write_fd, _line("big", big)), daemon=True
        )
        writer.start()

        result = await asyncio.wait_for(channel.first(), timeout=10)
        writer.join(timeout=5)
    finally:
        pipe.close()

    assert not writer.is_alive()
    assert result == ("big", big)


@pytest.mark.asyncio
async def test_unreadable_lines_are_skipped_with_warnings(caplog):
    pipe = _Pipe()
    try:
        channel = ParentChannel(fd=pipe.read_fd)
        _write_all(pipe.write_fd, b"\xff\xfe not utf-8\n")
        _write_all(pipe.write_fd, b"this is not json\n")
        _write_all(pipe.write_fd, b'{"topic": "no-data"}\n')
        with caplog.at_level(logging.WARNING, logger=_LOGGER_NAME):
            _write_all(pipe.write_fd, _line("good", {"ok": True}))
            assert await asyncio.wait_for(channel.first(), timeout=5) == (
                "good",
                {"ok": True},
            )
    finally:
        pipe.close()

    warnings = [
        record.getMessage()
        for record in caplog.records
        if record.name == _LOGGER_NAME and record.levelno == logging.WARNING
    ]
    assert any("not UTF-8" in message for message in warnings), warnings
    assert any("malformed line" in message for message in warnings), warnings
    assert any("string topic" in message for message in warnings), warnings


@pytest.mark.asyncio
async def test_eof_before_first_line_returns_none_and_ends_run():
    pipe = _Pipe()
    try:
        channel = ParentChannel(fd=pipe.read_fd)
        pipe.close_write()

        assert await asyncio.wait_for(channel.first(), timeout=5) is None
        await asyncio.wait_for(channel.run(lambda topic, data: None), timeout=5)
    finally:
        pipe.close()


@pytest.mark.asyncio
async def test_raising_callback_does_not_cut_the_channel(caplog):
    pipe = _Pipe()
    try:
        channel = ParentChannel(fd=pipe.read_fd)
        _write_all(pipe.write_fd, _line("good.one", {"n": 1}))
        _write_all(pipe.write_fd, _line("bad", {"n": 2}))
        _write_all(pipe.write_fd, _line("good.two", {"n": 3}))

        received = []

        def on_message(topic, data):
            if topic == "bad":
                raise RuntimeError("synthetic handler failure")
            received.append((topic, data))

        run_task = asyncio.create_task(channel.run(on_message))
        pipe.close_write()
        with caplog.at_level(logging.WARNING, logger=_LOGGER_NAME):
            await asyncio.wait_for(run_task, timeout=5)
    finally:
        pipe.close()

    assert received == [("good.one", {"n": 1}), ("good.two", {"n": 3})]
    assert any(
        "handler failed" in record.getMessage()
        for record in caplog.records
        if record.name == _LOGGER_NAME and record.levelno == logging.WARNING
    )


def test_reader_thread_survives_a_closed_event_loop():
    """Once the loop that owned the channel is closed, delivering into it
    must drop the line quietly instead of dying with a thread traceback."""
    pipe = _Pipe()
    captured = []

    def excepthook(args):
        captured.append(args)

    previous_hook = threading.excepthook
    threading.excepthook = excepthook
    try:

        async def make_channel():
            return ParentChannel(fd=pipe.read_fd)

        asyncio.run(make_channel())
        # The loop that owned the channel is closed now and the reader
        # thread is still blocked on the pipe.
        _write_all(pipe.write_fd, _line("late", {"n": 1}))
        pipe.close_write()
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            # The reader thread ends at EOF; there is no public handle to
            # wait on, so poll the thread list for our named reader.
            if not any(
                thread.name == "parent-channel-reader" and thread.is_alive()
                for thread in threading.enumerate()
            ):
                break
            time.sleep(0.02)
    finally:
        threading.excepthook = previous_hook
        pipe.close()

    assert captured == []


def test_fd_none_child_spawns_subprocess_without_hanging_on_stdin():
    """A child that takes over stdin (fd=None) must point descriptor 0 at
    devnull, so a grandchild inheriting stdin does not hang on the pipe."""
    script = (
        "import subprocess, sys\n"
        f"sys.path.insert(0, {str(_REPO_ROOT)!r})\n"
        "from pwnproxy.shared.parent_channel import ParentChannel\n"
        "channel = ParentChannel()\n"
        "result = subprocess.run([sys.executable, '-c', 'pass'])\n"
        "print('done', result.returncode, flush=True)\n"
    )
    proc = subprocess.Popen(
        [sys.executable, "-c", script],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        started = time.monotonic()
        returncode = proc.wait(timeout=5)
        elapsed = time.monotonic() - started
        stdout = proc.stdout.read().decode("utf-8", errors="replace") if proc.stdout else ""
        stderr = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)
        raise AssertionError("child with fd=None hung spawning a subprocess") from None
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        if proc.stdin is not None:
            with contextlib.suppress(OSError, ValueError):
                proc.stdin.close()

    assert returncode == 0
    assert elapsed < 5
    assert stdout.splitlines() == ["done 0"]
    assert stderr == ""
