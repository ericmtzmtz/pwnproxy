from __future__ import annotations

import asyncio
import collections
import json
import logging
import os
import threading
from collections.abc import Callable

logger = logging.getLogger(__name__)

class _EofMarker:
    pass


_EOF = _EofMarker()
_Message = tuple[str, dict]
_QueueItem = _Message | _EofMarker


class ParentChannel:
    """The worker side of the stdin control channel.

    Lines are JSON objects with a ``topic`` and a ``data`` dict, terminated
    by a newline. A line that cannot be read as one is dropped with a
    warning; it never ends the channel. The end of the input means the
    parent is gone, so :meth:`first` then returns ``None`` and :meth:`run`
    returns.
    """

    def __init__(self, fd: int | None = None) -> None:
        if fd is None:
            # Take over stdin. The duplicate keeps the original input for
            # this channel, while descriptor 0 is pointed at devnull so
            # that anything spawned from here onwards inherits a harmless
            # stdin instead of the control pipe: on Windows a child that
            # inherits the pipe can hang for seconds.
            duplicated = os.dup(0)
            devnull = os.open(os.devnull, os.O_RDONLY)
            try:
                os.dup2(devnull, 0)
            finally:
                os.close(devnull)
            fd = duplicated

        self._fd = fd
        self._lock = threading.Lock()
        self._pending: collections.deque[_QueueItem] = collections.deque()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._queue: asyncio.Queue[_QueueItem] | None = None
        self._eof = False

        try:
            running_loop = asyncio.get_running_loop()
        except RuntimeError:
            running_loop = None
        if running_loop is not None:
            self._bind_loop(running_loop)

        # Reads block, so they happen here and hand parsed lines over to the
        # event loop. Daemon, because a blocked read must never keep a dying
        # process alive.
        self._thread = threading.Thread(
            target=self._read_loop, name="parent-channel-reader", daemon=True
        )
        self._thread.start()

    async def first(self) -> tuple[str, dict] | None:
        """Return the first readable message, or ``None`` if the input ended."""
        self._bind_loop(asyncio.get_running_loop())
        queue = self._queue
        assert queue is not None
        while not self._eof:
            item = await queue.get()
            if isinstance(item, _EofMarker):
                self._eof = True
                return None
            return item
        return None

    async def run(self, on_message: Callable[[str, dict], None]) -> None:
        """Deliver messages to ``on_message`` until the input ends."""
        self._bind_loop(asyncio.get_running_loop())
        queue = self._queue
        assert queue is not None
        while not self._eof:
            item = await queue.get()
            if isinstance(item, _EofMarker):
                self._eof = True
                return
            topic, data = item
            try:
                on_message(topic, data)
            except asyncio.CancelledError:
                raise
            except Exception:
                # A failing handler loses only that message; the channel is
                # the parent's lifeline and must survive it.
                logger.warning(
                    "ParentChannel handler failed for topic %r", topic, exc_info=True
                )

    def _bind_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        with self._lock:
            if self._loop is loop and self._queue is not None:
                return
            self._loop = loop
            queue: asyncio.Queue[_QueueItem] = asyncio.Queue()
            self._queue = queue
            pending = list(self._pending)
            self._pending.clear()
        for item in pending:
            queue.put_nowait(item)

    def _deliver(self, item: _QueueItem) -> None:
        with self._lock:
            loop = self._loop
            if loop is None:
                self._pending.append(item)
                return
            try:
                loop.call_soon_threadsafe(self._enqueue, item)
            except RuntimeError:
                # The loop is already closed: the consumer is gone, so the
                # item goes nowhere. Dropping it quietly keeps a dying
                # process from printing a reader-thread traceback.
                return

    def _enqueue(self, item: _QueueItem) -> None:
        queue = self._queue
        if queue is None:
            with self._lock:
                self._pending.append(item)
            return
        queue.put_nowait(item)

    def _read_loop(self) -> None:
        buffer = bytearray()
        try:
            while True:
                try:
                    chunk = os.read(self._fd, 65536)
                except InterruptedError:
                    continue
                except OSError as exc:
                    logger.warning("ParentChannel could not read its input: %s", exc)
                    break
                if not chunk:
                    if buffer:
                        # A trailing line without its newline still counts
                        # as a line once the input is over.
                        self._handle_line(bytes(buffer))
                    break
                buffer.extend(chunk)
                while True:
                    newline = buffer.find(b"\n")
                    if newline < 0:
                        break
                    line = bytes(buffer[:newline])
                    del buffer[: newline + 1]
                    self._handle_line(line)
        except Exception as exc:  # a reader failure reports, then ends the channel
            logger.warning("ParentChannel reader stopped: %s", exc)
        finally:
            self._deliver(_EOF)

    def _handle_line(self, raw: bytes) -> None:
        if not raw.strip():
            return
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            logger.warning("ParentChannel dropped a line that is not UTF-8: %s", exc)
            return
        text = text.strip()
        if not text:
            return
        try:
            msg = json.loads(text)
        except ValueError as exc:
            logger.warning(
                "ParentChannel dropped a malformed line: %r (%s)", text[:200], exc
            )
            return
        if (
            not isinstance(msg, dict)
            or not isinstance(msg.get("topic"), str)
            or not isinstance(msg.get("data"), dict)
        ):
            logger.warning(
                "ParentChannel dropped a line without a string topic and dict data: %r",
                text[:200],
            )
            return
        self._deliver((msg["topic"], msg["data"]))
