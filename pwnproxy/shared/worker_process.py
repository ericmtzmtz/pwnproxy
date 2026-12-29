from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import sys
from collections.abc import Callable, Sequence

logger = logging.getLogger(__name__)


class WorkerStartError(RuntimeError):
    """A worker could not be started; the message is a sentence for people."""


class WorkerStartCancelled(WorkerStartError):
    """A stop was requested before the worker announced itself."""


def _format_timeout(timeout: float) -> str:
    return f"{timeout:g}"


class WorkerProcess:
    """Launch, watch and stop one worker subprocess.

    One instance is one process and is never reused, so the watcher of an
    old process can never touch a newer one. The worker is announced by a
    single stdout line (``EVENT_PORT=<port>`` or ``START_FAILED=<json>``);
    every other stdout line is logged and skipped, and stdout and stderr
    are drained from spawn until the process ends so a chatty worker can
    never block on a full pipe.
    """

    def __init__(
        self, label: str, *, on_exit: Callable[[str], None] | None = None
    ) -> None:
        self._label = label
        self._on_exit = on_exit
        self._proc: asyncio.subprocess.Process | None = None
        self._started = False
        self._stop_requested = False
        self._sequence = 0
        self._stop_sequence: int | None = None
        self._announce_sequence: int | None = None
        self._announced = False
        self._announced_port: int | None = None
        self._failed_sentence: str | None = None
        self._last_stderr_line: str | None = None
        self._exit_notified = False
        self._announce_future: asyncio.Future[int | None] | None = None
        self._stop_event: asyncio.Event | None = None
        self._done_event: asyncio.Event | None = None
        self._stdout_task: asyncio.Task[None] | None = None
        self._stderr_task: asyncio.Task[None] | None = None
        self._watcher_task: asyncio.Task[None] | None = None

    @property
    def pid(self) -> int | None:
        return self._proc.pid if self._proc is not None else None

    @property
    def alive(self) -> bool:
        if self._proc is None or self._proc.returncode is not None:
            return False
        return not (self._done_event is not None and self._done_event.is_set())

    @property
    def running(self) -> bool:
        return self._announced and self.alive

    async def start(
        self, args: Sequence[str], *, scope: dict, timeout: float = 20.0
    ) -> int:
        if self._started:
            raise WorkerStartError(f"The {self._label} was already started.")
        self._started = True
        stop_event = asyncio.Event()
        self._stop_event = stop_event
        if self._stop_requested:
            raise WorkerStartCancelled(self._cancelled_sentence())

        env = dict(os.environ)
        env["PYTHONIOENCODING"] = "utf-8"
        proc = await self._spawn(args, env)

        self._proc = proc
        loop = asyncio.get_running_loop()
        self._announce_future = loop.create_future()
        self._done_event = asyncio.Event()
        if proc.stdout is not None:
            self._stdout_task = asyncio.create_task(self._read_stdout(proc.stdout))
        if proc.stderr is not None:
            self._stderr_task = asyncio.create_task(self._read_stderr(proc.stderr))
        self._watcher_task = asyncio.create_task(self._watch_exit())

        self.send("scope.updated", scope)

        announce_future = self._announce_future
        assert announce_future is not None
        announce_task = asyncio.ensure_future(announce_future)
        stop_task = asyncio.ensure_future(stop_event.wait())
        wait_tasks = {announce_task, stop_task}
        if self._watcher_task is not None:
            wait_tasks.add(self._watcher_task)
        try:
            done, _pending = await asyncio.wait(
                wait_tasks, timeout=timeout, return_when=asyncio.FIRST_COMPLETED
            )
        except asyncio.CancelledError:
            # A failed or cancelled start must leave nothing behind: kill
            # and wait first, then let the cancellation propagate.
            await self._finish_cleanup()
            raise

        watcher_done = self._watcher_task is not None and self._watcher_task in done

        if self._stop_won():
            cancelled = await self._finish_cleanup(grace_before_kill=0.5)
            if cancelled:
                raise asyncio.CancelledError()
            raise WorkerStartCancelled(self._cancelled_sentence())

        if watcher_done:
            # The watcher only finishes after the readers have drained, so
            # an announcement printed just before exiting is already
            # recorded here, together with the last stderr line.
            if self._announced_port is not None:
                return self._announced_port
            cancelled = await self._finish_cleanup()
            if cancelled:
                raise asyncio.CancelledError()
            if self._failed_sentence is not None:
                raise WorkerStartError(self._failed_sentence)
            raise WorkerStartError(
                self._exit_sentence("ended while starting", self._returncode())
            )

        if announce_task in done:
            if self._failed_sentence is not None:
                cancelled = await self._finish_cleanup(grace_before_kill=0.5)
                if cancelled:
                    raise asyncio.CancelledError()
                raise WorkerStartError(self._failed_sentence)
            if self._announced_port is not None:
                return self._announced_port

        # Nothing announced itself within the timeout.
        cancelled = await self._finish_cleanup()
        if cancelled:
            raise asyncio.CancelledError()
        if self._stop_won():
            raise WorkerStartCancelled(self._cancelled_sentence())
        if self._failed_sentence is not None:
            raise WorkerStartError(self._failed_sentence)
        raise WorkerStartError(
            f"The {self._label} did not start within {_format_timeout(timeout)} seconds."
        )

    def send(self, topic: str, data: dict) -> bool:
        proc = self._proc
        if proc is None or self._stop_requested or not self.alive:
            return False
        stream = proc.stdin
        if stream is None or stream.is_closing():
            return False
        try:
            payload = (
                json.dumps({"topic": topic, "data": data}) + "\n"
            ).encode("utf-8")
        except Exception as exc:
            logger.warning("Could not send %r to the %s: %s", topic, self._label, exc)
            return False
        try:
            stream.write(payload)
        except (BrokenPipeError, OSError, RuntimeError) as exc:
            logger.debug("Sending to the %s failed: %s", self._label, exc)
            return False
        return True

    def request_stop(self) -> None:
        """Ask the worker to end by closing its stdin; never waits."""
        if not self._stop_requested:
            self._stop_requested = True
            self._sequence += 1
            self._stop_sequence = self._sequence
        if self._stop_event is not None:
            self._stop_event.set()
        self._close_stdin()

    async def stop(self, *, grace: float = 5.0) -> None:
        self.request_stop()
        proc = self._proc
        if proc is None:
            return
        if self.alive:
            wait_target = self._watcher_task
            try:
                if wait_target is not None:
                    await asyncio.wait_for(
                        asyncio.shield(wait_target), timeout=grace
                    )
                else:
                    await asyncio.wait_for(proc.wait(), timeout=grace)
            except TimeoutError:
                logger.warning(
                    "The %s did not exit within %s seconds, killing it",
                    self._label,
                    _format_timeout(grace),
                )
                self._kill()
                try:
                    if wait_target is not None:
                        await asyncio.wait_for(
                            asyncio.shield(wait_target), timeout=5
                        )
                    else:
                        await asyncio.wait_for(proc.wait(), timeout=5)
                except TimeoutError:
                    logger.warning("The %s could not be waited for", self._label)
                    if wait_target is not None:
                        wait_target.cancel()
        await self._await_readers(timeout=1)

    # -- sentences -----------------------------------------------------

    def _cancelled_sentence(self) -> str:
        return f"The {self._label} was stopped while it was starting."

    def _exit_sentence(self, when: str, returncode: int) -> str:
        base = f"The {self._label} {when} (exit code {returncode})"
        if self._last_stderr_line:
            return f"{base}: {self._last_stderr_line}"
        return f"{base}."

    def _returncode(self) -> int:
        if self._proc is not None and self._proc.returncode is not None:
            return self._proc.returncode
        return -1

    def _stop_won(self) -> bool:
        if not self._stop_requested:
            return False
        if self._announce_sequence is None or self._stop_sequence is None:
            return True
        return self._stop_sequence < self._announce_sequence

    # -- process plumbing ------------------------------------------------

    async def _spawn(
        self, args: Sequence[str], env: dict[str, str]
    ) -> asyncio.subprocess.Process:
        spawn_task = asyncio.ensure_future(
            asyncio.create_subprocess_exec(
                sys.executable,
                *args,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=env,
            )
        )
        cancelled = False
        proc: asyncio.subprocess.Process | None = None
        while True:
            try:
                proc = await asyncio.shield(spawn_task)
                break
            except asyncio.CancelledError:
                cancelled = True
                if spawn_task.done():
                    if not spawn_task.cancelled() and spawn_task.exception() is None:
                        proc = spawn_task.result()
                    break
            except Exception as exc:
                if cancelled:
                    raise asyncio.CancelledError() from exc
                raise WorkerStartError(
                    f"The {self._label} could not be started: {exc}"
                ) from exc

        if cancelled:
            # The spawn may still have produced a process even though the
            # caller was cancelled: it must not survive the cancelled start.
            if proc is not None:
                self._proc = proc
                await self._finish_cleanup()
            raise asyncio.CancelledError()
        assert proc is not None
        return proc

    def _close_stdin(self) -> None:
        proc = self._proc
        if proc is None:
            return
        stream = proc.stdin
        if stream is None or stream.is_closing():
            return
        try:
            stream.close()
        except (BrokenPipeError, OSError, RuntimeError) as exc:
            logger.debug("Closing the %s stdin failed: %s", self._label, exc)

    def _kill(self) -> None:
        proc = self._proc
        if proc is None or proc.returncode is not None:
            return
        try:
            proc.kill()
        except (ProcessLookupError, OSError) as exc:
            logger.debug("Killing the %s failed: %s", self._label, exc)

    async def _finish_cleanup(self, *, grace_before_kill: float = 0.0) -> bool:
        """Terminate the process shielded from cancellation.

        Returns True when the caller was cancelled while cleaning up, so
        the caller can re-raise the cancellation after the process is gone.
        """
        cancelled = False
        task = asyncio.ensure_future(
            self._terminate_and_wait(grace_before_kill=grace_before_kill)
        )
        while not task.done():
            try:
                await asyncio.shield(task)
            except asyncio.CancelledError:
                cancelled = True
            except Exception as exc:
                logger.debug("Cleaning up the %s failed: %s", self._label, exc)
                break
        if not task.cancelled():
            exc = task.exception()
            if exc is not None and not isinstance(exc, asyncio.CancelledError):
                logger.debug("Cleaning up the %s failed: %s", self._label, exc)
        return cancelled

    async def _terminate_and_wait(self, *, grace_before_kill: float = 0.0) -> None:
        proc = self._proc
        if proc is not None and self.alive:
            self._close_stdin()
            if grace_before_kill > 0:
                watcher = self._watcher_task
                try:
                    if watcher is not None:
                        await asyncio.wait_for(
                            asyncio.shield(watcher), timeout=grace_before_kill
                        )
                    else:
                        await asyncio.wait_for(
                            proc.wait(), timeout=grace_before_kill
                        )
                except TimeoutError:
                    self._kill()
            else:
                self._kill()

        watcher = self._watcher_task
        if watcher is not None:
            try:
                await asyncio.wait_for(asyncio.shield(watcher), timeout=5)
            except TimeoutError:
                logger.warning("The %s did not end while cleaning up", self._label)
                watcher.cancel()
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await watcher
            except asyncio.CancelledError:
                if watcher.cancelled():
                    pass  # the watcher was cancelled; its readers are handled below
                else:
                    raise
            except Exception as exc:
                logger.debug("Waiting for the %s failed: %s", self._label, exc)
        elif proc is not None and proc.returncode is None:
            with contextlib.suppress(TimeoutError, Exception):
                await asyncio.wait_for(proc.wait(), timeout=5)

        await self._await_readers(timeout=1)

    async def _await_readers(self, *, timeout: float) -> None:
        tasks = [
            task
            for task in (self._stdout_task, self._stderr_task)
            if task is not None
        ]
        if not tasks:
            return
        try:
            await asyncio.wait_for(
                asyncio.gather(*tasks, return_exceptions=True), timeout=timeout
            )
        except TimeoutError:
            for task in tasks:
                if not task.done():
                    task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await asyncio.gather(*tasks, return_exceptions=True)
        except asyncio.CancelledError:
            if all(task.cancelled() for task in tasks):
                return
            raise

    async def _watch_exit(self) -> None:
        proc = self._proc
        if proc is None:
            return
        try:
            returncode = await proc.wait()
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.debug("Waiting for the %s failed: %s", self._label, exc)
            returncode = proc.returncode if proc.returncode is not None else -1

        if self._done_event is not None:
            self._done_event.set()

        # Drain both pipes before building any sentence: the last stderr
        # line may still be sitting in the pipe when the process ends, and
        # an announcement printed just before exiting counts as announced.
        readers = [
            task
            for task in (self._stdout_task, self._stderr_task)
            if task is not None
        ]
        if readers:
            try:
                await asyncio.wait_for(
                    asyncio.gather(*readers, return_exceptions=True), timeout=2
                )
            except TimeoutError:
                for task in readers:
                    if not task.done():
                        task.cancel()
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await asyncio.gather(*readers, return_exceptions=True)
            except asyncio.CancelledError:
                raise

        if self._exit_notified or not self._announced or self._stop_requested:
            return
        self._exit_notified = True
        if self._on_exit is None:
            return
        sentence = self._exit_sentence("ended unexpectedly", returncode)
        try:
            self._on_exit(sentence)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.warning(
                "The %s on_exit callback failed", self._label, exc_info=True
            )

    # -- output readers ----------------------------------------------------

    async def _read_stdout(self, stream: asyncio.StreamReader) -> None:
        await self._pump_lines(stream, self._handle_stdout_line)

    async def _read_stderr(self, stream: asyncio.StreamReader) -> None:
        await self._pump_lines(stream, self._handle_stderr_line)

    async def _pump_lines(
        self, stream: asyncio.StreamReader, on_line: Callable[[bytes], None]
    ) -> None:
        buffer = bytearray()
        try:
            while True:
                chunk = await stream.read(65536)
                if not chunk:
                    break
                buffer.extend(chunk)
                while True:
                    newline = buffer.find(b"\n")
                    if newline < 0:
                        break
                    raw = bytes(buffer[:newline])
                    del buffer[: newline + 1]
                    on_line(raw)
            if buffer:
                on_line(bytes(buffer))
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.debug("Reading the %s output stopped: %s", self._label, exc)

    def _handle_stdout_line(self, raw: bytes) -> None:
        text = raw.decode("utf-8", errors="replace").rstrip("\r")
        stripped = text.strip()
        if not self._announced and self._failed_sentence is None:
            if stripped.startswith("EVENT_PORT="):
                tail = stripped[len("EVENT_PORT=") :].strip()
                try:
                    port = int(tail)
                except ValueError:
                    logger.warning(
                        "[%s stdout] invalid announcement: %r",
                        self._label,
                        stripped[:200],
                    )
                    return
                self._sequence += 1
                self._announce_sequence = self._sequence
                self._announced = True
                self._announced_port = port
                if (
                    self._announce_future is not None
                    and not self._announce_future.done()
                ):
                    self._announce_future.set_result(port)
                return
            if stripped.startswith("START_FAILED="):
                rest = stripped[len("START_FAILED=") :].strip()
                try:
                    parsed = json.loads(rest)
                except ValueError:
                    sentence = rest
                else:
                    sentence = parsed if isinstance(parsed, str) else str(parsed)
                self._failed_sentence = sentence
                if (
                    self._announce_future is not None
                    and not self._announce_future.done()
                ):
                    self._announce_future.set_result(None)
                return
        logger.info("[%s stdout] %s", self._label, text[:2000])

    def _handle_stderr_line(self, raw: bytes) -> None:
        text = raw.decode("utf-8", errors="replace").rstrip("\r")
        stripped = text.strip()
        if stripped:
            self._last_stderr_line = stripped
            logger.warning("[%s stderr] %s", self._label, text[:2000])
