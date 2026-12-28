"""The automatic moments of the session backups (D3 of the change).

``SessionManager`` only calls this runner; the copy logic is in
:mod:`pwnproxy.services.session.backup`. Moments:

* ``open`` — a session is opened (background: opening is never delayed, and it
  covers the process killed by ``dev.ps1`` or a crash with no clean shutdown).
* ``switch`` — a session was just left: its copy runs in the background once
  its engines are released, with the path captured before the change.
* ``interval`` — the active session, every ``[backup] interval_minutes``.
* ``close`` — clean shutdown, awaited so the copy finishes before the process
  leaves.
* ``config.toml`` — its hash is checked at startup, on every tick of the loop
  and at shutdown; a different content makes a copy.

Every copy runs in a worker thread (``asyncio.to_thread``): capture, the event
loop and the session save are never blocked. A failure of an automatic copy is
logged with its reason and recorded in the backup status; it never breaks the
process, the session change or the shutdown.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import time
from collections.abc import Callable, Coroutine
from pathlib import Path
from typing import Any

from pwnproxy.services.session import backup
from pwnproxy.services.session.backup_fs import begin_session_copy, end_session_copy
from pwnproxy.services.session.backup_settings import load_backup_settings

logger = logging.getLogger(__name__)

#: Seconds between two passes of the tick loop (config hash and interval check).
TICK_SECONDS = 60.0

#: Seconds a clean shutdown waits for copies that were already running.
SHUTDOWN_WAIT_SECONDS = 15.0

__all__ = ["AutoBackupRunner", "SHUTDOWN_WAIT_SECONDS", "TICK_SECONDS"]


class AutoBackupRunner:
    """Schedules the automatic copies around the active session.

    Args:
        tick_seconds: Seconds between two passes of the tick loop.
        monotonic: Clock for the interval decision (tests advance a fake one).
    """

    def __init__(
        self,
        *,
        tick_seconds: float = TICK_SECONDS,
        monotonic: Callable[[], float] | None = None,
    ) -> None:
        self._tick_seconds = tick_seconds
        self._monotonic = monotonic or time.monotonic
        self._tasks: set[asyncio.Task[Any]] = set()
        self._loop_task: asyncio.Task[Any] | None = None
        self._active: tuple[Path, str] | None = None
        self._last_interval: float | None = None
        self._location_warned = False

    # ── session moments (called by SessionManager) ──

    def session_opened(self, session_path: Path, session_name: str) -> None:
        """A session was opened (or created): copy it now in the background (``open``)."""
        self._active = (Path(session_path), session_name)
        self._last_interval = self._monotonic()
        self._schedule_automatic(backup.REASON_OPEN, session_path, session_name)

    def session_left(self, previous_path: Path, previous_name: str) -> None:
        """The session just left: copy the folder captured before the change (``switch``)."""
        self._schedule_automatic(backup.REASON_SWITCH, previous_path, previous_name)

    def forget_active(self) -> None:
        """The active session was deleted: nothing is left to copy on close."""
        self._active = None
        self._last_interval = None

    # ── lifecycle ──

    def start(self) -> None:
        """Start the tick loop and check ``config.toml`` at startup."""
        if self._loop_task is None or self._loop_task.done():
            self._loop_task = self._spawn(self._loop())
        self._schedule_config_copy()

    async def stop(
        self,
        active_path: Path | None = None,
        active_name: str | None = None,
    ) -> None:
        """Clean shutdown: stop the loop, copy the active session and ``config.toml``.

        Copies already running get :data:`SHUTDOWN_WAIT_SECONDS` to finish; the
        ``close`` copy and the configuration check are awaited. Nothing here
        raises: a failed copy is logged and recorded.
        """
        if self._loop_task is not None and not self._loop_task.done():
            self._loop_task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self._loop_task
        self._loop_task = None
        await self.wait_pending(timeout=SHUTDOWN_WAIT_SECONDS)
        try:
            if not self._automatic_allowed():
                return
            if active_path is not None and active_name:
                await self._copy(backup.REASON_CLOSE, Path(active_path), active_name)
            await self._copy_config(force=False)
            await self.wait_pending(timeout=SHUTDOWN_WAIT_SECONDS)
        except Exception as exc:  # shutdown must never fail because of a copy
            logger.warning("Backup on shutdown failed: %s", exc)
        finally:
            self._active = None
            self._last_interval = None

    async def tick(self, now: float | None = None) -> None:
        """One pass: check ``config.toml`` and copy the active session if due."""
        if not self._automatic_allowed():
            return
        self._schedule_config_copy()
        if self._active is None:
            return
        settings = load_backup_settings()
        moment = self._monotonic() if now is None else now
        last = self._last_interval if self._last_interval is not None else moment
        if moment - last < settings.interval_minutes * 60:
            return
        self._last_interval = moment
        path, name = self._active
        self._spawn(self._copy(backup.REASON_INTERVAL, path, name))

    async def wait_pending(self, timeout: float | None = None) -> None:
        """Wait for the copies already scheduled (bounded by *timeout*)."""
        pending = [task for task in self._tasks if not task.done()]
        if not pending:
            return
        _done, still = await asyncio.wait(pending, timeout=timeout)
        for task in still:
            task.cancel()

    # ── internals ──

    def _automatic_allowed(self) -> bool:
        """Whether automatic copies may run right now (``[backup] enabled`` and a safe folder)."""
        if not load_backup_settings().enabled:
            return False
        problem = backup.backup_location_problem()
        if problem is not None:
            if not self._location_warned:
                self._location_warned = True
                logger.warning("%s", problem)
            return False
        return True

    def _spawn(self, coro: Coroutine[Any, Any, Any]) -> asyncio.Task[Any] | None:
        """Create a background task keeping a reference to it, or drop it without a loop."""
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            coro.close()
            return None
        task = loop.create_task(coro)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)
        return task

    def _schedule_automatic(self, reason: str, session_path: Path, session_name: str) -> None:
        if not self._automatic_allowed():
            return
        path = Path(session_path)
        # Marked before the task runs: between scheduling and the thread
        # starting, a rename of the folder must already wait for this copy.
        begin_session_copy(path)
        task = self._spawn(self._copy(reason, path, session_name, registered=True))
        if task is None:
            end_session_copy(path)

    def _schedule_config_copy(self) -> None:
        """Schedule the ``config.toml`` hash check (background, never raises)."""
        if not self._automatic_allowed():
            return
        self._spawn(self._copy_config(force=False))

    async def _copy(
        self,
        reason: str,
        session_path: Path,
        session_name: str,
        *,
        registered: bool = False,
    ) -> None:
        try:
            await asyncio.to_thread(
                backup.backup_session,
                session_path,
                reason,
                session_name=session_name,
            )
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # a failed automatic copy never breaks the process
            logger.warning(
                "Automatic backup of session '%s' (%s) failed: %s",
                session_name,
                reason,
                exc,
            )
        finally:
            if registered:
                end_session_copy(session_path)

    async def _copy_config(self, *, force: bool) -> None:
        try:
            await asyncio.to_thread(backup.copy_config_if_changed, force=force)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.warning("Automatic backup of the configuration failed: %s", exc)

    async def _loop(self) -> None:
        while True:
            await asyncio.sleep(self._tick_seconds)
            try:
                await self.tick()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.warning("Automatic backup tick failed: %s", exc)
