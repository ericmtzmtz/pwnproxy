import asyncio
import collections
import dataclasses
import logging
import os
import sqlite3
import time

import mitmproxy.http
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from pwnproxy.shared.db import FlowRecord
from pwnproxy.shared.models import Flow

logger = logging.getLogger(__name__)

_AUTO_SCAN = os.environ.get("PWNPROXY_AUTO_SCAN", "true").lower() != "false"

# Retry/loss timing. Module-level so tests can monkeypatch them; every use
# reads the current global value.
_RETRY_MIN_DELAY = 0.1    # first wait when SQLite reports the slot busy
_RETRY_MAX_DELAY = 2.0    # exponential backoff cap between retries
_FLOW_LOST_AFTER = 60.0   # seconds since arrival before a flow is declared lost
# Flush bound at shutdown: ProxyProcess.stop() kills the worker process 5 s
# after asking it to terminate, so the flush must finish before that.
_SHUTDOWN_FLUSH_TIMEOUT = 4.0

# SQLite primary result codes that mean "the write slot is taken right now".
_BUSY_CODES = frozenset((sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED))


def _is_db_busy(exc: BaseException) -> bool:
    """Whether *exc* traces back to SQLite reporting a locked database.

    Recognised by the ``sqlite_errorcode`` of the original exception (primary
    code ``SQLITE_BUSY`` or ``SQLITE_LOCKED``), never by message text, because
    drivers and wrappers phrase the error differently.
    """
    seen: set[int] = set()
    stack: list[BaseException] = [exc]
    while stack:
        current = stack.pop()
        if id(current) in seen:
            continue
        seen.add(id(current))
        code = getattr(current, "sqlite_errorcode", None)
        if code is not None:
            # sqlite_errorcode carries the EXTENDED code (e.g. 517
            # SQLITE_BUSY_SNAPSHOT, 261, 773, 262); compare the primary byte.
            return (code & 0xFF) in _BUSY_CODES
        for attr in ("orig", "__cause__", "__context__"):
            nested = getattr(current, attr, None)
            if isinstance(nested, BaseException):
                stack.append(nested)
    return False


@dataclasses.dataclass
class _PendingFlow:
    """A flow waiting (or being stored) with its arrival timestamp."""

    flow: Flow
    arrived: float  # time.monotonic() at enqueue


class StorageAddon:
    """Mitmproxy addon that persists completed flows to SQLite asynchronously.

    When PWNPROXY_AUTO_SCAN=true (default), also publishes "done" events
    so scanners automatically process every captured flow.

    Persistence goes through a single writer task in arrival order: each flow
    is stored in its own transaction, and a busy database is retried with
    growing waits instead of dropping the request. A flow still queued
    ``_FLOW_LOST_AFTER`` seconds after arrival (and the older ones behind it)
    is declared lost with a single error log so memory stays bounded when the
    database never frees up.
    """

    def __init__(self, db_engine: AsyncEngine, hook_bus=None, flow_filter=None, session_name_fn=None):
        self.db_engine = db_engine
        
        self.hook_bus = hook_bus
        # Optional FlowFilter gates persistence + flow_stored/done emission.
        # When None (default), all flows are stored (legacy behavior).
        self._flow_filter = flow_filter
        self._session_name_fn = session_name_fn
        
        self._auto_scan = _AUTO_SCAN
        self.session_factory = async_sessionmaker(
            self.db_engine, class_=AsyncSession, expire_on_commit=False
        )
        # Single-writer queue state. The writer task starts with the first
        # flow: there may be no running loop when the addon is constructed.
        self._pending: collections.deque[_PendingFlow] = collections.deque()
        self._has_work = asyncio.Event()
        self._drained = asyncio.Event()
        self._outstanding = 0
        self._writer_task: asyncio.Task | None = None
        self._lost_total = 0

    def _in_scope(self, url: str) -> bool:
        if self._flow_filter is None:
            return True
        return self._flow_filter.allow(url)

    def _active_scan_allowed(self, url: str) -> bool:
        """Whether this stored flow may be handed to the active scanners.

        Only the ``done`` event is gated (see
        :meth:`pwnproxy.shared.flow_filter.FlowFilter.allow_active_scan`); the
        row and the ``flow_stored`` event are always emitted, so History and the
        live UI are unaffected by the scope being off.
        """
        if self._flow_filter is None:
            return True
        return self._flow_filter.allow_active_scan(url)

    def response(self, f: mitmproxy.http.HTTPFlow):
        if not self._in_scope(f.request.url):
            logger.debug("StorageAddon: out of scope, skipping %s", f.request.url)
            return
        try:
            pwn_flow = Flow.from_mitmproxy(f)
        except Exception as e:
            logger.error(f"StorageAddon.response() error: {e}", exc_info=True)
            return
        # Enqueue only: the writer task stores flows one by one, in arrival order.
        self._pending.append(_PendingFlow(flow=pwn_flow, arrived=time.monotonic()))
        self._outstanding += 1
        self._has_work.set()
        self._ensure_writer()

    async def wait_until_idle(self) -> None:
        """Wait until every enqueued flow has been stored, dropped or failed.

        Public on purpose: ``done()`` and the tests use it to join the writer.
        """
        while self._outstanding > 0:
            self._ensure_writer()
            # No await between clear() and wait(): no wake-up can be missed.
            self._drained.clear()
            await self._drained.wait()

    async def done(self):
        """mitmproxy close hook: flush whatever is left, with a hard bound.

        ProxyWorker.stop() cancels the master task, which can interrupt this;
        the flush is best effort and returns within ``_SHUTDOWN_FLUSH_TIMEOUT``.
        """
        try:
            await asyncio.wait_for(self.wait_until_idle(), timeout=_SHUTDOWN_FLUSH_TIMEOUT)
        except TimeoutError:
            logger.error(
                "Proxy shutting down with %d flow(s) still unsaved", self._outstanding
            )

    def _ensure_writer(self) -> None:
        """Start (or restart) the single writer task if work is waiting."""
        if self._pending and (self._writer_task is None or self._writer_task.done()):
            self._writer_task = asyncio.get_running_loop().create_task(self._write_pending())

    async def _write_pending(self) -> None:
        """The single writer: stores flows one by one, never dies on a flow."""
        while True:
            while not self._pending:
                self._has_work.clear()
                await self._has_work.wait()
            item = self._pending.popleft()
            try:
                await self._process(item)
            finally:
                self._outstanding -= 1
                if self._outstanding <= 0:
                    self._drained.set()

    async def _process(self, item: _PendingFlow) -> None:
        """Store one flow, retrying while the database is busy.

        Busy databases are retried with growing waits until the flow lands or
        it expires (_FLOW_LOST_AFTER); any other failure loses just this flow
        with an error log and the writer moves on. A publish failure after a
        successful store is logged too — the row is already committed — and
        never takes the writer down.
        """
        delay = _RETRY_MIN_DELAY
        warned = False
        streak_start: float | None = None
        while True:
            try:
                db_id = await self._store_once(item.flow)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                if not _is_db_busy(exc):
                    logger.error(f"Failed to store flow {item.flow.id}: {exc}", exc_info=True)
                    return
                now = time.monotonic()
                if streak_start is None:
                    # The busy streak starts here; it ends with any attempt that
                    # is not "busy" (which also leaves this loop). A backlog aged
                    # by traffic volume is not a locked database, so the loss
                    # clock counts from whichever is later: arrival or streak.
                    streak_start = now
                if now - max(item.arrived, streak_start) >= _FLOW_LOST_AFTER:
                    self._drop_expired(item, streak_start)
                    return
                if not warned:
                    # One warning per streak, not one per attempt.
                    logger.warning(
                        "Database busy, retrying flow %s in %.2fs", item.flow.id, delay
                    )
                    warned = True
                await asyncio.sleep(delay)
                delay = min(delay * 2, _RETRY_MAX_DELAY)
                continue
            try:
                self._emit(item.flow, db_id)
            except Exception as exc:
                # The row is committed; a broken publisher must not lose the
                # rest of the queue nor kill the writer task.
                logger.error(
                    "Stored flow %s (db id %s) but publishing failed: %s",
                    item.flow.url, db_id, exc, exc_info=True,
                )
            return

    def _drop_expired(self, trigger: _PendingFlow, streak_start: float) -> None:
        """Declare the triggering flow lost and sweep every older queued one.

        Same accounting as :meth:`_process`: each flow counts from whichever is
        later, its arrival or the start of the current busy streak. The queue
        is FIFO by arrival, so sweeping stops at the first still-fresh entry.
        One error log carries the discard count and the running total.
        """
        limit = _FLOW_LOST_AFTER
        now = time.monotonic()
        swept = 0
        while self._pending:
            head = self._pending[0]
            if now - max(head.arrived, streak_start) < limit:
                break
            self._pending.popleft()
            # Swept flows never reach the writer's finally block, so account
            # for them here or wait_until_idle() would hang forever.
            self._outstanding -= 1
            swept += 1
        dropped = swept + 1  # the triggering flow itself
        self._lost_total += dropped
        logger.error(
            "Dropped %d flow(s) after the database stayed busy for more than "
            "%.0f s (%d lost in total)",
            dropped, limit, self._lost_total,
        )

    async def _store_once(self, flow: Flow) -> int:
        """Persist one flow in its own transaction; returns the row id."""
        record = FlowRecord(
            method=flow.method,
            url=flow.url,
            request_headers=flow.request_headers,
            request_body=flow.request_body,
            request_body_truncated=flow.request_body_truncated,
            status_code=flow.status_code,
            response_headers=flow.response_headers,
            response_body=flow.response_body,
            response_body_truncated=flow.response_body_truncated,
            duration_ms=flow.duration_ms,
            error=flow.error,
            tls=flow.tls,
        )

        async with self.session_factory() as session:
            session.add(record)
            await session.commit()
        return record.id

    def _emit(self, flow: Flow, db_id) -> None:
        """Publish flow_stored (always) and done (auto-scan gate), as before."""
        if self.hook_bus:
            sid = None
            if self._session_name_fn:
                try:
                    sid = self._session_name_fn()
                except Exception:
                    sid = None
            flow_stored_payload: dict = {
                "id": db_id,
                "method": flow.method,
                "url": flow.url,
                "status_code": flow.status_code,
            }
            if sid:
                flow_stored_payload["session_id"] = sid
            self.hook_bus.publish("flow_stored", flow_stored_payload)
            if self._auto_scan and self._active_scan_allowed(flow.url):
                done_payload: dict = {
                    "id": str(db_id),
                    "method": flow.method,
                    "url": flow.url,
                    "request_headers": flow.request_headers,
                    "request_body": flow.request_body,
                    "status_code": flow.status_code,
                    "response_headers": flow.response_headers,
                    "response_body": flow.response_body,
                    "duration_ms": flow.duration_ms,
                    "tls": flow.tls,
                    "error": flow.error,
                }
                if sid:
                    done_payload["session_id"] = sid
                self.hook_bus.publish("done", done_payload)