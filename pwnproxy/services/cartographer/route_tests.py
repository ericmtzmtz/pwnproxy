"""Route-test persistence for the cartographer's "tested" signal.

One row per ``(host, method, path_template, operation_key, tool)`` in the
session's ``cartographer.db``: which routes got an answered probe, how many
times, with which status, and when. The rows answer "what have I not tested
yet?" next to the map of known routes; the pairing itself lives one step
later (reading side), never here.

What gets accumulated is the ROUTE, not each request: the query string, the
headers and the body never reach the database — the body is read only to
derive the GraphQL/RPC operation key (without it, probing ONE GraphQL
operation would mark every operation of ``/graphql``).

The write model keeps a send fast and a crash short:

- annotations accumulate in memory per key, and the first pending one
  schedules a write :data:`FLUSH_DELAY_SECONDS` later — a hard shutdown
  loses at most that window;
- the session layer flushes the pending annotations into the session's
  database right before its cartographer engine closes (session switch,
  rename, delete): what still cannot be written after a brief bounded
  retry is dropped with a warning — losing a few annotations is
  acceptable, handing them to the NEXT session is not — and the process
  entry point flushes once more at shutdown;
- a write that fails (a locked database, for instance) keeps what it
  accumulated and retries on the next write, while the session is open;
- caps bound both sides: at most :data:`MAX_PENDING_KEYS` distinct keys
  between two writes and :data:`MAX_SESSION_ROWS` rows per session database
  (an already-recorded row keeps summing at the cap; new ones are refused
  and ``tested_truncated`` says so in ``cartographer_meta``).

``tested_since`` is written ONCE, when the tables are created: it is the
honest "route testing is recorded from this moment on" mark, and reopening
a session must never move it. ``tested_version`` goes up with every write
(it is what read-side caches key on; writing tests never touches the
map view's own generation).
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import threading
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import Integer, String, Text, select
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlalchemy.sql import text

# ``_normalized_authority`` is the traffic module's host[:port] normalization
# (default port dropped, malformed authority -> ""); the route-test rows must
# carry the SAME host shape as the traffic rows they will be paired with.
from pwnproxy.services.cartographer.traffic_diff import (
    _normalized_authority,
    extract_operation_key,
    normalize_path_template,
)
from pwnproxy.shared.tested_routes import set_sink

logger = logging.getLogger(__name__)

#: Delay between the first pending annotation and its write. Short on
#: purpose: a hard shutdown should lose at most this much recording.
FLUSH_DELAY_SECONDS = 2.0

#: A session-close flush retries this many times before dropping what it
#: cannot write (the annotations belong to the closing session; keeping
#: them would attribute them to the next one).
SESSION_CLOSE_FLUSH_ATTEMPTS = 3

#: Pause between session-close flush attempts.
SESSION_CLOSE_FLUSH_RETRY_DELAY_S = 0.1

#: Distinct route keys held in memory between two writes.
MAX_PENDING_KEYS = 10_000

#: Route rows kept per session database. A row already recorded keeps
#: summing at the cap; a NEW route beyond it is refused and the database
#: carries ``tested_truncated`` so readers know the record is incomplete.
MAX_SESSION_ROWS = 20_000

#: ``cartographer_meta`` keys.
META_TESTED_SINCE = "tested_since"
META_TESTED_TRUNCATED = "tested_truncated"
META_TESTED_VERSION = "tested_version"

#: The unique row key: ``(host, method, path_template, operation_key, tool)``.
RouteTestKey = tuple[str, str, str, str, str]


def _utc_now_iso() -> str:
    """The current UTC time as an ISO string (the cartographer's format)."""
    return datetime.now(UTC).isoformat()


class RouteTestsBase(DeclarativeBase):
    """Dedicated metadata: these tables never leak into another database."""


class RouteTestORM(RouteTestsBase):
    """One row per route the session has probed, per tool."""

    __tablename__ = "cartographer_route_tests"

    host: Mapped[str] = mapped_column(String(255), primary_key=True)
    method: Mapped[str] = mapped_column(String(16), primary_key=True)
    path_template: Mapped[str] = mapped_column(Text, primary_key=True)
    operation_key: Mapped[str] = mapped_column(String(255), primary_key=True, default="")
    tool: Mapped[str] = mapped_column(String(16), primary_key=True)
    #: Answered sends counted for this row (Intruder: attacks, not payloads).
    request_count: Mapped[int] = mapped_column(Integer, default=0)
    #: Status of the most recent answered send.
    last_status: Mapped[int] = mapped_column(Integer, default=0)
    first_at: Mapped[str] = mapped_column(String(40), default="")
    last_at: Mapped[str] = mapped_column(String(40), default="")


class RouteTestMetaORM(RouteTestsBase):
    """Session-level metadata (``tested_since``/``tested_truncated``/
    ``tested_version``), key-value so new marks need no migration."""

    __tablename__ = "cartographer_meta"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[str] = mapped_column(Text, default="")


async def create_route_test_tables(engine: AsyncEngine) -> None:
    """Create the route-test tables (idempotent) and seed the meta keys.

    ``tested_since`` is set ONCE — when the tables are first created — so a
    session reopened later keeps the honest mark of when its route testing
    started being recorded; an existing value is never moved. Old session
    databases without these tables get them added here.
    """
    async with engine.begin() as conn:
        await conn.run_sync(
            lambda sync_conn: RouteTestsBase.metadata.create_all(sync_conn, checkfirst=True)
        )
        for key, value in (
            (META_TESTED_SINCE, _utc_now_iso()),
            (META_TESTED_TRUNCATED, "0"),
            (META_TESTED_VERSION, "0"),
        ):
            await conn.execute(
                text(
                    "INSERT OR IGNORE INTO cartographer_meta (key, value) "
                    "VALUES (:key, :value)"
                ),
                {"key": key, "value": value},
            )


def _body_as_json(body: Any | None) -> Any | None:
    """Parse *body* (``str``/``bytes``) for the operation key, ``None`` otherwise.

    The body is read here and nowhere else: only the derived operation key
    leaves this function, never the body itself.
    """
    if body is None:
        return None
    if isinstance(body, bytes):
        body = body.decode("utf-8", "replace")
    if not isinstance(body, str) or not body:
        return None
    try:
        return json.loads(body)
    except (ValueError, TypeError):
        return None


def _route_key(
    tool: str, method: str, url: str, body: Any | None
) -> RouteTestKey | None:
    """The row key one annotation points at, or ``None`` when it has no route.

    The URL must be splittable into a host and a path: a URL that cannot be
    split names no route, so nothing is recorded for it.
    """
    if not url:
        return None
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    host = _normalized_authority(url)
    if not host:
        return None
    path = parts.path or "/"
    return (
        host,
        method.upper(),
        normalize_path_template(path),
        extract_operation_key(path, _body_as_json(body), method=method),
        tool,
    )


@dataclass
class _PendingRouteTest:
    """One route's accumulated annotations between two writes."""

    request_count: int = 0
    last_status: int = 0
    first_at: str = ""
    last_at: str = ""


_UPSERT_SQL = text(
    """
    INSERT INTO cartographer_route_tests
        (host, method, path_template, operation_key, tool,
         request_count, last_status, first_at, last_at)
    VALUES
        (:host, :method, :path_template, :operation_key, :tool,
         :request_count, :last_status, :first_at, :last_at)
    ON CONFLICT(host, method, path_template, operation_key, tool) DO UPDATE SET
        request_count = request_count + excluded.request_count,
        last_status = excluded.last_status,
        last_at = excluded.last_at
    """
)


class RouteTestRecorder:
    """Accumulates answered probes in memory and writes them to the session db.

    The sink behind :func:`pwnproxy.shared.tested_routes.record_tested`.
    :meth:`record` is synchronous and safe from a thread without an event
    loop (the data accumulates under :attr:`_dict_lock`; the next write —
    scheduled from a loop context, or a session-change/shutdown flush —
    picks it up). :meth:`flush` never raises: a database that cannot be
    written keeps its annotations and retries. :meth:`flush_for_session_close`
    is the variant for a session whose engine is closing: bounded retries,
    then drop with a warning (misattributing to the next session is worse).

    Args:
        engine_provider: answers the session's cartographer engine right
            now (the session manager's), or ``None`` when there is none.
            Read on every write, so the recorder follows session switches
            instead of pinning one engine.
    """

    def __init__(self, engine_provider: Callable[[], AsyncEngine | None]) -> None:
        self._engine_provider = engine_provider
        self._pending: dict[RouteTestKey, _PendingRouteTest] = {}
        self._timer: asyncio.TimerHandle | None = None
        self._lock = asyncio.Lock()
        #: Guards ``_pending`` against ``record`` calls from worker threads
        #: (no event loop there). Held only for the dictionary operations —
        #: never across an ``await``.
        self._dict_lock = threading.Lock()
        #: Reference to the timer-scheduled flush task: the event loop keeps
        #: only weak references, so an unreferenced task can be collected
        #: mid-write. Cleared by the done callback.
        self._flush_task: asyncio.Task | None = None
        self._truncated = False

    @property
    def pending_count(self) -> int:
        """Distinct route keys accumulated and not written yet."""
        return len(self._pending)

    # -- recording ----------------------------------------------------------

    def record(
        self, tool: str, method: str, url: str, status: int, body: Any | None = None
    ) -> None:
        """Accumulate one answered probe. Never raises.

        ``request_count`` counts sends that got a response (for the
        Intruder the caller records one attack, not one payload per send);
        ``last_status`` is the most recent one.
        """
        key = _route_key(tool, method, url, body)
        if key is None:
            return
        now = _utc_now_iso()
        with self._dict_lock:
            entry = self._pending.get(key)
            if entry is None:
                if len(self._pending) >= MAX_PENDING_KEYS:
                    # The in-memory window is full: the new route would not
                    # reach a row, and the database is told so rather than the
                    # annotation disappearing quietly.
                    self._truncated = True
                    return
                self._pending[key] = _PendingRouteTest(
                    request_count=1, last_status=status, first_at=now, last_at=now
                )
            else:
                entry.request_count += 1
                entry.last_status = status
                entry.last_at = now
        self._schedule_flush()

    # -- scheduling ---------------------------------------------------------

    def _schedule_flush(self) -> None:
        """Ask the running loop for a write after :data:`FLUSH_DELAY_SECONDS`.

        A no-op when a write is already scheduled or when there is no loop
        to schedule on (a thread without one): the data stays pending and
        the next write picks it up.
        """
        if self._timer is not None:
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        self._timer = loop.call_later(FLUSH_DELAY_SECONDS, self._timer_fired)

    def _timer_fired(self) -> None:
        """The delay elapsed: run the write on the loop that scheduled it."""
        self._timer = None
        with contextlib.suppress(RuntimeError):
            # Loop closing: the next flush (session change/stop) writes it.
            task = asyncio.get_running_loop().create_task(self.flush())
            self._flush_task = task
            task.add_done_callback(self._flush_task_done)

    def _flush_task_done(self, task: asyncio.Task) -> None:
        """Drop the task reference once the flush finished (however it did)."""
        if self._flush_task is task:
            self._flush_task = None

    def _cancel_timer(self) -> None:
        if self._timer is not None:
            self._timer.cancel()
            self._timer = None

    # -- writing ------------------------------------------------------------

    async def flush(self) -> None:
        """Write every pending annotation to the session's database.

        Never raises (cancellation excepted, see below): a database that
        cannot be written now keeps its annotations and retries on the next
        write. Annotations arriving during a write stay pending and get
        their own write scheduled.
        """
        try:
            await self._flush_once()
        except asyncio.CancelledError:
            raise  # the caller asked for it; the annotations are already back
        except Exception:  # defensive: a flush must never break its caller
            logger.debug("route-test flush failed", exc_info=True)

    async def flush_for_session_close(self) -> None:
        """Flush for a session whose cartographer engine is about to close.

        The pending annotations belong to the CLOSING session: after a
        brief bounded retry they are DROPPED with a warning rather than
        kept — keeping them would attribute them to whatever session opens
        next. Losing a few annotations is acceptable; misattributing them
        is not. The same goes for the incomplete-record mark born while
        those annotations were pending: it dies with them (the closing
        database refused every write, and the next session must not be
        stamped for data it never lost). Never raises.
        """
        try:
            for attempt in range(SESSION_CLOSE_FLUSH_ATTEMPTS):
                if await self._flush_once():
                    return
                if attempt + 1 < SESSION_CLOSE_FLUSH_ATTEMPTS:
                    await asyncio.sleep(SESSION_CLOSE_FLUSH_RETRY_DELAY_S)
            with self._dict_lock:
                lost = len(self._pending)
                self._pending.clear()
                # The incomplete-record mark belongs to the CLOSING session:
                # its data was just dropped and the database that would carry
                # the mark refused every write, so the mark dies with them.
                # Keeping it would stamp ``tested_truncated`` on whatever
                # session opens next — a complete record told it is not.
                self._truncated = False
            if lost:
                logger.warning(
                    "dropped %d route-test annotation(s) that could not be "
                    "written to the closing session's database",
                    lost,
                )
        except asyncio.CancelledError:
            raise
        except Exception:  # defensive: a session change must never break
            logger.debug("route-test session-close flush failed", exc_info=True)

    async def _flush_once(self) -> bool:
        """One write attempt.

        Returns ``True`` when there is nothing pending, when there is no
        engine to write to (the annotations wait for the next write), or
        when the write committed; ``False`` when a pending write failed —
        the annotations are restored and a retry is scheduled. A cancelled
        flush restores what it took out and re-raises: cancellation must
        not lose the pending annotations.
        """
        async with self._lock:
            self._cancel_timer()
            with self._dict_lock:
                if not self._pending:
                    return True
                pending = self._pending
                self._pending = {}
            engine = self._engine_provider()
            if engine is None:
                # No session database right now: merge the annotations back,
                # nothing was consumed.
                self._restore(pending)
                return True
            try:
                await self._write(engine, pending)
            except asyncio.CancelledError:
                self._restore(pending)
                raise
            except Exception:
                self._restore(pending)
                logger.warning(
                    "route-test write failed; keeping %d annotation(s)",
                    len(pending),
                    exc_info=True,
                )
                self._schedule_flush()
                return False
            if self._pending:
                self._schedule_flush()
            return True

    def _restore(self, pending: dict[RouteTestKey, _PendingRouteTest]) -> None:
        """Merge annotations back after a failed (or cancelled) write.

        The merge keeps the truth of both sides: summed counts, the OLDEST
        ``first_at``, and the NEWEST ``last_at`` — with ITS status (an
        annotation that arrived during the failed write is more recent than
        the one being restored). A key that no longer fits the pending cap
        is dropped, but the database is told the record is incomplete
        (:attr:`_truncated`) — never silently skipped.
        """
        with self._dict_lock:
            for key, entry in pending.items():
                current = self._pending.get(key)
                if current is None:
                    if len(self._pending) >= MAX_PENDING_KEYS:
                        self._truncated = True
                        continue
                    self._pending[key] = entry
                else:
                    current.request_count += entry.request_count
                    if entry.first_at < current.first_at:
                        current.first_at = entry.first_at
                    if entry.last_at >= current.last_at:
                        current.last_at = entry.last_at
                        current.last_status = entry.last_status

    async def _write(
        self, engine: AsyncEngine, pending: dict[RouteTestKey, _PendingRouteTest]
    ) -> None:
        """One transaction: sum the pending rows, apply the caps, bump version."""
        async with engine.begin() as conn:
            result = await conn.execute(
                select(
                    RouteTestORM.host,
                    RouteTestORM.method,
                    RouteTestORM.path_template,
                    RouteTestORM.operation_key,
                    RouteTestORM.tool,
                )
            )
            existing = {tuple(row) for row in result}
            room = MAX_SESSION_ROWS - len(existing)
            truncated = self._truncated
            for key, entry in pending.items():
                if key not in existing and room <= 0:
                    # Session cap reached: recorded rows keep summing (the
                    # upsert branch below), new routes stop entering.
                    truncated = True
                    continue
                room -= 1 if key not in existing else 0
                await conn.execute(
                    _UPSERT_SQL,
                    {
                        "host": key[0],
                        "method": key[1],
                        "path_template": key[2],
                        "operation_key": key[3],
                        "tool": key[4],
                        "request_count": entry.request_count,
                        "last_status": entry.last_status,
                        "first_at": entry.first_at,
                        "last_at": entry.last_at,
                    },
                )
            if truncated:
                await conn.execute(
                    text(
                        "UPDATE cartographer_meta SET value = '1' "
                        "WHERE key = :key"
                    ),
                    {"key": META_TESTED_TRUNCATED},
                )
            await _bump_version(conn)
        # The transaction committed: only NOW is the truncation mark
        # cleared — a failed transaction must not consume it.
        self._truncated = False

    # -- lifecycle ----------------------------------------------------------

    def shutdown(self) -> None:
        """Unwire from the event loop and drop everything not written."""
        self._cancel_timer()
        with self._dict_lock:
            self._pending.clear()
        self._truncated = False


async def _bump_version(conn: AsyncConnection) -> None:
    """Raise ``tested_version`` by one (read-side caches key on it)."""
    result = await conn.execute(
        text("SELECT value FROM cartographer_meta WHERE key = :key"),
        {"key": META_TESTED_VERSION},
    )
    row = result.first()
    current = 0
    if row is not None and str(row[0]).lstrip("-").isdigit():
        current = int(str(row[0]))
    if row is None:
        await conn.execute(
            text("INSERT INTO cartographer_meta (key, value) VALUES (:key, :value)"),
            {"key": META_TESTED_VERSION, "value": str(current + 1)},
        )
    else:
        await conn.execute(
            text("UPDATE cartographer_meta SET value = :value WHERE key = :key"),
            {"key": META_TESTED_VERSION, "value": str(current + 1)},
        )


_recorder: RouteTestRecorder | None = None


def install_route_tests_sink(
    engine_provider: Callable[[], AsyncEngine | None],
) -> RouteTestRecorder:
    """Register *engine_provider* as THE route-test destination of this process.

    The process entry point (``pwnproxy start``) installs the sink at
    startup — one destination per process: the provider answers which
    session database exists right now, so the recorder follows session
    switches — and :func:`shutdown_route_tests` removes it at shutdown.
    Any previously installed recorder is unwired and dropped.
    """
    global _recorder
    if _recorder is not None:
        _recorder.shutdown()
    recorder = RouteTestRecorder(engine_provider)
    _recorder = recorder
    set_sink(recorder.record)
    return recorder


async def shutdown_route_tests() -> None:
    """Final flush and unwire; never raises.

    Called by the process entry point at shutdown, while the session
    engines are still open: no pending annotation outlives the process.
    """
    global _recorder
    recorder = _recorder
    _recorder = None
    set_sink(None)
    if recorder is not None:
        await recorder.flush()
        recorder.shutdown()


async def flush_route_tests() -> None:
    """Flush the registered recorder for a session that is about to close.

    The session layer calls this right before a session's cartographer
    engine closes (switch, rename, delete): the annotations land in THAT
    session's database; anything that still cannot be written after a
    brief bounded retry is dropped with a warning — losing annotations is
    acceptable, handing them to the next session is not. A no-op when no
    sink is installed. Never raises.
    """
    recorder = _recorder
    if recorder is not None:
        await recorder.flush_for_session_close()


async def flush_pending_route_tests() -> None:
    """Flush the registered recorder for a session that STAYS OPEN.

    Unlike :func:`flush_route_tests`, which serves a CLOSING session and
    drops whatever it cannot write (attributing it to the next session
    would be worse), this one KEEPS the pending annotations when the
    database refuses them: the session is still open and the next attempt
    writes them. No-op without a sink; never raises.
    """
    recorder = _recorder
    if recorder is not None:
        await recorder.flush()


__all__ = [
    "FLUSH_DELAY_SECONDS",
    "MAX_PENDING_KEYS",
    "MAX_SESSION_ROWS",
    "META_TESTED_SINCE",
    "META_TESTED_TRUNCATED",
    "META_TESTED_VERSION",
    "SESSION_CLOSE_FLUSH_ATTEMPTS",
    "SESSION_CLOSE_FLUSH_RETRY_DELAY_S",
    "RouteTestMetaORM",
    "RouteTestORM",
    "RouteTestRecorder",
    "RouteTestsBase",
    "create_route_test_tables",
    "flush_pending_route_tests",
    "flush_route_tests",
    "install_route_tests_sink",
    "shutdown_route_tests",
]
