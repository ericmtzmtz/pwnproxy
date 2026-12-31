import asyncio
import json
import logging
import uuid
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import delete as sa_delete
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from pwnproxy.shared.contracts.job import (
    _LEGAL_TRANSITIONS,
    TERMINAL_STATES,
    JobState,
)
from pwnproxy.shared.task_model import TaskRecord, init_task_db

logger = logging.getLogger(__name__)

STALE_TIMEOUT = timedelta(minutes=5)

#: Seconds :meth:`TaskStore.cancel_all` waits for cancelled runners to
#: finish their cleanup before giving up and marking their records. Long
#: enough for a well-behaved job's ``finally`` block; bounded so a runner
#: that ignores cancellation cannot hang a session close forever.
CANCEL_ALL_WAIT_S = 5.0

# TaskRecord.status → canonical JobState. "pending" is the ORM default and an
# alias of CREATED (the task has not started). "queued" is what create() writes.
_TASK_TO_JOBSTATE = {
    "pending": JobState.CREATED,
    "queued": JobState.CREATED,
    "running": JobState.RUNNING,
    "completed": JobState.COMPLETED,
    "failed": JobState.FAILED,
    "cancelled": JobState.CANCELLED,
}


def _canonical_task_state(status: str) -> JobState:
    return _TASK_TO_JOBSTATE.get((status or "pending").lower(), JobState.CREATED)


def _task_transition_legal(current: str, new: str) -> bool:
    """True when a TaskStore status change maps to a legal JobState move.

    The machine is the single source of truth; the task's string statuses are
    its legacy projection. STARTING/STOPPING are implicit bridges that never
    appear as persisted task statuses, so e.g. ``queued → running`` resolves
    CREATED → (STARTING) → RUNNING and ``running → cancelled`` resolves
    RUNNING → (STOPPING) → CANCELLED. Terminal statuses accept no outgoing
    transitions.
    """
    cur = _canonical_task_state(current)
    new_s = _canonical_task_state(new)
    if cur == new_s:
        return True  # no-op / idempotent progress update
    if new_s in _LEGAL_TRANSITIONS[cur]:
        return True
    # Implicit bridge: CREATED may reach RUNNING/FAILED through STARTING.
    if cur == JobState.CREATED and new_s in (JobState.RUNNING, JobState.FAILED):
        return True
    # Implicit bridge: RUNNING may reach CANCELLED through STOPPING.
    return bool(cur == JobState.RUNNING and new_s == JobState.CANCELLED)


def _task_is_terminal(status: str) -> bool:
    return _canonical_task_state(status) in TERMINAL_STATES


class TaskStore:
    def __init__(self, engine: AsyncEngine):
        self._engine = engine
        self._session_factory: async_sessionmaker[AsyncSession] | None = None
        self._running_tasks: dict[str, asyncio.Task] = {}
        # Live progress detail of the tasks RUNNING in this process (phase and
        # counters; see :meth:`set_progress_detail`). It is never persisted:
        # the API reads it from here, and every terminal transition or removal
        # of the task drops its entry, so the dict only ever holds tasks alive
        # in this process and cannot grow.
        self._progress_detail: dict[str, dict[str, Any]] = {}

    async def init(self) -> None:
        was_uninitialized = self._session_factory is None
        await init_task_db(self._engine)
        self._session_factory = async_sessionmaker(self._engine, expire_on_commit=False)
        if was_uninitialized:
            await self._sweep_orphans()

    async def _sweep_orphans(self) -> None:
        """Fail records left non-terminal by a crash or a session close.

        A fresh store has no live asyncio tasks, so every ``queued``/
        ``running`` row in the database is an orphan of a previous process
        (or a session that closed mid-run). The stale timeout would only
        catch them five minutes later, and the duplicate-run guard would
        block new runs until then; the restart sweep is immediate.
        """
        async with self._session_factory() as s:
            stmt = select(TaskRecord).where(TaskRecord.status.in_(("queued", "running")))
            rows = (await s.execute(stmt)).scalars().all()
            for record in rows:
                record.status = "failed"
                record.completed_at = datetime.now(UTC).isoformat()
                record.error = "Interrupted — server restarted or session closed"
            if rows:
                await s.commit()
                logger.info("TaskStore: swept %d orphaned task(s) as failed", len(rows))
        # A fresh store has no live task of this process: nothing to keep.
        self._progress_detail.clear()

    async def cancel_all(self) -> None:
        """Cancel every live task of this store and mark their records.

        Called before a session's engines are disposed (session switch or
        shutdown): in-flight coroutines get cancelled and their persisted
        records move to a terminal state, so nothing is left ``running``
        against a database that is about to go away.

        After cancelling, waits up to :data:`CANCEL_ALL_WAIT_S` seconds for
        the runners to actually finish (their ``finally`` cleanup may still
        write to the records/engine about to be disposed) -- bounded, so a
        runner that ignores cancellation cannot hang the close. The calling
        task itself is never waited on (and never cancelled here): a job
        that calls ``cancel_all`` from inside its own tracked coroutine
        must not deadlock or cancel itself mid-sweep. One runner raising
        during cleanup neither propagates nor stops the others.
        """
        current = asyncio.current_task()
        runners = list(self._running_tasks.items())
        self._running_tasks.clear()
        pending: list[asyncio.Task[Any]] = []
        for _task_id, runner in runners:
            if runner is current:
                continue
            if not runner.done():
                runner.cancel()
            pending.append(runner)
        if pending:
            done, _still = await asyncio.wait(pending, timeout=CANCEL_ALL_WAIT_S)
            for task in done:
                if task.cancelled():
                    continue
                exc = task.exception()
                if exc is not None:
                    logger.warning(
                        "TaskStore: cancelled task raised during cleanup: %r", exc
                    )
        if self._session_factory is None or not runners:
            # No runner of this store is alive any more: no detail can be live.
            self._progress_detail.clear()
            return
        async with self._session_factory() as s:
            for task_id, _runner in runners:
                record = await s.get(TaskRecord, task_id)
                if record is None or _task_is_terminal(record.status):
                    continue
                record.status = "cancelled"
                record.completed_at = datetime.now(UTC).isoformat()
            await s.commit()
        # Every runner of this store is gone now: nothing can be "live".
        self._progress_detail.clear()

    async def dispose(self) -> None:
        """Cancel live tasks and release the engine (session switch/shutdown).

        The engine stays usable after ``dispose()`` (SQLAlchemy reopens
        connections on demand), but the pool is closed so no connection
        outlives the session that owned it.
        """
        await self.cancel_all()
        await self._engine.dispose()

    async def _session(self):
        if self._session_factory is None:
            await self.init()
        async with self._session_factory() as s:
            yield s

    async def create(
        self,
        task_type: str,
        config: dict[str, Any],
        session_name: str = "",
    ) -> str:
        task_id = uuid.uuid4().hex[:8]
        record = TaskRecord(
            id=task_id,
            session=session_name,
            type=task_type,
            config=json.dumps(config),
            status="queued",  # CREATED-equivalent; first update("running") is the legal move to RUNNING
            created_at=datetime.now(UTC).isoformat(),
        )
        async with self._session_factory() as s:
            s.add(record)
            await s.commit()
        return task_id

    async def update(
        self,
        task_id: str,
        status: str | None = None,
        progress: int | None = None,
        total: int | None = None,
        result: dict[str, Any] | None = None,
        error: str | None = None,
    ) -> None:
        async with self._session_factory() as s:
            record = await s.get(TaskRecord, task_id)
            if record is None:
                return
            if status is not None:
                new_status = status.lower()
                if not _task_transition_legal(record.status, new_status):
                    # Fail-safe: never silently rewrite history; keep prior state.
                    logger.warning(
                        "TaskStore: illegal status transition %s -> %s for task %s (ignored; keeping %s)",
                        record.status, new_status, task_id, record.status,
                    )
                    return
                record.status = new_status
                if _task_is_terminal(new_status):
                    record.completed_at = datetime.now(UTC).isoformat()
                    self._progress_detail.pop(task_id, None)
            if progress is not None:
                record.progress = progress
            if total is not None:
                record.total = total
            if result is not None:
                record.result = json.dumps(result)
            if error is not None:
                record.error = error
            await s.commit()

    def set_progress_detail(
        self,
        task_id: str,
        phase: str,
        current: int | None = None,
        total: int | None = None,
        cached: int | None = None,
    ) -> None:
        """Record the LIVE progress detail of a running task (in memory only).

        ``phase`` is one of the cartographer's phase names (``catalog``,
        ``manifest``, ``static_assets``, ``slicing``, ``extension``,
        ``routes``, ``semantic``, ``saving``, ``node_labels``); the counters
        are whatever that phase can really count (``None`` when it counts
        nothing). No URL, host or file name ever goes in here: the detail is
        handed to every client polling the task.

        The detail lives in this store's memory — no column, no migration — so
        it is ``None`` for a task owned by another process, and it is dropped
        on every terminal transition or removal of the task (see
        :meth:`_live_detail_for`). The caller throttles the WRITE side; this
        method is cheap enough to call on every bundle.
        """
        self._progress_detail[task_id] = {
            "phase": phase,
            "current": current,
            "total": total,
            "cached": cached,
        }

    def progress_detail(self, task_id: str) -> dict[str, Any] | None:
        """The live progress detail of ``task_id``, or ``None`` when absent.

        Only a task still running in this process has a detail: terminal
        transitions and :meth:`delete` drop it, so a completed, failed or
        cancelled row — and every row of another process — answers ``None``
        through :meth:`get` / :meth:`list` (see :meth:`_live_detail_for`).
        """
        detail = self._progress_detail.get(task_id)
        return dict(detail) if detail is not None else None

    def _live_detail_for(self, record: TaskRecord) -> dict[str, Any] | None:
        """The live detail of ``record``, ONLY while its status is not terminal.

        The single gate every read goes through: a terminal task (completed,
        failed, cancelled — including a row marked ``failed`` as stale by
        :meth:`get`/:meth:`list`) never carries a live detail, and its leftover
        entry in the live map is dropped here as well.
        """
        if _task_is_terminal(record.status):
            self._progress_detail.pop(record.id, None)
            return None
        return self.progress_detail(record.id)

    async def get(self, task_id: str) -> dict[str, Any] | None:
        async with self._session_factory() as s:
            record = await s.get(TaskRecord, task_id)
            if record is None:
                return None
            if record.status in ("running", "queued") and not _task_is_terminal(record.status):
                created = datetime.fromisoformat(record.created_at) if record.created_at else datetime.now(UTC)
                if datetime.now(UTC) - created > STALE_TIMEOUT and record.id not in self._running_tasks:
                    record.status = "failed"
                    record.completed_at = datetime.now(UTC).isoformat()
                    record.error = "Stale — task timed out"
                    await s.commit()
                    self._progress_detail.pop(record.id, None)
            return self._record_to_dict(record, self._live_detail_for(record))

    async def list(
        self,
        task_type: str | None = None,
        limit: int = 50,
        session_name: str = "",
    ) -> list[dict[str, Any]]:
        """Tasks of this store, newest first.

        ``session_name`` is **informational only** and never filters: each
        session has its own ``tasks.db`` (the manager repoints the store on
        every switch), so every row here belongs to the session the store was
        created for — whatever name the row carries. Renaming a session leaves
        the old name in its rows, and a read that filtered by it would answer
        an empty list (the "renaming empties the history" bug).
        """
        stmt = select(TaskRecord).order_by(TaskRecord.created_at.desc()).limit(limit)
        if task_type:
            stmt = stmt.where(TaskRecord.type == task_type)
        async with self._session_factory() as s:
            result = await s.execute(stmt)
            rows = result.scalars().all()
            now = datetime.now(UTC)
            stale_tasks = []
            for r in rows:
                if r.status in ("running", "queued") and not _task_is_terminal(r.status):
                    created = datetime.fromisoformat(r.created_at) if r.created_at else now
                    if now - created > STALE_TIMEOUT and r.id not in self._running_tasks:
                        r.status = "failed"
                        r.completed_at = now.isoformat()
                        r.error = "Stale — task timed out"
                        stale_tasks.append(r)
            if stale_tasks:
                await s.commit()
                for stale in stale_tasks:
                    self._progress_detail.pop(stale.id, None)
            return [
                self._record_to_dict(r, self._live_detail_for(r)) for r in rows
            ]

    async def count(self, task_type: str | None = None, session_name: str = "") -> int:
        """Number of tasks of this store (``session_name``: informational, never filters).

        Same rule as :meth:`list`: one database per session, so the stored
        session name of a row is history, not a filter.
        """
        stmt = select(func.count()).select_from(TaskRecord)
        if task_type:
            stmt = stmt.where(TaskRecord.type == task_type)
        async with self._session_factory() as s:
            result = await s.execute(stmt)
            return result.scalar() or 0

    async def has_running_tasks(self) -> bool:
        """Whether any task is unfinished (queued, pending or running).

        The busy gate of renaming/deleting the ACTIVE session: those close the
        engines, which cancels in-flight work, so they refuse while a task has
        not reached a terminal state. A row counts while its status is
        ``queued``/``pending``/``running`` even without a runner in this
        process (the work may live in another worker), and a tracked runner
        that has not finished counts even if its row was left mid-flight.
        """
        if self._session_factory is None:
            # Never initialised (the manager always inits before use): with no
            # database there is no task, and the busy gate opens.
            return False
        unfinished = {"queued", "pending", "running"}
        async with self._session_factory() as s:
            rows = (await s.execute(select(TaskRecord.status))).scalars().all()
        return any(status in unfinished for status in rows) or any(
            not runner.done() for runner in self._running_tasks.values()
        )

    async def cancel(self, task_id: str) -> bool:
        async with self._session_factory() as s:
            record = await s.get(TaskRecord, task_id)
            if record is None:
                return False
            if not _task_transition_legal(record.status, "cancelled"):
                # A terminal task cannot be cancelled (completed/failed/cancelled
                # are immutable). Fail-safe: keep the terminal state.
                logger.warning(
                    "TaskStore: cancel ignored for task %s in terminal state %s",
                    task_id, record.status,
                )
                return True
            record.status = "cancelled"
            record.completed_at = datetime.now(UTC).isoformat()
            await s.commit()
        self._progress_detail.pop(task_id, None)
        runner = self._running_tasks.pop(task_id, None)
        if runner is not None and not runner.done():
            runner.cancel()
            done, _still = await asyncio.wait({runner}, timeout=CANCEL_ALL_WAIT_S)
            for task in done:
                if task.cancelled():
                    continue
                exc = task.exception()
                if exc is not None:
                    logger.warning(
                        "TaskStore: cancelled task raised during cleanup: %r", exc
                    )
        return True

    async def delete(self, task_id: str) -> bool:
        if self._session_factory is None:
            await self.init()
        logger.info("DELETE task %s from %s", task_id, self._engine.url)
        # The row is about to go (or is already gone): its live detail goes
        # with it, whether or not a row was actually deleted.
        self._progress_detail.pop(task_id, None)
        async with self._session_factory() as s:
            stmt = sa_delete(TaskRecord).where(TaskRecord.id == task_id)
            result = await s.execute(stmt)
            await s.commit()
            deleted = result.rowcount > 0
            logger.info("DELETE task %s deleted=%s rowcount=%d", task_id, deleted, result.rowcount)
        self._progress_detail.pop(task_id, None)
        runner = self._running_tasks.pop(task_id, None)
        if runner and not runner.done():
            runner.cancel()
        return deleted

    def track(self, task_id: str, coro) -> None:
        self._running_tasks[task_id] = asyncio.create_task(coro)

    async def cancel_tracked(
        self, task_ids: Iterable[str], *, timeout: float = CANCEL_ALL_WAIT_S
    ) -> int:
        """Cancel and wait (bounded) for some tracked runners by task id.

        Unlike :meth:`cancel`, this touches no database record -- it is for
        the process-lifetime loops the API owns (the pwnagent worker, its
        notification loop and the schedule clock) at app shutdown: once
        their stop event is set, they must actually END before the engines
        and seams close under them, or the event loop is left with orphan
        pending tasks. Returns the number of runners that were live and
        cancelled. A runner that ignores cancellation cannot hang the close:
        the wait is bounded by *timeout* like :meth:`cancel_all`.
        """
        live: list[asyncio.Task[Any]] = []
        for task_id in task_ids:
            runner = self._running_tasks.pop(task_id, None)
            if runner is not None and not runner.done():
                runner.cancel()
                live.append(runner)
        if live:
            done, _still = await asyncio.wait(live, timeout=timeout)
            for task in done:
                if task.cancelled():
                    continue
                exc = task.exception()
                if exc is not None:
                    logger.warning(
                        "TaskStore: cancelled tracked task raised during cleanup: %r", exc
                    )
        return len(live)

    @staticmethod
    def _record_to_dict(
        r: TaskRecord, progress_detail: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        return {
            "id": r.id,
            "type": r.type,
            "status": r.status,
            "progress": r.progress,
            "total": r.total,
            "progress_detail": progress_detail,
            "config": json.loads(r.config) if isinstance(r.config, str) else (r.config or {}),
            "result": json.loads(r.result) if r.result and isinstance(r.result, str) else r.result,
            "error": r.error,
            "created_at": r.created_at,
            "completed_at": r.completed_at,
        }
