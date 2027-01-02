"""The schedule clock: tick, claim, gate, execute (D9, ``tasks.md`` 6.1-6.3).

A schedule row (``hunt_schedules``, :mod:`pwnproxy.services.pwnagent.storage`)
says *when* and *what*: ``turn`` (enqueue a ``scheduled`` turn on the active
run), ``cartographer`` (start a cartographer run) or ``kick`` (open a run).

This module is the *when* made real:

**One tick.** :meth:`ScheduleClock.tick` reads the due schedules, claims each
one atomically (:meth:`PwnAgentScheduleService.claim_due`), and asks the
executor to do it. A claim that is lost (a second clock, a concurrent edit) is
simply skipped -- one run per due instant.

**The same gates as a person.** The executor is injected
(:data:`ScheduleExecutor`); production wires the three actions in
:mod:`pwnproxy.services.pwnagent.schedule_actions`
(:func:`~pwnproxy.services.pwnagent.schedule_actions.enqueue_scheduled_turn`,
:func:`~pwnproxy.services.pwnagent.schedule_actions.kick_scheduled_run`,
:func:`~pwnproxy.services.pwnagent.schedule_actions.start_scheduled_cartographer`),
which apply the same gates the REST routes apply, so a scheduled ``kick``
passes the scope gate and the active-run check exactly like ``POST /kick`` and
a scheduled ``turn`` rejects a braked, terminal or out-of-scope run exactly
like ``POST /turns``. The ``scheduled`` trigger counts as automatic: it never
resets the brake and never answers a question (the brake module does not list
it as a human signal, and the worker cancels a claimed automatic turn under an
engaged brake).

**A refusal is recorded, never retried in a loop.** When the executor cannot
act (no active run, a braked run, scope off, a run already active...) it
returns the reason; the clock stores it in ``last_result`` and moves on. The
next run is already scheduled in the future by the atomic claim, so there is
no retry until the next due instant.

**One session only.** The clock is built per active session and lives in
``TaskStore`` like the worker; a session switch cancels it (``TaskStore`` is
replaced and its tasks are cancelled), and the executor reads the live session
manager anyway, so a tick that lands during a switch cannot touch the old
session.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass

from pwnproxy.services.pwnagent.schedule_service import PwnAgentScheduleService
from pwnproxy.services.session.store import TaskStore

logger = logging.getLogger(__name__)

#: Cap on ``last_result`` (one short sentence, never a stack trace).
MAX_RESULT_CHARS = 300

#: Result string stored when the action itself raised unexpectedly.
UNEXPECTED_ERROR_RESULT = "failed: unexpected error while running"

#: Default idle poll interval of the clock, in seconds.
DEFAULT_SCHEDULE_POLL_S = 1.0


@dataclass(frozen=True)
class DueSchedule:
    """One claimed due run handed to the executor."""

    schedule_id: str
    action: str
    kind: str
    due_at: str


@dataclass(frozen=True)
class ExecutionResult:
    """What the executor reports back for one claimed run.

    Attributes:
        acted: Whether something was actually started/enqueued.
        detail: One short sentence stored in ``last_result`` (the reason when
            ``acted`` is false).
        task_id: The ``TaskStore`` task the action started, when the action
            starts one (the ``cartographer`` one does). ``None`` otherwise --
            callers that must wait for the task read it here, never out of
            ``detail``.
    """

    acted: bool
    detail: str
    task_id: str | None = None


#: The per-action executor: receives the claimed schedule, returns the result.
#: Production wires the three ``schedule_actions`` functions (same gates the
#: routes apply, no copies).
ScheduleExecutor = Callable[[DueSchedule], Awaitable[ExecutionResult]]


def _truncate(text: str) -> str:
    """One-line, bounded text for ``last_result``."""
    single = " ".join(text.split())
    return single[:MAX_RESULT_CHARS]


class ScheduleClock:
    """Polls ``hunt_schedules`` and runs whatever is due (D9).

    Args:
        service: The schedule service of the ACTIVE session's ``hunt.db``.
        executor: The per-action executor (see :data:`ScheduleExecutor`).
        task_store: Owns the background poll task, so a session switch or a
            shutdown cancels it (``cancel_all``).
        poll_interval_s: Idle poll interval, in seconds.
    """

    def __init__(
        self,
        *,
        service: PwnAgentScheduleService,
        executor: ScheduleExecutor,
        task_store: TaskStore,
        poll_interval_s: float = DEFAULT_SCHEDULE_POLL_S,
    ) -> None:
        self._service = service
        self._executor = executor
        self._task_store = task_store
        self._poll_interval_s = poll_interval_s
        self._stop = asyncio.Event()
        self._running = False

    # -- lifecycle -----------------------------------------------------------

    async def start(self) -> None:
        """Start the poll loop as a tracked background task (idempotent)."""
        if self._running:
            return
        self._stop = asyncio.Event()
        self._running = True
        self._task_store.track("pwnagent-schedule-clock", self._poll_loop())

    async def stop(self) -> None:
        """Stop polling (a tick already executing is not interrupted here)."""
        self._running = False
        self._stop.set()

    async def _idle_sleep(self) -> None:
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(self._stop.wait(), timeout=self._poll_interval_s)

    async def _poll_loop(self) -> None:
        while not self._stop.is_set():
            try:
                await self.tick()
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("pwnagent schedule clock tick failed")
            await self._idle_sleep()

    # -- the tick ------------------------------------------------------------

    async def tick(self) -> list[ExecutionResult]:
        """One tick: claim every due schedule and execute it once.

        Returns the results of the runs this tick actually claimed (empty
        when nothing is due and for claims another clock already won).
        """
        due = await self._service.due_now()
        results: list[ExecutionResult] = []
        # ``due_now`` is one SELECT over the rows: a schedule appears once per
        # tick. Cross-clock safety is the atomic claim below, not a dedupe.
        for item in due:
            schedule_id = str(item["id"])
            due_at = item.get("next_run_at")
            if not isinstance(due_at, str):
                continue
            claimed = await self._service.claim_due(schedule_id, due_at)
            if claimed is None:
                continue  # another clock won this due instant (or it moved)
            result = await self._execute(
                DueSchedule(
                    schedule_id=schedule_id,
                    action=str(claimed.get("action", "")),
                    kind=str(claimed.get("kind", "")),
                    due_at=due_at,
                )
            )
            results.append(result)
        return results

    async def _execute(self, due: DueSchedule) -> ExecutionResult:
        """Run the executor for one claimed schedule and record its result."""
        try:
            result = await self._executor(due)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception(
                "scheduled action %r for schedule %s raised", due.action, due.schedule_id
            )
            result = ExecutionResult(acted=False, detail=UNEXPECTED_ERROR_RESULT)
        text = _truncate(result.detail or ("ok" if result.acted else "not executed"))
        try:
            await self._service.record_result(due.schedule_id, text)
        except Exception:
            logger.warning(
                "could not record last_result for schedule %s", due.schedule_id, exc_info=True
            )
        return result


#: One entry point per action name, for a wiring that prefers a mapping to a
#: closure: ``{action: fn}`` is accepted by :func:`executor_from_actions`.
ActionMap = Mapping[str, Callable[[DueSchedule], Awaitable[ExecutionResult]]]


def executor_from_actions(actions: ActionMap) -> ScheduleExecutor:
    """Build the executor from a ``{action: handler}`` mapping.

    An unknown action returns a refusal result instead of raising: the row is
    already claimed (its next run moved on), so an unknown name is recorded
    in ``last_result`` and skipped, never a crash of the tick.
    """

    async def _run(due: DueSchedule) -> ExecutionResult:
        handler = actions.get(due.action)
        if handler is None:
            return ExecutionResult(acted=False, detail=f"unknown schedule action {due.action!r}")
        return await handler(due)

    return _run


__all__ = [
    "ActionMap",
    "DEFAULT_SCHEDULE_POLL_S",
    "DueSchedule",
    "ExecutionResult",
    "MAX_RESULT_CHARS",
    "ScheduleClock",
    "ScheduleExecutor",
    "UNEXPECTED_ERROR_RESULT",
    "executor_from_actions",
]
