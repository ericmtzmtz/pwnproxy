"""Make sure a run starts with a Cartographer map, before its first turn.

A ``kickoff`` turn used to reach the orchestrator with no map at all whenever
no person had pressed "Run cartographer", so the first decisions of a run were
taken blind unless a model happened to ask for one. This module closes that
gap in CODE: when a session has no ``completed`` Cartographer map yet, the
kickoff launches one pass and waits for it before the orchestrator's first
turn.

The pass is the very one a schedule fires (:func:`start_scheduled_cartographer`):
its ``CartographerRunRequest`` defaults keep ``fetch_static_assets`` false (no
self-generated traffic) and ``use_llm`` false (no model spend), with the
server-set ``enforce_scope`` mark.

**Never blocks the run forever.** The wait is bounded (:data:`MAP_WAIT_TIMEOUT_S`,
polled every :data:`MAP_WAIT_POLL_S`). A failed or still-pending map never
stops the run: the turn runs anyway and ONE system message explains what
happened (``payload["mark"] = MAP_BOOTSTRAP_NOTICE_MARK``), through the same
``post_message`` path the worker's other notices use.

**Bound to the run's life.** A Cartographer task this run launched is recorded
as a background job of the run (:func:`~pwnproxy.services.pwnagent.autonomy.
record_background_job`), so a pause cancels it with the run's other jobs
(``cancel_run_background_jobs``). A task that was already in flight is NOT this
run's and is never cancelled here. The wait stops at once when the run is
paused or closed or the session switches, and the caller is told so
(``MapOutcome.stopped``) it must not run the turn.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncEngine

from pwnproxy.services.pwnagent.autonomy import record_background_job
from pwnproxy.services.pwnagent.contracts import MessageKind
from pwnproxy.services.pwnagent.schedule_actions import start_scheduled_cartographer
from pwnproxy.services.pwnagent.service import PwnAgentRunTerminal, PwnAgentService
from pwnproxy.services.session.manager import ScopeConfig

logger = logging.getLogger(__name__)

#: How long a kickoff waits for the Cartographer map before starting anyway.
MAP_WAIT_TIMEOUT_S = 300.0

#: How often the wait reads the task row.
MAP_WAIT_POLL_S = 1.0

#: Payload marker of the system message posted when the map is not ready.
MAP_BOOTSTRAP_NOTICE_MARK = "map_bootstrap_notice"

#: Run statuses that keep the wait alive: anything else (``paused``, a terminal
#: status) is a run that must not start a turn.
_WAITABLE_RUN_STATUSES: frozenset[str] = frozenset({"running", "awaiting_approval"})

#: Task statuses that mean the Cartographer pass did not produce a map.
_TASK_FAILED_STATUSES: frozenset[str] = frozenset({"failed", "cancelled"})

#: Task statuses of a Cartographer pass still in flight.
_TASK_ACTIVE_STATUSES: frozenset[str] = frozenset({"queued", "running", "pending"})


@dataclass(frozen=True)
class MapOutcome:
    """What :func:`ensure_map_before_turn` did.

    Attributes:
        stopped: The run was paused, closed or the session switched while the
            map was pending: the caller must NOT run the turn.
        task_id: The Cartographer task waited for (launched by this call, or
            the one already in flight), or ``None`` when nothing was awaited.
        notice: The system message text posted, or ``None`` when nothing
            needed announcing.
    """

    stopped: bool
    task_id: str | None
    notice: str | None


async def _has_completed_map(storage: Any) -> bool:
    """Whether the session's Cartographer storage holds ANY ``completed`` run."""
    if storage is None:
        return False
    try:
        return bool(await storage.has_completed_run())
    except Exception:
        logger.warning("could not read the cartographer run history", exc_info=True)
        return False


async def _existing_cartographer_task_id(store: Any) -> str | None:
    """The id of the Cartographer task already in flight, or ``None``."""
    try:
        rows = await store.list(task_type="cartographer", limit=20, session_name="")
    except Exception:
        logger.warning("could not list the session's cartographer tasks", exc_info=True)
        return None
    for task in rows:
        if str(task.get("status") or "") in _TASK_ACTIVE_STATUSES:
            return str(task.get("id"))
    return None


async def _run_status(engine: AsyncEngine, run_id: str) -> str | None:
    """The run's live status, or ``None`` when it cannot be read."""
    from pwnproxy.services.hunt.storage import HuntRunORM

    try:
        async with engine.connect() as conn:
            value = await conn.scalar(select(HuntRunORM.status).where(HuntRunORM.id == run_id))
    except Exception:
        logger.debug("could not read run %s status during the map wait", run_id, exc_info=True)
        return None
    return str(value) if value is not None else None


async def _wait_for_task(
    *,
    store: Any,
    task_id: str,
    engine: AsyncEngine,
    run_id: str,
    session_changed: Callable[[], bool],
    sleep: Callable[[float], Awaitable[None]],
    timeout_s: float,
    poll_s: float,
    wait_for: Callable[..., Awaitable[Any]],
) -> str:
    """Wait for *task_id* to reach a terminal status.

    Returns ``"completed"``, ``"failed"``, ``"timeout"``, ``"stopped"`` (the
    session switched, or the run was paused or closed) or ``"gone"`` (the task
    row vanished). One single bounded ``wait_for`` wraps the whole poll loop:
    the wait can never outlive *timeout_s* even if a step never yields.
    """

    async def _poll() -> str:
        while True:
            if session_changed():
                return "stopped"
            # The run's own state is read FIRST: a pause cancels this run's
            # Cartographer task, so a task that turned ``cancelled`` because
            # the run went away must read as "stopped" (the caller closes the
            # turn, never blames the map), not as a failed pass.
            run_status = await _run_status(engine, run_id)
            if run_status is not None and run_status not in _WAITABLE_RUN_STATUSES:
                logger.info("run %s left the active statuses (%s); map wait stopped", run_id, run_status)
                return "stopped"
            record = await store.get(task_id)
            if record is None:
                return "gone"
            status = str(record.get("status") or "")
            if status == "completed":
                return "completed"
            if status in _TASK_FAILED_STATUSES:
                logger.info("map bootstrap task %s ended %s", task_id, status)
                return "failed"
            await sleep(poll_s)

    try:
        return await wait_for(_poll(), timeout=timeout_s)
    except TimeoutError:
        logger.info(
            "map bootstrap task %s did not finish in %.0fs; the turn starts anyway",
            task_id,
            timeout_s,
        )
        return "timeout"


async def _post_notice(service: PwnAgentService, run_id: str, body: str) -> None:
    """Post the one system message of this bootstrap, best effort."""
    try:
        await service.post_message(
            run_id,
            author_kind="system",
            author="system",
            kind=MessageKind.SYSTEM.value,
            body=body,
            payload={"mark": MAP_BOOTSTRAP_NOTICE_MARK},
        )
    except PwnAgentRunTerminal:
        logger.info("run %s already terminal; map notice not posted", run_id)
    except Exception:
        logger.warning("map notice for run %s could not be posted", run_id, exc_info=True)


def _text_failed(task_id: str, outcome: str) -> str:
    return (
        f"The Cartographer map did not finish before the first turn (task {task_id}, "
        f"{outcome}). The turn starts without a map; run the Cartographer from the Map "
        "tab to refresh it."
    )


def _text_timeout(task_id: str, waited_s: float) -> str:
    return (
        f"The Cartographer map was still running after {waited_s:.0f}s (task {task_id}); "
        "the first turn starts without waiting for it."
    )


def _text_launch_refused(reason: str) -> str:
    return (
        "The Cartographer map could not be started before the first turn "
        f"({reason}). The turn starts without a map."
    )


def _text_error(error: BaseException) -> str:
    return (
        f"The Cartographer map could not be prepared before the first turn ({error}). "
        "The turn starts without a map."
    )


async def ensure_map_before_turn(
    *,
    engine: AsyncEngine,
    service: PwnAgentService,
    run_id: str,
    store: Any,
    storage: Any,
    session_changed: Callable[[], bool],
    scope: ScopeConfig | None,
    app: Any,
    session_name: str,
    sleep: Callable[[float], Awaitable[None]] | None = None,
    timeout_s: float = MAP_WAIT_TIMEOUT_S,
    poll_s: float = MAP_WAIT_POLL_S,
    wait_for: Callable[..., Awaitable[Any]] | None = None,
) -> MapOutcome:
    """Launch a Cartographer pass when there is no map, and wait for it.

    Args:
        engine: The session's hunt/pwnagent engine (run status + background
            job registry).
        service: The pwnagent service (posts the one system notice).
        run_id: The run whose kickoff turn is waiting.
        store: The session's ``TaskStore``.
        storage: The active session's ``CartographerStorage``, or ``None``
            when the session has no cartographer engine (-> no completed map).
        session_changed: Reports whether the active session is no longer the
            one this turn belongs to.
        scope: The live scope, handed to the scheduled action.
        app: The FastAPI app; the shared runner reads ``request.app.state``.
        session_name: Active session name.
        sleep: Injected ``asyncio.sleep`` (tests).
        timeout_s: Upper bound of the wait, in seconds.
        poll_s: Delay between two task reads, in seconds.
        wait_for: Injected ``asyncio.wait_for`` (tests).
    """
    # The session this turn belongs to is gone (switched before the call):
    # nothing to launch, nothing to wait for, and the caller must not run
    # the turn against another session's databases.
    if session_changed():
        return MapOutcome(stopped=True, task_id=None, notice=None)

    if await _has_completed_map(storage):
        return MapOutcome(stopped=False, task_id=None, notice=None)

    wait_for_fn = wait_for if wait_for is not None else asyncio.wait_for
    sleep_fn = sleep if sleep is not None else asyncio.sleep

    from pwnproxy.transport.rest.tasks import _launch_task_runner

    try:
        result = await start_scheduled_cartographer(
            store=store,
            app=app,
            session_name=session_name,
            scope=scope,
            launch=_launch_task_runner,
        )
    except asyncio.CancelledError:
        raise
    except Exception as exc:  # noqa: BLE001 - a map never breaks a kickoff
        logger.warning("could not launch the cartographer for run %s", run_id, exc_info=True)
        body = _text_error(exc)
        await _post_notice(service, run_id, body)
        return MapOutcome(stopped=False, task_id=None, notice=body)

    task_id = result.task_id if result.acted else None
    launched_here = task_id is not None
    if task_id is None:
        # The action refused: either a pass is already in flight (wait for
        # THAT one, never launch a second) or there is nothing to wait for.
        task_id = await _existing_cartographer_task_id(store)
        if task_id is None:
            body = _text_launch_refused(result.detail)
            await _post_notice(service, run_id, body)
            return MapOutcome(stopped=False, task_id=None, notice=body)
    if launched_here:
        # This run's own job: a pause cancels it with the run's other jobs.
        await record_background_job(engine, run_id, str(task_id))

    try:
        outcome = await _wait_for_task(
            store=store,
            task_id=str(task_id),
            engine=engine,
            run_id=run_id,
            session_changed=session_changed,
            sleep=sleep_fn,
            timeout_s=timeout_s,
            poll_s=poll_s,
            wait_for=wait_for_fn,
        )
    except asyncio.CancelledError:
        raise
    except Exception as exc:  # noqa: BLE001 - a map never breaks a kickoff
        logger.warning("the map wait for run %s failed", run_id, exc_info=True)
        body = _text_error(exc)
        await _post_notice(service, run_id, body)
        return MapOutcome(stopped=False, task_id=str(task_id), notice=body)

    if outcome == "stopped":
        return MapOutcome(stopped=True, task_id=str(task_id), notice=None)
    if outcome == "completed":
        return MapOutcome(stopped=False, task_id=str(task_id), notice=None)

    body = (
        _text_timeout(str(task_id), timeout_s)
        if outcome == "timeout"
        else _text_failed(str(task_id), outcome)
    )
    await _post_notice(service, run_id, body)
    return MapOutcome(stopped=False, task_id=str(task_id), notice=body)


__all__ = [
    "MAP_BOOTSTRAP_NOTICE_MARK",
    "MAP_WAIT_POLL_S",
    "MAP_WAIT_TIMEOUT_S",
    "MapOutcome",
    "ensure_map_before_turn",
]
