"""Autonomy view, pause and resume of a pwnagent run (pwnagent-autonomy, part A).

Implements tasks 1.1 (its pwnagent-side surfaces), 1.2 (the pause/resume
actions and the cut of the current step) and the ``run_paused``/``run_resumed``
events of 1.7.  Everything that can be derived from the run row and its turns
lives here; the hunt service owns the status transition itself
(``HuntService.pause_run`` / ``resume_run``), and this module is the pwnagent
orchestration around it:

- the ``autonomy`` object of the run (contract ``autonomy-api.md`` section 1:
  ``mode``/``limits``/``usage`` come from the run row and
  :func:`read_run_usage`, ``next_attempt`` and ``usage.idle_turns`` from the
  run supervisor state -- :mod:`pwnproxy.services.pwnagent.supervisor`),
- :func:`pause_run`: a reusable internal pause with a reason code (the person
  route passes ``by="person"``; a limit or the supervisor passes its own
  codes),
- :func:`resume_run`: the reverse, idempotent when already active; a real
  resume resets the supervisor state of the run (:func:`reset_state`),
- the background-job registry (which ``TaskStore`` tasks a run launched, so a
  pause cancels exactly those) and :func:`cancel_run_background_jobs`,
- :func:`is_run_paused`: the cheap pause check the specialist loop consults at
  its step boundaries and while a tool request is in flight.

State derivation (``autonomy.state``):

- ``closed``: the run is terminal;
- ``paused``: the run is ``paused`` and no turn of it is still ``running``
  (the cut has landed -- nothing in flight);
- ``pausing``: the run is ``paused`` and one of its turns is still ``running``
  (accepted, cut not finished yet);
- ``waiting``: the run is ``awaiting_approval`` (open, but it needs a person);
- ``running``: anything else open.

There is no extra storage for ``pausing``: the status transition lands first
(so a repeat pause, a kick or a resume sees it in the same transaction), and
the cut finishing is what makes the last turn stop running.  A restart while
``pausing`` fails that turn (``recover_interrupted``), so the derived state
becomes ``paused`` on its own: the restart heal is a consequence of the
derivation, not a sweep pass.
"""

from __future__ import annotations

import logging
from typing import Any

from sqlalchemy import insert, select
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine, AsyncSession

from pwnproxy.services.hunt.contracts import TERMINAL_STATES, HuntStatus
from pwnproxy.services.hunt.service import (
    HuntActiveRunConflict,
    HuntService,
)
from pwnproxy.services.pwnagent.limit_guard import (
    PAUSE_BY_LIMIT,
    reached_limit,
)
from pwnproxy.services.pwnagent.run_limits import MODE_ASK_ME, MODE_YOLO
from pwnproxy.services.pwnagent.run_usage import RunUsage, read_run_usage
from pwnproxy.services.pwnagent.storage import HuntTurnORM, pwnagent_background_jobs
from pwnproxy.services.pwnagent.supervisor import (
    REASON_CONFIGURATION_ERROR,
    REASON_IDLE_TURNS,
    REASON_PROVIDER_ERROR,
    SupervisorState,
    next_attempt_object,
    read_state,
    reset_state,
)

logger = logging.getLogger(__name__)

#: ``pause.by`` for a pause requested by a person (part A's only value).
PAUSE_BY_PERSON = "person"
#: ``pause.reason`` for a pause requested by a person (part A's only value).
PAUSE_REASON_REQUESTED = "requested"

#: Grace an already-sent target request gets to record its response when a
#: pause cuts the turn (design D1: "hasta 10 s para guardar su respuesta").
PAUSE_REQUEST_GRACE_S = 10.0

#: Contract section 1 values of ``autonomy.state``.
STATE_RUNNING = "running"
STATE_WAITING = "waiting"
STATE_PAUSING = "pausing"
STATE_PAUSED = "paused"
STATE_CLOSED = "closed"

_STATE_LABELS: dict[str, str] = {
    STATE_RUNNING: "Running",
    STATE_WAITING: "Waiting for a person",
    STATE_PAUSING: "Pausing",
    STATE_PAUSED: "Paused",
    STATE_CLOSED: "Closed",
}

#: Server-side text of each ``pause.reason`` code known to this module: the
#: person reason, the three enforced limit keys (``pause.by == "limit"``) and
#: the three reasons the supervisor pauses for (``pause.by == "error"`` or
#: ``"limit"``; the codes are those of
#: :mod:`pwnproxy.services.pwnagent.supervisor`).
_PAUSE_TEXTS: dict[str, str] = {
    PAUSE_REASON_REQUESTED: "Paused by a person",
    "cost_usd": "Cost limit reached",
    "duration_s": "Duration limit reached",
    "llm_calls": "Model call limit reached",
    REASON_IDLE_TURNS: "No progress limit reached",
    REASON_PROVIDER_ERROR: "The model provider keeps failing",
    REASON_CONFIGURATION_ERROR: "The model configuration is not valid",
}

#: Active run statuses (a paused run is NOT active: it neither blocks a kick
#: nor counts as ``other_run_active``).
_ACTIVE_STATUSES = (HuntStatus.RUNNING.value, HuntStatus.AWAITING_APPROVAL.value)


#: Server-side text of each ``end_reason`` code published in ``end_reason``
#: (the run's own ``end_reason`` column, written when it ended).
_END_REASON_TEXTS: dict[str, str] = {
    "inactive": "Ended after a period without activity",
    "closed_by_person": "Closed by a person",
    "finished": "The orchestrator finished the run",
}


def pause_text(reason: str | None) -> str:
    """The server-side text of a ``pause_reason`` code."""
    if reason is None:
        return "Paused"
    return _PAUSE_TEXTS.get(reason, "Paused")


def end_reason_object(code: str | None) -> dict[str, str] | None:
    """The ``autonomy.end_reason`` object of a run, or ``None``.

    ``None`` for a run that is not terminal and for a terminal one with no
    ``end_reason`` (it ended before the column existed) or with a code this
    server does not know: only a known code publishes ``{code, text}``.
    """
    if not code:
        return None
    text = _END_REASON_TEXTS.get(code)
    if text is None:
        return None
    return {"code": code, "text": text}


# ── Background-job registry ──────────────────────────────────────────────────
#: Table of ``TaskStore`` task ids a run launched (scans, Cartographer runs,
#: plugin actions). It is declared in :mod:`pwnproxy.services.pwnagent.storage`
#: next to the other tables so ``PwnAgentStorage.create_table`` always creates
#: it (this module is not always imported before the schema is created); old
#: databases still get it from the lazy :func:`ensure_background_jobs_table`
#: (called before every record/read).
async def ensure_background_jobs_table(engine: AsyncEngine) -> None:
    """Create the registry table on an existing database (additive)."""
    try:
        async with engine.begin() as conn:
            await conn.run_sync(
                lambda sync_conn: pwnagent_background_jobs.create(sync_conn, checkfirst=True)
            )
    except Exception:  # pragma: no cover - table creation is best effort
        logger.warning("could not create pwnagent_background_jobs", exc_info=True)


#: Process-wide recorder installed by the app wiring (``apps/api/server.py``)
#: so the tool registry (which has no engine) can note the TaskStore tasks a
#: run launched. ``None`` means nobody records (tests calling tools directly).
_background_job_recorder: Any = None


def install_background_job_recorder(recorder: Any) -> None:
    """Install the callback the tool registry calls with ``(run_id, task_id)``."""
    global _background_job_recorder
    _background_job_recorder = recorder


async def record_launched_task(run_id: str, task_id: str) -> None:
    """Note that *run_id* launched task *task_id* (called from the tools).

    Best effort: a missing recorder or a failing one never breaks the tool.
    """
    recorder = _background_job_recorder
    if recorder is None or not run_id or not task_id:
        return
    try:
        await recorder(run_id, str(task_id))
    except Exception:  # pragma: no cover - best effort
        logger.debug("could not record background task %s for run %s", task_id, run_id, exc_info=True)


async def record_background_job(engine: AsyncEngine, run_id: str, task_id: str) -> None:
    """Remember that *run_id* launched ``TaskStore`` task *task_id*.

    Best effort: a recording failure never breaks the tool that launched the
    work; the worst case is that a pause does not cancel that one task.
    """
    if not run_id or not task_id:
        return
    try:
        await ensure_background_jobs_table(engine)
        async with engine.begin() as conn:
            exists = await conn.scalar(
                select(pwnagent_background_jobs.c.id).where(
                    pwnagent_background_jobs.c.run_id == run_id,
                    pwnagent_background_jobs.c.task_id == task_id,
                )
            )
            if exists is not None:
                return
            await conn.execute(
                insert(pwnagent_background_jobs).values(run_id=run_id, task_id=task_id)
            )
    except Exception:  # pragma: no cover - best effort
        logger.warning(
            "could not record background job %s for run %s", task_id, run_id, exc_info=True
        )


async def list_background_job_ids(engine: AsyncEngine, run_id: str) -> list[str]:
    """Task ids *run_id* launched, oldest first (``[]`` when none/unreadable)."""
    try:
        async with engine.connect() as conn:
            rows = (
                await conn.execute(
                    select(pwnagent_background_jobs.c.task_id)
                    .where(pwnagent_background_jobs.c.run_id == run_id)
                    .order_by(pwnagent_background_jobs.c.id.asc())
                )
            ).all()
    except OperationalError:
        return []
    return [str(row[0]) for row in rows if row[0]]


async def cancel_run_background_jobs(
    engine: AsyncEngine, task_store: Any, run_id: str
) -> list[str]:
    """Cancel every ``TaskStore`` task *run_id* launched.

    Returns the task ids that were cancelled (or already terminal). Only this
    run's tasks: the registry is keyed by ``run_id``, never a blanket cancel
    of the session's tasks. A task the store no longer knows is skipped.
    """
    task_ids = await list_background_job_ids(engine, run_id)
    cancelled: list[str] = []
    if task_store is None:
        return cancelled
    for task_id in task_ids:
        try:
            result = await task_store.cancel(task_id)
        except Exception:
            logger.warning("could not cancel background task %s of run %s", task_id, run_id, exc_info=True)
            continue
        if result:
            cancelled.append(task_id)
    return cancelled


async def cancel_launched_task_while_paused(
    engine: AsyncEngine, task_store: Any, run_id: str, task_id: str
) -> bool:
    """Record ``(run_id, task_id)``; cancel the task at once if the run is paused.

    A tool that started background work while its run had just been paused (the
    pause landed between the loop's pause check and the launch) must not leave
    it running: the pause cancels the run's jobs, and a job that only gets
    recorded afterwards would otherwise stay alive. Answers whether the task
    was cancelled.
    """
    await record_background_job(engine, run_id, task_id)
    if task_store is None or not await is_run_paused(engine, run_id):
        return False
    try:
        result = await task_store.cancel(task_id)
    except Exception:  # pragma: no cover - best effort
        logger.warning(
            "could not cancel background task %s of paused run %s", task_id, run_id, exc_info=True
        )
        return False
    return bool(result)


def recorder_for(
    engine: AsyncEngine, task_store: Any
) -> Any:
    """The ``(run_id, task_id)`` recorder the app wiring installs."""

    async def _record(run_id: str, task_id: str) -> None:
        await cancel_launched_task_while_paused(engine, task_store, run_id, task_id)

    return _record


# ── Pause state helpers ──────────────────────────────────────────────────────


async def has_running_turn(session: AsyncSession | AsyncConnection, run_id: str) -> bool:
    """Whether *run_id* still has a ``running`` turn (the cut is in flight)."""
    found = await session.scalar(
        select(HuntTurnORM.id)
        .where(
            HuntTurnORM.run_id == run_id,
            HuntTurnORM.state == "running",
        )
        .limit(1)
    )
    return found is not None


def derive_state(status: str, *, running_turn: bool) -> str:
    """The ``autonomy.state`` of a run from its status and running turn.

    A ``running`` run with a turn still ``queued`` or ``running`` is work in
    flight; one with NO turn and the supervisor's ``waiting`` flag set is
    ``waiting`` for a person (:func:`derive_state_for`, the read path that
    consults both facts). This two-argument form is the status-only answer
    (``waiting`` only for ``awaiting_approval``): the caller that already
    knows the turn facts uses :func:`derive_state_for`.
    """
    if status in TERMINAL_STATES:
        return STATE_CLOSED
    if status == HuntStatus.PAUSED.value:
        return STATE_PAUSING if running_turn else STATE_PAUSED
    if status == HuntStatus.AWAITING_APPROVAL.value:
        return STATE_WAITING
    return STATE_RUNNING


def derive_state_for(status: str, *, running_turn: bool, has_active_turn: bool, waiting: bool) -> str:
    """``autonomy.state`` of a run including the supervisor's waiting flag.

    Same ladder as :func:`derive_state`, plus the one case the status alone
    cannot show: a ``running`` run whose supervisor reports ``waiting`` (only
    a person can advance it) and has no turn queued or running is
    ``waiting``.
    """
    state = derive_state(status, running_turn=running_turn)
    if state == STATE_RUNNING and waiting and not has_active_turn:
        return STATE_WAITING
    return state


async def has_active_turn(session: AsyncSession | AsyncConnection, run_id: str) -> bool:
    """Whether *run_id* has a turn ``queued`` or ``running`` (work in flight)."""
    found = await session.scalar(
        select(HuntTurnORM.id)
        .where(
            HuntTurnORM.run_id == run_id,
            HuntTurnORM.state.in_(("queued", "running")),
        )
        .limit(1)
    )
    return found is not None


async def _read_supervisor_or_log(engine: AsyncEngine, run_id: str) -> SupervisorState | None:
    """The run's supervisor state, or ``None`` when it cannot be read.

    Read-only (:func:`pwnproxy.services.pwnagent.supervisor.read_state` never
    writes): a missing table or a read failure answers ``None`` -- the caller
    publishes no ``next_attempt`` and a ``null`` ``usage.idle_turns`` instead
    of an invented zero.
    """
    try:
        return await read_state(engine, run_id)
    except Exception:  # pragma: no cover - a read failure publishes nothing
        logger.warning("could not read supervisor state of run %s", run_id, exc_info=True)
        return None


async def is_run_paused(engine: AsyncEngine, run_id: str) -> bool:
    """Whether *run_id*'s hunt status is ``paused`` (loop pause check).

    Reads the same ``hunt_runs`` row the pause route wrote, so the loop and
    the REST route agree across processes. A read failure answers ``False``
    (never pauses on a database hiccup).
    """
    from pwnproxy.services.hunt.storage import HuntRunORM

    if not run_id:
        return False
    try:
        async with engine.connect() as conn:
            status = await conn.scalar(
                select(HuntRunORM.status).where(HuntRunORM.id == run_id)
            )
    except Exception:  # pragma: no cover - read failure never pauses
        logger.debug("could not read run %s status", run_id, exc_info=True)
        return False
    return status == HuntStatus.PAUSED.value


def _supervised_mode(mode: Any) -> bool:
    """Whether *mode* is one the supervisor drives (``ask_me``/``yolo``)."""
    return str(mode or "").strip().lower() in (MODE_ASK_ME, MODE_YOLO)


def build_autonomy(
    run_item: dict[str, Any],
    *,
    state: str,
    resume_blocked_reason: str | None = None,
    usage: RunUsage | None = None,
    supervisor: SupervisorState | None = None,
    has_active_turn: bool = False,
) -> dict[str, Any]:
    """The ``autonomy`` object of one run (contract section 1).

    ``run_item`` is the hunt run dict (``status``, ``origin``, ``pause_by``,
    ``pause_reason``, ``pause_since``, ``end_reason``, ``run_mode``,
    ``run_limits``). An ``external`` run publishes ``autonomy: null`` (contract
    section 1); :func:`autonomy_for_run` is the caller-facing wrapper that
    applies that rule.

    ``mode`` and ``limits`` are the run's own copy taken when it was launched
    (:mod:`pwnproxy.services.pwnagent.run_settings`); both ``None`` for a run
    created before those columns existed. ``usage`` is the run's measured
    consumption (:func:`read_run_usage`) published as a plain object, or
    ``None`` when the caller could not measure it.

    ``supervisor`` is the run's supervisor state
    (:mod:`pwnproxy.services.pwnagent.supervisor`) when the caller could read
    it, ``None`` otherwise. ``next_attempt`` is published ONLY while the run
    is ``running`` with no turn queued or running and a mode the supervisor
    drives (``ask_me``/``yolo``): in ``waiting``, ``pausing``, ``paused`` and
    ``closed`` it is always ``None``. ``usage.idle_turns`` is the supervisor's
    ``idle_turns`` for those modes and ``None`` without a supervisor state;
    ``usage.requests`` stays ``None`` (not measured).

    ``resume_blocked_reason`` is the blocking reason the caller already knows
    (``other_run_active``) or the one of an enforced limit the run still
    reaches; the first one wins when both apply.

    ``end_reason`` is ``{"code", "text"}`` for a terminal run whose stored
    ``end_reason`` code is known, and ``None`` otherwise (an open run, a run
    that ended before the column existed, or a code this server does not know).
    """
    status = str(run_item.get("status") or "")
    pause_by = run_item.get("pause_by")
    pause_reason = run_item.get("pause_reason")
    pause = None
    if status == HuntStatus.PAUSED.value:
        pause = {
            "by": pause_by or PAUSE_BY_PERSON,
            "reason": pause_reason or PAUSE_REASON_REQUESTED,
            "text": pause_text(pause_reason),
            "since": run_item.get("pause_since"),
        }
    label = _STATE_LABELS.get(state, state)
    limit = reached_limit(usage, run_item.get("run_limits")) if usage is not None else None
    if state == STATE_PAUSED and pause is not None:
        if pause["by"] == PAUSE_BY_LIMIT and limit is not None:
            label = f"{label}: {limit.label_detail}"
        else:
            label = f"{label}: {pause['text']}"
    is_paused_state = state in (STATE_PAUSED, STATE_PAUSING)
    effective_block = resume_blocked_reason
    if effective_block is None and is_paused_state and limit is not None:
        effective_block = limit.resume_blocked_reason
    end_reason = (
        end_reason_object(run_item.get("end_reason"))
        if status in TERMINAL_STATES
        else None
    )
    mode = run_item.get("run_mode")
    next_attempt: dict[str, Any] | None = None
    if (
        supervisor is not None
        and state == STATE_RUNNING
        and not has_active_turn
        and _supervised_mode(mode)
    ):
        next_attempt = next_attempt_object(supervisor)
    usage_object: dict[str, Any] | None = None
    if usage is not None:
        idle_turns = (
            int(supervisor.idle_turns)
            if supervisor is not None and _supervised_mode(mode)
            else None
        )
        usage_object = {**usage.as_dict(), "idle_turns": idle_turns, "requests": None}
    return {
        "state": state,
        "state_label": label,
        "can_pause": status in _ACTIVE_STATUSES and str(run_item.get("origin") or "") == "pwnagent",
        "can_resume": is_paused_state and effective_block is None,
        "resume_blocked_reason": effective_block if is_paused_state else None,
        "pause": pause,
        "end_reason": end_reason,
        "mode": mode,
        "next_attempt": next_attempt,
        "limits": run_item.get("run_limits"),
        "usage": usage_object,
    }


async def _read_usage_or_log(engine: AsyncEngine, run_id: str) -> RunUsage | None:
    """The run's measured usage, or ``None`` when it cannot be read.

    A read failure is logged and never breaks an autonomy object: the caller
    publishes ``usage: null`` (not measured) and treats no limit as reached.
    """
    try:
        return await read_run_usage(engine, run_id)
    except Exception:  # pragma: no cover - a read failure publishes no usage
        logger.warning("could not read usage of run %s", run_id, exc_info=True)
        return None


async def autonomy_for_run(
    engine: AsyncEngine,
    run_item: dict[str, Any],
    *,
    active_other_run: str | None = None,
) -> dict[str, Any] | None:
    """Build the ``autonomy`` object for *run_item* (``None`` for external).

    ``active_other_run`` is the id of another active pwnagent run in the
    session, when one exists: a paused run cannot resume while another run is
    active (contract section 4, ``other_run_active``), so ``can_resume`` is
    ``False`` with the reason explained. A paused run whose usage still
    reaches one of its limits cannot resume either (``limit_reached``), and
    ``other_run_active`` keeps priority over it.
    """
    if str(run_item.get("origin") or "") != "pwnagent":
        return None
    status = str(run_item.get("status") or "")
    run_id = str(run_item["id"])
    running = False
    active_turn = False
    if status == HuntStatus.PAUSED.value:
        try:
            async with engine.connect() as conn:
                running = await has_running_turn(conn, run_id)
        except Exception:  # pragma: no cover - a read failure answers paused
            logger.debug("could not read running turn for run %s", run_item.get("id"), exc_info=True)
    if status == HuntStatus.RUNNING.value:
        try:
            async with engine.connect() as conn:
                active_turn = await has_active_turn(conn, run_id)
        except Exception:  # pragma: no cover - a read failure answers running
            logger.debug("could not read active turns for run %s", run_item.get("id"), exc_info=True)
    supervisor = await _read_supervisor_or_log(engine, run_id)
    state = derive_state_for(
        status,
        running_turn=running,
        has_active_turn=active_turn,
        waiting=bool(supervisor is not None and supervisor.waiting),
    )
    blocked: str | None = None
    if state in (STATE_PAUSED, STATE_PAUSING) and active_other_run:
        blocked = "Another run is active; finish or pause it first"
    usage = await _read_usage_or_log(engine, run_id)
    return build_autonomy(
        run_item,
        state=state,
        resume_blocked_reason=blocked,
        usage=usage,
        supervisor=supervisor,
        has_active_turn=active_turn,
    )


async def active_other_pwnagent_run(
    session: AsyncSession, *, exclude: str
) -> str | None:
    """Id of another active pwnagent run, or ``None`` (same query the hunt
    service uses for its single-active-run guard)."""
    from pwnproxy.services.hunt.storage import HuntRunORM

    return await session.scalar(
        select(HuntRunORM.id)
        .where(
            HuntRunORM.origin == "pwnagent",
            HuntRunORM.status.in_(_ACTIVE_STATUSES),
            HuntRunORM.id != exclude,
        )
        .limit(1)
    )


# ── Pause / resume orchestration ─────────────────────────────────────────────


class PauseRefused(Exception):
    """A pause/resume the caller asked for cannot happen (409 with a code).

    Attributes:
        code: Contract section 4 ``detail.code``: ``run_closed``,
            ``external_run``, ``other_run_active``, ``limit_reached`` (part B)
            or ``scope_disabled``.
        text: Human-readable sentence (``detail.text``).
        run_id: For ``other_run_active``, the active run's id.
    """

    def __init__(self, code: str, text: str, *, run_id: str | None = None) -> None:
        super().__init__(text)
        self.code = code
        self.text = text
        self.run_id = run_id

    def detail(self) -> dict[str, Any]:
        detail: dict[str, Any] = {"code": self.code, "text": self.text}
        if self.run_id is not None:
            detail["run_id"] = self.run_id
        return detail


async def pause_run(
    engine: AsyncEngine,
    run_id: str,
    *,
    by: str = PAUSE_BY_PERSON,
    reason: str = PAUSE_REASON_REQUESTED,
    task_store: Any = None,
    service: Any = None,
) -> dict[str, Any]:
    """Pause one pwnagent run for a reason code, cutting the current step.

    Reusable internal pause: part A's route passes ``by="person"``,
    ``reason="requested"``; a limit or the supervisor calls the very same
    function with its own codes -- which is the only case that also emits the
    ``run_paused`` event (contract section 9: a person pause does not
    announce).

    Steps, in order:

    1. refuse unless the run exists, is a pwnagent run and is open
       (:class:`PauseRefused` -> the route's 409);
    2. ``HuntService.pause_run``: the status becomes ``paused`` with
       ``pause_by``/``pause_reason``/``pause_since`` (one transaction,
       idempotent);
    3. flag its running turn for cancellation -- the worker's observer cuts the
       in-flight model call and the cut lands via ``finish_turn``
       (``_cut_turn`` keeps the tasks ``in_progress`` for a paused run so
       resume picks them up). A queued turn is NOT cancelled: ``claim_turn``
       skips a paused run, and cancelling would lose the work that queued it
       (a person's message or approval answer); resume coalesces into it;
    4. cancel this run's background ``TaskStore`` tasks (scans, Cartographer,
       plugin actions) so the target stops receiving traffic;
    5. build and return the run item with its ``autonomy`` object (``pausing``
       while the running turn has not been cut yet, ``paused`` when nothing was
       in flight).

    Raises:
        HuntRunNotFound: Unknown run id (404).
        PauseRefused: ``external_run`` or ``run_closed`` (409).
    """
    hunt = HuntService(engine)
    run_change = await hunt.get_run(run_id)
    run_item = run_change.item
    if run_item.get("origin") != "pwnagent":
        raise PauseRefused("external_run", "Only PwnAgent runs can be paused")
    if run_item["status"] in TERMINAL_STATES:
        raise PauseRefused("run_closed", "The run is closed")
    # Repeated pause: the run is already paused and nothing further is cut —
    # no turn to cancel, no flag to raise, no new event (the contract says
    # repeating pause answers the same item, and the first pause already did
    # all the work). Answer the current item with no events.
    already_paused = run_item["status"] == HuntStatus.PAUSED.value
    if already_paused:
        pause_change = await hunt.pause_run(run_id, pause_by=by, pause_reason=reason)
        return {
            "run": await _with_autonomy(engine, pause_change.item),
            "events": (),
            "pause_change": pause_change,
        }
    pause_change = await hunt.pause_run(run_id, pause_by=by, pause_reason=reason)
    events: list[dict[str, Any]] = list(run_change.events)
    events.extend(pause_change.events)
    if service is not None:
        flagged = await service.request_turn_cancel(run_id)
        if flagged is not None:
            events.extend(flagged.events)
    if task_store is not None:
        await cancel_run_background_jobs(engine, task_store, run_id)
    return {
        "run": await _with_autonomy(engine, pause_change.item),
        "events": tuple(events),
        "pause_change": pause_change,
    }


async def resume_run(
    engine: AsyncEngine,
    run_id: str,
    *,
    scope_gate: Any = None,
    service: Any = None,
) -> dict[str, Any]:
    """Resume a paused pwnagent run (contract section 4).

    - Already active (``running``/``awaiting_approval``): idempotent, answers
      the current item and enqueues nothing new (the scope gate is not run: an
      active run already has a turn, the pause is not what stands in its way).
    - ``pausing``: cancels the pause -- the run returns to its active state.
      If the worker had not cut the turn yet the turn keeps running (the
      pause's flag is cleared so the observer does not cut it after all); if
      the cut had already begun, that turn ends ``cancelled`` ("run paused")
      and the new turn continues the same tasks from their checkpoint, so no
      work is lost.
    - ``paused``: ``awaiting_approval`` if a pending approval remains, else
      ``running``; the tasks kept ``in_progress`` by the pause cut are picked
      up by a new turn (``scan_tasks_to_run`` rule 1 resumes each loop from
      its checkpoint without repeating finished steps).

    ``scope_gate`` is a callable answering the 409 ``detail`` text when the
    session scope is off or has no include rule (the same judgement ``kick``
    applies, ``_kick_scope_gate``), or ``None`` when the scope allows work.
    It is consulted only when the run is paused and would go back to work.

    The gates when the run is paused, in this order: the scope gate, then the
    limits (:func:`reached_limit` over the run's measured usage and its own
    ``run_limits`` -- the same judgement that publishes ``can_resume``).

    Raises:
        HuntRunNotFound: Unknown run id (404).
        PauseRefused: ``external_run``, ``run_closed``, ``other_run_active``,
            ``scope_disabled`` or ``limit_reached`` (409).
    """
    hunt = HuntService(engine)
    run_change = await hunt.get_run(run_id)
    run_item = run_change.item
    if run_item.get("origin") != "pwnagent":
        raise PauseRefused("external_run", "Only PwnAgent runs can be resumed")
    if run_item["status"] in TERMINAL_STATES:
        raise PauseRefused("run_closed", "The run is closed")
    was_paused = run_item["status"] == HuntStatus.PAUSED.value
    if was_paused and scope_gate is not None:
        blocked = scope_gate()
        if blocked:
            raise PauseRefused("scope_disabled", str(blocked))
    if was_paused:
        # The same judgement that publishes ``can_resume``: a usage that
        # cannot be read answers no limit reached, so a database hiccup never
        # locks a paused run out of resuming.
        usage = await _read_usage_or_log(engine, run_id)
        limit = reached_limit(usage, run_item.get("run_limits")) if usage is not None else None
        if limit is not None:
            raise PauseRefused("limit_reached", limit.resume_blocked_reason)
    try:
        resume_change = await hunt.resume_run(run_id)
    except HuntActiveRunConflict as exc:
        raise PauseRefused(
            "other_run_active",
            "Another PwnAgent run is already active",
            run_id=exc.run_id,
        ) from None
    events: list[dict[str, Any]] = list(run_change.events)
    events.extend(resume_change.events)
    if was_paused:
        # A real resume clears the supervisor's counters of the pause (idle
        # turns, retries, next step, waiting flag; the cursor only moves
        # forward). A resume that did nothing because the run was already
        # active never reaches this branch. Best effort: a reset that fails
        # is logged and the resume goes on.
        try:
            await reset_state(engine, run_id)
        except Exception:  # pragma: no cover - the resume goes on without a reset
            logger.warning("could not reset supervisor state of run %s", run_id, exc_info=True)
    if was_paused and service is not None:
        # Undo the pause's cancel flag if the cut had not landed yet (resume
        # during ``pausing`` cancels the pause): the turn keeps running.
        cleared = await service.clear_turn_cancel_request(run_id)
        if cleared is not None:
            events.extend(cleared.events)
        # A turn to continue from the checkpoint: the pause cut kept the
        # tasks in_progress, so rule 1 of scan_tasks_to_run resumes them.
        # Back in ``awaiting_approval`` (a pending approval remains) nothing
        # runs until the approval is decided; that decision enqueues its own
        # ``approval_decided`` turn.
        if resume_change.item["status"] == HuntStatus.RUNNING.value:
            try:
                turn_change = await service.enqueue_turn(
                    run_id, trigger="manual", trigger_ref="resume"
                )
                events.extend(turn_change.events)
            except Exception:  # pragma: no cover - a terminal run raced the resume
                logger.info("could not enqueue the resume turn of run %s", run_id, exc_info=True)
    return {
        "run": await _with_autonomy(engine, resume_change.item),
        "events": tuple(events),
        "resume_change": resume_change,
    }


async def _with_autonomy(engine: AsyncEngine, run_item: dict[str, Any]) -> dict[str, Any]:
    """``run_item`` plus its ``autonomy`` object (``None`` for external)."""
    autonomy = await autonomy_for_run(
        engine, run_item, active_other_run=await active_pwnagent_run_id(engine, exclude=str(run_item["id"]))
    )
    return {**run_item, "autonomy": autonomy}


async def active_pwnagent_run_id(engine: AsyncEngine, *, exclude: str) -> str | None:
    """Id of another active pwnagent run, or ``None`` (session-wide query).

    One function for every ``autonomy`` object the code builds (the pause
    route, the resume route and the state route): reading ``list_runs`` and
    filtering by status here would also count external runs and cap at 100.
    """
    from sqlalchemy.ext.asyncio import async_sessionmaker

    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with factory() as session:
        return await active_other_pwnagent_run(session, exclude=exclude)


__all__ = [
    "PAUSE_BY_PERSON",
    "PAUSE_REASON_REQUESTED",
    "PAUSE_REQUEST_GRACE_S",
    "PauseRefused",
    "active_other_pwnagent_run",
    "active_pwnagent_run_id",
    "autonomy_for_run",
    "build_autonomy",
    "cancel_launched_task_while_paused",
    "cancel_run_background_jobs",
    "derive_state",
    "derive_state_for",
    "end_reason_object",
    "ensure_background_jobs_table",
    "has_active_turn",
    "has_running_turn",
    "install_background_job_recorder",
    "is_run_paused",
    "list_background_job_ids",
    "pause_run",
    "pause_text",
    "record_background_job",
    "record_launched_task",
    "recorder_for",
    "resume_run",
]
