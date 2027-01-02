"""pwnagent's own lifecycle hooks into hunt's run close/abandonment (D17, task 2.5).

hunt exposes a per-process hook registry (:mod:`pwnproxy.services.hunt.hooks`)
so a same-process consumer can react to a run closing or being abandoned
without hunt knowing anything about that consumer's own tables (D12 of
hunt's own design). pwnagent is that registry's one real consumer today
(design.md D17, verbatim):

- **Close** (``POST /api/v1/hunt/runs/{id}/close``, a human action; the
  orchestrator can only ask for it) and **abandonment** (hunt's own lazy
  sweep, D3.1 of hunt's design, past ``HUNT_STALE_MINUTES``) both run
  pwnagent's effects in the SAME write transaction as hunt's own status
  change:

  - Every ``queued`` turn of that run -> ``cancelled``.
  - A ``running`` turn of that run (at most one can exist, D4) -> its
    ``cancel_requested`` flag is set to ``True``. Its ``state`` itself is
    left untouched: the orchestrator loop may still be mid-step executing
    that very row when the close/abandon happens, so the loop -- not this
    hook -- is what eventually moves it to a terminal state (``cancelled``,
    or whatever :meth:`~pwnproxy.services.pwnagent.service.PwnAgentService.finish_turn`
    the loop calls once it notices the flag).
  - Every one of that run's tasks still in a non-terminal status
    (``proposed``/``in_progress``/``awaiting_human``/``blocked``) ->
    ``discarded``, with ``closed_at`` stamped, ``summary`` set to a fixed
    string identifying which path produced it (``"run closed"`` /
    ``"run abandoned"``) and ``agent_state`` cleared (a discarded task has
    no loop left to resume -- same rule as a task closed through the
    service).

  :func:`_discard_run_tasks_and_turns` is the one place both effects are
  implemented; :func:`pwnagent_on_close`/:func:`pwnagent_on_abandon` only
  differ in which fixed ``summary`` they pass it. Both mirror hunt's own
  ``_cancel_pending_approval`` precedent deliberately closely: a bare
  ``UPDATE ... WHERE ...`` with no rowcount check (a "mark whatever matches"
  bulk effect, not a race-sensitive single-row claim like
  :meth:`~pwnproxy.services.pwnagent.service.PwnAgentService.claim_turn`) and
  no event of its own published for the effect itself -- the enclosing
  ``run_closed``/``run_abandoned`` hunt event already is the signal (same
  reasoning hunt's own docstring gives for not publishing one for its
  approval cancellation either).

- **Veto** (:func:`pwnagent_can_abandon`, hunt's own ``can_abandon`` hook):
  an ``awaiting_human`` task with a saved ``agent_state`` is an open
  question to a person -- it must never silently expire just because the
  run around it went quiet past ``HUNT_STALE_MINUTES``. D17 (verbatim):
  "``can_abandon(run_id) -> False`` si hay una tarea ``awaiting_human`` con
  ``agent_state`` en una corrida **de esa sesión**" -- deliberately "a run
  OF THAT SESSION", not "that run": the veto is SESSION-WIDE, not scoped to
  the one ``run_id`` hunt's lazy sweep happens to be evaluating. A likely
  product reading: a human mid-conversation anywhere in the session is
  still "around", so nothing in that session should quietly vanish out from
  under them, even a different, genuinely idle run. Since each session owns
  its OWN ``hunt.db``/engine (one file per session, see
  :mod:`pwnproxy.services.pwnagent.storage`'s own module docstring and this
  same lot's task 2.4), "a run of that session" needs no explicit session
  id or join at all here: it is simply every row this function's own
  resolved engine can see, with NO ``run_id`` filter in the query below
  (*run_id* is still part of the hook's call signature -- hunt's own
  ``CanAbandonHook`` shape requires it -- but this implementation
  deliberately never filters by it).

  A second, per-*run_id* veto: an autonomous pwnagent run (``origin ==
  "pwnagent"``) in a mode the supervisor drives (``ask_me``/``yolo``, the
  one :func:`~pwnproxy.services.pwnagent.autonomy._supervised_mode` already
  names) is never abandoned by hunt's inactivity sweep at all -- the
  supervisor owns that run's lifecycle and pauses it by its own limits
  (including the idle cap), so a closed app or an idle weekend must not end
  it. This veto IS scoped to *run_id* (unlike the session-wide one above).
  Supervised-mode, mode-less/pre-mode and external runs keep the
  pre-existing behaviour exactly. Unlike
  ``on_close``/``on_abandon`` (passed a live, already-open ``AsyncSession``
  for the enclosing transaction -- confirmed directly at hunt's own call
  sites, :meth:`~pwnproxy.services.hunt.service.HuntService.close_run` and
  :meth:`~pwnproxy.services.hunt.service.HuntService._abandon_one`, both of
  which name the parameter ``session`` and pass their own
  ``self._factory()``-managed session), hunt's lazy sweep calls
  :func:`~pwnproxy.services.hunt.hooks.consult_can_abandon` with no
  session/connection argument at all, BEFORE any write transaction exists --
  so :func:`pwnagent_can_abandon` must open its own short-lived read. That
  read needs an engine, and this module is never handed one directly (hooks
  are registered once, at app lifespan scope, not per session -- see
  :mod:`pwnproxy.services.hunt.hooks`'s own module docstring): hence
  :func:`register_pwnagent_hooks` takes an injected ``get_hunt_engine``
  resolver (the exact same shape as
  :meth:`pwnproxy.services.session.manager.SessionManager.get_hunt_engine`)
  and closes over it.

Registration itself
--------------------

:func:`register_pwnagent_hooks` only REGISTERS; the actual call is wired in
``apps/api/server.py``'s ``start_api_server()``, right next to where that
same function already does ``app.state.session_manager = session_manager``
-- the one place a live ``SessionManager`` (whose bound method
``get_hunt_engine`` this needs) exists at process-startup time. (NOTE: an
earlier revision of this docstring claimed the call belonged in
``pwnproxy/transport/rest/app.py``'s lifespan instead -- confirmed stale by
direct inspection: that module has no lifespan/startup mechanism at all today,
only a bare ``FastAPI()`` app object with no ``session_manager`` in reach.)
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from pwnproxy.services.hunt import hooks as hunt_hooks
from pwnproxy.services.hunt.contracts import HuntRunOrigin
from pwnproxy.services.hunt.storage import HuntRunORM, utc_now_iso
from pwnproxy.services.pwnagent.autonomy import _supervised_mode
from pwnproxy.services.pwnagent.contracts import TaskStatus, TurnState
from pwnproxy.services.pwnagent.storage import HuntTaskORM, HuntTurnORM

logger = logging.getLogger(__name__)

#: Name this consumer registers under (:func:`~pwnproxy.services.hunt.hooks.register_run_hooks`).
CONSUMER_NAME = "pwnagent"

#: Fixed, never-echoing ``hunt_tasks.summary`` values D17 asks for, one per path.
ON_CLOSE_SUMMARY = "run closed"
ON_ABANDON_SUMMARY = "run abandoned"

#: Every :class:`~pwnproxy.services.pwnagent.contracts.TaskStatus` that is
#: NOT terminal (the complement of
#: :data:`~pwnproxy.services.pwnagent.contracts.TERMINAL_TASK_STATES`) --
#: these, and only these, get discarded by a close/abandon.
_OPEN_TASK_STATUSES: frozenset[str] = frozenset(
    {
        TaskStatus.PROPOSED.value,
        TaskStatus.IN_PROGRESS.value,
        TaskStatus.AWAITING_HUMAN.value,
        TaskStatus.BLOCKED.value,
    }
)


async def _discard_run_tasks_and_turns(session: AsyncSession, run_id: str, *, summary: str) -> None:
    """D17's shared close/abandon effect, run inside the caller's own transaction.

    Args:
        session: The SAME ``AsyncSession`` as the enclosing close/abandon
            write -- any failure here propagates to the caller and rolls
            back that whole transaction (D17, mirrors D12's own
            ``on_close``/``on_abandon`` contract).
        run_id: The run that just closed or got abandoned.
        summary: ``hunt_tasks.summary`` written to every task this call
            discards -- :data:`ON_CLOSE_SUMMARY` or :data:`ON_ABANDON_SUMMARY`.
    """
    now = utc_now_iso()
    await session.execute(
        update(HuntTurnORM)
        .where(HuntTurnORM.run_id == run_id, HuntTurnORM.state == TurnState.QUEUED.value)
        .values(state=TurnState.CANCELLED.value)
    )
    await session.execute(
        update(HuntTurnORM)
        .where(HuntTurnORM.run_id == run_id, HuntTurnORM.state == TurnState.RUNNING.value)
        .values(cancel_requested=True)
    )
    await session.execute(
        update(HuntTaskORM)
        .where(HuntTaskORM.run_id == run_id, HuntTaskORM.status.in_(_OPEN_TASK_STATUSES))
        .values(
            status=TaskStatus.DISCARDED.value,
            closed_at=now,
            updated_at=now,
            summary=summary,
            agent_state=None,
        )
    )


async def _discard_created_resources(session: AsyncSession, run_id: str) -> None:
    """Delete the run's self-cleanup rows (``hunt_created_resources``).

    Runs INSIDE the caller's close/abandon transaction through
    :meth:`SelfCleanup.discard_run`: a reverted close keeps the rows, and a
    finished run can never approve a ``DELETE`` again. A missing table (a
    database this hook never created the pwnagent schema on) reads as nothing
    to discard: the close itself must never fail over it.
    """
    from pwnproxy.services.pwnagent.self_cleanup import SelfCleanup

    try:
        await SelfCleanup(lambda: None).discard_run(session, run_id)
    except Exception:
        logger.warning(
            "self-cleanup rows of run %s could not be discarded", run_id, exc_info=True
        )


async def pwnagent_on_close(session: Any, run_id: str, status: str) -> None:
    """hunt's ``on_close`` hook (D17) plus the run-closed notification (D10).

    Args:
        session: The live ``AsyncSession`` of hunt's own ``close_run``
            transaction, despite :mod:`pwnproxy.services.hunt.hooks`'s own
            type alias naming this parameter ``conn`` -- see the module
            docstring for how this was confirmed.
        run_id: The run that just closed.
        status: The terminal status the run closed into.
    """
    await _discard_run_tasks_and_turns(session, run_id, summary=ON_CLOSE_SUMMARY)
    # Self-cleanup memory: the run is over, so its recorded creations are
    # never a DELETE approval source again. Deleted in THIS transaction,
    # like the tasks above (a reverted close keeps them).
    await _discard_created_resources(session, run_id)
    # Outbound notice (D10): record pending outbox rows in THIS transaction
    # (no network, no second session) -- delivery happens on the next poll or
    # the restart sweep. A failure here is logged and never rolls back the
    # close: the notice is best effort, the human decision is not.
    try:
        from pwnproxy.services.pwnagent.notifications import notify_run_closed

        await notify_run_closed(session, run_id=run_id, status=status)
    except Exception:
        logger.warning("run_closed notification could not be recorded", exc_info=True)


async def pwnagent_on_abandon(session: Any, run_id: str) -> None:
    """hunt's ``on_abandon`` hook (D17): see the module docstring's close bullet.

    Args:
        session: The live ``AsyncSession`` of hunt's own abandonment
            transaction; see :func:`pwnagent_on_close`'s docstring for why
            this is an ORM session, not a raw connection.
        run_id: The run that just got abandoned.
    """
    await _discard_run_tasks_and_turns(session, run_id, summary=ON_ABANDON_SUMMARY)
    await _discard_created_resources(session, run_id)


async def pwnagent_can_abandon(
    run_id: str, *, get_hunt_engine: Callable[[], AsyncEngine | None]
) -> bool:
    """hunt's ``can_abandon`` hook (D17): veto when a question awaits a human.

    Takes *get_hunt_engine* as an explicit keyword argument (rather than
    closing over it itself) so this function is directly unit-testable
    against a real engine with no registry involved; see
    :func:`register_pwnagent_hooks` for the single-argument closure hunt's
    registry actually calls.

    Args:
        run_id: The run hunt's lazy abandonment sweep (D3.1) wants to abandon.
        get_hunt_engine: Resolves the active session's shared hunt/pwnagent
            engine at call time -- the same resolution shape as
            :meth:`pwnproxy.services.session.manager.SessionManager.get_hunt_engine`.
            Hooks are registered once, at app lifespan scope, not per
            session (:mod:`pwnproxy.services.hunt.hooks`'s own module
            docstring), so this is resolved fresh on every call rather than
            captured once.

    Returns:
        ``False`` (veto the abandonment) iff at least one task ANYWHERE in
        the active session (not only in *run_id* -- see the module
        docstring's "Veto" section for why) is ``awaiting_human`` with a
        non-``NULL`` ``agent_state``, OR *run_id* is a pwnagent run in a
        mode the supervisor drives (:func:`_supervised_mode`: ``ask_me`` /
        ``yolo``) -- such a run is the supervisor's to pause, never hunt's
        inactivity sweep (see the module docstring's "Veto" section).
        ``True`` (never veto) in every other case, INCLUDING when
        *get_hunt_engine* returns ``None`` (no active session) -- a purely
        defensive branch: in real operation, a ``running`` hunt run (the
        only kind the lazy sweep ever considers abandoning) always implies
        a non-``None`` hunt engine, since both share the one engine the
        active session points at (D1).
    """
    engine = get_hunt_engine()
    if engine is None:
        logger.debug(
            "pwnagent_can_abandon: no active hunt engine, not vetoing abandonment of run %s",
            run_id,
        )
        return True
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with factory() as session:
        # An autonomous run the supervisor governs is never abandoned by the
        # inactivity sweep: the supervisor pauses it by its own limits. Scoped
        # to *run_id* itself, unlike the session-wide human-question veto below.
        eligible = (
            select(HuntRunORM.run_mode)
            .where(
                HuntRunORM.id == run_id,
                HuntRunORM.origin == HuntRunOrigin.PWNAGENT.value,
            )
            .limit(1)
        )
        run_mode = await session.scalar(eligible)
        if run_mode is not None and _supervised_mode(run_mode):
            return False
        # Deliberately NO ``HuntTaskORM.run_id == run_id`` filter here -- see
        # this function's own docstring and the module docstring's "Veto"
        # section: D17 vetoes on a task ``awaiting_human`` in ANY run of the
        # session this engine belongs to, not only in *run_id* itself.
        blocking_task_id = await session.scalar(
            select(HuntTaskORM.id)
            .where(
                HuntTaskORM.status == TaskStatus.AWAITING_HUMAN.value,
                HuntTaskORM.agent_state.is_not(None),
            )
            .limit(1)
        )
    return blocking_task_id is None


def register_pwnagent_hooks(get_hunt_engine: Callable[[], AsyncEngine | None]) -> None:
    """Register pwnagent's D17 hooks against hunt's lifecycle registry (task 2.5).

    Registering under :data:`CONSUMER_NAME` a second time (an app
    reload/restart) replaces the previous registration -- idempotent, same
    as :func:`~pwnproxy.services.hunt.hooks.register_run_hooks` itself
    already guarantees.

    This function only REGISTERS. The actual call is wired in
    ``apps/api/server.py``'s ``start_api_server()`` -- see the module
    docstring for exactly where and why.

    Args:
        get_hunt_engine: Resolves the active session's shared hunt/pwnagent
            engine at call time; see :func:`pwnagent_can_abandon`'s own
            docstring for why this must be an injected resolver rather than
            a captured engine instance.
    """

    async def _can_abandon(run_id: str) -> bool:
        return await pwnagent_can_abandon(run_id, get_hunt_engine=get_hunt_engine)

    hunt_hooks.register_run_hooks(
        CONSUMER_NAME,
        can_abandon=_can_abandon,
        on_close=pwnagent_on_close,
        on_abandon=pwnagent_on_abandon,
    )
