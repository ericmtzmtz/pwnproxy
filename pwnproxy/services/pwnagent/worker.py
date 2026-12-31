"""The turn worker: claim turns, run them, brake, and follow up (C2).

:class:`PwnAgentWorker` is the host loop the other C2 pieces plug into:

1. Poll ``claim_turn``; when nothing is queued, sweep for hunt approvals
   decided without a reflected turn and enqueue ``approval_decided`` turns
   (hunt has no decided-hook; this poll is that mechanism).
2. Brake-check the claimed turn: engaged brake cancels it outright, except
   a ``human_message`` turn, which always runs -- a human message is what
   the brake is waiting for.
3. Run the turn (:func:`~pwnproxy.services.pwnagent.turn.run_turn`) under
   the turn timeout and the per-turn cost cap, watched by a small observer
   task that cuts the turn on ``cancel_requested`` or a session change.
4. ``finish_turn`` with the turn's accounted cost, re-check the brake
   (engaging it the first time a limit is crossed) and, when still
   unbraked, enqueue one ``task_result`` turn per task that ended.

The poll loop and the cancel observer run as background tasks tracked by
the session's :class:`TaskStore`, so ``cancel_all()`` (session switch,
shutdown) cancels them and waits, bounded, for their cleanup. Nothing here
serves HTTP: the worker is started and driven in-process (Lote D wires it
to the session lifecycle).
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
from collections.abc import Callable, Mapping
from typing import Any

from sqlalchemy.ext.asyncio import AsyncEngine

from pwnproxy.services.agents.storage import AgentsStorage
from pwnproxy.services.hunt.service import HuntService
from pwnproxy.services.pwnagent.brake import brake_status, engage_brake
from pwnproxy.services.pwnagent.config import PwnAgentConfig
from pwnproxy.services.pwnagent.loop import LoopLimits
from pwnproxy.services.pwnagent.metering import MeteredLLM, TurnCostCapReached
from pwnproxy.services.pwnagent.orchestrator import OrchestratorDeps
from pwnproxy.services.pwnagent.service import PwnAgentRunTerminal, PwnAgentService
from pwnproxy.services.pwnagent.tool_contract import AgentLLM, ToolDefinition
from pwnproxy.services.pwnagent.turn import TurnRunResult, run_turn
from pwnproxy.services.session.manager import ScopeConfig, SessionManager
from pwnproxy.services.session.store import TaskStore

logger = logging.getLogger(__name__)


def _pending_kind(task_item: Mapping[str, Any]) -> str | None:
    """The saved ``pending.kind`` of a task item, or ``None`` when not paused."""
    state = task_item.get("agent_state")
    if not isinstance(state, Mapping):
        return None
    pending = state.get("pending")
    if not isinstance(pending, Mapping):
        return None
    kind = pending.get("kind")
    return kind if isinstance(kind, str) else None


class PwnAgentWorker:
    """Poll-claim-run loop for one session's pwnagent turns (C2, tasks 3.4-3.7).

    Args:
        service: The pwnagent board service of the active session.
        hunt: The hunt service over the same engine (approvals, runs).
        agents: The role catalog (prompts, skills, per-tool modes).
        get_scope: The live scope **provider** (``SessionManager.get_scope``)
            handed to the orchestrator and the loops. Never an instance: the
            session scope is replaced on every edit or session switch, and
            every decision must read the scope in force at that moment.
        llm: The model client; each turn wraps it in a
            :class:`~pwnproxy.services.pwnagent.metering.MeteredLLM` capped
            at ``config.max_cost_per_turn_usd``.
        config: The ``[pwnagent]`` brakes (steps, costs, timeout, turns).
        task_store: Owns the worker's background tasks, so a session switch
            or shutdown cancels them via ``cancel_all()``.
        session_manager: Read for the active session name (a change mid-turn
            cuts the turn) and its hunt engine (the brake's input).
        registry: The closed tool registry for specialist loops, as built by
            ``build_tool_registry(api)`` (tool_contract) over the session's
            in-process API. Optional -- the production wiring (Lote D) owns
            that client; ``None`` runs loops with only ``finish_task``.
        poll_interval_s: Idle/cancel-observer polling interval, in seconds.
    """

    def __init__(
        self,
        *,
        service: PwnAgentService,
        hunt: HuntService,
        agents: AgentsStorage,
        get_scope: Callable[[], ScopeConfig],
        llm: AgentLLM,
        config: PwnAgentConfig,
        task_store: TaskStore,
        session_manager: SessionManager,
        registry: Mapping[str, ToolDefinition] | None = None,
        poll_interval_s: float = 1.0,
    ) -> None:
        self._service = service
        self._hunt = hunt
        self._agents = agents
        self._get_scope = get_scope
        self._llm = llm
        self._config = config
        self._task_store = task_store
        self._session_manager = session_manager
        self._registry = registry
        self._poll_interval_s = poll_interval_s
        self._stop = asyncio.Event()
        self._running = False
        self._enqueued_approvals: set[tuple[str, str]] = set()

    # -- lifecycle ------------------------------------------------------------

    async def start(self) -> None:
        """Start the poll loop as a tracked background task (idempotent)."""
        if self._running:
            return
        self._stop = asyncio.Event()
        self._running = True
        self._task_store.track("pwnagent-worker", self._poll_loop())

    async def stop(self) -> None:
        """Stop polling; turns already running are NOT cancelled here.

        Cancelling in-flight turns is the session switch/shutdown path
        (``TaskStore.cancel_all``), which also waits for their cleanup.
        """
        self._running = False
        self._stop.set()

    async def on_session_activated(self) -> None:
        """Cold start / session switch (task 3.6): recover, then (re)start polling."""
        await self._service.recover_interrupted()
        if self._running:
            await self.stop()
        await self.start()

    # -- helpers ---------------------------------------------------------------

    def _engine(self) -> AsyncEngine | None:
        """The session's shared hunt/pwnagent engine (brake input)."""
        getter = getattr(self._session_manager, "get_hunt_engine", None)
        if callable(getter):
            engine = getter()
            return engine if isinstance(engine, AsyncEngine) else None
        engine = getattr(self._session_manager, "engine", None)
        return engine if isinstance(engine, AsyncEngine) else None

    def _session_changed(self, session_name: str | None) -> bool:
        return self._session_manager.active_name != session_name

    async def _idle_sleep(self) -> None:
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(self._stop.wait(), timeout=self._poll_interval_s)

    # -- poll loop ---------------------------------------------------------------

    async def _poll_loop(self) -> None:
        while not self._stop.is_set():
            try:
                await self._poll_once()
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("pwnagent worker poll iteration failed")
                await self._idle_sleep()

    async def _poll_once(self) -> None:
        """One iteration: claim and run at most one turn, or idle-sweep."""
        session_name = self._session_manager.active_name
        change = await self._service.claim_turn()
        if change is None:
            await self._enqueue_decided_approvals()
            await self._idle_sleep()
            return
        turn = change.item
        if self._session_changed(session_name):
            await self._finish_safely(turn["id"], state="cancelled", error="session changed")
            return
        await self._run_claimed_turn(turn, session_name=session_name)

    async def _enqueue_decided_approvals(self) -> None:
        """Enqueue ``approval_decided`` for decided approvals with no turn yet.

        ``enqueue_turn`` coalesces into an already-queued turn of the run,
        and this worker additionally remembers what it already enqueued, so
        a decided approval produces exactly one follow-up turn per run
        until the task actually pauses again.
        """
        runs = (await self._hunt.list_runs(limit=100)).item["runs"]
        for run in runs:
            run_id = run["id"]
            tasks = (await self._service.list_tasks(run_id, status="awaiting_human")).item["tasks"]
            candidates = [t for t in tasks if _pending_kind(t) == "approval"]
            if not candidates:
                continue
            approvals = {
                str(row["id"]): row
                for row in (await self._hunt.list_approvals(run_id)).item["approvals"]
            }
            for task in candidates:
                question = await self._service.latest_question(task["id"])
                payload = question.item.get("payload") if question is not None else None
                approval_id = payload.get("approval_id") if isinstance(payload, Mapping) else None
                if approval_id is None:
                    continue
                row = approvals.get(str(approval_id))
                if row is None or row["status"] == "pending":
                    continue
                key = (run_id, str(approval_id))
                if key in self._enqueued_approvals:
                    continue
                self._enqueued_approvals.add(key)
                try:
                    await self._service.enqueue_turn(
                        run_id, trigger="approval_decided", trigger_ref=str(approval_id)
                    )
                except PwnAgentRunTerminal:
                    logger.info("run %s already terminal; approval %s left alone", run_id, approval_id)

    async def _run_claimed_turn(self, turn: dict[str, Any], *, session_name: str | None) -> None:
        turn_id = int(turn["id"])
        run_id = str(turn["run_id"])
        trigger = str(turn["trigger"])
        trigger_ref = turn.get("trigger_ref")
        engine = self._engine()
        if engine is None:
            await self._finish_safely(turn_id, state="failed", error="no hunt engine")
            return

        status = await brake_status(engine, run_id, self._config)
        if status.engaged and trigger != "human_message":
            await self._service.finish_turn(turn_id, state="cancelled")
            return

        result, cut_error, cut_state = await self._execute_turn(
            turn_id=turn_id, run_id=run_id, trigger=trigger, trigger_ref=trigger_ref, session_name=session_name
        )
        if result is None:
            # The turn was cut inside _execute_turn (timeout / cost cap /
            # cancel / session change); it already cleaned up after itself.
            logger.info("turn %s cut (%s, %s)", turn_id, cut_state, cut_error)
            return

        await self._service.finish_turn(
            turn_id,
            state="failed" if result.failed else "done",
            cost=result.cost_usd,
            cost_unknown_calls=result.cost_unknown_calls,
            model=result.model,
            error=result.error,
        )

        # The brake is re-checked after EVERY finished turn, failed or not.
        # brake_status reports a crossed limit as due != None with
        # engaged=False (the question has not been asked yet), and an
        # already-asked brake as engaged=True with due=None -- so "just
        # crossed" keys on due, which is also what engage_brake accepts.
        status = await brake_status(engine, run_id, self._config)
        brake_active = status.engaged or status.due is not None
        if status.due is not None:
            await engage_brake(self._service, status, run_id)
        if not brake_active and not result.failed and result.any_task_ended:
            for task_id in result.ended_task_ids:
                await self._service.enqueue_turn(run_id, trigger="task_result", trigger_ref=task_id)

    async def _finish_safely(self, turn_id: int, *, state: str, error: str | None = None) -> None:
        try:
            await self._service.finish_turn(turn_id, state=state, error=error)
        except Exception:
            logger.warning("could not finish turn %s as %s", turn_id, state, exc_info=True)

    async def _execute_turn(
        self, *, turn_id: int, run_id: str, trigger: str, trigger_ref: str | None, session_name: str | None
    ) -> tuple[TurnRunResult | None, str | None, str | None]:
        """Run one turn under timeout + cost cap, with the cancel observer.

        Returns ``(result, None, None)`` when the turn ran to completion,
        or ``(None, error, state)`` when it was cut -- in which case the
        cleanup (release, system message, finish) has already happened.
        """
        metered = MeteredLLM(self._llm, cap_usd=self._config.max_cost_per_turn_usd)
        deps = OrchestratorDeps(
            pwnagent=self._service,
            hunt=self._hunt,
            agents=self._agents,
            get_scope=self._get_scope,
        )
        limits = LoopLimits(
            max_steps=self._config.max_steps,
            max_cost_usd=self._config.max_cost_per_task_usd,
        )
        turn_task = asyncio.create_task(
            run_turn(
                deps,
                metered,
                run_id=run_id,
                trigger=trigger,
                trigger_ref=trigger_ref,
                limits=limits,
                max_parallel_tasks=self._config.max_parallel_tasks,
                registry=self._registry,
                turn_id=turn_id,
            )
        )
        cut: dict[str, tuple[str, str]] = {}

        async def _watch() -> None:
            while not turn_task.done():
                await asyncio.sleep(self._poll_interval_s)
                if self._session_changed(session_name):
                    cut["value"] = ("session changed", "cancelled")
                    turn_task.cancel()
                    return
                try:
                    current = (await self._service.get_turn(turn_id)).item
                except Exception:
                    logger.warning("cancel observer could not read turn %s", turn_id, exc_info=True)
                    continue
                if current["cancel_requested"]:
                    cut["value"] = ("turn cancelled", "cancelled")
                    turn_task.cancel()
                    return

        watcher = asyncio.create_task(_watch())
        try:
            result = await asyncio.wait_for(
                asyncio.shield(turn_task), timeout=self._config.turn_timeout_s
            )
            return result, None, None
        except TurnCostCapReached:
            await self._cut_turn(run_id, turn_id, "turn cost cap", "failed", metered)
            return None, "turn cost cap", "failed"
        except TimeoutError:
            turn_task.cancel()
            await asyncio.gather(turn_task, return_exceptions=True)
            await self._cut_turn(run_id, turn_id, "turn timeout", "failed", metered)
            return None, "turn timeout", "failed"
        except asyncio.CancelledError:
            if "value" not in cut:
                raise
            error, state = cut["value"]
            await asyncio.gather(turn_task, return_exceptions=True)
            await self._cut_turn(run_id, turn_id, error, state, metered)
            return None, error, state
        finally:
            watcher.cancel()
            await asyncio.gather(watcher, return_exceptions=True)

    async def _cut_turn(
        self, run_id: str, turn_id: int, error: str, state: str, metered: MeteredLLM
    ) -> None:
        """Shared cleanup for timeout / cost cap / cancel / session change."""
        try:
            await self._service.release_tasks(run_id)
        except Exception:
            logger.warning("release_tasks failed while cutting turn %s", turn_id, exc_info=True)
        try:
            await self._service.post_message(
                run_id,
                author_kind="system",
                author="pwnagent-worker",
                kind="system",
                body=error,
                task_id=None,
            )
        except PwnAgentRunTerminal:
            logger.info("run %s already terminal; cut notice for turn %s not posted", run_id, turn_id)
        except Exception:
            logger.warning("cut notice for turn %s could not be posted", turn_id, exc_info=True)
        try:
            await self._service.finish_turn(
                turn_id,
                state=state,
                cost=metered.known_cost_usd,
                cost_unknown_calls=metered.unknown_calls,
                model=metered.model,
                error=error,
            )
        except Exception:
            logger.warning("could not finish cut turn %s as %s", turn_id, state, exc_info=True)
        # A cut turn still spent money: re-check the brake exactly like the
        # normal close path does, or a run whose turns keep getting cut
        # would never trip it. Failure here must not mask the cut itself.
        try:
            engine = self._engine()
            if engine is None:
                logger.warning("no hunt engine while cutting turn %s; brake not re-checked", turn_id)
            else:
                status = await brake_status(engine, run_id, self._config)
                if status.due is not None:
                    await engage_brake(self._service, status, run_id)
        except Exception:
            logger.warning("brake check failed while cutting turn %s", turn_id, exc_info=True)


__all__ = ["PwnAgentWorker"]
