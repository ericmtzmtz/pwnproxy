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
serves HTTP: the worker is started and driven in-process (Lot D wires it
to the session lifecycle).
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import logging
import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncEngine

from pwnproxy.services.agents.storage import AgentsStorage
from pwnproxy.services.hunt.service import (
    APPROVAL_DECIDER_ORCHESTRATOR,
    HuntApprovalConflict,
    HuntApprovalNotFound,
    HuntService,
)
from pwnproxy.services.pwnagent.autonomy import PauseRefused, pause_run
from pwnproxy.services.pwnagent.brake import (
    brake_status,
    engage_brake,
    post_cost_brake_notice,
)
from pwnproxy.services.pwnagent.config import PwnAgentConfig
from pwnproxy.services.pwnagent.coverage import collect_coverage
from pwnproxy.services.pwnagent.events_bus import publish_hunt_events
from pwnproxy.services.pwnagent.limit_guard import PAUSE_BY_LIMIT, LimitReached, reached_limit
from pwnproxy.services.pwnagent.loop import LoopLimits
from pwnproxy.services.pwnagent.metering import MeteredLLM, RunLimitReached, TurnCostCapReached
from pwnproxy.services.pwnagent.orchestrator import OrchestratorDeps, _open_question_items
from pwnproxy.services.pwnagent.person_replies import read_waiting_person_messages
from pwnproxy.services.pwnagent.resume import latest_approval_question
from pwnproxy.services.pwnagent.run_limits import MODE_ASK_ME, MODE_YOLO
from pwnproxy.services.pwnagent.run_progress import (
    ProgressMark,
    collect_progress,
    made_progress,
)
from pwnproxy.services.pwnagent.run_usage import read_run_usage
from pwnproxy.services.pwnagent.service import PwnAgentRunTerminal, PwnAgentService
from pwnproxy.services.pwnagent.session_identity import captured_identities_for_session
from pwnproxy.services.pwnagent.supervisor import (
    ACTION_ENQUEUE,
    ACTION_PAUSE,
    ACTION_WAIT,
    CLASS_NEUTRAL,
    NEXT_KIND_CONTINUE,
    REASON_NEW_WORK,
    SupervisorState,
    backoff_s,
    classify_turn,
    decide,
    ensure_supervisor_table,
    load_state,
    observe,
    only_person_left,
    save_state,
)
from pwnproxy.services.pwnagent.supervisor import (
    ACTIVE_STATUSES as SUPERVISOR_ACTIVE_STATUSES,
)
from pwnproxy.services.pwnagent.tool_contract import AgentLLM, ToolDefinition
from pwnproxy.services.pwnagent.turn import TurnRunResult, run_turn
from pwnproxy.services.pwnagent.turn_lock import TurnLock, build_turn_lock
from pwnproxy.services.session.manager import ScopeConfig, SessionManager
from pwnproxy.services.session.store import TaskStore

logger = logging.getLogger(__name__)

#: How long one claim attempt holds the D16 turn lock, in seconds. Short on
#: purpose (see ``PwnAgentWorker.turn_lock_ttl_s``): the lock is held only
#: around ``claim_turn()``, never around the turn it claimed, and the DB's
#: conditional ``UPDATE`` is what guarantees one winner.
TURN_LOCK_TTL_S = 5.0

#: Seconds between mid-turn usage checkpoints when no new model call landed
#: (the observer also checkpoints immediately whenever ``metered.calls``
#: changed, so a busy turn writes more often). Short enough that a crash
#: loses little working time, long enough that an idle turn is not writing
#: to the database on every poll.
CHECKPOINT_INTERVAL_S = 15.0

#: ``decision_reason`` the recovery writes when it rejects an approval whose
#: orchestrator decision never landed (the turn was cut or the process died).
#: Fixed text, so a person reading the board knows the specialist may ask again.
ORPHANED_APPROVAL_REASON = (
    "The turn ended before the orchestrator decided; ask again if it is still needed"
)

#: The supervisor's own pace on the idle poll: at most one supervisory pass
#: per interval, in seconds (monotonic clock). Without it an idle poll would
#: read every open run's coverage and board on every iteration.
SUPERVISOR_POLL_INTERVAL_S = 5.0

#: Page size of the turn-notice walk over a run's chat, and the cap on the
#: walk itself (a runaway guard only, way past any real run's chat).
_MESSAGE_WALK_PAGE = 500
_MESSAGE_WALK_PAGES = 500

#: ``author`` of the system messages this worker posts about its own turns.
TURN_NOTICE_AUTHOR = "pwnagent-worker"


def _is_turn_notice(message: Any) -> bool:
    """Whether *message* is one of this worker's own turn notices."""
    if not isinstance(message, dict):
        return False
    payload = message.get("payload")
    if message.get("author_kind") != "system" or not isinstance(payload, Mapping):
        return False
    return "notice" in payload


def _notice_message_id(message: Any) -> int | None:
    """The ``message_id`` a turn notice names, or ``None``."""
    if not isinstance(message, dict):
        return None
    if not _is_turn_notice(message):
        return None
    payload = message.get("payload")
    if not isinstance(payload, Mapping):
        return None
    value = payload.get("message_id")
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    return None


def _before_turn(message: Mapping[str, Any], started_at: str) -> bool:
    """Whether *message* was posted BEFORE the turn that started at *started_at*.

    Both timestamps are parsed as instants, never compared as text; a
    message whose timestamp cannot be read is left out (it cannot be proven
    to predate the turn).
    """
    from pwnproxy.services.pwnagent.run_usage import _parse_instant

    raw_ts = message.get("ts")
    posted = _parse_instant(raw_ts if isinstance(raw_ts, str) else None)
    started = _parse_instant(started_at)
    if posted is None or started is None:
        return False
    return posted < started


def _db_digest(db_path: str | None) -> str:
    """A short digest of the session's ``hunt.db`` path, or ``""`` when unknown.

    Used to qualify a lock key or presence channel by the database it really
    describes: two installations with a session of the same name in different
    homes must not share one. The path itself is never written in clear.
    """
    if not db_path:
        return ""
    return hashlib.sha256(str(db_path).encode("utf-8")).hexdigest()[:12]


def _limit_cut_text(reached_text: str | None, cut_value: tuple[str, str] | None) -> str:
    """The cut error and system text of a turn cut by one of the run's limits.

    When the hook reached a limit in this turn (or the first check could not
    measure the run), its text wins whatever the pause attempt did
    (``PauseRefused``, a pause that failed, or a pause ran first): the turn's
    error and its one system notice are that text. Without one (the worker
    saw the run paused first) the observer's own reason stands.
    """
    if reached_text is not None:
        return reached_text
    if cut_value is not None:
        return cut_value[0]
    return "run paused"


def _next_is_due(state: SupervisorState) -> bool:
    """Whether *state* stores a pending step whose ``next_at`` has passed."""
    if not state.next_at:
        return False
    try:
        due = datetime.fromisoformat(str(state.next_at))
    except (TypeError, ValueError):
        return False
    if due.tzinfo is None:
        due = due.replace(tzinfo=UTC)
    return due <= datetime.now(UTC)


def _cleared_next(state: SupervisorState) -> SupervisorState:
    """*state* with the pending ``next_*`` step cleared (nothing due).

    Used after the action the step asked for landed (the turn was enqueued,
    the run was paused): a second pass must not repeat it. ``idle_turns``,
    ``retries``, ``waiting``, ``evaluated_turn_id`` and ``progress_mark`` are
    kept -- only the due step is cleared.
    """
    return replace(state, next_kind=None, next_at=None, next_reason=None)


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
            in-process API. Optional -- the production wiring (Lot D) owns
            that client; ``None`` runs loops with only ``finish_task``.
        turn_lock: The D16 turn lock (an accelerator, never the truth: the
            DB's conditional ``UPDATE`` in ``claim_turn`` still decides
            uniqueness). Built from ``config`` when omitted.
        turn_lock_ttl_s: How long the turn lock is held per claim attempt,
            in seconds. Bounded to a short value on purpose: the lock only
            covers the ``claim_turn`` call, so a generous TTL would slow down
            the recovery of a process that died mid-claim.
        poll_interval_s: Idle/cancel-observer polling interval, in seconds.
        list_findings: Reader of the session's stored findings for the
            orchestrator digest (F8), called with the row limit to read and
            returning ``(rows, total)``: ``FindingStorage.digest_rows`` is
            the production value. ``None`` (the default) means the digest
            carries no findings.
        list_finding_evidence: Reader of the session's findings WITH their
            timestamps for the repeat cutoff (D11)::meth:`FindingStorage
            .evidence_rows` is the production value. ``None`` falls back to
            ``list_findings`` (the cutoff then cannot date a finding inside a
            task's window).
        hook_bus: The session's ``HookBus``, for the ``hunt.event`` rows a
            turn's write mirrors (D14; e.g. the ``awaiting_approval`` event of
            an approval a specialist asked for). ``None`` (the default)
            publishes nothing.
        launch_map: Optional map bootstrap of a ``kickoff`` turn: an
            ``async callable(run_id: str)`` answering a
            :class:`~pwnproxy.services.pwnagent.map_bootstrap.MapOutcome`.
            Production binds :func:`~pwnproxy.services.pwnagent.map_bootstrap.
            ensure_map_before_turn` to the app, the shared task runner and the
            session's live scope. ``None`` (the default) means a kickoff does
            no map work at all.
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
        turn_lock: TurnLock | None = None,
        turn_lock_ttl_s: float = TURN_LOCK_TTL_S,
        external_provider: Callable[[], Mapping[str, ToolDefinition]] | None = None,
        poll_interval_s: float = 1.0,
        get_policies: Callable[[], Awaitable[list[Any]]] | None = None,
        lessons: Any = None,
        list_findings: Callable[[int], Awaitable[tuple[list[dict[str, Any]], int]]] | None = None,
        list_finding_evidence: Callable[[int], Awaitable[list[dict[str, Any]]]] | None = None,
        hook_bus: Any = None,
        launch_map: Callable[..., Awaitable[Any]] | None = None,
        self_cleanup: Any = None,
    ) -> None:
        self._service = service
        self._hunt = hunt
        self._agents = agents
        self._lessons = lessons
        self._list_findings = list_findings
        self._list_finding_evidence = list_finding_evidence
        self._get_scope = get_scope
        self._llm = llm
        self._config = config
        self._task_store = task_store
        self._session_manager = session_manager
        self._hook_bus = hook_bus
        #: Self-cleanup memory handed to every specialist loop this worker
        #: turns (``None`` leaves every approval pausing as before).
        self._self_cleanup = self_cleanup
        #: Optional map bootstrap of a ``kickoff`` turn (see
        #: :mod:`pwnproxy.services.pwnagent.map_bootstrap`). ``None`` (the
        #: default) leaves every kickoff exactly as it was.
        self._launch_map = launch_map
        self._registry = registry
        self._turn_lock: TurnLock = turn_lock if turn_lock is not None else build_turn_lock(config)
        self._turn_lock_ttl_s = turn_lock_ttl_s
        self._external_provider = external_provider
        self._poll_interval_s = poll_interval_s
        self._get_policies = get_policies
        self._stop = asyncio.Event()
        self._running = False
        self._enqueued_approvals: set[tuple[str, str]] = set()
        # Monotonic instant of the last supervisor pass on the idle poll
        # (``_supervise_open_runs``); ``None`` means never ran.
        self._supervisor_last_pass_at: float | None = None
        # How many model calls the last completed turn sent: set at the end
        # of _execute_turn (the caller reads it to close the turn with
        # ``llm_calls``). A cut turn reports its own count through ``metered``.
        self._last_turn_calls = 0

    # -- lifecycle ------------------------------------------------------------

    async def start(self) -> None:
        """Start the poll loop and the notification loop as tracked tasks (idempotent)."""
        if self._running:
            return
        self._stop = asyncio.Event()
        self._running = True
        self._task_store.track("pwnagent-worker", self._poll_loop())
        # ONE delivery loop, registered once: it creates the table, does the
        # startup sweep with ``recover_sending=True`` and then repeats every
        # interval with ``False``, independent of the turn loop so a long turn
        # (or a queue of them) never delays an alert. One task id means a poll
        # never replaces a delivery that is in flight.
        self._task_store.track("pwnagent-notifications", self._notification_loop())

    async def stop(self) -> None:
        """Stop polling and the notification loop; in-flight turns are NOT cancelled here.

        Cancelling in-flight turns is the session switch/shutdown path
        (``TaskStore.cancel_all``), which also waits for their cleanup.
        """
        self._running = False
        self._stop.set()

    def _get_cartographer(self) -> Any:
        """Cartographer storage of the active session (design D6), or ``None``.

        Reads the engine on every call: the session switch replaces it.
        Building a :class:`CartographerStorage` over the engine is cheap (it
        holds only the session factory); the reader opens its own session.
        """
        getter = getattr(self._session_manager, "get_cartographer_engine", None)
        raw = getter() if callable(getter) else None
        if not isinstance(raw, AsyncEngine):
            return None
        from pwnproxy.services.cartographer.storage import CartographerStorage

        return CartographerStorage(raw)

    async def on_session_activated(self) -> None:
        """Cold start / session switch (task 3.6): recover, then (re)start polling."""
        # The notifications table must exist BEFORE recover_interrupted, which
        # now records turn_failed notices in its own transaction. A failure here
        # is logged and never blocks the activation.
        engine = self._engine()
        if engine is not None:
            from pwnproxy.services.pwnagent.notifications import ensure_notifications_table

            try:
                await ensure_notifications_table(engine)
            except Exception:  # noqa: BLE001 - a notice must never block activation
                logger.warning("could not create the notifications table", exc_info=True)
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

    def _publish_hunt_event_for(
        self, session_name: str | None
    ) -> Callable[[tuple[dict[str, Any], ...]], None]:
        """The turn's publisher of mirrored ``hunt_events`` rows (D14).

        Binds :func:`~pwnproxy.services.pwnagent.events_bus.publish_hunt_events`
        to this worker's bus and the session the turn belongs to (the same
        ``hook_bus`` + ``session_name`` the wiring gives ``on_change``), so a
        turn's writes announce themselves on ``hunt.event`` exactly like a
        REST route's. A worker without a bus (tests, builds without one)
        publishes nothing.
        """
        hook_bus = self._hook_bus
        if hook_bus is None:
            return lambda events: None

        def _publish(events: tuple[dict[str, Any], ...]) -> None:
            publish_hunt_events(hook_bus, session_id=session_name or "", events=events)

        return _publish

    async def _cartographer_map(self, host: str | None) -> dict[str, Any] | None:
        """Compact-source Cartographer map envelope for *host*, or ``None``.

        Reads the same projection ``GET /api/v1/cartographer/map`` publishes
        (``CartographerStorage.get_map``) from the session's cartographer
        engine; no engine (or any read failure) is simply "no map".
        """
        getter = getattr(self._session_manager, "get_cartographer_engine", None)
        engine = getter() if callable(getter) else None
        if not isinstance(engine, AsyncEngine):
            return None
        try:
            from pwnproxy.services.cartographer.storage import CartographerStorage

            envelope = await CartographerStorage(engine).get_map(host=host, limit=60)
        except Exception:
            logger.warning("could not read the cartographer map for host %s", host, exc_info=True)
            return None
        return envelope if isinstance(envelope, dict) else None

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

    def _turn_lock_key(self, session_name: str | None) -> str:
        """The D16 lock key for this session's ``hunt.db``.

        The session name alone is not unique across installations; the key is
        qualified by a short digest of the database path (never the path in
        clear), so two homes with a session of the same name do not contend
        for one key.
        """
        digest = _db_digest(self._engine_path())
        name = session_name or ""
        return f"pwnagent:turn:{name}:{digest}" if digest else f"pwnagent:turn:{name}"

    def _engine_path(self) -> str | None:
        """The absolute path of the session's ``hunt.db``, when the engine exposes one."""
        engine = self._engine()
        url = getattr(getattr(engine, "url", None), "database", None)
        if not url:
            return None
        return str(url)

    async def _poll_once(self) -> None:
        """One iteration: claim and run at most one turn, or idle-sweep.

        The D16 turn lock wraps ONLY the ``claim_turn`` call: it is taken,
        the conditional ``UPDATE`` is tried, and it is released BEFORE the
        turn runs (see the module docstring of
        :mod:`pwnproxy.services.pwnagent.turn_lock`). When the lock says
        another process holds the key, this poll skips the ``UPDATE``
        entirely. Correctness never depends on that answer -- the DB's
        ``claim_turn`` CAS is the truth and runs whenever the lock was
        granted or unavailable -- and holding the lock for the claim only
        means a long turn in one process cannot delay another run's claims.
        """
        session_name = self._session_manager.active_name
        lock_key = self._turn_lock_key(session_name)
        acquired = await self._turn_lock.try_acquire(lock_key, ttl_s=self._turn_lock_ttl_s)
        if not acquired:
            # Someone else holds it (or the lock is unavailable and the
            # in-process fallback already lost the race): skip this poll.
            await self._idle_sleep()
            return
        try:
            change = await self._service.claim_turn()
        finally:
            await self._turn_lock.release(lock_key)
        if change is None:
            await self._reject_orphaned_approvals()
            await self._enqueue_decided_approvals()
            await self._supervise_open_runs()
            await self._idle_sleep()
            return
        turn = change.item
        if self._session_changed(session_name):
            await self._finish_safely(turn["id"], state="cancelled", error="session changed")
            return
        await self._run_claimed_turn(turn, session_name=session_name)

    async def _notification_loop(self) -> None:
        """The D10 delivery loop: startup sweep, then a round every interval.

        Runs as its own tracked task (``pwnagent-notifications``) so it never
        waits for a turn: a question or approval that appears mid-turn is
        delivered while the turn is still blocked. The first round is the
        startup sweep (``recover_sending=True``): rows left ``sending`` by a
        dead process go out once. Later rounds pass ``recover_sending=False``
        and ``create_table=False`` (the table already exists; no ``create_all``
        or PRAGMA per round).

        A channel sleeping on a 300 s ``Retry-After`` must not hold the loop:
        every delivery round is its own child task, awaited at most
        ``poll_interval_s``, and new rounds keep starting while an older one is
        still waiting. The per-channel lock inside delivery skips the waiting
        channel and lets a NEW notice for any other channel go out right away.
        Only the startup step is special: it does the table creation and the
        ``recover_sending`` sweep first; no periodic round starts until it
        finished.
        One failed round is logged and the loop goes on; it stops with
        ``stop()`` and is cancelled on a session switch / shutdown by
        ``TaskStore.cancel_all`` -- the children are cancelled with it.
        """
        from pwnproxy.services.pwnagent.notifications import (
            deliver_pending_notifications,
            prepare_notification_delivery,
        )

        engine = self._engine()
        if engine is None:
            return
        rounds: list[asyncio.Task[None]] = []

        def _collect() -> None:
            for task in tuple(rounds):
                if not task.done():
                    continue
                rounds.remove(task)
                if not task.cancelled():
                    exc = task.exception()
                    if exc is not None:
                        logger.warning(
                            "pwnagent notification delivery round failed", exc_info=exc
                        )

        async def _startup_prepare() -> None:
            # The fast half of the startup sweep: create the table and return
            # the ``sending`` rows of a dead process to ``pending``. The actual
            # sends happen in the periodic rounds below, so a channel sleeping
            # on a Retry-After never holds the loop (and the startup step
            # itself takes milliseconds).
            await prepare_notification_delivery(engine, recover_sending=True)

        async def _periodic_round() -> None:
            await deliver_pending_notifications(engine, recover_sending=False, create_table=False)

        async def _stop_children() -> None:
            for task in rounds:
                if not task.done():
                    task.cancel()
            for task in rounds:
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await task

        startup = asyncio.create_task(_startup_prepare())
        rounds.append(startup)
        try:
            while not self._stop.is_set():
                _collect()
                # Once the startup preparation finished (the table exists and
                # the ``sending`` rows were recovered), every interval starts a
                # fresh delivery round -- even while an older one is still
                # waiting on a slow channel.
                if startup.done():
                    rounds.append(asyncio.create_task(_periodic_round()))
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(self._stop.wait(), timeout=self._poll_interval_s)
        except asyncio.CancelledError:
            await _stop_children()
            raise
        finally:
            await _stop_children()

    async def _reject_orphaned_approvals(self) -> None:
        """Reject orchestrator approvals this worker can no longer decide for.

        An approval whose ``decider`` is the orchestrator is decided inside the
        turn that asked for it. If that turn is cut (pause, a run limit, the
        turn timeout, a session change) or the process dies before the decision
        lands, the row stays ``pending`` with ``decider=orchestrator`` -- and a
        person is not allowed to decide it either (the decider rule). Nothing
        would ever move it again.

        On every idle pass, every ACTIVE run (``running``/``awaiting_approval``,
        never a paused or terminal one) with NO turn in state ``running`` and a
        still-pending orchestrator approval gets it REJECTED here, with
        :data:`ORPHANED_APPROVAL_REASON`. Rejecting is the safe direction: no
        sensitive call runs, and the specialist is told so it may ask again.
        The ``approval_decided`` sweep (:meth:`_enqueue_decided_approvals`) then
        queues the follow-up turn and the specialist continues with the
        rejection.

        The turn check is re-read right before each decision, so an approval
        whose turn is still running -- or that a live turn of another process
        claims first -- is left alone. Iterates approvals, not tasks. A
        conflict (someone decided meanwhile) is logged and skipped; one failing
        run never stops the others.
        """
        try:
            runs = (await self._hunt.list_runs(limit=100)).item["runs"]
        except Exception:
            logger.warning("could not list runs to recover orphaned approvals", exc_info=True)
            return
        for run in runs:
            run_id = str(run["id"])
            if run.get("status") not in ("running", "awaiting_approval"):
                continue
            try:
                approvals = (await self._hunt.list_approvals(run_id)).item["approvals"]
                if not any(
                    row.get("status") == "pending"
                    and row.get("decider") == APPROVAL_DECIDER_ORCHESTRATOR
                    for row in approvals
                ):
                    continue
                if await self._run_has_running_turn(run_id):
                    continue
                for row in approvals:
                    if row.get("status") != "pending":
                        continue
                    if row.get("decider") != APPROVAL_DECIDER_ORCHESTRATOR:
                        continue
                    # Re-read right before rejecting: a turn that started since
                    # the check above is the one that decides it.
                    if await self._run_has_running_turn(run_id):
                        break
                    await self._reject_orphaned_approval(row)
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.warning(
                    "could not recover orphaned approvals of run %s", run_id, exc_info=True
                )

    async def _run_has_running_turn(self, run_id: str) -> bool:
        """Whether *run_id* has a turn in state ``running`` right now."""
        from pwnproxy.services.pwnagent.storage import HuntTurnORM

        engine = self._engine()
        if engine is None:
            logger.warning("no hunt engine to check the running turn of run %s", run_id)
            return True
        async with engine.connect() as conn:
            found = await conn.scalar(
                select(HuntTurnORM.id)
                .where(
                    HuntTurnORM.run_id == run_id,
                    HuntTurnORM.state == "running",
                )
                .limit(1)
            )
        return found is not None

    async def _reject_orphaned_approval(self, approval: Mapping[str, Any]) -> None:
        """Reject one orphaned approval and publish the events of that decision."""
        approval_id = int(approval["id"])
        session_name = self._session_manager.active_name
        try:
            change = await self._hunt.decide_approval(
                approval_id,
                decision="rejected",
                decided_by=APPROVAL_DECIDER_ORCHESTRATOR,
                decision_reason=ORPHANED_APPROVAL_REASON,
            )
        except (HuntApprovalConflict, HuntApprovalNotFound) as exc:
            logger.info(
                "orphaned approval %s was decided meanwhile; left alone (%s)",
                approval_id,
                exc,
            )
            return
        self._publish_hunt_event_for(session_name)(change.events)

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
                question = await latest_approval_question(self._service, task["id"])
                payload = question.get("payload") if question is not None else None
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

    async def _supervise_open_runs(self) -> None:
        """Supervisor pass over this session's open runs on the idle poll.

        Runs when nothing was claimed: it is what covers a process restart
        (the finished turn of the old process is judged here) and a turn cut
        without a follow-up. At most one pass every
        ``SUPERVISOR_POLL_INTERVAL_S`` seconds (monotonic clock): the open-run
        read is cheap, but each run's board and coverage are not.

        Never supervises after a session switch: the session name is checked
        before every run (same rule as the rest of the worker).
        """
        now = time.monotonic()
        last = self._supervisor_last_pass_at
        if last is not None and now - last < SUPERVISOR_POLL_INTERVAL_S:
            return
        self._supervisor_last_pass_at = now
        session_name = self._session_manager.active_name
        try:
            runs = (await self._hunt.list_runs(limit=100)).item["runs"]
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.warning("could not list runs to supervise", exc_info=True)
            return
        for run in runs:
            if self._session_changed(session_name):
                return
            try:
                await self._supervise_run(run)
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.warning(
                    "could not supervise run %s", run.get("id"), exc_info=True
                )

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

        if trigger == "kickoff" and self._launch_map is not None:
            # Code, not the model, makes sure a kickoff has a Cartographer
            # map: the wait runs BEFORE the turn and under no turn timeout,
            # and a run that turns paused/closed meanwhile never starts this
            # turn (the turn still has to be closed, or it would stay
            # ``running`` forever). A bootstrap that fails (a broken engine
            # read, a bad scope) never kills the run: the turn runs anyway.
            try:
                outcome = await self._launch_map(run_id=run_id)
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.warning("map bootstrap for turn %s failed", turn_id, exc_info=True)
            else:
                if outcome.stopped:
                    await self._finish_safely(turn_id, state="cancelled", error="map wait stopped")
                    return
                if self._session_changed(session_name):
                    # Same close the poll loop gives a claimed turn whose session
                    # went away while it was claimed: never run it, close it.
                    await self._finish_safely(turn_id, state="cancelled", error="session changed")
                    return

        result, cut_error, cut_state = await self._execute_turn(
            turn_id=turn_id, run_id=run_id, trigger=trigger, trigger_ref=trigger_ref, session_name=session_name
        )
        if result is None:
            # The turn was cut inside _execute_turn (timeout / cost cap /
            # cancel / session change); it already cleaned up after itself.
            logger.info("turn %s cut (%s, %s)", turn_id, cut_state, cut_error)
            # A cut turn still ended without leaving work in the queue: let
            # the supervisor judge it (never after a session switch).
            if not self._session_changed(session_name):
                try:
                    run_item = (await self._hunt.get_run(run_id)).item
                except Exception:
                    logger.warning("could not read run %s after a cut turn", run_id, exc_info=True)
                    return
                await self._supervise_run(run_item)
            return

        await self._service.finish_turn(
            turn_id,
            state="failed" if result.failed else "done",
            cost=result.cost_usd,
            cost_unknown_calls=result.cost_unknown_calls,
            llm_calls=self._last_turn_calls,
            model=result.model,
            error=result.error,
        )
        # The chat must say so when the turn failed or ended without answering
        # the person: at most one system notice per turn.
        await self._post_turn_notice(turn_id=turn_id, run_id=run_id, result=result)

        # The brake is re-checked after EVERY finished turn, failed or not.
        # brake_status reports a crossed limit as due != None with
        # engaged=False (the question has not been asked yet), and an
        # already-asked brake as engaged=True with due=None -- so "just
        # crossed" keys on due, which is also what engage_brake accepts.
        status = await brake_status(engine, run_id, self._config)
        brake_active = status.engaged or status.due is not None
        if status.due is not None:
            await engage_brake(self._service, status, run_id)
        # A plain human message answers a turns/suggest_stop brake (it lifts
        # it, so the run continues below), but never a cost brake: answering
        # that one authorizes more spending. So a person typing "continue"
        # into a cost-braked run would otherwise get one silent turn and no
        # explanation -- post ONE system notice per plain message for it.
        await post_cost_brake_notice(self._service, run_id, self._config)
        # The supervisor judges the turn that just ended BEFORE the follow-up
        # turns are queued: a pause it lands must not be followed by a
        # ``task_result`` turn (the paused run would cancel it anyway).
        run_item_supervised = None
        if not brake_active and not self._session_changed(session_name):
            try:
                run_item_supervised = (await self._hunt.get_run(run_id)).item
            except Exception:
                logger.warning(
                    "could not read run %s after a finished turn", run_id, exc_info=True
                )
        if run_item_supervised is not None and await self._supervise_run(run_item_supervised):
            return
        if not brake_active and not result.failed and result.any_task_ended:
            for task_id in result.ended_task_ids:
                await self._service.enqueue_turn(run_id, trigger="task_result", trigger_ref=task_id)

    # -- turn notices -----------------------------------------------------------

    async def _post_turn_notice(
        self, *, turn_id: int, run_id: str, result: TurnRunResult
    ) -> None:
        """Tell the run's chat that the turn failed or left a person unanswered.

        A finished turn used to leave nothing in the chat: the person saw the
        turn end and no answer at all. At most ONE system message is posted:

        * ``result.failed``: ``notice="turn_failed"`` with the turn's error.
          Skipped when the newest notice of the run already carries the same
          body and no person has written since -- a dead provider must not
          fill the chat with the same sentence on every retry.
        * otherwise, a person message still waiting for an answer
          (:func:`read_waiting_person_messages`) that was posted BEFORE this
          turn started: ``notice="person_not_answered"`` naming that message.
          Skipped when a notice for that same message already exists.

        A cut turn (timeout, cost cap, cancel, session change) publishes its
        own notice elsewhere and never reaches this method. A closed run or
        any other failure here is logged and never breaks the turn.

        Args:
            turn_id: The turn that just finished.
            run_id: The run whose chat is read and written.
            result: What the turn returned (for the error and the outcome).
        """
        from pwnproxy.services.pwnagent.contracts import MessageKind

        try:
            messages = await self._run_messages(run_id)
            if result.failed:
                error = result.error or "unknown error"
                body = f"The orchestrator could not finish its turn: {error}."
                newest_notice = next(
                    (message for message in reversed(messages) if _is_turn_notice(message)),
                    None,
                )
                if newest_notice is not None and newest_notice.get("body") == body:
                    notice_id = int(newest_notice.get("id") or 0)
                    person_since = any(
                        message.get("author_kind") == "human"
                        and int(message.get("id") or 0) > notice_id
                        for message in messages
                    )
                    if not person_since:
                        return
                payload: dict[str, Any] = {"notice": "turn_failed", "turn_id": turn_id}
            else:
                raw_started = (await self._service.get_turn(turn_id)).item.get("started_at")
                if not isinstance(raw_started, str) or not raw_started:
                    return
                waiting = await read_waiting_person_messages(self._service, run_id)
                before = [
                    message for message in waiting if _before_turn(message, raw_started)
                ]
                if not before:
                    return
                newest = max(before, key=lambda message: int(message["id"]))
                message_id = int(newest["id"])
                if any(_notice_message_id(message) == message_id for message in messages):
                    return
                body = "The orchestrator ended its turn without answering your message."
                payload = {
                    "notice": "person_not_answered",
                    "turn_id": turn_id,
                    "message_id": message_id,
                }
            await self._service.post_message(
                run_id,
                author_kind="system",
                author=TURN_NOTICE_AUTHOR,
                kind=MessageKind.SYSTEM.value,
                body=body,
                payload=payload,
                task_id=None,
            )
        except PwnAgentRunTerminal:
            logger.info("run %s closed; no turn notice posted for turn %s", run_id, turn_id)
        except Exception:  # noqa: BLE001 - a notice never breaks the turn
            logger.warning(
                "could not post the turn notice of turn %s", turn_id, exc_info=True
            )

    async def _run_messages(self, run_id: str) -> list[dict[str, Any]]:
        """Every chat message of *run_id*, oldest first (the whole cursor walk)."""
        collected: list[dict[str, Any]] = []
        after_id = 0
        for _ in range(_MESSAGE_WALK_PAGES):
            rows = (
                await self._service.list_messages(
                    run_id=run_id, after_id=after_id, limit=_MESSAGE_WALK_PAGE
                )
            ).item["messages"]
            if not rows:
                break
            collected.extend(rows)
            next_after_id = int(rows[-1]["id"])
            if next_after_id <= after_id:
                break
            after_id = next_after_id
            if len(rows) < _MESSAGE_WALK_PAGE:
                break
        return collected

    # -- supervisor -------------------------------------------------------------

    async def _supervise_run(self, run_item: Mapping[str, Any]) -> bool:
        """Supervise *run_item*: the last turn ended and nothing woke the run.

        The pure rules and the persisted state live in
        :mod:`pwnproxy.services.pwnagent.supervisor`; this method only reads
        what they need and applies the ONE decision they return. It runs after
        a finished turn (``_run_claimed_turn``) and on the idle poll (so a
        process restart does not leave a run ``Running`` forever).

        Only pwnagent runs in an enforced mode (``ask_me``/``yolo``) that are
        ``running``/``awaiting_approval`` are supervised: a ``supervised`` or
        pre-mode run keeps today's behaviour exactly.

        Returns:
            ``True`` when this pass paused the run (the caller must not
            enqueue any follow-up turn), ``False`` otherwise.
        """
        if str(run_item.get("origin") or "") != "pwnagent":
            return False
        mode = str(run_item.get("run_mode") or "").strip().lower()
        if mode not in (MODE_ASK_ME, MODE_YOLO):
            return False
        status = str(run_item.get("status") or "")
        if status not in SUPERVISOR_ACTIVE_STATUSES:
            return False
        run_id = str(run_item["id"])
        engine = self._engine()
        if engine is None:
            return False
        session_name = self._session_manager.active_name
        try:
            return await self._supervise_run_once(
                run_item=run_item, run_id=run_id, engine=engine, session_name=session_name
            )
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.warning("supervisor pass for run %s failed", run_id, exc_info=True)
            return False

    async def _supervise_run_once(
        self,
        *,
        run_item: Mapping[str, Any],
        run_id: str,
        engine: AsyncEngine,
        session_name: str | None,
    ) -> bool:
        """One supervisory pass over an eligible run (see :meth:`_supervise_run`)."""
        # ``load_state`` is read-only and raises on an old database without the
        # table: create it first (additive, once per engine).
        await ensure_supervisor_table(engine)
        turns = (await self._service.list_turns(run_id)).item["turns"]
        finished = [
            turn
            for turn in turns
            if str(turn.get("state") or "") in ("done", "failed", "cancelled")
        ]
        # ``list_turns`` is ordered by id ascending; take the highest id anyway
        # in case that order ever changes.
        last_turn = max(finished, key=lambda turn: int(turn["id"]), default=None)
        state = await load_state(engine, run_id)
        run_status = str(run_item.get("status") or "")

        # The last finished turn is judged ONCE (idempotent by its id): a
        # resumed run with an old failing turn must not pause again for it.
        observed_class = CLASS_NEUTRAL
        observed_now = False
        new_state = state
        if last_turn is not None and int(last_turn["id"]) > state.evaluated_turn_id:
            progress = await self._turn_progress(run_id=run_id, state=state)
            if progress is None:
                # The progress read failed: judge no turn this pass (a broken
                # read must never read as "no progress" and burn the idle cap).
                return False
            progressed, mark = progress
            new_state = replace(
                observe(state, turn=last_turn, progressed=progressed),
                progress_mark=mark,
            )
            observed_class = classify_turn(last_turn.get("state"), last_turn.get("error"))
            observed_now = True

        has_active_turn = any(
            str(turn.get("state") or "") in ("queued", "running") for turn in turns
        )

        due = _next_is_due(new_state)
        # Who is left is read only when a person's answer matters: the previous
        # pass waited for a person, the run is awaiting an approval, a turn was
        # just observed, or the stored next step is due. While simply waiting
        # (``state.waiting``) the coverage is not read again: only what the
        # person has pending is checked.
        needs_person_only = False
        check_person = (
            state.waiting or run_status == "awaiting_approval" or observed_now or due
        )
        if check_person:
            needs_person_only = await self._only_person_left(
                run_id=run_id,
                run_item=run_item,
                include_coverage=observed_now or not state.waiting,
            )
            if needs_person_only is None:
                return False  # the board read failed; keep the stored state
            if state.waiting and not needs_person_only:
                # The person's work is gone (decided, answered): resume normal
                # backoff from now instead of waiting forever.
                new_state = replace(
                    new_state,
                    next_kind=NEXT_KIND_CONTINUE,
                    next_at=self._iso_in(backoff_s(1)),
                    next_reason=REASON_NEW_WORK,
                    waiting=False,
                )

        limits = run_item.get("run_limits")
        idle_limit: int | None = None
        if isinstance(limits, Mapping):
            raw_limit = limits.get("idle_turns")
            if isinstance(raw_limit, (int, float)) and not isinstance(raw_limit, bool):
                idle_limit = int(raw_limit)

        action = decide(
            new_state,
            last_class=observed_class,
            idle_limit=idle_limit,
            mode=str(run_item.get("run_mode") or ""),
            status=run_status,
            has_active_turn=has_active_turn,
            needs_person_only=needs_person_only,
        )

        if action.action == ACTION_PAUSE:
            # Pause FIRST and store the state AFTER: a crash between the two
            # must leave the turn un-evaluated so the next pass pauses again.
            # A failed pause (refused or unexpected) stores NOTHING, so the
            # next pass retries it instead of forgetting the turn.
            paused = await self._pause_by_supervisor(
                engine=engine,
                run_id=run_id,
                by=action.by or "error",
                reason=action.reason or "",
                session_name=session_name,
                state=new_state,
            )
            if paused is None:
                return True
            await self._save_if_changed(engine, state, paused)
            return True

        if action.action == ACTION_ENQUEUE:
            if await self._brake_engaged(engine=engine, run_id=run_id):
                # An engaged brake behaves like a wait: never enqueue while it
                # is open or every automatic turn would be cancelled in a loop.
                waiting_state = replace(
                    new_state,
                    next_kind=None,
                    next_at=None,
                    next_reason=None,
                    waiting=True,
                )
                await self._save_if_changed(engine, state, waiting_state)
                return False
            if not self._scope_allows_work():
                # The session scope is off / has no include rule: no turn now;
                # the next attempt is kept so the run resumes once it is open.
                await self._save_if_changed(engine, state, new_state)
                return False
            if await self._has_queueable_turn(run_id=run_id):
                await self._save_if_changed(engine, state, new_state)
                return False
            try:
                await self._service.enqueue_turn(
                    run_id, trigger="supervisor", trigger_ref=None
                )
            except PwnAgentRunTerminal:
                await self._save_if_changed(engine, state, new_state)
                return False
            cleared = _cleared_next(new_state)
            await self._save_if_changed(engine, state, cleared)
            return False

        if action.action == ACTION_WAIT:
            waiting_state = replace(
                new_state,
                next_kind=None,
                next_at=None,
                next_reason=None,
                waiting=True,
            )
            await self._save_if_changed(engine, state, waiting_state)
            return False

        await self._save_if_changed(engine, state, new_state)
        return False

    async def _brake_engaged(self, *, engine: AsyncEngine, run_id: str) -> bool:
        """Whether a brake question is open on *run_id* right now.

        A read failure answers "engaged" (weighted safe side): enqueueing on
        an unknown brake state is what would cancel automatic turns in a loop.
        """
        try:
            status = await brake_status(engine, run_id, self._config)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.warning("could not read the brake of run %s", run_id, exc_info=True)
            return True
        return status.engaged

    async def _has_queueable_turn(self, *, run_id: str) -> bool:
        """Whether *run_id* has a queued or running turn right now."""
        turns = (await self._service.list_turns(run_id)).item["turns"]
        return any(
            str(turn.get("state") or "") in ("queued", "running") for turn in turns
        )

    def _scope_allows_work(self) -> bool:
        """Whether the session scope is on with at least one include rule.

        The same judgement ``kick`` applies (:meth:`ScopeConfig.target_gate_code`
        through :func:`pwnproxy.transport.rest.pwnagent._scope_gate_refusal`),
        without importing REST: a missing or non-``ScopeConfig`` scope fails
        closed (off).
        """
        scope = self._get_scope()
        if not isinstance(scope, ScopeConfig):
            return False
        return scope.target_gate_code() is None

    async def _only_person_left(
        self, *, run_id: str, run_item: Mapping[str, Any], include_coverage: bool = True
    ) -> bool | None:
        """Whether only a person's work is pending (``None`` when unreadable)."""
        try:
            tasks = (await self._service.list_tasks(run_id)).item["tasks"]
            approvals = [
                approval
                for approval in (await self._hunt.list_approvals(run_id)).item["approvals"]
                if approval.get("status") == "pending"
            ]
            questions = await self._open_questions(run_id)
            coverage = (
                await self._coverage_dict(run_id=run_id, run_item=run_item)
                if include_coverage
                else None
            )
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.warning("could not read the board of run %s", run_id, exc_info=True)
            return None
        return only_person_left(
            tasks=tasks, approvals=approvals, questions=questions, coverage=coverage
        )

    async def _open_questions(self, run_id: str) -> list[dict[str, Any]]:
        """The run's open questions (``questions_open`` input of the rules).

        The SAME rule the orchestrator's ``finish_run`` uses
        (:func:`...orchestrator._open_question_items`): a ``question`` message
        no message replies to (``in_reply_to``), with a body, and not an
        approval pause (``payload.approval_id`` -- those are decided by their
        own route).
        """
        collected: list[dict[str, Any]] = []
        after_id = 0
        while True:
            page = (
                await self._service.list_messages(run_id=run_id, after_id=after_id, limit=200)
            ).item["messages"]
            if not page:
                break
            collected.extend(page)
            next_after_id = int(page[-1]["id"])
            if next_after_id <= after_id:
                break
            after_id = next_after_id
        return _open_question_items(collected)

    async def _coverage_dict(
        self, *, run_id: str, run_item: Mapping[str, Any]
    ) -> dict[str, Any] | None:
        """The coverage object of *run_id* (``None`` when there is no map)."""
        scope = self._get_scope()
        if not isinstance(scope, ScopeConfig):
            return None
        cartographer = self._get_cartographer()
        return await collect_coverage(
            self._service, cartographer, scope, run_id=run_id
        )

    async def _turn_progress(
        self, *, run_id: str, state: SupervisorState
    ) -> tuple[bool, str | None] | None:
        """``(made_progress, new_mark_json)`` since *state.progress_mark*.

        ``None`` when the read failed: the supervisor then judges no turn.
        The new mark is returned on every success so the caller stores it and
        the next turn is compared against it, never against ``None``.
        """
        try:
            before: ProgressMark | None = None
            if state.progress_mark is not None:
                before = ProgressMark.from_json(state.progress_mark)
            scope = self._get_scope()
            if not isinstance(scope, ScopeConfig):
                # No scope to measure against: judge no turn this pass (an
                # empty mark would read as "no progress" and burn idle cap).
                return None
            after = await collect_progress(
                self._service,
                self._get_cartographer(),
                scope,
                run_id=run_id,
                hunt=self._hunt,
            )
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.warning(
                "could not read the progress of run %s", run_id, exc_info=True
            )
            return None
        return made_progress(before, after), after.to_json()

    async def _save_if_changed(
        self, engine: AsyncEngine, before: SupervisorState, after: SupervisorState
    ) -> None:
        """Persist *after* only when it differs from *before* (the pass runs
        every ``SUPERVISOR_POLL_INTERVAL_S`` seconds: no write when idle)."""
        if after == before:
            return
        await self._save_state(engine, after)

    async def _save_state(self, engine: AsyncEngine, state: SupervisorState) -> None:
        """Persist *state* (a failure is logged and never breaks the poll)."""
        try:
            await save_state(engine, state)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.warning("could not save the supervisor state of %s", state.run_id, exc_info=True)

    def _iso_in(self, seconds: int) -> str:
        """The ISO UTC instant *seconds* from now (the supervisor's form)."""
        return (datetime.now(UTC) + timedelta(seconds=seconds)).isoformat()

    async def _pause_by_supervisor(
        self,
        *,
        engine: AsyncEngine,
        run_id: str,
        by: str,
        reason: str,
        session_name: str | None,
        state: SupervisorState,
    ) -> SupervisorState | None:
        """Pause *run_id* on the supervisor's decision and publish its events.

        Returns *state* with ``next_*`` cleared once the pause landed, or
        ``None`` when the state must NOT be stored: the run closed meanwhile
        (``PauseRefused``) or the pause raised unexpectedly, so the next pass
        retries it instead of forgetting the turn.
        """
        try:
            outcome = await pause_run(
                engine,
                run_id,
                by=by,
                reason=reason,
                task_store=self._task_store,
                service=self._service,
            )
            self._publish_hunt_event_for(session_name)(outcome["events"])
        except PauseRefused:
            logger.info("run %s closed before the supervisor paused it", run_id)
            return None
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.warning("could not pause run %s from the supervisor", run_id, exc_info=True)
            return None
        return _cleared_next(state)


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
        # The limit verdict of this turn (section 4 part B): ``reached`` is the
        # limit the hook hit (so the cut records its text even when the
        # observer sees the pause first); ``check_ok`` says a check of this
        # turn already read the limits and usage; ``pause_task`` is the ONE
        # pause attempt of the turn (every caller that reaches the limit
        # awaits it, and so does every exit path of the turn before cutting).
        limits_state: dict[str, Any] = {"reached": None, "check_ok": False, "pause_task": None}

        async def _pause_the_run(reached: LimitReached) -> None:
            """The turn's one pause attempt: pause, announce, say why not."""
            try:
                engine = self._engine()
                if engine is None:
                    raise RuntimeError("no hunt engine to pause the run")
                outcome = await pause_run(
                    engine,
                    run_id,
                    by=PAUSE_BY_LIMIT,
                    reason=reached.key,
                    task_store=self._task_store,
                    service=self._service,
                )
                self._publish_hunt_event_for(session_name)(outcome["events"])
            except PauseRefused:
                # The run was closed meanwhile: nothing to pause, the turn is
                # still cut by the limit.
                logger.info("run %s closed while reaching its %s limit", run_id, reached.key)
            except Exception:
                logger.warning(
                    "could not pause run %s at its %s limit", run_id, reached.key, exc_info=True
                )

        def _pause_task_or_start(reached: LimitReached) -> asyncio.Task[None]:
            """The turn's pause task: created once, shielded from its callers.

            A separate task, never awaited inline: a sibling specialist
            reaching the limit at the same moment must not be able to cancel
            this one in the middle of ``pause_run`` (run_turn cancels every
            loop when one raises), so the pause and its announcement always
            complete.
            """
            task: asyncio.Task[None] | None = limits_state["pause_task"]
            if task is None:
                task = asyncio.create_task(_pause_the_run(reached))
                limits_state["pause_task"] = task
            return task

        async def _check_run_limits() -> None:
            """``MeteredLLM.before_call``: pause the run before a call over its limit.

            Reads the run's CURRENT ``run_limits`` (a later change applies at
            once) and the run's measured usage, including the live meter of
            this turn. Reached: awaits the turn's pause task (shielded, so
            this caller being cancelled never cancels the pause) and raises
            :class:`RunLimitReached` so the call is never sent. A first check
            that cannot read raises instead (an unmeasurable run must not
            spend); a failed check after a good one lets the call through.
            """
            reached: LimitReached | None
            try:
                run_item = (await self._hunt.get_run(run_id)).item
                limits = run_item.get("run_limits")
                if not limits:
                    limits_state["check_ok"] = True
                    return
                engine = self._engine()
                if engine is None:
                    raise RuntimeError("no hunt engine to measure the run limits")
                usage = await read_run_usage(engine, run_id, metered=metered)
                reached = reached_limit(usage, limits)
            except Exception as exc:
                if not limits_state["check_ok"]:
                    logger.warning(
                        "could not check the run limits of run %s before a model call", run_id,
                        exc_info=True,
                    )
                    limits_state["reached"] = "Run usage could not be read"
                    raise RunLimitReached("usage_unreadable", "Run usage could not be read") from exc
                logger.warning(
                    "run limit check of run %s failed; the call goes through", run_id, exc_info=True
                )
                return
            limits_state["check_ok"] = True
            if reached is None:
                return
            limits_state["reached"] = reached.text
            pause_task = _pause_task_or_start(reached)
            await asyncio.shield(pause_task)
            raise RunLimitReached(reached.key, reached.text)

        async def _settle_pause_task() -> None:
            """Wait for the turn's pause task (if any) before cutting the turn.

            Every exit path waits for the pause to land before ``_cut_turn``,
            so the cut sees the run already paused (tasks kept for resume).
            ``shield`` again: the caller may be exiting because it was
            cancelled, and the pause must still complete.
            """
            task: asyncio.Task[None] | None = limits_state["pause_task"]
            if task is None:
                return
            await asyncio.gather(asyncio.shield(task), return_exceptions=True)

        metered = MeteredLLM(
            self._llm, cap_usd=self._config.max_cost_per_turn_usd, before_call=_check_run_limits
        )

        async def _list_identities(scope: Any) -> list[dict[str, Any]]:
            """Captured session identity labels per in-scope origin (digest)."""
            return await captured_identities_for_session(self._session_manager, scope)

        deps = OrchestratorDeps(
            pwnagent=self._service,
            hunt=self._hunt,
            agents=self._agents,
            get_scope=self._get_scope,
            get_policies=self._get_policies,
            lessons=self._lessons,
            get_session_name=lambda: self._session_manager.active_name,
            list_findings=self._list_findings,
            list_finding_evidence=self._list_finding_evidence,
            get_cartographer_map=(
                self._cartographer_map
                if callable(getattr(self._session_manager, "get_cartographer_engine", None))
                else None
            ),
            list_identities=_list_identities,
            get_cartographer=self._get_cartographer,
            pinned_model_fallback=self._config.pinned_model_fallback,
            publish_hunt_event=self._publish_hunt_event_for(session_name),
            self_cleanup=self._self_cleanup,
        )
        limits = LoopLimits(
            max_steps=self._config.max_steps,
            max_cost_usd=self._config.max_cost_per_task_usd,
            max_external_calls=self._config.max_external_calls_per_task,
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
                external_provider=self._external_provider,
                turn_id=turn_id,
                max_steps_by_role=dict(self._config.max_steps_by_role),
                max_cost_by_role=dict(self._config.max_cost_per_task_usd_by_role),
                brake_config=self._config,
            )
        )
        cut: dict[str, tuple[str, str]] = {}
        flag_seen_unpaused = False

        async def _watch() -> None:
            from pwnproxy.services.pwnagent.autonomy import is_run_paused

            nonlocal flag_seen_unpaused
            last_checkpointed_calls = 0
            last_checkpoint_at = time.monotonic()
            while not turn_task.done():
                await asyncio.sleep(self._poll_interval_s)
                # Durability checkpoint: land the turn's metered figures so a
                # crash mid-turn does not lose them. Written only when a new
                # model call landed or after the interval, and before the
                # cancel/pause checks so those keep their exact behaviour. A
                # failing checkpoint never cuts the turn.
                calls_now = metered.calls
                if calls_now != last_checkpointed_calls or (
                    time.monotonic() - last_checkpoint_at >= CHECKPOINT_INTERVAL_S
                ):
                    # The attempt counts either way: a failing checkpoint
                    # must not turn into one write attempt per poll, and the
                    # next one is due on the next new call or the interval.
                    last_checkpointed_calls = calls_now
                    last_checkpoint_at = time.monotonic()
                    try:
                        await self._service.checkpoint_turn(
                            turn_id,
                            cost=metered.known_cost_usd,
                            cost_unknown_calls=metered.unknown_calls,
                            llm_calls=calls_now,
                        )
                    except Exception:
                        logger.warning(
                            "could not checkpoint turn %s", turn_id, exc_info=True
                        )
                if self._session_changed(session_name):
                    cut["value"] = ("session changed", "cancelled")
                    turn_task.cancel()
                    return
                engine = self._engine()
                paused_now = engine is not None and await is_run_paused(engine, run_id)
                if paused_now:
                    # pwnagent-autonomy D1: a pause cuts the in-flight model
                    # call right away; the loop's request grace lets an
                    # already-sent request finish. The cut keeps the run's
                    # tasks in_progress (_cut_turn) so resume picks them up.
                    cut["value"] = ("run paused", "cancelled")
                    turn_task.cancel()
                    return
                try:
                    current = (await self._service.get_turn(turn_id)).item
                except Exception:
                    logger.warning("cancel observer could not read turn %s", turn_id, exc_info=True)
                    continue
                if not current["cancel_requested"]:
                    flag_seen_unpaused = False
                    continue
                if flag_seen_unpaused:
                    # The flag is still set on the poll after the one that saw
                    # it on a run that was not paused: a manual cancel. (A
                    # pause's own flag is cut by the pause check above; a resume
                    # that cleared it in between means the turn keeps running.)
                    cut["value"] = ("turn cancelled", "cancelled")
                    turn_task.cancel()
                    return
                # The flag is set but the run is not paused: either a manual
                # cancel, or a resume in progress (resume_run sets the run to
                # running before it clears the pause's flag). Cut only on the
                # next poll if the flag is still set then.
                flag_seen_unpaused = True

        watcher = asyncio.create_task(_watch())
        try:
            result = await asyncio.wait_for(
                asyncio.shield(turn_task), timeout=self._config.turn_timeout_s
            )
            self._last_turn_calls = metered.calls
            return result, None, None
        except RunLimitReached:
            # The turn reached the run's own limit before a call was sent: the
            # pause task paused the run (the observer may already have cut the
            # turn as "run paused"). The turn waits for its task and for the
            # pause to land, then cuts with the limit's text, posting that
            # notice once; the run is paused, so the tasks stay in_progress for
            # resume.
            await asyncio.gather(turn_task, return_exceptions=True)
            await _settle_pause_task()
            error = _limit_cut_text(limits_state["reached"], cut.get("value"))
            await self._cut_turn(run_id, turn_id, error, "cancelled", metered)
            return None, error, "cancelled"
        except TurnCostCapReached:
            await _settle_pause_task()
            await self._cut_turn(run_id, turn_id, "turn cost cap", "failed", metered)
            return None, "turn cost cap", "failed"
        except TimeoutError:
            turn_task.cancel()
            await asyncio.gather(turn_task, return_exceptions=True)
            await _settle_pause_task()
            await self._cut_turn(run_id, turn_id, "turn timeout", "failed", metered)
            return None, "turn timeout", "failed"
        except asyncio.CancelledError:
            if "value" not in cut:
                # The loop itself saw the pause at a step boundary and raised
                # CancelledError: nobody cancelled the task from outside (the
                # awaited shield never propagates a cancel into turn_task), so
                # ``turn_task.cancelled()`` proves the turn ended itself. The
                # run need not still be paused: a resume landing after that
                # boundary must not turn the pause cut into a release.
                if turn_task.done() and turn_task.cancelled():
                    cut["value"] = ("run paused", "cancelled")
                else:
                    raise
            error, state = cut["value"]
            # The observer may see the limit pause first and cut the turn
            # before the hook's RunLimitReached surfaces: when a limit was
            # reached in this turn, that text is the error and the one cut
            # notice, whichever order the two arrived in.
            error = _limit_cut_text(limits_state["reached"], (error, state))
            await asyncio.gather(turn_task, return_exceptions=True)
            await _settle_pause_task()
            await self._cut_turn(run_id, turn_id, error, state, metered)
            return None, error, state
        finally:
            # Never leave the turn's pause attempt dangling: a turn ending
            # for any reason (including the observer's cut) waits for it.
            await _settle_pause_task()
            watcher.cancel()
            await asyncio.gather(watcher, return_exceptions=True)

    async def _cut_turn(
        self, run_id: str, turn_id: int, error: str, state: str, metered: MeteredLLM
    ) -> None:
        """Shared cleanup for timeout / cost cap / cancel / session change.

        A pause cut keeps the run's ``in_progress`` tasks as they are (design
        D1: "conservar tareas ... al continuar retoma donde quedó"): releasing
        them to ``proposed`` would need an orchestrator re-dispatch before
        resume could pick them up. A cut whose run is paused at this moment
        also keeps the tasks (a resume that lands during the cut must not turn
        it into a release: the resume's own turn picks the tasks up). Every
        other cut releases like a stop.

        Only the cut produced by the ``cancel_requested`` flag (the pause's
        own cut; ``"run paused"`` is the loop's step-boundary pause) is
        relabelled to ``"run paused"``. A timeout, cost cap or session change
        keeps its own reason even while the run is paused: the person still
        needs to see why the turn ended.
        """
        from pwnproxy.services.pwnagent.autonomy import is_run_paused

        engine_for_pause = self._engine()
        paused_now = (
            engine_for_pause is not None
            and await is_run_paused(engine_for_pause, run_id)
        )
        # The pause's own cut (the ``cancel_requested`` flag raised by the
        # pause) while the run is paused is relabelled "run paused"; every
        # other cut (a manual cancel with the run NOT paused, a timeout, a
        # cost cap, a session change) keeps its reason. Tasks are kept when
        # the run is paused now or when the cut came from the loop's own
        # step-boundary pause (already labelled "run paused" by the turn
        # runner, so a resume landing during the cut cannot release them).
        if error == "turn cancelled" and paused_now:
            error = "run paused"
        if not paused_now and error != "run paused":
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
                llm_calls=metered.calls,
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
