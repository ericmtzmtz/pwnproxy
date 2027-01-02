import asyncio
import contextlib
import logging
from pathlib import Path
from typing import Any

import uvicorn
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from pwnproxy.ai.llm import create_client_from_config
from pwnproxy.ai.llm.usage import UsageLedger, default_ledger_engine
from pwnproxy.shared.api_token import SCOPE_FULL, ensure_tokens
from pwnproxy.shared.hooks import HookBus
from pwnproxy.shared.ports import DEFAULT_API_PORT, DEFAULT_PROXY_PORT
from pwnproxy.transport.rest.app import app

logger = logging.getLogger(__name__)


# Suppress uvicorn/starlette CancelledError during shutdown
class _SuppressCancelledError(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        if "CancelledError" in record.getMessage():
            return False
        if record.exc_text and "CancelledError" in record.exc_text:
            return False
        return not (record.exc_info and record.exc_info[0] is asyncio.CancelledError)


logging.getLogger("uvicorn.error").addFilter(_SuppressCancelledError())


def _create_scanner_engine(session_path: str | None = None) -> AsyncEngine:
    from pwnproxy.shared.findings.storage import default_scanner_db_path

    db_path = (
        Path(session_path) / "scanner_results.db"
        if session_path
        else default_scanner_db_path()
    )
    db_url = f"sqlite+aiosqlite:///{db_path.absolute()}"
    return create_async_engine(db_url, echo=False)


def _create_traffic_engine() -> AsyncEngine:
    from pwnproxy.shared.db import create_engine as make_traffic_engine
    return make_traffic_engine()


def _create_sessions_engine() -> AsyncEngine:
    from pwnproxy.services.session.storage import default_sessions_db_path

    db_path = default_sessions_db_path()
    db_url = f"sqlite+aiosqlite:///{db_path.absolute()}"
    return create_async_engine(db_url, echo=False)


async def install_pwnagent_worker_wiring(
    session_manager: Any, *, hook_bus: Any, llm: Any
) -> Any:
    """Wire the pwnagent turn worker to the session lifecycle (Lote D, D.4).

    Built ONCE here (process scope, like ``register_pwnagent_hooks``):
    the in-process agent API, the tool registry over it, the global
    role catalog and the ``[pwnagent]`` config. The per-session pieces
    -- ``PwnAgentService``/``HuntService`` over the session's
    ``hunt.db`` engine and the session's ``TaskStore`` -- are rebuilt on
    every session activation, because both services capture their
    engine at construction and ``SessionManager._point_engines``
    disposes/recreates it (and the task store) on every switch: a
    worker built once at boot would keep claiming turns from the
    INITIAL session's file forever.

    The manager's change hook is WRAPPED, never replaced: the terminal
    CLI installs its crawler hook before ``start_api_server`` runs, and
    overwriting ``_on_session_change`` would silently delete it. The
    previous hook runs first; by the time either hook fires,
    ``_point_engines`` has already pointed every engine (and the task
    store) at the new session, so the rebuild reads the fresh ones.
    The old store was disposed inside ``_point_engines`` -- that is
    what cancels the old worker's tracked poll task -- so all that
    remains here is stopping the old worker object and dropping it.

    The two D16 seams (``TurnLock`` and ``Presence``) are process-scoped
    too, built here ONCE from ``[pwnagent] redis_url``. The turn lock is
    handed to every worker instance (it coordinates across processes, not
    across sessions: rebuilding it per session switch would drop a held
    lock mid-claim). The presence roster is NOT given to the worker --
    presence means "this participant did something", so
    ``_participant_for_write`` in the REST layer marks the participant a
    write names, reading the shared instance from
    ``app.state.pwnagent_presence``. Both are closed on app shutdown
    (``close_pwnagent_worker_wiring``), never on a session switch.

    When a session is already active at install time (the normal CLI
    flow: the session activates before the API starts), the first
    worker is built immediately instead of waiting for a change hook
    that will never fire on its own. Any activation failure is logged
    and leaves no worker (``app.state.pwnagent_worker is None``); the
    API itself keeps serving.

    Returns:
        The worker built for the session active at install time, or
        ``None`` when there is none (yet) or it could not be built.
        Installing twice on the same manager is a no-op returning the
        current worker.
    """
    if getattr(session_manager, "_pwnagent_wiring_installed", False):
        return getattr(app.state, "pwnagent_worker", None)

    from pwnproxy.services.agents.storage import AgentsStorage, default_agents_engine
    from pwnproxy.services.hunt.service import HuntService
    from pwnproxy.services.pwnagent.api_client import InProcessAgentApi
    from pwnproxy.services.pwnagent.checkers import (
        build_flow_id_checker,
        build_flows_since_reader,
        build_role_checker,
    )
    from pwnproxy.services.pwnagent.config import load_pwnagent_config
    from pwnproxy.services.pwnagent.external_config import load_external_config
    from pwnproxy.services.pwnagent.mcp_client import (
        AcceptanceStore,
        McpManager,
        sdk_available,
    )
    from pwnproxy.services.pwnagent.presence import build_presence
    from pwnproxy.services.pwnagent.schedule_actions import (
        enqueue_scheduled_turn,
        kick_scheduled_run,
        start_scheduled_cartographer,
    )
    from pwnproxy.services.pwnagent.schedule_service import PwnAgentScheduleService
    from pwnproxy.services.pwnagent.schedules import (
        DueSchedule,
        ExecutionResult,
        ScheduleClock,
        executor_from_actions,
    )
    from pwnproxy.services.pwnagent.service import PwnAgentService
    from pwnproxy.services.pwnagent.tools import build_external_provider, build_tool_registry
    from pwnproxy.services.pwnagent.turn_lock import build_turn_lock
    from pwnproxy.services.pwnagent.worker import PwnAgentWorker
    from pwnproxy.transport.rest.pwnagent import make_pwnagent_on_change

    api = InProcessAgentApi(app)
    # D12/D13: the external tool surface — web_search when a provider
    # is configured in config.toml and the accepted MCP tools of every
    # declared server. No REST route ever creates or edits an MCP server: the
    # file is the whole surface. Missing ``mcp`` SDK or a downed server is
    # reported, never a boot failure.
    #
    # The acceptance store shares the engine :class:`AgentsStorage` already
    # owns (``agents.db``): no second engine is opened and there is nothing
    # extra to dispose at shutdown (``AgentsStorage`` closes its own).
    config = load_pwnagent_config()
    turn_lock = build_turn_lock(config)
    presence = build_presence(config)
    app.state.pwnagent_turn_lock = turn_lock
    app.state.pwnagent_presence = presence
    if config.redis_url:
        # Only the fact that a URL is configured is logged -- never the URL
        # itself (it may embed credentials).
        logger.info(
            "pwnagent D16 seams use the Redis adapters (redis_url configured); "
            "the database still guarantees turn uniqueness"
        )
    agents_storage = getattr(app.state, "agents_storage", None)
    if agents_storage is None:
        agents_storage = AgentsStorage(default_agents_engine())
        app.state.agents_storage = agents_storage
    # The hardening policies live next to the role catalog in the same global
    # ``agents.db`` (design D8, task 3.2/3.3): one storage over the CATALOG'S
    # engine (never a second engine -- an injected ``agents_storage`` is the
    # one that must be read), consulted on every specialist call so a policy
    # created while a call waits is honoured.
    from pwnproxy.services.pwnagent.permissions import AgentPoliciesStorage

    policies_storage = getattr(app.state, "agent_policies_storage", None)
    if policies_storage is None or policies_storage.engine is not agents_storage.engine:
        policies_storage = AgentPoliciesStorage(agents_storage.engine)
        app.state.agent_policies_storage = policies_storage

    async def _get_policies() -> Any:
        return await policies_storage.list_policies(enabled_only=True)

    from pwnproxy.services.pwnagent.memory import (
        LessonService,
        LessonStorage,
        default_memory_engine,
    )

    lesson_service = getattr(app.state, "lesson_service", None)
    if lesson_service is None:
        lesson_storage = getattr(app.state, "lesson_storage", None)
        if lesson_storage is None:
            lesson_storage = LessonStorage(default_memory_engine())
            app.state.lesson_storage = lesson_storage
        lesson_service = LessonService(lesson_storage)
        app.state.lesson_service = lesson_service

    external = load_external_config()
    mcp_manager = None
    if external.mcp_servers and sdk_available():
        mcp_manager = McpManager(AcceptanceStore(agents_storage.engine))
        # ``refresh`` starts every server in the BACKGROUND, in parallel: a
        # slow server never holds boot. Until a server answers, its row reads
        # ``available: false, reason: "starting"``.
        try:
            await mcp_manager.refresh(external.mcp_servers)
        except Exception:
            logger.exception("mcp servers could not be started; external MCP tools unavailable")
    app.state.mcp_manager = mcp_manager
    if mcp_manager is not None:
        app.state.acceptance_store = mcp_manager._acceptances
    scope_provider = session_manager.get_scope if session_manager is not None else None
    # The run's per-host request limit (``requests_per_host``) is enforced by
    # the request tools against the counter in the active session's
    # ``hunt.db``: resolved LIVE on every reserve (a session switch rebinds
    # the engine), the same way the worker resolves it.
    from pwnproxy.services.pwnagent.host_budget import HostBudget

    get_hunt_engine = (
        getattr(session_manager, "get_hunt_engine", None)
        if session_manager is not None
        else None
    )
    host_budget = HostBudget(get_hunt_engine) if callable(get_hunt_engine) else None
    # Self-cleanup memory: the resources a run creates with a POST, so a
    # DELETE of exactly that resource needs no human approval (the same live
    # engine resolution as the host budget, so a session switch rebinds it).
    from pwnproxy.services.pwnagent.self_cleanup import SelfCleanup

    self_cleanup = SelfCleanup(get_hunt_engine) if callable(get_hunt_engine) else None
    registry = build_tool_registry(
        api,
        external=external,
        mcp=mcp_manager,
        scope_provider=scope_provider,
        host_budget=host_budget,
        self_cleanup=self_cleanup,
    )
    app.state.pwnagent_self_cleanup = self_cleanup
    # The loop resolves the external surface LIVE per step through this
    # provider instead of the boot-time registry snapshot.
    external_provider = (
        build_external_provider(get_scope=scope_provider, mcp=mcp_manager)
        if scope_provider is not None
        else None
    )
    app.state.pwnagent_api = api
    app.state.pwnagent_worker = None
    app.state.pwnagent_schedule_clock = None

    async def _activate_schedule_clock(
        engine: Any, task_store: Any, session_name: str, hunt: Any
    ) -> None:
        """(Re)build the schedule clock for the active session (D9, task 6.2).

        Only for the session that is active right now: the clock lives in
        the session's own ``TaskStore`` and reads the session's own
        ``hunt.db``, so a session switch stops touching the old one (the
        old store is disposed by ``SessionManager._point_engines``, which
        cancels the tracked poll task, and this stops the old clock object
        right before rebuilding it).
        """
        previous_clock = getattr(app.state, "pwnagent_schedule_clock", None)
        if previous_clock is not None:
            app.state.pwnagent_schedule_clock = None
            try:
                await previous_clock.stop()
            except Exception:
                logger.warning("previous pwnagent schedule clock did not stop cleanly", exc_info=True)

        from pwnproxy.services.pwnagent.schedule_actions import NO_TASK_STORE_REASON
        from pwnproxy.transport.rest.pwnagent import make_pwnagent_on_change

        on_change = make_pwnagent_on_change(hook_bus, session_name)

        async def _turn(due: DueSchedule) -> ExecutionResult:
            return await enqueue_scheduled_turn(
                engine,
                config,
                scope=session_manager.get_scope(),
                on_change=on_change,
                hook_bus=hook_bus,
                session_name=session_name,
            )

        async def _kick(due: DueSchedule) -> ExecutionResult:
            return await kick_scheduled_run(
                hunt,
                engine=engine,
                scope=session_manager.get_scope(),
                agents_storage=getattr(app.state, "agents_storage", None),
                on_change=on_change,
                hook_bus=hook_bus,
                session_name=session_name,
            )

        async def _cartographer(due: DueSchedule) -> ExecutionResult:
            store = session_manager.task_store
            if store is None:
                return ExecutionResult(acted=False, detail=NO_TASK_STORE_REASON)
            from pwnproxy.transport.rest.tasks import _launch_task_runner

            return await start_scheduled_cartographer(
                store=store,
                app=app,
                session_name=session_name,
                scope=session_manager.get_scope(),
                launch=_launch_task_runner,
            )

        clock = ScheduleClock(
            service=PwnAgentScheduleService(engine),
            executor=executor_from_actions(
                {"turn": _turn, "kick": _kick, "cartographer": _cartographer}
            ),
            task_store=task_store,
        )
        app.state.pwnagent_schedule_clock = clock
        await clock.start()

    async def _activate(name: str | None) -> Any:
        """Stop the previous worker; build+start one for the active session."""
        previous = getattr(app.state, "pwnagent_worker", None)
        if previous is not None:
            app.state.pwnagent_worker = None
            try:
                await previous.stop()
            except Exception:
                logger.warning("previous pwnagent worker did not stop cleanly", exc_info=True)
        previous_clock = getattr(app.state, "pwnagent_schedule_clock", None)
        if previous_clock is not None:
            app.state.pwnagent_schedule_clock = None
            try:
                await previous_clock.stop()
            except Exception:
                logger.warning("previous pwnagent schedule clock did not stop cleanly", exc_info=True)
        if not session_manager.has_active_session:
            return None
        engine = session_manager.get_hunt_engine()
        task_store = session_manager.task_store
        if engine is None or task_store is None:
            logger.warning(
                "pwnagent worker not started for session %r: hunt engine or task store missing",
                name,
            )
            return None
        session_name = session_manager.active_name or name or ""
        hunt = HuntService(engine)
        # pwnagent-autonomy D1: the tool registry records the TaskStore tasks a
        # run launched so a pause can cancel exactly those (and a job that a
        # tool launches just after the pause is cancelled at once). The session
        # switch rebinds the recorder to the new session's engine and store.
        from pwnproxy.services.pwnagent.autonomy import (
            install_background_job_recorder,
            recorder_for,
        )

        install_background_job_recorder(recorder_for(engine, task_store))
        # F8: the orchestrator digest reads the session's stored findings.
        from pwnproxy.shared.findings.storage import FindingStorage

        findings_reader = FindingStorage(session_manager.get_scanner_engine())
        pwnagent_service = PwnAgentService(
            engine,
            on_change=make_pwnagent_on_change(hook_bus, session_name),
            flow_id_checker=build_flow_id_checker(session_manager),
            flows_since_reader=build_flows_since_reader(session_manager),
            role_checker=build_role_checker(agents_storage),
        )

        # Map bootstrap: a kickoff turn launches (and waits for) a Cartographer
        # pass when the session has no completed map yet. This worker and its
        # ``engine`` belong to ONE session (``session_name`` of this closure):
        # every name here is that one, never ``active_name`` (a switch just
        # before the call would launch the pass in the NEW session with the
        # OLD session's engine). Once the session switched, the bootstrap is
        # not even called: ``MapOutcome(stopped=True)`` tells the worker to
        # close the turn instead of running it against another session.
        from pwnproxy.services.cartographer.storage import CartographerStorage
        from pwnproxy.services.pwnagent import map_bootstrap

        async def _launch_map(*, run_id: str) -> Any:
            if session_manager.active_name != session_name:
                return map_bootstrap.MapOutcome(stopped=True, task_id=None, notice=None)
            cartographer_engine = session_manager.get_cartographer_engine()
            storage = (
                CartographerStorage(cartographer_engine)
                if cartographer_engine is not None
                else None
            )
            return await map_bootstrap.ensure_map_before_turn(
                engine=engine,
                service=pwnagent_service,
                run_id=run_id,
                store=task_store,
                storage=storage,
                session_changed=lambda: session_manager.active_name != session_name,
                scope=session_manager.get_scope(),
                app=app,
                session_name=session_name,
            )

        worker = PwnAgentWorker(
            service=pwnagent_service,
            hunt=hunt,
            agents=agents_storage,
            get_scope=session_manager.get_scope,
            llm=llm,
            config=config,
            task_store=task_store,
            session_manager=session_manager,
            registry=registry,
            turn_lock=turn_lock,
            get_policies=_get_policies,
            lessons=lesson_service,
            list_findings=findings_reader.digest_rows,
            external_provider=external_provider,
            list_finding_evidence=findings_reader.evidence_rows,
            hook_bus=hook_bus,
            launch_map=_launch_map,
            self_cleanup=getattr(app.state, "pwnagent_self_cleanup", None),
        )  # the presence roster is NOT handed to the worker (see docstring)
        app.state.pwnagent_worker = worker
        await worker.on_session_activated()
        try:
            await _activate_schedule_clock(engine, task_store, session_name, hunt)
        except Exception:
            app.state.pwnagent_schedule_clock = None
            logger.exception("pwnagent schedule clock failed to start for session %r", session_name)
        return worker

    previous_hook = getattr(session_manager, "_on_session_change", None)

    async def _combined_on_session_change(name: str | None) -> None:
        """Previous hook first (the crawler's), then pwnagent (re)activation."""
        if previous_hook is not None:
            try:
                await previous_hook(name)
            except Exception:
                logger.warning("previous session-change hook failed", exc_info=True)
        try:
            await _activate(name)
        except Exception:
            app.state.pwnagent_worker = None
            logger.exception("pwnagent worker (re)activation failed for session %r", name)

    session_manager._on_session_change = _combined_on_session_change
    session_manager._pwnagent_wiring_installed = True

    if session_manager.has_active_session:
        try:
            return await _activate(session_manager.active_name)
        except Exception:
            app.state.pwnagent_worker = None
            logger.exception("initial pwnagent worker activation failed")
    return None


async def close_pwnagent_worker_wiring() -> None:
    """Close the process-scoped pwnagent seams (D16), best effort.

    Called on app shutdown only -- NOT on a session switch: the adapters are
    shared across the workers rebuilt per session (see
    :func:`install_pwnagent_worker_wiring`), so closing them mid-session
    would drop a held lock and the presence roster. Idempotent: the state
    attributes are cleared, so a second call is a no-op.
    """
    for attribute in ("pwnagent_turn_lock", "pwnagent_presence"):
        seam = getattr(app.state, attribute, None)
        if hasattr(app.state, attribute):
            delattr(app.state, attribute)
        if seam is None:
            continue
        aclose = getattr(seam, "aclose", None)
        if aclose is None:
            continue
        try:
            await aclose()
        except Exception:
            logger.warning("pwnagent %s did not close cleanly", attribute, exc_info=True)


async def shutdown_pwnagent_runtime(the_app: Any) -> None:
    """Stop every pwnagent background loop and close the seams (app shutdown).

    Order matters: first ASK the worker and the schedule clock to stop (their
    stop event), then cancel and WAIT (bounded) for the three tracked loops
    they registered in the active session's ``TaskStore`` -- a stop event
    only means "finish this tick and exit"; without the wait the event loop
    could tear down with those tasks still pending (orphan background tasks)
    and the engines would close under a loop still using them. Only then the
    seams and the global notifications engine are closed. Every step is best
    effort: an optional component being down (Redis absent, notifications db
    missing) must never turn shutdown -- or startup -- into a failure.
    """
    worker = getattr(the_app.state, "pwnagent_worker", None)
    if worker is not None:
        with contextlib.suppress(Exception):
            await worker.stop()
    # D9 (lot 6): the schedule clock dies with the app.
    clock = getattr(the_app.state, "pwnagent_schedule_clock", None)
    if clock is not None:
        with contextlib.suppress(Exception):
            await clock.stop()
    with contextlib.suppress(Exception):
        manager = getattr(the_app.state, "session_manager", None)
        store = getattr(manager, "task_store", None) if manager is not None else None
        if store is not None:
            await store.cancel_tracked(
                ("pwnagent-worker", "pwnagent-notifications", "pwnagent-schedule-clock")
            )
    api_client = getattr(the_app.state, "pwnagent_api", None)
    if api_client is not None:
        with contextlib.suppress(Exception):
            await api_client.aclose()
    with contextlib.suppress(Exception):
        await close_pwnagent_worker_wiring()
    # D12/D13: stop and reap every external MCP server child process
    # and every background task it holds (starts, retries, listings). After
    # the session loops are gone (no turn can call a tool any more) and before
    # the shared engines close: aclose() cancels a start still in progress,
    # closes its client and kills its child, so no orphan process or pending
    # background task survives shutdown.
    mcp_manager = getattr(the_app.state, "mcp_manager", None)
    if hasattr(the_app.state, "mcp_manager"):
        delattr(the_app.state, "mcp_manager")
    if mcp_manager is not None:
        with contextlib.suppress(Exception):
            await mcp_manager.aclose()
    # Close the global notifications.db engine (D10, task 5.1).
    from pwnproxy.services.pwnagent.notification_settings import close_notifications_engine

    with contextlib.suppress(Exception):
        await close_notifications_engine()


async def start_api_server(
    hook_bus: HookBus,
    bus=None,
    traffic_engine: AsyncEngine | None = None,
    scanner_engine: AsyncEngine | None = None,
    token_storage=None,
    interceptor_controller=None,
    repeater_engine=None,
    intruder_engine=None,
    session_manager=None,
    plugin_loader=None,
    proxy_engine=None,
    crawler_process=None,
    autoscan_tracker=None,
    host: str = "127.0.0.1",
    port: int = DEFAULT_API_PORT,
    proxy_port: int = DEFAULT_PROXY_PORT,
) -> asyncio.Task:
    """Start the FastAPI/Uvicorn server in a background task.

    Creates ``api-token`` and ``mcp-token`` in the configuration directory when
    they do not exist yet (never rotates an existing one). Only the **path** is
    logged: the token is a secret and the API answers ``503`` with the fix
    command if nobody could create the files.
    """
    try:
        token_paths = ensure_tokens()
        app.state.api_token_path = token_paths[SCOPE_FULL]
        logger.info("API token file: %s", token_paths[SCOPE_FULL])
    except OSError as exc:
        app.state.api_token_path = None
        logger.error("Could not create the API token files: %s", exc)

    if traffic_engine is None:
        traffic_engine = _create_traffic_engine()
    if scanner_engine is None:
        scanner_engine = _create_scanner_engine()

    app.state.hook_bus = hook_bus
    app.state.bus = bus
    app.state.traffic_engine = traffic_engine
    app.state.scanner_engine = scanner_engine
    app.state.token_storage = token_storage
    app.state.interceptor_controller = interceptor_controller
    app.state.repeater_engine = repeater_engine
    app.state.intruder_engine = intruder_engine
    app.state.session_manager = session_manager
    if session_manager is not None:
        # Identification headers (bug bounty programs): every in-process
        # request to an in-scope host reads the live scope here, so session
        # switches and scope edits apply at once.
        from pwnproxy.shared.session_headers import set_session_headers_provider

        set_session_headers_provider(lambda: session_manager.scope)
    if session_manager is not None:
        # pwnagent's own D17 lifecycle hooks into hunt's run close/abandonment
        # (task 2.5): registered once, here, at process-startup scope -- the
        # one place a live SessionManager (whose bound ``get_hunt_engine``
        # resolves the ACTIVE session's engine at call time, never a
        # captured one) is in reach. Guarded because some callers
        # (architecture/signature-only tests; a hypothetical standalone
        # invocation) may legitimately omit session_manager.
        from pwnproxy.services.pwnagent.hooks import register_pwnagent_hooks

        register_pwnagent_hooks(session_manager.get_hunt_engine)
    app.state.plugin_loader = plugin_loader
    app.state.proxy_engine = proxy_engine or (session_manager.get_proxy_engine() if session_manager else None)
    app.state.crawler_process = crawler_process
    app.state.task_store = session_manager.task_store if session_manager else None
    app.state.autoscan_tracker = autoscan_tracker
    app.state.proxy_port = proxy_port

    llm_ledger = UsageLedger(default_ledger_engine())
    app.state.llm_client = create_client_from_config(ledger=llm_ledger)

    if session_manager is not None:
        # pwnagent turn worker (Lote D): built once per process over the
        # in-process API, rebuilt per session by the wrapped change
        # hook -- see install_pwnagent_worker_wiring. A wiring failure
        # must not take the API down: log it and serve without a worker.
        try:
            await install_pwnagent_worker_wiring(
                session_manager, hook_bus=hook_bus, llm=app.state.llm_client
            )
        except Exception:
            logger.exception("pwnagent worker wiring failed; API continues without it")

    # FP-triage pipeline: every persisted finding goes through it exactly once
    # (class-level hook covers all FindingStorage instances: API scan + plugin paths).
    from pwnproxy.ai.triage import TriagePipeline, load_triage_config
    from pwnproxy.ai.triage.judge import LLMJudge
    from pwnproxy.shared.findings.storage import FindingStorage

    def _triage_storage():
        engine = session_manager.get_scanner_engine() if session_manager else scanner_engine
        return FindingStorage(engine)

    triage_pipeline = TriagePipeline(
        _triage_storage,
        hook_bus=hook_bus,
        judge=LLMJudge(app.state.llm_client),
        config=load_triage_config(),
    )
    app.state.triage_pipeline = triage_pipeline
    FindingStorage.on_saved = triage_pipeline.handle
    triage_pipeline.start()

    # RoomDispatcher: fan global HookBus events into per-session/job rooms
    from pwnproxy.transport.ws.events import room_dispatcher
    room_dispatcher._hook_bus = hook_bus
    app.state.room_dispatcher = room_dispatcher
    # Fire-and-forget: runs for app lifetime, subscribes to HookBus channels
    dispatcher_task = asyncio.create_task(room_dispatcher.start())
    app.state.room_dispatcher_task = dispatcher_task

    @app.on_event("shutdown")
    async def _stop_room_dispatcher():
        with contextlib.suppress(Exception):
            await room_dispatcher.stop()
        with contextlib.suppress(Exception):
            dispatcher_task.cancel()

    @app.on_event("shutdown")
    async def _stop_pwnagent_worker():
        await shutdown_pwnagent_runtime(app)

    config = uvicorn.Config(
        app,
        host=host,
        port=port,
        log_level="info",
        access_log=False,
    )
    server = uvicorn.Server(config)

    async def _serve() -> None:
        with contextlib.suppress(asyncio.CancelledError):
            await server.serve()

    task = asyncio.create_task(_serve())
    logger.info(f"API server started on {host}:{port}")
    return task
