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

    from pwnproxy.services.agents.seeds import seed_default_agents
    from pwnproxy.services.agents.storage import AgentsStorage, default_agents_engine
    from pwnproxy.services.hunt.service import HuntService
    from pwnproxy.services.pwnagent.api_client import InProcessAgentApi
    from pwnproxy.services.pwnagent.config import load_pwnagent_config
    from pwnproxy.services.pwnagent.service import PwnAgentService
    from pwnproxy.services.pwnagent.tools import build_tool_registry
    from pwnproxy.services.pwnagent.worker import PwnAgentWorker
    from pwnproxy.transport.rest.pwnagent import make_pwnagent_on_change

    api = InProcessAgentApi(app)
    registry = build_tool_registry(api)
    config = load_pwnagent_config()
    agents_storage = getattr(app.state, "agents_storage", None)
    if agents_storage is None:
        agents_storage = AgentsStorage(default_agents_engine())
        app.state.agents_storage = agents_storage
        await seed_default_agents(agents_storage)
    app.state.pwnagent_api = api
    app.state.pwnagent_worker = None

    async def _activate(name: str | None) -> Any:
        """Stop the previous worker; build+start one for the active session."""
        previous = getattr(app.state, "pwnagent_worker", None)
        if previous is not None:
            app.state.pwnagent_worker = None
            try:
                await previous.stop()
            except Exception:
                logger.warning("previous pwnagent worker did not stop cleanly", exc_info=True)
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
        worker = PwnAgentWorker(
            service=PwnAgentService(
                engine, on_change=make_pwnagent_on_change(hook_bus, session_name)
            ),
            hunt=HuntService(engine),
            agents=agents_storage,
            scope=session_manager.scope,
            llm=llm,
            config=config,
            task_store=task_store,
            session_manager=session_manager,
            registry=registry,
        )
        app.state.pwnagent_worker = worker
        await worker.on_session_activated()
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
        worker = getattr(app.state, "pwnagent_worker", None)
        if worker is not None:
            with contextlib.suppress(Exception):
                await worker.stop()
        api_client = getattr(app.state, "pwnagent_api", None)
        if api_client is not None:
            with contextlib.suppress(Exception):
                await api_client.aclose()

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
