import asyncio
import contextlib
import logging
from pathlib import Path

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
