import asyncio
import contextlib
import json
import logging
import os
import signal
import sys
from pathlib import Path
from typing import Any

import typer
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel

from apps.api.server import start_api_server
from apps.terminal.cli.session_prompt import _interactive_session_prompt
from pwnproxy.services.crawler.process import CrawlerProcess
from pwnproxy.services.crawler.republish import relay_crawler_event
from pwnproxy.services.proxy.proxy_process import ProxyProcess
from pwnproxy.services.proxy.relay import relay_worker_event
from pwnproxy.shared.api_token import SCOPE_FULL, TOKEN_ENV, read_token, token_path
from pwnproxy.shared.bus.transports.inprocess import InProcessBus
from pwnproxy.shared.config_dir import config_dir
from pwnproxy.shared.db import create_engine as create_traffic_engine
from pwnproxy.shared.db import init_db
from pwnproxy.shared.flow_filter import FlowFilter
from pwnproxy.shared.hooks import HookBus
from pwnproxy.shared.http_server import check_public_address
from pwnproxy.shared.ports import DEFAULT_API_PORT, DEFAULT_CALLBACK_PORT, DEFAULT_PROXY_PORT, DEFAULT_WEB_PORT

logger = logging.getLogger(__name__)
console = Console()


def _web_ui_url(token: str | None, web_port: int = DEFAULT_WEB_PORT) -> str:
    """Return the Web UI URL, with the token in the fragment when there is one.

    The fragment never reaches the server (the browser does not send it), and it
    is the one place the token is allowed to appear: the Web UI reads it, stores
    it and strips it from the address bar.

    Args:
        token: A ``full`` token, or ``None`` when none could be read.
        web_port: Port the Web UI is served on.

    Returns:
        ``http://127.0.0.1:<web_port>/#token=<token>``, or the bare URL.
    """
    url = f"http://127.0.0.1:{web_port}/"
    return f"{url}#token={token}" if token else url


def _set_cli_proxy_config(session_manager: Any, host: str, proxy_port: int, upstream: str | None) -> None:
    """Apply the CLI host/port/upstream onto ``session_manager.proxy_config``.

    Host/port always come from the CLI; upstream only when one was given,
    so an omitted ``--upstream`` never clobbers the value a session saved
    in its ``proxy.json``. Applied before the session operations and again
    after them, because ``load()``/``_use_default_session()`` reset the
    config from the session files (keeping only host/port).
    """
    session_manager.proxy_config.host = host
    session_manager.proxy_config.port = proxy_port
    if upstream is not None:
        session_manager.proxy_config.upstream = upstream


def startup_panel_lines(
    *,
    session_name: str | None,
    host: str,
    proxy_port: int,
    api_port: int,
    web_port: int = DEFAULT_WEB_PORT,
    api_token: str | None = None,
    api_token_path: Path | None = None,
    env_token: bool = False,
    upstream: str | None = None,
    dashboard: bool = False,
    proxy_running: bool = True,
    proxy_last_error: str | None = None,
) -> list[str]:
    """Build the lines of the startup panel.

    Pulled out of :func:`start` so the panel can be asserted without starting
    anything. The token appears **only** inside the Web UI URL: every other line
    prints the file path, never the secret — this panel lands in a terminal and,
    under ``--tui``, the process log is a file on disk.

    When ``PWNPROXY_API_TOKEN`` is set the server accepts **that** value and
    ignores the file, so a URL built from the file would not authenticate. In
    that case the panel prints the bare URL (no fragment) plus a note naming the
    variable — never its value, because this panel may end up in CI logs.

    Args:
        session_name: Active session, or ``None``.
        host: Host the proxy and the API bind to.
        proxy_port: Proxy port.
        api_port: API port.
        web_port: Web UI port.
        api_token: The ``full`` token from the file, for the Web UI fragment.
        api_token_path: File the token lives in.
        env_token: Whether ``PWNPROXY_API_TOKEN`` is defined (it wins over the
            file, so the fragment is omitted).
        upstream: Upstream proxy URL, when one was given.
        dashboard: Whether the TUI was launched.
        proxy_running: Whether the proxy worker is actually up. When
            ``False`` the panel says so instead of printing its address as
            if it were ready (callers that do not know pass the default).
        proxy_last_error: Sentence of the last failed start, shown under
            the not-started line when there is one.

    Returns:
        Rich-markup lines, ready for ``Panel("\\n".join(...))``.
    """
    lines = [f"[green]Session:[/] {session_name or '[dim](none)[/]'}"]
    if proxy_running:
        lines.append(f"[green]Proxy    →[/] [bold]http://{host}:{proxy_port}[/]")
    else:
        lines.append("[yellow]Proxy    →[/] [yellow]not started[/]")
        if proxy_last_error:
            lines.append(f"[red]Proxy error:[/] {escape(proxy_last_error)}")
    lines.extend(
        [
            f"[green]API      →[/] [bold]http://{host}:{api_port}[/]",
            f"[green]API Docs →[/] [bold]http://{host}:{api_port}/docs[/]",
        ]
    )
    if api_token_path is not None:
        lines.append(f"[green]API token →[/] [dim]{api_token_path}[/]")
    if env_token:
        lines.append(f"[green]Web UI   →[/] [bold]{_web_ui_url(None, web_port)}[/]")
        lines.append("[yellow]token:[/] PWNPROXY_API_TOKEN (from the environment; ask whoever set it)")
    else:
        lines.append(f"[green]Web UI   →[/] [bold]{_web_ui_url(api_token, web_port)}[/]")
    if upstream:
        lines.append(f"[cyan]Upstream:[/] {upstream}")
    if dashboard:
        lines.append("[green]TUI dashboard[/] launched (press Q or Ctrl+Q to quit)")
    else:
        lines.append("[dim]Press Ctrl+C to stop[/]")
    return lines


def start(
    host: str = typer.Option("127.0.0.1", "--host", help="Bind address for both proxy and API"),
    proxy_port: int = typer.Option(DEFAULT_PROXY_PORT, "--proxy-port", help="Proxy listen port"),
    api_port: int = typer.Option(DEFAULT_API_PORT, "--api-port", help="API server port"),
    tui: bool = typer.Option(False, "--tui", help="Launch TUI dashboard"),
    no_tui: bool = typer.Option(False, "--no-tui", help="Run without TUI (default)"),
    upstream: str = typer.Option(None, "--upstream", help="Upstream proxy URL (socks5://host:port or http://host:port)"),
    session: str = typer.Option(None, "--session", help="Load an existing session on boot"),
    session_name: str = typer.Option(None, "--session-name", help="Create and activate a new session on boot"),
    no_restore_session: bool = typer.Option(False, "--no-restore-session", help="Start with empty state, do not restore last session"),
    resume_last: bool = typer.Option(False, "--resume-last", help="Restore the last used session without asking (used by dev scripts after 'session pick'); falls back to 'default' when none is recorded"),
    callback_port: int = typer.Option(DEFAULT_CALLBACK_PORT, "--callback-port", help="Port for SSRF callback server"),
    oob_public_host: str = typer.Option(None, "--oob-public-host", help="Host name only, without http:// (e.g. an ngrok domain), advertised in OOB callback URLs; a pasted full URL is rejected at startup naming the flags to use. Unset: the bind host is advertised, and a warning prints if that looks unreachable from a real remote target."),
    oob_public_port: int | None = typer.Option(None, "--oob-public-port", min=1, max=65535, help="Public port advertised in OOB callback URLs. Omit for tunnels with an implied port (e.g. ngrok https)."),
    oob_public_scheme: str = typer.Option("http", "--oob-public-scheme", help="Scheme advertised in OOB callback URLs (http|https)."),
):
    # Fail fast on flag combinations that contradict each other: --resume-last
    # already decides which session to use, so mixing it with the explicit
    # session selectors or with --no-restore-session is always a mistake.
    conflicts = [
        name for name, value in (
            ("--session", session),
            ("--session-name", session_name),
            ("--no-restore-session", no_restore_session),
        ) if value
    ]
    if resume_last and conflicts:
        console.print(f"[bold red]ERROR:[/] --resume-last cannot be combined with {', '.join(conflicts)}.")
        raise typer.Exit(2)

    # Reject an advertised OOB address that cannot form a callback URL before
    # any engine, port or folder is touched: a pasted tunnel URL used to be
    # embedded verbatim in every payload (http://https://...), a silent
    # false negative. escape() keeps bracketed values out of Rich markup.
    try:
        check_public_address(oob_public_host, oob_public_scheme)
    except ValueError as exc:
        console.print(f"[bold red]ERROR:[/] {escape(str(exc))}")
        raise typer.Exit(2) from exc

    # Validate the explicit session flags before any engine, port or folder is
    # touched: a bad name used to surface as a traceback from inside the run.
    from pwnproxy.services.session.names import existing_session_path, validate_session_name
    try:
        if session_name is not None:
            validate_session_name(session_name)
        elif session is not None:
            existing_session_path(session)
    except ValueError as exc:
        console.print(f"[red]{exc}[/]")
        raise typer.Exit(1) from exc

    async def _run():
        # Reconfigure logging based on mode
        for h in logging.root.handlers[:]:
            logging.root.removeHandler(h)

        if tui:
            log_file = config_dir() / "proxy.log"
            log_file.parent.mkdir(parents=True, exist_ok=True)
            logging.basicConfig(
                filename=str(log_file),
                level=logging.INFO,
                format="%(asctime)s %(name)s %(message)s",
                force=True,
            )
            logging.getLogger("mitmproxy").setLevel(logging.WARNING)
            logging.getLogger("uvicorn").setLevel(logging.WARNING)
        else:
            logging.basicConfig(
                level=logging.INFO,
                format="%(levelname)s:%(name)s:%(message)s",
                force=True,
            )
        hook_bus = HookBus()
        bus = InProcessBus()

        # Crawler process: created before SessionManager so it can be passed as on_session_change callback.
        crawler = CrawlerProcess()

        def _on_crawler_event(topic: str, data: dict) -> None:
            """Forward crawler events: persist crawler.flow to traffic.db,
            forward everything else to hook_bus for WS delivery.

            ``relay_crawler_event`` asks the session manager for the live
            traffic engine and the active session, so a crawl that keeps running
            across a session switch writes to the session active now, not to the
            one the process started with. ``scan_gate`` is the auto-scan rule
            (scope on + in scope): the crawl keeps storing, only the scan
            delivery is gated. ``bus`` is the ``InProcessBus`` the scanner
            plugins consume: the crawled flow goes there exactly like the
            proxy's, which is what makes «scan while crawling» reach them.
            """
            relay_crawler_event(
                topic,
                data,
                hook_bus=hook_bus,
                bus=bus,
                session_manager=session_manager,
                traffic_engine=traffic_engine,
                scan_gate=flow_filter,
            )

        crawler.set_event_callback(_on_crawler_event)

        def _on_proxy_event(topic: str, data: dict) -> None:
            """Bridge events from proxy worker to HookBus (PluginLoader consumers).

            ``relay_worker_event`` owns the mapping and the auto-scan gate: an
            automatically captured flow only reaches the plugins when the scope
            is on, has include rules and the URL is in scope.
            """
            relay_worker_event(
                topic,
                data,
                hook_bus=hook_bus,
                bus=bus,
                flow_filter=flow_filter,
                session_name=session_manager.active_name,
            )

            # Relay scope-filtered responses to the crawler worker.
            if topic == "proxy.flow" and crawler.running:
                crawler.relay_flow(data)

        traffic_engine = create_traffic_engine()
        await init_db(traffic_engine)

        from apps.api.server import _create_scanner_engine
        scanner_engine = _create_scanner_engine()

        from pwnproxy.services.session.storage import TokenStorage
        token_storage = TokenStorage()
        await token_storage.init()

        from pwnproxy.services.session.consumer import SessionConsumer
        session_consumer = SessionConsumer(hook_bus, token_storage)
        await session_consumer.start()

        from pwnproxy.services.session.manager import SessionManager
        session_manager = SessionManager(
            traffic_engine=traffic_engine,
            scanner_engine=scanner_engine,
            token_storage=token_storage,
        )

        # Wire crawler restart on session change (no lambdas for clean closure).
        async def _on_session_change(_name: str) -> None:
            try:
                if session_manager.has_active_session:
                    await crawler.start(
                        db_path=str(session_manager.active_path / "crawler.db"),
                        scope_json=json.dumps(session_manager.scope.to_dict()),
                        ssl_insecure=session_manager.proxy_config.ssl_insecure,
                    )
                elif crawler.running:
                    await crawler.stop()
            except Exception as _exc:
                logger.warning("crawler session-change hook failed: %s", _exc)

        session_manager._on_session_change = _on_session_change

        # Scope change callback: publish scope.updated on hook_bus
        from pwnproxy.shared.bus.topics import SCOPE_UPDATED

        async def _on_scope_change(scope_dict: dict) -> None:
            hook_bus.publish(SCOPE_UPDATED, scope_dict)

        session_manager.set_scope_change_handler(_on_scope_change)
        # Override proxy host/port/upstream with CLI values BEFORE any
        # session ops (re-applied after them: load() resets the config
        # from the session files, keeping only host/port).
        _set_cli_proxy_config(session_manager, host, proxy_port, upstream)

        # Dynamic scope filter using FlowFilter, stays in sync with session scope.
        # ``scope_provider`` makes every decision read the scope in force: the
        # REST API replaces ``session_manager.scope`` on each change, and this
        # filter is what gates the auto-scan delivery below.
        # ``auto_scan_provider`` reads the switch through the manager on every
        # check: ``load()`` replaces the ``ProxyConfig`` instance, and the REST
        # endpoint may flip it without touching this filter.
        flow_filter = FlowFilter(
            session_manager.scope,
            scope_provider=session_manager.get_scope,
            auto_scan_provider=lambda: session_manager.proxy_config.auto_scan_enabled,
        )
        # REST endpoints reach this same instance for the live capture
        # toggle and for the interceptor scope re-wire.
        session_manager.flow_filter = flow_filter

        proxy = ProxyProcess()
        session_manager.set_proxy_engine(proxy)
        proxy.set_event_callback(_on_proxy_event)

        # ── Interceptor controller (must be created before session ops) ──
        from pwnproxy.services.proxy.interceptor.addon import InterceptorAddon
        from pwnproxy.services.proxy.interceptor.controller import InterceptorController
        intercept_queue: asyncio.Queue = asyncio.Queue()
        intercept_addon = InterceptorAddon(intercept_queue, flow_filter=flow_filter)
        interceptor_controller = InterceptorController(intercept_addon, on_intercepted=lambda f: None)
        interceptor_controller.start()
        session_manager.set_module_providers(interceptor_controller=interceptor_controller)

        # ── Session operations ──
        async def _use_default_session() -> None:
            # The manager owns the default-session activation, saved
            # scope/proxy config included (see SessionManager).
            await session_manager._use_default_session()

        prompted = False
        chosen: str | None = None
        if not session and not session_name and not no_restore_session and not resume_last and not tui:
            chosen = await _interactive_session_prompt(session_manager)
            if chosen == "__quit__":
                console.print("[yellow]Exiting.[/]")
                return
            prompted = True
            if not chosen:
                await session_manager._ensure_lazy()

        if not prompted:
            if no_restore_session:
                await _use_default_session()
            elif resume_last:
                await session_manager.start()
                if session_manager.active_name is None:
                    logger.info("No previous session to restore; starting with 'default'.")
                    await _use_default_session()
            else:
                await session_manager.start()
        try:
            if session_name:
                await session_manager.create(session_name)
            elif session:
                await session_manager.load(session)

            if prompted and chosen and chosen != "__quit__":
                await session_manager.load(chosen)
        except ValueError as exc:
            # Session names are validated before the run starts; this is the
            # race (the folder changed meanwhile) and answer: a sentence, not a
            # traceback.
            console.print(f"[red]{exc}[/]")
            raise typer.Exit(1) from exc

        # load()/default activation reset proxy_config from the session
        # files (host/port survive, upstream does not): put the CLI
        # values back so --upstream reaches the worker arguments.
        _set_cli_proxy_config(session_manager, host, proxy_port, upstream)
        # The main-process filter was built before the session config was
        # read; sync its capture switch with the config now in force.
        flow_filter.set_capture_enabled(bool(session_manager.proxy_config.capture_enabled))

        if session_manager.active_name is None:
            from pwnproxy.services.session.backup import no_sessions_notice

            notice = no_sessions_notice()
            if notice:
                console.print(f"[yellow]{notice}[/]")

        # Sessions left in ~/.pwnproxy while PWNPROXY_CONFIG_DIR points
        # elsewhere: stderr so a JSON consumer never sees it, and after the
        # restore notice (the two can both be true and say different things).
        from pwnproxy.services.session.legacy_notice import legacy_sessions_notice

        moved_notice = legacy_sessions_notice()
        if moved_notice:
            Console(stderr=True).print(f"[yellow]{moved_notice}[/]")

        # Auto-save starts on every path, even with no session yet: the
        # interactive picker never calls session_manager.start(), and a session
        # created or loaded later from the Web UI must auto-save too. The loop
        # does nothing while there is no active session.
        session_manager.start_auto_save()

        traffic_engine = session_manager.get_traffic_engine()
        scanner_engine = session_manager.get_scanner_engine()
        token_storage = session_manager.get_token_storage()

        # HookBus no longer needs a scope filter
        intercept_addon.set_scope_filter(flow_filter)

        from pwnproxy.services.intruder.engine import IntruderEngine
        from pwnproxy.services.repeater.engine import RepeaterEngine
        intruder_engine = IntruderEngine()
        repeater_engine = RepeaterEngine()

        # Route-test recording (the cartographer's "tested" signal): the
        # destination is ONE per process and the entry point owns it — the
        # provider reads the session's cartographer database from the
        # manager on every write, so it follows session switches. Removed
        # with a final flush at shutdown.
        from pwnproxy.services.cartographer.route_tests import (
            install_route_tests_sink,
            shutdown_route_tests,
        )

        install_route_tests_sink(session_manager.get_cartographer_engine)

        if upstream:
            valid_schemes = ("http://", "https://", "socks5://")
            if not upstream.lower().startswith(valid_schemes):
                console.print("[bold red]ERROR:[/] Invalid upstream URL scheme")
                console.print(f"[yellow]Supported schemes: {', '.join(valid_schemes)}[/]")
                raise typer.Exit(1)

        from pwnproxy.plugins.core.loader import PluginLoader
        plugin_loader = PluginLoader(hook_bus=hook_bus, bus=bus)
        session_manager.set_module_providers(plugin_loader=plugin_loader)
        # Wire PluginLoader with SessionManager and start it
        plugin_loader._session_manager = session_manager

        # Auto-scan batch tracker: windows flows so the UI can see when an
        # auto-scan batch started/finished (the proxy auto-scan path has no
        # TaskStore entry).
        from pwnproxy.plugins.core.autoscan import AutoScanTracker
        autoscan = AutoScanTracker(hook_bus=hook_bus)
        autoscan.start()
        plugin_loader.autoscan = autoscan

        # Start the OOB callback server on the configured port so SSRF/OOB
        # scanners probe the real callback listener instead of a hardcoded port.
        # The public address advertised in the payload URLs is a separate,
        # explicit setting (--oob-public-host/--oob-public-port/--oob-public-
        # scheme): the bind host is not necessarily reachable by a remote target.
        try:
            import pwnproxy.shared.http_server as _http_mod
            _http_mod._server = _http_mod.HTTPCallbackServer(
                host="127.0.0.1",
                port=callback_port,
                public_host=oob_public_host,
                public_port=oob_public_port,
                public_scheme=oob_public_scheme,
            )
            cb = await _http_mod.get_server()
            await cb.start()
            warning = cb.looks_unreachable()
            if warning:
                console.print(f"[yellow]{warning}[/]")
            logger.info("OOB callback server started on 127.0.0.1:%s", callback_port)
        except Exception as _e:
            logger.warning("Could not start OOB callback server on port %s: %s", callback_port, _e)

        await plugin_loader.start()

        api_task = await start_api_server(
            hook_bus=hook_bus,
            bus=bus,
            traffic_engine=traffic_engine,
            scanner_engine=scanner_engine,
            repeater_engine=repeater_engine,
            intruder_engine=intruder_engine,
            interceptor_controller=interceptor_controller,
            token_storage=token_storage,
            session_manager=session_manager,
            plugin_loader=plugin_loader,
            proxy_engine=proxy,
            crawler_process=crawler,
            autoscan_tracker=autoscan,
            host=host,
            port=api_port,
            proxy_port=proxy_port,
        )

        # Ensure crawler is running for the initial session (idempotent if already started via callback).
        if session_manager.has_active_session:
            try:
                await crawler.start(
                    db_path=str(session_manager.active_path / "crawler.db"),
                    scope_json=json.dumps(session_manager.scope.to_dict()),
                    ssl_insecure=session_manager.proxy_config.ssl_insecure,
                )
            except Exception as e:
                logger.warning("Initial crawler start failed: %s", e)

        shutdown_event = asyncio.Event()

        def _on_sigint():
            shutdown_event.set()
        if sys.platform != "win32":
            try:
                loop = asyncio.get_running_loop()
                loop.add_signal_handler(signal.SIGINT, _on_sigint)
                loop.add_signal_handler(signal.SIGTERM, _on_sigint)
            except NotImplementedError:
                pass
        else:
            signal.signal(signal.SIGINT, lambda s, f: shutdown_event.set())
            signal.signal(signal.SIGTERM, lambda s, f: shutdown_event.set())

        dashboard_task = None
        if tui:
            from apps.terminal.tui.app import DashboardApp

            ws_host = "127.0.0.1"
            dashboard = DashboardApp(
                host=ws_host,
                api_port=api_port,
                hook_bus=hook_bus,
                interceptor_controller=interceptor_controller,
            )
            # run_dashboard() closes the dashboard's API client on the way out.
            dashboard_task = asyncio.create_task(dashboard.run_dashboard())

        err_console = Console(stderr=True)
        # ensure_tokens() ran inside start_api_server, so the file exists by now.
        # With PWNPROXY_API_TOKEN set the server accepts that value and ignores
        # the file, so the panel prints the bare URL plus a note: a fragment built
        # from the file would not authenticate, and the variable's value is never
        # printed (this panel can land in a CI log).
        panel_lines = startup_panel_lines(
            session_name=session_manager.active_name,
            host=host,
            proxy_port=proxy_port,
            api_port=api_port,
            api_token=read_token(SCOPE_FULL),
            api_token_path=token_path(SCOPE_FULL),
            env_token=bool((os.environ.get(TOKEN_ENV) or "").strip()),
            upstream=upstream,
            dashboard=dashboard_task is not None,
            proxy_running=proxy.running,
            proxy_last_error=proxy.last_error,
        )
        err_console.print(Panel("\n".join(panel_lines), title="[bold]pwnproxy[/]"))

        try:
            if dashboard_task:
                shutdown_task = asyncio.create_task(shutdown_event.wait())
                await asyncio.wait(
                    [shutdown_task, dashboard_task],
                    return_when=asyncio.FIRST_COMPLETED,
                )
            else:
                await shutdown_event.wait()
        except asyncio.CancelledError:
            pass

        console.print("\n[bold yellow]Shutting down...[/]")
        await crawler.stop()
        await proxy.stop()
        interceptor_controller.stop()
        await plugin_loader.shutdown()
        await session_consumer.stop()
        await session_manager.stop()
        # Final route-test flush: the destination leaves with nothing
        # pending (the session engines are still open at this point).
        await shutdown_route_tests()
        api_task.cancel()
        if dashboard_task:
            dashboard_task.cancel()

        await asyncio.gather(
            traffic_engine.dispose(),
            scanner_engine.dispose(),
            api_task,
            return_exceptions=True,
        )

    with contextlib.suppress(KeyboardInterrupt):
        asyncio.run(_run())
