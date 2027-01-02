"""The proxy worker subprocess.

Control arrives on stdin as JSON lines (see
:class:`~pwnproxy.shared.parent_channel.ParentChannel`): the first line is
always ``scope.updated`` with the scope in force, read before anything is
opened; later lines replace the scope, the capture switch
(``capture.updated``) or the auto-scan switch (``auto_scan.updated``) live,
and the end of stdin means
"finish" (the pending flows are stored by mitmproxy's ``done`` hook before
this process exits).

The worker announces itself on stdout exactly once: ``EVENT_PORT=<port>``
from the ``running`` hook (the proxy port is already accepting connections
and no startup error was recorded), or ``START_FAILED=<json sentence>``
followed by a non-zero exit when it cannot listen.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import errno
import json
import logging
import signal
import sys
from typing import Any

from mitmproxy.options import Options
from mitmproxy.tools.dump import DumpMaster

from pwnproxy.services.proxy.addons.session_headers import SessionHeadersAddon
from pwnproxy.services.proxy.addons.storage import StorageAddon
from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.shared.bus.transports.tcp_bridge import TcpBridgeServer
from pwnproxy.shared.flow_filter import FlowFilter
from pwnproxy.shared.models import Flow
from pwnproxy.shared.parent_channel import ParentChannel
from pwnproxy.shared.ports import DEFAULT_PROXY_PORT
from pwnproxy.shared.session_headers import set_session_headers_provider

logger = logging.getLogger("proxy_worker")


def _parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="pwnproxy worker process")
    p.add_argument("--listen-host", default="127.0.0.1")
    p.add_argument("--listen-port", type=int, default=DEFAULT_PROXY_PORT)
    p.add_argument("--ssl-insecure", action="store_true", default=False)
    p.add_argument("--upstream", default=None)
    p.add_argument(
        "--capture-enabled",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="capture traffic (use --no-capture-enabled to disable)",
    )
    p.add_argument(
        "--auto-scan",
        action=argparse.BooleanOptionalAction,
        default=False,
        help="hand captured flows to the active scanners (off by default)",
    )
    p.add_argument("--db-path", default=None)
    p.add_argument("--confdir", default="~/.mitmproxy")
    args = p.parse_args()
    logging.info(
        "Worker started with: listen=%s:%s, db_path=%s",
        args.listen_host,
        args.listen_port,
        args.db_path,
    )
    return args


class BridgeRelay:
    """Publish each captured flow once, when its response or error arrives.

    There is deliberately no ``request`` hook: mitmproxy only calls the
    hooks an addon defines, so a request is published exactly once — by
    ``response`` (or by ``error`` when no response ever arrives).
    """

    def __init__(self, bridge: TcpBridgeServer, flow_filter: FlowFilter) -> None:
        self._bridge = bridge
        self._flow_filter = flow_filter

    def response(self, f: Any) -> None:
        self._publish(f)

    def error(self, f: Any) -> None:
        self._publish(f)

    def _publish(self, f: Any) -> None:
        if not self._flow_filter.allow(f.request.pretty_url):
            return
        flow = Flow.from_mitmproxy(f)
        asyncio.create_task(self._bridge.publish("proxy.flow", flow.to_dict()))


class _Announcer:
    """Last addon added: announces the worker from the ``running`` hook."""

    def __init__(self, worker: ProxyWorker) -> None:
        self._worker = worker

    def running(self) -> None:
        self._worker._announce()


class ProxyWorker:
    """Runs mitmproxy as a subprocess, controlled by the API."""

    def __init__(self, args: argparse.Namespace) -> None:
        self._args = args
        self._listen_host = str(getattr(args, "listen_host", "127.0.0.1"))
        self._listen_port = int(
            getattr(args, "listen_port", DEFAULT_PROXY_PORT)
        )
        self._master: DumpMaster | None = None
        self._task: asyncio.Task[None] | None = None
        self._parent_task: asyncio.Task[None] | None = None
        self._bridge = TcpBridgeServer()
        self._running = False
        self._scope_config: ScopeConfig | None = None
        self._flow_filter: FlowFilter | None = None
        self._apply_scope({})
        assert self._flow_filter is not None
        self._flow_filter.set_capture_enabled(
            bool(getattr(args, "capture_enabled", True))
        )
        self._flow_filter.set_auto_scan_enabled(
            bool(getattr(args, "auto_scan", False))
        )
        self._stop_requested = False
        self._stop_started = False
        self._announced = False
        self._failed_sentence: str | None = None
        self._master_exit_code: int | None = None
        self._master_error: BaseException | None = None
        self._exit_code = 0

    # -- scope over the stdin control channel ------------------------------

    def _apply_scope(self, data: dict) -> None:
        """Replace the live scope; relay and storage share this filter."""
        self._scope_config = ScopeConfig(data)
        if self._flow_filter is None:
            self._flow_filter = FlowFilter(self._scope_config)
        else:
            self._flow_filter.set_scope(self._scope_config)

    def _on_parent_message(self, topic: str, data: dict) -> None:
        if topic == "scope.updated":
            self._apply_scope(data)
        elif topic == "capture.updated":
            if self._flow_filter is not None:
                self._flow_filter.set_capture_enabled(bool(data.get("enabled", True)))
        elif topic == "auto_scan.updated":
            if self._flow_filter is not None:
                self._flow_filter.set_auto_scan_enabled(bool(data.get("enabled", False)))
        else:
            logger.debug("Ignoring parent message topic %r", topic)

    async def read_initial_scope(self, channel: ParentChannel) -> bool:
        """Read the first control line; ``False`` when stdin ended first."""
        first = await channel.first()
        if first is None:
            return False
        topic, data = first
        self._on_parent_message(topic, data)
        return True

    async def _watch_parent(self, channel: ParentChannel) -> None:
        await channel.run(self._on_parent_message)
        # End of stdin = the parent is gone or asked us to finish: shut
        # mitmproxy down in order so StorageAddon.done() can flush.
        asyncio.create_task(self.stop())

    def _scope_filter(self, url: str) -> bool:
        if self._scope_config is None:
            return True
        return self._scope_config.is_in_scope(url)

    # -- lifecycle -----------------------------------------------------------

    async def start(self) -> None:
        channel = ParentChannel()
        if not await self.read_initial_scope(channel):
            return  # stdin ended before the first line: exit unannounced

        await self._bridge.start()
        if self._stop_requested:
            await self._bridge.stop()
            return

        opts = Options(
            listen_host=self._listen_host,
            listen_port=self._listen_port,
            ssl_insecure=bool(getattr(self._args, "ssl_insecure", False)),
            mode=[f"upstream:{self._args.upstream}"]
            if getattr(self._args, "upstream", None)
            else ["regular"],
        )
        self._master = DumpMaster(opts, with_termlog=False, with_dumper=False)
        confdir = str(getattr(self._args, "confdir", "~/.mitmproxy"))
        opts.update(confdir=_expand(confdir))

        flow_filter = self._flow_filter
        assert flow_filter is not None
        # Identification headers must be on the request BEFORE the relay and
        # the storage capture it, so the stored flow shows what was sent.
        # The provider reads the live ``_scope_config``: a later
        # ``scope.updated`` replaces ``_scope_config`` and the next request
        # picks the new headers without touching the addon list.
        set_session_headers_provider(lambda: self._scope_config)
        self._master.addons.add(SessionHeadersAddon())
        self._master.addons.add(BridgeRelay(self._bridge, flow_filter))

        db_path = getattr(self._args, "db_path", None)
        if db_path:
            from sqlalchemy.ext.asyncio import create_async_engine

            engine = create_async_engine(f"sqlite+aiosqlite:///{db_path}")

            class BridgeHookBus:
                def __init__(self, bridge: TcpBridgeServer) -> None:
                    self._bridge = bridge

                def publish(self, channel: str, data: dict) -> None:
                    asyncio.create_task(
                        self._bridge.publish("proxy." + channel, data)
                    )

            self._master.addons.add(
                StorageAddon(
                    db_engine=engine,
                    hook_bus=BridgeHookBus(self._bridge),
                    flow_filter=flow_filter,
                )
            )

        # Added last in `running`: the proxy port accepts connections by
        # then, and every other addon's startup has already happened.
        self._master.addons.add(_Announcer(self))

        self._parent_task = asyncio.create_task(self._watch_parent(channel))
        if self._stop_requested:
            # A stop won the race before the master ever ran (D5: the flag
            # is ours because Master.run() clears mitmproxy's should_exit).
            await self._bridge.stop()
            return

        logger.info(
            "Starting proxy on %s:%s", self._listen_host, self._listen_port
        )
        self._running = True
        self._task = asyncio.create_task(self._run_master())

    async def run(self) -> int:
        """Start, wait for mitmproxy to finish, clean up; return exit code."""
        await self.start()
        task = self._task
        if task is None:
            return self._exit_code
        with contextlib.suppress(asyncio.CancelledError, Exception):
            await task
        self._finish_after_master()
        await self._bridge.stop()
        return self._exit_code

    async def stop(self) -> None:
        """Shut mitmproxy down in order; never cancel its task.

        ``master.shutdown()`` lets ``Master.run()`` finish on its own: the
        ``done`` hook flushes the storage queue before the task ends.
        """
        if self._stop_started:
            return
        self._stop_started = True
        self._stop_requested = True
        self._running = False
        if self._master is not None:
            with contextlib.suppress(Exception):
                self._master.shutdown()
        task = self._task
        if task is not None:
            current = asyncio.current_task()
            if task is not current:
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await task
        await self._bridge.stop()

    async def _run_master(self) -> None:
        master = self._master
        if master is None:
            return
        try:
            await master.run()
        except SystemExit as exc:
            code: Any = exc.code
            self._master_exit_code = (
                code if isinstance(code, int) else (0 if code is None else 1)
            )
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # surfaced as START_FAILED by _finish_after_master
            self._master_error = exc
            self._master_exit_code = 1
            logger.error("Proxy master failed: %s", exc, exc_info=True)

    # -- announcement and failure sentences ----------------------------------

    def _announce(self) -> None:
        if self._announced or self._failed_sentence is not None:
            return
        if self._stop_requested:
            self._shutdown_master()
            return
        exc = self._proxyserver_last_exception()
        if exc is not None:
            self._fail_start(self._failure_sentence(exc))
            return
        sentence = self._errorcheck_sentence()
        if sentence is not None:
            self._fail_start(sentence)
            return
        self._announced = True
        print(f"EVENT_PORT={self._bridge.port}", flush=True)

    def _fail_start(self, sentence: str) -> None:
        if self._announced or self._failed_sentence is not None:
            return
        self._failed_sentence = sentence
        print(f"START_FAILED={json.dumps(sentence)}", flush=True)
        self._shutdown_master()

    def _shutdown_master(self) -> None:
        if self._master is not None:
            with contextlib.suppress(Exception):
                self._master.shutdown()

    def _finish_after_master(self) -> None:
        if self._failed_sentence is not None:
            self._exit_code = 1
            return
        if self._announced:
            self._exit_code = self._master_exit_code or 0
            return
        if self._stop_requested:
            self._exit_code = 0
            return
        exc = self._proxyserver_last_exception()
        if exc is not None:
            self._fail_start(self._failure_sentence(exc))
            self._exit_code = 1
            return
        error = self._master_error
        if error is not None:
            self._fail_start(_first_line(str(error)) or "The proxy failed to start.")
            self._exit_code = 1
            return
        sentence = self._errorcheck_sentence()
        if sentence is not None:
            self._fail_start(sentence)
            self._exit_code = 1
            return
        if self._master_exit_code:
            self._fail_start("The proxy failed to start.")
            self._exit_code = 1
            return
        self._exit_code = 0

    def _failure_sentence(self, exc: BaseException) -> str:
        """The D6 sentence for a listen failure, by type and errno only."""
        err_no = getattr(exc, "errno", None)
        if err_no is None:
            err_no = self._probe_bind_errno()
        sentence = self._sentence_for_errno(err_no)
        if sentence is not None:
            return sentence
        return _first_line(str(exc)) or type(exc).__name__

    def _sentence_for_errno(self, err_no: int | None) -> str | None:
        host = self._listen_host
        port = self._listen_port
        if err_no == errno.EADDRINUSE:
            return (
                f"Port {port} is already in use on {host}. "
                "Close the program that uses it or choose another --proxy-port."
            )
        if err_no == errno.EACCES:
            return (
                f"The system does not allow listening on port {port}. "
                "Choose another --proxy-port."
            )
        if err_no == errno.EADDRNOTAVAIL:
            return f"{host} is not an address of this machine. Check --host."
        return None

    def _probe_bind_errno(self) -> int | None:
        """errno of a fresh bind to the listen address, or ``None``.

        Only used on the failure path: some listen errors reach the proxy
        server instance with ``errno=None`` (mitmproxy's Rust listener
        wraps the OS error and drops the code), so the classification
        re-reads the errno from a real bind attempt instead of the text.
        The master has already failed at this point, so a probe here can
        never turn a good start into a failure.
        """
        import socket

        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            probe.bind((self._listen_host, self._listen_port))
        except OSError as exc:
            return exc.errno
        finally:
            probe.close()
        return None

    def _proxyserver_last_exception(self) -> BaseException | None:
        """The bind failure mitmproxy recorded on its server instance."""
        master = self._master
        if master is None:
            return None
        try:
            proxyserver = master.addons.get("proxyserver")
        except Exception:
            return None
        servers = getattr(proxyserver, "servers", None)
        if servers is None:
            return None
        try:
            instances = list(servers)
        except TypeError:
            return None
        for instance in instances:
            exc = getattr(instance, "last_exception", None)
            if exc is not None:
                return exc
        return None

    def _errorcheck_sentence(self) -> str | None:
        """First startup error mitmproxy's errorcheck recorded, if any."""
        master = self._master
        if master is None:
            return None
        try:
            errorcheck = master.addons.get("errorcheck")
        except Exception:
            return None
        records = getattr(getattr(errorcheck, "logger", None), "has_errored", None)
        if not records:
            return None
        first = records[0]
        get_message = getattr(first, "getMessage", None)
        text = get_message() if callable(get_message) else str(first)
        return _first_line(str(text))


def _expand(path: str) -> str:
    import os

    return os.path.expanduser(path)


def _first_line(text: str) -> str:
    stripped = text.strip()
    if not stripped:
        return ""
    return stripped.splitlines()[0].strip()


async def main() -> int:
    args = _parse_args()
    logging.basicConfig(level=logging.INFO)

    worker = ProxyWorker(args)

    def _request_stop() -> None:
        asyncio.create_task(worker.stop())

    if sys.platform != "win32":
        loop = asyncio.get_running_loop()
        loop.add_signal_handler(signal.SIGTERM, _request_stop)
        # SIGINT is ignored here: Ctrl+C reaches the whole console and the
        # parent decides the shutdown (D8).
        loop.add_signal_handler(signal.SIGINT, lambda: None)
    else:
        loop = asyncio.get_running_loop()
        signal.signal(signal.SIGINT, signal.SIG_IGN)

        def _on_sigterm(signum: int, frame: Any) -> None:
            loop.call_soon_threadsafe(_request_stop)

        signal.signal(signal.SIGTERM, _on_sigterm)

    return await worker.run()


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
