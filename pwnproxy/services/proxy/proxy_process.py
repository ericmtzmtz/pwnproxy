"""Lifecycle of the proxy worker subprocess.

The worker is launched, watched and stopped through
:class:`~pwnproxy.shared.worker_process.WorkerProcess`; this class only adds
the proxy specifics: the worker arguments, the TCP bridge to its events and
the state the API publishes (``running`` / ``starting`` / ``active`` /
``last_error``). The scope travels as the first stdin line and later
``scope.updated`` lines, never on the command line.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
from collections.abc import Callable
from typing import Any

from pwnproxy.services.session.manager import ProxyConfig
from pwnproxy.shared.bus.transports.tcp_bridge import TcpBridgeClient
from pwnproxy.shared.worker_process import WorkerProcess, WorkerStartError

logger = logging.getLogger(__name__)

#: (host, port, ssl_insecure, upstream, db_path, capture_enabled): the
#: parameters a restart would change. Re-starting with the same tuple only
#: re-sends the scope.
_LaunchParams = tuple[str, int, bool, str | None, str | None, bool]


def _parse_scope_json(scope_json: str | None) -> dict | None:
    """Parse a scope payload; ``None`` (no session/scope) means empty scope."""
    if scope_json is None:
        return {}
    try:
        data = json.loads(scope_json)
    except ValueError as exc:
        logger.warning("Ignoring an unreadable scope payload: %s", exc)
        return None
    if not isinstance(data, dict):
        logger.warning("Ignoring a scope payload that is not an object: %r", data)
        return None
    return data


class ProxyProcess:
    """Manages the proxy worker subprocess."""

    def __init__(self) -> None:
        self._worker: WorkerProcess | None = None
        self._bridge: TcpBridgeClient | None = None
        self._event_port: int = 0
        self._on_event: Callable[[str, Any], None] | None = None
        self._lock = asyncio.Lock()
        self._last_error: str | None = None
        self._last_params: _LaunchParams | None = None
        self._stop_generation = 0

    @property
    def running(self) -> bool:
        """The worker announced it is listening and is still alive."""
        return self._worker is not None and self._worker.running

    @property
    def starting(self) -> bool:
        """The worker was launched but has not announced itself yet."""
        return (
            self._worker is not None
            and self._worker.alive
            and not self._worker.running
        )

    @property
    def active(self) -> bool:
        """Running or starting: a scope-shaped change must reach either."""
        return self.running or self.starting

    @property
    def last_error(self) -> str | None:
        """Sentence of the last failed start/restart or unexpected end."""
        return self._last_error

    def set_event_callback(self, callback: Callable[[str, Any], None]) -> None:
        """Register a callback to receive events from the worker.

        The callback receives the event name and the payload object.
        """
        self._on_event = callback
        if self._bridge is not None:
            self._bridge._on_event = callback  # noqa: SLF001 - same bridge owner

    @staticmethod
    def _build_args(config: ProxyConfig, db_path: str | None) -> list[str]:
        """Worker arguments (everything after ``sys.executable``)."""
        args = [
            "-m",
            "pwnproxy.services.proxy.proxy_worker",
            "--listen-host",
            config.host,
            "--listen-port",
            str(config.port),
        ]
        if config.ssl_insecure:
            args.append("--ssl-insecure")
        if config.upstream:
            args.extend(["--upstream", config.upstream])
        if not config.capture_enabled:
            args.append("--no-capture-enabled")
        args.append("--auto-scan" if config.auto_scan_enabled else "--no-auto-scan")
        if db_path:
            args.extend(["--db-path", db_path])
        return args

    async def start(
        self,
        config: ProxyConfig,
        db_path: str | None = None,
        scope_json: str | None = None,
    ) -> None:
        """Start the proxy worker, or just re-send the scope if it is
        already active with the same parameters."""
        async with self._lock:
            await self._start_locked(config, db_path=db_path, scope_json=scope_json)

    async def stop(self) -> None:
        """Stop the worker. A stop during a start wins over that start:
        the stop is requested on the starting worker *before* waiting for
        the lock, so the start is cancelled right away; then, under the
        lock, the bridge client is closed first and the worker is stopped.
        """
        self._stop_generation += 1
        worker = self._worker
        if worker is not None:
            worker.request_stop()
        async with self._lock:
            await self._stop_locked(clear_last_error=True)

    async def restart(
        self,
        config: ProxyConfig,
        db_path: str | None = None,
        scope_json: str | None = None,
    ) -> None:
        """Replace the current worker with a fresh one."""
        async with self._lock:
            await self._stop_locked(clear_last_error=False)
            await self._start_locked(config, db_path=db_path, scope_json=scope_json)

    async def send_scope_update(self, scope_json: str) -> None:
        """Send a new scope to the worker over its stdin control channel."""
        worker = self._worker
        if worker is None:
            return
        data = _parse_scope_json(scope_json)
        if data is None:
            return
        worker.send("scope.updated", data)

    def send_capture_update(self, enabled: bool) -> bool:
        """Send a live capture on/off order to the worker over stdin.

        Returns ``False`` when there is no live worker to receive it (the
        state still lands in ``proxy_config`` and is passed as a worker
        argument on the next start).
        """
        worker = self._worker
        if worker is None:
            return False
        return worker.send("capture.updated", {"enabled": bool(enabled)})

    def send_auto_scan_update(self, enabled: bool) -> bool:
        """Send a live auto-scan switch order to the worker over stdin.

        Mirror of :meth:`send_capture_update` (the switch is not part of
        ``_LaunchParams``, so a flip never restarts the worker). Returns
        ``False`` when there is no live worker to receive it; the state is
        already in ``proxy_config`` and travels as ``--auto-scan`` /
        ``--no-auto-scan`` on the next start.
        """
        worker = self._worker
        if worker is None:
            return False
        return worker.send("auto_scan.updated", {"enabled": bool(enabled)})

    # -- internals (callers hold the lock) ---------------------------------

    async def _start_locked(
        self,
        config: ProxyConfig,
        db_path: str | None = None,
        scope_json: str | None = None,
    ) -> None:
        params: _LaunchParams = (
            config.host,
            config.port,
            config.ssl_insecure,
            config.upstream,
            db_path,
            config.capture_enabled,
        )
        if self.active and self._last_params == params:
            await self.send_scope_update(scope_json or "{}")
            # The switch is not a launch parameter: a flip while the worker
            # runs never restarts it, so the re-send below is how it reaches
            # the live worker.
            self.send_auto_scan_update(bool(config.auto_scan_enabled))
            return

        generation = self._stop_generation
        await self._stop_locked(clear_last_error=False)

        scope = _parse_scope_json(scope_json)
        if scope is None:
            scope = {}

        worker_holder: list[WorkerProcess] = []

        def _on_exit(sentence: str) -> None:
            worker = worker_holder[0] if worker_holder else None
            if worker is not None and self._worker is not worker:
                return  # a stale worker must not touch the current state
            self._last_error = sentence
            bridge = self._bridge
            if bridge is not None:
                asyncio.create_task(self._close_bridge(bridge))

        worker = WorkerProcess("proxy", on_exit=_on_exit)
        worker_holder.append(worker)
        self._worker = worker
        if generation != self._stop_generation:
            # A stop() arrived while the old worker was stopping: it must
            # win over this start too, not just over one already running.
            worker.request_stop()

        logger.info(
            "Starting proxy subprocess on %s:%s", config.host, config.port
        )
        try:
            port = await worker.start(
                self._build_args(config, db_path), scope=scope
            )
        except WorkerStartError as exc:
            # Includes WorkerStartCancelled: the sentence is the truth the
            # API publishes until a good start or a requested stop clears it.
            self._last_error = str(exc)
            if self._worker is worker:
                self._worker = None
            raise
        self._event_port = port
        logger.info("Worker event port: %s", port)

        bridge = TcpBridgeClient(
            host="127.0.0.1",
            port=port,
            on_event=self._on_event,
        )
        self._bridge = bridge
        await bridge.start()
        self._last_params = params
        self._last_error = None

    async def _stop_locked(self, *, clear_last_error: bool) -> None:
        """Close the bridge first, then stop the worker process."""
        await self._close_bridge(self._bridge)
        self._bridge = None
        worker = self._worker
        if worker is not None:
            await worker.stop()
        self._worker = None
        self._event_port = 0
        self._last_params = None
        if clear_last_error:
            self._last_error = None

    async def _close_bridge(self, bridge: TcpBridgeClient | None) -> None:
        if bridge is None:
            return
        with contextlib.suppress(Exception):
            await bridge.stop()
        if self._bridge is bridge:
            self._bridge = None
            self._event_port = 0
            self._last_params = None
