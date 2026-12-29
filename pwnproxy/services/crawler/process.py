"""Manager for the passive crawler worker subprocess.

Spawns ``crawler_worker`` via the shared :class:`WorkerProcess` (design
D4/D10): control orders (``scope.updated``, ``crawl.start`` …) travel over
the worker's stdin, one JSON line each.

Direction of the two bridges:
- feed (main → crawler): a ``TcpBridgeServer`` owned by this manager; the
  worker connects as a client (port passed via ``--feed-port``) and
  receives only ``crawler.feed`` events.
- results (crawler → main): the worker owns a ``TcpBridgeServer`` whose
  port it prints on stdout (``EVENT_PORT=``); this manager connects a
  ``TcpBridgeClient`` and forwards ``crawler.url`` events to the callback.
"""

import asyncio
import json
import logging
from collections.abc import Callable
from typing import Any

from pwnproxy.shared.bus.transports.tcp_bridge import TcpBridgeClient, TcpBridgeServer
from pwnproxy.shared.worker_process import WorkerProcess

logger = logging.getLogger(__name__)


class CrawlerProcess:
    """Manages the passive crawler worker subprocess."""

    def __init__(self):
        self._worker: WorkerProcess | None = None
        self._event_port: int = 0
        self._results_bridge: TcpBridgeClient | None = None
        self._feed_server = TcpBridgeServer()
        self._feed_started = False
        self._on_event: Callable[[str, Any], None] | None = None
        # Idempotency key: (db_path, ssl_insecure) only (D10). The scope is
        # NOT part of it: a scope-only change goes to the running worker
        # over stdin instead of restarting it and killing the active crawl.
        self._last_params: tuple[str, bool] | None = None

    @property
    def running(self) -> bool:
        return self._worker.running if self._worker is not None else False

    def set_event_callback(self, callback: Callable[[str, Any], None]) -> None:
        """Register a callback receiving events from the worker (e.g. ``crawler.url``)."""
        self._on_event = callback

    def status(self) -> dict:
        return {
            "running": self.running,
            "pid": self._worker.pid if self._worker is not None else None,
            "event_port": self._event_port if self.running else 0,
            "feed_port": self._feed_server.port if self._feed_started else 0,
        }

    async def start(self, db_path: str, scope_json: str | None = None, ssl_insecure: bool = True) -> None:
        """Start the crawler worker.

        Idempotent on ``(db_path, ssl_insecure)`` only: with the same key
        and the worker running, ``start`` just pushes the new scope over
        stdin and returns, without touching the active job (D10).
        """
        params = (db_path, ssl_insecure)
        if self.running and self._last_params == params:
            if scope_json is not None:
                self.send_to_worker("scope.updated", json.loads(scope_json))
            return
        await self.stop()

        if not self._feed_started:
            await self._feed_server.start()
            self._feed_started = True

        scope_dict = json.loads(scope_json) if scope_json else {}
        args = [
            "-m", "pwnproxy.services.crawler.crawler_worker",
            "--db-path", db_path,
            "--feed-port", str(self._feed_server.port),
        ]
        if ssl_insecure:
            args.append("--ssl-insecure")

        logger.info("Starting crawler subprocess (db=%s)", db_path)
        worker = WorkerProcess("crawler")
        self._worker = worker
        self._event_port = await worker.start(args, scope=scope_dict)
        logger.info("Crawler event port: %s", self._event_port)

        # The worker prints EVENT_PORT before its feed client connects; wait
        # for that connection so flows published right after start() are not
        # silently dropped by the feed server (publish to zero clients is a no-op).
        for _ in range(50):
            if self._feed_server.clients > 0:
                break
            if not worker.alive:
                raise RuntimeError("Crawler worker exited during startup")
            await asyncio.sleep(0.1)
        else:
            logger.warning("Crawler feed client did not connect within 5s; flows may be dropped")

        self._results_bridge = TcpBridgeClient(
            host="127.0.0.1",
            port=self._event_port,
            on_event=self._on_event,
        )
        await self._results_bridge.start()
        self._last_params = params

    def relay_flow(self, flow_dict: dict) -> bool:
        """Forward a proxy flow dict to the worker. Best-effort: drops silently
        when the crawler is not running or no client is connected."""
        if not self.running or self._feed_server.clients == 0:
            return False
        asyncio.create_task(self._feed_server.publish("crawler.feed", flow_dict))
        return True

    def send_to_worker(self, topic: str, data: dict) -> bool:
        """Send a control message to the worker over stdin (its control
        channel). Returns False if the worker is not alive."""
        if self._worker is None:
            return False
        return self._worker.send(topic, data)

    async def stop(self) -> None:
        if self._results_bridge:
            await self._results_bridge.stop()
            self._results_bridge = None

        if self._worker is not None:
            logger.info("Stopping crawler subprocess")
            await self._worker.stop()
            self._worker = None

        if self._feed_started:
            await self._feed_server.stop()
            self._feed_started = False

        self._event_port = 0
        self._last_params = None

    async def restart(self, db_path: str, scope_json: str | None = None, ssl_insecure: bool = True) -> None:
        await self.start(db_path=db_path, scope_json=scope_json, ssl_insecure=ssl_insecure)
