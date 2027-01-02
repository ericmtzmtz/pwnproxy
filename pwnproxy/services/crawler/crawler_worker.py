"""Crawler worker subprocess — slim coordinator.

Handles two roles:
1. **Passive**: receives ``crawler.feed`` events (proxy flow dicts) over a
   TcpBridge, extracts URLs, persists new ones to ``discovered_urls``.
2. **Active**: on ``crawl.start`` messages arriving over stdin (the control
   channel; the TCP feed only carries ``crawler.feed``), runs a BFS crawl
   from seeds using the ``CrawlEngine``, publishing ``crawler.flow`` and
   ``crawl.*`` events back to the main process.

The actual strategy logic lives in ``strategies/{passive,active,directory}.py``,
job lifecycle sequences in ``lifecycle.py``, and event publishing in ``events.py``.
This module wires them together and owns the process lifecycle (start/stop/signal).
"""

import argparse
import asyncio
import contextlib
import json
import logging
import signal
import sys

from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.services.crawler.events import EventPublisher
from pwnproxy.services.crawler.fetcher import (
    Fetcher,
)
from pwnproxy.services.crawler.lifecycle import (
    BruteforceStartConfig,
    CrawlStartConfig,
)
from pwnproxy.services.crawler.storage import DiscoveredURLStorage, JobStorage
from pwnproxy.services.crawler.strategies.active import run_crawl
from pwnproxy.services.crawler.strategies.directory import run_bruteforce
from pwnproxy.services.crawler.strategies.passive import (
    extract_and_persist,
    process_passive,
)
from pwnproxy.services.jobs.lifecycle import JobLifecycle
from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.services.session.target_policy import (
    TARGET_JOB_LABELS,
    TARGET_OUT_OF_SCOPE,
    build_target_blocked_message,
)
from pwnproxy.shared.bus.transports.tcp_bridge import TcpBridgeClient, TcpBridgeServer
from pwnproxy.shared.parent_channel import ParentChannel
from pwnproxy.shared.session_headers import set_session_headers_provider

# Backward-compatible re-exports for tests that import from this module.
BruteforceConfig = BruteforceStartConfig
CrawlConfig = CrawlStartConfig

logger = logging.getLogger("crawler_worker")


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="pwnproxy crawler worker")
    parser.add_argument("--db-path", required=True, help="Path to crawler.db SQLite file")
    parser.add_argument("--feed-port", type=int, required=True, help="Port of the main-process feed bridge")
    parser.add_argument("--ssl-insecure", action="store_true", default=False,
                        help="Disable TLS verification for active fetches")
    return parser.parse_args()


class CrawlerWorker:
    def __init__(self, args: argparse.Namespace):
        self._db_path = args.db_path
        self._ssl_insecure = args.ssl_insecure
        self._bridge = TcpBridgeServer()
        self._storage: DiscoveredURLStorage | None = None
        self._job_storage: JobStorage | None = None
        self._lifecycle_obj: JobLifecycle | None = None
        # Replaced by the first ParentChannel message in start(), before the
        # bridge or the feed open (design D3).
        self._scope = ScopeConfig()
        self._parent_task: asyncio.Task[None] | None = None
        self._stop_event = asyncio.Event()
        self._feed_client = TcpBridgeClient(
            host="127.0.0.1",
            port=args.feed_port,
            on_event=self._on_feed_event,
        )
        self._running = False
        # Shared mutable state for the coordinator and strategies.
        self._state: dict = {
            "active_task": None,
            "active_job_id": None,
            "active_job_type": None,  # "crawl" | "bruteforce" | None
            "stop_requested": False,
        }
        self._events: EventPublisher | None = None

    @property
    def _lifecycle(self) -> JobLifecycle | None:
        if getattr(self, "_lifecycle_obj", None) is None and self._job_storage is not None:
            self._lifecycle_obj = JobLifecycle(self._job_storage)
        return getattr(self, "_lifecycle_obj", None)

    async def start(self) -> None:
        channel = ParentChannel()
        first = await channel.first()
        if first is None:
            # stdin ended before the first line: exit without announcing.
            self._stop_event.set()
            return
        _topic, data = first  # always "scope.updated"
        self._scope = ScopeConfig(data)
        # Identification headers: the httpx hook reads the live scope on
        # every request (see pwnproxy.shared.session_headers).
        set_session_headers_provider(lambda: self._scope)

        engine = create_async_engine(f"sqlite+aiosqlite:///{self._db_path}", echo=False)
        self._storage = DiscoveredURLStorage(engine)
        await self._storage.create_table()
        self._job_storage = JobStorage(engine)

        # Crash recovery: mark stale running jobs as failed.
        stale = await self._lifecycle.recover_stale()
        if stale:
            logger.info("Crash recovery: marked %d stale running job(s) as failed", stale)

        await self._bridge.start()
        self._events = EventPublisher(self._bridge)
        print(f"EVENT_PORT={self._bridge.port}", flush=True)

        await self._feed_client.start()
        self._parent_task = asyncio.create_task(self._watch_parent(channel))
        self._running = True
        logger.info("Crawler worker started (scope in=%d out=%d enabled=%s)",
                    len(self._scope.in_scope), len(self._scope.out_of_scope), self._scope.enabled)

    async def _watch_parent(self, channel: ParentChannel) -> None:
        await channel.run(self._on_parent_message)
        asyncio.create_task(self.stop())  # end of stdin = "terminate" (D3)

    async def stop(self) -> None:
        self._running = False
        task = self._state["active_task"]
        if task and not task.done():
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await task
            self._state["active_task"] = None
        await self._feed_client.stop()
        await self._bridge.stop()
        stop_event = getattr(self, "_stop_event", None)
        if stop_event is not None:
            stop_event.set()

    # ── Feed event dispatcher ────────────────────────────────────────
    # The TCP feed only carries "crawler.feed" (main -> worker flows).
    # Control orders arrive over stdin via ParentChannel (see below).

    def _on_feed_event(self, topic: str, data: dict) -> None:
        if topic != "crawler.feed" or not isinstance(data, dict):
            return
        if not self._running:
            return
        asyncio.create_task(self._run_passive(data))

    # ── Parent (stdin) dispatcher ────────────────────────────────────

    def _on_parent_message(self, topic: str, data: dict) -> None:
        if topic == "scope.updated" and isinstance(data, dict):
            new_scope = ScopeConfig(data)
            if self._scope is not None:
                self._scope.in_scope = new_scope.in_scope
                self._scope.out_of_scope = new_scope.out_of_scope
                self._scope.enabled = new_scope.enabled
                self._scope.request_headers = new_scope.request_headers
            else:
                self._scope = new_scope
            logger.info("Scope updated live: in=%d out=%d enabled=%s",
                        len(self._scope.in_scope), len(self._scope.out_of_scope), self._scope.enabled)
            # Target policy (10-dic-2026): if the update closed the global
            # gate while a job was running, stop it with the policy's reason.
            # URLs that merely left scope are skipped by the engine/strategies
            # on their own — only the closed gate kills the whole job here.
            task = self._state["active_task"]
            if task and not task.done() and self._scope.target_gate_code() is not None:
                asyncio.create_task(self._block_active_job())
            return
        if topic == "crawl.start" and isinstance(data, dict):
            asyncio.create_task(self._handle_crawl_start(data))
            return
        if topic == "crawl.stop" and isinstance(data, dict):
            self._handle_crawl_stop(data)
            return
        if topic == "bruteforce.start" and isinstance(data, dict):
            asyncio.create_task(self._handle_bruteforce_start(data))
            return
        if topic == "bruteforce.stop" and isinstance(data, dict):
            self._handle_bruteforce_stop(data)
            return

    async def _run_passive(self, data: dict) -> None:
        if self._storage and self._events:
            await process_passive(data, self._scope, self._storage, self._events)

    # ── Active crawl ─────────────────────────────────────────────────

    async def _handle_crawl_start(self, msg: dict) -> None:
        if self._state["active_task"] and not self._state["active_task"].done():
            logger.warning("crawl.start ignored: a job is already running")
            return
        job_id = msg.get("job_id")
        config_raw = msg.get("config", {})
        if isinstance(config_raw, str):
            config_raw = json.loads(config_raw)
        config = CrawlStartConfig(
            seeds=config_raw.get("seeds", []),
            depth=config_raw.get("depth", 3),
            rate_limit=config_raw.get("rate_limit", 10.0),
            concurrency=config_raw.get("concurrency", 5),
            max_urls=config_raw.get("max_urls", 1000),
            respect_robots=config_raw.get("respect_robots", False),
            include_discovered=config_raw.get("include_discovered", False),
            scan_while_crawl=config_raw.get("scan_while_crawl", False),
        )
        # Target policy re-check (defence in depth): the API gate ran against
        # the scope at request time; by now the live scope may have changed.
        reason, blocked = self._scope.targets_blocked(config.seeds)
        if reason is not None:
            await self._refuse_start(job_id, "crawl", reason, blocked)
            return
        self._state["active_job_id"] = job_id
        self._state["active_job_type"] = "crawl"
        if self._events:
            await self._events.crawl_started(job_id)
        if self._lifecycle and job_id:
            await self._lifecycle.start(job_id)
        self._state["active_task"] = asyncio.create_task(
            self._run_crawl(job_id, config)
        )

    def _handle_crawl_stop(self, msg: dict) -> None:
        job_id = msg.get("job_id")
        task = self._state["active_task"]
        if task and not task.done():
            logger.info("Stopping crawl job %s", job_id)
            self._state["stop_requested"] = True
            task.cancel()
        if self._lifecycle and job_id:
            asyncio.create_task(self._lifecycle.safe_request_stop(job_id))
        self._state["active_task"] = None

    # ── Bruteforce ───────────────────────────────────────────────────

    async def _handle_bruteforce_start(self, msg: dict) -> None:
        if self._state["active_task"] and not self._state["active_task"].done():
            logger.warning("bruteforce.start ignored: a job is already running")
            return
        job_id = msg.get("job_id")
        config_raw = msg.get("config", {})
        if isinstance(config_raw, str):
            config_raw = json.loads(config_raw)
        config = BruteforceStartConfig(
            base_urls=config_raw.get("base_urls", []),
            wordlist=config_raw.get("wordlist", []),
            extensions=config_raw.get("extensions", []),
            status_filter=config_raw.get("status_filter", []),
            rate_limit=config_raw.get("rate_limit", 20.0),
            concurrency=config_raw.get("concurrency", 10),
            max_requests=config_raw.get("max_requests", 100_000),
            detect_soft404=config_raw.get("detect_soft404", True),
        )
        # Target policy re-check (defence in depth, same as crawl.start).
        reason, blocked = self._scope.targets_blocked(config.base_urls)
        if reason is not None:
            await self._refuse_start(job_id, "bruteforce", reason, blocked)
            return
        self._state["active_job_id"] = job_id
        self._state["active_job_type"] = "bruteforce"
        if self._events:
            await self._events.bruteforce_started(job_id)
        if self._lifecycle and job_id:
            await self._lifecycle.start(job_id)
        self._state["active_task"] = asyncio.create_task(
            self._run_bruteforce(job_id, config)
        )

    async def _refuse_start(
        self, job_id: int | None, job_type: str, reason: str, urls: list[str]
    ) -> None:
        """Refuse a start the target policy rejects: fail the job row + notify.

        Runs instead of any ``*.started`` event: consumers hear exactly one
        terminal story — ``crawl.blocked`` with the policy sentence, and the
        job (which the API already created after its own gate passed) ends up
        ``failed`` with that sentence as error. Never raises.

        The row is failed through ``JobStorage.update_status`` — the same
        primitive the REST API uses when the crawler process is unreachable —
        because the JobState machine has no ``created → failed`` edge and this
        job never left ``queued``. Mid-job blocks (:meth:`_block_active_job`)
        go through ``JobLifecycle.safe_fail`` instead: ``running → failed`` is
        legal there.
        """
        label = TARGET_JOB_LABELS.get(job_type, job_type)
        message = build_target_blocked_message(reason, job=label, urls=urls)
        logger.warning("Job %s refused by target policy (%s): %s", job_id, reason, message)
        if self._job_storage and job_id:
            job = await self._job_storage.get(job_id)
            if job is not None and job.get("status") not in (
                "completed", "failed", "cancelled", "stopped",
            ):
                await self._job_storage.update_status(job_id, "failed", error=message)
        if self._events:
            try:
                await self._events.crawl_blocked(job_type, reason, message, urls, job_id=job_id)
            except Exception:
                logger.exception("could not publish crawl.blocked for refused job")

    async def _block_active_job(self) -> None:
        """Stop the running job when a live scope update closed the gate.

        Order matters: ``safe_fail`` **before** ``task.cancel()`` — cancelling
        first lets the strategy's CancelledError path call ``safe_cancel`` and
        win the race, persisting `cancelled` instead of the policy reason.
        ``stop_requested`` then suppresses the generic "cancelled"
        ``crawl.failed``, so every consumer hears the single ``crawl.blocked``
        story. Never raises.
        """
        job_id = self._state["active_job_id"]
        job_type = self._state.get("active_job_type") or "crawl"
        code = self._scope.target_gate_code()
        message = build_target_blocked_message(
            code or TARGET_OUT_OF_SCOPE, job=TARGET_JOB_LABELS.get(job_type, job_type)
        )
        logger.warning("Stopping job %s: %s", job_id, message)
        self._state["stop_requested"] = True
        if self._lifecycle and job_id:
            await self._lifecycle.safe_fail(job_id, message)
        task = self._state["active_task"]
        if task and not task.done():
            task.cancel()
        if self._events:
            try:
                await self._events.crawl_blocked(job_type, code or TARGET_OUT_OF_SCOPE, message, [], job_id=job_id)
            except Exception:
                logger.exception("could not publish crawl.blocked for stopped job")

    def _handle_bruteforce_stop(self, msg: dict) -> None:
        job_id = msg.get("job_id")
        task = self._state["active_task"]
        if task and not task.done():
            logger.info("Stopping bruteforce job %s", job_id)
            self._state["stop_requested"] = True
            task.cancel()
        if self._lifecycle and job_id:
            asyncio.create_task(self._lifecycle.safe_request_stop(job_id))
        self._state["active_task"] = None

    # ── Strategy delegates (thin wrappers for backward-compat) ───────

    async def _run_crawl(self, job_id, config):
        """Delegate to strategy; accepts CrawlConfig or CrawlStartConfig."""
        if isinstance(config, CrawlStartConfig):
            start_config = config
        else:
            # Engine's CrawlConfig — adapt to CrawlStartConfig
            start_config = CrawlStartConfig(
                seeds=list(config.seeds),
                depth=config.depth,
                rate_limit=config.rate_limit,
                concurrency=config.concurrency,
                max_urls=config.max_urls,
                respect_robots=config.respect_robots,
                include_discovered=config.include_discovered,
                scan_while_crawl=getattr(config, "scan_while_crawl", False),
            )
        await run_crawl(
            job_id, start_config,
            scope=self._scope,
            ssl_insecure=self._ssl_insecure,
            storage=self._storage,
            lifecycle=self._lifecycle,
            events=self._events,
            state=self._state,
            fetcher_cls=Fetcher,
        )

    async def _run_bruteforce(self, job_id, config):
        """Delegate to strategy."""
        await run_bruteforce(
            job_id, config,
            scope=self._scope,
            ssl_insecure=self._ssl_insecure,
            storage=self._storage,
            lifecycle=self._lifecycle,
            events=self._events,
            state=self._state,
            fetcher_cls=Fetcher,
        )

    async def _publish_discovered(self, flow_dict):
        """Delegate to passive strategy."""
        if self._storage and self._events:
            await extract_and_persist(flow_dict, self._scope, self._storage, self._events)

    async def _process_passive(self, data):
        """Delegate to passive strategy."""
        await self._run_passive(data)


async def main() -> None:
    args = _parse_args()
    logging.basicConfig(level=logging.INFO)

    worker = CrawlerWorker(args)

    def _shutdown():
        asyncio.create_task(worker.stop())

    if sys.platform != "win32":
        loop = asyncio.get_running_loop()
        loop.add_signal_handler(signal.SIGTERM, _shutdown)
        loop.add_signal_handler(signal.SIGINT, _shutdown)
    else:
        signal.signal(signal.SIGTERM, lambda s, f: _shutdown())
        signal.signal(signal.SIGINT, lambda s, f: _shutdown())

    await worker.start()
    if not worker._running:
        return  # stdin ended before the first message: exit unannounced
    await worker._stop_event.wait()


if __name__ == "__main__":
    asyncio.run(main())
