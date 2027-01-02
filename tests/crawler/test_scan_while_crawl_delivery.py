"""``scan_while_crawl`` delivers a crawled flow on the channel the scanners consume.

Regression: the crawler published ``done`` on the ``HookBus``, but scanner
plugins consume the ``flow`` channel of the ``InProcessBus`` payloaded with a
``Flow`` (the same path ``relay_worker_event`` uses for real proxy traffic).
Nothing listened to the crawler's ``done``, so with «scan while crawling» on no
scanner ever saw a URL that only the crawler fetched.

These tests drive a real ``PluginLoader`` on a real ``InProcessBus`` and relay
``crawler.flow`` events exactly like the crawler worker callback does — the
proxy is not involved at all. The negative cases are the ones that matter: a
crawled URL outside ``FlowFilter.allow_active_scan`` (or with the checkbox off,
or without a gate) never reaches a scanner, and the crawl always stores.
"""

from __future__ import annotations

import asyncio
import tempfile
from pathlib import Path

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from pwnproxy.plugins.core.base import PluginMetadata, ScannerPlugin
from pwnproxy.plugins.core.loader import PluginLoader
from pwnproxy.services.crawler.republish import relay_crawler_event
from pwnproxy.services.proxy.relay import AUTO_SCAN_MAX_REQUEST_BODY
from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.shared.bus.transports.inprocess import InProcessBus
from pwnproxy.shared.db import Base, FlowRecord
from pwnproxy.shared.flow_filter import FlowFilter
from pwnproxy.shared.hooks import HookBus
from pwnproxy.shared.models import Flow

IN_SCOPE_URL = "http://target.test/login"
NOISE_URL = "https://content-autofill.googleapis.com/v1/pages"
SCOPE_ON = {"enabled": True, "in_scope": ["target.test"]}

#: Marks "use the harness's own FlowFilter" in :meth:`CrawlRelayHarness.relay`.
_USE_HARNESS_GATE = object()


class CountingFlowScanner(ScannerPlugin):
    """Fake scanner that records every flow object handed to it."""

    metadata = PluginMetadata(
        name="counting-flow",
        version="1.0.0",
        author="tests",
        consumes=["flow"],
        produces=["finding"],
    )

    def __init__(self):
        super().__init__()
        self.seen: list[Flow] = []

    async def on_flow(self, flow):
        self.seen.append(flow)
        if False:  # pragma: no cover - makes this an async generator
            yield None


class _ManagerStub:
    """Only what the relay asks: the active name and the live traffic engine."""

    def __init__(self, active_name: str, engine):
        self.active_name = active_name
        self._engine = engine

    def get_traffic_engine(self):
        return self._engine


async def _wait_for(predicate, timeout: float = 2.0) -> None:
    """Wait until ``predicate()`` is true, failing instead of hanging."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while not predicate():
        assert loop.time() < deadline, "the expected event never arrived"
        await asyncio.sleep(0.01)


async def _settle(seconds: float = 0.2) -> None:
    """Give the relay's short-lived tasks time to run and the bus to deliver.

    A bare ``asyncio.all_tasks()`` gather would hang here: the plugin consumer
    tasks live as long as the harness.
    """
    await asyncio.sleep(seconds)


def _crawler_payload(
    url: str,
    *,
    scan_while_crawl: bool = True,
    request_body: str | None = None,
) -> dict:
    """A ``crawler.flow`` payload as the crawler worker emits it."""
    return {
        "method": "GET",
        "url": url,
        "request_headers": {"host": "target.test"},
        "request_body": request_body,
        "response_headers": {"content-type": "text/html"},
        "response_body": "<html>hi</html>",
        "response_body_truncated": False,
        "status_code": 200,
        "duration_ms": 5.0,
        "tls": False,
        "_scan_while_crawl": scan_while_crawl,
    }


class CrawlRelayHarness:
    """PluginLoader on a real bus, fed by ``relay_crawler_event``."""

    def __init__(self, engine, scope: ScopeConfig):
        self.hook_bus = HookBus()
        self.bus = InProcessBus()
        self.loader = PluginLoader(hook_bus=self.hook_bus, bus=self.bus)
        self.scanner = CountingFlowScanner()
        self.flow_filter = FlowFilter(scope)
        self.engine = engine
        self.manager = _ManagerStub("B", engine)

    async def start(self) -> None:
        await self.loader.load(self.scanner)
        await self.loader.activate("counting-flow")
        # The consumer subscribes when its task starts; publishing before that
        # would drop the event and the test would race itself.
        await _wait_for(lambda: self.bus.subscriber_count("flow") == 1)

    async def stop(self) -> None:
        await self.loader.shutdown()

    def relay(
        self,
        url: str,
        *,
        scan_while_crawl: bool = True,
        request_body: str | None = None,
        gate: object = _USE_HARNESS_GATE,
    ) -> dict:
        """Relay one crawler.flow event; returns the payload sent."""
        payload = _crawler_payload(
            url,
            scan_while_crawl=scan_while_crawl,
            request_body=request_body,
        )
        relay_crawler_event(
            "crawler.flow",
            payload,
            hook_bus=self.hook_bus,
            bus=self.bus,
            session_manager=self.manager,
            traffic_engine=self.engine,
            scan_gate=self.flow_filter if gate is _USE_HARNESS_GATE else gate,
        )
        return payload

    async def stored_urls(self) -> list[str]:
        factory = async_sessionmaker(self.engine, expire_on_commit=False)
        async with factory() as session:
            rows = (await session.execute(select(FlowRecord.url))).scalars().all()
        return list(rows)


def _harness(engine, scope: dict) -> CrawlRelayHarness:
    """Build a harness whose gate allows the scan.

    ``scan_while_crawl`` is an explicitly requested scan, so the delivery goes
    through ``FlowFilter.allow_scan_gate`` (env brake + scope) and never
    depends on the per-session auto-scan switch. The switch is left at its
    default (off) here on purpose: it must not matter.
    """
    return CrawlRelayHarness(engine, ScopeConfig(scope))


class _EngineContext:
    """A throwaway traffic.db engine with the FlowRecord table created."""

    def __init__(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.engine = None

    async def __aenter__(self):
        db_path = Path(self._tmp.name) / "traffic.db"
        self.engine = create_async_engine(f"sqlite+aiosqlite:///{db_path}")
        async with self.engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)
        return self.engine

    async def __aexit__(self, *exc) -> None:
        if self.engine is not None:
            await self.engine.dispose()
        self._tmp.cleanup()


class TestCrawledFlowReachesTheScanners:
    @pytest.mark.asyncio
    async def test_a_crawled_url_reaches_the_scanner_without_the_proxy(self):
        """The bug: only the crawler fetched it, and the scanner saw nothing."""
        async with _EngineContext() as engine:
            harness = _harness(engine, SCOPE_ON)
            await harness.start()
            try:
                harness.relay(IN_SCOPE_URL)
                await _wait_for(lambda: len(harness.scanner.seen) == 1)
                flow = harness.scanner.seen[0]
                stored = await harness.stored_urls()

                assert (
                    stored,
                    flow.id,
                    flow.method,
                    flow.url,
                    flow.status_code,
                    flow.response_body,
                    flow.response_body_truncated,
                    flow.session_id,
                ) == (
                    [IN_SCOPE_URL],
                    "1",
                    "GET",
                    IN_SCOPE_URL,
                    200,
                    b"<html>hi</html>",
                    False,
                    "B",
                )
            finally:
                await harness.stop()

    @pytest.mark.asyncio
    async def test_the_done_event_keeps_its_done_shape_for_its_consumers(self):
        """The existing ``done`` contract (dict payload) must survive the fix."""
        async with _EngineContext() as engine:
            harness = _harness(engine, SCOPE_ON)
            done = harness.hook_bus.register("done")
            await harness.start()
            try:
                harness.relay(IN_SCOPE_URL)
                payload = await asyncio.wait_for(done.get(), timeout=1.0)

                assert (
                    isinstance(payload, dict),
                    payload["id"],
                    payload["url"],
                    payload["status_code"],
                    payload["session_id"],
                ) == (True, "1", IN_SCOPE_URL, 200, "B")
            finally:
                await harness.stop()

    @pytest.mark.asyncio
    async def test_out_of_scope_crawl_flow_reaches_no_scanner(self):
        async with _EngineContext() as engine:
            harness = _harness(engine, SCOPE_ON)
            await harness.start()
            try:
                harness.relay(NOISE_URL)
                await _settle()

                assert (harness.scanner.seen, await harness.stored_urls()) == (
                    [],
                    [NOISE_URL],
                )
            finally:
                await harness.stop()

    @pytest.mark.asyncio
    async def test_scope_off_reaches_no_scanner(self):
        async with _EngineContext() as engine:
            harness = _harness(engine, {"enabled": False, "in_scope": ["target.test"]})
            await harness.start()
            try:
                harness.relay(IN_SCOPE_URL)
                await _settle()

                assert (harness.scanner.seen, await harness.stored_urls()) == (
                    [],
                    [IN_SCOPE_URL],
                )
            finally:
                await harness.stop()

    @pytest.mark.asyncio
    async def test_scope_on_without_include_rules_reaches_no_scanner(self):
        async with _EngineContext() as engine:
            harness = _harness(engine, {"enabled": True, "in_scope": []})
            await harness.start()
            try:
                harness.relay(IN_SCOPE_URL)
                await _settle()

                assert harness.scanner.seen == []
            finally:
                await harness.stop()

    @pytest.mark.asyncio
    async def test_without_a_gate_reaches_no_scanner(self):
        """Fail-closed: a forgotten gate loses auto-scan, never authorises it."""
        async with _EngineContext() as engine:
            harness = _harness(engine, SCOPE_ON)
            await harness.start()
            try:
                harness.relay(IN_SCOPE_URL, gate=None)
                await _settle()

                assert harness.scanner.seen == []
            finally:
                await harness.stop()

    @pytest.mark.asyncio
    async def test_checkbox_off_reaches_no_scanner(self):
        async with _EngineContext() as engine:
            harness = _harness(engine, SCOPE_ON)
            await harness.start()
            try:
                harness.relay(IN_SCOPE_URL, scan_while_crawl=False)
                await _settle()

                assert (harness.scanner.seen, await harness.stored_urls()) == (
                    [],
                    [IN_SCOPE_URL],
                )
            finally:
                await harness.stop()

    @pytest.mark.asyncio
    async def test_oversized_request_body_reaches_no_scanner(self):
        """Same cap as the proxy auto-scan: the flow is stored, nobody scans it."""
        async with _EngineContext() as engine:
            harness = _harness(engine, SCOPE_ON)
            await harness.start()
            try:
                harness.relay(
                    IN_SCOPE_URL,
                    request_body="x" * (AUTO_SCAN_MAX_REQUEST_BODY + 1),
                )
                await _settle()

                assert (harness.scanner.seen, await harness.stored_urls()) == (
                    [],
                    [IN_SCOPE_URL],
                )
            finally:
                await harness.stop()
