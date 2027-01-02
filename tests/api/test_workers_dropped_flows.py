"""``GET /workers`` publishes the flows each scanner's queue dropped.

A scanner consumes the ``flow`` channel one flow at a time from a bounded
BEST_EFFORT queue (64 slots). When that queue fills, the bus drops the incoming
flow without telling anyone. The loader now counts those drops per scanner and
``GET /workers`` publishes them in the additive ``dropped_flows`` map
(``{scanner_name: dropped_count}``). The test fills a blocked scanner's queue
while a second scanner keeps up: only the blocked scanner must report drops.
"""

from __future__ import annotations

import asyncio
import os

import httpx
import pytest

from pwnproxy.plugins.core.base import PluginMetadata, ScannerPlugin
from pwnproxy.plugins.core.loader import PluginLoader
from pwnproxy.shared.bus.qos import DEFAULT_MAXSIZE
from pwnproxy.shared.bus.topics import QoSClass
from pwnproxy.shared.bus.transports.inprocess import InProcessBus
from pwnproxy.shared.hooks import HookBus
from pwnproxy.transport.rest.app import app


class BlockingFlowScanner(ScannerPlugin):
    """Stops on the first flow so its bounded queue fills behind it."""

    metadata = PluginMetadata(
        name="blocking-scanner",
        version="1.0.0",
        author="tests",
        consumes=["flow"],
        produces=["finding"],
    )

    def __init__(self) -> None:
        super().__init__()
        self.started = asyncio.Event()
        self.release = asyncio.Event()

    async def on_flow(self, flow):
        self.started.set()
        await self.release.wait()
        if False:  # pragma: no cover - makes this an async generator
            yield None


class FastFlowScanner(ScannerPlugin):
    """Consumes each flow immediately, so its own queue never fills."""

    metadata = PluginMetadata(
        name="fast-scanner",
        version="1.0.0",
        author="tests",
        consumes=["flow"],
        produces=["finding"],
    )

    def __init__(self) -> None:
        super().__init__()
        self.seen: asyncio.Queue[str] = asyncio.Queue()

    async def on_flow(self, flow):
        await self.seen.put(flow.url)
        if False:  # pragma: no cover - makes this an async generator
            yield None


class _Flow:
    def __init__(self, index: int) -> None:
        self.id = f"f-{index}"
        self.url = f"http://target.local/{index}"


async def _wait_for(predicate, timeout: float = 2.0) -> None:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while not predicate():
        assert loop.time() < deadline, "condition never became true"
        await asyncio.sleep(0.005)


class TestWorkersDroppedFlows:
    @pytest.mark.asyncio
    async def test_workers_endpoint_publishes_dropped_flows_per_scanner(self):
        bus = InProcessBus()
        loader = PluginLoader(hook_bus=HookBus(), bus=bus)
        blocking = BlockingFlowScanner()
        fast = FastFlowScanner()
        await loader.load(blocking)
        await loader.load(fast)
        await loader.activate(blocking.metadata.name)
        await loader.activate(fast.metadata.name)

        # The queue capacity is the shared BEST_EFFORT default (64): the
        # regression values are derived from it, not hardcoded.
        capacity = DEFAULT_MAXSIZE[QoSClass.BEST_EFFORT]
        overflow = 36

        app.state.session_manager = None
        app.state.task_store = None
        app.state.crawler_process = None
        app.state.autoscan_tracker = None
        app.state.plugin_loader = loader
        try:
            await _wait_for(lambda: bus.subscriber_count("flow") == 2)

            # The first flow occupies the blocking scanner; the fast one skips it.
            await bus.publish("flow", _Flow(0))
            await asyncio.wait_for(blocking.started.wait(), timeout=2.0)
            assert await asyncio.wait_for(fast.seen.get(), timeout=2.0) == "http://target.local/0"

            # Publish capacity + overflow more flows while the scanner stays
            # blocked. Wait for the fast scanner on every one so only the
            # blocked scanner's queue fills.
            for index in range(1, capacity + overflow + 1):
                await bus.publish("flow", _Flow(index))
                assert await asyncio.wait_for(fast.seen.get(), timeout=2.0) == (
                    f"http://target.local/{index}"
                )

            headers = {"Authorization": f"Bearer {os.environ['PWNPROXY_API_TOKEN']}"}
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://pwnproxy.test",
                headers=headers,
            ) as client:
                response = await client.get("/api/v1/workers")

            assert (response.status_code, response.json()) == (
                200,
                {
                    "tasks": [],
                    "crawler_jobs": [],
                    "autoscan": {"running": False, "active": None, "last": None},
                    "proxy": {"running": False, "port": None, "capture_enabled": False},
                    "dropped_flows": {"blocking-scanner": overflow},
                    "active_scan_allowed": True,
                    "active_scan_blocked_reason": None,
                    "auto_scan_enabled": False,
                    "auto_scan_allowed": False,
                    "auto_scan_blocked_reason": None,
                    "crawl_allowed": True,
                    "crawl_blocked_reason": None,
                },
            )
        finally:
            blocking.release.set()
            await loader.shutdown()
            for attribute in (
                "session_manager",
                "task_store",
                "crawler_process",
                "autoscan_tracker",
                "plugin_loader",
            ):
                if hasattr(app.state, attribute):
                    delattr(app.state, attribute)

    @pytest.mark.asyncio
    async def test_dropped_counter_survives_deactivate_and_reactivate(self):
        """The counter belongs to the scanner, not to one subscription queue."""
        bus = InProcessBus()
        loader = PluginLoader(hook_bus=HookBus(), bus=bus)
        blocking = BlockingFlowScanner()
        await loader.load(blocking)
        await loader.activate(blocking.metadata.name)
        capacity = DEFAULT_MAXSIZE[QoSClass.BEST_EFFORT]
        overflow = 5
        try:
            await _wait_for(lambda: bus.subscriber_count("flow") == 1)
            await bus.publish("flow", _Flow(0))
            await asyncio.wait_for(blocking.started.wait(), timeout=2.0)
            for index in range(1, capacity + overflow + 1):
                await bus.publish("flow", _Flow(index))

            assert loader.dropped_flows_by_scanner() == {"blocking-scanner": overflow}

            loader.deactivate("blocking-scanner")
            await _wait_for(lambda: bus.subscriber_count("flow") == 0)

            assert loader.dropped_flows_by_scanner() == {"blocking-scanner": overflow}
        finally:
            blocking.release.set()
            await loader.shutdown()
