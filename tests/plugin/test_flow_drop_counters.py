"""Flow-drop counters and labelled warnings on the legacy HookBus path.

The production server consumes through ``InProcessBus``; ``HookBus`` is the
fallback when no bus is wired. Both paths must attribute drops to the scanner
and the queue warning must name that scanner instead of being anonymous.
"""

from __future__ import annotations

import asyncio
import logging

import pytest

from pwnproxy.plugins.core.base import PluginMetadata, ScannerPlugin
from pwnproxy.plugins.core.loader import PluginLoader
from pwnproxy.shared.bus.qos import DEFAULT_MAXSIZE
from pwnproxy.shared.bus.topics import QoSClass
from pwnproxy.shared.hooks import HookBus


class BlockingFlowScanner(ScannerPlugin):
    metadata = PluginMetadata(
        name="slow-scanner",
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


async def _wait_for(predicate, timeout: float = 2.0) -> None:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while not predicate():
        assert loop.time() < deadline, "condition never became true"
        await asyncio.sleep(0.005)


class TestHookBusFlowDrops:
    @pytest.mark.asyncio
    async def test_drops_are_counted_per_scanner_and_warning_names_it(self, caplog):
        hook_bus = HookBus()
        loader = PluginLoader(hook_bus=hook_bus)
        plugin = BlockingFlowScanner()
        await loader.load(plugin)
        await loader.activate(plugin.metadata.name)
        capacity = DEFAULT_MAXSIZE[QoSClass.BEST_EFFORT]
        overflow = 7
        try:
            await _wait_for(lambda: hook_bus.get_subscriber_count("flow") == 1)

            with caplog.at_level(logging.WARNING):
                hook_bus.publish("flow", {"id": "blocking"})
                await asyncio.wait_for(plugin.started.wait(), timeout=2.0)
                for index in range(capacity + overflow):
                    hook_bus.publish("flow", {"id": f"flow-{index}"})

            assert loader.dropped_flows_by_scanner() == {"slow-scanner": overflow}
            warnings = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
            assert warnings == [
                "QoS BEST_EFFORT queue full for subscriber slow-scanner on topic flow: "
                f"dropped 1 events (qsize={capacity}/{capacity})"
            ]
        finally:
            plugin.release.set()
            await loader.shutdown()
