"""Toggling a plugin on the ``InProcessBus`` leaves no dead queues behind.

Contract in ``specs/event-qos/spec.md`` of the change
``backlog-hardening-2026-12``: with the real :class:`PluginLoader` and a test
flow consumer, five off/on cycles through the toggle path the API uses
(``POST /api/v1/plugins/{name}/toggle`` → ``loader.toggle`` → ``deactivate``
cancels the consumer task) must leave ``subscriber_count("flow")`` at ``0``
while disabled and ``1`` while active — never accumulating.

The toggle cancels the task but does not wait for it (``loader.py``), and the
bus unregisters the queue a moment later (the async generator finalizer
decides when), so every count assertion waits with the short-ceiling helper —
``0`` inactive / ``1`` active — instead of a fixed sleep.
"""

from __future__ import annotations

import asyncio
import importlib
from types import SimpleNamespace

import pytest

from pwnproxy.plugins.core.loader import PluginLoader
from pwnproxy.shared.bus.transports.inprocess import InProcessBus
from pwnproxy.shared.hooks import HookBus

#: Name of the installed fake plugin (generic: nothing of this test is product
#: specific).
PLUGIN = "flow-consumer"

#: A scanner that consumes ``flow`` and produces nothing: its only observable
#: effect on the bus is the subscription of its consumer task.
FLOW_CONSUMER_SOURCE = f'''
from pwnproxy.plugins.core.base import PluginMetadata, ScannerPlugin


class FlowConsumer(ScannerPlugin):
    metadata = PluginMetadata(
        name={PLUGIN!r},
        version="1.0.0",
        author="fixture",
        consumes=["flow"],
        produces=[],
    )

    async def on_flow(self, flow):
        if False:
            yield None
'''

#: ``[plugin.activation]`` of a test where the plugin starts enabled.
LOADED = f"[plugin.activation]\n{PLUGIN} = true\n"


async def _wait_for_count(bus, topic: str, expected: int, timeout: float = 1.0) -> None:
    """Wait until ``subscriber_count`` reaches ``expected``, failing on a short ceiling.

    Same helper as ``tests/core/test_bus_inprocess.py``: the unregistration can
    run a moment after the cancel, so the assertion never races it.
    """
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while bus.subscriber_count(topic) != expected:
        assert loop.time() < deadline, (
            f"subscriber_count({topic!r}) never reached {expected} "
            f"(stuck at {bus.subscriber_count(topic)})"
        )
        await asyncio.sleep(0.01)


@pytest.fixture
def scene(install_fake_plugin, activation_config, tmp_path):
    """A real loader on a real ``InProcessBus`` with the fake flow consumer."""
    activation_config(LOADED)
    empty = tmp_path / "no_builtins"
    empty.mkdir()
    fake = install_fake_plugin(
        dist="pwnproxy-example",
        plugin_name=PLUGIN,
        class_name="FlowConsumer",
        source=FLOW_CONSUMER_SOURCE,
    )
    bus = InProcessBus()
    loader = PluginLoader(hook_bus=HookBus(), bus=bus)
    return SimpleNamespace(
        loader=loader,
        bus=bus,
        empty=empty,
        module=importlib.import_module(fake.module),
    )


@pytest.mark.asyncio
async def test_five_off_on_cycles_do_not_accumulate_queues(scene):
    """Five toggles through the API path: 0 queues inactive, 1 active, always."""
    loader, bus = scene.loader, scene.bus
    await loader.refresh_catalog(str(scene.empty))
    assert await loader.activate(PLUGIN) is True
    await _wait_for_count(bus, "flow", 1)

    for _ in range(5):
        assert await loader.toggle(PLUGIN) == "disabled"
        await _wait_for_count(bus, "flow", 0)
        assert await loader.toggle(PLUGIN) == "enabled"
        await _wait_for_count(bus, "flow", 1)

    # Exactly one consumer task survives the cycles (a leaked one would show
    # up here and as a second queue on the bus).
    assert [key for key in loader._plugin_tasks if key.startswith(f"{PLUGIN}_")] == [
        f"{PLUGIN}_flow"
    ]
