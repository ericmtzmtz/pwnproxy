"""A failing scanner consumer must survive one bad message and keep reading.

Contract of the two delivery paths (``HookBus`` and ``InProcessBus``):
an exception raised by the plugin handler, or by publishing one of its
results, affects only that message — the consumer logs the plugin name and the
error **type** (never the URL query, headers or body) and moves on to the next
message. Cancellation is always honoured, and a broken subscription cannot
make the consumer loop spin forever.
"""

from __future__ import annotations

import asyncio
import logging

import pytest

from pwnproxy.plugins.core.base import PluginMetadata, PwnPlugin
from pwnproxy.plugins.core.loader import PluginLoader
from pwnproxy.shared.bus.transports.inprocess import InProcessBus
from pwnproxy.shared.hooks import HookBus
from pwnproxy.shared.models import Flow


class ScriptedPlugin(PwnPlugin):
    """A flow consumer whose behaviour is supplied by the test."""

    def __init__(self, name: str, on_flow_impl):
        super().__init__(
            PluginMetadata(
                name=name,
                version="1.0.0",
                author="fixture",
                consumes=["flow"],
                produces=["finding"],
            )
        )
        self._on_flow_impl = on_flow_impl
        self.seen: list[str] = []

    async def on_flow(self, flow):
        self.seen.append(flow.id)
        async for result in self._on_flow_impl(flow):
            yield result


def _metadata_plugin(name: str = "faulty") -> PluginMetadata:
    return PluginMetadata(
        name=name,
        version="1.0.0",
        author="fixture",
        consumes=["flow"],
        produces=["finding"],
    )


async def _wait_for(predicate, timeout: float = 2.0) -> None:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while not predicate():
        assert loop.time() < deadline, "condition never became true"
        await asyncio.sleep(0.01)


def _drain(queue) -> list:
    out = []
    while getattr(queue, "has_data", False):
        out.append(queue.get_nowait())
    return out


async def _scene(transport: str, plugin: PwnPlugin, *, hook_bus: HookBus | None = None):
    hook_bus = hook_bus if hook_bus is not None else HookBus()
    bus = InProcessBus() if transport == "inprocess-bus" else None
    loader = PluginLoader(hook_bus=hook_bus, bus=bus)
    await loader.load(plugin)
    assert await loader.activate(plugin.metadata.name) is True
    if bus is not None:
        await _wait_for(lambda: bus.subscriber_count("flow") == 1)
    else:
        await _wait_for(lambda: len(hook_bus._subscribers.get("flow", [])) >= 1)
    return loader, hook_bus, bus


async def _publish(bus, hook_bus: HookBus, flow: Flow) -> None:
    if bus is not None:
        await bus.publish("flow", flow)
    else:
        hook_bus.publish("flow", flow)


@pytest.fixture(params=["hookbus", "inprocess-bus"])
def transport(request) -> str:
    return request.param


class TestOneBadMessageIsIsolated:
    @pytest.mark.asyncio
    async def test_handler_exception_keeps_consuming_the_next_flow(self, transport, caplog):
        async def impl(flow: Flow):
            if flow.id == "boom":
                raise RuntimeError(
                    f"bad flow {flow.url} headers={flow.request_headers} body={flow.request_body!r}"
                )
            yield {"scanner": "faulty", "url": flow.url}

        plugin = ScriptedPlugin("faulty", impl)
        hook_bus = HookBus()
        findings = hook_bus.register("finding")
        loader, _, bus = await _scene(transport, plugin, hook_bus=hook_bus)
        try:
            with caplog.at_level(logging.ERROR):
                boom = Flow(
                    id="boom",
                    method="GET",
                    url="http://lab.test/boom?token=SECRET_QUERY",
                    request_headers={"Authorization": "Bearer SECRET_HEADER"},
                    request_body=b"SECRET_BODY",
                )
                ok = Flow(id="ok", method="GET", url="http://lab.test/ok", request_headers={})
                await _publish(bus, hook_bus, boom)
                await _publish(bus, hook_bus, ok)
                await _wait_for(lambda: plugin.seen == ["boom", "ok"])
                await _wait_for(lambda: findings.has_data)
            messages = [record.getMessage() for record in caplog.records]
            assert plugin.seen == ["boom", "ok"]
            assert [item["url"] for item in _drain(findings)] == ["http://lab.test/ok"]
            assert any("faulty" in message and "RuntimeError" in message for message in messages)
            assert not any("SECRET" in message for message in messages)
        finally:
            await loader.shutdown()

    @pytest.mark.asyncio
    async def test_publish_exception_keeps_consuming_the_next_flow(self, transport, monkeypatch):
        async def impl(flow: Flow):
            yield {"scanner": "faulty", "url": flow.url}

        plugin = ScriptedPlugin("faulty", impl)
        hook_bus = HookBus()
        findings = hook_bus.register("finding")
        loader, _, bus = await _scene(transport, plugin, hook_bus=hook_bus)
        original_publish = hook_bus.publish
        failures = {"left": 1}

        def flaky_publish(channel, data):
            if channel == "finding" and failures["left"] > 0:
                failures["left"] -= 1
                raise RuntimeError("publish failed for SECRET")
            return original_publish(channel, data)

        monkeypatch.setattr(hook_bus, "publish", flaky_publish)
        try:
            await _publish(bus, hook_bus, Flow(id="1", method="GET", url="http://lab.test/1", request_headers={}))
            await _publish(bus, hook_bus, Flow(id="2", method="GET", url="http://lab.test/2", request_headers={}))
            await _wait_for(lambda: plugin.seen == ["1", "2"])
            await _wait_for(lambda: findings.has_data)
            # Only the message whose publish succeeded contributes a finding.
            await asyncio.sleep(0.05)
            assert plugin.seen == ["1", "2"]
            assert [item["url"] for item in _drain(findings)] == ["http://lab.test/2"]
        finally:
            await loader.shutdown()


class TestCancellationAndBrokenSubscription:
    @pytest.mark.asyncio
    async def test_cancel_terminates_a_running_consumer(self, transport):
        started = asyncio.Event()
        never = asyncio.Event()

        async def impl(flow: Flow):
            started.set()
            await never.wait()
            if False:  # pragma: no cover - keeps this an async generator
                yield None

        plugin = ScriptedPlugin("faulty", impl)
        loader, hook_bus, bus = await _scene(transport, plugin)
        try:
            await _publish(bus, hook_bus, Flow(id="slow", method="GET", url="http://lab.test/s", request_headers={}))
            await asyncio.wait_for(started.wait(), timeout=2.0)
            task = loader._plugin_tasks["faulty_flow"]
            assert loader.deactivate("faulty") is True
            await asyncio.wait_for(asyncio.gather(task, return_exceptions=True), timeout=2.0)
            assert task.done()
            assert plugin.metadata.disabled is True
        finally:
            await loader.shutdown()

    @pytest.mark.asyncio
    async def test_hookbus_subscription_failure_does_not_spin(self, monkeypatch, caplog):
        hook_bus = HookBus()
        calls = {"count": 0}

        def broken_register(channel):
            calls["count"] += 1
            raise RuntimeError("subscription is broken")

        monkeypatch.setattr(hook_bus, "register", broken_register)
        loader = PluginLoader(hook_bus=hook_bus)

        async def impl(flow: Flow):
            if False:
                yield None

        plugin = ScriptedPlugin("faulty", impl)
        await loader.load(plugin)
        try:
            with caplog.at_level(logging.ERROR):
                assert await loader.activate("faulty") is True
                task = loader._plugin_tasks["faulty_flow"]
                await asyncio.wait_for(task, timeout=2.0)
                await asyncio.sleep(0.05)
            assert calls["count"] == 1
            assert task.done()
            assert any("faulty" in r.getMessage() and "RuntimeError" in r.getMessage() for r in caplog.records)
        finally:
            await loader.shutdown()

    @pytest.mark.asyncio
    async def test_bus_subscription_failure_does_not_spin(self):
        class BrokenBus:
            def __init__(self) -> None:
                self.calls = 0

            def subscribe(self, channel: str):
                self.calls += 1
                raise RuntimeError("subscription is broken")

        bus = BrokenBus()
        loader = PluginLoader(hook_bus=HookBus(), bus=bus)

        async def impl(flow: Flow):
            if False:
                yield None

        plugin = ScriptedPlugin("faulty", impl)
        await loader.load(plugin)
        try:
            assert await loader.activate("faulty") is True
            task = loader._plugin_tasks["faulty_flow"]
            await asyncio.wait_for(task, timeout=2.0)
            await asyncio.sleep(0.05)
            assert bus.calls == 1
            assert task.done()
        finally:
            await loader.shutdown()
