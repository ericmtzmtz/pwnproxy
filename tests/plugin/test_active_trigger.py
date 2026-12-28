"""Explicit scanner triggers run on the live loader, not through the shared queue.

Contract (``openspec/specs/scanner-filter`` + ``POST /scanners/trigger``):
only the requested scanners run; they run on the live loader instance in a
tracked background task (the HTTP response is immediate), bypassing the shared
flow queue; per-plugin work never overlaps between the consumer and an explicit
request; off or broken plugins are skipped and reported; an empty/absent list
means every enabled healthy scanner; unknown names are rejected; and pending
tasks are cancelled when the plugin is deactivated/unloaded/shut down.
"""

from __future__ import annotations

import asyncio
import importlib
from types import SimpleNamespace

import pytest

from pwnproxy.plugins.core.catalog import off_reason
from pwnproxy.plugins.core.loader import (
    NoRunnableScannerError,
    PluginLoader,
    UnknownScannersError,
)
from pwnproxy.shared.bus.transports.inprocess import InProcessBus
from pwnproxy.shared.hooks import HookBus
from pwnproxy.shared.models import Flow


def _scanner_source(name: str) -> str:
    return f'''
import asyncio

from pwnproxy.plugins.core.base import PluginMetadata, ScannerPlugin

SEEN = []
ACTIVE = 0
MAX_ACTIVE = 0
GATE = None
UNLOADS = []


class FakeScanner(ScannerPlugin):
    metadata = PluginMetadata(
        name={name!r},
        version="1.0.0",
        author="fixture",
        consumes=["flow"],
        produces=["finding"],
    )

    async def on_flow(self, flow):
        global ACTIVE, MAX_ACTIVE
        SEEN.append(flow.id)
        ACTIVE += 1
        MAX_ACTIVE = max(MAX_ACTIVE, ACTIVE)
        try:
            if GATE is not None:
                await GATE.wait()
            else:
                await asyncio.sleep(0)
            yield {{"scanner": self.metadata.name, "url": flow.url}}
        finally:
            ACTIVE -= 1

    async def on_unload(self) -> None:
        UNLOADS.append(self.metadata.name)
'''


@pytest.fixture
def scanner_env(install_fake_plugin, activation_config, tmp_path):
    """Install fake scanners and return ``(modules, empty_scanners_dir)``."""

    def build(names: list[str], *, disabled: tuple[str, ...] = (), broken: tuple[str, ...] = ()):
        activation = "[plugin.activation]\n" + "".join(
            f"{name} = {'false' if name in disabled else 'true'}\n" for name in names
        )
        activation_config(activation)
        empty = tmp_path / "no_builtins"
        empty.mkdir(exist_ok=True)
        modules = {}
        for index, name in enumerate(names):
            if name in broken:
                install_fake_plugin(
                    dist=f"pwnproxy-example-{index}",
                    plugin_name=name,
                    target="module_that_does_not_exist:Thing",
                )
                modules[name] = None
            else:
                fake = install_fake_plugin(
                    dist=f"pwnproxy-example-{index}",
                    plugin_name=name,
                    class_name="FakeScanner",
                    source=_scanner_source(name),
                )
                modules[name] = importlib.import_module(fake.module)
        return SimpleNamespace(modules=modules, empty=empty)

    return build


def _flow(identifier: str = "flow-1", url: str = "http://lab.test/orders?id=1") -> Flow:
    return Flow(id=identifier, method="GET", url=url, request_headers={"Host": "lab.test"})


async def _new_loader(env, *, bus=None) -> tuple[PluginLoader, HookBus]:
    hook_bus = HookBus()
    loader = PluginLoader(hook_bus=hook_bus, bus=bus)
    await loader.refresh_catalog(str(env.empty))
    return loader, hook_bus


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


class TestOnlyRequestedScannerRuns:
    @pytest.mark.asyncio
    async def test_requesting_one_plugin_leaves_the_other_untouched(self, scanner_env):
        env = scanner_env(["scanner-a", "scanner-b"])
        loader, hook_bus = await _new_loader(env)
        findings = hook_bus.register("finding")
        try:
            outcome = await loader.trigger_flow(_flow("f1"), ["scanner-a"])
            await _wait_for(lambda: env.modules["scanner-a"].SEEN == ["f1"])
            await _wait_for(lambda: findings.has_data)

            assert (outcome.scanners, outcome.skipped) == (["scanner-a"], {})
            assert env.modules["scanner-b"].SEEN == []
            assert _drain(findings) == [
                {"scanner": "scanner-a", "url": "http://lab.test/orders?id=1"}
            ]
        finally:
            await loader.shutdown()

    @pytest.mark.asyncio
    async def test_duplicates_and_name_spellings_run_the_plugin_once(self, scanner_env):
        env = scanner_env(["scanner-a"])
        loader, _ = await _new_loader(env)
        try:
            outcome = await loader.trigger_flow(
                _flow("f1"), ["SCANNER_A", "scanner-a", "Scanner-A"]
            )
            await _wait_for(lambda: env.modules["scanner-a"].SEEN == ["f1"])
            await asyncio.sleep(0.05)

            assert (outcome.scanners, outcome.skipped) == (["scanner-a"], {})
            assert env.modules["scanner-a"].SEEN == ["f1"]
        finally:
            await loader.shutdown()

    @pytest.mark.asyncio
    async def test_finding_is_published_once_even_with_consumer_active(self, scanner_env):
        env = scanner_env(["scanner-a"])
        loader, hook_bus = await _new_loader(env)
        findings = hook_bus.register("finding")
        try:
            assert await loader.activate("scanner-a") is True
            await _wait_for(lambda: len(hook_bus._subscribers.get("flow", [])) >= 1)
            outcome = await loader.trigger_flow(_flow("f1"), ["scanner-a"])
            await _wait_for(lambda: env.modules["scanner-a"].SEEN == ["f1"])
            await _wait_for(lambda: findings.has_data)
            await asyncio.sleep(0.05)

            assert outcome.scanners == ["scanner-a"]
            assert _drain(findings) == [
                {"scanner": "scanner-a", "url": "http://lab.test/orders?id=1"}
            ]
        finally:
            await loader.shutdown()


class TestEmptyListAndUnavailableScanners:
    @pytest.mark.asyncio
    async def test_empty_list_runs_every_enabled_healthy_scanner(self, scanner_env):
        env = scanner_env(["scanner-a", "scanner-b"])
        loader, _ = await _new_loader(env)
        try:
            outcome = await loader.trigger_flow(_flow("f1"), [])
            await _wait_for(lambda: env.modules["scanner-a"].SEEN == ["f1"])
            await _wait_for(lambda: env.modules["scanner-b"].SEEN == ["f1"])

            assert (outcome.scanners, outcome.skipped) == (["scanner-a", "scanner-b"], {})
        finally:
            await loader.shutdown()

    @pytest.mark.asyncio
    async def test_none_list_matches_the_empty_list(self, scanner_env):
        env = scanner_env(["scanner-a", "scanner-b"])
        loader, _ = await _new_loader(env)
        try:
            outcome = await loader.trigger_flow(_flow("f1"), None)
            await _wait_for(lambda: env.modules["scanner-a"].SEEN == ["f1"])
            await _wait_for(lambda: env.modules["scanner-b"].SEEN == ["f1"])

            assert outcome.scanners == ["scanner-a", "scanner-b"]
        finally:
            await loader.shutdown()

    @pytest.mark.asyncio
    async def test_off_plugin_is_skipped_with_its_reason(self, scanner_env):
        env = scanner_env(["scanner-a", "scanner-b"], disabled=("scanner-b",))
        loader, _ = await _new_loader(env)
        try:
            outcome = await loader.trigger_flow(_flow("f1"), ["scanner-a", "scanner-b"])
            await _wait_for(lambda: env.modules["scanner-a"].SEEN == ["f1"])
            await asyncio.sleep(0.05)

            assert (outcome.scanners, outcome.skipped) == (
                ["scanner-a"],
                {"scanner-b": off_reason("scanner-b")},
            )
            assert env.modules["scanner-b"].SEEN == []
        finally:
            await loader.shutdown()

    @pytest.mark.asyncio
    async def test_broken_plugin_is_skipped_with_its_reason(self, scanner_env):
        env = scanner_env(["scanner-a", "broken-c"], broken=("broken-c",))
        loader, _ = await _new_loader(env)
        try:
            outcome = await loader.trigger_flow(_flow("f1"), ["scanner-a", "broken-c"])
            await _wait_for(lambda: env.modules["scanner-a"].SEEN == ["f1"])

            expected_reason = (
                "Scanner 'broken-c' failed to load: import failed "
                "(ModuleNotFoundError: No module named 'module_that_does_not_exist')"
            )
            assert (outcome.scanners, outcome.skipped) == (
                ["scanner-a"],
                {"broken-c": expected_reason},
            )
        finally:
            await loader.shutdown()

    @pytest.mark.asyncio
    async def test_no_runnable_scanner_raises_and_launches_nothing(self, scanner_env):
        env = scanner_env(["scanner-a"], disabled=("scanner-a",))
        loader, _ = await _new_loader(env)
        try:
            with pytest.raises(NoRunnableScannerError) as excinfo:
                await loader.trigger_flow(_flow("f1"), ["scanner-a"])

            assert str(excinfo.value) == off_reason("scanner-a")
            assert excinfo.value.skipped == {"scanner-a": off_reason("scanner-a")}
            await asyncio.sleep(0.05)
            assert env.modules["scanner-a"].SEEN == []
        finally:
            await loader.shutdown()

    @pytest.mark.asyncio
    async def test_unknown_name_is_rejected_before_anything_runs(self, scanner_env):
        env = scanner_env(["scanner-a"])
        loader, _ = await _new_loader(env)
        try:
            with pytest.raises(UnknownScannersError) as excinfo:
                await loader.trigger_flow(_flow("f1"), ["scanner-a", "nope"])

            assert excinfo.value.unknown == ["nope"]
            assert excinfo.value.available == ["scanner-a"]
            await asyncio.sleep(0.05)
            assert env.modules["scanner-a"].SEEN == []
        finally:
            await loader.shutdown()


class TestSerializationAndCancellation:
    @pytest.mark.asyncio
    async def test_two_consecutive_requests_do_not_overlap_on_one_plugin(self, scanner_env):
        env = scanner_env(["scanner-a"])
        loader, _ = await _new_loader(env)
        module = env.modules["scanner-a"]
        module.GATE = asyncio.Event()
        try:
            await loader.trigger_flow(_flow("first"), ["scanner-a"])
            await _wait_for(lambda: module.SEEN == ["first"])
            await loader.trigger_flow(_flow("second"), ["scanner-a"])
            await asyncio.sleep(0.05)

            assert module.SEEN == ["first"]
            assert module.MAX_ACTIVE == 1

            module.GATE.set()
            await _wait_for(lambda: module.SEEN == ["first", "second"])
            await asyncio.sleep(0.05)
            assert module.MAX_ACTIVE == 1
        finally:
            await loader.shutdown()

    @pytest.mark.asyncio
    async def test_deactivate_right_after_trigger_leaves_no_tracking_entry(self, scanner_env):
        """A task cancelled before it ever starts still leaves ``_trigger_tasks``.

        The coroutine's own ``finally`` never runs in that case, so the done
        callback must be what removes the entry.
        """
        env = scanner_env(["scanner-a"])
        loader, _ = await _new_loader(env)
        module = env.modules["scanner-a"]
        try:
            await loader.trigger_flow(_flow("first"), ["scanner-a"])
            assert loader._trigger_tasks["scanner-a"]
            assert loader.deactivate("scanner-a") is True
            for _ in range(3):
                await asyncio.sleep(0)

            assert loader._trigger_tasks == {}
            assert module.SEEN == []
        finally:
            await loader.shutdown()

    @pytest.mark.asyncio
    async def test_deactivate_cancels_running_and_pending_requests(self, scanner_env):
        env = scanner_env(["scanner-a"])
        loader, _ = await _new_loader(env)
        module = env.modules["scanner-a"]
        module.GATE = asyncio.Event()
        try:
            await loader.trigger_flow(_flow("first"), ["scanner-a"])
            await _wait_for(lambda: module.SEEN == ["first"])
            await loader.trigger_flow(_flow("second"), ["scanner-a"])
            await asyncio.sleep(0.05)
            assert module.SEEN == ["first"]

            assert loader.deactivate("scanner-a") is True
            pending = list(loader._trigger_tasks.get("scanner-a", set()))
            await asyncio.wait_for(asyncio.gather(*pending, return_exceptions=True), timeout=2.0)
            await asyncio.sleep(0.05)

            assert module.SEEN == ["first"]
            assert all(task.done() for task in pending)
        finally:
            await loader.shutdown()

    @pytest.mark.asyncio
    async def test_unload_cancels_pending_request_before_on_unload(self, scanner_env):
        env = scanner_env(["scanner-a"])
        loader, _ = await _new_loader(env)
        module = env.modules["scanner-a"]
        module.GATE = asyncio.Event()
        try:
            await loader.trigger_flow(_flow("first"), ["scanner-a"])
            await _wait_for(lambda: module.SEEN == ["first"])
            task = next(iter(loader._trigger_tasks["scanner-a"]))

            await loader.unload("scanner-a")

            assert task.done()
            assert module.UNLOADS == ["scanner-a"]
        finally:
            await loader.shutdown()

    @pytest.mark.asyncio
    async def test_shutdown_cancels_pending_request(self, scanner_env):
        env = scanner_env(["scanner-a"])
        loader, _ = await _new_loader(env)
        module = env.modules["scanner-a"]
        module.GATE = asyncio.Event()
        try:
            await loader.trigger_flow(_flow("first"), ["scanner-a"])
            await _wait_for(lambda: module.SEEN == ["first"])
            task = next(iter(loader._trigger_tasks["scanner-a"]))

            await loader.shutdown()

            assert task.done()
        finally:
            await loader.shutdown()


class TestBypassesSharedQueue:
    @pytest.mark.asyncio
    async def test_explicit_trigger_runs_when_the_consumer_queue_is_full(self, scanner_env):
        env = scanner_env(["scanner-a"])
        bus = InProcessBus()
        loader, hook_bus = await _new_loader(env, bus=bus)
        module = env.modules["scanner-a"]
        module.GATE = asyncio.Event()
        try:
            assert await loader.activate("scanner-a") is True
            await _wait_for(lambda: bus.subscriber_count("flow") == 1)

            # Block the consumer on the first flow and fill its bounded queue.
            first = _flow("first")
            await bus.publish("flow", first)
            await _wait_for(lambda: module.SEEN == ["first"])
            for index in range(80):
                await bus.publish("flow", _flow(f"queued-{index}"))

            outcome = await loader.trigger_flow(_flow("explicit"), ["scanner-a"])
            assert outcome.scanners == ["scanner-a"]
            await asyncio.sleep(0.05)
            assert "explicit" not in module.SEEN

            module.GATE.set()
            await _wait_for(lambda: "explicit" in module.SEEN)
        finally:
            await loader.shutdown()
