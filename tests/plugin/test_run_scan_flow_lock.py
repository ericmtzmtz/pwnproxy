"""``PluginLoader.run_scan`` serializes per plugin through ``_flow_lock``.

The live consumer path (``_process_message``) and ``trigger_flow`` already run
a plugin's ``on_flow`` under the per-plugin flow lock, so the same plugin never
executes concurrently with itself. ``run_scan`` (the CLI/API one-shot path)
must take the same lock — otherwise a scan can overlap live proxy traffic (or
another scan) on the same plugin instance.

Contract under test:

* two concurrent ``run_scan`` calls over the same plugin never overlap inside
  ``on_flow`` (max concurrency 1, flows processed in launch order);
* the lock is per plugin: holding ``scanner-a``'s lock does not stop
  ``scanner-b`` from running in the same scan.

Both rules are checked against gated fake scanners whose entry into
``on_flow`` is observable, so a missing lock shows up as an overlap, not as a
timing guess.
"""

from __future__ import annotations

import asyncio

import pytest

from pwnproxy.plugins.core.base import Finding, PluginMetadata, ScannerPlugin
from pwnproxy.plugins.core.loader import PluginLoader
from pwnproxy.shared.models import Flow


def _flow(identifier: str) -> Flow:
    return Flow(
        id=identifier,
        method="GET",
        url=f"http://target.local/item/{identifier}",
        request_headers={},
    )


class _RecordingScanner(ScannerPlugin):
    """Scanner that records entry, optionally blocking on a gate.

    ``seen`` lists flow ids in entry order; ``max_active`` is the highest
    number of concurrent ``on_flow`` executions ever observed.
    """

    def __init__(self, name: str, gate: asyncio.Event | None = None) -> None:
        super().__init__(
            PluginMetadata(name=name, version="1.0.0", consumes=["flow"], produces=["finding"])
        )
        self._gate = gate
        self.seen: list[str] = []
        self._active = 0
        self.max_active = 0

    async def on_flow(self, flow):
        self.seen.append(flow.id)
        self._active += 1
        self.max_active = max(self.max_active, self._active)
        try:
            if self._gate is not None:
                await self._gate.wait()
            yield Finding(
                scanner=self.metadata.name,
                url=flow.url,
                method=flow.method,
                param_name="id",
                param_location="query",
                technique="lock-test",
                severity="low",
                confidence="confirmed",
                payload="1",
                evidence="run_scan lock test",
            )
        finally:
            self._active -= 1


async def _wait_for(predicate, timeout: float = 2.0) -> None:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while not predicate():
        assert loop.time() < deadline, "condition never became true"
        await asyncio.sleep(0.01)


class TestRunScanFlowLock:
    @pytest.mark.asyncio
    async def test_two_concurrent_scans_of_same_plugin_are_serialized(self):
        gate = asyncio.Event()
        scanner = _RecordingScanner("gated", gate=gate)
        loader = PluginLoader()
        await loader.load_builtin(scanner, config={})

        first = asyncio.create_task(loader.run_scan(_flow("first")))
        await _wait_for(lambda: scanner.seen == ["first"])

        second = asyncio.create_task(loader.run_scan(_flow("second")))
        await asyncio.sleep(0.05)

        # The second scan must be parked on the flow lock, not inside on_flow.
        assert scanner.seen == ["first"]
        assert scanner.max_active == 1

        gate.set()
        first_findings, second_findings = await asyncio.wait_for(
            asyncio.gather(first, second), timeout=2.0
        )

        assert scanner.seen == ["first", "second"]
        assert scanner.max_active == 1
        assert [f.url for f in first_findings] == ["http://target.local/item/first"]
        assert [f.url for f in second_findings] == ["http://target.local/item/second"]

    @pytest.mark.asyncio
    async def test_other_plugin_still_runs_while_one_lock_is_held(self):
        """The lock is per plugin: holding ``scanner-a`` must not stall ``scanner-b``."""
        loader = PluginLoader()
        # scanner-b loads first so the scan reaches it before scanner-a.
        scanner_b = _RecordingScanner("scanner-b")
        scanner_a = _RecordingScanner("scanner-a")
        await loader.load_builtin(scanner_b, config={})
        await loader.load_builtin(scanner_a, config={})

        lock_a = loader._flow_lock("scanner-a")
        await lock_a.acquire()
        try:
            scan = asyncio.create_task(loader.run_scan(_flow("f1")))
            await _wait_for(lambda: scanner_b.seen == ["f1"])

            # scanner-b already ran while scanner-a's lock is held; scanner-a
            # itself is still parked outside on_flow.
            assert scanner_a.seen == []
        finally:
            lock_a.release()

        findings = await asyncio.wait_for(scan, timeout=2.0)
        assert scanner_a.seen == ["f1"]
        assert [f.scanner for f in findings] == ["scanner-b", "scanner-a"]
