"""Failure isolation for one-shot scans (glass-box, hunt-mode change).

A scanner that cannot start or raises mid-scan must not abort the scan: the
loader records the failure (sanitized) and ``collect_coverage`` surfaces it
as ``status="failed"``. An explicitly requested scanner still fails the whole
scan — the caller asked for *that* plugin.
"""

import asyncio
from unittest.mock import patch

import pytest

from pwnproxy.plugins.core.base import PluginMetadata, ScannerPlugin
from pwnproxy.plugins.core.catalog import PluginRecord, build_scan_loader
from pwnproxy.plugins.core.loader import PluginLoader
from pwnproxy.shared.models import Flow


def _flow() -> Flow:
    return Flow(id="f1", method="GET", url="http://target.local/", request_headers={})


class _BoomScanner(ScannerPlugin):
    """Scanner whose on_flow raises: the isolation target."""

    metadata = PluginMetadata(name="boom", version="1.0.0")

    async def on_flow(self, flow):
        raise RuntimeError("boom while testing")
        yield  # pragma: no cover - generator marker


class _QuietScanner(ScannerPlugin):
    """Healthy scanner: reports one point so coverage survives."""

    metadata = PluginMetadata(name="quiet", version="1.0.0")

    async def on_flow(self, flow):
        self.coverage_accumulator.add_flow(1, [], requests_sent=2)
        return
        yield  # pragma: no cover - unreachable, makes this an async generator


class TestFailureRegistry:
    def test_recorded_failure_becomes_a_failed_coverage_entry(self):
        loader = PluginLoader()
        loader.record_plugin_failure("broken", "boom")
        collected = loader.collect_coverage()
        assert collected["broken"] == {
            "scanner": "broken",
            "status": "failed",
            "points_total": 0,
            "points_truncated": 0,
            "requests_sent": 0,
            "requests_failed": 0,
            "points": [],
            "capped": False,
            "skip_reason": None,
            "error": "boom",
        }

    def test_registry_is_consumed_by_collect_coverage(self):
        loader = PluginLoader()
        loader.record_plugin_failure("broken", "boom")
        loader.collect_coverage()
        assert loader.collect_coverage() == {}

    def test_recorded_error_is_sanitized(self):
        loader = PluginLoader()
        loader.record_plugin_failure("broken", r"failed at C:\Users\ericm\secret\db.toml now")
        collected = loader.collect_coverage()
        error = collected["broken"]["error"]
        assert "C:\\" not in error and "ericm" not in error

    def test_failure_upgrades_a_scanners_own_coverage(self):
        # The plugin reported coverage of its own and then failed: the entry
        # keeps the partial numbers and gains status/error.
        async def _main():
            loader = PluginLoader()
            plugin = _QuietScanner()
            await loader.load_builtin(plugin, config={})
            await loader.run_scan(_flow())  # the quiet scanner reports
            loader.record_plugin_failure("quiet", "late explosion")
            return loader.collect_coverage()

        collected = asyncio.run(_main())
        entry = collected["quiet"]
        assert entry["status"] == "failed"
        assert entry["error"] == "late explosion"
        assert (entry["points_total"], entry["requests_sent"]) == (1, 2)


class TestRunScanIsolation:
    def test_broken_scanner_does_not_abort_the_others(self):
        async def _main():
            loader = PluginLoader()
            await loader.load_builtin(_BoomScanner(), config={})
            await loader.load_builtin(_QuietScanner(), config={})
            findings = await loader.run_scan(_flow())
            return findings, loader.collect_coverage()

        findings, collected = asyncio.run(_main())

        assert findings == []
        assert collected["boom"]["status"] == "failed"
        assert collected["boom"]["error"] == "Scanner failed during execution (RuntimeError)"
        # The healthy scanner still reported.
        assert collected["quiet"]["status"] == "ran"
        assert collected["quiet"]["requests_sent"] == 2


def _record(name: str, factory, error: str | None = None) -> PluginRecord:
    return PluginRecord(
        name=name, source="builtin", package="pwnproxy", version="1.0.0",
        entry_point=f"pwnproxy.plugins.scanners.{name}", factory=factory, error=error,
    )


class _BrokenOnLoad(ScannerPlugin):
    metadata = PluginMetadata(name="broken", version="1.0.0")

    async def on_load(self) -> None:
        raise ValueError("bad config")


class TestBuildScanLoaderIsolation:
    def test_implicit_path_isolates_a_broken_scanner(self):
        records = [
            _record("broken", lambda: _BrokenOnLoad()),
            _record("quiet", lambda: _QuietScanner()),
        ]

        async def _main():
            with patch("pwnproxy.plugins.core.catalog.discover_plugins", return_value=records), \
                 patch("pwnproxy.plugins.core.catalog.load_activation", return_value={}):
                return await build_scan_loader()

        loader = asyncio.run(_main())

        # The broken one is recorded, the healthy one loaded and usable.
        assert "broken" in loader._plugin_failures
        assert "broken" not in loader._plugins
        assert "quiet" in loader._plugins
        collected = loader.collect_coverage()
        assert collected["broken"]["status"] == "failed"
        assert "bad config" not in collected["broken"]["error"]  # sanitized shape only
        assert collected["broken"]["error"].startswith("Plugin failed to start (")

    def test_implicit_path_records_discovery_errors(self):
        records = [
            _record("ghost", None, error="ImportError: no module named ghost"),
            _record("quiet", lambda: _QuietScanner()),
        ]

        async def _main():
            with patch("pwnproxy.plugins.core.catalog.discover_plugins", return_value=records), \
                 patch("pwnproxy.plugins.core.catalog.load_activation", return_value={}):
                return await build_scan_loader()

        loader = asyncio.run(_main())
        collected = loader.collect_coverage()
        assert collected["ghost"]["status"] == "failed"
        assert collected["ghost"]["error"] == "Plugin could not be loaded (check Settings)"

    def test_explicit_request_still_fails_the_whole_scan(self):
        records = [_record("broken", lambda: _BrokenOnLoad())]

        async def _main():
            with patch("pwnproxy.plugins.core.catalog.discover_plugins", return_value=records), \
                 patch("pwnproxy.plugins.core.catalog.load_activation", return_value={}):
                return await build_scan_loader(scanners={"broken"})

        with pytest.raises(ValueError):
            asyncio.run(_main())

    def test_explicit_request_of_a_broken_plugin_reports_the_discovery_error(self):
        records = [_record("ghost", None, error="ImportError: boom")]

        async def _main():
            with patch("pwnproxy.plugins.core.catalog.discover_plugins", return_value=records), \
                 patch("pwnproxy.plugins.core.catalog.load_activation", return_value={}):
                return await build_scan_loader(scanners={"ghost"})

        with pytest.raises(ValueError, match="failed to load"):
            asyncio.run(_main())