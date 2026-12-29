"""``take_coverage`` / ``collect_coverage`` reporting channel (scan-coverage-channel unit 2).

Each scanner plugin accumulates its flows' coverage inside ``on_flow`` and
reports it through ``take_coverage()`` (read + reset). Point-oriented scanners
(xss, ssrf, sqli, command-injection) read the ``FlowBudgetMixin`` state their
``scan_flow`` left behind; lfi/xxe read ``chain.truncated_points``. Everything
reported is in words — parameter name + location — never internal keys.
"""

import asyncio
from types import SimpleNamespace

from pwnproxy.plugins.core.base import (
    PluginMetadata,
    PwnPlugin,
    ScannerPlugin,
)
from pwnproxy.plugins.core.loader import PluginLoader
from pwnproxy.plugins.scanners.command_injection.plugin import CommandInjectionScannerPlugin
from pwnproxy.plugins.scanners.lfi.plugin import LFIScannerPlugin
from pwnproxy.plugins.scanners.sqli.plugin import SQLiScannerPlugin
from pwnproxy.plugins.scanners.ssrf.plugin import SSRFScannerPlugin
from pwnproxy.plugins.scanners.xss.plugin import XSSScannerPlugin
from pwnproxy.plugins.scanners.xxe.plugin import XXEScannerPlugin
from pwnproxy.shared.models import Flow

# Both names are URL-like, so the SSRF filter keeps them like every other point.
SCAN_URL = "http://target.local/a?url=http://inner.example/&redirect=/home"
LFI_URL = "http://target.local/p?file=/etc/passwd&id=1"
#: One XML-valued query parameter plus a plain one XXE must not test.
XML_URL = "http://target.local/p?doc=%3Croot%3E%3Cx%3E1%3C%2Fx%3E%3C%2Froot%3E&id=1"


def _flow(url: str) -> Flow:
    return Flow(
        id="flow-1",
        method="GET",
        url=url,
        request_headers={},
        request_body=None,
        status_code=200,
        response_headers={},
        response_body=b"<html>ok</html>",
    )


def _drain(plugin: ScannerPlugin, flow: Flow) -> None:
    """Consume ``on_flow`` completely (the accumulation happens at its end)."""

    async def _run():
        async for _finding in plugin.on_flow(flow):
            pass

    asyncio.run(_run())


class _EnvelopeScannerStub:
    """Stands in for the four point scanners: mimics ``FlowBudgetMixin`` state.

    ``scan_flow`` records the call and leaves ``_last_truncated_points`` /
    ``_last_flow_budget`` exactly where the real ``scan_flow`` leaves them
    when the envelope closes.
    """

    def __init__(self, truncate: str = "all", capped: bool = True):
        self.truncate = truncate
        self.capped = capped
        self.calls: list[tuple[Flow, list]] = []

    async def scan_flow(self, flow: Flow, points: list):
        self.calls.append((flow, list(points)))
        if self.truncate == "all":
            self._last_truncated_points = {point.key for point in points}
        elif self.truncate == "none":
            self._last_truncated_points = set()
        else:  # "malformed": junk the defensive guards must ignore
            self._last_truncated_points = object()
        self._last_flow_budget = SimpleNamespace(truncated=self.capped)
        for _finding in ():  # async generator marker: yields nothing
            yield _finding


class _ChainScannerStub:
    """Stands in for lfi/xxe scanners: whole-flow ``chain`` with truncation state."""

    def __init__(self, truncate: bool = True):
        self.truncate = truncate
        self.calls: list[tuple[Flow, list]] = []
        self.chain = SimpleNamespace(truncated=False, truncated_points=set())

    async def scan(self, flow: Flow, points: list) -> list:
        self.calls.append((flow, list(points)))
        self.chain.truncated = self.truncate
        self.chain.truncated_points = {point.key for point in points} if self.truncate else set()
        return []


POINT_PLUGINS = [
    (XSSScannerPlugin, "xss"),
    (SSRFScannerPlugin, "ssrf"),
    (SQLiScannerPlugin, "sqli"),
    (CommandInjectionScannerPlugin, "command-injection"),
]


class TestPointFamilyTakeCoverage:
    def test_truncated_points_are_reported_in_words_and_reset(self):
        plugin = XSSScannerPlugin()
        stub = _EnvelopeScannerStub(truncate="all", capped=True)
        plugin._scanner = stub

        _drain(plugin, _flow(SCAN_URL))
        taken = plugin.take_coverage()

        assert taken == {
            "scanner": "xss",
            "status": "ran",
            "points_total": 2,
            "points_truncated": 2,
            "requests_sent": 0,
            "requests_failed": 0,
            "points": [
                {"name": "redirect", "location": "query", "truncated": True},
                {"name": "url", "location": "query", "truncated": True},
            ],
            "capped": True,
            "skip_reason": None,
            "error": None,
        }
        # Read + reset: a second take with no new flow reports nothing.
        assert plugin.take_coverage() is None

    def test_no_truncation_still_reports_the_points_tested(self):
        plugin = SQLiScannerPlugin()
        plugin._scanner = _EnvelopeScannerStub(truncate="none", capped=False)

        _drain(plugin, _flow(SCAN_URL))
        taken = plugin.take_coverage()

        assert taken == {
            "scanner": "sqli",
            "status": "ran",
            "points_total": 2,
            "points_truncated": 0,
            "requests_sent": 0,
            "requests_failed": 0,
            "points": [],
            "capped": False,
            "skip_reason": None,
            "error": None,
        }

    def test_two_flows_accumulate_and_dedupe_points(self):
        plugin = CommandInjectionScannerPlugin()
        stub = _EnvelopeScannerStub(truncate="all", capped=False)
        plugin._scanner = stub

        _drain(plugin, _flow(SCAN_URL))
        _drain(plugin, _flow(SCAN_URL))  # same parameters again
        taken = plugin.take_coverage()

        assert taken["scanner"] == "command-injection"
        assert taken["points_total"] == 4  # summed across flows
        assert taken["points_truncated"] == 2  # (name, location) deduplicated
        assert len(taken["points"]) == 2
        assert taken["capped"] is False

    def test_capped_flag_comes_from_the_envelope_only(self):
        # Chain-level marks (present in _last_truncated_points via the mixin's
        # accumulate) never flip ``capped`` on their own: only the budget says.
        plugin = SSRFScannerPlugin()
        stub = _EnvelopeScannerStub(truncate="none", capped=True)
        plugin._scanner = stub

        _drain(plugin, _flow(SCAN_URL))
        taken = plugin.take_coverage()
        assert taken["capped"] is True
        assert taken["points_truncated"] == 0

    def test_malformed_scanner_state_is_ignored_not_crashed(self):
        plugin = XSSScannerPlugin()
        plugin._scanner = _EnvelopeScannerStub(truncate="malformed", capped="yes-truthy-not-True")

        _drain(plugin, _flow(SCAN_URL))
        taken = plugin.take_coverage()
        # Points still count; junk keys and the non-True cap flag contribute nothing.
        assert taken == {
            "scanner": "xss",
            "status": "ran",
            "points_total": 2,
            "points_truncated": 0,
            "requests_sent": 0,
            "requests_failed": 0,
            "points": [],
            "capped": False,
            "skip_reason": None,
            "error": None,
        }


class TestChainFamilyTakeCoverage:
    def test_lfi_reports_chain_truncation_and_never_caps(self):
        plugin = LFIScannerPlugin()
        plugin._scanner = _ChainScannerStub(truncate=True)

        _drain(plugin, _flow(LFI_URL))
        taken = plugin.take_coverage()

        assert taken == {
            "scanner": "lfi",
            "status": "ran",
            "points_total": 2,
            "points_truncated": 2,
            "requests_sent": 0,
            "requests_failed": 0,
            "points": [
                {"name": "file", "location": "query", "truncated": True},
                {"name": "id", "location": "query", "truncated": True},
            ],
            "capped": False,  # lfi/xxe have no flow envelope
            "skip_reason": None,
            "error": None,
        }
        assert plugin.take_coverage() is None

    def test_xxe_without_chain_truncation(self):
        plugin = XXEScannerPlugin()
        # on_flow stamps the replayer with the flow before extracting points.
        plugin._replayer = SimpleNamespace(flow=None)
        plugin._scanner = _ChainScannerStub(truncate=False)

        # XXE only tests the body when it is XML and parameters whose value
        # already looks like XML: one point here, the ``id=1`` is not tested.
        _drain(plugin, _flow(XML_URL))
        taken = plugin.take_coverage()
        assert taken == {
            "scanner": "xxe",
            "status": "ran",
            "points_total": 1,
            "points_truncated": 0,
            "requests_sent": 0,
            "requests_failed": 0,
            "points": [],
            "capped": False,
            "skip_reason": None,
            "error": None,
        }


class TestBaseDefaults:
    def test_plugin_that_never_scanned_reports_nothing(self):
        class Idle(ScannerPlugin):
            metadata = PluginMetadata(name="idle", version="0.0.0")

        assert Idle().take_coverage() is None

    def test_every_point_plugin_defaults_to_none_before_scanning(self):
        for cls, _name in POINT_PLUGINS:
            assert cls().take_coverage() is None


class _ReportingPlugin(ScannerPlugin):
    """Scanner whose accumulated coverage is fed directly (no network)."""

    def __init__(self, name: str):
        super().__init__(PluginMetadata(name=name, version="0.0.0"))


class TestCollectCoverage:
    def _loader_with(self, *plugins: PwnPlugin) -> PluginLoader:
        loader = PluginLoader()
        for plugin in plugins:
            loader._plugins[plugin.metadata.name] = plugin
        return loader

    def test_aggregates_scanners_and_omits_empty_ones(self):
        reporting = _ReportingPlugin("xss")
        reporting.coverage_accumulator.add_flow(3, [("GET", "h/a", "id", "query")], capped=True)
        silent = _ReportingPlugin("sqli")  # never scanned -> take_coverage None
        hook = PwnPlugin(PluginMetadata(name="notifier", version="0.0.0"))  # not a scanner

        loader = self._loader_with(reporting, silent, hook)
        collected = loader.collect_coverage()

        assert collected == {
            "xss": {
                "scanner": "xss",
                "status": "ran",
                "points_total": 3,
                "points_truncated": 1,
                "requests_sent": 0,
                "requests_failed": 0,
                "points": [{"name": "id", "location": "query", "truncated": True}],
                "capped": True,
                "skip_reason": None,
                "error": None,
            }
        }

    def test_collect_resets_so_the_next_scan_starts_clean(self):
        reporting = _ReportingPlugin("lfi")
        reporting.coverage_accumulator.add_flow(1, [])
        loader = self._loader_with(reporting)

        assert loader.collect_coverage()["lfi"]["points_total"] == 1
        assert loader.collect_coverage() == {}

    def test_broken_reporter_is_skipped_not_raised(self):
        class Broken(ScannerPlugin):
            metadata = PluginMetadata(name="broken", version="0.0.0")

            def take_coverage(self):
                raise RuntimeError("boom")

        healthy = _ReportingPlugin("xxe")
        healthy.coverage_accumulator.add_flow(1, [])
        loader = self._loader_with(Broken(), healthy)

        collected = loader.collect_coverage()
        assert list(collected) == ["xxe"]