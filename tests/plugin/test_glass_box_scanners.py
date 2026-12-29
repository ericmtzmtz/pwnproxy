"""Glass-box scanner behaviour: hunt-mode gating and ``skipped`` reporting.

Contract (``openspec/changes/glass-box-hunt-mode``):

* ``depth="hunt"`` is only accepted when the config carries
  ``manual_scan=True``; the auto-scan path keeps rejecting it.
* A flow with nothing injectable makes the scanner report
  ``status="skipped"`` with its reason instead of passing silently.
"""

import asyncio

import pytest

from pwnproxy.plugins.core.base import PluginContext
from pwnproxy.plugins.scanners.command_injection.plugin import CommandInjectionScannerPlugin
from pwnproxy.plugins.scanners.lfi.plugin import LFIScannerPlugin
from pwnproxy.plugins.scanners.sqli.plugin import SQLiScannerPlugin
from pwnproxy.plugins.scanners.ssrf.plugin import SSRFScannerPlugin
from pwnproxy.plugins.scanners.xss.plugin import XSSScannerPlugin
from pwnproxy.plugins.scanners.xxe.plugin import XXEScannerPlugin
from pwnproxy.shared.models import Flow

#: No query, no body, no cookies, empty headers -> zero injection points.
EMPTY_URL = "http://target.local/page"
#: Has a parameter but nothing URL-like -> the SSRF-specific skip branch.
NON_URL_URL = "http://target.local/page?id=1"

HUNT_MANUAL_CONFIG = {"depth": "hunt", "manual_scan": True, "evasion_level": "none"}
AUTO_CONFIG = {"depth": "fast", "manual_scan": False, "evasion_level": "none"}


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


def _load(plugin, config: dict) -> None:
    plugin.context = PluginContext(config=dict(config))
    asyncio.run(plugin.on_load())


def _drain(plugin, flow: Flow) -> None:
    async def _run():
        async for _finding in plugin.on_flow(flow):
            pass

    asyncio.run(_run())


#: (plugin class, metadata name, skip reason for an empty flow)
SCANNERS = [
    (XSSScannerPlugin, "xss", "No injectable parameters found in request"),
    (SQLiScannerPlugin, "sqli", "No injectable parameters found in request"),
    (SSRFScannerPlugin, "ssrf", "No injectable parameters found in request"),
    (CommandInjectionScannerPlugin, "command-injection", "No injectable parameters found in request"),
    (LFIScannerPlugin, "lfi", "No injectable parameters found in request"),
    (XXEScannerPlugin, "xxe", "No XML body or injectable parameters found in request"),
]


class TestHuntModeGating:
    @pytest.mark.parametrize("cls,name,reason", SCANNERS)
    def test_hunt_loads_only_with_manual_scan(self, cls, name, reason):
        plugin = cls()
        _load(plugin, HUNT_MANUAL_CONFIG)
        # Loaded: the replayer exists and the scanner accepted the depth.
        assert plugin._replayer is not None

    @pytest.mark.parametrize("cls,name,reason", SCANNERS)
    def test_hunt_without_manual_scan_is_rejected(self, cls, name, reason):
        plugin = cls()
        config = {"depth": "hunt", "evasion_level": "none"}  # no manual_scan key
        with pytest.raises(ValueError) as exc:
            _load(plugin, config)
        assert "hunt mode is only allowed in manual scans" in str(exc.value)
        assert "expected fast|standard|deep" in str(exc.value)

    @pytest.mark.parametrize("cls,name,reason", SCANNERS)
    def test_auto_path_rejects_hunt_even_if_manual_flag_is_false(self, cls, name, reason):
        plugin = cls()
        with pytest.raises(ValueError) as exc:
            _load(plugin, AUTO_CONFIG | {"depth": "hunt"})
        assert "hunt mode is only allowed in manual scans" in str(exc.value)

    @pytest.mark.parametrize("cls,name,reason", SCANNERS)
    def test_manual_path_lists_hunt_in_the_valid_values(self, cls, name, reason):
        plugin = cls()
        with pytest.raises(ValueError) as exc:
            _load(plugin, {"depth": "turbo", "manual_scan": True})
        assert str(exc.value) == "invalid depth 'turbo' — expected fast|standard|deep|hunt"

    @pytest.mark.parametrize("cls,name,reason", SCANNERS)
    def test_auto_path_keeps_the_original_error_message(self, cls, name, reason):
        plugin = cls()
        with pytest.raises(ValueError) as exc:
            _load(plugin, {"depth": "turbo"})
        assert str(exc.value) == "invalid depth 'turbo' — expected fast|standard|deep"


class TestSkippedReporting:
    @pytest.mark.parametrize("cls,name,reason", SCANNERS)
    def test_empty_flow_reports_skipped_with_the_reason(self, cls, name, reason):
        plugin = cls()
        _load(plugin, HUNT_MANUAL_CONFIG)

        _drain(plugin, _flow(EMPTY_URL))

        taken = plugin.take_coverage()
        assert taken == {
            "scanner": name,
            "status": "skipped",
            "points_total": 0,
            "points_truncated": 0,
            "requests_sent": 0,
            "requests_failed": 0,
            "points": [],
            "capped": False,
            "skip_reason": reason,
            "error": None,
        }

    def test_ssrf_with_parameters_but_none_url_like(self):
        plugin = SSRFScannerPlugin()
        _load(plugin, HUNT_MANUAL_CONFIG)

        _drain(plugin, _flow(NON_URL_URL))

        taken = plugin.take_coverage()
        assert taken["status"] == "skipped"
        assert taken["skip_reason"] == "No URL-like query or body parameters found"

    def test_skip_does_not_send_requests(self):
        # The skip path must never reach the wire: counter stays at zero.
        plugin = XSSScannerPlugin()
        _load(plugin, HUNT_MANUAL_CONFIG)

        _drain(plugin, _flow(EMPTY_URL))

        assert plugin._replayer.requests_sent == 0