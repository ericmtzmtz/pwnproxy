"""Glass-box coverage must reflect detection-chain stage failures.

Prueba B del contrato anti-falso-verde: una etapa whose ``execute`` raises used
to be swallowed by the chain's resilience ``continue``, so a scan where every
stage raised still reported ``status="ran"`` with zero findings. Now:

* every applied stage failed -> coverage ``status="failed"`` + ``error``;
* at least one stage completed -> ``status="ran"`` but ``error`` filled in;
* clean run -> unchanged (``ran``, ``error=None``).

Only the existing nine-key ``ScanCoverage`` contract is used — no new keys.
One representative of each scanner family is wired end-to-end through the real
plugin ``on_flow`` -> ``take_coverage`` channel: sqli (point-oriented,
``FlowBudgetMixin`` merge) and lfi (whole-flow ``chain`` read).
"""

import asyncio
from unittest.mock import MagicMock

from pwnproxy.plugins.core.base import Finding
from pwnproxy.plugins.core.chain import BudgetChain, DetectionDepth, DetectionStage, StageResult
from pwnproxy.plugins.core.chain_support import summarize_stage_failures
from pwnproxy.plugins.scanners.lfi.plugin import LFIScannerPlugin
from pwnproxy.plugins.scanners.lfi.scanner import LFIScanner
from pwnproxy.plugins.scanners.sqli.plugin import SQLiScannerPlugin
from pwnproxy.plugins.scanners.sqli.scanner import SQLiScanner
from pwnproxy.shared.models import Flow

SQLI_URL = "http://target.local/a?q=1"
SQLI_URL_3_POINTS = "http://target.local/a?q=1&id=2&p=3"
LFI_URL = "http://target.local/p?file=/etc/passwd&id=1"
BOOM_ENTRY = "_BoomStage: RuntimeError: boom"
OOB_ENTRY = "OOB callback server not running — SQLi OOB confirmation skipped"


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


def _drain(plugin, flow: Flow) -> int:
    """Consume ``on_flow`` completely and count the findings it yielded."""

    async def _run() -> int:
        count = 0
        async for _finding in plugin.on_flow(flow):
            count += 1
        return count

    return asyncio.run(_run())


class _BoomStage(DetectionStage):
    """Test stage whose ``execute`` always raises."""

    order = 0
    min_depth = DetectionDepth.FAST

    async def execute(self, flow, injection_points):
        raise RuntimeError("boom")


class _HealthyStage(DetectionStage):
    """Test stage that yields one fixed finding and confirms nothing."""

    order = 1
    min_depth = DetectionDepth.FAST

    def __init__(self, finding):
        self._finding = finding

    async def execute(self, flow, injection_points):
        return StageResult(findings=[self._finding], confirmed_points=set())


def _make_finding() -> Finding:
    return Finding(
        scanner="test",
        url="http://target.local/a",
        method="GET",
        param_name="q",
        param_location="query",
        technique="test",
        severity="low",
        confidence="tentative",
        payload="",
        evidence="",
    )


def _single_wave_chain(*stages) -> BudgetChain:
    return BudgetChain(
        list(stages),
        depth=DetectionDepth.FAST,
        max_depth=DetectionDepth.FAST,
        budget_ms=30000,
    )


def _sqli_plugin(chain) -> SQLiScannerPlugin:
    plugin = SQLiScannerPlugin()
    plugin._scanner = SQLiScanner(chain, depth="fast")
    return plugin


def _lfi_plugin(chain) -> LFIScannerPlugin:
    plugin = LFIScannerPlugin()
    scanner = LFIScanner(
        MagicMock(),
        payloads=[],
        php_payloads=[],
        matcher=MagicMock(),
        depth="fast",
    )
    scanner.chain = chain
    plugin._scanner = scanner
    return plugin


class TestSqliCoverageReflectsStageFailures:
    def test_all_stages_failed_reports_failed_with_error(self):
        taken_plugin = _sqli_plugin(_single_wave_chain(_BoomStage()))

        findings = _drain(taken_plugin, _flow(SQLI_URL))
        taken = taken_plugin.take_coverage()

        assert findings == 0
        assert taken == {
            "scanner": "sqli",
            "status": "failed",
            "points_total": 1,
            "points_truncated": 0,
            "requests_sent": 0,
            "requests_failed": 0,
            "points": [],
            "capped": False,
            "skip_reason": None,
            "error": BOOM_ENTRY,
        }

    def test_partial_failure_keeps_ran_status_and_fills_error(self):
        plugin = _sqli_plugin(_single_wave_chain(_BoomStage(), _HealthyStage(_make_finding())))

        findings = _drain(plugin, _flow(SQLI_URL))
        taken = plugin.take_coverage()

        # The healthy stage's finding survives ...
        assert findings == 1
        # ... and the failure is reported without flipping the status to failed.
        assert taken == {
            "scanner": "sqli",
            "status": "ran",
            "points_total": 1,
            "points_truncated": 0,
            "requests_sent": 0,
            "requests_failed": 0,
            "points": [],
            "capped": False,
            "skip_reason": None,
            "error": BOOM_ENTRY,
        }

    def test_clean_chain_stays_ran_without_error(self):
        """Negative control: nothing failed -> the report is untouched."""
        plugin = _sqli_plugin(_single_wave_chain(_HealthyStage(_make_finding())))

        findings = _drain(plugin, _flow(SQLI_URL))
        taken = plugin.take_coverage()

        assert findings == 1
        assert taken == {
            "scanner": "sqli",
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


class _RepeatingOobStage(DetectionStage):
    """Fail-closed stage: self-reports the same OOB note on every execution.

    The real OOB stages do exactly this, and the per-point scanner runs the
    chain once per injection point, so a scan of an N-parameter URL lands the
    same entry N times in ``stage_failures``.
    """

    order = 0
    min_depth = DetectionDepth.FAST

    async def execute(self, flow, injection_points):
        return StageResult(
            findings=[],
            confirmed_points=set(),
            errors=[OOB_ENTRY],
        )


class _LateBoomStage(_BoomStage):
    """``_BoomStage`` that runs after the repeating stage (deterministic order)."""

    order = 1


class TestSummarizeStageFailuresDedup:
    def test_repeated_entries_collapse_to_one_each_in_first_seen_order(self):
        assert summarize_stage_failures(["a", "b", "a", "c", "b"]) == "a; b; c"

    def test_distinct_entry_survives_in_full_next_to_a_repeated_one(self):
        long_entry = "_BoomStage: RuntimeError: " + "x" * 80
        assert summarize_stage_failures([long_entry, "short", long_entry]) == f"{long_entry}; short"

    def test_non_list_input_is_still_an_empty_string(self):
        assert summarize_stage_failures(MagicMock()) == ""


class TestSqliCoverageDedupesRepeatedStageFailures:
    """3-point URL, chain self-reports the same note at every point + one
    raising stage: ``error`` carries each text exactly once and the distinct
    entry is not truncated away by the repetition."""

    def test_repeated_note_and_distinct_failure_each_appear_once(self):
        plugin = _sqli_plugin(_single_wave_chain(_RepeatingOobStage(), _LateBoomStage()))

        findings = _drain(plugin, _flow(SQLI_URL_3_POINTS))
        taken = plugin.take_coverage()

        assert findings == 0
        assert taken == {
            "scanner": "sqli",
            "status": "ran",
            "points_total": 3,
            "points_truncated": 0,
            "requests_sent": 0,
            "requests_failed": 0,
            "points": [],
            "capped": False,
            "skip_reason": None,
            "error": f"{OOB_ENTRY}; _LateBoomStage: RuntimeError: boom",
        }


class TestLfiCoverageReflectsStageFailures:
    def test_all_stages_failed_reports_failed_with_error(self):
        plugin = _lfi_plugin(_single_wave_chain(_BoomStage()))

        findings = _drain(plugin, _flow(LFI_URL))
        taken = plugin.take_coverage()

        assert findings == 0
        assert taken == {
            "scanner": "lfi",
            "status": "failed",
            "points_total": 2,
            "points_truncated": 0,
            "requests_sent": 0,
            "requests_failed": 0,
            "points": [],
            "capped": False,
            "skip_reason": None,
            "error": BOOM_ENTRY,
        }

    def test_partial_failure_keeps_ran_status_and_fills_error(self):
        plugin = _lfi_plugin(_single_wave_chain(_BoomStage(), _HealthyStage(_make_finding())))

        findings = _drain(plugin, _flow(LFI_URL))
        taken = plugin.take_coverage()

        assert findings == 1
        assert taken == {
            "scanner": "lfi",
            "status": "ran",
            "points_total": 2,
            "points_truncated": 0,
            "requests_sent": 0,
            "requests_failed": 0,
            "points": [],
            "capped": False,
            "skip_reason": None,
            "error": BOOM_ENTRY,
        }
