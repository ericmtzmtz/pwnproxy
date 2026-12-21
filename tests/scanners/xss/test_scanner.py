from unittest.mock import MagicMock

import pytest

from pwnproxy.plugins.core.chain import BudgetChain, DetectionDepth
from pwnproxy.plugins.scanners.xss.payloads import HTML_BODY_PAYLOADS
from pwnproxy.plugins.scanners.xss.scanner import XSSScanner
from pwnproxy.shared.scan.replayer import RequestReplayer
from pwnproxy.shared.scan.stages.xss_stages import ContextAwareStage, ReflectedStage


@pytest.fixture
def scanner():
    replayer = MagicMock(spec=RequestReplayer)
    return XSSScanner(replayer, depth="fast", evasion="none")


@pytest.mark.asyncio
async def test_scanner_init(scanner):
    assert scanner._depth == "fast"
    assert scanner._evasion == "none"


@pytest.mark.asyncio
async def test_scanner_has_scan_point(scanner):
    assert hasattr(scanner, "_scan_point")


@pytest.mark.parametrize(
    ("depth", "expected_ms"),
    [("fast", 3000), ("standard", 15000), ("deep", 30000)],
)
def test_build_chain_uses_budget_chain_tiered_by_depth(depth, expected_ms):
    """The scanner's chain is a BudgetChain whose ceiling and budget follow the depth."""
    scanner = XSSScanner(MagicMock(spec=RequestReplayer), depth=depth, evasion="none")
    chain = scanner._build_chain()
    assert isinstance(chain, BudgetChain)
    assert chain._max_depth == DetectionDepth(depth)
    assert chain._budget_ms == expected_ms


@pytest.mark.parametrize(
    ("depth", "expected_len"),
    [
        ("fast", 2),
        # standard drops the 2 deep-tier html_body payloads (11 + 4 standard = 15)
        ("standard", len(HTML_BODY_PAYLOADS) - 2),
        ("deep", len(HTML_BODY_PAYLOADS)),
    ],
)
@pytest.mark.parametrize("stage_cls", [ReflectedStage, ContextAwareStage])
def test_build_chain_payload_filter_follows_depth(stage_cls, depth, expected_len):
    """Both context-driven stages receive a payload lookup filtered by the scanner depth."""
    scanner = XSSScanner(MagicMock(spec=RequestReplayer), depth=depth, evasion="none")
    stages = scanner._build_chain().stages
    matching = [s for s in stages if isinstance(s, stage_cls)]
    assert len(matching) == 1
    payloads = matching[0]._payloads_for_context("html_body")
    assert len(payloads) == expected_len


def test_build_chain_fast_payload_filter_returns_canonical_html_body_payloads():
    scanner = XSSScanner(MagicMock(spec=RequestReplayer), depth="fast", evasion="none")
    stages = scanner._build_chain().stages
    reflected = next(s for s in stages if isinstance(s, ReflectedStage))
    assert [p.value for p in reflected._payloads_for_context("html_body")] == [
        "<script>alert(1)</script>",
        "<img src=x onerror=alert(1)>",
    ]
