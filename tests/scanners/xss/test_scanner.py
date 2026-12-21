import html
from unittest.mock import MagicMock

import httpx
import pytest

from pwnproxy.plugins.core.chain import BudgetChain, DetectionDepth
from pwnproxy.plugins.scanners.xss.payloads import HTML_BODY_PAYLOADS, get_payloads_for_context
from pwnproxy.plugins.scanners.xss.scanner import XSSScanner
from pwnproxy.shared.models import Flow
from pwnproxy.shared.scan.params import InjectionPoint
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
def test_build_chain_reflected_stage_payload_lookup_takes_wave_tier(depth, expected_len):
    """ReflectedStage uses the two-argument context->payloads lookup itself;
    the tier comes from the wave (``set_deadline(tier=...)``), not the scanner."""
    scanner = XSSScanner(MagicMock(spec=RequestReplayer), depth=depth, evasion="none")
    stages = scanner._build_chain().stages
    matching = [s for s in stages if isinstance(s, ReflectedStage)]
    assert len(matching) == 1
    stage = matching[0]
    assert stage._payloads_for_context is get_payloads_for_context
    stage.set_deadline(None, tier=DetectionDepth(depth))
    assert len(stage._payloads_for_context("html_body", stage._tier)) == expected_len


def test_build_chain_fast_wave_uses_canonical_html_body_payloads_and_drops_context_aware():
    scanner = XSSScanner(MagicMock(spec=RequestReplayer), depth="fast", evasion="none")
    stages = scanner._build_chain().stages
    reflected = next(s for s in stages if isinstance(s, ReflectedStage))
    assert reflected.tiered is True
    assert reflected._payloads_for_context is get_payloads_for_context
    reflected.set_deadline(None, tier=DetectionDepth.FAST)
    assert [p.value for p in reflected._payloads_for_context("html_body", reflected._tier)] == [
        "<script>alert(1)</script>",
        "<img src=x onerror=alert(1)>",
    ]
    assert not any(isinstance(s, ContextAwareStage) for s in stages)


class _EscapedEchoReplayer:
    """Reflects every payload HTML-escaped (never exploitable) and records sends.

    The escaping leaves plain-ASCII values (like the canary) untouched, so the
    probe is still recognised as reflected in ``html_body``.
    """

    def __init__(self) -> None:
        self.calls: list[tuple[str, DetectionDepth | None]] = []
        self.stage: ReflectedStage | None = None

    async def replay(self, point, payload, timeout=5.0, evasion_level="none"):
        tier = getattr(self.stage, "_tier", None)
        self.calls.append((payload, tier))
        escaped = html.escape(payload, quote=True)
        return httpx.Response(
            200,
            text=f"<html><body><p>{escaped}</p></body></html>",
            headers={"content-type": "text/html; charset=utf-8"},
        )

    def build_payload_request(self, point, payload, evasion_level="none"):
        return httpx.Request("GET", point.url)


@pytest.mark.asyncio
async def test_standard_depth_sends_html_body_payloads_across_fast_and_standard_waves():
    """depth=standard: FAST wave sends the 2 fast html_body payloads, STANDARD
    wave sends the remaining 13 standard ones. A point that is reflected but
    never exploitable does not confirm, so the tiered ReflectedStage re-runs
    with the next wave's tier and skips the payloads already tried."""
    replayer = _EscapedEchoReplayer()
    scanner = XSSScanner(replayer, depth="standard", evasion="none")
    chain = scanner._build_chain()
    reflected = next(s for s in chain.stages if isinstance(s, ReflectedStage))
    replayer.stage = reflected

    flow = Flow(id="f1", method="GET", url="http://t.com/page?q=1", request_headers={})
    point = InjectionPoint(
        name="q",
        value="1",
        location="query",
        flow_id="f1",
        method="GET",
        url="http://t.com/page?q=1",
        host="t.com",
        path="/page",
        original_headers={},
        original_body=None,
    )

    findings = [finding async for finding in chain.run(flow, [point])]

    fast_expected = {p.value for p in get_payloads_for_context("html_body", "fast")}
    standard_expected = {p.value for p in get_payloads_for_context("html_body", "standard")}
    standard_only_expected = standard_expected - fast_expected

    payload_calls = [(payload, tier) for payload, tier in replayer.calls if not payload.startswith("pwnxss-")]
    fast_sent = {payload for payload, tier in payload_calls if tier == DetectionDepth.FAST}
    standard_sent = {payload for payload, tier in payload_calls if tier == DetectionDepth.STANDARD}

    assert len(standard_expected) == 15
    assert fast_sent == fast_expected
    assert standard_sent == standard_only_expected
    assert fast_sent | standard_sent == standard_expected
    assert len(payload_calls) == len(standard_expected) == len({p for p, _ in payload_calls})
    assert [f.technique for f in findings] == ["unescaped-reflection"]
