"""Flow-envelope tests for the four point-oriented scanners.

xss, ssrf, sqli and command-injection test one injection point at a time.
``scan_flow`` now wraps the whole flow in a single ``FlowBudget`` envelope
(``flow_cap_ms = tier_ms * mult``, default 3 -> 9000 ms at fast depth) and
slices it fairly across the points (``min_slice_ms = 400``).

Covers:

- ``scan_flow`` slices the flow cap across the points: an N-parameter URL does
  not multiply the per-point budget by N;
- points that do not fit (remaining < 400 ms) are NOT sent and are recorded as
  truncated; points cut below ``tier_ms`` are recorded too (never dropped
  silently);
- the envelope deadline reaches ``chain.run(..., deadline=...)``;
- chain-level truncation (P1 ``truncated`` / ``truncated_points``) is
  accumulated into the flow state without overwriting the envelope's marks;
- a single point keeps the pre-envelope behavior (full tier, ~3000 ms deadline);
- the real plugin chains driven by a fake replayer that charges the budget
  clock stop replaying after the first point once the flow cap is blown, and
  scan every point when time allows.
"""

import time
from unittest.mock import MagicMock

import httpx
import pytest

import pwnproxy.plugins.core.budget as budget_module
from pwnproxy.plugins.core.base import Finding
from pwnproxy.plugins.core.chain import (
    BudgetChain,
    DetectionDepth,
    DetectionStage,
    StageResult,
)
from pwnproxy.plugins.core.loader import PluginLoader
from pwnproxy.plugins.scanners.command_injection.plugin import (
    CommandInjectionScannerPlugin,
)
from pwnproxy.plugins.scanners.command_injection.scanner import CommandInjectionScanner
from pwnproxy.plugins.scanners.sqli.plugin import SQLiScannerPlugin
from pwnproxy.plugins.scanners.sqli.scanner import SQLiScanner
from pwnproxy.plugins.scanners.ssrf.plugin import SSRFScannerPlugin
from pwnproxy.plugins.scanners.ssrf.scanner import SSRFScanner
from pwnproxy.plugins.scanners.xss.plugin import XSSScannerPlugin
from pwnproxy.plugins.scanners.xss.scanner import XSSScanner
from pwnproxy.shared.models import Flow
from pwnproxy.shared.scan.params import InjectionPoint, extract
from pwnproxy.shared.scan.replayer import RequestReplayer

SCANNERS = ["xss", "ssrf", "sqli", "command_injection"]
FAST_TIER_MS = 3000
FAST_FLOW_CAP_MS = 9000

_BENIGN_HTML = httpx.Response(
    200,
    text="<html><body><p>nothing here</p></body></html>",
    headers={"content-type": "text/html; charset=utf-8"},
)


class FakeClock:
    """Deterministic monotonic clock in seconds (injected into FlowBudget)."""

    def __init__(self, start: float = 100.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance_ms(self, ms: float) -> None:
        self.now += ms / 1000.0


def _flow(url: str) -> Flow:
    return Flow(
        id="f1",
        method="GET",
        url=url,
        request_headers={"Host": "t.com"},
        request_body=None,
    )


def _point(name: str) -> InjectionPoint:
    return InjectionPoint(
        name=name,
        value="1",
        location="query",
        flow_id="f1",
        method="GET",
        url=f"http://t.com/page?{name}=1",
        host="t.com",
        path="/page",
        original_headers={"Host": "t.com"},
        original_body=None,
    )


def _points(n: int) -> list[InjectionPoint]:
    return [_point(f"p{i}") for i in range(n)]


def _make_scanner(name: str, replayer=None, depth: str = "fast"):
    replayer = replayer or MagicMock(spec=RequestReplayer)
    if name == "xss":
        return XSSScanner(replayer, depth=depth, evasion="none")
    if name == "ssrf":
        return SSRFScanner(
            replayer, depth=depth, evasion="none",
            callback_host="127.0.0.1", callback_port=18001,
        )
    if name == "sqli":
        return SQLiScanner(MagicMock(), depth=depth)
    if name == "command_injection":
        return CommandInjectionScanner(replayer, depth=depth, evasion="none")
    raise AssertionError(f"unknown scanner {name}")


def _record_scan_point(scanner, clock, consume: bool):
    """Replace ``_scan_point``: record (name, deadline), optionally consuming the slice."""
    calls: list[tuple[str, float | None]] = []

    async def fake_scan_point(point, *args, deadline=None, **kwargs):
        calls.append((point.name, deadline))
        if consume and deadline is not None:
            clock.now = deadline
        if False:  # pragma: no cover - makes this an async generator
            yield None

    scanner._scan_point = fake_scan_point
    return calls


class _RecordingChain:
    """Chain stub recording the deadlines of every ``run`` (no stages).

    When ``clock`` is given, each run consumes its whole slice (the clock
    moves to the deadline it received), which is how a point that uses all
    its budget behaves.
    """

    def __init__(self, *, truncated=False, truncated_points=None, clock=None):
        self.deadlines: list[float | None] = []
        self.truncated = truncated
        self.truncated_points = set(truncated_points or ())
        self._clock = clock

    async def run(self, flow, points, deadline=None):
        self.deadlines.append(deadline)
        if self._clock is not None and deadline is not None:
            self._clock.now = deadline
        if False:  # pragma: no cover - makes this an async generator
            yield None


class _TruncatingStage(DetectionStage):
    """Real stage that reports a budget cut without doing any I/O."""

    min_depth = DetectionDepth.FAST

    def __init__(self, truncated_points):
        self._truncated_points = set(truncated_points)

    async def execute(self, flow, injection_points):
        return StageResult(
            findings=[],
            confirmed_points=set(),
            truncated=True,
            truncated_points=set(self._truncated_points),
        )


def _truncating_chain(truncated_points) -> BudgetChain:
    return BudgetChain(
        [_TruncatingStage(truncated_points)],
        depth=DetectionDepth.FAST,
        max_depth=DetectionDepth.FAST,
        budget_ms=FAST_TIER_MS,
    )


class _FakeReplayer:
    """Instant replayer that charges the budget clock on every request.

    ``response`` is returned by ``replay`` and ``send_clean``; ``None`` looks
    like a failed request (what the SSRF stages expect). Charging the fake
    clock models the real time a slow target would spend, so the envelope sees
    the point consuming its slice.
    """

    def __init__(self, clock: FakeClock, advance_ms: float, response=None) -> None:
        self.clock = clock
        self.advance_ms = advance_ms
        self.response = response
        self.replay_calls: list[tuple[str, str]] = []
        self.clean_calls: list[str] = []

    def _charge(self) -> None:
        self.clock.advance_ms(self.advance_ms)

    async def replay(self, point, payload, timeout=5.0, evasion_level="none"):
        self._charge()
        self.replay_calls.append((point.name, payload))
        return self.response

    async def send_clean(self, point, timeout=10.0):
        self._charge()
        self.clean_calls.append(point.name)
        return self.response

    def build_payload_request(self, point, payload, evasion_level="none"):
        return httpx.Request("GET", point.url)


async def _load_plugin_scanner(plugin_cls, depth: str = "fast"):
    """Load a real scanner plugin with the given depth and return its scanner."""
    loader = PluginLoader()
    plugin = plugin_cls()
    await loader.load_builtin(plugin, config={"depth": depth, "evasion_level": "none"})
    return loader, plugin, plugin._scanner


def _use_fake_replayer(scanner, fake_replayer) -> None:
    """Point the scanner (and any prebuilt chain stages) at the fake replayer."""
    scanner._replayer = fake_replayer
    chain = getattr(scanner, "_chain", None)
    if chain is not None:
        for stage in chain.stages:
            stage._replayer = fake_replayer


@pytest.mark.parametrize("scanner_name", SCANNERS)
class TestScanFlowEnvelope:
    @pytest.mark.asyncio
    async def test_single_point_gets_the_full_tier_without_truncation(
        self, scanner_name, monkeypatch
    ):
        clock = FakeClock(100.0)
        monkeypatch.setattr(budget_module, "_monotonic", clock)
        scanner = _make_scanner(scanner_name)
        calls = _record_scan_point(scanner, clock, consume=True)

        findings = [f async for f in scanner.scan_flow(_flow("http://t.com/page?a=1"), _points(1))]

        assert findings == []
        assert calls == [("p0", 103.0)]
        assert scanner._last_truncated is False
        assert scanner._last_truncated_points == set()
        assert scanner._last_flow_budget.flow_cap_ms == FAST_FLOW_CAP_MS

    @pytest.mark.asyncio
    async def test_ten_points_spend_exactly_the_9000_ms_flow_cap(self, scanner_name, monkeypatch):
        clock = FakeClock(100.0)
        monkeypatch.setattr(budget_module, "_monotonic", clock)
        scanner = _make_scanner(scanner_name)
        calls = _record_scan_point(scanner, clock, consume=True)
        points = _points(10)

        async for _ in scanner.scan_flow(_flow("http://t.com/page?a=1"), points):
            pass

        deadlines = [deadline for _, deadline in calls]
        budgets_ms = [deadlines[0] - 100.0] + [
            later - earlier for earlier, later in zip(deadlines, deadlines[1:], strict=False)
        ]
        assert [name for name, _ in calls] == [f"p{i}" for i in range(10)]
        assert [round(b * 1000.0, 3) for b in budgets_ms] == [3000.0, 2800.0] + [400.0] * 8
        assert sum(round(b * 1000.0, 3) for b in budgets_ms) == FAST_FLOW_CAP_MS
        assert deadlines[-1] == pytest.approx(109.0)
        # Point 0 had the full tier; the cap cut points 1..9 short.
        assert scanner._last_truncated is True
        assert scanner._last_truncated_points == {p.key for p in points[1:]}

    @pytest.mark.asyncio
    async def test_thirty_points_are_capped_at_22_slices_and_the_rest_are_marked(
        self, scanner_name, monkeypatch
    ):
        clock = FakeClock(100.0)
        monkeypatch.setattr(budget_module, "_monotonic", clock)
        scanner = _make_scanner(scanner_name)
        calls = _record_scan_point(scanner, clock, consume=True)
        points = _points(30)

        async for _ in scanner.scan_flow(_flow("http://t.com/page?a=1"), points):
            pass

        # 22 slices of 400 ms = 8800 ms spent; 200 ms left < 400 ms min_slice,
        # so the last 8 points are not sent. Without the envelope this would
        # have been 30 x 3000 ms.
        assert [name for name, _ in calls] == [f"p{i}" for i in range(22)]
        assert calls[-1][1] == pytest.approx(100.0 + 8.8, abs=1e-6)
        assert scanner._last_truncated is True
        assert scanner._last_truncated_points == {p.key for p in points}

    @pytest.mark.asyncio
    async def test_real_clock_two_points_keep_the_full_tier_per_point(self, scanner_name):
        scanner = _make_scanner(scanner_name)
        calls = _record_scan_point(scanner, FakeClock(0.0), consume=False)
        points = _points(2)

        before = time.monotonic()
        async for _ in scanner.scan_flow(_flow("http://t.com/page?a=1"), points):
            pass
        after = time.monotonic()

        assert [name for name, _ in calls] == ["p0", "p1"]
        assert all(
            deadline is not None and before + 3.0 <= deadline <= after + 3.0
            for _, deadline in calls
        )
        assert scanner._last_truncated is False
        assert scanner._last_truncated_points == set()

    @pytest.mark.asyncio
    async def test_scan_point_forwards_the_slice_deadline_to_chain_run(
        self, scanner_name, monkeypatch
    ):
        clock = FakeClock(100.0)
        monkeypatch.setattr(budget_module, "_monotonic", clock)
        scanner = _make_scanner(scanner_name)
        chain = _RecordingChain()
        if scanner_name in ("xss", "ssrf"):
            monkeypatch.setattr(scanner, "_build_chain", lambda: chain)
        else:
            scanner._chain = chain

        async for _ in scanner.scan_flow(_flow("http://t.com/page?a=1"), _points(2)):
            pass
        async for _ in scanner._scan_point(_point("p0")):
            pass

        assert chain.deadlines[:2] == pytest.approx([103.0, 103.0])
        assert chain.deadlines[2] is None  # no deadline -> chain keeps its own budget

    @pytest.mark.asyncio
    async def test_chain_truncation_is_accumulated_not_overwritten(
        self, scanner_name, monkeypatch
    ):
        clock = FakeClock(100.0)
        monkeypatch.setattr(budget_module, "_monotonic", clock)
        scanner = _make_scanner(scanner_name)
        points = _points(10)
        # Each chain run consumes its grant; p0 spends the full tier (9000 ms
        # cap), so the envelope cuts p1..p9. The chain also reports p0's key.
        chain = _RecordingChain(
            truncated=True,
            truncated_points={points[0].key},
            clock=clock,
        )
        if scanner_name in ("xss", "ssrf"):
            monkeypatch.setattr(scanner, "_build_chain", lambda: chain)
        else:
            scanner._chain = chain

        async for _ in scanner.scan_flow(_flow("http://t.com/page?a=1"), points):
            pass

        # p0 was cut by the chain (not by the envelope); p1..p9 were cut by the
        # envelope. Both sources must end up in the flow state.
        assert len(chain.deadlines) == 10
        assert scanner._last_truncated is True
        assert scanner._last_truncated_points == {p.key for p in points}

    @pytest.mark.asyncio
    async def test_chain_truncation_marks_flow_even_when_envelope_is_intact(
        self, scanner_name, monkeypatch
    ):
        scanner = _make_scanner(scanner_name)
        points = _points(1)
        chain = _truncating_chain({points[0].key})
        if scanner_name in ("xss", "ssrf"):
            monkeypatch.setattr(scanner, "_build_chain", lambda: chain)
        else:
            scanner._chain = chain

        async for _ in scanner.scan_flow(_flow("http://t.com/page?a=1"), points):
            pass

        assert scanner._last_flow_budget.truncated is False
        assert scanner._last_truncated is True
        assert scanner._last_truncated_points == {points[0].key}

    @pytest.mark.asyncio
    async def test_thirty_points_chain_runs_only_for_the_points_that_fit(
        self, scanner_name, monkeypatch
    ):
        clock = FakeClock(100.0)
        monkeypatch.setattr(budget_module, "_monotonic", clock)
        scanner = _make_scanner(scanner_name)
        points = _points(30)
        # Envelope cuts points 1..29; the chain advances the clock as each point
        # spends its slice (22 runs of 400 ms) and reports a chain cut too.
        chain = _RecordingChain(
            truncated=True,
            truncated_points={points[0].key},
            clock=clock,
        )
        if scanner_name in ("xss", "ssrf"):
            monkeypatch.setattr(scanner, "_build_chain", lambda: chain)
        else:
            scanner._chain = chain

        async for _ in scanner.scan_flow(_flow("http://t.com/page?a=1"), points):
            pass

        assert len(chain.deadlines) == 22
        assert all(deadline is not None for deadline in chain.deadlines)
        assert scanner._last_truncated is True
        assert scanner._last_truncated_points == {p.key for p in points}


class _ScanFlowStub:
    """Scanner stub: records the scan_flow call and yields one sentinel finding."""

    def __init__(self) -> None:
        self.flows: list[Flow] = []
        self.point_names: list[list[str]] = []
        self.findings = [
            Finding(
                scanner="stub",
                url="http://t.com/page",
                method="GET",
                param_name="a",
                param_location="query",
                technique="stub",
                severity="low",
                confidence="tentative",
                payload="",
                evidence="",
            )
        ]

    async def scan_flow(self, flow, points):
        self.flows.append(flow)
        self.point_names.append([p.name for p in points])
        for finding in self.findings:
            yield finding


class TestPluginOnFlowDelegatesToScanFlow:
    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("plugin_cls", "url", "expected_names"),
        [
            (XSSScannerPlugin, "http://t.com/page?a=1&a=2&b=3", ["a", "b"]),
            (SQLiScannerPlugin, "http://t.com/page?a=1&a=2&b=3", ["a", "b"]),
            (CommandInjectionScannerPlugin, "http://t.com/page?a=1&a=2&b=3", ["a", "b"]),
            (
                SSRFScannerPlugin,
                "http://t.com/page?url=http://x&url=http://y&id=1&next=/z",
                ["url", "next"],
            ),
        ],
    )
    async def test_on_flow_keeps_its_filter_and_dedup_then_calls_scan_flow_once(
        self, plugin_cls, url, expected_names
    ):
        plugin = plugin_cls()
        stub = _ScanFlowStub()
        plugin._scanner = stub
        flow = _flow(url)

        findings = [f async for f in plugin.on_flow(flow)]

        assert stub.flows == [flow]
        assert stub.point_names == [expected_names]
        assert findings == stub.findings
        assert stub.findings[0].technique == "stub"


class TestRealChainsWithFakeReplayer:
    """Real plugin chains; the fake replayer charges the fake budget clock."""

    @pytest.mark.asyncio
    async def test_xss_three_points_within_cap_are_all_scanned(self, monkeypatch):
        clock = FakeClock(time.monotonic())
        monkeypatch.setattr(budget_module, "_monotonic", clock)
        replayer = _FakeReplayer(clock, advance_ms=100, response=_BENIGN_HTML)
        loader, plugin, scanner = await _load_plugin_scanner(XSSScannerPlugin)
        try:
            _use_fake_replayer(scanner, replayer)
            findings = [f async for f in plugin.on_flow(_flow("http://t.com/page?a=1&b=2&c=3"))]

            assert findings == []
            # ReflectedStage probe + DomStage probe per point.
            assert [name for name, _ in replayer.replay_calls] == ["a", "a", "b", "b", "c", "c"]
            assert scanner._last_truncated is False
            assert scanner._last_truncated_points == set()
        finally:
            await loader.unload(plugin.metadata.name)

    @pytest.mark.asyncio
    async def test_xss_cap_blown_by_first_point_skips_and_marks_the_rest(self, monkeypatch):
        clock = FakeClock(time.monotonic())
        monkeypatch.setattr(budget_module, "_monotonic", clock)
        replayer = _FakeReplayer(clock, advance_ms=5000, response=_BENIGN_HTML)
        loader, plugin, scanner = await _load_plugin_scanner(XSSScannerPlugin)
        try:
            _use_fake_replayer(scanner, replayer)
            flow = _flow("http://t.com/page?a=1&b=2&c=3")
            points = extract(flow)
            findings = [f async for f in plugin.on_flow(flow)]

            assert findings == []
            assert [name for name, _ in replayer.replay_calls] == ["a", "a"]
            assert scanner._last_truncated is True
            assert scanner._last_truncated_points == {p.key for p in points if p.name != "a"}
        finally:
            await loader.unload(plugin.metadata.name)

    @pytest.mark.asyncio
    async def test_ssrf_three_points_within_cap_are_all_scanned(self, monkeypatch):
        clock = FakeClock(time.monotonic())
        monkeypatch.setattr(budget_module, "_monotonic", clock)
        replayer = _FakeReplayer(clock, advance_ms=100, response=None)
        loader, plugin, scanner = await _load_plugin_scanner(SSRFScannerPlugin)
        try:
            _use_fake_replayer(scanner, replayer)
            url = "http://t.com/page?url=http://a&image=http://b&target=http://c"
            findings = [f async for f in plugin.on_flow(_flow(url))]

            assert findings == []
            assert {name for name, _ in replayer.replay_calls} == {"url", "image", "target"}
            assert scanner._last_truncated is False
            assert scanner._last_truncated_points == set()
        finally:
            await loader.unload(plugin.metadata.name)

    @pytest.mark.asyncio
    async def test_ssrf_cap_blown_by_first_point_skips_and_marks_the_rest(self, monkeypatch):
        clock = FakeClock(time.monotonic())
        monkeypatch.setattr(budget_module, "_monotonic", clock)
        # A single SSRF probe replay spends the whole 9000 ms flow cap when the
        # OOB callback server is not running (SsrfSimpleStage fails closed, so
        # RedirectStage is the only replayer).
        replayer = _FakeReplayer(clock, advance_ms=9000, response=None)
        loader, plugin, scanner = await _load_plugin_scanner(SSRFScannerPlugin)
        try:
            _use_fake_replayer(scanner, replayer)
            flow = _flow("http://t.com/page?url=http://a&image=http://b&target=http://c")
            points = extract(flow)
            findings = [f async for f in plugin.on_flow(flow)]

            assert findings == []
            # The replay count per point depends on whether the global OOB
            # callback server is running (SsrfSimpleStage fails closed when it
            # is not); every replay must belong to the first point.
            assert replayer.replay_calls
            assert {name for name, _ in replayer.replay_calls} == {"url"}
            assert scanner._last_truncated is True
            assert scanner._last_truncated_points == {p.key for p in points if p.name != "url"}
        finally:
            await loader.unload(plugin.metadata.name)

    @pytest.mark.asyncio
    async def test_sqli_three_points_within_cap_are_all_scanned(self, monkeypatch):
        clock = FakeClock(time.monotonic())
        monkeypatch.setattr(budget_module, "_monotonic", clock)
        replayer = _FakeReplayer(clock, advance_ms=1, response=_BENIGN_HTML)
        loader, plugin, scanner = await _load_plugin_scanner(SQLiScannerPlugin)
        try:
            _use_fake_replayer(scanner, replayer)
            findings = [f async for f in plugin.on_flow(_flow("http://t.com/page?a=1&b=2&c=3"))]

            assert findings == []
            assert replayer.clean_calls == ["a", "b", "c"]
            assert {name for name, _ in replayer.replay_calls} == {"a", "b", "c"}
            assert scanner._last_truncated is False
            assert scanner._last_truncated_points == set()
        finally:
            await loader.unload(plugin.metadata.name)

    @pytest.mark.asyncio
    async def test_sqli_cap_blown_by_first_point_skips_and_marks_the_rest(self, monkeypatch):
        clock = FakeClock(time.monotonic())
        monkeypatch.setattr(budget_module, "_monotonic", clock)
        replayer = _FakeReplayer(clock, advance_ms=5000, response=_BENIGN_HTML)
        loader, plugin, scanner = await _load_plugin_scanner(SQLiScannerPlugin)
        try:
            _use_fake_replayer(scanner, replayer)
            flow = _flow("http://t.com/page?a=1&b=2&c=3")
            points = extract(flow)
            findings = [f async for f in plugin.on_flow(flow)]

            assert findings == []
            assert replayer.clean_calls == ["a"]
            assert {name for name, _ in replayer.replay_calls} == {"a"}
            assert scanner._last_truncated is True
            assert scanner._last_truncated_points == {p.key for p in points if p.name != "a"}
        finally:
            await loader.unload(plugin.metadata.name)

    @pytest.mark.asyncio
    async def test_command_injection_three_points_within_cap_are_all_scanned(self, monkeypatch):
        clock = FakeClock(time.monotonic())
        monkeypatch.setattr(budget_module, "_monotonic", clock)
        replayer = _FakeReplayer(clock, advance_ms=1, response=_BENIGN_HTML)
        loader, plugin, scanner = await _load_plugin_scanner(CommandInjectionScannerPlugin)
        try:
            _use_fake_replayer(scanner, replayer)
            findings = [f async for f in plugin.on_flow(_flow("http://t.com/page?a=1&b=2&c=3"))]

            assert findings == []
            assert replayer.clean_calls == ["a", "b", "c"]
            assert {name for name, _ in replayer.replay_calls} == {"a", "b", "c"}
            assert scanner._last_truncated is False
            assert scanner._last_truncated_points == set()
        finally:
            await loader.unload(plugin.metadata.name)

    @pytest.mark.asyncio
    async def test_command_injection_cap_blown_by_first_point_skips_and_marks_the_rest(
        self, monkeypatch
    ):
        clock = FakeClock(time.monotonic())
        monkeypatch.setattr(budget_module, "_monotonic", clock)
        replayer = _FakeReplayer(clock, advance_ms=5000, response=_BENIGN_HTML)
        loader, plugin, scanner = await _load_plugin_scanner(CommandInjectionScannerPlugin)
        try:
            _use_fake_replayer(scanner, replayer)
            flow = _flow("http://t.com/page?a=1&b=2&c=3")
            points = extract(flow)
            findings = [f async for f in plugin.on_flow(flow)]

            assert findings == []
            assert replayer.clean_calls == ["a"]
            assert {name for name, _ in replayer.replay_calls} == {"a"}
            assert scanner._last_truncated is True
            assert scanner._last_truncated_points == {p.key for p in points if p.name != "a"}
        finally:
            await loader.unload(plugin.metadata.name)
