"""Hunt mode primitives (openspec/changes/glass-box-hunt-mode).

``depth="hunt"`` is the manual scan depth without a time ceiling:
``FlowBudget(None, ...)`` grants every point an unlimited slice,
``BudgetChain`` runs every wave (FAST -> STANDARD -> DEEP) with
``deadline=None`` even when the clock races, and a lone HTTP timeout inside a
stage (no wave deadline) does not starve the stage — the remaining payloads
are still tested.
"""

import math
import time
from unittest.mock import MagicMock

import pytest

from pwnproxy.plugins.core.budget import FlowBudget, PointBudget
from pwnproxy.plugins.core.chain import DetectionDepth, DetectionStage, StageResult, chain_from_depth
from pwnproxy.shared.models import Flow
from pwnproxy.shared.scan.params import InjectionPoint
from pwnproxy.shared.scan.stage import (
    AUTO_SCAN_DEPTHS,
    HUNT_DEPTH,
    MANUAL_SCAN_DEPTHS,
)
from pwnproxy.shared.scan.stage import (
    DetectionStage as SharedDetectionStage,
)


@pytest.fixture
def flow():
    return Flow(id="test", method="GET", url="http://test.com", request_headers={})


@pytest.fixture
def points():
    p = MagicMock(spec=InjectionPoint)
    p.key = ("GET", "test.com/", "q", "query")
    return [p]


class TestDepthConstants:
    def test_hunt_is_not_a_detection_depth_member(self):
        # The enum keeps its three wave/tier values; hunt lives beside it.
        assert [d.value for d in DetectionDepth] == ["fast", "standard", "deep"]
        assert HUNT_DEPTH == "hunt"

    def test_auto_and_manual_depth_tuples(self):
        assert AUTO_SCAN_DEPTHS == ("fast", "standard", "deep")
        assert MANUAL_SCAN_DEPTHS == ("fast", "standard", "deep", "hunt")


class TestHuntFlowBudget:
    def test_unlimited_shape(self):
        budget = FlowBudget(None, 2)
        assert budget.tier_ms is None
        assert budget.flow_cap_ms is None
        assert budget.flow_deadline is None
        assert budget.remaining_ms == math.inf

    def test_every_point_gets_an_unlimited_slice_and_points_left_still_guards(self):
        budget = FlowBudget(None, 2)
        assert budget.next_point_budget() == PointBudget(
            budget_ms=math.inf, deadline=None, truncated=False, fits=True
        )
        assert budget.next_point_budget().fits is True
        with pytest.raises(RuntimeError):
            budget.next_point_budget()

    def test_clock_racing_past_any_tier_never_truncates(self):
        ticks = {"t": 0.0}

        def clock():
            ticks["t"] += 100.0  # every read jumps 100 s: far past any cap
            return ticks["t"]

        budget = FlowBudget(None, 3, clock=clock)
        for _ in range(3):
            slice_ = budget.next_point_budget()
            assert (slice_.fits, slice_.truncated, slice_.deadline) == (True, False, None)
        assert budget.truncated is False

    def test_zero_and_negative_tier_still_raise(self):
        with pytest.raises(ValueError):
            FlowBudget(0, 1)
        with pytest.raises(ValueError):
            FlowBudget(-3000, 1)


def _stage(depth: DetectionDepth, order: int) -> MagicMock:
    stage = MagicMock(spec=DetectionStage)
    stage.order = order
    stage.min_depth = depth
    stage.execute.return_value = StageResult(findings=[], confirmed_points=set())
    return stage


class TestHuntChain:
    def test_chain_from_depth_hunt_has_no_budget(self):
        chain = chain_from_depth([_stage(DetectionDepth.FAST, 0)], depth="hunt")
        assert chain._budget_ms is None
        assert chain.depth == DetectionDepth.FAST
        assert chain._max_depth == DetectionDepth.DEEP

    @pytest.mark.asyncio
    async def test_hunt_runs_all_waves_even_when_the_clock_advances_90s(self, monkeypatch, flow, points):
        stages = [_stage(d, i) for i, d in enumerate(
            (DetectionDepth.FAST, DetectionDepth.STANDARD, DetectionDepth.DEEP)
        )]
        chain = chain_from_depth(stages, depth="hunt")

        ticks = {"t": 0.0}

        def racing_clock():
            ticks["t"] += 100.0  # every monotonic read jumps 100 s
            return ticks["t"]

        monkeypatch.setattr(time, "monotonic", racing_clock)
        async for _finding in chain.run(flow, points):
            pass

        # All three waves executed, nothing truncated, every stage told the
        # chain runs with no ceiling (deadline=None).
        for stage in stages:
            stage.execute.assert_called_once()
            assert stage.set_deadline.call_args[0][0] is None
        assert chain.truncated is False
        assert chain.truncated_points == set()

    @pytest.mark.asyncio
    async def test_same_clock_kills_a_budgeted_chain(self, monkeypatch, flow, points):
        # Contrast: the racing clock above must actually exhaust a normal
        # chain — otherwise the hunt test proves nothing.
        stages = [_stage(d, i) for i, d in enumerate(
            (DetectionDepth.FAST, DetectionDepth.STANDARD, DetectionDepth.DEEP)
        )]
        chain = chain_from_depth(stages, depth="deep")

        ticks = {"t": 0.0}

        def racing_clock():
            ticks["t"] += 100.0
            return ticks["t"]

        monkeypatch.setattr(time, "monotonic", racing_clock)
        async for _finding in chain.run(flow, points):
            pass

        for stage in stages:
            stage.execute.assert_not_called()


class _HangingReplayer:
    """Every request times out on its own (no wave deadline involved)."""

    async def replay(self, point, payload, timeout=5.0, evasion_level="none"):
        raise TimeoutError

    async def send_clean(self, point, timeout=10.0):
        raise TimeoutError


class _BudgetStage(SharedDetectionStage):
    def __init__(self, replayer):
        self._replayer = replayer

    async def execute(self, flow, injection_points):
        return StageResult()


def _point() -> InjectionPoint:
    return InjectionPoint(
        name="q", value="1", location="query", flow_id="f1", method="GET",
        url="http://t.com/page?q=1", host="t.com", path="/page",
        original_headers={}, original_body=None,
    )


class TestStageTimeoutWithoutDeadline:
    @pytest.mark.asyncio
    async def test_replay_timeout_does_not_starve_without_wave_deadline(self):
        stage = _BudgetStage(_HangingReplayer())
        # No set_deadline call: hunt mode leaves _remaining() at None.
        result = await stage._replay_budgeted(_point(), "x", default=0.01)
        assert result is None
        assert stage._is_starved() is False

    @pytest.mark.asyncio
    async def test_send_clean_timeout_does_not_starve_without_wave_deadline(self):
        stage = _BudgetStage(_HangingReplayer())
        result = await stage._send_clean_budgeted(_point(), default=0.01)
        assert result is None
        assert stage._is_starved() is False

    @pytest.mark.asyncio
    async def test_timeout_with_a_wave_deadline_still_starves(self):
        stage = _BudgetStage(_HangingReplayer())
        stage.set_deadline(time.monotonic() + 60.0)  # rem is not None
        result = await stage._replay_budgeted(_point(), "x", default=0.01)
        assert result is None
        assert stage._is_starved() is True