"""Unit tests for the per-flow budget envelope (``FlowBudget``).

Pins the slicing formula agreed for the point-oriented scanners::

    remaining = flow_deadline - now                     # ms
    if remaining < min_slice_ms: point does not fit (truncated, not sent)
    reserve = min_slice_ms * (points_left - 1)          # points_left includes this point
    point_budget = min(tier_ms, max(min_slice_ms, remaining - reserve))

and that the flow cap (``tier_ms * mult``) is a hard ceiling: when every point
consumes its whole slice, the sum of the granted budgets never exceeds it.
The tests inject a deterministic monotonic clock so no timing depends on the
machine; one test pins the default clock to ``time.monotonic``.
"""

import time

import pytest

import pwnproxy.plugins.core.budget as budget_module
from pwnproxy.plugins.core.budget import (
    DEFAULT_FLOW_CAP_MULT,
    DEFAULT_MIN_SLICE_MS,
    FlowBudget,
    PointBudget,
)


class FakeClock:
    """Deterministic monotonic clock in seconds."""

    def __init__(self, start: float = 100.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance_ms(self, ms: float) -> None:
        self.now += ms / 1000.0


def _exhaust(budget: FlowBudget, clock: FakeClock, n: int) -> list[PointBudget]:
    """Request n slices, each point consuming its whole granted budget."""
    slices: list[PointBudget] = []
    for _ in range(n):
        slice_ = budget.next_point_budget()
        slices.append(slice_)
        if slice_.fits:
            clock.advance_ms(slice_.budget_ms)
    return slices


class TestFlowBudgetDefaults:
    def test_defaults_are_mult_three_and_min_slice_400(self):
        assert (DEFAULT_FLOW_CAP_MULT, DEFAULT_MIN_SLICE_MS) == (3, 400)
        budget = FlowBudget(3000, 3, clock=FakeClock())
        assert (budget.mult, budget.min_slice_ms) == (3.0, 400.0)

    @pytest.mark.parametrize(
        ("tier_ms", "expected_cap_ms"),
        [(3000, 9000), (15000, 45000), (30000, 90000)],
    )
    def test_flow_cap_is_tier_times_mult_for_each_depth(self, tier_ms, expected_cap_ms):
        budget = FlowBudget(tier_ms, 3, clock=FakeClock())
        assert (budget.flow_cap_ms, budget.flow_deadline) == (
            expected_cap_ms,
            100.0 + expected_cap_ms / 1000.0,
        )

    def test_single_point_gets_the_full_tier_and_is_not_truncated(self):
        budget = FlowBudget(3000, 1, clock=FakeClock())
        assert budget.next_point_budget() == PointBudget(
            budget_ms=3000.0, deadline=103.0, truncated=False, fits=True
        )
        assert (budget.truncated, budget.points_left) == (False, 0)

    def test_uses_monotonic_clock_not_wall_clock(self, monkeypatch):
        def _wall_clock_is_forbidden():
            raise AssertionError("FlowBudget must not read wall-clock time")

        monkeypatch.setattr(budget_module.time, "time", _wall_clock_is_forbidden)
        monkeypatch.setattr(budget_module.time, "monotonic", lambda: 1234.5)

        budget = FlowBudget(3000, 1)
        slice_ = budget.next_point_budget()

        assert (budget.flow_deadline, slice_.deadline) == (1234.5 + 9.0, 1234.5 + 3.0)


class TestSlicingFormula:
    def test_fairness_unused_time_is_redistributed_to_the_next_point(self):
        # Point 1 uses its whole 3000 ms slice: point 2 is cut to 2800 ms.
        spent = FakeClock(100.0)
        spent_budget = FlowBudget(3000, 10, clock=spent)
        first, second = _exhaust(spent_budget, spent, 2)
        assert (first, second) == (
            PointBudget(budget_ms=3000.0, deadline=103.0, truncated=False, fits=True),
            PointBudget(budget_ms=2800.0, deadline=105.8, truncated=True, fits=True),
        )

        # Point 1 stops after 100 ms: the unused 2900 ms stay for point 2,
        # which then gets the full tier.
        fast = FakeClock(100.0)
        fast_budget = FlowBudget(3000, 10, clock=fast)
        first_fast = fast_budget.next_point_budget()
        fast.advance_ms(100.0)
        second_fast = fast_budget.next_point_budget()
        assert (first_fast, second_fast) == (
            PointBudget(budget_ms=3000.0, deadline=103.0, truncated=False, fits=True),
            PointBudget(budget_ms=3000.0, deadline=103.1, truncated=False, fits=True),
        )

    def test_point_cut_below_tier_is_marked_truncated(self):
        clock = FakeClock(100.0)
        budget = FlowBudget(3000, 10, clock=clock)
        slices = _exhaust(budget, clock, 2)

        assert slices[0].truncated is False
        assert slices[1] == PointBudget(
            budget_ms=2800.0, deadline=105.8, truncated=True, fits=True
        )
        assert budget.truncated is True

    def test_min_slice_floor_kills_the_negative_remainder(self):
        clock = FakeClock(100.0)
        budget = FlowBudget(3000, 50, clock=clock)
        first = budget.next_point_budget()

        # remaining - reserve = 9000 - 400 * 49 = -10600 -> floored to 400 ms.
        assert first == PointBudget(budget_ms=400.0, deadline=100.4, truncated=True, fits=True)
        assert clock.now == 100.0

    def test_remaining_below_min_slice_means_the_point_does_not_fit(self):
        clock = FakeClock(100.0)
        budget = FlowBudget(3000, 3, clock=clock)
        clock.advance_ms(8700.0)  # 300 ms left on the 9000 ms envelope

        assert budget.next_point_budget() == PointBudget(
            budget_ms=0.0, deadline=None, truncated=True, fits=False
        )
        assert budget.truncated is True
        assert budget.next_point_budget() == PointBudget(
            budget_ms=0.0, deadline=None, truncated=True, fits=False
        )

    def test_mult_and_min_slice_are_configurable(self):
        clock = FakeClock(100.0)
        budget = FlowBudget(3000, 4, mult=2, min_slice_ms=500, clock=clock)

        assert (budget.flow_cap_ms, budget.flow_deadline) == (6000.0, 106.0)
        assert budget.next_point_budget() == PointBudget(
            budget_ms=3000.0, deadline=103.0, truncated=False, fits=True
        )

        crowded = FlowBudget(3000, 20, mult=2, min_slice_ms=500, clock=FakeClock(100.0))
        assert crowded.next_point_budget() == PointBudget(
            budget_ms=500.0, deadline=100.5, truncated=True, fits=True
        )

    def test_remaining_ms_property_is_clamped_to_zero(self):
        clock = FakeClock(100.0)
        budget = FlowBudget(3000, 2, clock=clock)

        clock.advance_ms(2500.0)
        assert budget.remaining_ms == 6500.0
        clock.advance_ms(20000.0)
        assert budget.remaining_ms == 0.0


class TestHardCap:
    def test_ten_points_fast_consume_exactly_the_9000_ms_cap(self):
        clock = FakeClock(100.0)
        budget = FlowBudget(3000, 10, clock=clock)
        slices = _exhaust(budget, clock, 10)

        assert [s.budget_ms for s in slices] == [3000.0, 2800.0] + [400.0] * 8
        assert all(s.fits for s in slices)
        assert [s.truncated for s in slices] == [False] + [True] * 9
        assert slices[-1].deadline == pytest.approx(100.0 + 9.0)
        assert sum(s.budget_ms for s in slices) == 9000.0
        assert budget.flow_cap_ms == 9000.0

    def test_twenty_points_fast_fit_in_the_cap_with_min_slice_each(self):
        clock = FakeClock(100.0)
        budget = FlowBudget(3000, 20, clock=clock)
        slices = _exhaust(budget, clock, 20)

        assert [s.budget_ms for s in slices] == [1400.0] + [400.0] * 19
        assert all(s.truncated and s.fits for s in slices)
        assert sum(s.budget_ms for s in slices) == 9000.0
        assert slices[-1].deadline == pytest.approx(100.0 + 9.0)

    def test_thirty_points_fast_never_exceed_the_cap_and_rest_do_not_fit(self):
        clock = FakeClock(100.0)
        budget = FlowBudget(3000, 30, clock=clock)
        slices = _exhaust(budget, clock, 30)

        assert [s.budget_ms for s in slices] == [400.0] * 22 + [0.0] * 8
        assert [s.fits for s in slices] == [True] * 22 + [False] * 8
        assert all(s.truncated for s in slices)
        assert all(s.deadline is None for s in slices[22:])
        assert sum(s.budget_ms for s in slices) == 8800.0
        assert clock.now == pytest.approx(100.0 + 8.8)  # 200 ms left < 400 ms floor

    @pytest.mark.parametrize(
        ("n_points", "expected_total_ms"),
        [(1, 3000.0), (10, 9000.0), (20, 9000.0), (30, 8800.0), (50, 8800.0)],
    )
    def test_sum_of_granted_budgets_never_exceeds_the_flow_cap(
        self, n_points, expected_total_ms
    ):
        clock = FakeClock(100.0)
        budget = FlowBudget(3000, n_points, clock=clock)
        slices = _exhaust(budget, clock, n_points)

        granted = [s for s in slices if s.fits]
        assert sum(s.budget_ms for s in granted) == expected_total_ms
        assert sum(s.budget_ms for s in granted) <= budget.flow_cap_ms
        assert all(s.budget_ms >= 400.0 for s in granted)
        assert all(
            (s.budget_ms, s.deadline, s.truncated, s.fits) == (0.0, None, True, False)
            for s in slices
            if not s.fits
        )

    def test_calling_past_the_last_point_raises(self):
        budget = FlowBudget(3000, 1, clock=FakeClock(100.0))
        budget.next_point_budget()
        with pytest.raises(RuntimeError):
            budget.next_point_budget()


class TestValidation:
    @pytest.mark.parametrize(
        ("tier_ms", "n_points", "kwargs"),
        [
            (0, 1, {}),
            (-3000, 1, {}),
            (3000, -1, {}),
            (3000, 1, {"mult": 0}),
            (3000, 1, {"min_slice_ms": 0}),
        ],
    )
    def test_invalid_arguments_raise_value_error(self, tier_ms, n_points, kwargs):
        with pytest.raises(ValueError):
            FlowBudget(tier_ms, n_points, clock=FakeClock(100.0), **kwargs)

    def test_zero_points_is_allowed_until_a_slice_is_requested(self):
        budget = FlowBudget(3000, 0, clock=FakeClock(100.0))
        assert budget.points_left == 0
        with pytest.raises(RuntimeError):
            budget.next_point_budget()

    def test_wall_clock_module_is_not_consulted_in_formula(self, monkeypatch):
        # Belt and braces for the monotonic requirement: formula uses the clock.
        clock = FakeClock(100.0)
        monkeypatch.setattr(time, "time", lambda: 9_999_999.0)
        budget = FlowBudget(3000, 1, clock=clock)
        assert budget.next_point_budget().deadline == 103.0
