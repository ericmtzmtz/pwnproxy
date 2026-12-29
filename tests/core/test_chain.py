import time
from unittest.mock import MagicMock

import pytest

from pwnproxy.plugins.core.chain import (
    BudgetChain,
    DetectionChain,
    DetectionDepth,
    DetectionStage,
    StageResult,
    chain_from_depth,
)
from pwnproxy.shared.models import Flow
from pwnproxy.shared.scan.params import InjectionPoint


@pytest.fixture
def flow():
    return Flow(id="test", method="GET", url="http://test.com", request_headers={})

@pytest.fixture
def points():
    p = MagicMock(spec=InjectionPoint)
    p.key = ("GET", "test.com/", "q", "query")
    return [p]

@pytest.mark.asyncio
async def test_budget_chain_escalates_when_fast_finds_nothing(flow, points):
    fast_stage = MagicMock(spec=DetectionStage)
    fast_stage.order = 0
    fast_stage.min_depth = DetectionDepth.FAST
    fast_stage.should_run.return_value = True
    fast_stage.execute.return_value = StageResult(findings=[], confirmed_points=set())

    standard_stage = MagicMock(spec=DetectionStage)
    standard_stage.order = 1
    standard_stage.min_depth = DetectionDepth.STANDARD
    standard_stage.should_run.return_value = True
    from pwnproxy.plugins.core.base import Finding
    f = Finding(scanner="test", url="http://test.com", method="GET", param_name="q", param_location="query", technique="test", severity="low", confidence="tentative", payload="", evidence="")
    standard_stage.execute.return_value = StageResult(findings=[f], confirmed_points={points[0].key})

    chain = BudgetChain([fast_stage, standard_stage], depth=DetectionDepth.FAST, max_depth=DetectionDepth.STANDARD, budget_ms=30000)
    results = []
    async for finding in chain.run(flow, points):
        results.append(finding)

    assert len(results) == 1
    fast_stage.execute.assert_called_once()
    standard_stage.execute.assert_called_once()

@pytest.mark.asyncio
async def test_budget_chain_stops_when_all_confirmed(flow, points):
    from pwnproxy.plugins.core.base import Finding
    f = Finding(scanner="test", url="http://test.com", method="GET", param_name="q", param_location="query", technique="test", severity="low", confidence="tentative", payload="", evidence="")
    fast_stage = MagicMock(spec=DetectionStage)
    fast_stage.order = 0
    fast_stage.min_depth = DetectionDepth.FAST
    fast_stage.should_run.return_value = True
    fast_stage.execute.return_value = StageResult(findings=[f], confirmed_points={points[0].key})

    standard_stage = MagicMock(spec=DetectionStage)
    standard_stage.order = 1
    standard_stage.min_depth = DetectionDepth.STANDARD
    standard_stage.should_run.return_value = True

    chain = BudgetChain([fast_stage, standard_stage], depth=DetectionDepth.FAST, max_depth=DetectionDepth.STANDARD, budget_ms=30000)
    results = []
    async for finding in chain.run(flow, points):
        results.append(finding)

    assert len(results) == 1
    fast_stage.execute.assert_called_once()
    standard_stage.execute.assert_not_called()

@pytest.mark.asyncio
async def test_chain_from_depth_maps_depth(flow, points):
    stage = MagicMock(spec=DetectionStage)
    stage.min_depth = DetectionDepth.FAST
    stage.should_run.return_value = True
    stage.execute.return_value = StageResult(findings=[], confirmed_points=set())

    chain = chain_from_depth([stage], depth="fast", budget_ms=5000)
    assert isinstance(chain, BudgetChain)
    assert chain._budget_ms == 5000


@pytest.mark.asyncio
async def test_budget_chain_passes_deadline_to_stage(flow, points):
    stage = MagicMock(spec=DetectionStage)
    stage.min_depth = DetectionDepth.FAST
    stage.should_run.return_value = True
    stage.execute.return_value = StageResult(findings=[], confirmed_points=set())

    chain = BudgetChain([stage], depth=DetectionDepth.FAST, max_depth=DetectionDepth.FAST, budget_ms=3000)
    async for _ in chain.run(flow, points):
        pass

    stage.set_deadline.assert_called_once()
    deadline = stage.set_deadline.call_args[0][0]
    assert isinstance(deadline, float)
    assert deadline > 0.0


@pytest.mark.asyncio
async def test_budget_chain_passes_deadline_before_each_stage(flow, points):
    fast_stage = MagicMock(spec=DetectionStage)
    fast_stage.order = 0
    fast_stage.min_depth = DetectionDepth.FAST
    fast_stage.should_run.return_value = True
    fast_stage.execute.return_value = StageResult(findings=[], confirmed_points=set())
    standard_stage = MagicMock(spec=DetectionStage)
    standard_stage.order = 1
    standard_stage.min_depth = DetectionDepth.STANDARD
    standard_stage.should_run.return_value = True
    standard_stage.execute.return_value = StageResult(findings=[], confirmed_points=set())

    chain = BudgetChain([fast_stage, standard_stage], depth=DetectionDepth.FAST, max_depth=DetectionDepth.STANDARD, budget_ms=3000)
    async for _ in chain.run(flow, points):
        pass

    fast_stage.set_deadline.assert_called_once()
    standard_stage.set_deadline.assert_called_once()
    # Both stages receive the same absolute deadline (start + budget).
    assert fast_stage.set_deadline.call_args[0][0] == standard_stage.set_deadline.call_args[0][0]


@pytest.mark.asyncio
async def test_chain_from_depth_maps_fast_to_fast_budget():
    stage = MagicMock(spec=DetectionStage)
    stage.min_depth = DetectionDepth.FAST
    stage.should_run.return_value = True
    stage.execute.return_value = StageResult(findings=[], confirmed_points=set())

    chain = chain_from_depth([stage], depth="fast")
    assert chain._budget_ms == BudgetChain.WAVE_BUDGET_MS[DetectionDepth.FAST]


@pytest.mark.asyncio
async def test_chain_from_depth_maps_standard_to_standard_budget():
    stage = MagicMock(spec=DetectionStage)
    stage.min_depth = DetectionDepth.STANDARD
    stage.should_run.return_value = True
    stage.execute.return_value = StageResult(findings=[], confirmed_points=set())

    chain = chain_from_depth([stage], depth="standard")
    assert chain._budget_ms == BudgetChain.WAVE_BUDGET_MS[DetectionDepth.STANDARD]


@pytest.mark.asyncio
async def test_chain_from_depth_maps_deep_to_deep_budget():
    stage = MagicMock(spec=DetectionStage)
    stage.min_depth = DetectionDepth.DEEP
    stage.should_run.return_value = True
    stage.execute.return_value = StageResult(findings=[], confirmed_points=set())

    chain = chain_from_depth([stage], depth="deep")
    assert chain._budget_ms == BudgetChain.WAVE_BUDGET_MS[DetectionDepth.DEEP]


@pytest.mark.asyncio
async def test_chain_from_depth_defaults_to_deep_budget_on_unknown():
    stage = MagicMock(spec=DetectionStage)
    stage.min_depth = DetectionDepth.FAST
    stage.should_run.return_value = True
    stage.execute.return_value = StageResult(findings=[], confirmed_points=set())

    chain = chain_from_depth([stage], depth="fast")
    # fast must NOT receive deep budget (regression for the DEEP-hardcoded bug)
    assert chain._budget_ms != BudgetChain.WAVE_BUDGET_MS[DetectionDepth.DEEP]

@pytest.mark.asyncio
async def test_chain_from_depth_ceiling_not_floor(flow, points):
    """chain_from_depth depth is a ceiling: chain always starts at FAST and escalates to requested depth."""
    stage = MagicMock(spec=DetectionStage)
    stage.min_depth = DetectionDepth.FAST
    stage.should_run.return_value = True
    stage.execute.return_value = StageResult(findings=[], confirmed_points=set())

    chain = chain_from_depth([stage], depth="deep")
    assert chain.depth == DetectionDepth.FAST
    assert chain._max_depth == DetectionDepth.DEEP
    assert chain._budget_ms == BudgetChain.BUDGET_MS[DetectionDepth.DEEP]

    chain_std = chain_from_depth([stage], depth="standard")
    assert chain_std.depth == DetectionDepth.FAST
    assert chain_std._max_depth == DetectionDepth.STANDARD
    assert chain_std._budget_ms == BudgetChain.BUDGET_MS[DetectionDepth.STANDARD]

    # Verify DEEP still runs FAST wave (would fail if depth were a floor)
    fast_stage = MagicMock(spec=DetectionStage)
    fast_stage.order = 0
    fast_stage.min_depth = DetectionDepth.FAST
    fast_stage.execute.return_value = StageResult(findings=[], confirmed_points=set())
    deep_stage = MagicMock(spec=DetectionStage)
    deep_stage.order = 2
    deep_stage.min_depth = DetectionDepth.DEEP
    deep_stage.execute.return_value = StageResult(findings=[], confirmed_points=set())

    chain_deep = chain_from_depth([fast_stage, deep_stage], depth="deep")
    results = []
    async for _ in chain_deep.run(flow, points):
        results.append(_)
    fast_stage.execute.assert_called_once()
    deep_stage.execute.assert_called_once()


@pytest.mark.asyncio
async def test_budget_chain_depth_limits_waves():
    fast_stage = MagicMock(spec=DetectionStage)
    fast_stage.order = 0
    fast_stage.min_depth = DetectionDepth.FAST
    fast_stage.should_run.return_value = True
    fast_stage.execute.return_value = StageResult(findings=[], confirmed_points=set())
    standard_stage = MagicMock(spec=DetectionStage)
    standard_stage.order = 1
    standard_stage.min_depth = DetectionDepth.STANDARD
    standard_stage.should_run.return_value = True

    chain = BudgetChain([fast_stage, standard_stage], depth=DetectionDepth.FAST, max_depth=DetectionDepth.FAST, budget_ms=30000)
    # dummy injection point
    point = MagicMock(spec=InjectionPoint)
    point.key = ("GET", "t.com/", "q", "query")
    results = []
    async for finding in chain.run(
        Flow(id="t", method="GET", url="http://t.com", request_headers={}),
        [point]
    ):
        results.append(finding)

    fast_stage.execute.assert_called_once()
    standard_stage.execute.assert_not_called()


def _stage(order: int, min_depth: DetectionDepth, result: StageResult) -> MagicMock:
    stage = MagicMock(spec=DetectionStage)
    stage.order = order
    stage.min_depth = min_depth
    stage.tiered = False
    stage.should_run.return_value = True
    stage.execute.return_value = result
    return stage


@pytest.mark.asyncio
async def test_budget_chain_drops_points_confirmed_by_earlier_stage_in_same_wave(flow):
    """Regression: a later stage in the same wave must not receive already-confirmed points.

    Two FAST stages: the first confirms one point, so the second must only
    see the still-unconfirmed point (regression for the stale ``remaining``
    snapshot computed once per wave).
    """
    confirmed = MagicMock(spec=InjectionPoint)
    confirmed.key = ("GET", "test.com/", "a", "query")
    unconfirmed = MagicMock(spec=InjectionPoint)
    unconfirmed.key = ("GET", "test.com/", "b", "query")

    first_stage = _stage(0, DetectionDepth.FAST, StageResult(findings=[], confirmed_points={confirmed.key}))
    second_stage = _stage(1, DetectionDepth.FAST, StageResult(findings=[], confirmed_points=set()))

    chain = BudgetChain(
        [second_stage, first_stage],
        depth=DetectionDepth.FAST,
        max_depth=DetectionDepth.FAST,
        budget_ms=30000,
    )
    async for _ in chain.run(flow, [confirmed, unconfirmed]):
        pass

    first_stage.execute.assert_called_once()
    second_stage.execute.assert_called_once()
    assert second_stage.execute.call_args[0][1] == [unconfirmed]


@pytest.mark.asyncio
async def test_budget_chain_does_not_call_later_stage_when_wave_stage_confirms_all(flow, points):
    """If an earlier stage of the wave confirms every point, later stages are not called at all."""
    first_stage = _stage(0, DetectionDepth.FAST, StageResult(findings=[], confirmed_points={points[0].key}))
    second_stage = _stage(1, DetectionDepth.FAST, StageResult(findings=[], confirmed_points=set()))

    chain = BudgetChain(
        [first_stage, second_stage],
        depth=DetectionDepth.FAST,
        max_depth=DetectionDepth.FAST,
        budget_ms=30000,
    )
    async for _ in chain.run(flow, points):
        pass

    first_stage.execute.assert_called_once()
    second_stage.execute.assert_not_called()


@pytest.mark.asyncio
async def test_budget_chain_passes_unconfirmed_points_to_later_stage(flow):
    """Negative case: points nobody confirmed still reach the later stage in the wave."""
    point_a = MagicMock(spec=InjectionPoint)
    point_a.key = ("GET", "test.com/", "a", "query")
    point_b = MagicMock(spec=InjectionPoint)
    point_b.key = ("GET", "test.com/", "b", "query")

    first_stage = _stage(0, DetectionDepth.FAST, StageResult(findings=[], confirmed_points=set()))
    second_stage = _stage(1, DetectionDepth.FAST, StageResult(findings=[], confirmed_points=set()))

    chain = BudgetChain(
        [first_stage, second_stage],
        depth=DetectionDepth.FAST,
        max_depth=DetectionDepth.FAST,
        budget_ms=30000,
    )
    async for _ in chain.run(flow, [point_a, point_b]):
        pass

    first_stage.execute.assert_called_once()
    second_stage.execute.assert_called_once()
    assert second_stage.execute.call_args[0][1] == [point_a, point_b]


@pytest.mark.asyncio
async def test_budget_chain_cross_wave_excludes_points_confirmed_in_earlier_wave(flow):
    """A point confirmed in the FAST wave is not passed to the STANDARD wave; the other point is."""
    confirmed = MagicMock(spec=InjectionPoint)
    confirmed.key = ("GET", "test.com/", "a", "query")
    unconfirmed = MagicMock(spec=InjectionPoint)
    unconfirmed.key = ("GET", "test.com/", "b", "query")

    fast_stage = _stage(0, DetectionDepth.FAST, StageResult(findings=[], confirmed_points={confirmed.key}))
    standard_stage = _stage(1, DetectionDepth.STANDARD, StageResult(findings=[], confirmed_points=set()))

    chain = BudgetChain(
        [fast_stage, standard_stage],
        depth=DetectionDepth.FAST,
        max_depth=DetectionDepth.STANDARD,
        budget_ms=30000,
    )
    async for _ in chain.run(flow, [confirmed, unconfirmed]):
        pass

    fast_stage.execute.assert_called_once()
    standard_stage.execute.assert_called_once()
    assert standard_stage.execute.call_args[0][1] == [unconfirmed]


@pytest.mark.asyncio
async def test_budget_chain_cross_wave_not_called_when_all_points_confirmed(flow):
    """With two points, confirming both in FAST means the STANDARD wave does not run."""
    point_a = MagicMock(spec=InjectionPoint)
    point_a.key = ("GET", "test.com/", "a", "query")
    point_b = MagicMock(spec=InjectionPoint)
    point_b.key = ("GET", "test.com/", "b", "query")

    fast_stage = _stage(
        0,
        DetectionDepth.FAST,
        StageResult(findings=[], confirmed_points={point_a.key, point_b.key}),
    )
    standard_stage = _stage(1, DetectionDepth.STANDARD, StageResult(findings=[], confirmed_points=set()))

    chain = BudgetChain(
        [fast_stage, standard_stage],
        depth=DetectionDepth.FAST,
        max_depth=DetectionDepth.STANDARD,
        budget_ms=30000,
    )
    async for _ in chain.run(flow, [point_a, point_b]):
        pass

    fast_stage.execute.assert_called_once()
    standard_stage.execute.assert_not_called()


@pytest.mark.asyncio
async def test_budget_chain_does_not_rerun_stage_with_mock_tiered_attribute(flow, points):
    """Regression: ``tiered`` is checked with identity (``is True``).

    A ``MagicMock(spec=DetectionStage)`` that never sets ``tiered`` exposes a
    truthy child mock; with a plain truthiness check every mocked stage would
    be treated as tiered and re-run in the STANDARD wave.
    """
    stage = MagicMock(spec=DetectionStage)
    stage.order = 0
    stage.min_depth = DetectionDepth.FAST
    stage.execute.return_value = StageResult(findings=[], confirmed_points=set())
    # The trap itself: truthy, but not the boolean True.
    assert bool(stage.tiered) is True
    assert stage.tiered is not True

    chain = BudgetChain(
        [stage],
        depth=DetectionDepth.FAST,
        max_depth=DetectionDepth.STANDARD,
        budget_ms=30000,
    )
    async for _ in chain.run(flow, points):
        pass

    stage.execute.assert_called_once()


@pytest.mark.asyncio
async def test_budget_chain_passes_wave_depth_as_tier_to_set_deadline(flow, points):
    """Each wave tells the stage which payload tier applies via the tier kwarg."""
    fast_stage = _stage(0, DetectionDepth.FAST, StageResult(findings=[], confirmed_points=set()))
    standard_stage = _stage(1, DetectionDepth.STANDARD, StageResult(findings=[], confirmed_points=set()))

    chain = BudgetChain(
        [fast_stage, standard_stage],
        depth=DetectionDepth.FAST,
        max_depth=DetectionDepth.STANDARD,
        budget_ms=30000,
    )
    async for _ in chain.run(flow, points):
        pass

    assert fast_stage.set_deadline.call_args.kwargs["tier"] == DetectionDepth.FAST
    assert standard_stage.set_deadline.call_args.kwargs["tier"] == DetectionDepth.STANDARD


@pytest.mark.asyncio
async def test_budget_chain_runs_no_stage_when_deadline_is_already_expired(flow, points):
    stage = _stage(0, DetectionDepth.FAST, StageResult(findings=[], confirmed_points=set()))
    chain = BudgetChain(
        [stage],
        depth=DetectionDepth.FAST,
        max_depth=DetectionDepth.DEEP,
        budget_ms=30000,
    )
    async for _ in chain.run(flow, points, deadline=time.monotonic()):
        pass

    stage.execute.assert_not_called()
    stage.set_deadline.assert_not_called()


@pytest.mark.asyncio
async def test_budget_chain_reruns_tiered_stage_with_each_wave_tier(flow, points):
    """A tiered stage runs in FAST and again in STANDARD (nothing confirmed)."""
    stage = _stage(0, DetectionDepth.FAST, StageResult(findings=[], confirmed_points=set()))
    stage.tiered = True

    chain = BudgetChain(
        [stage],
        depth=DetectionDepth.FAST,
        max_depth=DetectionDepth.STANDARD,
        budget_ms=30000,
    )
    async for _ in chain.run(flow, points):
        pass

    assert stage.execute.call_count == 2
    tiers = [call.kwargs["tier"] for call in stage.set_deadline.call_args_list]
    assert tiers == [DetectionDepth.FAST, DetectionDepth.STANDARD]


@pytest.mark.asyncio
async def test_budget_chain_tiered_stage_runs_only_in_fast_wave_when_ceiling_is_fast(flow, points):
    stage = _stage(0, DetectionDepth.FAST, StageResult(findings=[], confirmed_points=set()))
    stage.tiered = True

    chain = BudgetChain(
        [stage],
        depth=DetectionDepth.FAST,
        max_depth=DetectionDepth.FAST,
        budget_ms=30000,
    )
    async for _ in chain.run(flow, points):
        pass

    stage.execute.assert_called_once()
    assert stage.set_deadline.call_args.kwargs["tier"] == DetectionDepth.FAST


@pytest.mark.asyncio
async def test_budget_chain_tiered_stage_not_rerun_after_confirming_the_point(flow, points):
    """Confirmed points are excluded from every later wave, tiered or not."""
    stage = _stage(0, DetectionDepth.FAST, StageResult(findings=[], confirmed_points={points[0].key}))
    stage.tiered = True

    chain = BudgetChain(
        [stage],
        depth=DetectionDepth.FAST,
        max_depth=DetectionDepth.STANDARD,
        budget_ms=30000,
    )
    async for _ in chain.run(flow, points):
        pass

    stage.execute.assert_called_once()


@pytest.mark.asyncio
async def test_budget_chain_propagates_truncation_and_clears_it_on_next_run(flow, points):
    key = points[0].key
    stage = _stage(0, DetectionDepth.FAST, StageResult(findings=[], confirmed_points=set()))
    stage.tiered = True
    stage.execute.side_effect = [
        StageResult(
            findings=[],
            confirmed_points=set(),
            truncated=True,
            truncated_points={key},
        ),
        StageResult(findings=[], confirmed_points=set()),
    ]
    chain = BudgetChain(
        [stage],
        depth=DetectionDepth.FAST,
        max_depth=DetectionDepth.FAST,
        budget_ms=30000,
    )

    async for _ in chain.run(flow, points):
        pass
    assert chain.truncated is True
    assert chain.truncated_points == {key}

    async for _ in chain.run(flow, points):
        pass
    assert chain.truncated is False
    assert chain.truncated_points == set()


@pytest.mark.asyncio
async def test_budget_chain_resets_stages_at_start_of_run(flow, points):
    stage = _stage(0, DetectionDepth.FAST, StageResult(findings=[], confirmed_points=set()))
    chain = BudgetChain(
        [stage],
        depth=DetectionDepth.FAST,
        max_depth=DetectionDepth.FAST,
        budget_ms=30000,
    )
    async for _ in chain.run(flow, points):
        pass

    stage.reset.assert_called_once()


# ---------------------------------------------------------------------------
# Stage-failure bookkeeping: a raising stage must leave a trace instead of
# vanishing behind the resilience ``continue`` (glass-box coverage contract).
# ---------------------------------------------------------------------------


def _make_finding():
    from pwnproxy.plugins.core.base import Finding

    return Finding(
        scanner="test",
        url="http://test.com",
        method="GET",
        param_name="q",
        param_location="query",
        technique="test",
        severity="low",
        confidence="tentative",
        payload="",
        evidence="",
    )


class _BoomStage(DetectionStage):
    """Test stage whose ``execute`` always raises."""

    order = 0
    min_depth = DetectionDepth.FAST

    async def execute(self, flow, injection_points):
        raise RuntimeError("boom")


class _TieredBoomStage(_BoomStage):
    """Boom stage that opts into per-wave re-runs (runs in every wave)."""

    tiered = True


class _HealthyStage(DetectionStage):
    """Test stage that yields one fixed finding and confirms nothing."""

    order = 1
    min_depth = DetectionDepth.FAST

    def __init__(self, finding):
        self._finding = finding

    async def execute(self, flow, injection_points):
        return StageResult(findings=[self._finding], confirmed_points=set())


@pytest.mark.asyncio
async def test_detection_chain_records_stage_failure_and_keeps_healthy_findings(flow, points):
    """Prueba A (DetectionChain): el boom se registra Y los findings de la etapa sana se preservan."""
    healthy = _HealthyStage(_make_finding())
    chain = DetectionChain([_BoomStage(), healthy])
    results = []
    async for finding in chain.run(flow, points):
        results.append(finding)

    assert len(results) == 1
    assert chain.stage_failures == ["_BoomStage: RuntimeError: boom"]
    assert chain.stages_executed == 1


@pytest.mark.asyncio
async def test_budget_chain_records_every_failed_wave_execution(flow, points):
    """Prueba A (BudgetChain): una ola que falla entero deja rastro y escalada intacta."""
    chain = BudgetChain(
        [_TieredBoomStage()],
        depth=DetectionDepth.FAST,
        max_depth=DetectionDepth.STANDARD,
        budget_ms=30000,
    )
    results = []
    async for finding in chain.run(flow, points):
        results.append(finding)

    assert results == []
    # Tiered stage: FAST fails -> escalate -> STANDARD fails again: one entry
    # per failed execution, and the escalation still happens.
    assert chain.stage_failures == ["_TieredBoomStage: RuntimeError: boom"] * 2
    assert chain.stages_executed == 0


@pytest.mark.asyncio
async def test_budget_chain_counts_completed_stages_beside_failures(flow, points):
    """Mix: la etapa sana produce su finding y cuenta como ejecución completada."""
    healthy = _HealthyStage(_make_finding())
    chain = BudgetChain(
        [_BoomStage(), healthy],
        depth=DetectionDepth.FAST,
        max_depth=DetectionDepth.FAST,
        budget_ms=30000,
    )
    results = []
    async for finding in chain.run(flow, points):
        results.append(finding)

    assert len(results) == 1
    assert chain.stage_failures == ["_BoomStage: RuntimeError: boom"]
    assert chain.stages_executed == 1


@pytest.mark.asyncio
async def test_detection_chain_consumer_exception_at_yield_is_not_a_stage_failure(flow, points):
    """Prueba C: un error lanzado por el consumidor en el ``yield`` no es falla de etapa."""
    finding = _make_finding()
    chain = DetectionChain([_HealthyStage(finding)])
    agen = chain.run(flow, points)
    first = await agen.__anext__()
    assert first is finding

    with pytest.raises(ValueError):
        await agen.athrow(ValueError("consumer broke"))

    assert chain.stage_failures == []


@pytest.mark.asyncio
async def test_budget_chain_consumer_exception_at_yield_is_not_a_stage_failure(flow, points):
    """Prueba C (BudgetChain): ídem con la escalada por olas."""
    finding = _make_finding()
    chain = BudgetChain(
        [_HealthyStage(finding)],
        depth=DetectionDepth.FAST,
        max_depth=DetectionDepth.FAST,
        budget_ms=30000,
    )
    agen = chain.run(flow, points)
    first = await agen.__anext__()
    assert first is finding

    with pytest.raises(ValueError):
        await agen.athrow(ValueError("consumer broke"))

    assert chain.stage_failures == []


# ---------------------------------------------------------------------------
# Self-reported stage errors: a stage that RETURNS ``StageResult(errors=[...])``
# without raising must surface its note in ``stage_failures`` exactly like a
# raised failure would (glass-box coverage contract — the note is the only
# trace of a fail-closed stage, e.g. "OOB callback server not running").
# ---------------------------------------------------------------------------


class _ErrorStage(DetectionStage):
    """Test stage that self-reports ``errors`` notes without raising."""

    min_depth = DetectionDepth.FAST

    def __init__(self, errors: list[str], order: int = 0):
        self._errors = list(errors)
        self.order = order

    async def execute(self, flow, injection_points):
        return StageResult(findings=[], confirmed_points=set(), errors=list(self._errors))


@pytest.mark.asyncio
async def test_detection_chain_collects_self_reported_stage_errors(flow, points):
    """Un stage que devuelve ``errors`` sin lanzar deja su nota en ``stage_failures``."""
    chain = DetectionChain([_ErrorStage(["algo"])])
    results = []
    async for finding in chain.run(flow, points):
        results.append(finding)

    assert results == []
    assert chain.stage_failures == ["algo"]
    # The execution completed normally: it counts AND leaves its note.
    assert chain.stages_executed == 1


@pytest.mark.asyncio
async def test_budget_chain_collects_self_reported_stage_errors(flow, points):
    """Ídem con la escalada por olas de ``BudgetChain``."""
    chain = BudgetChain(
        [_ErrorStage(["algo"])],
        depth=DetectionDepth.FAST,
        max_depth=DetectionDepth.FAST,
        budget_ms=30000,
    )
    async for _ in chain.run(flow, points):
        pass

    assert chain.stage_failures == ["algo"]
    assert chain.stages_executed == 1


@pytest.mark.asyncio
async def test_detection_chain_keeps_raised_and_self_reported_failures_independent(flow, points):
    """Los dos caminos a ``stage_failures`` coexisten: excepción + auto-reporte.

    Regresión del camino existente: agregar la lectura de ``result.errors`` no
    puede romper el registro de etapas que LANZAN.
    """
    chain = DetectionChain([_BoomStage(), _ErrorStage(["x: nota"], order=1)])
    async for _ in chain.run(flow, points):
        pass

    assert chain.stage_failures == ["_BoomStage: RuntimeError: boom", "x: nota"]
    assert chain.stages_executed == 1


@pytest.mark.asyncio
async def test_detection_chain_ignores_empty_self_reported_errors(flow, points):
    """Caso normal de hoy: ``errors=[]`` no agrega nada a ``stage_failures``."""
    chain = DetectionChain([_ErrorStage([])])
    async for _ in chain.run(flow, points):
        pass

    assert chain.stage_failures == []
    assert chain.stages_executed == 1


@pytest.mark.asyncio
async def test_budget_chain_ignores_empty_self_reported_errors(flow, points):
    """Ídem en ``BudgetChain``: una ejecución sana sin notas no deja rastro."""
    chain = BudgetChain(
        [_ErrorStage([])],
        depth=DetectionDepth.FAST,
        max_depth=DetectionDepth.FAST,
        budget_ms=30000,
    )
    async for _ in chain.run(flow, points):
        pass

    assert chain.stage_failures == []
    assert chain.stages_executed == 1

