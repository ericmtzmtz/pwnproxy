"""Wave-budget helpers on ``DetectionStage`` and truncation reporting.

Covers the per-request guards added on top of the absolute deadline:
``_replay_budgeted`` (remaining < floor skips the request, inner timeout is
clamped to the remaining budget, an outer ``wait_for`` caps the wait),
``_send_clean_budgeted``, ``_sleep_budgeted`` and the ``StageResult``
truncation fields used by the stages.
"""

import asyncio
import time

import httpx
import pytest

from pwnproxy.shared.models import Flow
from pwnproxy.shared.scan.params import InjectionPoint
from pwnproxy.shared.scan.stage import DetectionDepth, DetectionStage, StageResult
from pwnproxy.shared.scan.stages.xss_stages import ReflectedStage


class _FakeReplayer:
    def __init__(self, delay: float = 0.0):
        self.delay = delay
        self.calls: list[tuple] = []

    async def replay(self, point, payload, timeout=5.0, evasion_level="none"):
        self.calls.append(("replay", payload, timeout))
        if self.delay:
            await asyncio.sleep(self.delay)
        return httpx.Response(200, text="ok")

    async def send_clean(self, point, timeout=10.0):
        self.calls.append(("clean", None, timeout))
        if self.delay:
            await asyncio.sleep(self.delay)
        return httpx.Response(200, text="ok")


class _Stage(DetectionStage):
    def __init__(self, replayer):
        self._replayer = replayer

    async def execute(self, flow, injection_points):
        return StageResult()


def _point() -> InjectionPoint:
    return InjectionPoint(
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


def test_stage_result_defaults_to_not_truncated():
    assert StageResult() == StageResult(
        findings=[],
        confirmed_points=set(),
        truncated=False,
        truncated_points=set(),
    )


@pytest.mark.asyncio
async def test_replay_budgeted_skips_request_when_remaining_below_floor():
    replayer = _FakeReplayer()
    stage = _Stage(replayer)
    stage.set_deadline(time.monotonic() + 1.0)

    result = await stage._replay_budgeted(_point(), "x", floor=5.0)

    assert result is None
    assert replayer.calls == []
    assert stage._budget_starved is True


@pytest.mark.asyncio
async def test_replay_budgeted_clamps_timeout_to_remaining_budget(monkeypatch):
    monkeypatch.setattr("pwnproxy.shared.scan.stage.time.monotonic", lambda: 100.0)
    replayer = _FakeReplayer()
    stage = _Stage(replayer)
    stage.set_deadline(103.0)

    result = await stage._replay_budgeted(_point(), "x")

    assert result is not None
    assert replayer.calls == [("replay", "x", 3.0)]
    assert stage._is_starved() is False


@pytest.mark.asyncio
async def test_replay_budgeted_uses_default_timeout_with_ample_budget(monkeypatch):
    monkeypatch.setattr("pwnproxy.shared.scan.stage.time.monotonic", lambda: 100.0)
    replayer = _FakeReplayer()
    stage = _Stage(replayer)
    stage.set_deadline(110.0)

    await stage._replay_budgeted(_point(), "x")

    assert replayer.calls == [("replay", "x", 5.0)]


@pytest.mark.asyncio
async def test_replay_budgeted_marks_starved_on_outer_timeout():
    replayer = _FakeReplayer(delay=0.5)
    stage = _Stage(replayer)
    stage.set_deadline(time.monotonic() + 0.05)

    result = await stage._replay_budgeted(_point(), "x")

    assert result is None
    assert stage._budget_starved is True


@pytest.mark.asyncio
async def test_send_clean_budgeted_skips_when_budget_is_spent():
    replayer = _FakeReplayer()
    stage = _Stage(replayer)
    stage.set_deadline(time.monotonic() - 1.0)

    result = await stage._send_clean_budgeted(_point())

    assert result is None
    assert replayer.calls == []
    assert stage._budget_starved is True


@pytest.mark.asyncio
async def test_sleep_budgeted_refuses_sleep_longer_than_remaining_budget():
    replayer = _FakeReplayer()
    stage = _Stage(replayer)
    stage.set_deadline(time.monotonic() + 0.2)

    slept = await stage._sleep_budgeted(2.0)

    assert slept is False
    assert stage._budget_starved is True


@pytest.mark.asyncio
async def test_sleep_budgeted_sleeps_without_deadline():
    stage = _Stage(_FakeReplayer())

    assert await stage._sleep_budgeted(0) is True
    assert stage._is_starved() is False


@pytest.mark.asyncio
async def test_set_deadline_resets_starved_and_sets_tier():
    stage = _Stage(_FakeReplayer())
    stage._mark_starved()

    stage.set_deadline(10.0, tier=DetectionDepth.STANDARD)

    assert stage._budget_starved is False
    assert stage._tier == DetectionDepth.STANDARD


@pytest.mark.asyncio
async def test_reflected_stage_with_expired_deadline_reports_point_truncated():
    replayer = _FakeReplayer()
    stage = ReflectedStage(
        replayer,
        lambda: None,
        None,
        lambda *args: [],
        canary_provider=lambda: "canary",
    )
    point = _point()
    stage.set_deadline(time.monotonic() - 1.0)

    result = await stage.execute(
        Flow(id="f1", method="GET", url=point.url, request_headers={}),
        [point],
    )

    assert result == StageResult(
        findings=[],
        confirmed_points=set(),
        truncated=True,
        truncated_points={point.key},
    )
    assert replayer.calls == []
