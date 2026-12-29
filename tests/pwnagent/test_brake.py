"""Contract tests for :mod:`pwnproxy.services.pwnagent.brake` (D4/D15, task 3.7).

A deterministic clock (same pattern as ``tests/pwnagent/test_service.py``)
makes every written timestamp strictly ascending, so signal cutoffs are
exact. Costs are dyadic (2.5, 0.75...) so sums assert exactly.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from pwnproxy.services.hunt import service as hunt_service_module
from pwnproxy.services.hunt.service import HuntService
from pwnproxy.services.hunt.storage import HuntApprovalORM, HuntStorage
from pwnproxy.services.pwnagent import service as pwnagent_service_module
from pwnproxy.services.pwnagent.brake import BrakeStatus, brake_status, engage_brake
from pwnproxy.services.pwnagent.config import PwnAgentConfig
from pwnproxy.services.pwnagent.service import PwnAgentService
from pwnproxy.services.pwnagent.storage import PwnAgentStorage


class _Clock:
    """Deterministic ``utc_now_iso`` anchored to the real wall clock."""

    def __init__(self) -> None:
        self.calls = 0
        self._base = datetime.now(UTC).replace(microsecond=0)

    def __call__(self) -> str:
        self.calls += 1
        return (self._base + timedelta(seconds=self.calls)).isoformat()


@pytest.fixture
def frozen_clock(monkeypatch):
    clock = _Clock()
    monkeypatch.setattr(pwnagent_service_module, "utc_now_iso", clock)
    monkeypatch.setattr(hunt_service_module, "utc_now_iso", clock)
    return clock


async def _make(tmp_path) -> tuple[PwnAgentService, HuntService, object, str]:
    engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'hunt.db').as_posix()}")
    await HuntStorage(engine).create_table()
    await PwnAgentStorage(engine).create_table()
    hunt = HuntService(engine)
    run_id = (await hunt.create_run()).item["id"]
    return PwnAgentService(engine), hunt, engine, run_id


async def _run_one_turn(
    service: PwnAgentService,
    run_id: str,
    *,
    trigger: str = "kickoff",
    state: str = "done",
    cost: float | None = None,
    cost_unknown_calls: int = 0,
) -> int:
    """Enqueue (coalescing if one is already queued), claim, finish."""
    await service.enqueue_turn(run_id, trigger=trigger)
    claimed = await service.claim_turn()
    assert claimed is not None
    turn_id = claimed.item["id"]
    await service.finish_turn(
        turn_id, state=state, cost=cost, cost_unknown_calls=cost_unknown_calls
    )
    return turn_id


def _config(**overrides) -> PwnAgentConfig:
    return PwnAgentConfig(**{"max_cost_per_run_usd": 5.0, "max_turns_without_human": 3, **overrides})


# ── cost measure ─────────────────────────────────────────────────────────────


class TestCostBrake:
    @pytest.mark.asyncio
    async def test_just_below_the_limit_is_not_due(self, tmp_path, frozen_clock):
        service, hunt, engine, run_id = await _make(tmp_path)
        try:
            await _run_one_turn(service, run_id, cost=4.0)
            await _run_one_turn(service, run_id, cost=0.75)
            status = await brake_status(engine, run_id, _config())
            assert status == BrakeStatus(
                engaged=False,
                question_id=None,
                due=None,
                spent_usd=4.75,
                cost_limit_usd=5.0,
                turns_without_human=0,
            )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_exactly_at_the_limit_is_due(self, tmp_path, frozen_clock):
        service, hunt, engine, run_id = await _make(tmp_path)
        try:
            await _run_one_turn(service, run_id, cost=2.5)
            await _run_one_turn(service, run_id, cost=2.5)
            status = await brake_status(engine, run_id, _config())
            assert (status.due, status.spent_usd, status.cost_limit_usd) == ("cost", 5.0, 5.0)
            assert (status.engaged, status.question_id) == (False, None)
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_failed_and_cancelled_turn_spend_counts(self, tmp_path, frozen_clock):
        """That money was spent -- the outcome does not refund it."""
        service, hunt, engine, run_id = await _make(tmp_path)
        try:
            await _run_one_turn(service, run_id, state="failed", cost=2.0)
            await _run_one_turn(service, run_id, state="cancelled", cost=3.0)
            status = await brake_status(engine, run_id, _config())
            assert (status.spent_usd, status.due) == (5.0, "cost")
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_a_human_confirmation_opens_another_tranche(self, tmp_path, frozen_clock):
        service, hunt, engine, run_id = await _make(tmp_path)
        try:
            config = _config()
            await _run_one_turn(service, run_id, cost=5.0)
            due = await brake_status(engine, run_id, config)
            question = await engage_brake(service, due, run_id)
            await service.post_human_message(
                run_id, participant="eric", text="continue", in_reply_to=question.item["id"]
            )
            status = await brake_status(engine, run_id, config)
            assert (status.cost_limit_usd, status.due, status.engaged) == (10.0, None, False)
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_two_replies_to_the_same_question_count_once(self, tmp_path, frozen_clock):
        service, hunt, engine, run_id = await _make(tmp_path)
        try:
            config = _config()
            await _run_one_turn(service, run_id, cost=5.0)
            question = await engage_brake(service, await brake_status(engine, run_id, config), run_id)
            await service.post_human_message(
                run_id, participant="eric", text="continue", in_reply_to=question.item["id"]
            )
            await service.post_human_message(
                run_id, participant="ana", text="me too", in_reply_to=question.item["id"]
            )
            status = await brake_status(engine, run_id, config)
            assert status.cost_limit_usd == 10.0  # not 15.0
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_a_second_brake_question_needs_a_second_confirmation(
        self, tmp_path, frozen_clock
    ):
        service, hunt, engine, run_id = await _make(tmp_path)
        try:
            config = _config()
            await _run_one_turn(service, run_id, cost=5.0)
            first_q = await engage_brake(service, await brake_status(engine, run_id, config), run_id)
            await service.post_human_message(
                run_id, participant="eric", text="continue", in_reply_to=first_q.item["id"]
            )
            # Spend up to the second tranche's limit (the queued
            # human_message turn is claimed and finished by the helper).
            await _run_one_turn(service, run_id, cost=5.0)
            second_due = await brake_status(engine, run_id, config)
            assert (second_due.due, second_due.cost_limit_usd, second_due.spent_usd) == (
                "cost",
                10.0,
                10.0,
            )
            second_q = await engage_brake(service, second_due, run_id)
            await service.post_human_message(
                run_id, participant="eric", text="again", in_reply_to=second_q.item["id"]
            )
            status = await brake_status(engine, run_id, config)
            assert (status.cost_limit_usd, status.due) == (15.0, None)
        finally:
            await engine.dispose()


# ── turns-without-human measure ──────────────────────────────────────────────


class TestTurnsBrake:
    @pytest.mark.asyncio
    async def test_counts_only_automatic_triggers_since_the_last_signal(
        self, tmp_path, frozen_clock
    ):
        service, hunt, engine, run_id = await _make(tmp_path)
        try:
            config = _config()
            await _run_one_turn(service, run_id, trigger="task_result", cost=0.25)
            await _run_one_turn(service, run_id, trigger="task_result", cost=0.25)
            status = await brake_status(engine, run_id, config)
            assert (status.turns_without_human, status.due) == (2, None)
            await _run_one_turn(service, run_id, trigger="task_result", cost=0.25)
            status = await brake_status(engine, run_id, config)
            assert (status.turns_without_human, status.due) == (3, "turns")
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_cancelled_automatic_turns_do_not_count(self, tmp_path, frozen_clock):
        service, hunt, engine, run_id = await _make(tmp_path)
        try:
            config = _config()
            await _run_one_turn(service, run_id, trigger="task_result", cost=0.25)
            await _run_one_turn(service, run_id, trigger="task_result", cost=0.25)
            await _run_one_turn(
                service, run_id, trigger="task_result", state="cancelled", cost=0.25
            )
            status = await brake_status(engine, run_id, config)
            assert (status.turns_without_human, status.due) == (2, None)
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_a_human_message_resets_the_count(self, tmp_path, frozen_clock):
        service, hunt, engine, run_id = await _make(tmp_path)
        try:
            config = _config()
            await _run_one_turn(service, run_id, trigger="task_result", cost=0.25)
            await _run_one_turn(service, run_id, trigger="task_result", cost=0.25)
            await service.post_message(
                run_id, author_kind="human", author="eric", kind="text", body="looking"
            )
            await _run_one_turn(service, run_id, trigger="task_result", cost=0.25)
            await _run_one_turn(service, run_id, trigger="task_result", cost=0.25)
            status = await brake_status(engine, run_id, config)
            assert (status.turns_without_human, status.due) == (2, None)
            await _run_one_turn(service, run_id, trigger="task_result", cost=0.25)
            status = await brake_status(engine, run_id, config)
            assert (status.turns_without_human, status.due) == (3, "turns")
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_a_human_message_grouped_into_a_queued_task_result_turn_resets(
        self, tmp_path, frozen_clock
    ):
        """The grouped case: the turn keeps its task_result trigger, but it
        was created BEFORE the human message -- strictly-after excludes it,
        so the count restarts at the message even though that turn then runs."""
        service, hunt, engine, run_id = await _make(tmp_path)
        try:
            config = _config()
            await _run_one_turn(service, run_id, trigger="task_result", cost=0.25)
            await _run_one_turn(service, run_id, trigger="task_result", cost=0.25)
            # Queue the next automatic turn, THEN the human speaks (in the
            # real flow this message groups into that queued turn).
            await service.enqueue_turn(run_id, trigger="task_result")
            await service.post_message(
                run_id, author_kind="human", author="eric", kind="text", body="here"
            )
            claimed = await service.claim_turn()
            assert claimed is not None
            await service.finish_turn(claimed.item["id"], state="done", cost=0.25)
            status = await brake_status(engine, run_id, config)
            assert (status.turns_without_human, status.due) == (0, None)
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_a_decided_approval_resets_the_count(self, tmp_path, frozen_clock):
        service, hunt, engine, run_id = await _make(tmp_path)
        try:
            config = _config()
            await _run_one_turn(service, run_id, trigger="task_result", cost=0.25)
            await _run_one_turn(service, run_id, trigger="task_result", cost=0.25)
            decided_at = frozen_clock()
            factory = async_sessionmaker(engine, expire_on_commit=False)
            async with factory() as session:
                session.add(
                    HuntApprovalORM(
                        run_id=run_id,
                        action="{}",
                        status="approved",
                        requested_at=decided_at,
                        decided_at=decided_at,
                    )
                )
                await session.commit()
            await _run_one_turn(service, run_id, trigger="task_result", cost=0.25)
            status = await brake_status(engine, run_id, config)
            # Without the approval signal this third turn would be due.
            assert (status.turns_without_human, status.due) == (1, None)
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_a_manual_turn_is_a_signal_and_never_counts(self, tmp_path, frozen_clock):
        service, hunt, engine, run_id = await _make(tmp_path)
        try:
            config = _config()
            await _run_one_turn(service, run_id, trigger="task_result", cost=0.25)
            await _run_one_turn(service, run_id, trigger="task_result", cost=0.25)
            await _run_one_turn(service, run_id, trigger="manual", cost=0.25)
            await _run_one_turn(service, run_id, trigger="task_result", cost=0.25)
            status = await brake_status(engine, run_id, config)
            assert (status.turns_without_human, status.due) == (1, None)
        finally:
            await engine.dispose()


# ── engagement ───────────────────────────────────────────────────────────────


class TestEngagement:
    @pytest.mark.asyncio
    async def test_engage_posts_the_system_question_and_blocks_further_dues(
        self, tmp_path, frozen_clock
    ):
        service, hunt, engine, run_id = await _make(tmp_path)
        try:
            config = _config()
            await _run_one_turn(service, run_id, cost=5.0)
            due = await brake_status(engine, run_id, config)
            change = await engage_brake(service, due, run_id)
            item = change.item
            assert (
                item["kind"],
                item["author_kind"],
                item["author"],
                item["payload"],
            ) == ("question", "system", "system", {"brake": "cost"})
            assert "$5.00" in item["body"]
            status = await brake_status(engine, run_id, config)
            assert (status.engaged, status.question_id, status.due) == (True, item["id"], None)
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_engage_when_nothing_is_due_raises_and_posts_nothing(
        self, tmp_path, frozen_clock
    ):
        service, hunt, engine, run_id = await _make(tmp_path)
        try:
            config = _config()
            await _run_one_turn(service, run_id, cost=0.25)
            status = await brake_status(engine, run_id, config)
            with pytest.raises(ValueError, match="not due"):
                await engage_brake(service, status, run_id)
            assert (await service.list_messages(run_id=run_id)).item["messages"] == []
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_double_engage_raises(self, tmp_path, frozen_clock):
        service, hunt, engine, run_id = await _make(tmp_path)
        try:
            config = _config()
            await _run_one_turn(service, run_id, cost=5.0)
            await engage_brake(service, await brake_status(engine, run_id, config), run_id)
            engaged = await brake_status(engine, run_id, config)
            assert engaged.engaged is True
            with pytest.raises(ValueError, match="already engaged"):
                await engage_brake(service, engaged, run_id)
            messages = (await service.list_messages(run_id=run_id)).item["messages"]
            assert len([m for m in messages if m["kind"] == "question"]) == 1
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_cost_wins_when_both_limits_are_reached(self, tmp_path, frozen_clock):
        service, hunt, engine, run_id = await _make(tmp_path)
        try:
            config = _config()
            await _run_one_turn(service, run_id, trigger="task_result", cost=2.5)
            await _run_one_turn(service, run_id, trigger="task_result", cost=2.5)
            status = await brake_status(engine, run_id, config)
            assert (status.due, status.turns_without_human, status.spent_usd) == ("cost", 2, 5.0)
            change = await engage_brake(service, status, run_id)
            assert change.item["payload"] == {"brake": "cost"}
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_engage_prefers_cost_over_a_stale_turns_due(self, tmp_path, frozen_clock):
        service, hunt, engine, run_id = await _make(tmp_path)
        try:
            stale = BrakeStatus(
                engaged=False,
                question_id=None,
                due="turns",
                spent_usd=5.0,
                cost_limit_usd=5.0,
                turns_without_human=99,
            )
            change = await engage_brake(service, stale, run_id)
            assert change.item["payload"] == {"brake": "cost"}
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_turns_brake_text_states_the_count(self, tmp_path, frozen_clock):
        service, hunt, engine, run_id = await _make(tmp_path)
        try:
            config = _config()
            for _ in range(3):
                await _run_one_turn(service, run_id, trigger="task_result", cost=0.25)
            change = await engage_brake(service, await brake_status(engine, run_id, config), run_id)
            assert change.item["payload"] == {"brake": "turns"}
            assert "3 turns ran without a human" in change.item["body"]
        finally:
            await engine.dispose()


class TestEngageTextUnknownCost:
    @pytest.mark.asyncio
    async def test_unknown_cost_turns_make_the_text_say_known_cost(
        self, tmp_path, frozen_clock
    ):
        service, hunt, engine, run_id = await _make(tmp_path)
        try:
            config = _config()
            await _run_one_turn(service, run_id, cost=5.0, cost_unknown_calls=2)
            change = await engage_brake(service, await brake_status(engine, run_id, config), run_id)
            assert "known cost" in change.item["body"]
            assert "so the real spend may be higher" in change.item["body"]
            assert "$5.00" in change.item["body"]
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_fully_priced_turns_do_not_claim_unknown_cost(
        self, tmp_path, frozen_clock
    ):
        service, hunt, engine, run_id = await _make(tmp_path)
        try:
            config = _config()
            await _run_one_turn(service, run_id, cost=5.0, cost_unknown_calls=0)
            change = await engage_brake(service, await brake_status(engine, run_id, config), run_id)
            assert "known cost" not in change.item["body"]
        finally:
            await engine.dispose()
