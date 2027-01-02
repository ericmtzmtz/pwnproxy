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
from pwnproxy.services.hunt.storage import HuntApprovalORM, HuntRunORM, HuntStorage
from pwnproxy.services.pwnagent import service as pwnagent_service_module
from pwnproxy.services.pwnagent.brake import (
    COST_BRAKE_NOTICE_MARK,
    BrakeStatus,
    SuggestStopResult,
    brake_status,
    engage_brake,
    post_cost_brake_notice,
    record_suggest_stop,
)
from pwnproxy.services.pwnagent.config import PwnAgentConfig
from pwnproxy.services.pwnagent.contracts import AUTOMATIC_TRIGGERS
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


async def _set_run_limits(engine, run_id: str, run_limits: dict | None) -> None:
    """Write the run's own limits column (``hunt_runs.run_limits``) directly,
    as the launch does (JSON text or NULL)."""
    import json

    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with factory() as session:
        row = await session.get(HuntRunORM, run_id)
        assert row is not None
        row.run_limits = None if run_limits is None else json.dumps(run_limits)
        await session.commit()


async def _set_run_mode(engine, run_id: str, run_mode: str | None) -> None:
    """Write ``hunt_runs.run_mode`` directly, as the launch does."""
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with factory() as session:
        row = await session.get(HuntRunORM, run_id)
        assert row is not None
        row.run_mode = run_mode
        await session.commit()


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
    @pytest.mark.parametrize("trigger", sorted(AUTOMATIC_TRIGGERS))
    async def test_every_automatic_trigger_counts(self, tmp_path, frozen_clock, trigger):
        """Point 7: ``brake.py`` counts exactly ``AUTOMATIC_TRIGGERS``."""
        service, hunt, engine, run_id = await _make(tmp_path)
        try:
            config = _config()
            await _run_one_turn(service, run_id, trigger=trigger, cost=0.25)
            status = await brake_status(engine, run_id, config)
            assert status.turns_without_human == 1
        finally:
            await engine.dispose()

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


# ── suggest_stop measure (D19): the orchestrator's own judgement ─────────────


async def _messages_of(service: PwnAgentService, run_id: str) -> list[dict]:
    return (await service.list_messages(run_id=run_id)).item["messages"]


class TestSuggestStopBrake:
    @pytest.mark.asyncio
    async def test_first_suggestion_posts_a_marker_and_engages_nothing(self, tmp_path, frozen_clock):
        service, hunt, engine, run_id = await _make(tmp_path)
        try:
            result = await record_suggest_stop(service, run_id, "same 404 three turns in a row")
            messages = await _messages_of(service, run_id)
            assert result == SuggestStopResult(
                engaged=False,
                consecutive=False,
                question_id=None,
                marker_id=messages[0]["id"],
                previous_reason=None,
            )
            assert (
                messages[0]["author_kind"],
                messages[0]["author"],
                messages[0]["kind"],
                messages[0]["payload"],
                messages[0]["body"],
            ) == (
                "agent",
                "orchestrator",
                "text",
                {"suggest_stop": "same 404 three turns in a row"},
                "Stop suggestion recorded (1 of 2): a second consecutive suggest_stop "
                "action is required before a human is asked to decide. "
                "Reason: same 404 three turns in a row",
            )
            status = await brake_status(engine, run_id, _config())
            assert (status.engaged, status.question_id, status.due) == (False, None, None)
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_second_consecutive_suggestion_engages_the_brake(self, tmp_path, frozen_clock):
        service, hunt, engine, run_id = await _make(tmp_path)
        try:
            await record_suggest_stop(service, run_id, "first: nothing answered")
            result = await record_suggest_stop(service, run_id, "second: still nothing")
            messages = await _messages_of(service, run_id)
            questions = [m for m in messages if m["kind"] == "question"]
            assert result == SuggestStopResult(
                engaged=True,
                consecutive=True,
                question_id=questions[0]["id"],
                marker_id=None,
                previous_reason="first: nothing answered",
            )
            assert (
                questions[0]["author_kind"],
                questions[0]["author"],
                questions[0]["payload"],
                questions[0]["body"],
            ) == (
                "system",
                "system",
                {"brake": "suggest_stop"},
                "Brake: the orchestrator suggested stopping this run twice in a row "
                'with no other action in between. First suggestion: "first: nothing answered". '
                'Second suggestion: "second: still nothing". '
                "Reply to this question to continue the run.",
            )
            status = await brake_status(engine, run_id, _config())
            assert (status.engaged, status.question_id, status.due) == (True, questions[0]["id"], None)
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_an_intervening_normal_action_resets_the_count(self, tmp_path, frozen_clock):
        """Suggest, then an ordinary orchestrator action (a note), then suggest
        again: the second suggestion counts as a FIRST, not a consecutive one."""
        service, hunt, engine, run_id = await _make(tmp_path)
        try:
            await record_suggest_stop(service, run_id, "stuck")
            await service.post_message(
                run_id, author_kind="agent", author="orchestrator", kind="text", body="trying another host"
            )
            result = await record_suggest_stop(service, run_id, "still stuck")
            messages = await _messages_of(service, run_id)
            assert (result.engaged, result.consecutive, result.previous_reason) == (False, False, None)
            assert [m["kind"] for m in messages] == ["text", "text", "text"]
            assert messages[2]["payload"] == {"suggest_stop": "still stuck"}
            assert (await brake_status(engine, run_id, _config())).engaged is False
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_an_intervening_created_task_resets_the_count(self, tmp_path, frozen_clock):
        service, hunt, engine, run_id = await _make(tmp_path)
        try:
            await record_suggest_stop(service, run_id, "stuck")
            await service.create_task(
                run_id, title="new angle", role="api-audit", created_by="agent:orchestrator"
            )
            result = await record_suggest_stop(service, run_id, "still stuck")
            assert (result.engaged, result.consecutive, result.previous_reason) == (False, False, None)
            assert [m for m in await _messages_of(service, run_id) if m["kind"] == "question"] == []
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_a_human_answer_makes_the_next_suggestion_a_first(self, tmp_path, frozen_clock):
        service, hunt, engine, run_id = await _make(tmp_path)
        try:
            await record_suggest_stop(service, run_id, "first")
            engaged = await record_suggest_stop(service, run_id, "second")
            await service.post_human_message(
                run_id, participant="eric", text="keep going", in_reply_to=engaged.question_id
            )
            result = await record_suggest_stop(service, run_id, "third attempt")
            assert (result.engaged, result.consecutive, result.previous_reason) == (False, False, None)
            assert result.marker_id is not None
            assert (await brake_status(engine, run_id, _config())).engaged is False
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_a_suggestion_while_already_engaged_posts_nothing_new(
        self, tmp_path, frozen_clock
    ):
        service, hunt, engine, run_id = await _make(tmp_path)
        try:
            await record_suggest_stop(service, run_id, "first")
            engaged = await record_suggest_stop(service, run_id, "second")
            again = await record_suggest_stop(service, run_id, "third")
            messages = await _messages_of(service, run_id)
            assert again == SuggestStopResult(
                engaged=True,
                consecutive=False,
                question_id=engaged.question_id,
                marker_id=None,
                previous_reason=None,
            )
            assert len([m for m in messages if m["kind"] == "question"]) == 1
            assert len([m for m in messages if m.get("payload") and "suggest_stop" in m["payload"]]) == 1
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_engage_brake_refuses_a_suggest_stop_due(self, tmp_path, frozen_clock):
        service, hunt, engine, run_id = await _make(tmp_path)
        try:
            stale = BrakeStatus(
                engaged=False,
                question_id=None,
                due="suggest_stop",
                spent_usd=0.0,
                cost_limit_usd=5.0,
                turns_without_human=0,
            )
            with pytest.raises(ValueError, match="suggest_stop"):
                await engage_brake(service, stale, run_id)
            assert await _messages_of(service, run_id) == []
        finally:
            await engine.dispose()


# ── plain human message as an answer (bug: brake stuck after "continúa") ─────


async def _cold_brake_by_turns(service: PwnAgentService, engine, run_id: str) -> int:
    """Drive the run to a due ``turns`` brake and post its question.

    Returns the brake question's message id.
    """
    config = _config()
    for _ in range(3):
        await _run_one_turn(service, run_id, trigger="task_result", cost=0.25)
    status = await brake_status(engine, run_id, config)
    assert (status.due, status.engaged) == ("turns", False)
    change = await engage_brake(service, status, run_id)
    return int(change.item["id"])


class TestPlainMessageAnswer:
    @pytest.mark.asyncio
    async def test_a_plain_human_message_lifts_a_turns_brake(self, tmp_path, frozen_clock):
        """The real run: the person typed in the chat (in_reply_to null)."""
        service, hunt, engine, run_id = await _make(tmp_path)
        try:
            question_id = await _cold_brake_by_turns(service, engine, run_id)
            status = await brake_status(engine, run_id, _config())
            assert (status.engaged, status.question_id) == (True, question_id)

            message = (
                await service.post_human_message(run_id, participant="eric", text="continúa")
            ).message.item
            assert message["in_reply_to"] is None

            status = await brake_status(engine, run_id, _config())
            assert (status.engaged, status.question_id) == (False, None)
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_a_plain_human_message_lifts_a_suggest_stop_brake(self, tmp_path, frozen_clock):
        service, hunt, engine, run_id = await _make(tmp_path)
        try:
            await record_suggest_stop(service, run_id, "first")
            engaged = await record_suggest_stop(service, run_id, "second")
            assert engaged.question_id is not None
            await service.post_human_message(run_id, participant="eric", text="continúa")
            status = await brake_status(engine, run_id, _config())
            assert (status.engaged, status.question_id) == (False, None)
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_a_message_older_than_the_question_never_lifts_it(
        self, tmp_path, frozen_clock
    ):
        service, hunt, engine, run_id = await _make(tmp_path)
        try:
            question_id = await _cold_brake_by_turns(service, engine, run_id)
            # A human message with a LOWER id than the question (a row that
            # predates it) must not count: the question is still open.
            factory = async_sessionmaker(engine, expire_on_commit=False)
            from pwnproxy.services.pwnagent.storage import HuntMessageORM

            async with factory() as session:
                session.add(
                    HuntMessageORM(
                        id=question_id - 1,
                        run_id=run_id,
                        ts=frozen_clock(),
                        author_kind="human",
                        author="eric",
                        kind="text",
                        body="earlier",
                        payload=None,
                        in_reply_to=None,
                        task_id=None,
                    )
                )
                await session.commit()
            status = await brake_status(engine, run_id, _config())
            assert (status.engaged, status.question_id) == (True, question_id)
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_a_human_message_of_another_run_never_lifts_it(self, tmp_path, frozen_clock):
        service, hunt, engine, run_id = await _make(tmp_path)
        try:
            question_id = await _cold_brake_by_turns(service, engine, run_id)
            other_run_id = (await hunt.create_run()).item["id"]
            await service.post_human_message(other_run_id, participant="eric", text="continúa")
            status = await brake_status(engine, run_id, _config())
            assert (status.engaged, status.question_id) == (True, question_id)
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("author_kind", "author"),
        [("agent", "api-audit"), ("system", "system"), ("external", "external:cli")],
    )
    async def test_a_non_human_message_never_lifts_it(
        self, tmp_path, frozen_clock, author_kind, author
    ):
        service, hunt, engine, run_id = await _make(tmp_path)
        try:
            question_id = await _cold_brake_by_turns(service, engine, run_id)
            await service.post_message(
                run_id, author_kind=author_kind, author=author, kind="text", body="continúa"
            )
            status = await brake_status(engine, run_id, _config())
            assert (status.engaged, status.question_id) == (True, question_id)
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_a_second_turns_brake_after_the_first_was_lifted_needs_a_new_answer(
        self, tmp_path, frozen_clock
    ):
        """A message lifts only the questions older than it: a question
        posted AFTER the message is open again until another answer."""
        service, hunt, engine, run_id = await _make(tmp_path)
        try:
            first_question_id = await _cold_brake_by_turns(service, engine, run_id)
            await service.post_human_message(run_id, participant="eric", text="continúa")
            assert (await brake_status(engine, run_id, _config())).engaged is False

            # Claim the human_message turn the plain message enqueued (it is
            # the newest human signal), then three automatic turns bring the
            # measure to the limit again.
            claimed = await service.claim_turn()
            assert claimed is not None
            assert claimed.item["trigger"] == "human_message"
            await service.finish_turn(claimed.item["id"], state="done", cost=0.25)
            assert (await brake_status(engine, run_id, _config())).turns_without_human == 0
            for _ in range(3):
                await _run_one_turn(service, run_id, trigger="task_result", cost=0.25)
            due = await brake_status(engine, run_id, _config())
            assert (due.engaged, due.due) == (False, "turns")
            second_question = await engage_brake(service, due, run_id)
            second_question_id = int(second_question.item["id"])
            assert second_question_id > first_question_id

            status = await brake_status(engine, run_id, _config())
            assert (status.engaged, status.question_id) == (True, second_question_id)
            # A NEW message (after the second question) lifts it.
            await service.post_human_message(run_id, participant="eric", text="sigue")
            status = await brake_status(engine, run_id, _config())
            assert (status.engaged, status.question_id) == (False, None)
        finally:
            await engine.dispose()


class TestCostBrakeNeedsReply:
    @pytest.mark.asyncio
    async def test_a_plain_message_leaves_a_cost_brake_open_and_unconfirmed(
        self, tmp_path, frozen_clock
    ):
        service, hunt, engine, run_id = await _make(tmp_path)
        try:
            config = _config()
            await _run_one_turn(service, run_id, cost=5.0)
            question = await engage_brake(service, await brake_status(engine, run_id, config), run_id)
            question_id = int(question.item["id"])

            await service.post_human_message(run_id, participant="eric", text="continúa")

            status = await brake_status(engine, run_id, config)
            assert (status.engaged, status.question_id, status.cost_limit_usd) == (
                True,
                question_id,
                5.0,
            )
        finally:
            await engine.dispose()


class TestCostBrakeNotice:
    @pytest.mark.asyncio
    async def test_a_plain_message_on_a_cost_brake_gets_exactly_one_notice(
        self, tmp_path, frozen_clock
    ):
        service, hunt, engine, run_id = await _make(tmp_path)
        try:
            config = _config()
            await _run_one_turn(service, run_id, cost=5.0)
            question = await engage_brake(service, await brake_status(engine, run_id, config), run_id)
            question_id = int(question.item["id"])
            message = (
                await service.post_human_message(run_id, participant="eric", text="continúa")
            ).message.item

            posted = await post_cost_brake_notice(service, run_id, config)
            assert posted == [message["id"]]
            # A second call does NOT duplicate the notice.
            assert await post_cost_brake_notice(service, run_id, config) == []

            messages = await _messages_of(service, run_id)
            notices = [
                m
                for m in messages
                if m["author_kind"] == "system"
                and m["kind"] == "system"
                and isinstance(m.get("payload"), dict)
                and m["payload"].get("mark") == COST_BRAKE_NOTICE_MARK
            ]
            assert len(notices) == 1
            assert notices[0]["author"] == "system"
            assert notices[0]["payload"] == {
                "mark": COST_BRAKE_NOTICE_MARK,
                "question_id": question_id,
                "for_message_id": message["id"],
            }
            body = notices[0]["body"]
            assert "$5.00" in body
            assert f"question #{question_id}" in body
            assert "cost limit" in body
            assert "still stopped" in body
            # The brake stays engaged and the limit did not move.
            status = await brake_status(engine, run_id, config)
            assert (status.engaged, status.question_id, status.cost_limit_usd) == (
                True,
                question_id,
                5.0,
            )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_no_notice_without_a_plain_message(self, tmp_path, frozen_clock):
        service, hunt, engine, run_id = await _make(tmp_path)
        try:
            config = _config()
            await _run_one_turn(service, run_id, cost=5.0)
            await engage_brake(service, await brake_status(engine, run_id, config), run_id)
            assert await post_cost_brake_notice(service, run_id, config) == []
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_no_notice_on_a_turns_brake(self, tmp_path, frozen_clock):
        service, hunt, engine, run_id = await _make(tmp_path)
        try:
            await _cold_brake_by_turns(service, engine, run_id)
            await service.post_human_message(run_id, participant="eric", text="continúa")
            assert await post_cost_brake_notice(service, run_id, _config()) == []
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_an_explicit_reply_on_a_cost_brake_works_and_needs_no_notice(
        self, tmp_path, frozen_clock
    ):
        service, hunt, engine, run_id = await _make(tmp_path)
        try:
            config = _config()
            await _run_one_turn(service, run_id, cost=5.0)
            question = await engage_brake(service, await brake_status(engine, run_id, config), run_id)
            await service.post_human_message(
                run_id, participant="eric", text="continue", in_reply_to=question.item["id"]
            )
            status = await brake_status(engine, run_id, config)
            assert (status.cost_limit_usd, status.engaged, status.due) == (10.0, False, None)
            assert await post_cost_brake_notice(service, run_id, config) == []
        finally:
            await engine.dispose()


# ── runs with their own limits (hunt_runs.run_limits) ───────────────────────


class TestRunWithOwnLimits:
    @pytest.mark.asyncio
    async def test_a_run_with_its_own_cost_limit_never_trips_the_old_cost_brake(
        self, tmp_path, frozen_clock
    ):
        """Its own limit will pause it: spend over ``max_cost_per_run_usd``
        (5.0) is not due "cost" any more, and ``cost_limit_usd`` is the run's
        own ``run_limits["cost_usd"]`` (2.5), not the config figure."""
        service, hunt, engine, run_id = await _make(tmp_path)
        try:
            await _set_run_limits(
                engine,
                run_id,
                {
                    "cost_usd": 2.5,
                    "duration_s": 14400,
                    "llm_calls": 1000,
                    "requests_per_host": 1000,
                    "idle_turns": 5,
                },
            )
            await _run_one_turn(service, run_id, cost=2.5)
            await _run_one_turn(service, run_id, cost=2.5)
            status = await brake_status(engine, run_id, _config())
            assert status == BrakeStatus(
                engaged=False,
                question_id=None,
                due=None,
                spent_usd=5.0,
                cost_limit_usd=2.5,
                turns_without_human=0,
            )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_the_same_run_still_trips_the_turns_brake(self, tmp_path, frozen_clock):
        """The run's own cost limit retires the cost brake only: ``turns``
        is unchanged and still due at three automatic turns."""
        service, hunt, engine, run_id = await _make(tmp_path)
        try:
            await _set_run_limits(
                engine,
                run_id,
                {
                    "cost_usd": 0.5,
                    "duration_s": 14400,
                    "llm_calls": 1000,
                    "requests_per_host": 1000,
                    "idle_turns": 5,
                },
            )
            for _ in range(3):
                await _run_one_turn(service, run_id, trigger="task_result", cost=0.25)
            status = await brake_status(engine, run_id, _config())
            assert (status.due, status.turns_without_human, status.spent_usd) == (
                "turns",
                3,
                0.75,
            )
            assert status.cost_limit_usd == 0.5
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_a_run_without_limits_still_trips_the_cost_brake(
        self, tmp_path, frozen_clock
    ):
        """The control: the same spend on a run whose ``run_limits`` is NULL
        keeps today's behaviour -- due "cost" at the config limit."""
        service, hunt, engine, run_id = await _make(tmp_path)
        try:
            await _set_run_limits(engine, run_id, None)
            await _run_one_turn(service, run_id, cost=2.5)
            await _run_one_turn(service, run_id, cost=2.5)
            status = await brake_status(engine, run_id, _config())
            assert (status.due, status.spent_usd, status.cost_limit_usd) == ("cost", 5.0, 5.0)
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_an_already_open_cost_question_keeps_engaged(self, tmp_path, frozen_clock):
        """A cost question asked BEFORE the limits were stored stays open
        (``engaged``) with the run's own limit figure."""
        service, hunt, engine, run_id = await _make(tmp_path)
        try:
            config = _config()
            await _run_one_turn(service, run_id, cost=5.0)
            question = await engage_brake(
                service, await brake_status(engine, run_id, config), run_id
            )
            await _set_run_limits(
                engine,
                run_id,
                {
                    "cost_usd": 2.5,
                    "duration_s": 14400,
                    "llm_calls": 1000,
                    "requests_per_host": 1000,
                    "idle_turns": 5,
                },
            )
            status = await brake_status(engine, run_id, config)
            assert (status.engaged, status.question_id, status.due, status.cost_limit_usd) == (
                True,
                int(question.item["id"]),
                None,
                2.5,
            )
        finally:
            await engine.dispose()


# ── a run-mode run with its own idle_turns retires the turns brake ───────────


class TestRunModeRetiresTurnsBrake:
    @pytest.mark.asyncio
    @pytest.mark.parametrize("mode", ["ask_me", "yolo"])
    async def test_a_run_mode_run_with_idle_turns_never_trips_the_turns_brake(
        self, tmp_path, frozen_clock, mode
    ):
        """Three automatic turns (the config limit) are NOT due "turns": the
        supervisor pauses the run with ``by="limit"``/``reason="idle_turns"``."""
        service, hunt, engine, run_id = await _make(tmp_path)
        try:
            await _set_run_mode(engine, run_id, mode)
            await _set_run_limits(
                engine,
                run_id,
                {
                    "cost_usd": 0.5,
                    "duration_s": 14400,
                    "llm_calls": 1000,
                    "requests_per_host": 1000,
                    "idle_turns": 5,
                },
            )
            for _ in range(3):
                await _run_one_turn(service, run_id, trigger="task_result", cost=0.25)
            status = await brake_status(engine, run_id, _config())
            assert (status.due, status.turns_without_human, status.spent_usd) == (
                None,
                3,
                0.75,
            )
            assert status.cost_limit_usd == 0.5
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_a_run_without_a_mode_keeps_the_turns_brake(self, tmp_path, frozen_clock):
        """``run_mode`` NULL (older run): the turns brake is unchanged."""
        service, hunt, engine, run_id = await _make(tmp_path)
        try:
            await _set_run_mode(engine, run_id, None)
            await _set_run_limits(
                engine,
                run_id,
                {
                    "cost_usd": 0.5,
                    "duration_s": 14400,
                    "llm_calls": 1000,
                    "requests_per_host": 1000,
                    "idle_turns": 5,
                },
            )
            for _ in range(3):
                await _run_one_turn(service, run_id, trigger="task_result", cost=0.25)
            status = await brake_status(engine, run_id, _config())
            assert (status.due, status.turns_without_human) == ("turns", 3)
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_a_supervised_run_keeps_the_turns_brake(self, tmp_path, frozen_clock):
        """``run_mode = "supervised"``: same as today, the turns brake still trips."""
        service, hunt, engine, run_id = await _make(tmp_path)
        try:
            await _set_run_mode(engine, run_id, "supervised")
            await _set_run_limits(
                engine,
                run_id,
                {
                    "cost_usd": 0.5,
                    "duration_s": 14400,
                    "llm_calls": 1000,
                    "requests_per_host": 1000,
                    "idle_turns": 5,
                },
            )
            for _ in range(3):
                await _run_one_turn(service, run_id, trigger="task_result", cost=0.25)
            status = await brake_status(engine, run_id, _config())
            assert (status.due, status.turns_without_human) == ("turns", 3)
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_a_run_mode_run_without_idle_turns_still_trips_the_turns_brake(
        self, tmp_path, frozen_clock
    ):
        """``run_mode = "yolo"`` but no own ``idle_turns`` (a pre-limit row):
        the turns brake is the only limit there is, so it still trips."""
        service, hunt, engine, run_id = await _make(tmp_path)
        try:
            await _set_run_mode(engine, run_id, "yolo")
            await _set_run_limits(engine, run_id, {"cost_usd": 0.5})
            for _ in range(3):
                await _run_one_turn(service, run_id, trigger="task_result", cost=0.25)
            status = await brake_status(engine, run_id, _config())
            assert (status.due, status.turns_without_human) == ("turns", 3)
        finally:
            await engine.dispose()

