"""Contract tests for :mod:`pwnproxy.services.pwnagent.service` (D3-D10, task 2.3).

Every test runs over a real temporary SQLite ``hunt.db`` shared by BOTH
:class:`~pwnproxy.services.hunt.service.HuntService` (to create a real run to
attach pwnagent rows to, and to read back the hunt events a mutation
mirrored) and :class:`~pwnproxy.services.pwnagent.service.PwnAgentService`
under test -- the same one-file, two-schema arrangement D1 requires in
production.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from pwnproxy.services.hunt import service as hunt_service_module
from pwnproxy.services.hunt.sanitize import FieldTooLarge
from pwnproxy.services.hunt.service import HuntRunNotFound, HuntService
from pwnproxy.services.hunt.storage import HuntStorage
from pwnproxy.services.pwnagent import service as pwnagent_service_module
from pwnproxy.services.pwnagent.contracts import InvalidTaskTransition
from pwnproxy.services.pwnagent.service import (
    PwnAgentMessageNotFound,
    PwnAgentParticipantConflict,
    PwnAgentRunTerminal,
    PwnAgentService,
    PwnAgentTaskNotFound,
    PwnAgentTurnConflict,
    PwnAgentTurnNotFound,
)
from pwnproxy.services.pwnagent.storage import HuntTurnORM, PwnAgentStorage


class _Clock:
    """Deterministic ``utc_now_iso``; see ``tests/hunt/test_service.py``'s
    own copy of this class for the full rationale (anchored to the real wall
    clock, strictly ascending, never a hardcoded literal date)."""

    def __init__(self) -> None:
        self.calls = 0
        self._base = datetime.now(UTC).replace(microsecond=0)

    def __call__(self) -> str:
        self.calls += 1
        return self.iso(self.calls)

    def iso(self, n: int) -> str:
        """The exact string the ``n``-th call returned (or will return)."""
        return (self._base + timedelta(seconds=n)).isoformat()


@pytest.fixture
def frozen_clock(monkeypatch):
    """Patches BOTH services' own ``utc_now_iso`` name to the SAME clock, so
    a hunt-run timestamp and a pwnagent-row timestamp created moments apart
    in one test are still deterministic relative to each other."""
    clock = _Clock()
    monkeypatch.setattr(pwnagent_service_module, "utc_now_iso", clock)
    monkeypatch.setattr(hunt_service_module, "utc_now_iso", clock)
    return clock


async def _make_service(tmp_path) -> tuple[PwnAgentService, HuntService, object]:
    engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'hunt.db').as_posix()}")
    await HuntStorage(engine).create_table()
    await PwnAgentStorage(engine).create_table()
    return PwnAgentService(engine), HuntService(engine), engine


async def _make_run(hunt_service: HuntService) -> str:
    return (await hunt_service.create_run()).item["id"]


# ── Rejected actions (D5) ────────────────────────────────────────────────────


class TestLogRejectedAction:
    @pytest.mark.asyncio
    async def test_rejection_without_a_turn_publishes_null_turn_id(self, tmp_path, frozen_clock):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            detail = "orchestrator_rejected: note: invalid action: text is required"
            change = await service.log_rejected_action(run_id, detail=detail)
            assert [event["payload"] for event in change.events] == [
                {"detail": detail, "turn_id": None}
            ]
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_rejection_during_a_running_turn_publishes_its_exact_id(
        self, tmp_path, frozen_clock
    ):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            await service.enqueue_turn(run_id, trigger="kickoff")
            turn_id = (await service.claim_turn()).item["id"]
            detail = "orchestrator_rejected: note: invalid action: text is required"
            change = await service.log_rejected_action(run_id, detail=detail)
            assert [event["payload"] for event in change.events] == [
                {"detail": detail, "turn_id": turn_id}
            ]
        finally:
            await engine.dispose()


# ── Turns (D4) ───────────────────────────────────────────────────────────────


class TestEnqueueTurn:
    @pytest.mark.asyncio
    async def test_first_call_creates_a_queued_turn_and_emits_progress(
        self, tmp_path, frozen_clock
    ):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            change = await service.enqueue_turn(run_id, trigger="kickoff")
            assert (change.item, len(change.events)) == (
                {
                    "id": change.item["id"],
                    "run_id": run_id,
                    "state": "queued",
                    "trigger": "kickoff",
                    "trigger_ref": None,
                    "created_at": frozen_clock.iso(2),
                    "started_at": None,
                    "ended_at": None,
                    "cost": None,
                    "cost_unknown_calls": 0,
                    "llm_calls": 0,
                    "model": None,
                    "error": None,
                    "cancel_requested": False,
                },
                1,
            )
            assert change.events[0]["event_type"] == "progress"
            assert change.events[0]["role"] == "orchestrator"
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_trigger_ref_is_stored(self, tmp_path, frozen_clock):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            change = await service.enqueue_turn(
                run_id, trigger="human_message", trigger_ref="42"
            )
            assert change.item["trigger_ref"] == "42"
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_second_call_before_claim_coalesces_into_the_existing_turn(
        self, tmp_path, frozen_clock
    ):
        """D4: a second ``queued`` turn for the same run is never created --
        the caller gets back the SAME row, unchanged, and no new hunt event
        is emitted (coalescing is not a mutation)."""
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            first = await service.enqueue_turn(run_id, trigger="kickoff")
            second = await service.enqueue_turn(run_id, trigger="human_message", trigger_ref="7")
            assert (second.item, second.events) == (first.item, ())
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_a_different_run_gets_its_own_queued_turn(self, tmp_path, frozen_clock):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_a = await _make_run(hunt)
            run_b = await _make_run(hunt)
            turn_a = await service.enqueue_turn(run_a, trigger="kickoff")
            turn_b = await service.enqueue_turn(run_b, trigger="kickoff")
            assert turn_a.item["id"] != turn_b.item["id"]
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_after_the_queued_turn_is_claimed_a_new_one_can_be_queued(
        self, tmp_path, frozen_clock
    ):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            first = await service.enqueue_turn(run_id, trigger="kickoff")
            await service.claim_turn()
            second = await service.enqueue_turn(run_id, trigger="human_message")
            assert second.item["id"] != first.item["id"]
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_unknown_trigger_raises_value_error(self, tmp_path, frozen_clock):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            with pytest.raises(ValueError, match="trigger"):
                await service.enqueue_turn(run_id, trigger="not-a-real-trigger")
        finally:
            await engine.dispose()


class TestClaimTurn:
    @pytest.mark.asyncio
    async def test_returns_none_when_nothing_is_queued(self, tmp_path, frozen_clock):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            assert await service.claim_turn() is None
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_claims_the_oldest_queued_turn_session_wide(self, tmp_path, frozen_clock):
        """Session-wide: the two runs' own queued turns are both candidates,
        and the OLDER one (created first) wins regardless of which run it
        belongs to."""
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_a = await _make_run(hunt)
            run_b = await _make_run(hunt)
            older = await service.enqueue_turn(run_a, trigger="kickoff")
            await service.enqueue_turn(run_b, trigger="kickoff")
            claimed = await service.claim_turn()
            assert claimed is not None
            assert claimed.item["id"] == older.item["id"]
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_moves_state_to_running_and_sets_started_at_and_emits_progress(
        self, tmp_path, frozen_clock
    ):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            await service.enqueue_turn(run_id, trigger="kickoff")
            claimed = await service.claim_turn()
            assert claimed is not None
            assert (claimed.item["state"], claimed.item["started_at"] is not None) == (
                "running",
                True,
            )
            assert len(claimed.events) == 1
            assert claimed.events[0]["event_type"] == "progress"
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_a_second_claim_with_nothing_left_queued_returns_none(
        self, tmp_path, frozen_clock
    ):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            await service.enqueue_turn(run_id, trigger="kickoff")
            await service.claim_turn()
            assert await service.claim_turn() is None
        finally:
            await engine.dispose()


class TestFinishTurn:
    @pytest.mark.asyncio
    async def test_done_sets_ended_at_cost_and_model_and_emits_progress(
        self, tmp_path, frozen_clock
    ):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            await service.enqueue_turn(run_id, trigger="kickoff")
            turn_id = (await service.claim_turn()).item["id"]
            change = await service.finish_turn(
                turn_id, state="done", cost=0.12, model="claude-sonnet-5"
            )
            assert (
                change.item["state"],
                change.item["cost"],
                change.item["model"],
                change.item["error"],
                change.item["ended_at"] is not None,
            ) == ("done", 0.12, "claude-sonnet-5", None, True)
            assert change.events[0]["event_type"] == "progress"
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_failed_sets_error_and_emits_error_event(self, tmp_path, frozen_clock):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            await service.enqueue_turn(run_id, trigger="kickoff")
            turn_id = (await service.claim_turn()).item["id"]
            change = await service.finish_turn(turn_id, state="failed", error="turn cost cap")
            assert (change.item["state"], change.item["error"]) == ("failed", "turn cost cap")
            assert change.events[0]["event_type"] == "error"
            assert change.events[0]["payload"]["error"] == "turn cost cap"
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_error_text_is_sanitized(self, tmp_path, frozen_clock):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            await service.enqueue_turn(run_id, trigger="kickoff")
            turn_id = (await service.claim_turn()).item["id"]
            change = await service.finish_turn(
                turn_id, state="failed", error="api_key=SECRET123"
            )
            assert change.item["error"] == "api_key=[redacted]"
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_unknown_turn_id_is_not_found(self, tmp_path, frozen_clock):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            with pytest.raises(PwnAgentTurnNotFound):
                await service.finish_turn(999_999, state="done")
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_finishing_a_queued_turn_is_conflict(self, tmp_path, frozen_clock):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            turn_id = (await service.enqueue_turn(run_id, trigger="kickoff")).item["id"]
            with pytest.raises(PwnAgentTurnConflict):
                await service.finish_turn(turn_id, state="done")
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_finishing_an_already_finished_turn_is_conflict(self, tmp_path, frozen_clock):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            await service.enqueue_turn(run_id, trigger="kickoff")
            turn_id = (await service.claim_turn()).item["id"]
            await service.finish_turn(turn_id, state="done")
            with pytest.raises(PwnAgentTurnConflict):
                await service.finish_turn(turn_id, state="done")
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_cancelled_is_a_legal_finish_target_and_records_unknown_calls(
        self, tmp_path, frozen_clock
    ):
        """The turn-base lot made ``cancelled`` a legal ``finish_turn``
        target (the stop path lands here): it records cost and the count
        of unpriced calls like any other ending, and mirrors as progress
        (a user stop is not an error)."""
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            await service.enqueue_turn(run_id, trigger="kickoff")
            turn_id = (await service.claim_turn()).item["id"]
            change = await service.finish_turn(
                turn_id, state="cancelled", cost=0.25, cost_unknown_calls=2
            )
            assert (
                change.item["state"],
                change.item["cost"],
                change.item["cost_unknown_calls"],
                change.item["ended_at"] is not None,
            ) == ("cancelled", 0.25, 2, True)
            assert change.events[0]["event_type"] == "progress"
            assert change.events[0]["payload"]["state"] == "cancelled"
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_negative_cost_unknown_calls_raises_value_error(
        self, tmp_path, frozen_clock
    ):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            await service.enqueue_turn(run_id, trigger="kickoff")
            turn_id = (await service.claim_turn()).item["id"]
            with pytest.raises(ValueError, match="cost_unknown_calls"):
                await service.finish_turn(
                    turn_id, state="done", cost_unknown_calls=-1
                )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_llm_calls_is_stored_and_published(self, tmp_path, frozen_clock):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            await service.enqueue_turn(run_id, trigger="kickoff")
            turn_id = (await service.claim_turn()).item["id"]
            assert (await service.get_turn(turn_id)).item["llm_calls"] == 0
            change = await service.finish_turn(
                turn_id, state="done", cost=0.25, cost_unknown_calls=1, llm_calls=4
            )
            assert change.item["llm_calls"] == 4
            assert (await service.get_turn(turn_id)).item["llm_calls"] == 4
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_negative_llm_calls_raises_value_error(self, tmp_path, frozen_clock):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            await service.enqueue_turn(run_id, trigger="kickoff")
            turn_id = (await service.claim_turn()).item["id"]
            with pytest.raises(ValueError, match="llm_calls"):
                await service.finish_turn(turn_id, state="done", llm_calls=-1)
            assert (await service.get_turn(turn_id)).item["state"] == "running"
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_completely_unknown_state_string_raises_value_error(
        self, tmp_path, frozen_clock
    ):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            await service.enqueue_turn(run_id, trigger="kickoff")
            turn_id = (await service.claim_turn()).item["id"]
            with pytest.raises(ValueError):
                await service.finish_turn(turn_id, state="not-a-real-state")
        finally:
            await engine.dispose()


class TestCheckpointTurn:
    @pytest.mark.asyncio
    async def test_checkpoints_a_running_turn_and_stamps_last_seen_at(
        self, tmp_path, frozen_clock
    ):
        """A running turn's metered figures land on the row with the checkpoint
        instant, and nothing else about the row moves (no state change, no
        ended_at, no hunt event, no system message)."""
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            await service.enqueue_turn(run_id, trigger="kickoff")
            turn_id = (await service.claim_turn()).item["id"]
            events_before = (
                await hunt.list_events(run_id=run_id)
            ).item["events"]
            messages_before = (await service.list_messages(run_id=run_id)).item["messages"]

            changed = await service.checkpoint_turn(
                turn_id, cost=0.25, cost_unknown_calls=2, llm_calls=4
            )

            assert changed is True
            turn = (await service.get_turn(turn_id)).item
            assert (
                turn["state"],
                turn["cost"],
                turn["cost_unknown_calls"],
                turn["llm_calls"],
                turn["ended_at"],
            ) == ("running", 0.25, 2, 4, None)
            # ``last_seen_at`` is not part of the published turn shape; read the
            # row directly to confirm the checkpoint instant was stamped, and
            # that it equals the newest tick of the frozen clock (the call
            # timestamping this checkpoint).
            async with async_sessionmaker(engine, expire_on_commit=False)() as db:
                row = await db.get(HuntTurnORM, turn_id)
            assert row is not None
            assert row.last_seen_at == frozen_clock.iso(frozen_clock.calls)
            # Silent by design: no system message, no hunt event.
            assert (
                (await service.list_messages(run_id=run_id)).item["messages"]
                == messages_before
            )
            assert (
                await hunt.list_events(run_id=run_id)
            ).item["events"] == events_before
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_checkpoint_on_a_finished_turn_changes_nothing(
        self, tmp_path, frozen_clock
    ):
        """A conditional ``UPDATE ... WHERE state = 'running'``: a turn that is
        already done/failed/cancelled is left exactly as it is and the answer
        is ``False``."""
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            await service.enqueue_turn(run_id, trigger="kickoff")
            turn_id = (await service.claim_turn()).item["id"]
            await service.finish_turn(
                turn_id, state="done", cost=1.0, cost_unknown_calls=1, llm_calls=9
            )
            finished = (await service.get_turn(turn_id)).item

            assert (
                await service.checkpoint_turn(
                    turn_id, cost=99.0, cost_unknown_calls=99, llm_calls=99
                )
            ) is False
            # Unknown turn id: same False, nothing created or raised.
            assert (
                await service.checkpoint_turn(
                    999_999, cost=1.0, cost_unknown_calls=1, llm_calls=1
                )
            ) is False
            assert (await service.get_turn(turn_id)).item == finished
        finally:
            await engine.dispose()


class TestGetTurn:
    @pytest.mark.asyncio
    async def test_unknown_turn_id_is_not_found(self, tmp_path, frozen_clock):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            with pytest.raises(PwnAgentTurnNotFound):
                await service.get_turn(999_999)
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_returns_the_turn(self, tmp_path, frozen_clock):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            created = await service.enqueue_turn(run_id, trigger="kickoff")
            fetched = await service.get_turn(created.item["id"])
            assert fetched.item == created.item
        finally:
            await engine.dispose()


# ── Tasks (D3) ───────────────────────────────────────────────────────────────


class TestCreateTask:
    @pytest.mark.asyncio
    async def test_creates_a_proposed_task_and_emits_progress_as_orchestrator(
        self, tmp_path, frozen_clock
    ):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            change = await service.create_task(
                run_id,
                title="Probe the export endpoint",
                role="pentest-discovery",
                created_by="agent:orchestrator",
            )
            assert (change.item, len(change.events)) == (
                {
                    "id": change.item["id"],
                    "run_id": run_id,
                    "title": "Probe the export endpoint",
                    "role": "pentest-discovery",
                    "role_version": None,
                    "host": None,
                    "question": None,
                    "hypothesis": None,
                    "request": None,
                    "expected": None,
                    "budget": None,
                    "status": "proposed",
                    "priority": 50,
                    "parent_id": None,
                    "created_by": "agent:orchestrator",
                    "created_at": frozen_clock.iso(2),
                    "updated_at": frozen_clock.iso(2),
                    "closed_at": None,
                    "summary": None,
                    "agent_state": None,
                    "report_id": None,
                    "evidence_task_ids": None,
                    "kind": "work",
                    "acceptance": None,
                    "criteria_result": None,
                    "candidate_id": None,
                    "review_requested": False,
                    "result": None,
                    "review": None,
                    "verdict": None,
                    "verdict_reasons": None,
                    # Lot 2b (board contract sections 1 and 2).
                    "depth": 0,
                    "proposal": None,
                    "discard_reason": None,
                    "waiting": None,
                    # Redispatch: the task is not blocked.
                    "can_redispatch": False,
                    "redispatch_blocked_reason": "Task is not blocked",
                },
                1,
            )
            assert (change.events[0]["role"], change.events[0]["event_type"]) == (
                "orchestrator",
                "progress",
            )
            assert change.events[0]["payload"]["created_by"] == "agent:orchestrator"
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_host_is_normalized(self, tmp_path, frozen_clock):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            change = await service.create_task(
                run_id,
                title="t",
                role="pentest-discovery",
                created_by="agent:orchestrator",
                host="HTTPS://APP.Acme.example:443/path",
            )
            assert change.item["host"] == "app.acme.example"
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_optional_fields_round_trip(self, tmp_path, frozen_clock):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            change = await service.create_task(
                run_id,
                title="t",
                role="api-audit",
                created_by="eric",
                role_version=3,
                question="Is /export IDOR-able?",
                hypothesis="h",
                request="r",
                expected="e",
                budget=0,
                priority=10,
                parent_id="parent-task-id",
            )
            assert (
                change.item["role_version"],
                change.item["question"],
                change.item["hypothesis"],
                change.item["request"],
                change.item["expected"],
                change.item["budget"],
                change.item["priority"],
                change.item["parent_id"],
            ) == (3, "Is /export IDOR-able?", "h", "r", "e", 0, 10, "parent-task-id")
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_question_is_sanitized(self, tmp_path, frozen_clock):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            change = await service.create_task(
                run_id,
                title="t",
                role="api-audit",
                created_by="agent:orchestrator",
                question="api_key=SECRET123",
            )
            assert change.item["question"] == "api_key=[redacted]"
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("field", "limit"),
        [
            ("title", 300),
            ("question", 2 * 1024),
            ("hypothesis", 2 * 1024),
            ("request", 2 * 1024),
            ("expected", 2 * 1024),
        ],
    )
    async def test_oversized_field_raises_field_too_large(
        self, tmp_path, frozen_clock, field, limit
    ):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            kwargs = {"title": "t", "role": "api-audit", "created_by": "agent:orchestrator"}
            kwargs[field] = "a" * (limit + 1)
            with pytest.raises(FieldTooLarge) as exc_info:
                await service.create_task(run_id, **kwargs)
            assert exc_info.value.field == field
        finally:
            await engine.dispose()


class TestPatchTask:
    @pytest.mark.asyncio
    async def test_status_transition_updates_status_closed_at_and_emits_progress(
        self, tmp_path, frozen_clock
    ):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            task_id = (
                await service.create_task(
                    run_id, title="t", role="pentest-discovery", created_by="agent:orchestrator"
                )
            ).item["id"]
            change = await service.patch_task(task_id, status="in_progress")
            assert (change.item["status"], change.item["closed_at"]) == ("in_progress", None)
            assert change.events[0]["event_type"] == "progress"
            assert change.events[0]["role"] == "discovery"
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_transition_to_discarded_sets_closed_at_and_emits_discarded(
        self, tmp_path, frozen_clock
    ):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            task_id = (
                await service.create_task(
                    run_id, title="t", role="chain-builder", created_by="agent:orchestrator"
                )
            ).item["id"]
            change = await service.patch_task(
                task_id, status="discarded", summary="not applicable"
            )
            assert (
                change.item["status"],
                change.item["summary"],
                change.item["closed_at"] is not None,
            ) == ("discarded", "not applicable", True)
            assert (change.events[0]["event_type"], change.events[0]["role"]) == (
                "discarded",
                "chain_builder",
            )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_illegal_transition_raises_invalid_task_transition(
        self, tmp_path, frozen_clock
    ):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            task_id = (
                await service.create_task(
                    run_id, title="t", role="api-audit", created_by="agent:orchestrator"
                )
            ).item["id"]
            with pytest.raises(InvalidTaskTransition):
                await service.patch_task(task_id, status="done")  # proposed -> done is illegal
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_patching_a_terminal_task_for_any_field_is_invalid_transition(
        self, tmp_path, frozen_clock
    ):
        """Terminal is terminal for EVERY field, not only ``status`` (the
        module docstring's own explicit claim)."""
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            task_id = (
                await service.create_task(
                    run_id, title="t", role="api-audit", created_by="agent:orchestrator"
                )
            ).item["id"]
            await service.patch_task(task_id, status="discarded")
            with pytest.raises(InvalidTaskTransition):
                await service.patch_task(task_id, summary="too late")
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_summary_only_patch_does_not_require_a_status(self, tmp_path, frozen_clock):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            task_id = (
                await service.create_task(
                    run_id, title="t", role="api-audit", created_by="agent:orchestrator"
                )
            ).item["id"]
            change = await service.patch_task(task_id, summary="still working on it")
            assert (change.item["status"], change.item["summary"]) == (
                "proposed",
                "still working on it",
            )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_agent_state_round_trips_as_json_and_is_sanitized(
        self, tmp_path, frozen_clock
    ):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            task_id = (
                await service.create_task(
                    run_id, title="t", role="api-audit", created_by="agent:orchestrator"
                )
            ).item["id"]
            change = await service.patch_task(
                task_id, agent_state={"step": 3, "api_key": "SECRET"}
            )
            assert change.item["agent_state"] == {"step": 3, "api_key": "[redacted]"}
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_oversized_summary_raises_field_too_large(self, tmp_path, frozen_clock):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            task_id = (
                await service.create_task(
                    run_id, title="t", role="api-audit", created_by="agent:orchestrator"
                )
            ).item["id"]
            with pytest.raises(FieldTooLarge) as exc_info:
                await service.patch_task(task_id, summary="a" * (8 * 1024 + 1))
            assert exc_info.value.field == "summary"
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_oversized_agent_state_raises_field_too_large(self, tmp_path, frozen_clock):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            task_id = (
                await service.create_task(
                    run_id, title="t", role="api-audit", created_by="agent:orchestrator"
                )
            ).item["id"]
            with pytest.raises(FieldTooLarge) as exc_info:
                await service.patch_task(task_id, agent_state={"blob": "a" * (64 * 1024 + 1)})
            assert exc_info.value.field == "agent_state"
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_unknown_task_id_is_not_found(self, tmp_path, frozen_clock):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            with pytest.raises(PwnAgentTaskNotFound):
                await service.patch_task("no-such-task", status="in_progress")
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_calling_with_nothing_to_change_raises_value_error(
        self, tmp_path, frozen_clock
    ):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            task_id = (
                await service.create_task(
                    run_id, title="t", role="api-audit", created_by="agent:orchestrator"
                )
            ).item["id"]
            with pytest.raises(ValueError, match="at least one"):
                await service.patch_task(task_id)
        finally:
            await engine.dispose()


class TestGetTask:
    @pytest.mark.asyncio
    async def test_unknown_task_id_is_not_found(self, tmp_path, frozen_clock):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            with pytest.raises(PwnAgentTaskNotFound):
                await service.get_task("no-such-task")
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_returns_the_task(self, tmp_path, frozen_clock):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            created = await service.create_task(
                run_id, title="t", role="api-audit", created_by="agent:orchestrator"
            )
            fetched = await service.get_task(created.item["id"])
            assert fetched.item == created.item
        finally:
            await engine.dispose()


class TestListTasks:
    @pytest.mark.asyncio
    async def test_oldest_first_scoped_to_one_run(self, tmp_path, frozen_clock):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_a = await _make_run(hunt)
            run_b = await _make_run(hunt)
            first = (
                await service.create_task(
                    run_a, title="first", role="api-audit", created_by="agent:orchestrator"
                )
            ).item["id"]
            second = (
                await service.create_task(
                    run_a, title="second", role="api-audit", created_by="agent:orchestrator"
                )
            ).item["id"]
            await service.create_task(
                run_b, title="other run", role="api-audit", created_by="agent:orchestrator"
            )
            change = await service.list_tasks(run_a)
            assert [task["id"] for task in change.item["tasks"]] == [first, second]
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_status_filter(self, tmp_path, frozen_clock):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            open_id = (
                await service.create_task(
                    run_id, title="open", role="api-audit", created_by="agent:orchestrator"
                )
            ).item["id"]
            closed_id = (
                await service.create_task(
                    run_id, title="closed", role="api-audit", created_by="agent:orchestrator"
                )
            ).item["id"]
            await service.patch_task(closed_id, status="discarded")
            change = await service.list_tasks(run_id, status="proposed")
            assert [task["id"] for task in change.item["tasks"]] == [open_id]
        finally:
            await engine.dispose()


# ── Messages (D3, D8, D9, D10) ───────────────────────────────────────────────


class TestPostMessage:
    @pytest.mark.asyncio
    async def test_agent_message_emits_progress_with_its_mapped_role(
        self, tmp_path, frozen_clock
    ):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            change = await service.post_message(
                run_id,
                author_kind="agent",
                author="exploit-validator",
                kind="text",
                body="confirmed the SSRF reaches the metadata endpoint",
            )
            assert (change.item, len(change.events)) == (
                {
                    "id": change.item["id"],
                    "run_id": run_id,
                    "ts": frozen_clock.iso(2),
                    "author_kind": "agent",
                    "author": "exploit-validator",
                    "kind": "text",
                    "body": "confirmed the SSRF reaches the metadata endpoint",
                    "payload": None,
                    "in_reply_to": None,
                    "task_id": None,
                },
                1,
            )
            assert (change.events[0]["role"], change.events[0]["payload"]["agent_role"]) == (
                "impact",
                "exploit-validator",
            )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    @pytest.mark.parametrize("author_kind", ["human", "system"])
    async def test_human_and_system_messages_are_attributed_to_orchestrator(
        self, tmp_path, frozen_clock, author_kind
    ):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            author = "eric" if author_kind == "human" else "system"
            change = await service.post_message(
                run_id, author_kind=author_kind, author=author, kind="text", body="hi"
            )
            assert change.events[0]["role"] == "orchestrator"
            assert "agent_role" not in change.events[0]["payload"]
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_session_level_message_never_emits_a_hunt_event(self, tmp_path, frozen_clock):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            change = await service.post_message(
                None, author_kind="human", author="eric", kind="text", body="hi everyone"
            )
            assert (change.item["run_id"], change.events) == (None, ())
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_body_is_sanitized(self, tmp_path, frozen_clock):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            change = await service.post_message(
                run_id,
                author_kind="human",
                author="eric",
                kind="text",
                body="api_key=SECRET123",
            )
            assert change.item["body"] == "api_key=[redacted]"
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_payload_round_trips_and_is_sanitized(self, tmp_path, frozen_clock):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            change = await service.post_message(
                run_id,
                author_kind="system",
                author="system",
                kind="system",
                body="heads up",
                payload={"note": "ok", "api_key": "SECRET"},
            )
            assert change.item["payload"] == {"note": "ok", "api_key": "[redacted]"}
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_reply_to_question_with_task_moves_task_back_to_in_progress(
        self, tmp_path, frozen_clock
    ):
        """The D8 resume effect: a reply to a ``question`` message carrying
        a ``task_id`` whose task is ``awaiting_human`` returns it to
        ``in_progress``, in the same transaction as the reply's INSERT."""
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            task_id = (
                await service.create_task(
                    run_id, title="t", role="api-audit", created_by="agent:orchestrator"
                )
            ).item["id"]
            await service.patch_task(task_id, status="in_progress")
            await service.patch_task(task_id, status="awaiting_human")
            question = await service.post_message(
                run_id,
                author_kind="agent",
                author="api-audit",
                kind="question",
                body="Is this host in scope?",
                task_id=task_id,
            )
            assert (await service.get_task(task_id)).item["status"] == "awaiting_human"

            await service.post_message(
                run_id,
                author_kind="human",
                author="eric",
                kind="text",
                body="yes, go ahead",
                in_reply_to=question.item["id"],
            )
            assert (await service.get_task(task_id)).item["status"] == "in_progress"
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_reply_to_a_non_question_message_does_not_touch_any_task(
        self, tmp_path, frozen_clock
    ):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            task_id = (
                await service.create_task(
                    run_id, title="t", role="api-audit", created_by="agent:orchestrator"
                )
            ).item["id"]
            await service.patch_task(task_id, status="in_progress")
            await service.patch_task(task_id, status="awaiting_human")
            narration = await service.post_message(
                run_id, author_kind="agent", author="api-audit", kind="progress", body="M1: ..."
            )
            await service.post_message(
                run_id,
                author_kind="human",
                author="eric",
                kind="text",
                body="noted",
                in_reply_to=narration.item["id"],
            )
            assert (await service.get_task(task_id)).item["status"] == "awaiting_human"
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_reply_to_a_question_whose_task_is_not_awaiting_human_is_a_no_op(
        self, tmp_path, frozen_clock
    ):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            task_id = (
                await service.create_task(
                    run_id, title="t", role="api-audit", created_by="agent:orchestrator"
                )
            ).item["id"]
            await service.patch_task(task_id, status="in_progress")
            question = await service.post_message(
                run_id,
                author_kind="agent",
                author="api-audit",
                kind="question",
                body="still relevant?",
                task_id=task_id,
            )
            await service.post_message(
                run_id,
                author_kind="human",
                author="eric",
                kind="text",
                body="yes",
                in_reply_to=question.item["id"],
            )
            assert (await service.get_task(task_id)).item["status"] == "in_progress"
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_unknown_in_reply_to_is_not_found(self, tmp_path, frozen_clock):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            with pytest.raises(PwnAgentMessageNotFound):
                await service.post_message(
                    run_id,
                    author_kind="human",
                    author="eric",
                    kind="text",
                    body="hi",
                    in_reply_to=999_999,
                )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_invalid_author_kind_raises_value_error(self, tmp_path, frozen_clock):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            with pytest.raises(ValueError, match="author_kind"):
                await service.post_message(
                    run_id, author_kind="robot", author="x", kind="text", body="hi"
                )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_invalid_kind_raises_value_error(self, tmp_path, frozen_clock):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            with pytest.raises(ValueError):
                await service.post_message(
                    run_id, author_kind="human", author="eric", kind="not-a-real-kind", body="hi"
                )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_oversized_body_raises_field_too_large(self, tmp_path, frozen_clock):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            with pytest.raises(FieldTooLarge) as exc_info:
                await service.post_message(
                    run_id,
                    author_kind="human",
                    author="eric",
                    kind="text",
                    body="a" * (8 * 1024 + 1),
                )
            assert exc_info.value.field == "body"
        finally:
            await engine.dispose()


class TestListMessages:
    @pytest.mark.asyncio
    async def test_after_id_cursor_is_ascending_without_duplicates(self, tmp_path, frozen_clock):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            for i in range(3):
                await service.post_message(
                    run_id, author_kind="human", author="eric", kind="text", body=f"m{i}"
                )
            first_page = await service.list_messages(limit=2)
            assert [m["body"] for m in first_page.item["messages"]] == ["m0", "m1"]
            second_page = await service.list_messages(after_id=first_page.item["next_after_id"])
            assert [m["body"] for m in second_page.item["messages"]] == ["m2"]
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_filters_by_run_id(self, tmp_path, frozen_clock):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_a = await _make_run(hunt)
            run_b = await _make_run(hunt)
            await service.post_message(
                run_a, author_kind="human", author="eric", kind="text", body="in a"
            )
            await service.post_message(
                run_b, author_kind="human", author="eric", kind="text", body="in b"
            )
            change = await service.list_messages(run_id=run_a)
            assert [m["body"] for m in change.item["messages"]] == ["in a"]
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_includes_session_level_messages_when_run_id_is_not_given(
        self, tmp_path, frozen_clock
    ):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            await service.post_message(
                None, author_kind="human", author="eric", kind="text", body="session-wide"
            )
            await service.post_message(
                run_id, author_kind="human", author="eric", kind="text", body="run-scoped"
            )
            change = await service.list_messages()
            assert [m["body"] for m in change.item["messages"]] == ["session-wide", "run-scoped"]
        finally:
            await engine.dispose()


# ── Participants (D10) ───────────────────────────────────────────────────────


class TestCreateParticipant:
    @pytest.mark.asyncio
    async def test_first_participant_becomes_owner(self, tmp_path, frozen_clock):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            change = await service.create_participant("eric")
            assert (change.item["name"], change.item["cap"], change.events) == (
                "eric",
                "owner",
                (),
            )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_second_participant_becomes_tester(self, tmp_path, frozen_clock):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            await service.create_participant("eric")
            second = await service.create_participant("ana")
            assert second.item["cap"] == "tester"
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_duplicate_name_raises_conflict(self, tmp_path, frozen_clock):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            await service.create_participant("eric")
            with pytest.raises(PwnAgentParticipantConflict):
                await service.create_participant("eric")
        finally:
            await engine.dispose()


class TestListParticipants:
    @pytest.mark.asyncio
    async def test_returns_everyone_in_join_order(self, tmp_path, frozen_clock):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            await service.create_participant("eric")
            await service.create_participant("ana")
            change = await service.list_participants()
            assert [p["name"] for p in change.item["participants"]] == ["eric", "ana"]
        finally:
            await engine.dispose()


# ── D17: a terminal (or unknown) run rejects every pwnagent write ───────────
#
# These tests replace two that used to live in ``TestMirroringIsBestEffort``
# (``test_create_task_on_an_unknown_run_id_still_succeeds_with_no_mirrored_events``,
# ``test_create_task_on_a_just_closed_run_still_succeeds_with_no_mirrored_events``):
# before :meth:`PwnAgentService._require_run_open` existed, pwnagent never
# checked ``run_id`` against ``hunt_runs`` at write time at all, so an
# unknown OR a terminal run both let the write through with the MIRRORING
# step alone failing silently. That was a real bug against D17 ("corrida
# terminal -> toda escritura de pwnagent 409"), found and fixed in this same
# lot -- see the module docstring's "Guarding against a terminal run (D17)"
# section. ``create_task`` on an unknown run now raises ``HuntRunNotFound``
# for the exact same reason a terminal run raises ``PwnAgentRunTerminal``:
# both are discovered by the SAME ``_require_run_open`` call to
# ``HuntService.get_run``, which 404s on one and 409s on the other.


class TestTerminalRunGuard:
    @pytest.mark.asyncio
    async def test_create_task_on_an_unknown_run_id_raises_hunt_run_not_found(
        self, tmp_path, frozen_clock
    ):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            with pytest.raises(HuntRunNotFound):
                await service.create_task(
                    "no-such-run", title="t", role="api-audit", created_by="agent:orchestrator"
                )
            # No orphaned row: the guard aborts before any insert.
            assert (await service.list_tasks("no-such-run")).item["tasks"] == []
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_create_task_on_a_closed_run_raises_pwnagent_run_terminal(
        self, tmp_path, frozen_clock
    ):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            await hunt.close_run(run_id, status="completed")
            with pytest.raises(PwnAgentRunTerminal):
                await service.create_task(
                    run_id, title="t", role="api-audit", created_by="agent:orchestrator"
                )
            assert (await service.list_tasks(run_id)).item["tasks"] == []
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_enqueue_turn_on_an_unknown_run_raises_hunt_run_not_found(
        self, tmp_path, frozen_clock
    ):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            with pytest.raises(HuntRunNotFound):
                await service.enqueue_turn("no-such-run", trigger="kickoff")
            assert await service.claim_turn() is None
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_enqueue_turn_on_a_closed_run_raises_pwnagent_run_terminal(
        self, tmp_path, frozen_clock
    ):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            await hunt.close_run(run_id, status="completed")
            with pytest.raises(PwnAgentRunTerminal):
                await service.enqueue_turn(run_id, trigger="kickoff")
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_claim_turn_cancels_a_queued_turn_left_behind_by_a_closed_run(
        self, tmp_path, frozen_clock
    ):
        """Changed rule (turn-base review): ``enqueue_turn`` checks the run
        outside the transaction that inserts, so a close landing mid-flight
        can leave a ``queued`` row on a terminal run. ``claim_turn`` used
        to raise ``PwnAgentRunTerminal`` for that candidate -- blocking
        every other run in the session behind it. It now cancels that row
        (the same conditional write as ``cancel_queued_turn``) and moves
        on to the next candidate in the same call."""
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            turn_id = (await service.enqueue_turn(run_id, trigger="kickoff")).item["id"]
            await hunt.close_run(run_id, status="completed")
            assert await service.claim_turn() is None
            assert (await service.get_turn(turn_id)).item["state"] == "cancelled"
            assert await service.claim_turn() is None
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_finish_turn_still_lands_when_its_run_closed_while_running(
        self, tmp_path, frozen_clock
    ):
        """Changed rule (turn-base lot, module docstring): concluding a
        turn is not new work, so ``finish_turn`` is exempt from the
        terminal-run guard -- the turn's cost must land even though its
        run closed mid-flight. Mirroring stays best-effort, and hunt
        rejects events on a terminal run, so the change carries no
        events. (The A2 version of this test asserted the old 409.)"""
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            turn_id = (await service.enqueue_turn(run_id, trigger="kickoff")).item["id"]
            await service.claim_turn()
            await hunt.close_run(run_id, status="completed")
            change = await service.finish_turn(
                turn_id, state="done", cost=0.5, cost_unknown_calls=1
            )
            assert (
                change.item["state"],
                change.item["cost"],
                change.item["cost_unknown_calls"],
                change.item["ended_at"] is not None,
                change.events,
            ) == ("done", 0.5, 1, True, ())
            assert (await service.get_turn(turn_id)).item == change.item
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_patch_task_raises_pwnagent_run_terminal_if_its_run_closed_after_creation(
        self, tmp_path, frozen_clock
    ):
        """Largely redundant with the task-level ``InvalidTaskTransition``
        check in practice (task 2.5's hooks discard every open task of a
        closing run in the SAME transaction), exercised here directly with
        no hooks registered: the task itself is still ``proposed`` (not
        task-terminal), so only ``_require_run_open`` can catch this."""
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            task_id = (
                await service.create_task(
                    run_id, title="t", role="api-audit", created_by="agent:orchestrator"
                )
            ).item["id"]
            await hunt.close_run(run_id, status="completed")
            with pytest.raises(PwnAgentRunTerminal):
                await service.patch_task(task_id, status="in_progress")
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_post_message_with_a_run_id_on_a_closed_run_raises_pwnagent_run_terminal(
        self, tmp_path, frozen_clock
    ):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            await hunt.close_run(run_id, status="completed")
            with pytest.raises(PwnAgentRunTerminal):
                await service.post_message(
                    run_id, author_kind="human", author="eric", kind="text", body="hi"
                )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_post_message_session_level_is_exempt_from_the_guard(
        self, tmp_path, frozen_clock
    ):
        """``run_id=None`` never calls ``_require_run_open`` -- there is no
        run to check (module docstring)."""
        service, hunt, engine = await _make_service(tmp_path)
        try:
            change = await service.post_message(
                None, author_kind="human", author="eric", kind="text", body="hi"
            )
            assert change.item["body"] == "hi"
        finally:
            await engine.dispose()


# ── Hunt event mirroring is best-effort (module docstring's central claim) ──
#
# Narrower than it used to be: run existence/terminality are no longer part
# of "best-effort" (see ``TestTerminalRunGuard`` above, D17) -- what remains
# best-effort is ``_emit_hunt_event``'s OWN argument validation never being
# allowed to silently corrupt an otherwise-successful pwnagent write.


class TestMirroringIsBestEffort:
    @pytest.mark.asyncio
    async def test_emit_hunt_event_rejects_a_role_outside_client_roles(
        self, tmp_path, frozen_clock
    ):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            with pytest.raises(ValueError, match="CLIENT_ROLES"):
                await service._emit_hunt_event(run_id, role="not-a-role", event_type="progress")
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_emit_hunt_event_rejects_an_event_type_outside_pwnagent_vocabulary(
        self, tmp_path, frozen_clock
    ):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            with pytest.raises(ValueError, match="PWNAGENT_EVENT_TYPES"):
                await service._emit_hunt_event(
                    run_id, role="orchestrator", event_type="not-a-real-type"
                )
            # stopped_on_proof is a REAL hunt type -- just not one of pwnagent's own.
            with pytest.raises(ValueError, match="PWNAGENT_EVENT_TYPES"):
                await service._emit_hunt_event(
                    run_id, role="orchestrator", event_type="stopped_on_proof"
                )
        finally:
            await engine.dispose()
