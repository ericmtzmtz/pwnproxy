"""End-to-end notification event wiring (D10, point 6 of the review).

Every event is proved through the PRODUCTION path -- the service/hunt call that
confirms the fact -- and then delivered by the sweep. A rolled-back transaction
must leave no outbox row.

* ``question``       -- ``PwnAgentService.post_message(kind="question")``
* ``approval_pending`` -- the approval question (payload carries ``approval_id``)
* ``brake``          -- the brake question (payload carries ``brake``); it emits
  ONLY ``brake``, never also ``question``
* ``turn_failed``    -- ``PwnAgentService.finish_turn(state="failed")``
* ``run_closed``     -- hunt's close hook (``pwnagent_on_close``)
* ``candidate_upheld`` -- ``PwnAgentService.patch_task(verdict="upheld")`` on a
  review task bound to a candidate (row kind ``review`` + ``candidate_id``);
  exactly one outbox row per (run, candidate), idempotent on re-apply.
"""

from __future__ import annotations

import json

import httpx
import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncEngine, async_sessionmaker, create_async_engine

from pwnproxy.services.hunt.service import HuntService
from pwnproxy.services.hunt.storage import HuntStorage
from pwnproxy.services.pwnagent import notification_settings as ns
from pwnproxy.services.pwnagent.hooks import pwnagent_on_close
from pwnproxy.services.pwnagent.notification_settings import (
    ChannelSettings,
    NotificationSettings,
)
from pwnproxy.services.pwnagent.notifications import (
    HuntNotificationORM,
    NotificationService,
    NotificationStorage,
    Notifier,
)
from pwnproxy.services.pwnagent.service import PwnAgentService
from pwnproxy.services.pwnagent.storage import PwnAgentStorage

WEBHOOK_URL = "https://alert.example.test/notify?key=EVENTS-CANARY-1a2b"
TELEGRAM_TOKEN = "123456:EVENTS-CANARY-TOKEN-8f2b6c1d"


# ── Helpers ──────────────────────────────────────────────────────────────────


def _settings() -> NotificationSettings:
    return NotificationSettings(
        enabled=True,
        include_details=False,
        events={name: True for name in ns.EVENT_NAMES},
        channels={
            "webhook": ChannelSettings(name="webhook", enabled=True, webhook_url=WEBHOOK_URL),
        },
    )


class Recording:
    def __init__(self) -> None:
        self.requests: list[httpx.Request] = []
        self.payloads: list[dict] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        try:
            self.payloads.append(json.loads(request.content or b"{}"))
        except Exception:
            self.payloads.append({})
        return httpx.Response(200, json={"ok": True})


@pytest_asyncio.fixture
async def configured(monkeypatch, tmp_path):
    """Point the global settings at a fresh ``notifications.db`` with webhook on."""
    config = tmp_path / "config"
    config.mkdir()
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(config))
    ns._ENGINE = None  # noqa: SLF001 - test reset
    ns._ENGINE_PATH = ""  # noqa: SLF001 - test reset
    await ns.save_patch(
        {
            "enabled": True,
            "events": {name: True for name in ns.EVENT_NAMES},
            "channels": {
                "webhook": {"enabled": True, "url": WEBHOOK_URL},
            },
        }
    )
    yield config
    ns._ENGINE = None  # noqa: SLF001 - test reset
    ns._ENGINE_PATH = ""  # noqa: SLF001 - test reset


async def _mount(tmp_path) -> AsyncEngine:
    engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'hunt.db').as_posix()}")
    await HuntStorage(engine).create_table()
    await PwnAgentStorage(engine).create_table()
    await NotificationStorage(engine).create_table()
    return engine


async def _rows(engine: AsyncEngine) -> list[HuntNotificationORM]:
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with factory() as session:
        return list(
            (await session.execute(select(HuntNotificationORM).order_by(HuntNotificationORM.id)))
            .scalars()
            .all()
        )


async def _deliver(engine: AsyncEngine) -> list[dict]:
    recording = Recording()
    client = httpx.AsyncClient(transport=httpx.MockTransport(recording.handler))
    notifier = Notifier(client=client, sleep=_noop_sleep)
    try:
        service = NotificationService(engine, _settings(), notifier)
        return await service.deliver_pending()
    finally:
        await client.aclose()


async def _noop_sleep(_seconds: float) -> None:
    return None


@pytest_asyncio.fixture
async def make_env(tmp_path):
    created: list[AsyncEngine] = []

    async def factory(subdir: str = "env") -> tuple[PwnAgentService, HuntService, AsyncEngine, str]:
        base = tmp_path / subdir
        base.mkdir(parents=True, exist_ok=True)
        engine = create_async_engine(f"sqlite+aiosqlite:///{(base / 'hunt.db').as_posix()}")
        await HuntStorage(engine).create_table()
        await PwnAgentStorage(engine).create_table()
        await NotificationStorage(engine).create_table()
        hunt = HuntService(engine)
        service = PwnAgentService(engine)
        created.append(engine)
        run_id = (await hunt.create_run()).item["id"]
        return service, hunt, engine, run_id

    yield factory
    for engine in created:
        await engine.dispose()


# ── The events through the production path ───────────────────────────────────


class TestQuestionEvent:
    @pytest.mark.asyncio
    async def test_a_question_message_records_the_question_event(
        self, make_env, configured
    ):
        service, _hunt, engine, run_id = await make_env("q")
        task = await service.create_task(
            run_id, title="Check /admin", role="api-audit", created_by="agent:orchestrator"
        )
        await service.post_message(
            run_id,
            author_kind="agent",
            author="api-audit",
            kind="question",
            body="Need a decision",
            task_id=task.item["id"],
        )
        rows = await _rows(engine)
        assert [(r.event_type, r.channel) for r in rows] == [("question", "webhook")]
        assert await _deliver(engine)

    @pytest.mark.asyncio
    async def test_an_approval_question_records_approval_pending_only(
        self, make_env, configured
    ):
        service, _hunt, engine, run_id = await make_env("approval")
        await service.post_message(
            run_id,
            author_kind="agent",
            author="api-audit",
            kind="question",
            body="Needs approval: repeater_send",
            payload={"approval_id": "a-1", "task_id": "t-1"},
        )
        rows = await _rows(engine)
        assert [r.event_type for r in rows] == ["approval_pending"]
        assert rows[0].event_key == f"approval_pending:{run_id}:a-1"

    @pytest.mark.asyncio
    async def test_an_orchestrator_approval_question_records_no_notice(
        self, make_env, configured
    ):
        service, _hunt, engine, run_id = await make_env("approval-orchestrator")
        await service.post_message(
            run_id,
            author_kind="agent",
            author="api-audit",
            kind="question",
            body="Needs approval: repeater_send",
            payload={
                "approval_id": 7,
                "task_id": "t-1",
                "tool": "repeater_send",
                "arguments": {},
                "decider": "orchestrator",
            },
        )
        assert await _rows(engine) == []

    @pytest.mark.asyncio
    async def test_a_person_approval_question_records_approval_pending(
        self, make_env, configured
    ):
        service, _hunt, engine, run_id = await make_env("approval-person")
        await service.post_message(
            run_id,
            author_kind="agent",
            author="api-audit",
            kind="question",
            body="Needs approval: repeater_send",
            payload={"approval_id": 7, "task_id": "t-1", "decider": "person"},
        )
        rows = await _rows(engine)
        assert [(r.event_type, r.event_key, r.channel) for r in rows] == [
            ("approval_pending", f"approval_pending:{run_id}:7", "webhook")
        ]

    @pytest.mark.asyncio
    async def test_an_approval_question_without_a_decider_key_records_as_before(
        self, make_env, configured
    ):
        service, _hunt, engine, run_id = await make_env("approval-no-decider")
        await service.post_message(
            run_id,
            author_kind="agent",
            author="api-audit",
            kind="question",
            body="Needs approval: repeater_send",
            payload={"approval_id": 7, "task_id": "t-1"},
        )
        rows = await _rows(engine)
        assert [(r.event_type, r.event_key, r.channel) for r in rows] == [
            ("approval_pending", f"approval_pending:{run_id}:7", "webhook")
        ]

    @pytest.mark.asyncio
    async def test_a_brake_question_records_brake_only_never_question(
        self, make_env, configured
    ):
        from pwnproxy.services.pwnagent import brake

        service, _hunt, engine, run_id = await make_env("brake")
        status = brake.BrakeStatus(
            engaged=False,
            question_id=None,
            due="cost",
            spent_usd=10.0,
            cost_limit_usd=5.0,
            turns_without_human=0,
        )
        await brake.engage_brake(service, status, run_id)
        rows = await _rows(engine)
        assert [r.event_type for r in rows] == ["brake"]


class TestApprovalHandedOverNotice:
    @pytest.mark.asyncio
    async def test_hand_over_records_exactly_one_notice_even_if_called_twice(
        self, make_env, configured
    ):
        service, hunt, engine, run_id = await make_env("handover")
        task = await service.create_task(
            run_id, title="Check /admin", role="api-audit", created_by="agent:orchestrator"
        )
        approval = await hunt.create_approval(
            run_id, action={"method": "repeater_send"}, decider="orchestrator"
        )
        approval_id = int(approval.item["id"])
        await service.post_message(
            run_id,
            author_kind="agent",
            author="api-audit",
            kind="question",
            body="Needs approval: repeater_send",
            payload={
                "approval_id": approval_id,
                "task_id": task.item["id"],
                "tool": "repeater_send",
                "arguments": {},
                "decider": "orchestrator",
            },
            task_id=task.item["id"],
        )
        assert await _rows(engine) == []
        await hunt.hand_over_approval(approval_id, reason="policy")

        added = await service.notify_approval_handed_over(approval_id)
        again = await service.notify_approval_handed_over(approval_id)

        assert (added, again) == (1, 0)
        rows = await _rows(engine)
        assert [(r.event_type, r.event_key, r.channel) for r in rows] == [
            ("approval_pending", f"approval_pending:{run_id}:{approval_id}", "webhook")
        ]
        assert await _deliver(engine)

    @pytest.mark.asyncio
    async def test_hand_over_with_no_question_records_nothing_and_never_raises(
        self, make_env, configured
    ):
        service, hunt, engine, run_id = await make_env("handover-orphan")
        approval = await hunt.create_approval(
            run_id, action={"method": "repeater_send"}, decider="orchestrator"
        )
        approval_id = int(approval.item["id"])
        await hunt.hand_over_approval(approval_id, reason="policy")

        added = await service.notify_approval_handed_over(approval_id)

        assert added == 0
        assert await _rows(engine) == []


class TestTurnFailedEvent:
    @pytest.mark.asyncio
    async def test_finishing_a_turn_as_failed_records_turn_failed(
        self, make_env, configured
    ):
        service, _hunt, engine, run_id = await make_env("turn")
        queued = await service.enqueue_turn(run_id, trigger="human_message")
        await service.claim_turn()
        await service.finish_turn(queued.item["id"], state="failed", error="boom")
        rows = await _rows(engine)
        assert [r.event_type for r in rows] == ["turn_failed"]

    @pytest.mark.asyncio
    async def test_finishing_a_turn_as_done_records_nothing(
        self, make_env, configured
    ):
        service, _hunt, engine, run_id = await make_env("turn-done")
        queued = await service.enqueue_turn(run_id, trigger="human_message")
        await service.claim_turn()
        await service.finish_turn(queued.item["id"], state="done")
        assert await _rows(engine) == []


class TestRunClosedEvent:
    @pytest.mark.asyncio
    async def test_closing_a_run_records_run_closed(self, make_env, configured):
        _service, _hunt, engine, run_id = await make_env("close")
        factory = async_sessionmaker(engine, expire_on_commit=False)
        async with factory() as session:
            await pwnagent_on_close(session, run_id, "completed")
            await session.commit()
        rows = await _rows(engine)
        assert [(r.event_type, r.event_key) for r in rows] == [
            ("run_closed", f"run_closed:{run_id}:completed")
        ]


class TestCandidateUpheldEvent:
    async def _review_task(
        self, service: PwnAgentService, run_id: str, *, candidate_id: str | None
    ) -> str:
        change = await service.create_task(
            run_id,
            title="Review: confirm the export endpoint",
            role="reviewer",
            created_by="agent:verification",
            kind="review",
            candidate_id=candidate_id,
        )
        return str(change.item["id"])

    @pytest.mark.asyncio
    async def test_an_upheld_review_records_exactly_one_candidate_upheld_row(
        self, make_env, configured
    ):
        service, _hunt, engine, run_id = await make_env("upheld")
        review_id = await self._review_task(service, run_id, candidate_id="7")
        await service.patch_task(review_id, status="in_progress")
        await service.patch_task(
            review_id, status="done", verdict="upheld", verdict_reasons="flow 41 confirms it"
        )
        rows = await _rows(engine)
        assert [(r.event_type, r.event_key, r.channel) for r in rows] == [
            ("candidate_upheld", f"candidate_upheld:{run_id}:7", "webhook")
        ]
        assert await _deliver(engine)

    @pytest.mark.asyncio
    async def test_re_applying_the_same_upheld_verdict_still_has_one_row(
        self, make_env, configured
    ):
        service, _hunt, engine, run_id = await make_env("upheld-retry")
        review_id = await self._review_task(service, run_id, candidate_id="7")
        await service.patch_task(review_id, status="in_progress")
        await service.patch_task(
            review_id, status="done", verdict="upheld", verdict_reasons="flow 41 confirms it"
        )
        # A retried turn re-emitting the same upheld verdict for the same
        # candidate must not add a second row: the outbox's unique
        # ``(event_key, channel)`` accepts the duplicate insert and keeps one.
        from pwnproxy.services.pwnagent.notifications import notify_candidate_upheld

        factory = async_sessionmaker(engine, expire_on_commit=False)
        async with factory() as session:
            added = await notify_candidate_upheld(session, run_id=run_id, candidate_id="7")
            await session.commit()
        assert added == 0
        rows = await _rows(engine)
        assert [(r.event_type, r.event_key) for r in rows] == [
            ("candidate_upheld", f"candidate_upheld:{run_id}:7")
        ]

    @pytest.mark.asyncio
    async def test_a_refuted_or_inconclusive_verdict_records_nothing(
        self, make_env, configured
    ):
        service, _hunt, engine, run_id = await make_env("refuted")
        for verdict in ("refuted", "inconclusive"):
            review_id = await self._review_task(service, run_id, candidate_id="9")
            await service.patch_task(review_id, status="in_progress")
            await service.patch_task(
                review_id, status="done", verdict=verdict, verdict_reasons="not settled"
            )
        assert await _rows(engine) == []

    @pytest.mark.asyncio
    async def test_an_upheld_review_with_no_candidate_records_nothing(
        self, make_env, configured
    ):
        service, _hunt, engine, run_id = await make_env("no-candidate")
        review_id = await self._review_task(service, run_id, candidate_id=None)
        await service.patch_task(review_id, status="in_progress")
        await service.patch_task(
            review_id, status="done", verdict="upheld", verdict_reasons="flow 41 confirms it"
        )
        assert await _rows(engine) == []


# ── Rolled-back transaction leaves no notice ─────────────────────────────────


class TestRolledBackTransaction:
    @pytest.mark.asyncio
    async def test_a_rolled_back_question_leaves_no_notice(self, make_env, configured):
        """A question posted inside a transaction that rolls back leaves no row."""
        service, _hunt, engine, run_id = await make_env("rollback")
        factory = async_sessionmaker(engine, expire_on_commit=False)
        from pwnproxy.services.pwnagent.notifications import notify_question
        from pwnproxy.services.pwnagent.storage import HuntTaskORM

        async with factory() as session:
            # A prior DML in the same transaction, as every production path has
            # (the message/task row is written before the notice is recorded).
            task = HuntTaskORM(
                id="rollback-task", run_id=run_id, title="t", role="api-audit",
                created_by="agent:orchestrator", status="proposed",
            )
            session.add(task)
            await session.flush()
            await notify_question(session, run_id=run_id, message_id="m-rollback")
            await session.rollback()
        assert await _rows(engine) == []

    @pytest.mark.asyncio
    async def test_a_rolled_back_turn_failed_leaves_no_notice(self, make_env, configured):
        service, _hunt, engine, run_id = await make_env("rollback-2")
        factory = async_sessionmaker(engine, expire_on_commit=False)
        from pwnproxy.services.pwnagent.notifications import notify_turn_failed
        from pwnproxy.services.pwnagent.storage import HuntTurnORM

        async with factory() as session:
            turn = HuntTurnORM(run_id=run_id, state="running", trigger="human_message")
            session.add(turn)
            await session.flush()
            await notify_turn_failed(session, run_id=run_id, turn_id="t-rollback")
            await session.rollback()
        assert await _rows(engine) == []


# ── Point 4: enqueue never breaks the closing transaction ────────────────────


class TestEnqueueDoesNotBreakTheTransaction:
    @pytest.mark.asyncio
    async def test_a_missing_table_does_not_break_the_close(self, tmp_path, configured):
        """A fresh session with no hunt_notifications table: the close still commits."""
        from pwnproxy.services.hunt import hooks as hunt_hooks
        from pwnproxy.services.pwnagent.hooks import register_pwnagent_hooks

        engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'no-table.db').as_posix()}")
        await HuntStorage(engine).create_table()
        await PwnAgentStorage(engine).create_table()
        # Deliberately NO NotificationStorage(engine).create_table()
        hunt = HuntService(engine)
        run_id = (await hunt.create_run()).item["id"]
        register_pwnagent_hooks(lambda: engine)
        try:
            await hunt.close_run(run_id, status="completed")
            # the close still committed (the run row is terminal) even though the
            # notification row could not be inserted.
            assert (await hunt.get_run(run_id)).item["status"] == "completed"
        finally:
            hunt_hooks.unregister_run_hooks("pwnagent")
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_a_duplicate_key_collision_does_not_break_the_event(
        self, make_env, configured
    ):
        """A second question with the same event_key collides, and still commits."""
        service, _hunt, engine, run_id = await make_env("collision")
        factory = async_sessionmaker(engine, expire_on_commit=False)
        from pwnproxy.services.pwnagent.notifications import notify_question

        async with factory() as session:
            await notify_question(session, run_id=run_id, message_id="m-dup")
            await session.commit()
        # A second explicit call in its own transaction must not raise.
        async with factory() as session:
            await notify_question(session, run_id=run_id, message_id="m-dup")
            await session.commit()
        rows = await _rows(engine)
        assert len(rows) == 1
