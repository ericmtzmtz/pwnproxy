"""Contract tests for the turn-base lot (C1, tasks 3.4-base/3.5/3.6 pieces):
post-commit ``on_change`` notice, ``finish_turn`` outcomes and unknown-cost
count, the additive ``cost_unknown_calls`` column, stop primitives
(``cancel_queued_turn``/``request_turn_cancel``/``release_tasks``),
``agent_state`` clearing on close, atomic ``post_human_message``, the
``latest_question``/``reply_to`` reads, and cold-start ``recover_interrupted``.

Real temporary SQLite + real services throughout, same one-file arrangement
as ``tests/pwnagent/test_service.py`` (helper duplicated rather than
imported, per this repo's convention).
"""

from __future__ import annotations

import asyncio

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from pwnproxy.services.hunt.service import HuntRunNotFound, HuntService
from pwnproxy.services.hunt.storage import HuntStorage, utc_now_iso
from pwnproxy.services.pwnagent import hooks as pwnagent_hooks
from pwnproxy.services.pwnagent import service as pwnagent_service_module
from pwnproxy.services.pwnagent.contracts import InvalidTaskTransition
from pwnproxy.services.pwnagent.service import (
    INTERRUPTED_BY_RESTART_ERROR,
    RECOVERY_SYSTEM_BODY,
    HumanMessageResult,
    PwnAgentMessageNotFound,
    PwnAgentService,
    RecoveryReport,
)
from pwnproxy.services.pwnagent.storage import HuntTaskORM, HuntTurnORM, PwnAgentStorage


async def _make_service(tmp_path) -> tuple[PwnAgentService, HuntService, object]:
    engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'hunt.db').as_posix()}")
    await HuntStorage(engine).create_table()
    await PwnAgentStorage(engine).create_table()
    return PwnAgentService(engine), HuntService(engine), engine


async def _make_run(hunt_service: HuntService) -> str:
    return (await hunt_service.create_run()).item["id"]


async def _make_task(service: PwnAgentService, run_id: str, *, title: str = "t") -> str:
    change = await service.create_task(
        run_id, title=title, role="api-audit", created_by="agent:orchestrator"
    )
    return change.item["id"]


async def _running_turn(service: PwnAgentService, run_id: str, *, trigger: str = "kickoff") -> int:
    await service.enqueue_turn(run_id, trigger=trigger)
    claimed = await service.claim_turn()
    assert claimed is not None
    return claimed.item["id"]


# ── on_change (post-commit notice) ───────────────────────────────────────────


class TestOnChange:
    @pytest.mark.asyncio
    async def test_listener_runs_after_commit_and_sees_the_row_from_a_new_connection(
        self, tmp_path
    ):
        """Persist first, publish after: inside the notice, a brand-new
        connection must already see the committed row."""
        engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'hunt.db').as_posix()}")
        await HuntStorage(engine).create_table()
        await PwnAgentStorage(engine).create_table()
        seen: list[tuple[str, bool]] = []

        async def listener(kind, change):
            async with engine.connect() as conn:
                found = (
                    await conn.execute(
                        select(HuntTaskORM.id).where(HuntTaskORM.id == change.item["id"])
                    )
                ).scalar()
            seen.append((kind, found is not None))

        service = PwnAgentService(engine, on_change=listener)
        hunt = HuntService(engine)
        try:
            run_id = await _make_run(hunt)
            await service.create_task(
                run_id, title="t", role="api-audit", created_by="agent:orchestrator"
            )
            assert seen == [("task", True)]
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_a_raising_listener_does_not_break_the_operation(self, tmp_path):
        engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'hunt.db').as_posix()}")
        await HuntStorage(engine).create_table()
        await PwnAgentStorage(engine).create_table()

        async def broken(kind, change):
            raise RuntimeError("listener boom")

        service = PwnAgentService(engine, on_change=broken)
        hunt = HuntService(engine)
        try:
            run_id = await _make_run(hunt)
            change = await service.create_task(
                run_id, title="t", role="api-audit", created_by="agent:orchestrator"
            )
            # The operation committed and answered normally despite the boom.
            fetched = await service.get_task(change.item["id"])
            assert fetched.item == change.item
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_agent_state_only_patch_does_not_notify_but_a_status_patch_does(
        self, tmp_path
    ):
        engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'hunt.db').as_posix()}")
        await HuntStorage(engine).create_table()
        await PwnAgentStorage(engine).create_table()
        calls: list[str] = []

        async def listener(kind, change):
            calls.append(kind)

        service = PwnAgentService(engine, on_change=listener)
        hunt = HuntService(engine)
        try:
            run_id = await _make_run(hunt)
            task_id = await _make_task(service, run_id)
            assert calls == ["task"]  # create_task
            await service.patch_task(task_id, agent_state={"step": 1})
            assert calls == ["task"]  # checkpoint only: no notice
            await service.patch_task(task_id, status="in_progress")
            assert calls == ["task", "task"]
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_coalesced_enqueue_does_not_notify(self, tmp_path):
        engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'hunt.db').as_posix()}")
        await HuntStorage(engine).create_table()
        await PwnAgentStorage(engine).create_table()
        calls: list[str] = []

        async def listener(kind, change):
            calls.append(kind)

        service = PwnAgentService(engine, on_change=listener)
        hunt = HuntService(engine)
        try:
            run_id = await _make_run(hunt)
            await service.enqueue_turn(run_id, trigger="kickoff")
            await service.enqueue_turn(run_id, trigger="manual")  # coalesced
            assert calls == ["turn"]
        finally:
            await engine.dispose()


# ── storage: cost_unknown_calls additive column ──────────────────────────────


class TestCostUnknownCallsColumn:
    @pytest.mark.asyncio
    async def test_a_turns_table_without_the_column_is_migrated_and_reads_zero(
        self, tmp_path
    ):
        engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'hunt.db').as_posix()}")
        async with engine.begin() as conn:
            await conn.execute(
                text(
                    """
                    CREATE TABLE hunt_turns (
                        id INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
                        run_id VARCHAR(36) NOT NULL DEFAULT '',
                        state VARCHAR(20) NOT NULL DEFAULT 'queued',
                        trigger VARCHAR(20) NOT NULL DEFAULT '',
                        trigger_ref VARCHAR(64),
                        created_at VARCHAR(40) NOT NULL DEFAULT '',
                        started_at VARCHAR(40),
                        ended_at VARCHAR(40),
                        cost FLOAT,
                        model VARCHAR(128),
                        error TEXT,
                        cancel_requested BOOLEAN NOT NULL DEFAULT 0
                    )
                    """
                )
            )
            await conn.execute(
                text(
                    "INSERT INTO hunt_turns (run_id, state, trigger, cost) "
                    "VALUES ('run-1', 'done', 'kickoff', 1.5)"
                )
            )
        await PwnAgentStorage(engine).create_table()
        async with engine.connect() as conn:
            columns = {
                row[1]
                for row in (await conn.execute(text("PRAGMA table_info(hunt_turns)"))).fetchall()
            }
        assert "cost_unknown_calls" in columns
        assert "llm_calls" in columns

        factory = async_sessionmaker(engine, expire_on_commit=False)
        async with factory() as session:
            row = await session.get(HuntTurnORM, 1)
            assert row is not None
            assert (row.cost, row.cost_unknown_calls, row.llm_calls) == (1.5, 0, 0)
            row.cost_unknown_calls = 3
            row.llm_calls = 5
            await session.commit()
            reread = await session.get(HuntTurnORM, 1)
            assert reread is not None
            assert (reread.cost_unknown_calls, reread.llm_calls) == (3, 5)
        await engine.dispose()


# ── stop primitives ──────────────────────────────────────────────────────────


class TestCancelQueuedTurn:
    @pytest.mark.asyncio
    async def test_cancels_the_queued_turn_without_stamping_ended_at(self, tmp_path):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            turn_id = (await service.enqueue_turn(run_id, trigger="kickoff")).item["id"]
            change = await service.cancel_queued_turn(run_id)
            assert change is not None
            assert (change.item["id"], change.item["state"], change.item["ended_at"]) == (
                turn_id,
                "cancelled",
                None,
            )
            assert await service.cancel_queued_turn(run_id) is None
            assert await service.claim_turn() is None
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_returns_none_when_only_a_running_turn_exists(self, tmp_path):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            turn_id = await _running_turn(service, run_id)
            assert await service.cancel_queued_turn(run_id) is None
            assert (await service.get_turn(turn_id)).item["state"] == "running"
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_unknown_run_returns_none(self, tmp_path):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            assert await service.cancel_queued_turn("no-such-run") is None
        finally:
            await engine.dispose()


class TestRequestTurnCancel:
    @pytest.mark.asyncio
    async def test_flags_the_running_turn_without_touching_its_state(self, tmp_path):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            turn_id = await _running_turn(service, run_id)
            change = await service.request_turn_cancel(run_id)
            assert change is not None
            assert (
                change.item["id"],
                change.item["state"],
                change.item["cancel_requested"],
            ) == (turn_id, "running", True)
            # Idempotent: a second request still returns the flagged turn.
            again = await service.request_turn_cancel(run_id)
            assert again is not None
            assert again.item["cancel_requested"] is True
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_returns_none_when_nothing_is_running(self, tmp_path):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            await service.enqueue_turn(run_id, trigger="kickoff")  # queued only
            assert await service.request_turn_cancel(run_id) is None
            assert await service.request_turn_cancel("no-such-run") is None
        finally:
            await engine.dispose()


class TestReleaseTasks:
    @pytest.mark.asyncio
    async def test_releases_in_progress_tasks_keeping_agent_state(self, tmp_path):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            kept = await _make_task(service, run_id, title="kept")
            plain = await _make_task(service, run_id, title="plain")
            proposed = await _make_task(service, run_id, title="proposed")
            for task_id in (kept, plain):
                await service.patch_task(task_id, status="in_progress")
            await service.patch_task(kept, agent_state={"step": 3})

            changes = await service.release_tasks(run_id)

            assert {c.item["id"] for c in changes} == {kept, plain}
            kept_now = (await service.get_task(kept)).item
            assert (kept_now["status"], kept_now["agent_state"]) == ("proposed", {"step": 3})
            assert (await service.get_task(plain)).item["status"] == "proposed"
            assert (await service.get_task(proposed)).item["status"] == "proposed"
            # Nothing left in progress: releasing again is a no-op.
            assert await service.release_tasks(run_id) == ()
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_patch_task_still_forbids_in_progress_to_proposed(self, tmp_path):
        """The transition table does not move: only release_tasks may."""
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            task_id = await _make_task(service, run_id)
            await service.patch_task(task_id, status="in_progress")
            with pytest.raises(InvalidTaskTransition):
                await service.patch_task(task_id, status="proposed")
            assert (await service.get_task(task_id)).item["status"] == "in_progress"
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_a_closed_run_releases_nothing(self, tmp_path):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            task_id = await _make_task(service, run_id)
            await service.patch_task(task_id, status="in_progress")
            await hunt.close_run(run_id, status="completed")  # no hooks registered here
            assert await service.release_tasks(run_id) == ()
            assert (await service.get_task(task_id)).item["status"] == "in_progress"
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_an_unknown_run_raises_not_found(self, tmp_path):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            with pytest.raises(HuntRunNotFound):
                await service.release_tasks("no-such-run")
        finally:
            await engine.dispose()


# ── agent_state dies with its task ───────────────────────────────────────────


class TestAgentStateClearing:
    @pytest.mark.asyncio
    async def test_patch_to_done_clears_agent_state_in_the_same_write(self, tmp_path):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            task_id = await _make_task(service, run_id)
            await service.patch_task(task_id, status="in_progress")
            await service.patch_task(task_id, agent_state={"step": 1})
            done = await service.patch_task(task_id, status="done")
            assert (done.item["status"], done.item["agent_state"]) == ("done", None)
            assert done.item["closed_at"] is not None
            assert (await service.get_task(task_id)).item["agent_state"] is None
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_patch_to_discarded_clears_agent_state(self, tmp_path):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            task_id = await _make_task(service, run_id)
            await service.patch_task(task_id, agent_state={"step": 1})
            discarded = await service.patch_task(task_id, status="discarded")
            assert (discarded.item["status"], discarded.item["agent_state"]) == (
                "discarded",
                None,
            )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_same_call_agent_state_loses_to_the_close(self, tmp_path):
        """A checkpoint arriving with the closing patch is still cleared."""
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            task_id = await _make_task(service, run_id)
            await service.patch_task(task_id, status="in_progress")
            closed = await service.patch_task(
                task_id, status="done", agent_state={"step": 9}
            )
            assert closed.item["agent_state"] is None
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_non_terminal_patch_keeps_agent_state(self, tmp_path):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            task_id = await _make_task(service, run_id)
            await service.patch_task(task_id, agent_state={"step": 1})
            moved = await service.patch_task(task_id, status="in_progress")
            assert (moved.item["status"], moved.item["agent_state"]) == (
                "in_progress",
                {"step": 1},
            )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_close_hook_discards_and_clears_agent_state(self, tmp_path):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            task_id = await _make_task(service, run_id)
            await service.patch_task(task_id, status="in_progress")
            await service.patch_task(task_id, agent_state={"step": 1})
            factory = async_sessionmaker(engine, expire_on_commit=False)
            async with factory() as session:
                await pwnagent_hooks.pwnagent_on_close(session, run_id, "completed")
                await session.commit()
            after = (await service.get_task(task_id)).item
            assert (after["status"], after["summary"], after["agent_state"]) == (
                "discarded",
                "run closed",
                None,
            )
        finally:
            await engine.dispose()


# ── post_human_message ───────────────────────────────────────────────────────


class TestPostHumanMessage:
    @pytest.mark.asyncio
    async def test_posts_the_message_and_enqueues_a_human_message_turn(self, tmp_path):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            result = await service.post_human_message(run_id, participant="eric", text="hello")
            assert isinstance(result, HumanMessageResult)
            message = result.message.item
            assert (
                message["author_kind"],
                message["author"],
                message["kind"],
                message["body"],
                message["in_reply_to"],
            ) == ("human", "eric", "text", "hello", None)
            turn = result.turn.item
            assert (turn["run_id"], turn["state"], turn["trigger"]) == (
                run_id,
                "queued",
                "human_message",
            )
            assert turn["trigger_ref"] == str(message["id"])
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_a_reply_resumes_the_awaiting_task(self, tmp_path):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            task_id = await _make_task(service, run_id)
            await service.patch_task(task_id, status="in_progress")
            await service.patch_task(task_id, status="awaiting_human")
            question = await service.post_message(
                run_id,
                author_kind="agent",
                author="api-audit",
                kind="question",
                body="which host?",
                task_id=task_id,
            )
            await service.post_human_message(
                run_id, participant="eric", text="host a", in_reply_to=question.item["id"]
            )
            assert (await service.get_task(task_id)).item["status"] == "in_progress"
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_a_reply_to_a_non_question_does_not_resume(self, tmp_path):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            task_id = await _make_task(service, run_id)
            await service.patch_task(task_id, status="in_progress")
            await service.patch_task(task_id, status="awaiting_human")
            note = await service.post_message(
                run_id, author_kind="agent", author="api-audit", kind="text", body="fyi"
            )
            await service.post_human_message(
                run_id, participant="eric", text="ok", in_reply_to=note.item["id"]
            )
            assert (await service.get_task(task_id)).item["status"] == "awaiting_human"
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_two_messages_group_into_one_queued_turn(self, tmp_path):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            first = await service.post_human_message(run_id, participant="eric", text="one")
            second = await service.post_human_message(run_id, participant="ana", text="two")
            assert second.message.item["id"] != first.message.item["id"]
            assert second.turn.item["id"] == first.turn.item["id"]
            messages = (await service.list_messages(run_id=run_id)).item["messages"]
            assert [m["body"] for m in messages] == ["one", "two"]
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_an_unknown_reply_target_leaves_neither_message_nor_turn(
        self, tmp_path
    ):
        """Atomicity: the failure happens inside the single transaction, so
        a rejected human message cannot leave half its effects behind."""
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            with pytest.raises(PwnAgentMessageNotFound):
                await service.post_human_message(
                    run_id, participant="eric", text="hi", in_reply_to=999_999
                )
            assert (await service.list_messages(run_id=run_id)).item["messages"] == []
            assert await service.claim_turn() is None
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_an_unknown_run_posts_nothing(self, tmp_path):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            with pytest.raises(HuntRunNotFound):
                await service.post_human_message(
                    "no-such-run", participant="eric", text="hi"
                )
            assert (await service.list_messages(run_id="no-such-run")).item["messages"] == []
        finally:
            await engine.dispose()


# ── latest_question / reply_to ───────────────────────────────────────────────


class TestLatestQuestionAndReplyTo:
    @pytest.mark.asyncio
    async def test_latest_question_returns_the_newest_and_none_when_absent(
        self, tmp_path
    ):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            task_id = await _make_task(service, run_id)
            assert await service.latest_question(task_id) is None
            assert await service.latest_question("no-such-task") is None
            await service.post_message(
                run_id,
                author_kind="agent",
                author="api-audit",
                kind="question",
                body="first?",
                task_id=task_id,
            )
            second = await service.post_message(
                run_id,
                author_kind="agent",
                author="api-audit",
                kind="question",
                body="second?",
                task_id=task_id,
            )
            latest = await service.latest_question(task_id)
            assert latest is not None
            assert (latest.item["id"], latest.item["body"]) == (
                second.item["id"],
                "second?",
            )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_reply_to_returns_the_newest_human_reply_only(self, tmp_path):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            question = await service.post_message(
                run_id,
                author_kind="agent",
                author="api-audit",
                kind="question",
                body="which host?",
            )
            qid = question.item["id"]
            assert await service.reply_to(qid) is None
            # An agent reply does not count as a person's answer.
            await service.post_message(
                run_id,
                author_kind="agent",
                author="api-audit",
                kind="text",
                body="agent note",
                in_reply_to=qid,
            )
            assert await service.reply_to(qid) is None
            await service.post_human_message(
                run_id, participant="eric", text="host a", in_reply_to=qid
            )
            reply = await service.reply_to(qid)
            assert reply is not None
            assert (reply.item["author"], reply.item["body"]) == ("eric", "host a")
            await service.post_human_message(
                run_id, participant="ana", text="actually host b", in_reply_to=qid
            )
            newest = await service.reply_to(qid)
            assert newest is not None
            assert (newest.item["author"], newest.item["body"]) == ("ana", "actually host b")
        finally:
            await engine.dispose()


# ── recover_interrupted ──────────────────────────────────────────────────────


class TestRecoverInterrupted:
    @pytest.mark.asyncio
    async def test_repairs_running_turns_releases_open_tasks_and_posts_once(
        self, tmp_path
    ):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            open_run = await _make_run(hunt)
            closed_run = await _make_run(hunt)
            queued_run = await _make_run(hunt)

            open_turn = await _running_turn(service, open_run)
            closed_turn = await _running_turn(service, closed_run)
            queued_turn = (await service.enqueue_turn(queued_run, trigger="kickoff")).item["id"]

            open_task = await _make_task(service, open_run, title="open")
            await service.patch_task(open_task, status="in_progress")
            await service.patch_task(open_task, agent_state={"step": 2})
            waiting_task = await _make_task(service, open_run, title="waiting")
            await service.patch_task(waiting_task, status="in_progress")
            await service.patch_task(waiting_task, agent_state={"step": 1})
            await service.patch_task(waiting_task, status="awaiting_human")
            closed_task = await _make_task(service, closed_run, title="closed")
            await service.patch_task(closed_task, status="in_progress")

            # Close the second run WITHOUT pwnagent hooks (as in the guard
            # tests): its turn strands running, its task strands in_progress.
            await hunt.close_run(closed_run, status="completed")

            report = await service.recover_interrupted()

            assert report == RecoveryReport(
                turns_failed=2,
                tasks_released=1,
                run_ids=tuple(sorted([open_run, closed_run])),
            )
            open_turn_now = (await service.get_turn(open_turn)).item
            assert (
                open_turn_now["state"],
                open_turn_now["error"],
                open_turn_now["ended_at"] is not None,
            ) == ("failed", INTERRUPTED_BY_RESTART_ERROR, True)
            assert (await service.get_turn(closed_turn)).item["state"] == "failed"
            assert (await service.get_turn(queued_turn)).item["state"] == "queued"

            open_task_now = (await service.get_task(open_task)).item
            assert (open_task_now["status"], open_task_now["agent_state"]) == (
                "proposed",
                {"step": 2},
            )
            assert (await service.get_task(waiting_task)).item["status"] == "awaiting_human"
            assert (await service.get_task(closed_task)).item["status"] == "in_progress"

            open_messages = (await service.list_messages(run_id=open_run)).item["messages"]
            system_messages = [m for m in open_messages if m["kind"] == "system"]
            assert len(system_messages) == 1
            assert (
                system_messages[0]["author_kind"],
                system_messages[0]["author"],
                system_messages[0]["body"],
            ) == ("system", "system", RECOVERY_SYSTEM_BODY)
            closed_messages = (await service.list_messages(run_id=closed_run)).item["messages"]
            assert [m for m in closed_messages if m["kind"] == "system"] == []

            # Idempotent: the second sweep repairs and posts nothing.
            assert await service.recover_interrupted() == RecoveryReport(0, 0, ())
            open_messages_after = (await service.list_messages(run_id=open_run)).item[
                "messages"
            ]
            assert len([m for m in open_messages_after if m["kind"] == "system"]) == 1
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_recovery_on_a_clean_session_is_a_no_op(self, tmp_path):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            await service.enqueue_turn(run_id, trigger="kickoff")
            assert await service.recover_interrupted() == RecoveryReport(0, 0, ())
            assert (await service.list_messages(run_id=run_id)).item["messages"] == []
        finally:
            await engine.dispose()


# ── review fixes: only a person's reply resumes; replies stay in their run ──


async def _awaiting_setup(service: PwnAgentService, hunt: HuntService):
    """Open run with an ``awaiting_human`` task and its agent question."""
    run_id = await _make_run(hunt)
    task_id = await _make_task(service, run_id)
    await service.patch_task(task_id, status="in_progress")
    await service.patch_task(task_id, status="awaiting_human")
    question = await service.post_message(
        run_id,
        author_kind="agent",
        author="api-audit",
        kind="question",
        body="which host?",
        task_id=task_id,
    )
    return run_id, task_id, question.item["id"]


class TestResumeOnlyByHuman:
    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("author_kind", "author"),
        [("agent", "api-audit"), ("system", "system")],
    )
    async def test_a_non_human_reply_does_not_resume_the_task(
        self, tmp_path, author_kind, author
    ):
        """An ``awaiting_human`` question is answered by a person: an agent
        or system reply (even threaded as ``in_reply_to``) must not move
        the task back to ``in_progress``."""
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id, task_id, question_id = await _awaiting_setup(service, hunt)
            await service.post_message(
                run_id,
                author_kind=author_kind,
                author=author,
                kind="text",
                body="still working on it",
                in_reply_to=question_id,
            )
            assert (await service.get_task(task_id)).item["status"] == "awaiting_human"
            # Control: the same threaded reply from a human does resume.
            await service.post_message(
                run_id,
                author_kind="human",
                author="eric",
                kind="text",
                body="host a",
                in_reply_to=question_id,
            )
            assert (await service.get_task(task_id)).item["status"] == "in_progress"
        finally:
            await engine.dispose()


class TestCrossRunReply:
    @pytest.mark.asyncio
    async def test_post_message_rejects_a_reply_to_another_runs_question(self, tmp_path):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_a, task_id, question_id = await _awaiting_setup(service, hunt)
            run_b = await _make_run(hunt)
            with pytest.raises(PwnAgentMessageNotFound):
                await service.post_message(
                    run_b,
                    author_kind="human",
                    author="eric",
                    kind="text",
                    body="cross-run reply",
                    in_reply_to=question_id,
                )
            assert (await service.list_messages(run_id=run_b)).item["messages"] == []
            assert (await service.get_task(task_id)).item["status"] == "awaiting_human"
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_post_human_message_rejects_a_reply_to_another_runs_question(
        self, tmp_path
    ):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_a, task_id, question_id = await _awaiting_setup(service, hunt)
            run_b = await _make_run(hunt)
            with pytest.raises(PwnAgentMessageNotFound):
                await service.post_human_message(
                    run_b, participant="eric", text="cross-run", in_reply_to=question_id
                )
            assert (await service.list_messages(run_id=run_b)).item["messages"] == []
            assert await service.claim_turn() is None  # no turn enqueued anywhere
            assert (await service.get_task(task_id)).item["status"] == "awaiting_human"
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_post_message_rejects_a_session_reply_to_a_run_question(self, tmp_path):
        """``None`` (session-level) against a run id is also a mismatch."""
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_a, task_id, question_id = await _awaiting_setup(service, hunt)
            with pytest.raises(PwnAgentMessageNotFound):
                await service.post_message(
                    None,
                    author_kind="human",
                    author="eric",
                    kind="text",
                    body="session-level reply",
                    in_reply_to=question_id,
                )
            assert (await service.get_task(task_id)).item["status"] == "awaiting_human"
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_post_message_rejects_a_run_reply_to_a_session_question(self, tmp_path):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            session_question = await service.post_message(
                None,
                author_kind="system",
                author="system",
                kind="question",
                body="session question?",
            )
            run_a = await _make_run(hunt)
            with pytest.raises(PwnAgentMessageNotFound):
                await service.post_message(
                    run_a,
                    author_kind="human",
                    author="eric",
                    kind="text",
                    body="run reply",
                    in_reply_to=session_question.item["id"],
                )
            assert (await service.list_messages(run_id=run_a)).item["messages"] == []
        finally:
            await engine.dispose()


class TestClaimTurnSkipsClosedRunTurn:
    @pytest.mark.asyncio
    async def test_claim_cancels_the_closed_runs_queued_row_and_claims_the_next(
        self, tmp_path
    ):
        """The stranded-row shape: a ``queued`` turn whose run already
        closed (inserted straight with the ORM, as a close landing
        mid-enqueue would leave it) must not block the session: claim
        cancels it and returns the open run's turn in the same call."""
        service, hunt, engine = await _make_service(tmp_path)
        try:
            closed_run = await _make_run(hunt)
            await hunt.close_run(closed_run, status="completed")
            factory = async_sessionmaker(engine, expire_on_commit=False)
            async with factory() as session:
                stranded = HuntTurnORM(
                    run_id=closed_run,
                    state="queued",
                    trigger="kickoff",
                    created_at=utc_now_iso(),
                )
                session.add(stranded)
                await session.commit()
                stranded_id = stranded.id

            open_run = await _make_run(hunt)
            open_turn_id = (await service.enqueue_turn(open_run, trigger="kickoff")).item["id"]

            claimed = await service.claim_turn()

            assert claimed is not None
            assert (claimed.item["id"], claimed.item["run_id"]) == (open_turn_id, open_run)
            assert (await service.get_turn(stranded_id)).item["state"] == "cancelled"
        finally:
            await engine.dispose()


# ── post_human_message atomicity, mid-transaction ────────────────────────────


async def _install_turn_insert_trigger(engine, *, sql: str) -> None:
    async with engine.begin() as conn:
        await conn.execute(text(sql))


class TestPostHumanMessageAtomicity:
    @pytest.mark.asyncio
    async def test_a_turn_insert_failure_rolls_back_message_resume_and_turn(self, tmp_path):
        """Failure AFTER the message insert, inside the same transaction:
        a trigger aborts every ``hunt_turns`` insert. Neither the message
        nor the turn may survive, and the ``awaiting_human`` task must not
        have moved."""
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id, task_id, question_id = await _awaiting_setup(service, hunt)
            await _install_turn_insert_trigger(
                engine,
                sql=(
                    "CREATE TRIGGER fail_turn_insert BEFORE INSERT ON hunt_turns "
                    "BEGIN SELECT RAISE(ABORT, 'forced turn insert failure'); END"
                ),
            )
            with pytest.raises(IntegrityError):
                await service.post_human_message(
                    run_id, participant="eric", text="host a", in_reply_to=question_id
                )
            human_messages = [
                m
                for m in (await service.list_messages(run_id=run_id)).item["messages"]
                if m["author_kind"] == "human"
            ]
            assert human_messages == []
            assert await service.claim_turn() is None
            assert (await service.get_task(task_id)).item["status"] == "awaiting_human"
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_the_retry_after_a_lost_enqueue_race_posts_one_message(self, tmp_path, monkeypatch):
        """The retry path: the first attempt's turn insert collides (here a
        trigger aborts only inserts stamped with the sentinel timestamp the
        patched clock hands out first) and the whole transaction retries --
        exactly ONE message and ONE turn must come out of it."""
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id, task_id, question_id = await _awaiting_setup(service, hunt)
            await _install_turn_insert_trigger(
                engine,
                sql=(
                    "CREATE TRIGGER fail_first_turn_insert BEFORE INSERT ON hunt_turns "
                    "WHEN NEW.created_at = '2000-01-01T00:00:00+00:00' "
                    "BEGIN SELECT RAISE(ABORT, 'forced first turn insert failure'); END"
                ),
            )

            class _SentinelClock:
                """Sentinel on the first call only, real time afterwards.

                The first ``utc_now_iso`` call inside ``post_human_message``
                is the transaction's ``now`` (one call per attempt), so a
                turn inserted by the first attempt carries the sentinel
                timestamp the trigger aborts on; the retry stamps real time
                and goes through."""

                def __init__(self) -> None:
                    self.calls = 0

                def __call__(self) -> str:
                    self.calls += 1
                    if self.calls == 1:
                        return "2000-01-01T00:00:00+00:00"
                    return utc_now_iso()

            clock = _SentinelClock()
            monkeypatch.setattr(pwnagent_service_module, "utc_now_iso", clock)

            result = await service.post_human_message(
                run_id, participant="eric", text="host a", in_reply_to=question_id
            )
            # Two attempts ran (the clock is consulted once per attempt):
            # the retry path, not a plain first-try success, produced this.
            assert clock.calls == 2

            human_messages = [
                m
                for m in (await service.list_messages(run_id=run_id)).item["messages"]
                if m["author_kind"] == "human"
            ]
            assert len(human_messages) == 1
            assert human_messages[0]["id"] == result.message.item["id"]
            assert result.turn.item["trigger_ref"] == str(result.message.item["id"])
            assert (await service.get_task(task_id)).item["status"] == "in_progress"
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_two_concurrent_human_messages_group_into_one_turn(self, tmp_path):
        service, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = await _make_run(hunt)
            first, second = await asyncio.gather(
                service.post_human_message(run_id, participant="eric", text="one"),
                service.post_human_message(run_id, participant="ana", text="two"),
            )
            assert first.message.item["id"] != second.message.item["id"]
            assert first.turn.item["id"] == second.turn.item["id"]
            messages = (await service.list_messages(run_id=run_id)).item["messages"]
            assert sorted(m["body"] for m in messages) == ["one", "two"]
            claimed = await service.claim_turn()
            assert claimed is not None
            assert claimed.item["id"] == first.turn.item["id"]
            assert await service.claim_turn() is None
        finally:
            await engine.dispose()
