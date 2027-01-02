"""Contract tests for :mod:`pwnproxy.services.pwnagent.resume` (C2).

Real temporary SQLite for both stores (``hunt.db`` board + hunt runs and
approvals on the same engine), real services throughout -- the scan's
decisions are only meaningful against the persisted board, the question
messages and the hunt approvals it reads.
"""

from __future__ import annotations

from dataclasses import dataclass

import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from pwnproxy.services.hunt.service import APPROVAL_DECIDER_ORCHESTRATOR, HuntService
from pwnproxy.services.hunt.storage import HuntStorage
from pwnproxy.services.pwnagent.loop import ResumeInput
from pwnproxy.services.pwnagent.resume import APPROVAL_QUEUE_BUSY_SUMMARY, scan_tasks_to_run
from pwnproxy.services.pwnagent.service import PwnAgentService
from pwnproxy.services.pwnagent.storage import PwnAgentStorage


@dataclass
class _Env:
    service: PwnAgentService
    hunt: HuntService
    run_id: str
    engines: tuple[AsyncEngine, ...] = ()

    async def dispose(self) -> None:
        for engine in self.engines:
            await engine.dispose()


async def _make_env(tmp_path, *, subdir: str = "env") -> _Env:
    base = tmp_path / subdir
    base.mkdir(parents=True, exist_ok=True)
    engine = create_async_engine(f"sqlite+aiosqlite:///{(base / 'hunt.db').as_posix()}")
    await HuntStorage(engine).create_table()
    await PwnAgentStorage(engine).create_table()
    hunt = HuntService(engine)
    service = PwnAgentService(engine)
    run_id = (await hunt.create_run()).item["id"]
    return _Env(service=service, hunt=hunt, run_id=run_id, engines=(engine,))


@pytest_asyncio.fixture
async def make_env(tmp_path):
    created: list[_Env] = []

    async def factory(**kwargs) -> _Env:
        env = await _make_env(tmp_path, **kwargs)
        created.append(env)
        return env

    yield factory
    for env in created:
        await env.dispose()


async def _task(env: _Env, *, host: str | None = "example.com") -> str:
    change = await env.service.create_task(
        env.run_id, title="t", role="api-audit", created_by="agent:orchestrator", host=host
    )
    return change.item["id"]


async def _in_progress(env: _Env, task_id: str, *, pending_kind: str | None = None) -> None:
    await env.service.patch_task(task_id, status="in_progress")
    if pending_kind is not None:
        await env.service.patch_task(
            task_id, agent_state={"pending": {"kind": pending_kind, "call": {"id": "c1", "name": "repeater_send", "arguments": {}}}}
        )


async def _question(env: _Env, task_id: str, *, payload: dict | None = None) -> int:
    change = await env.service.post_message(
        env.run_id,
        author_kind="agent",
        author="api-audit",
        kind="question",
        body="what should I do?",
        payload=payload,
        task_id=task_id,
    )
    return change.item["id"]


async def _answer(env: _Env, question_id: int, *, body: str = "the staging creds") -> None:
    await env.service.post_message(
        env.run_id,
        author_kind="human",
        author="tester",
        kind="text",
        body=body,
        in_reply_to=question_id,
    )


async def _awaiting_approval(
    env: _Env, task_id: str, *, decider: str = "person"
) -> int:
    """Park *task_id* on an approval pause linked to a fresh pending approval."""
    await _in_progress(env, task_id, pending_kind="approval")
    approval = await env.hunt.create_approval(
        env.run_id, action={"method": "repeater_send"}, decider=decider
    )
    await _question(env, task_id, payload={"approval_id": approval.item["id"], "task_id": task_id})
    await env.service.patch_task(task_id, status="awaiting_human")
    return approval.item["id"]


class TestScanInProgress:
    @pytest.mark.asyncio
    async def test_in_progress_without_agent_state_enters_clean(self, make_env):
        env = await make_env()
        task_id = await _task(env)
        await _in_progress(env, task_id)

        runs = await scan_tasks_to_run(env.service, env.hunt, run_id=env.run_id)

        assert [(t.task_id, t.role, t.host, t.resume) for t in runs] == [(task_id, "api-audit", "example.com", None)]

    @pytest.mark.asyncio
    async def test_in_progress_with_checkpoint_but_no_pending_enters_plain(self, make_env):
        env = await make_env()
        task_id = await _task(env)
        await _in_progress(env, task_id)
        await env.service.patch_task(task_id, agent_state={"history": [], "steps": 2, "pending": None})

        runs = await scan_tasks_to_run(env.service, env.hunt, run_id=env.run_id)

        assert [(t.task_id, t.resume) for t in runs] == [(task_id, None)]

    @pytest.mark.asyncio
    async def test_in_progress_human_pending_resumes_with_the_answer(self, make_env):
        env = await make_env()
        task_id = await _task(env)
        await _in_progress(env, task_id, pending_kind="human")
        qid = await _question(env, task_id)
        await _answer(env, qid)

        runs = await scan_tasks_to_run(env.service, env.hunt, run_id=env.run_id)

        assert len(runs) == 1
        assert runs[0].resume is not None
        assert runs[0].resume.kind == "answer"
        assert runs[0].resume.text == "the staging creds"

    @pytest.mark.asyncio
    async def test_in_progress_human_pending_without_answer_still_enters(self, make_env):
        env = await make_env()
        task_id = await _task(env)
        await _in_progress(env, task_id, pending_kind="human")
        await _question(env, task_id)

        runs = await scan_tasks_to_run(env.service, env.hunt, run_id=env.run_id)

        assert [(t.task_id, t.resume) for t in runs] == [(task_id, None)]

    @pytest.mark.asyncio
    async def test_in_progress_approval_pending_is_a_bug_but_does_not_sink_the_scan(self, make_env):
        env = await make_env()
        task_id = await _task(env)
        await _in_progress(env, task_id, pending_kind="approval")

        runs = await scan_tasks_to_run(env.service, env.hunt, run_id=env.run_id)

        assert [(t.task_id, t.resume) for t in runs] == [(task_id, None)]

    @pytest.mark.asyncio
    async def test_in_progress_sending_mark_is_a_normal_continuation_without_warning(
        self, make_env, caplog
    ):
        """A ``sending`` pending is a normal request mark, not a bug: plain
        continuation and no 'unknown pending kind' warning."""
        env = await make_env()
        task_id = await _task(env)
        await _in_progress(env, task_id, pending_kind="sending")

        with caplog.at_level("WARNING"):
            runs = await scan_tasks_to_run(env.service, env.hunt, run_id=env.run_id)

        assert [(t.task_id, t.resume) for t in runs] == [(task_id, None)]
        assert "unknown pending kind" not in caplog.text


class TestScanApprovalResume:
    @pytest.mark.asyncio
    async def test_decided_approved_resumes_and_patches_in_progress(self, make_env):
        env = await make_env()
        task_id = await _task(env)
        approval_id = await _awaiting_approval(env, task_id)
        await env.hunt.decide_approval(
            approval_id, decision="approved", decided_by="tester", decision_reason="go ahead"
        )

        runs = await scan_tasks_to_run(env.service, env.hunt, run_id=env.run_id)

        assert len(runs) == 1
        assert runs[0].resume is not None
        assert (runs[0].resume.kind, runs[0].resume.text) == ("approved", "go ahead")
        assert (await env.service.get_task(task_id)).item["status"] == "in_progress"

    @pytest.mark.asyncio
    async def test_decided_rejected_resumes_with_reason(self, make_env):
        env = await make_env()
        task_id = await _task(env)
        approval_id = await _awaiting_approval(env, task_id)
        await env.hunt.decide_approval(
            approval_id, decision="rejected", decided_by="tester", decision_reason="too destructive"
        )

        runs = await scan_tasks_to_run(env.service, env.hunt, run_id=env.run_id)

        assert len(runs) == 1
        assert runs[0].resume is not None
        assert (runs[0].resume.kind, runs[0].resume.text) == ("rejected", "too destructive")

    @pytest.mark.asyncio
    async def test_still_pending_approval_does_not_enter(self, make_env):
        env = await make_env()
        task_id = await _task(env)
        await _awaiting_approval(env, task_id)

        runs = await scan_tasks_to_run(env.service, env.hunt, run_id=env.run_id)

        assert runs == ()
        assert (await env.service.get_task(task_id)).item["status"] == "awaiting_human"

    @pytest.mark.asyncio
    async def test_missing_approval_link_skips_the_task(self, make_env):
        env = await make_env()
        task_id = await _task(env)
        await _in_progress(env, task_id, pending_kind="approval")
        await _question(env, task_id, payload={"task_id": task_id})
        await env.service.patch_task(task_id, status="awaiting_human")

        runs = await scan_tasks_to_run(env.service, env.hunt, run_id=env.run_id)

        assert runs == ()
        assert (await env.service.get_task(task_id)).item["status"] == "awaiting_human"


class TestScanBlockedQueue:
    async def _blocked_queue_busy(self, env: _Env) -> str:
        task_id = await _task(env)
        await _in_progress(env, task_id, pending_kind="approval")
        await env.service.patch_task(task_id, status="blocked", summary=APPROVAL_QUEUE_BUSY_SUMMARY)
        return task_id

    @pytest.mark.asyncio
    async def test_oldest_queue_busy_task_frees_up_without_pending_approval(self, make_env):
        env = await make_env()
        oldest = await self._blocked_queue_busy(env)
        newer = await self._blocked_queue_busy(env)

        runs = await scan_tasks_to_run(env.service, env.hunt, run_id=env.run_id)

        assert [(t.task_id, t.resume) for t in runs] == [(oldest, None)]
        assert (await env.service.get_task(oldest)).item["status"] == "in_progress"
        assert (await env.service.get_task(newer)).item["status"] == "blocked"

    @pytest.mark.asyncio
    async def test_queue_busy_waits_while_another_approval_is_pending(self, make_env):
        env = await make_env()
        busy = await self._blocked_queue_busy(env)
        await env.hunt.create_approval(env.run_id, action={"method": "repeater_send"})

        runs = await scan_tasks_to_run(env.service, env.hunt, run_id=env.run_id)

        assert runs == ()
        assert (await env.service.get_task(busy)).item["status"] == "blocked"


class TestScanSkipsTheRest:
    @pytest.mark.asyncio
    async def test_proposed_done_discarded_and_other_blocked_never_enter(self, make_env):
        env = await make_env()
        proposed = await _task(env)
        done = await _task(env)
        await _in_progress(env, done)
        await env.service.patch_task(done, status="done", summary="finished")
        discarded = await _task(env)
        await env.service.patch_task(discarded, status="discarded")
        blocked_other = await _task(env)
        await _in_progress(env, blocked_other)
        await env.service.patch_task(blocked_other, status="blocked", summary="budget exhausted")
        awaiting_human = await _task(env)
        await _in_progress(env, awaiting_human, pending_kind="human")
        await _question(env, awaiting_human)
        await env.service.patch_task(awaiting_human, status="awaiting_human")

        runs = await scan_tasks_to_run(env.service, env.hunt, run_id=env.run_id)

        assert runs == ()
        statuses = {
            t: (await env.service.get_task(t)).item["status"]
            for t in (proposed, done, discarded, blocked_other, awaiting_human)
        }
        assert statuses == {
            proposed: "proposed",
            done: "done",
            discarded: "discarded",
            blocked_other: "blocked",
            awaiting_human: "awaiting_human",
        }

class TestApprovalDecidedByOrchestrator:
    """``by_person`` records whether a person gave the approval (D8)."""

    @pytest.mark.asyncio
    async def test_awaiting_human_approved_by_orchestrator_has_by_person_false(
        self, make_env
    ):
        env = await make_env()
        task_id = await _task(env)
        approval_id = await _awaiting_approval(
            env, task_id, decider=APPROVAL_DECIDER_ORCHESTRATOR
        )
        await env.hunt.decide_approval(
            approval_id,
            decision="approved",
            decided_by=APPROVAL_DECIDER_ORCHESTRATOR,
            decision_reason="proportionate",
        )

        runs = await scan_tasks_to_run(env.service, env.hunt, run_id=env.run_id)

        assert [(t.task_id, t.resume) for t in runs] == [
            (
                task_id,
                ResumeInput(
                    kind="approved", text="proportionate", by_person=False
                ),
            )
        ]

    @pytest.mark.asyncio
    async def test_awaiting_human_approved_by_person_has_by_person_true(self, make_env):
        env = await make_env()
        task_id = await _task(env)
        approval_id = await _awaiting_approval(env, task_id)
        await env.hunt.decide_approval(
            approval_id,
            decision="approved",
            decided_by="tester",
            decision_reason="go ahead",
        )

        runs = await scan_tasks_to_run(env.service, env.hunt, run_id=env.run_id)

        assert [(t.task_id, t.resume) for t in runs] == [
            (task_id, ResumeInput(kind="approved", text="go ahead", by_person=True))
        ]
