"""Contract tests for :mod:`pwnproxy.services.pwnagent.turn` (C2).

Real temporary SQLite for the board (``hunt.db``) and the role catalog
(``agents.db``); the orchestrator and the specialist loop are doubles
returning fabricated ``OrchestratorTurnResult``/``LoopResult`` values, so
what is proven here is run_turn's own decisions: skip rule, re-scans,
stale-result drops, result application and cost accounting.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field

import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from pwnproxy.ai.llm.models import LLMResponse
from pwnproxy.ai.llm.testing import FakeLLMClient
from pwnproxy.services.agents.storage import AgentsStorage
from pwnproxy.services.hunt.service import HuntService
from pwnproxy.services.hunt.storage import HuntStorage
from pwnproxy.services.pwnagent import turn
from pwnproxy.services.pwnagent.loop import (
    LoopLimits,
    LoopOutcome,
    LoopProgress,
    LoopResult,
    ResumeInput,
)
from pwnproxy.services.pwnagent.orchestrator import OrchestratorDeps, OrchestratorTurnResult
from pwnproxy.services.pwnagent.resume import APPROVAL_QUEUE_BUSY_SUMMARY
from pwnproxy.services.pwnagent.resume import scan_tasks_to_run as real_scan
from pwnproxy.services.pwnagent.service import PwnAgentService
from pwnproxy.services.pwnagent.storage import PwnAgentStorage
from pwnproxy.services.session.manager import ScopeConfig

ROLE = "api-audit"


@dataclass
class _Env:
    service: PwnAgentService
    hunt: HuntService
    deps: OrchestratorDeps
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
    agents_engine = create_async_engine(f"sqlite+aiosqlite:///{(base / 'agents.db').as_posix()}")
    agents = AgentsStorage(agents_engine)
    await agents.create_table()
    hunt = HuntService(engine)
    service = PwnAgentService(engine)
    run_id = (await hunt.create_run()).item["id"]
    scope = ScopeConfig({"enabled": True, "in_scope": ["example.com"], "out_of_scope": []})
    deps = OrchestratorDeps(
        pwnagent=service,
        hunt=hunt,
        agents=agents,
        get_scope=lambda: scope,
    )
    return _Env(service=service, hunt=hunt, deps=deps, run_id=run_id, engines=(engine, agents_engine))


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


@dataclass
class FakeLoop:
    """Class-level fake SpecialistLoop: per-task fabricated behaviors."""

    behaviors: dict[str, dict] = field(default_factory=dict)
    runs: list[tuple[str, ResumeInput | None]] = field(default_factory=list)
    concurrent: int = 0
    max_concurrent: int = 0
    #: The ``external_provider`` each loop was constructed with (by identity).
    external_providers: list[object] = field(default_factory=list)

    def __init__(
        self,
        *,
        service,
        agents,
        get_scope,
        llm,
        registry,
        limits,
        on_progress=None,
        on_scope_refused=None,
        get_dns_domain=None,
        get_policies=None,
        on_permission_hardened=None,
        get_cartographer_map=None,
        external_provider=None,
    ):
        self._on_progress = on_progress
        self._on_scope_refused = on_scope_refused
        self._get_dns_domain = get_dns_domain
        self._get_policies = get_policies
        self._on_permission_hardened = on_permission_hardened
        self._get_cartographer_map = get_cartographer_map
        self.external_provider = external_provider
        type(self).external_providers.append(external_provider)
        self.get_scope = get_scope
        self.limits = limits
        self.registry = registry

    async def run(self, task_id: str, *, resume: ResumeInput | None = None) -> LoopResult:
        cls = type(self)
        cls.runs.append((task_id, resume))
        behavior = cls.behaviors[task_id]
        cls.concurrent += 1
        cls.max_concurrent = max(cls.max_concurrent, cls.concurrent)
        try:
            if self._on_progress is not None:
                for progress in behavior.get("progress", ()):
                    await self._on_progress(progress)
            if behavior.get("during") is not None:
                await behavior["during"]()
            if behavior.get("sleep"):
                await asyncio.sleep(behavior["sleep"])
            return behavior["result"]
        finally:
            cls.concurrent -= 1


def _install_fake_loop(monkeypatch) -> type[FakeLoop]:
    FakeLoop.behaviors = {}
    FakeLoop.runs = []
    FakeLoop.concurrent = 0
    FakeLoop.max_concurrent = 0
    FakeLoop.external_providers = []
    monkeypatch.setattr(turn, "SpecialistLoop", FakeLoop)
    return FakeLoop


def _resp(*, cost=None, model="fake-1") -> LLMResponse:
    return LLMResponse(text="", provider="fake", model=model, cost_usd=cost)


def _install_fake_orchestrator(monkeypatch, *, failed=False, error=None, responses=(), during=None):
    calls: list[tuple[str, str | None, int]] = []

    async def fake(deps, llm, *, run_id, trigger, trigger_ref, max_parallel_tasks):
        calls.append((trigger, trigger_ref, max_parallel_tasks))
        if during is not None:
            await during()
        return OrchestratorTurnResult(
            applied=(),
            rejected=(),
            dispatched_task_ids=(),
            responses=tuple(responses),
            failed=failed,
            error=error,
        )

    monkeypatch.setattr(turn, "run_orchestrator_turn", fake)
    return calls


async def _task(env: _Env, *, host: str | None = "example.com", role: str = ROLE) -> str:
    change = await env.service.create_task(
        env.run_id, title="t", role=role, created_by="agent:orchestrator", host=host, question="can I?"
    )
    return change.item["id"]


async def _in_progress(env: _Env, task_id: str, *, pending_kind: str | None = None) -> None:
    await env.service.patch_task(task_id, status="in_progress")
    if pending_kind is not None:
        await env.service.patch_task(
            task_id,
            agent_state={
                "pending": {
                    "kind": pending_kind,
                    "call": {"id": "c1", "name": "repeater_send", "arguments": {}},
                }
            },
        )


async def _question(env: _Env, task_id: str | None, *, payload=None) -> int:
    change = await env.service.post_message(
        env.run_id,
        author_kind="agent",
        author=ROLE,
        kind="question",
        body="what should I do?",
        payload=payload,
        task_id=task_id,
    )
    return change.item["id"]


async def _answer(env: _Env, question_id: int, *, body: str = "the staging creds") -> int:
    change = await env.service.post_message(
        env.run_id,
        author_kind="human",
        author="tester",
        kind="text",
        body=body,
        in_reply_to=question_id,
    )
    return change.item["id"]


async def _awaiting_approval(env: _Env, task_id: str) -> int:
    await _in_progress(env, task_id, pending_kind="approval")
    approval = await env.hunt.create_approval(env.run_id, action={"method": "repeater_send"})
    await _question(env, task_id, payload={"approval_id": approval.item["id"], "task_id": task_id})
    await env.service.patch_task(task_id, status="awaiting_human")
    return approval.item["id"]


def _done(summary: str = "all clean", **kwargs) -> LoopResult:
    return LoopResult(outcome=LoopOutcome.DONE, status="clean", summary=summary, **kwargs)


async def _run(
    env: _Env,
    *,
    trigger="manual",
    trigger_ref=None,
    max_parallel_tasks=3,
    turn_id=None,
    external_provider=None,
):
    return await turn.run_turn(
        env.deps,
        FakeLLMClient([]),
        run_id=env.run_id,
        trigger=trigger,
        trigger_ref=trigger_ref,
        limits=LoopLimits(),
        max_parallel_tasks=max_parallel_tasks,
        turn_id=turn_id,
        external_provider=external_provider,
    )


async def _messages(env: _Env) -> list[dict]:
    return (await env.service.list_messages(run_id=env.run_id, limit=1000)).item["messages"]


class TestOrchestratorSkip:
    @pytest.mark.asyncio
    async def test_approval_decided_with_resume_skips_orchestrator(self, make_env, monkeypatch):
        _install_fake_loop(monkeypatch)
        orch_calls = _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        task_id = await _task(env)
        approval_id = await _awaiting_approval(env, task_id)
        await env.hunt.decide_approval(
            approval_id, decision="approved", decided_by="tester", decision_reason="go"
        )
        FakeLoop.behaviors[task_id] = {"result": _done()}

        result = await _run(env, trigger="approval_decided", trigger_ref=str(approval_id))

        assert orch_calls == []
        assert [(t, r.kind if r else None) for t, r in FakeLoop.runs] == [(task_id, "approved")]
        assert result.failed is False
        assert result.ended_task_ids == (task_id,)

    @pytest.mark.asyncio
    async def test_human_answer_to_task_question_skips_orchestrator(self, make_env, monkeypatch):
        _install_fake_loop(monkeypatch)
        orch_calls = _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        task_id = await _task(env)
        await _in_progress(env, task_id, pending_kind="human")
        answer_id = await _answer(env, await _question(env, task_id))
        FakeLoop.behaviors[task_id] = {"result": _done()}

        result = await _run(env, trigger="human_message", trigger_ref=str(answer_id))

        assert orch_calls == []
        assert [(t, r.kind if r else None) for t, r in FakeLoop.runs] == [(task_id, "answer")]
        assert result.ended_task_ids == (task_id,)

    @pytest.mark.asyncio
    async def test_free_human_message_does_not_skip(self, make_env, monkeypatch):
        _install_fake_loop(monkeypatch)
        orch_calls = _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        task_id = await _task(env)
        await _in_progress(env, task_id)
        free = await env.service.post_message(
            env.run_id, author_kind="human", author="tester", kind="text", body="new idea"
        )
        FakeLoop.behaviors[task_id] = {"result": _done()}

        await _run(env, trigger="human_message", trigger_ref=str(free.item["id"]))

        assert orch_calls == [("human_message", str(free.item["id"]), 3)]

    @pytest.mark.asyncio
    async def test_human_answer_to_taskless_question_does_not_skip(self, make_env, monkeypatch):
        _install_fake_loop(monkeypatch)
        orch_calls = _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        task_id = await _task(env)
        await _in_progress(env, task_id)
        answer_id = await _answer(env, await _question(env, None))
        FakeLoop.behaviors[task_id] = {"result": _done()}

        await _run(env, trigger="human_message", trigger_ref=str(answer_id))

        assert orch_calls == [("human_message", str(answer_id), 3)]

    @pytest.mark.asyncio
    async def test_kickoff_never_skips(self, make_env, monkeypatch):
        _install_fake_loop(monkeypatch)
        orch_calls = _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        task_id = await _task(env)
        await _in_progress(env, task_id)
        FakeLoop.behaviors[task_id] = {"result": _done()}

        await _run(env, trigger="kickoff", max_parallel_tasks=2)

        assert orch_calls == [("kickoff", None, 2)]

    @pytest.mark.asyncio
    async def test_nothing_to_resume_does_not_skip(self, make_env, monkeypatch):
        _install_fake_loop(monkeypatch)
        orch_calls = _install_fake_orchestrator(monkeypatch)
        env = await make_env()

        result = await _run(env, trigger="approval_decided", trigger_ref="999")

        assert orch_calls == [("approval_decided", "999", 3)]
        assert result.any_task_ended is False


class TestRunTurn:
    @pytest.mark.asyncio
    async def test_orchestrator_failure_charges_and_runs_no_loops(self, make_env, monkeypatch):
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(
            monkeypatch, failed=True, error="x" * 500, responses=[_resp(cost=0.02, model="orch-1")]
        )
        env = await make_env()
        task_id = await _task(env)
        await _in_progress(env, task_id)
        FakeLoop.behaviors[task_id] = {"result": _done()}

        result = await _run(env)

        assert FakeLoop.runs == []
        assert result.failed is True
        assert result.error == "x" * 200
        assert result.cost_usd == 0.02
        assert result.model == "orch-1"
        assert result.any_task_ended is False

    @pytest.mark.asyncio
    async def test_orchestrator_dispatch_is_picked_up_by_the_rescan(self, make_env, monkeypatch):
        _install_fake_loop(monkeypatch)
        env = await make_env()
        task_id = await _task(env)
        dispatched = await _task(env)

        async def during():
            await _in_progress(env, dispatched)

        _install_fake_orchestrator(monkeypatch, during=during)
        FakeLoop.behaviors[task_id] = {}
        FakeLoop.behaviors[dispatched] = {"result": _done()}

        result = await _run(env)

        assert [t for t, _ in FakeLoop.runs if t == dispatched] == [dispatched]
        assert result.ended_task_ids == (dispatched,)

    @pytest.mark.asyncio
    async def test_task_closed_between_scan_and_launch_is_skipped(self, make_env, monkeypatch):
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        task_id = await _task(env)
        await _in_progress(env, task_id, pending_kind="human")
        qid = await _question(env, task_id)
        await _answer(env, qid)
        FakeLoop.behaviors[task_id] = {"result": _done()}

        async def closing_scan(service, hunt, *, run_id):
            found = await real_scan(service, hunt, run_id=run_id)
            await service.patch_task(task_id, status="discarded")
            return found

        monkeypatch.setattr(turn, "scan_tasks_to_run", closing_scan)

        result = await _run(env, trigger="human_message", trigger_ref=str(qid + 1))

        assert FakeLoop.runs == []
        assert result.any_task_ended is False
        assert (await env.service.get_task(task_id)).item["status"] == "discarded"

    @pytest.mark.asyncio
    async def test_result_of_task_closed_mid_loop_is_dropped(self, make_env, monkeypatch):
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        task_id = await _task(env)
        await _in_progress(env, task_id)

        async def close_it():
            await env.service.patch_task(task_id, status="done", summary="closed by human")

        FakeLoop.behaviors[task_id] = {
            "during": close_it,
            "result": _done("loop says done", cost_usd=0.05, model="loop-1"),
        }

        result = await _run(env)

        item = (await env.service.get_task(task_id)).item
        assert (item["status"], item["summary"]) == ("done", "closed by human")
        bodies = [m["body"] for m in await _messages(env)]
        assert "loop says done" not in bodies
        assert result.any_task_ended is False
        assert result.ended_task_ids == ()
        assert result.cost_usd == 0.05  # the spend still counts

    @pytest.mark.asyncio
    async def test_max_parallel_tasks_bounds_concurrency_not_the_turn(self, make_env, monkeypatch):
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        task_ids = []
        for _ in range(3):
            tid = await _task(env)
            await _in_progress(env, tid)
            FakeLoop.behaviors[tid] = {"result": _done(), "sleep": 0.25}
            task_ids.append(tid)

        result = await _run(env, max_parallel_tasks=2)

        assert FakeLoop.max_concurrent == 2
        assert sorted(t for t, _ in FakeLoop.runs) == sorted(task_ids)
        assert sorted(result.ended_task_ids) == sorted(task_ids)

    @pytest.mark.asyncio
    async def test_all_unknown_cost_stays_none(self, make_env, monkeypatch):
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch, responses=[_resp(cost=None)])
        env = await make_env()
        task_id = await _task(env)
        await _in_progress(env, task_id)
        FakeLoop.behaviors[task_id] = {
            "result": LoopResult(outcome=LoopOutcome.DONE, summary="s", cost_usd=None, cost_unknown_calls=2)
        }

        result = await _run(env)

        assert result.cost_usd is None
        assert result.cost_unknown_calls == 3


class TestApplyResult:
    @pytest.mark.asyncio
    async def test_done_patches_and_posts_summary(self, make_env, monkeypatch):
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        task_id = await _task(env)
        await _in_progress(env, task_id)
        FakeLoop.behaviors[task_id] = {"result": _done("report ready")}

        result = await _run(env)

        item = (await env.service.get_task(task_id)).item
        assert (item["status"], item["summary"]) == ("done", "report ready")
        texts = [m for m in await _messages(env) if m["kind"] == "text" and m["task_id"] == task_id]
        assert [(m["author_kind"], m["author"], m["body"]) for m in texts] == [
            ("agent", ROLE, "report ready")
        ]
        assert result.ended_task_ids == (task_id,)

    @pytest.mark.asyncio
    async def test_blocked_patches_and_posts_system_line(self, make_env, monkeypatch):
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        task_id = await _task(env)
        await _in_progress(env, task_id)
        FakeLoop.behaviors[task_id] = {
            "result": LoopResult(outcome=LoopOutcome.BLOCKED, reason="budget exhausted")
        }

        result = await _run(env)

        item = (await env.service.get_task(task_id)).item
        assert (item["status"], item["summary"]) == ("blocked", "budget exhausted")
        texts = [m for m in await _messages(env) if m["task_id"] == task_id]
        assert [(m["author_kind"], m["body"]) for m in texts] == [
            ("system", f"{ROLE}: blocked — budget exhausted")
        ]
        assert result.ended_task_ids == (task_id,)

    @pytest.mark.asyncio
    async def test_needs_approval_creates_approval_question_then_pauses(self, make_env, monkeypatch):
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        task_id = await _task(env)
        await _in_progress(env, task_id)
        from pwnproxy.ai.llm.models import LLMToolCall

        FakeLoop.behaviors[task_id] = {
            "result": LoopResult(
                outcome=LoopOutcome.NEEDS_APPROVAL,
                pending_call=LLMToolCall(id="c9", name="repeater_send", arguments={"url": "https://x/"}),
            )
        }

        result = await _run(env)

        approvals = (await env.hunt.list_approvals(env.run_id)).item["approvals"]
        assert len(approvals) == 1
        assert approvals[0]["status"] == "pending"
        assert approvals[0]["action"]["method"] == "REPEATER_SEND"  # hunt normalizes
        questions = [m for m in await _messages(env) if m["kind"] == "question"]
        assert len(questions) == 1
        payload = questions[0]["payload"]
        assert payload["approval_id"] == approvals[0]["id"]
        assert payload["task_id"] == task_id
        assert payload["tool"] == "repeater_send"
        assert questions[0]["body"] == "Needs approval: repeater_send on example.com"
        item = (await env.service.get_task(task_id)).item
        assert item["status"] == "awaiting_human"
        assert result.any_task_ended is False

    @pytest.mark.asyncio
    async def test_needs_approval_conflict_blocks_as_queue_busy(self, make_env, monkeypatch):
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        task_id = await _task(env)
        await _in_progress(env, task_id)
        await env.hunt.create_approval(env.run_id, action={"method": "other_tool"})
        from pwnproxy.ai.llm.models import LLMToolCall

        FakeLoop.behaviors[task_id] = {
            "result": LoopResult(
                outcome=LoopOutcome.NEEDS_APPROVAL,
                pending_call=LLMToolCall(id="c9", name="repeater_send", arguments={}),
            )
        }

        result = await _run(env)

        item = (await env.service.get_task(task_id)).item
        assert (item["status"], item["summary"]) == ("blocked", APPROVAL_QUEUE_BUSY_SUMMARY)
        questions = [m for m in await _messages(env) if m["kind"] == "question"]
        assert questions == []
        assert result.any_task_ended is False

    @pytest.mark.asyncio
    async def test_needs_human_posts_question_then_pauses(self, make_env, monkeypatch):
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        task_id = await _task(env)
        await _in_progress(env, task_id)
        FakeLoop.behaviors[task_id] = {
            "result": LoopResult(outcome=LoopOutcome.NEEDS_HUMAN, question="which env?")
        }

        result = await _run(env)

        questions = [m for m in await _messages(env) if m["kind"] == "question"]
        assert [(m["body"], m["task_id"]) for m in questions] == [("which env?", task_id)]
        assert (await env.service.get_task(task_id)).item["status"] == "awaiting_human"
        assert result.any_task_ended is False

    @pytest.mark.asyncio
    async def test_on_progress_reports_deltas_and_posts_progress(self, make_env, monkeypatch):
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        hosted = await _task(env)
        await _in_progress(env, hosted)
        hostless = await _task(env, host=None)
        await _in_progress(env, hostless)

        events: list[dict] = []
        real_add = env.hunt.add_client_event

        async def recording_add(run_id, **kwargs):
            events.append(kwargs)
            return await real_add(run_id, **kwargs)

        monkeypatch.setattr(env.hunt, "add_client_event", recording_add)

        def prog(task_id, step, total):
            return LoopProgress(
                task_id=task_id, role=ROLE, step=step, tools=("search_flows",), request_calls=total
            )

        FakeLoop.behaviors[hosted] = {
            "progress": [prog(hosted, 1, 3), prog(hosted, 2, 5)],
            "result": _done(),
        }
        FakeLoop.behaviors[hostless] = {"progress": [prog(hostless, 1, 4)], "result": _done()}

        await _run(env)

        deltas = [(e["role"], e["event_type"], e["target_host"], e["request_count"]) for e in events]
        assert deltas == [
            ("checker", "progress", "example.com", 3),  # api-audit -> hunt role
            ("checker", "progress", "example.com", 2),
        ]
        progress_bodies = sorted(
            m["body"] for m in await _messages(env) if m["kind"] == "progress"
        )
        assert progress_bodies == ["step 1: search_flows", "step 1: search_flows", "step 2: search_flows"]

    @pytest.mark.asyncio
    async def test_external_provider_reaches_the_loop_by_identity(self, make_env, monkeypatch):
        """D12/D13: ``run_turn`` hands the provider straight to ``SpecialistLoop``."""
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        task_id = await _task(env)
        await _in_progress(env, task_id)
        FakeLoop.behaviors[task_id] = {"result": _done()}

        async def provider():
            return {}

        await _run(env, external_provider=provider)

        assert len(FakeLoop.external_providers) == 1
        assert FakeLoop.external_providers[0] is provider
