"""Contract tests for :mod:`pwnproxy.services.pwnagent.worker` (C2).

Real temporary SQLite + real services; the specialist loop and the
orchestrator are doubles (fabricated results), the session manager is a
minimal fake exposing what the worker reads (active name + hunt engine),
and the poll loop runs for real through a real ``TaskStore``.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncEngine, async_sessionmaker, create_async_engine

from pwnproxy.ai.llm.models import LLMMessage, LLMRequest, LLMResponse
from pwnproxy.ai.llm.testing import FakeLLMClient
from pwnproxy.services.agents.storage import AgentsStorage
from pwnproxy.services.hunt.service import HuntService
from pwnproxy.services.hunt.storage import HuntStorage
from pwnproxy.services.pwnagent import turn as turn_module
from pwnproxy.services.pwnagent import worker as worker_module
from pwnproxy.services.pwnagent.config import PwnAgentConfig
from pwnproxy.services.pwnagent.loop import LoopOutcome, LoopResult
from pwnproxy.services.pwnagent.orchestrator import OrchestratorTurnResult
from pwnproxy.services.pwnagent.service import PwnAgentService
from pwnproxy.services.pwnagent.storage import HuntTurnORM, PwnAgentStorage
from pwnproxy.services.pwnagent.worker import PwnAgentWorker
from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.services.session.store import TaskStore

ROLE = "api-audit"


class FakeSessionManager:
    def __init__(self, engine: AsyncEngine, name: str | None = "session-a") -> None:
        self._engine = engine
        self._name = name

    @property
    def active_name(self) -> str | None:
        return self._name

    def get_hunt_engine(self) -> AsyncEngine:
        return self._engine


@dataclass
class _Env:
    service: PwnAgentService
    hunt: HuntService
    engine: AsyncEngine
    agents: AgentsStorage
    session_manager: FakeSessionManager
    task_store: TaskStore
    run_id: str
    engines: tuple[AsyncEngine, ...] = ()

    async def dispose(self) -> None:
        await self.task_store.cancel_all()
        for engine in self.engines:
            await engine.dispose()


async def _make_env(tmp_path, *, subdir: str = "env") -> _Env:
    base = tmp_path / subdir
    base.mkdir(parents=True, exist_ok=True)
    engine = create_async_engine(f"sqlite+aiosqlite:///{(base / 'hunt.db').as_posix()}")
    await HuntStorage(engine).create_table()
    await PwnAgentStorage(engine).create_table()
    await TaskStore(engine).init()
    agents_engine = create_async_engine(f"sqlite+aiosqlite:///{(base / 'agents.db').as_posix()}")
    agents = AgentsStorage(agents_engine)
    await agents.create_table()
    hunt = HuntService(engine)
    service = PwnAgentService(engine)
    run_id = (await hunt.create_run()).item["id"]
    return _Env(
        service=service,
        hunt=hunt,
        engine=engine,
        agents=agents,
        session_manager=FakeSessionManager(engine),
        task_store=TaskStore(engine),
        run_id=run_id,
        engines=(engine, agents_engine),
    )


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
    behaviors: dict[str, dict] = field(default_factory=dict)
    runs: list[str] = field(default_factory=list)
    started: asyncio.Event = field(default_factory=asyncio.Event)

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
    ):
        self._on_progress = on_progress
        self._on_scope_refused = on_scope_refused

    async def run(self, task_id: str, *, resume=None) -> LoopResult:
        cls = type(self)
        cls.runs.append(task_id)
        cls.started.set()
        behavior = cls.behaviors[task_id]
        if behavior.get("during") is not None:
            await behavior["during"]()
        if behavior.get("sleep"):
            await asyncio.sleep(behavior["sleep"])
        return behavior["result"]


def _install_fake_loop(monkeypatch) -> type[FakeLoop]:
    FakeLoop.behaviors = {}
    FakeLoop.runs = []
    FakeLoop.started = asyncio.Event()
    monkeypatch.setattr(turn_module, "SpecialistLoop", FakeLoop)
    return FakeLoop


def _resp(*, cost=None, model="fake-1") -> LLMResponse:
    return LLMResponse(text="", provider="fake", model=model, cost_usd=cost)


def _install_fake_orchestrator(monkeypatch, *, failed=False, error=None, responses=()):
    calls: list[tuple[str, str | None, int]] = []

    async def fake(deps, llm, *, run_id, trigger, trigger_ref, max_parallel_tasks):
        calls.append((trigger, trigger_ref, max_parallel_tasks))
        return OrchestratorTurnResult(
            applied=(),
            rejected=(),
            dispatched_task_ids=(),
            responses=tuple(responses),
            failed=failed,
            error=error,
        )

    monkeypatch.setattr(turn_module, "run_orchestrator_turn", fake)
    return calls


def _make_worker(env: _Env, *, llm=None, **config_kwargs) -> PwnAgentWorker:
    config_kwargs.setdefault("max_cost_per_run_usd", 1000.0)
    config_kwargs.setdefault("max_turns_without_human", 1000)
    scope = ScopeConfig({"enabled": True, "in_scope": ["example.com"], "out_of_scope": []})
    return PwnAgentWorker(
        service=env.service,
        hunt=env.hunt,
        agents=env.agents,
        get_scope=lambda: scope,
        llm=llm if llm is not None else FakeLLMClient([]),
        config=PwnAgentConfig(**config_kwargs),
        task_store=env.task_store,
        session_manager=env.session_manager,
        poll_interval_s=0.02,
    )


async def _task(env: _Env) -> str:
    change = await env.service.create_task(
        env.run_id, title="t", role=ROLE, created_by="agent:orchestrator", host="example.com", question="q?"
    )
    await env.service.patch_task(change.item["id"], status="in_progress")
    return change.item["id"]


async def _enqueue(env: _Env, trigger: str, trigger_ref: str | None = None) -> int:
    return (await env.service.enqueue_turn(env.run_id, trigger=trigger, trigger_ref=trigger_ref)).item["id"]


async def _turns(env: _Env) -> list[dict]:
    factory = async_sessionmaker(env.engine, expire_on_commit=False)
    async with factory() as session:
        rows = (
            (await session.execute(select(HuntTurnORM).order_by(HuntTurnORM.id.asc()))).scalars().all()
        )
    return [
        {
            "id": row.id,
            "state": row.state,
            "trigger": row.trigger,
            "trigger_ref": row.trigger_ref,
            "error": row.error,
            "cost": row.cost,
        }
        for row in rows
    ]


async def _wait_until(predicate, *, timeout: float = 15.0) -> None:
    async def _check() -> None:
        while not await predicate():
            await asyncio.sleep(0.02)

    await asyncio.wait_for(_check(), timeout=timeout)


async def _messages(env: _Env) -> list[dict]:
    return (await env.service.list_messages(run_id=env.run_id, limit=1000)).item["messages"]


def _done(summary: str = "all clean", **kwargs) -> LoopResult:
    return LoopResult(outcome=LoopOutcome.DONE, status="clean", summary=summary, **kwargs)


class TestBrakeAfterTurn:
    @pytest.mark.asyncio
    async def test_first_crossing_engages_once_and_blocks_task_result(self, make_env, monkeypatch):
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch, responses=[_resp(cost=0.02)])
        env = await make_env()
        task_id = await _task(env)
        FakeLoop.behaviors[task_id] = {"result": _done()}
        worker = _make_worker(env, max_cost_per_run_usd=0.01)
        await _enqueue(env, "kickoff")

        await worker.start()
        try:
            await _wait_until(lambda: _has_brake_question(env))
            await asyncio.sleep(0.3)
        finally:
            await worker.stop()

        turns = await _turns(env)
        assert [(t["state"], t["trigger"]) for t in turns] == [("done", "kickoff")]
        brake_questions = [
            m for m in await _messages(env) if m["kind"] == "question" and m["payload"] and "brake" in str(m["payload"])
        ]
        assert len(brake_questions) == 1

    @pytest.mark.asyncio
    async def test_engaged_brake_cancels_non_human_but_human_message_runs(self, make_env, monkeypatch):
        _install_fake_loop(monkeypatch)
        orch_calls = _install_fake_orchestrator(monkeypatch, responses=[_resp(cost=0.02)])
        env = await make_env()
        task_id = await _task(env)
        FakeLoop.behaviors[task_id] = {"result": _done()}
        worker = _make_worker(env, max_cost_per_run_usd=0.01)
        await _enqueue(env, "kickoff")
        await worker.start()
        try:
            await _wait_until(lambda: _has_brake_question(env))
            runs_before = list(FakeLoop.runs)

            manual_id = await _enqueue(env, "manual")
            await _wait_until(lambda: _turn_state(env, manual_id, "cancelled"))
            assert FakeLoop.runs == runs_before  # nothing ran for the cancelled turn

            human_id = await _enqueue(env, "human_message", "1")
            await _wait_until(lambda: _turn_state(env, human_id, "done"))
        finally:
            await worker.stop()

        turns = await _turns(env)
        assert [(t["state"], t["trigger"]) for t in turns] == [
            ("done", "kickoff"),
            ("cancelled", "manual"),
            ("done", "human_message"),
        ]
        brake_questions = [
            m for m in await _messages(env) if m["kind"] == "question" and m["payload"] and "brake" in str(m["payload"])
        ]
        assert len(brake_questions) == 1  # never engaged twice
        assert ("human_message", "1", 3) in orch_calls

    @pytest.mark.asyncio
    async def test_failed_turn_still_checks_the_brake(self, make_env, monkeypatch):
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(
            monkeypatch, failed=True, error="model down", responses=[_resp(cost=0.02)]
        )
        env = await make_env()
        worker = _make_worker(env, max_cost_per_run_usd=0.01)
        turn_id = await _enqueue(env, "kickoff")

        await worker.start()
        try:
            await _wait_until(lambda: _turn_state(env, turn_id, "failed"))
            await _wait_until(lambda: _has_brake_question(env))
        finally:
            await worker.stop()

        turns = await _turns(env)
        assert [(t["state"], t["error"]) for t in turns] == [("failed", "model down")]


async def _has_brake_question(env: _Env) -> bool:
    return any(
        m["kind"] == "question" and m["payload"] and "brake" in str(m["payload"])
        for m in await _messages(env)
    )


async def _turn_state(env: _Env, turn_id: int, expected: str) -> bool:
    return (await env.service.get_turn(turn_id)).item["state"] == expected


class TestFollowUpTurns:
    @pytest.mark.asyncio
    async def test_done_task_enqueues_task_result_turn(self, make_env, monkeypatch):
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        task_id = await _task(env)
        FakeLoop.behaviors[task_id] = {"result": _done()}
        worker = _make_worker(env)
        await _enqueue(env, "kickoff")

        await worker.start()
        try:
            await _wait_until(
                lambda: _two_done_turns(env), timeout=15.0
            )
        finally:
            await worker.stop()

        turns = await _turns(env)
        assert [(t["state"], t["trigger"], t["trigger_ref"]) for t in turns] == [
            ("done", "kickoff", None),
            ("done", "task_result", task_id),
        ]

    @pytest.mark.asyncio
    async def test_decided_approval_without_turn_gets_one_enqueued(self, make_env, monkeypatch):
        _install_fake_loop(monkeypatch)
        orch_calls = _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        task_id = await _task(env)
        await env.service.patch_task(
            task_id,
            agent_state={"pending": {"kind": "approval", "call": {"id": "c1", "name": "repeater_send", "arguments": {}}}},
        )
        approval = await env.hunt.create_approval(env.run_id, action={"method": "repeater_send"})
        await env.service.post_message(
            env.run_id,
            author_kind="agent",
            author=ROLE,
            kind="question",
            body="Needs approval",
            payload={"approval_id": approval.item["id"], "task_id": task_id},
            task_id=task_id,
        )
        await env.service.patch_task(task_id, status="awaiting_human")
        await env.hunt.decide_approval(
            approval.item["id"], decision="approved", decided_by="tester", decision_reason="go"
        )
        FakeLoop.behaviors[task_id] = {"result": _done()}
        worker = _make_worker(env)

        await worker.start()
        try:
            await _wait_until(lambda: _first_turn_done(env))
        finally:
            await worker.stop()

        turns = await _turns(env)
        # Filter by trigger instead of asserting the full turn list: once the
        # approval_decided turn finishes, the same _run_claimed_turn call may
        # already have enqueued the follow-up task_result turn (the task ended
        # DONE) before this test's poll observes the first turn done -- that
        # scheduling race is incidental here and is asserted on purpose by
        # test_done_task_enqueues_task_result_turn. What this test guarantees
        # is exactly one approval_decided turn, done.
        approval_turns = [(t["state"], t["trigger"]) for t in turns if t["trigger"] == "approval_decided"]
        assert approval_turns == [("done", "approval_decided")]
        assert orch_calls == []  # pure resume turn: orchestrator skipped
        assert (await env.service.get_task(task_id)).item["status"] == "done"


async def _first_turn_done(env: _Env) -> bool:
    turns = await _turns(env)
    return bool(turns) and turns[0]["state"] == "done"


async def _two_done_turns(env: _Env) -> bool:
    turns = await _turns(env)
    return len(turns) >= 2 and all(t["state"] == "done" for t in turns)


class TestCuts:
    @pytest.mark.asyncio
    async def test_timeout_releases_tasks_posts_system_and_fails_turn(self, make_env, monkeypatch):
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        task_id = await _task(env)
        FakeLoop.behaviors[task_id] = {"result": _done(), "sleep": 30.0}
        worker = _make_worker(env, turn_timeout_s=0.3)
        turn_id = await _enqueue(env, "kickoff")

        await worker.start()
        try:
            await _wait_until(lambda: _turn_state(env, turn_id, "failed"))
        finally:
            await worker.stop()

        turn = (await env.service.get_turn(turn_id)).item
        assert turn["error"] == "turn timeout"
        assert (await env.service.get_task(task_id)).item["status"] == "proposed"
        system_bodies = [m["body"] for m in await _messages(env) if m["author_kind"] == "system"]
        assert "turn timeout" in system_bodies

    @pytest.mark.asyncio
    async def test_turn_cost_cap_cuts_the_turn(self, make_env, monkeypatch):
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        task_id = await _task(env)
        FakeLoop.behaviors[task_id] = {"result": _done()}

        replies = [_resp(cost=0.03, model="fake-1") for _ in range(6)]

        async def spending_run_turn(deps, llm, **kwargs):
            request = LLMRequest(messages=[LLMMessage(role="user", content="hi")])
            for _ in range(6):
                await llm.generate(request)
            return turn_module.TurnRunResult(
                failed=False, error=None, cost_usd=llm.known_cost_usd,
                cost_unknown_calls=llm.unknown_calls, model=llm.model, any_task_ended=False,
            )

        monkeypatch.setattr(worker_module, "run_turn", spending_run_turn)
        worker = _make_worker(env, llm=FakeLLMClient(replies), max_cost_per_turn_usd=0.05)
        turn_id = await _enqueue(env, "kickoff")

        await worker.start()
        try:
            await _wait_until(lambda: _turn_state(env, turn_id, "failed"))
        finally:
            await worker.stop()

        turn = (await env.service.get_turn(turn_id)).item
        assert turn["error"] == "turn cost cap"
        assert (await env.service.get_task(task_id)).item["status"] == "proposed"

    @pytest.mark.asyncio
    async def test_cancel_requested_observer_cuts_the_turn(self, make_env, monkeypatch):
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        task_id = await _task(env)
        FakeLoop.behaviors[task_id] = {"result": _done(), "sleep": 30.0}
        worker = _make_worker(env, turn_timeout_s=60.0)
        turn_id = await _enqueue(env, "kickoff")

        await worker.start()
        try:
            await asyncio.wait_for(FakeLoop.started.wait(), timeout=10.0)
            await env.service.request_turn_cancel(env.run_id)
            await _wait_until(lambda: _turn_state(env, turn_id, "cancelled"))
        finally:
            await worker.stop()

        assert (await env.service.get_task(task_id)).item["status"] == "proposed"
        system_bodies = [m["body"] for m in await _messages(env) if m["author_kind"] == "system"]
        assert "turn cancelled" in system_bodies

    @pytest.mark.asyncio
    async def test_cut_on_already_closed_run_does_not_raise(self, make_env, monkeypatch):
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        task_id = await _task(env)

        async def close_run():
            await env.hunt.close_run(env.run_id, status="completed", summary="done by human")

        FakeLoop.behaviors[task_id] = {"result": _done(), "sleep": 30.0, "during": close_run}
        worker = _make_worker(env, turn_timeout_s=0.3)
        turn_id = await _enqueue(env, "kickoff")

        await worker.start()
        try:
            await _wait_until(lambda: _turn_state(env, turn_id, "failed"))
        finally:
            await worker.stop()

        turn = (await env.service.get_turn(turn_id)).item
        assert turn["error"] == "turn timeout"
        # No D17 hooks are registered in this bare env (see test_turn_base.py),
        # so nothing discarded the task; release_tasks is a no-op on a
        # terminal run and the cut simply must not raise.
        assert (await env.service.get_task(task_id)).item["status"] == "in_progress"


def _spending_run_turn():
    async def spending(deps, llm, **kwargs):
        request = LLMRequest(messages=[LLMMessage(role="user", content="hi")])
        for _ in range(6):
            await llm.generate(request)
        return turn_module.TurnRunResult(
            failed=False,
            error=None,
            cost_usd=llm.known_cost_usd,
            cost_unknown_calls=llm.unknown_calls,
            model=llm.model,
            any_task_ended=False,
        )

    return spending


class TestCutBrakeCheck:
    @pytest.mark.asyncio
    async def test_cost_cap_cut_crossing_the_brake_posts_the_brake_question(self, make_env, monkeypatch):
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        task_id = await _task(env)
        FakeLoop.behaviors[task_id] = {"result": _done()}
        replies = [_resp(cost=0.03, model="fake-1") for _ in range(6)]
        monkeypatch.setattr(worker_module, "run_turn", _spending_run_turn())
        worker = _make_worker(
            env, llm=FakeLLMClient(replies), max_cost_per_turn_usd=0.05, max_cost_per_run_usd=0.01
        )
        turn_id = await _enqueue(env, "kickoff")

        await worker.start()
        try:
            await _wait_until(lambda: _turn_state(env, turn_id, "failed"))
            await _wait_until(lambda: _has_brake_question(env))
            await asyncio.sleep(0.3)
        finally:
            await worker.stop()

        turn = (await env.service.get_turn(turn_id)).item
        assert turn["error"] == "turn cost cap"
        assert len([m for m in await _messages(env) if m["kind"] == "question" and m["payload"] and "brake" in str(m["payload"])]) == 1
        turns = await _turns(env)
        assert [(t["state"], t["trigger"]) for t in turns] == [("failed", "kickoff")]  # no task_result
        assert (await env.service.get_task(task_id)).item["status"] == "proposed"

    @pytest.mark.asyncio
    async def test_cut_with_brake_already_engaged_does_not_engage_again(self, make_env, monkeypatch):
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch, responses=[_resp(cost=0.02)])
        env = await make_env()
        task_id = await _task(env)
        FakeLoop.behaviors[task_id] = {"result": _done()}
        replies = [_resp(cost=0.03, model="fake-1") for _ in range(6)]
        worker = _make_worker(
            env, llm=FakeLLMClient(replies), max_cost_per_turn_usd=0.05, max_cost_per_run_usd=0.01
        )
        await _enqueue(env, "kickoff")

        await worker.start()
        try:
            await _wait_until(lambda: _has_brake_question(env))
            monkeypatch.setattr(worker_module, "run_turn", _spending_run_turn())
            human_id = await _enqueue(env, "human_message", "1")
            await _wait_until(lambda: _turn_state(env, human_id, "failed"))
            await asyncio.sleep(0.3)
        finally:
            await worker.stop()

        turn = (await env.service.get_turn(human_id)).item
        assert turn["error"] == "turn cost cap"
        assert len([m for m in await _messages(env) if m["kind"] == "question" and m["payload"] and "brake" in str(m["payload"])]) == 1
        turns = await _turns(env)
        assert [(t["state"], t["trigger"]) for t in turns] == [
            ("done", "kickoff"),
            ("failed", "human_message"),
        ]


class TestColdStart:
    @pytest.mark.asyncio
    async def test_on_session_activated_recovers_and_starts_polling(self, make_env, monkeypatch):
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        task_id = await _task(env)
        orphan_id = await _enqueue(env, "kickoff")
        claimed = await env.service.claim_turn()
        assert claimed is not None and claimed.item["id"] == orphan_id
        FakeLoop.behaviors[task_id] = {"result": _done()}
        worker = _make_worker(env)

        await worker.on_session_activated()
        try:
            recovered = (await env.service.get_turn(orphan_id)).item
            assert recovered["state"] == "failed"
            assert recovered["error"] == "interrupted by restart"
            assert (await env.service.get_task(task_id)).item["status"] == "proposed"

            follow_id = await _enqueue(env, "manual")
            await _wait_until(lambda: _turn_state(env, follow_id, "done"))
        finally:
            await worker.stop()
