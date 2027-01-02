"""Contract tests for :mod:`pwnproxy.services.pwnagent.worker` (C2).

Real temporary SQLite + real services; the specialist loop and the
orchestrator are doubles (fabricated results), the session manager is a
minimal fake exposing what the worker reads (active name + hunt engine),
and the poll loop runs for real through a real ``TaskStore``.
"""

from __future__ import annotations

import asyncio
import json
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
from pwnproxy.services.pwnagent import autonomy as autonomy_module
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
        on_role_snapshot_missing=None,
        get_dns_domain=None,
        get_policies=None,
        on_permission_hardened=None,
        self_cleanup=None,
        on_self_cleanup=None,
        get_cartographer_map=None,
        get_past_block=None,
        external_provider=None,
        llm_settings=None,
        model_catalog=None,
        pinned_model_fallback=False,
        pause_requested=None,
    ):
        self._on_progress = on_progress
        self._on_scope_refused = on_scope_refused
        self._on_role_snapshot_missing = on_role_snapshot_missing
        self._get_policies = get_policies
        self._on_permission_hardened = on_permission_hardened
        self._self_cleanup = self_cleanup
        self._on_self_cleanup = on_self_cleanup
        self._get_cartographer_map = get_cartographer_map
        self._get_past_block = get_past_block
        self.external_provider = external_provider
        type(self).external_providers.append(external_provider)

    async def run(self, task_id: str, *, resume=None) -> LoopResult:
        cls = type(self)
        cls.runs.append(task_id)
        cls.started.set()
        behavior = cls.behaviors[task_id]
        if behavior.get("during") is not None:
            await behavior["during"]()
        if behavior.get("sleep"):
            await asyncio.sleep(behavior["sleep"])
        result = behavior["result"]
        if callable(result):
            result = await result(task_id)
        return result


def _install_fake_loop(monkeypatch) -> type[FakeLoop]:
    FakeLoop.behaviors = {}
    FakeLoop.runs = []
    FakeLoop.started = asyncio.Event()
    FakeLoop.external_providers = []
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


def _make_worker(
    env: _Env, *, llm=None, external_provider=None, hook_bus=None, **config_kwargs
) -> PwnAgentWorker:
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
        external_provider=external_provider,
        poll_interval_s=0.02,
        hook_bus=hook_bus,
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
            "llm_calls": row.llm_calls,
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


class TestPlainReplyLiftsTurnsBrake:
    @pytest.mark.asyncio
    async def test_plain_continua_lifts_the_turns_brake_and_the_task_result_turn_is_created(
        self, make_env, monkeypatch
    ):
        """End to end with the real worker and a scripted LLM: brake by turns,
        a plain "continúa" (in_reply_to null), one turn ending its task, and
        the follow-up task_result turn is enqueued again."""
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        # The task is only dispatched once the brake is engaged, so it is
        # ``in_progress`` during the human's turn (a task still in progress
        # when the person types "continúa" and ends in that same turn).
        created = await env.service.create_task(
            env.run_id, title="t", role=ROLE, created_by="agent:orchestrator", host="example.com",
            question="q?",
        )
        task_id = created.item["id"]
        endings = _install_once_ending_loop(monkeypatch, task_id)
        worker = _make_worker(env, max_turns_without_human=3)

        await worker.start()
        try:
            # Queued turns coalesce, so each automatic turn is enqueued only
            # after the previous one finished AND the worker's post-turn brake
            # check ran (else the queued next turn is counted by the measure).
            # Three of them bring the run to the turns brake (max = 3): the
            # third finish engages the question.
            for expected in (1, 2, 3):
                await _enqueue(env, "task_result")
                await _wait_until(
                    lambda n=expected: _done_automatic_turns(env, n)
                )
                await asyncio.sleep(0.1)
                await _wait_until(lambda: _worker_idle(env))
            await _wait_until(lambda: _has_brake_question(env))
            await asyncio.sleep(0.2)  # let the poll loop go idle on the brake
            await env.service.patch_task(task_id, status="in_progress")
            # The message the real client sends: a plain chat message, no
            # in_reply_to (it does not use Reply on the question).
            message = (
                await env.service.post_human_message(env.run_id, participant="eric", text="continúa")
            ).message.item
            assert message["in_reply_to"] is None
            await _wait_until(
                lambda: _has_task_result_turn_for(env, task_id), timeout=15.0
            )
        finally:
            await worker.stop()

        turns = [(t["state"], t["trigger"]) for t in await _turns(env)]
        assert turns == [
            ("done", "task_result"),
            ("done", "task_result"),
            ("done", "task_result"),
            ("done", "human_message"),
            ("done", "task_result"),
        ]
        assert endings["ending_runs"] == 1
        assert (await env.service.get_task(task_id)).item["status"] == "done"
        assert len(await _brake_questions(env)) == 1
        assert turns.count(("done", "human_message")) == 1

    @pytest.mark.asyncio
    async def test_plain_message_on_a_cost_brake_posts_one_notice_and_stays_braked(
        self, make_env, monkeypatch
    ):
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch, responses=[_resp(cost=0.02)])
        env = await make_env()
        task_id = await _task(env)
        FakeLoop.behaviors[task_id] = {
            "result": LoopResult(outcome=LoopOutcome.NEEDS_HUMAN, question="wait")
        }
        worker = _make_worker(env, max_cost_per_run_usd=0.01)
        await _enqueue(env, "kickoff")

        await worker.start()
        try:
            await _wait_until(lambda: _has_brake_question(env))
            await asyncio.sleep(0.2)
            # The person types a plain chat message: it runs a turn (a
            # human_message turn always runs) but must not lift the brake.
            message = (
                await env.service.post_human_message(
                    env.run_id, participant="eric", text="continúa"
                )
            ).message.item
            await _wait_until(lambda: _has_notice_for(env, message["id"]), timeout=15.0)
            await _wait_until(lambda: _has_done_human_turn(env), timeout=15.0)
        finally:
            await worker.stop()

        from pwnproxy.services.pwnagent.brake import brake_status
        from pwnproxy.services.pwnagent.config import PwnAgentConfig

        status = await brake_status(env.engine, env.run_id, PwnAgentConfig(max_cost_per_run_usd=0.01))
        assert (status.engaged, status.cost_limit_usd) == (True, 0.01)
        notices = [m for m in await _messages(env) if _is_cost_notice(m)]
        assert len(notices) == 1
        assert notices[0]["payload"]["for_message_id"] == message["id"]
        assert "$0.04" in notices[0]["body"]  # kickoff + human turn, 0.02 each
        assert "$0.01" in notices[0]["body"]
        assert "question #" in notices[0]["body"]
        assert task_id  # the task was never ended: no task_result turn
        assert [t["trigger"] for t in await _turns(env)] == ["kickoff", "human_message"]


async def _has_done_human_turn(env: _Env) -> bool:
    return any(
        t["trigger"] == "human_message" and t["state"] == "done" for t in await _turns(env)
    )


async def _done_automatic_turns(env: _Env, count: int) -> bool:
    return len([t for t in await _turns(env) if t["state"] == "done"]) >= count


async def _worker_idle(env: _Env) -> bool:
    """True when no turn is queued or running (the worker is between turns)."""
    return all(t["state"] not in ("queued", "running") for t in await _turns(env))


async def _has_task_result_turn_for(env: _Env, task_id: str) -> bool:
    return any(
        t["trigger"] == "task_result" and t["trigger_ref"] == task_id and t["state"] == "done"
        for t in await _turns(env)
    )


def _is_cost_notice(message: dict) -> bool:
    payload = message.get("payload")
    return (
        isinstance(payload, dict)
        and payload.get("mark") == "cost_brake_notice"
        and message.get("author_kind") == "system"
    )


async def _has_notice_for(env: _Env, message_id: int) -> bool:
    return any(
        _is_cost_notice(m) and m["payload"].get("for_message_id") == message_id
        for m in await _messages(env)
    )


# ── the plain "continúa" reply that lifts a turns brake (bug fix) ────────────


async def _brake_questions(env: _Env) -> list[dict]:
    return [
        m
        for m in await _messages(env)
        if m["kind"] == "question" and m["payload"] and "brake" in str(m["payload"])
    ]


def _install_once_ending_loop(monkeypatch, task_id: str) -> dict:
    """A ``SpecialistLoop`` double whose task ends on the human's turn only.

    The three automatic ``task_result`` turns bring the run to the turns
    brake; the turn after them is the person's plain "continúa"
    (``human_message``) and that is the turn which ends the task.
    """
    state: dict = {"ending_runs": 0}
    _install_fake_loop(monkeypatch)

    async def result_for(_task_id: str) -> LoopResult:
        state["ending_runs"] += 1
        return _done()

    FakeLoop.behaviors[task_id] = {"result": result_for}
    return state


async def _has_brake_question(env: _Env) -> bool:
    return any(
        m["kind"] == "question" and m["payload"] and "brake" in str(m["payload"])
        for m in await _messages(env)
    )


async def _turn_state(env: _Env, turn_id: int, expected: str) -> bool:
    return (await env.service.get_turn(turn_id)).item["state"] == expected


async def _manual_turn_done(env: _Env) -> bool:
    return any(t["trigger"] == "manual" and t["state"] == "done" for t in await _turns(env))


class TestFollowUpTurns:
    @pytest.mark.asyncio
    async def test_worker_passes_external_provider_to_the_loop_by_identity(self, make_env, monkeypatch):
        """D12/D13: the worker's ``external_provider`` reaches ``SpecialistLoop``."""
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        task_id = await _task(env)
        FakeLoop.behaviors[task_id] = {"result": _done()}

        async def provider():
            return {}

        worker = _make_worker(env, external_provider=provider)
        await _enqueue(env, "kickoff")

        await worker.start()
        try:
            await _wait_until(
                lambda: _two_done_turns(env), timeout=15.0
            )
        finally:
            await worker.stop()

        assert len(FakeLoop.external_providers) >= 1
        assert all(provider is recorded for recorded in FakeLoop.external_providers)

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
        # 2 calls of 0.03 reach the 0.05 cap; the third is refused before
        # being sent, so the cut turn records exactly the 2 that went out.
        assert (turn["llm_calls"], turn["cost"], turn["cost_unknown_calls"]) == (2, 0.06, 0)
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
        run_closed = asyncio.Event()

        async def close_run():
            await env.hunt.close_run(env.run_id, status="completed", summary="done by human")
            run_closed.set()

        FakeLoop.behaviors[task_id] = {"result": _done(), "sleep": 30.0, "during": close_run}
        # Generous timeout: the cut must land after close_run has closed the
        # run (the event below proves it), never before it on a loaded box.
        worker = _make_worker(env, turn_timeout_s=3.0)
        turn_id = await _enqueue(env, "kickoff")

        await worker.start()
        try:
            await asyncio.wait_for(run_closed.wait(), timeout=10.0)
            assert (await env.hunt.get_run(env.run_id)).item["status"] == "completed"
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


class _NotifSetup:
    """A temp global ``notifications.db`` with the webhook on, for the worker tests."""

    def __init__(self, monkeypatch, tmp_path, *, subdir: str = "config") -> None:
        config = tmp_path / subdir
        config.mkdir()
        monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(config))

    async def configure(self) -> None:
        import pwnproxy.services.pwnagent.notification_settings as ns

        ns._ENGINE = None  # noqa: SLF001 - test reset
        ns._ENGINE_PATH = ""  # noqa: SLF001 - test reset
        await ns.save_patch(
            {
                "enabled": True,
                "events": {name: True for name in ns.EVENT_NAMES},
                "channels": {"webhook": {"enabled": True, "url": "https://alert.example.test/hook"}},
            }
        )

    @staticmethod
    def reset() -> None:
        import pwnproxy.services.pwnagent.notification_settings as ns

        ns._ENGINE = None  # noqa: SLF001 - test reset
        ns._ENGINE_PATH = ""  # noqa: SLF001 - test reset


def _install_recording_notifier(monkeypatch, handler) -> None:
    """Replace the real ``Notifier`` the delivery code builds with a mock transport."""
    import httpx

    import pwnproxy.services.pwnagent.notifications as nmod

    class RecordingNotifier(nmod.Notifier):
        def __init__(self, *args, **kwargs):
            super().__init__(
                client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
                sleep=_notif_noop_sleep,
            )

    monkeypatch.setattr(nmod, "Notifier", RecordingNotifier)


class TestNotificationDelivery:
    @pytest.mark.asyncio
    async def test_closing_a_run_delivers_one_message_while_the_worker_runs(
        self, make_env, monkeypatch, tmp_path
    ):
        """End to end: close a run with the worker polling -> 1 message, no restart."""
        import json

        import httpx

        from pwnproxy.services.pwnagent.notifications import NotificationStorage

        await _NotifSetup(monkeypatch, tmp_path, subdir="config").configure()

        sent: list[httpx.Request] = []

        def handler(request: httpx.Request) -> httpx.Response:
            sent.append(request)
            return httpx.Response(200, json={"ok": True})

        _install_recording_notifier(monkeypatch, handler)

        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        await NotificationStorage(env.engine).create_table()
        worker = _make_worker(env)
        try:
            await worker.start()
            # Close the run through hunt (the production close hook records the row).
            from sqlalchemy.ext.asyncio import async_sessionmaker

            from pwnproxy.services.pwnagent.hooks import pwnagent_on_close

            factory = async_sessionmaker(env.engine, expire_on_commit=False)
            async with factory() as session:
                await pwnagent_on_close(session, env.run_id, "completed")
                await session.commit()

            async def _sent_one() -> bool:
                return _sent_count(sent) >= 1

            await _wait_until(_sent_one)
            assert len(sent) == 1
            payload = json.loads(sent[0].content or b"{}")
            assert payload["text"] == (
                "🏁 Run closed\n"
                "\n"
                "The run has ended.\n"
                "\n"
                f"PwnAgent · #{env.run_id[:8]}\n"
                "http://127.0.0.1:17172/pwnagent"
            )
        finally:
            await worker.stop()
            _NotifSetup.reset()

    @pytest.mark.asyncio
    async def test_a_slow_delivery_with_two_polls_sends_only_once(
        self, make_env, monkeypatch, tmp_path
    ):
        """Two overlapping sweeps deliver one row once (the lock serializes)."""
        import httpx

        from pwnproxy.services.pwnagent.notifications import NotificationStorage

        await _NotifSetup(monkeypatch, tmp_path, subdir="config-2").configure()
        env = await make_env()
        await NotificationStorage(env.engine).create_table()
        from pwnproxy.services.pwnagent import notifications as nmod

        async with __import__(
            "sqlalchemy.ext.asyncio", fromlist=["async_sessionmaker"]
        ).async_sessionmaker(env.engine, expire_on_commit=False)() as session:
            await nmod.notify_run_closed(session, run_id=env.run_id, status="completed")
            await session.commit()

        sent: list[httpx.Request] = []
        gate = asyncio.Event()

        async def handler(request: httpx.Request) -> httpx.Response:
            sent.append(request)
            await gate.wait()
            return httpx.Response(200, json={"ok": True})

        _install_recording_notifier(monkeypatch, handler)

        first = asyncio.create_task(nmod.deliver_pending_notifications(env.engine))
        await asyncio.sleep(0.05)  # first sweep is mid-flight
        second = await nmod.deliver_pending_notifications(env.engine)
        assert second == []
        gate.set()
        delivered = await asyncio.wait_for(first, timeout=10)
        assert len(delivered) == 1
        assert len(sent) == 1
        _NotifSetup.reset()

    @pytest.mark.asyncio
    async def test_an_alert_is_delivered_while_a_turn_is_still_blocked(
        self, make_env, monkeypatch, tmp_path
    ):
        """Point 2: a question born mid-turn is delivered while the turn blocks.

        The alert is recorded through the production path for a question an
        agent asks while it works (``PwnAgentService.post_message``), NOT by
        closing the run: closing also requests cancellation of the live turns,
        so a cancel observer could legitimately cut the blocked turn before the
        final read and the "still blocked" assertion would say nothing.
        """
        import httpx

        from pwnproxy.services.pwnagent.notifications import NotificationStorage

        await _NotifSetup(monkeypatch, tmp_path, subdir="config-midturn").configure()
        sent: list[httpx.Request] = []

        def handler(request: httpx.Request) -> httpx.Response:
            sent.append(request)
            return httpx.Response(200, json={"ok": True})

        _install_recording_notifier(monkeypatch, handler)

        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        task_id = await _task(env)
        await NotificationStorage(env.engine).create_table()

        release = asyncio.Event()
        turn_blocked = asyncio.Event()

        async def block_turn() -> None:
            turn_blocked.set()
            await release.wait()

        FakeLoop.behaviors[task_id] = {"during": block_turn, "result": _done()}
        await _enqueue(env, "kickoff")
        worker = _make_worker(env)
        try:
            await worker.start()
            await asyncio.wait_for(turn_blocked.wait(), timeout=10)
            # The turn is blocked INSIDE run(); an alert recorded now must still go.
            await env.service.post_message(
                env.run_id,
                author_kind="agent",
                author=ROLE,
                kind="question",
                body="does this thread hold a token?",
                task_id=task_id,
            )

            async def _sent_one() -> bool:
                return _sent_count(sent) >= 1

            await _wait_until(_sent_one)
            turns = await _turns(env)
            assert turns[0]["state"] == "running"  # the turn was still blocked
            assert len(sent) == 1
        finally:
            release.set()
            await worker.stop()
            _NotifSetup.reset()

    @pytest.mark.asyncio
    async def test_a_channel_waiting_on_retry_after_does_not_delay_another_channel(
        self, make_env, monkeypatch, tmp_path
    ):
        """Lote 3/5 seam: a channel waiting on ``Retry-After: 300`` holds only itself.

        While the webhook sleeps on a 300 s retry, a NEW notice for discord
        (recorded after the round started) must be delivered right away. The
        loop starts a new round each interval; the per-channel lock skips the
        webhook and delivers discord -- one in-flight delivery per channel.
        """
        import httpx

        from pwnproxy.services.pwnagent import notification_settings as nsmod
        from pwnproxy.services.pwnagent import notifications as nmod
        from pwnproxy.services.pwnagent.notifications import NotificationStorage

        config = tmp_path / "config-notify"
        config.mkdir()
        monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(config))
        nsmod._ENGINE = None  # noqa: SLF001 - test reset
        nsmod._ENGINE_PATH = ""  # noqa: SLF001 - test reset
        await nsmod.save_patch(
            {
                "enabled": True,
                "events": {name: True for name in nsmod.EVENT_NAMES},
                "channels": {
                    "webhook": {"enabled": True, "url": "https://alert.example.test/hook"},
                    "discord": {
                        "enabled": True,
                        "webhook_url": "https://discord.com/api/webhooks/111/TOKEN",
                    },
                },
            }
        )

        sent: list[str] = []
        webhook_hits = 0
        webhook_waiting = asyncio.Event()
        release = asyncio.Event()

        async def handler(request: httpx.Request) -> httpx.Response:
            nonlocal webhook_hits
            host = request.url.host
            if host == "alert.example.test":
                webhook_hits += 1
                sent.append(f"webhook-{webhook_hits}")
                if webhook_hits == 1:
                    return httpx.Response(429, headers={"Retry-After": "300"})
                await release.wait()
                return httpx.Response(200, json={"ok": True})
            sent.append(host)
            return httpx.Response(200, json={"ok": True})

        async def _sleep(seconds: float) -> None:
            if seconds == 300.0:
                webhook_waiting.set()
                await release.wait()

        class WaitingNotifier(nmod.Notifier):
            def __init__(self, *args, **kwargs):
                super().__init__(
                    client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
                    sleep=_sleep,
                )

        monkeypatch.setattr(nmod, "Notifier", WaitingNotifier)

        env = await make_env()
        await NotificationStorage(env.engine).create_table()
        now = nmod._utc_now_iso()
        from sqlalchemy.ext.asyncio import async_sessionmaker

        factory = async_sessionmaker(env.engine, expire_on_commit=False)
        async with factory() as session:
            session.add(
                nmod.HuntNotificationORM(
                    event_key="run_closed:r-1:completed",
                    event_type="run_closed",
                    channel="webhook",
                    short_id="r-1",
                    status="pending",
                    attempts=0,
                    created_at=now,
                    updated_at=now,
                )
            )
            await session.commit()

        worker = _make_worker(env)
        try:
            await worker.start()
            # The webhook row is mid-retry (sleeping on Retry-After 300).
            await asyncio.wait_for(webhook_waiting.wait(), timeout=10)
            # A brand-new notice for another channel arrives NOW.
            async with factory() as session:
                session.add(
                    nmod.HuntNotificationORM(
                        event_key="turn_failed:r-2:t-1",
                        event_type="turn_failed",
                        channel="discord",
                        short_id="r-2",
                        status="pending",
                        attempts=0,
                        created_at=nmod._utc_now_iso(),
                        updated_at=nmod._utc_now_iso(),
                    )
                )
                await session.commit()

            async def _discord_arrived() -> bool:
                return "discord.com" in sent

            await _wait_until(_discord_arrived)
            # Discord went out while the webhook is STILL waiting: the slow
            # channel did not hold it.
            assert not release.is_set()
            assert sent == ["webhook-1", "discord.com"]
            # Let the webhook finish; one delivery per row, no duplicates.
            release.set()

            async def _webhook_sent() -> bool:
                return len([s for s in sent if s.startswith("webhook")]) >= 2

            await _wait_until(_webhook_sent)
            await asyncio.sleep(0.2)
            assert sent.count("discord.com") == 1
            assert len([s for s in sent if s.startswith("webhook")]) == 2
        finally:
            release.set()
            await worker.stop()
            _NotifSetup.reset()

    @pytest.mark.asyncio
    async def test_a_session_change_cancels_an_in_flight_delivery_loop(
        self, make_env, monkeypatch, tmp_path
    ):
        """Point 3: the ONE delivery task is cancelled on a session switch."""
        import httpx

        from pwnproxy.services.pwnagent.notifications import NotificationStorage

        await _NotifSetup(monkeypatch, tmp_path, subdir="config-switch").configure()
        in_flight = asyncio.Event()
        cancelled = asyncio.Event()

        async def handler(request: httpx.Request) -> httpx.Response:
            in_flight.set()
            try:
                await asyncio.sleep(30)
            except asyncio.CancelledError:
                cancelled.set()
                raise
            return httpx.Response(200, json={"ok": True})

        _install_recording_notifier(monkeypatch, handler)
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        await NotificationStorage(env.engine).create_table()

        worker = _make_worker(env)
        try:
            await worker.start()
            # Record one row so the delivery loop's next round is mid-flight.
            from sqlalchemy.ext.asyncio import async_sessionmaker

            from pwnproxy.services.pwnagent import notifications as nmod

            factory = async_sessionmaker(env.engine, expire_on_commit=False)
            async with factory() as session:
                await nmod.notify_run_closed(session, run_id=env.run_id, status="completed")
                await session.commit()

            await asyncio.wait_for(in_flight.wait(), timeout=10)
            tracked = env.task_store._running_tasks["pwnagent-notifications"]  # noqa: SLF001
            assert not tracked.done()
            # Several polls later the SAME task must still be the tracked one:
            # a poll replacing it would lose the reference to the sender.
            await asyncio.sleep(0.2)
            assert env.task_store._running_tasks["pwnagent-notifications"] is tracked  # noqa: SLF001
            # A session switch cancels every tracked task of this store.
            await env.task_store.cancel_all()
            await asyncio.wait_for(cancelled.wait(), timeout=10)
            assert "pwnagent-notifications" not in env.task_store._running_tasks  # noqa: SLF001
        finally:
            await worker.stop()
            _NotifSetup.reset()

    @pytest.mark.asyncio
    async def test_a_row_left_sending_is_delivered_once_on_activation(
        self, make_env, monkeypatch, tmp_path
    ):
        """Point 4: a ``sending`` row inherited from a crash goes out once on activation.

        The first poll's delivery (``recover_sending=False``) must not grab the
        lock ahead of the startup sweep: with the sweep starved, the ``sending``
        row stays stuck until the next boot. ``ensure_notifications_table`` is
        slowed down here so the poll would win the lock if the sweep were not
        the loop's first round.
        """
        import httpx

        from pwnproxy.services.pwnagent import notifications as nmod
        from pwnproxy.services.pwnagent.notifications import (
            HuntNotificationORM,
            NotificationStorage,
        )

        await _NotifSetup(monkeypatch, tmp_path, subdir="config-sending").configure()
        sent: list[httpx.Request] = []

        def handler(request: httpx.Request) -> httpx.Response:
            sent.append(request)
            return httpx.Response(200, json={"ok": True})

        _install_recording_notifier(monkeypatch, handler)
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        await NotificationStorage(env.engine).create_table()

        # Slow DDL: in the old ordering this let a poll deliver first.
        real_create = nmod.NotificationStorage.create_table

        async def slow_create(self) -> None:
            await asyncio.sleep(0.2)
            await real_create(self)

        monkeypatch.setattr(nmod.NotificationStorage, "create_table", slow_create)

        # A row a dead process left in ``sending`` (fresh enough not to expire)
        # plus one row already ``pending``.
        from pwnproxy.services.pwnagent.notifications import _utc_now_iso

        now = _utc_now_iso()
        async with __import__(
            "sqlalchemy.ext.asyncio", fromlist=["async_sessionmaker"]
        ).async_sessionmaker(env.engine, expire_on_commit=False)() as session:
            session.add(
                HuntNotificationORM(
                    event_key="run_closed:r-1:completed",
                    event_type="run_closed",
                    channel="webhook",
                    short_id="r-1",
                    status="sending",
                    attempts=1,
                    created_at=now,
                    updated_at=now,
                )
            )
            session.add(
                HuntNotificationORM(
                    event_key="turn_failed:r-2:t-1",
                    event_type="turn_failed",
                    channel="webhook",
                    short_id="r-2",
                    status="pending",
                    attempts=0,
                    created_at=now,
                    updated_at=now,
                )
            )
            await session.commit()

        worker = _make_worker(env)
        try:
            await worker.on_session_activated()

            async def _sent_two() -> bool:
                return _sent_count(sent) >= 2

            await _wait_until(_sent_two)

            async def _both_sent() -> bool:
                # The fake HTTP handler sees the request BEFORE the row is saved
                # ``sent``: under load the second row is still ``sending`` right
                # after the count reaches 2, so wait for the persisted state too.
                rows_now = await _notification_rows(env.engine)
                return [(r["status"], r["attempts"]) for r in rows_now] == [
                    ("sent", 1),
                    ("sent", 1),
                ]

            await _wait_until(_both_sent)
            # let a couple more rounds run: nothing is re-sent
            await asyncio.sleep(0.15)
            assert len(sent) == 2
            rows = await _notification_rows(env.engine)
            assert [(r["status"], r["attempts"]) for r in rows] == [
                ("sent", 1),
                ("sent", 1),
            ]
        finally:
            await worker.stop()
            _NotifSetup.reset()

    @pytest.mark.asyncio
    async def test_recovery_of_a_crashed_turn_records_turn_failed(
        self, make_env, monkeypatch, tmp_path
    ):
        """Point 5: a turn left running by a crash is failed and emits turn_failed."""
        await _NotifSetup(monkeypatch, tmp_path, subdir="config-recovery").configure()
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        # No notification table yet: on_session_activated must create it BEFORE
        # recover_interrupted, so the turn_failed notice can be recorded.

        # Simulate a crash: one turn enqueued and claimed (left ``running``).
        await _enqueue(env, "kickoff")
        claimed = await env.service.claim_turn()
        assert claimed is not None

        worker = _make_worker(env)
        try:
            await worker.on_session_activated()
            rows = await _notification_rows(env.engine)
            assert [(r["event_type"], r["status"]) for r in rows] == [("turn_failed", "pending")]
        finally:
            await worker.stop()
            _NotifSetup.reset()


async def _notif_noop_sleep(_seconds: float) -> None:
    return None


def _sent_count(sent: list) -> int:
    return len(sent)


async def _notification_rows(engine) -> list[dict]:
    """Every ``hunt_notifications`` row, in id order."""
    from sqlalchemy import select as sa_select

    from pwnproxy.services.pwnagent.notifications import HuntNotificationORM

    async with (
        __import__(
            "sqlalchemy.ext.asyncio", fromlist=["async_sessionmaker"]
        ).async_sessionmaker(engine, expire_on_commit=False)()
    ) as session:
        rows = (
            await session.execute(sa_select(HuntNotificationORM).order_by(HuntNotificationORM.id))
        ).scalars().all()
    return [
        {"event_type": r.event_type, "status": r.status, "attempts": r.attempts} for r in rows
    ]


class TestUsageCheckpoint:
    @pytest.mark.asyncio
    async def test_running_turn_writes_a_checkpoint(self, make_env, monkeypatch):
        """While a turn runs, the observer lands the metered figures on the
        running row (cost/calls/unknown + last_seen_at) without ending it."""
        _install_fake_loop(monkeypatch)
        env = await make_env()
        task_id = await _task(env)
        FakeLoop.behaviors[task_id] = {"result": _done()}

        async def slow_orchestrator(deps, llm, *, run_id, trigger, trigger_ref, max_parallel_tasks):
            # One model call through the metered client, then hold the turn
            # open long enough for the observer to checkpoint it.
            await llm.generate(LLMRequest(messages=[LLMMessage(role="user", content="hi")]))
            await asyncio.sleep(0.2)
            return OrchestratorTurnResult(
                applied=(), rejected=(), dispatched_task_ids=(),
                responses=(_resp(cost=0.02),), failed=False, error=None
            )

        monkeypatch.setattr(turn_module, "run_orchestrator_turn", slow_orchestrator)
        worker = _make_worker(env, llm=FakeLLMClient([_resp(cost=0.02)]))
        turn_id = await _enqueue(env, "kickoff")
        seen: list[tuple[int, float | None, int]] = []

        async def observed(
            turn_id: int, *, cost: float | None, cost_unknown_calls: int, llm_calls: int
        ) -> bool:
            seen.append((turn_id, cost, llm_calls))
            return True

        monkeypatch.setattr(env.service, "checkpoint_turn", observed)
        await worker.start()
        try:
            await _wait_until(lambda: _turn_state(env, turn_id, "done"))
        finally:
            await worker.stop()

        assert seen == [(turn_id, 0.02, 1)]
        turn = (await env.service.get_turn(turn_id)).item
        assert (
            turn["state"],
            turn["error"],
            turn["cost"],
            turn["llm_calls"],
            turn["ended_at"] is not None,
        ) == ("done", None, 0.02, 1, True)

    @pytest.mark.asyncio
    async def test_a_failing_checkpoint_does_not_cut_the_turn(self, make_env, monkeypatch):
        """A checkpoint that raises is logged and skipped; the turn still
        runs to ``done`` with its cost landed by ``finish_turn``."""
        _install_fake_loop(monkeypatch)
        env = await make_env()
        task_id = await _task(env)
        FakeLoop.behaviors[task_id] = {"result": _done()}

        async def slow_orchestrator(deps, llm, *, run_id, trigger, trigger_ref, max_parallel_tasks):
            await llm.generate(LLMRequest(messages=[LLMMessage(role="user", content="hi")]))
            await asyncio.sleep(0.2)
            return OrchestratorTurnResult(
                applied=(), rejected=(), dispatched_task_ids=(),
                responses=(_resp(cost=0.02),), failed=False, error=None
            )

        monkeypatch.setattr(turn_module, "run_orchestrator_turn", slow_orchestrator)
        calls: list[int] = []

        async def broken_checkpoint(
            turn_id: int, *, cost: float | None, cost_unknown_calls: int, llm_calls: int
        ) -> bool:
            calls.append(turn_id)
            raise RuntimeError("checkpoint write broke")

        monkeypatch.setattr(env.service, "checkpoint_turn", broken_checkpoint)
        worker = _make_worker(env, llm=FakeLLMClient([_resp(cost=0.02)]))
        turn_id = await _enqueue(env, "kickoff")

        await worker.start()
        try:
            await _wait_until(lambda: _turn_state(env, turn_id, "done"))
        finally:
            await worker.stop()

        assert calls == [turn_id]
        turn = (await env.service.get_turn(turn_id)).item
        assert (
            turn["state"],
            turn["error"],
            turn["cost"],
            turn["llm_calls"],
        ) == ("done", None, 0.02, 1)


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


class TestIdentityReaderWiring:
    @pytest.mark.asyncio
    async def test_worker_passes_list_identities_reading_through_the_session_manager(
        self, make_env, monkeypatch, tmp_path
    ):
        """Item 3 (31-dic-2026): no process-wide reader.

        The worker passes ``list_identities`` explicitly in its
        ``OrchestratorDeps``, closing over its live session manager: the
        closure reads the flows table of ``get_traffic_engine()`` and returns
        the per-origin session identity rows, filtered by the live scope.
        """
        import base64
        import hashlib
        import hmac
        import json
        from datetime import datetime

        from sqlalchemy.ext.asyncio import create_async_engine

        from pwnproxy.shared.db import Base as CoreBase
        from pwnproxy.shared.db import FlowRecord

        def _b64url(raw: bytes) -> str:
            return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

        def make_token(claims: dict) -> str:
            header = _b64url(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
            payload = _b64url(json.dumps(claims, separators=(",", ":")).encode())
            sig = _b64url(hmac.new(b"s", f"{header}.{payload}".encode(), hashlib.sha256).digest())
            return f"{header}.{payload}.{sig}"

        token = make_token({"id": 26, "email": "juice-user@juice.com", "exp": 2_000_000_000})
        traffic = create_async_engine(
            f"sqlite+aiosqlite:///{(tmp_path / 'traffic.db').as_posix()}"
        )
        async with traffic.begin() as conn:
            await conn.run_sync(CoreBase.metadata.create_all)
        factory = async_sessionmaker(traffic, expire_on_commit=False)
        async with factory() as session:
            session.add(
                FlowRecord(
                    method="GET",
                    url="http://example.com/rest/basket/6",
                    status_code=200,
                    request_headers={"Authorization": f"Bearer {token}"},
                    response_headers={},
                    timestamp=datetime.utcnow(),
                )
            )
            await session.commit()

        class _TrafficManager(FakeSessionManager):
            def __init__(self, engine, traffic_engine) -> None:
                super().__init__(engine)
                self._traffic = traffic_engine

            def get_traffic_engine(self):
                return self._traffic

        _install_fake_loop(monkeypatch)
        env = await make_env()
        env.session_manager = _TrafficManager(env.engine, traffic)
        task_id = await _task(env)
        FakeLoop.behaviors[task_id] = {"result": _done()}

        captured: list = []

        async def fake_orch(deps, llm, *, run_id, trigger, trigger_ref, max_parallel_tasks):
            captured.append(deps)
            return OrchestratorTurnResult(
                applied=(), rejected=(), dispatched_task_ids=(), responses=(),
                failed=False, error=None,
            )

        monkeypatch.setattr(turn_module, "run_orchestrator_turn", fake_orch)
        worker = _make_worker(env)
        turn_id = await _enqueue(env, "kickoff")
        await worker.start()
        try:
            await _wait_until(lambda: _turn_state(env, turn_id, "done"))
        finally:
            await worker.stop()

        assert len(captured) == 1
        deps = captured[0]
        assert deps.list_identities is not None
        scope = ScopeConfig({"enabled": True, "in_scope": ["example.com"], "out_of_scope": []})
        rows = await deps.list_identities(scope)
        assert [(r["origin"], r["label"], r["latest_flow_id"]) for r in rows] == [
            ("http://example.com:80", "juice-user@juice.com", 1)
        ]
        # Out of scope -> nothing listed.
        assert await deps.list_identities(
            ScopeConfig({"enabled": True, "in_scope": ["other.invalid"], "out_of_scope": []})
        ) == []
        await traffic.dispose()


class TestApprovalEventWiring:
    @pytest.mark.asyncio
    async def test_worker_publishes_the_approval_hunt_event_on_its_bus(
        self, make_env, monkeypatch
    ):
        """D14: the worker binds its ``hook_bus`` into the turn's deps, so a
        specialist asking for an approval announces ``awaiting_approval`` on
        ``hunt.event`` (with the session tag) from the worker path, not only
        from the REST route."""
        from pwnproxy.ai.llm.models import LLMToolCall

        class _Bus:
            def __init__(self) -> None:
                self.published: list[tuple[str, dict]] = []

            def publish(self, topic, payload) -> None:
                self.published.append((topic, payload))

        bus = _Bus()
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        worker = _make_worker(env, hook_bus=bus)
        task_id = await _task(env)
        FakeLoop.behaviors[task_id] = {
            "result": LoopResult(
                outcome=LoopOutcome.NEEDS_APPROVAL,
                pending_call=LLMToolCall(id="c9", name="repeater_send", arguments={}),
            )
        }
        turn_id = await _enqueue(env, "kickoff")

        await worker.start()
        try:
            await _wait_until(lambda: _turn_state(env, turn_id, "done"))
        finally:
            await worker.stop()

        approvals = (await env.hunt.list_approvals(env.run_id)).item["approvals"]
        assert len(approvals) == 1
        assert [
            (topic, payload.get("event_type"), payload.get("session_id"))
            for topic, payload in bus.published
            if topic == "hunt.event"
        ] == [("hunt.event", "awaiting_approval", "session-a")]
        event_payload = next(
            payload for topic, payload in bus.published if topic == "hunt.event"
        )["payload"]
        assert event_payload == {"approval_id": approvals[0]["id"], "run_id": env.run_id}
        item = (await env.service.get_task(task_id)).item
        assert (item["status"], item["waiting"]["kind"]) == ("awaiting_human", "approval")


# ── orphaned orchestrator approvals: the recovery rejects them ────────────────


ORPHANED_APPROVAL_REASON = (
    "The turn ended before the orchestrator decided; ask again if it is still needed"
)


async def _approval_setup(
    env: _Env, *, decider: str = "orchestrator", status: str = "awaiting_human"
) -> tuple[int, str]:
    """A task paused on an approval request, its question, and the approval id."""
    task_id = await _task(env)
    await env.service.patch_task(
        task_id,
        agent_state={"pending": {"kind": "approval", "call": {"id": "c1", "name": "repeater_send", "arguments": {}}}},
    )
    approval = await env.hunt.create_approval(
        env.run_id, action={"method": "repeater_send"}, decider=decider
    )
    await env.service.post_message(
        env.run_id,
        author_kind="agent",
        author=ROLE,
        kind="question",
        body="Needs approval",
        payload={"approval_id": approval.item["id"], "task_id": task_id, "decider": decider},
        task_id=task_id,
    )
    await env.service.patch_task(task_id, status=status)
    return int(approval.item["id"]), task_id


async def _approval_row(env: _Env, approval_id: int) -> dict:
    rows = (await env.hunt.list_approvals(env.run_id)).item["approvals"]
    return next(row for row in rows if row["id"] == approval_id)


class _RecordingBus:
    def __init__(self) -> None:
        self.published: list[tuple[str, dict]] = []

    def publish(self, topic, payload) -> None:
        self.published.append((topic, payload))


class TestOrphanedApprovalRecovery:
    @pytest.mark.asyncio
    async def test_orphan_approval_is_rejected_and_a_followup_turn_is_queued(
        self, make_env, monkeypatch, tmp_path
    ):
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        await _NotifSetup(monkeypatch, tmp_path, subdir="config-recover").configure()
        env = await make_env()
        bus = _RecordingBus()
        approval_id, task_id = await _approval_setup(env, decider="orchestrator")
        FakeLoop.behaviors[task_id] = {"result": _done()}
        worker = _make_worker(env, hook_bus=bus)

        await worker.start()
        try:
            await _wait_until(
                lambda: _approval_decided_turn_done(env), timeout=15.0
            )
        finally:
            await worker.stop()

        row = await _approval_row(env, approval_id)
        assert (row["status"], row["decided_by"], row["decision_reason"]) == (
            "rejected",
            "orchestrator",
            ORPHANED_APPROVAL_REASON,
        )
        turns = await _turns(env)
        follow_ups = [t for t in turns if t["trigger"] == "approval_decided"]
        assert [(t["state"], t["trigger_ref"]) for t in follow_ups] == [
            ("done", str(approval_id))
        ]
        assert (await env.service.get_task(task_id)).item["status"] == "done"
        assert (await env.hunt.get_run(env.run_id)).item["status"] == "running"
        decided = [e for e in bus.published if e[1].get("event_type") == "approval_decided"]
        assert [(e[1]["session_id"], e[1]["payload"]) for e in decided] == [
            (
                "session-a",
                {"approval_id": approval_id, "status": "rejected"},
            )
        ]

    @pytest.mark.asyncio
    async def test_a_running_turn_keeps_its_approval_untouched(self, make_env, monkeypatch):
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        approval_id, _task_id = await _approval_setup(env, decider="orchestrator")
        # A turn in state ``running`` (the orchestrator is deciding inside it).
        claimed = await _enqueue(env, "kickoff")
        turn = await env.service.claim_turn()
        assert turn is not None and turn.item["id"] == claimed
        worker = _make_worker(env)

        await worker._reject_orphaned_approvals()  # noqa: SLF001 - direct unit check

        row = await _approval_row(env, approval_id)
        assert (row["status"], row["decided_by"]) == ("pending", None)
        assert [
            (t["id"], t["state"], t["trigger"]) for t in await _turns(env)
        ] == [(claimed, "running", "kickoff")]

    @pytest.mark.asyncio
    async def test_a_paused_run_keeps_its_approval_untouched(self, make_env, monkeypatch):
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        approval_id, _task_id = await _approval_setup(env, decider="orchestrator")
        await env.hunt.pause_run(env.run_id, pause_by="person", pause_reason="requested")
        worker = _make_worker(env)

        await worker._reject_orphaned_approvals()  # noqa: SLF001 - direct unit check

        row = await _approval_row(env, approval_id)
        assert (row["status"], row["decided_by"]) == ("pending", None)
        assert await _turns(env) == []
        assert (await env.hunt.get_run(env.run_id)).item["status"] == "paused"

    @pytest.mark.asyncio
    async def test_a_persons_pending_approval_is_never_touched(self, make_env, monkeypatch):
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        approval_id, _task_id = await _approval_setup(env, decider="person")
        worker = _make_worker(env)

        await worker._reject_orphaned_approvals()  # noqa: SLF001 - direct unit check

        row = await _approval_row(env, approval_id)
        assert (row["status"], row["decider"], row["decided_by"]) == (
            "pending",
            "person",
            None,
        )
        assert await _turns(env) == []


async def _approval_decided_turn_done(env: _Env) -> bool:
    return any(
        t["trigger"] == "approval_decided" and t["state"] == "done" for t in await _turns(env)
    )


# ── section 4 part B: a run over its own limits pauses itself ────────────────


async def _set_run_limits(env: _Env, run_limits: dict | None) -> None:
    """Write ``hunt_runs.run_limits`` and mark the run pwnagent-origin.

    There is no service setter: ``run_limits`` is written at launch by the
    kick, and the shared fixture opens the run with the ``external`` default.
    A run a person launched from PwnAgent is ``origin = "pwnagent"``.
    """
    from pwnproxy.services.hunt.storage import HuntRunORM

    factory = async_sessionmaker(env.engine, expire_on_commit=False)
    async with factory() as session:
        row = await session.get(HuntRunORM, env.run_id)
        row.run_limits = None if run_limits is None else json.dumps(run_limits)
        row.origin = "pwnagent"
        await session.commit()


async def _paused_events(env: _Env) -> list[dict]:
    return [
        e
        for e in (await env.hunt.list_events(run_id=env.run_id)).item["events"]
        if e["event_type"] == "run_paused"
    ]


async def _system_bodies(env: _Env) -> list[str]:
    return [m["body"] for m in await _messages(env) if m["author_kind"] == "system"]


async def _event_set(event: asyncio.Event) -> bool:
    return event.is_set()


def _spending_calls():
    """A ``run_turn`` double sending one metered call per step, up to six.

    Returns the list of calls it made, so a test can prove exactly how many
    requests reached the model.
    """

    async def run(deps, llm, **kwargs):
        request = LLMRequest(messages=[LLMMessage(role="user", content="hi")])
        for _ in range(6):
            await llm.generate(request)
        return turn_module.TurnRunResult(
            failed=False, error=None, cost_usd=llm.known_cost_usd,
            cost_unknown_calls=llm.unknown_calls, model=llm.model, any_task_ended=False,
        )

    return run


class TestRunLimitsPauseTheRun:
    @pytest.mark.asyncio
    async def test_llm_calls_limit_sends_exactly_n_calls_and_pauses(self, make_env, monkeypatch):
        """Limit ``llm_calls = 2``: exactly 2 calls are sent, the run is
        paused with ``pause_by = "limit"`` / reason ``llm_calls``, the turn is
        cancelled with the limit's text, the task stays ``in_progress``, one
        ``run_paused`` event and one system message."""
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        task_id = await _task(env)
        FakeLoop.behaviors[task_id] = {"result": _done()}
        await _set_run_limits(env, {"llm_calls": 2})
        llm = FakeLLMClient([_resp(cost=0.01) for _ in range(10)])
        monkeypatch.setattr(worker_module, "run_turn", _spending_calls())
        worker = _make_worker(env, llm=llm)
        turn_id = await _enqueue(env, "kickoff")

        await worker.start()
        try:
            await _wait_until(lambda: _turn_state(env, turn_id, "cancelled"))
        finally:
            await worker.stop()

        run = (await env.hunt.get_run(env.run_id)).item
        turn = (await env.service.get_turn(turn_id)).item
        assert (run["status"], run["pause_by"], run["pause_reason"]) == (
            "paused",
            "limit",
            "llm_calls",
        )
        assert (turn["state"], turn["error"], turn["llm_calls"]) == (
            "cancelled",
            "Model call limit reached",
            2,
        )
        assert len(llm.calls) == 2
        assert (await env.service.get_task(task_id)).item["status"] == "in_progress"
        assert [(e["event_type"], e["payload"]["pause_by"], e["payload"]["pause_reason"])
                for e in await _paused_events(env)] == [("run_paused", "limit", "llm_calls")]
        assert await _system_bodies(env) == ["Model call limit reached"]

    @pytest.mark.asyncio
    async def test_cost_limit_across_two_turns_counts_the_previous_turn(
        self, make_env, monkeypatch
    ):
        """``cost_usd = 0.05`` and 0.03 per call: the first turn sends its
        calls (0.06 by the end, still under nothing yet) and finishes; the
        second turn's very first call is refused -- the first turn's spend is
        what pushes the run to the limit."""
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        task_id = await _task(env)
        FakeLoop.behaviors[task_id] = {"result": _done()}
        await _set_run_limits(env, {"cost_usd": 0.05})

        request = LLMRequest(messages=[LLMMessage(role="user", content="hi")])

        async def two_call_turn(deps, llm, **kwargs):
            await llm.generate(request)
            await llm.generate(request)
            return turn_module.TurnRunResult(
                failed=False, error=None, cost_usd=llm.known_cost_usd,
                cost_unknown_calls=llm.unknown_calls, model=llm.model, any_task_ended=False,
            )

        monkeypatch.setattr(worker_module, "run_turn", two_call_turn)
        llm = FakeLLMClient([_resp(cost=0.03) for _ in range(6)])
        worker = _make_worker(env, llm=llm, max_cost_per_turn_usd=1000.0)
        first = await _enqueue(env, "kickoff")
        await worker.start()
        try:
            await _wait_until(lambda: _turn_state(env, first, "done"))
            second = await _enqueue(env, "manual")
            await _wait_until(lambda: _turn_state(env, second, "cancelled"))
        finally:
            await worker.stop()

        run = (await env.hunt.get_run(env.run_id)).item
        turn = (await env.service.get_turn(second)).item
        assert (run["status"], run["pause_by"], run["pause_reason"]) == (
            "paused",
            "limit",
            "cost_usd",
        )
        # First turn: two calls of 0.03 = 0.06 already over the 0.05 limit, but
        # the check only runs BEFORE each call (the second call's check saw
        # 0.03). Second turn: its first call's check sees 0.06 >= 0.05 and the
        # call is refused: that turn sends zero calls and cuts with the text.
        assert (turn["error"], turn["llm_calls"]) == ("Cost limit reached", 0)
        assert [t["state"] for t in await _turns(env)] == ["done", "cancelled"]
        assert len(llm.calls) == 2

    @pytest.mark.asyncio
    async def test_orchestrators_first_call_over_the_limit_is_never_sent(
        self, make_env, monkeypatch
    ):
        """A limit already reached before the turn starts refuses the very
        first model call the orchestrator would send."""
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        # One finished turn of 0.03 already on the books: the limit is reached.
        from pwnproxy.services.pwnagent.storage import HuntTurnORM as _Turn

        factory = async_sessionmaker(env.engine, expire_on_commit=False)
        async with factory() as session:
            session.add(
                _Turn(
                    run_id=env.run_id, state="done", trigger="kickoff",
                    cost=0.03, cost_unknown_calls=0, llm_calls=1,
                    started_at="2026-01-01T00:00:00+00:00",
                    ended_at="2026-01-01T00:00:01+00:00",
                )
            )
            await session.commit()
        await _set_run_limits(env, {"cost_usd": 0.03})

        llm = FakeLLMClient([_resp(cost=0.01)])

        async def orchestrator_that_calls(deps, llm_, **kwargs):
            await llm_.generate(LLMRequest(messages=[LLMMessage(role="user", content="hi")]))
            return OrchestratorTurnResult(
                applied=(), rejected=(), dispatched_task_ids=(),
                responses=(), failed=False, error=None,
            )

        monkeypatch.setattr(turn_module, "run_orchestrator_turn", orchestrator_that_calls)
        worker = _make_worker(env, llm=llm)
        turn_id = await _enqueue(env, "kickoff")

        await worker.start()
        try:
            await _wait_until(lambda: _turn_state(env, turn_id, "cancelled"))
        finally:
            await worker.stop()

        assert llm.calls == []  # nothing reached the provider
        run = (await env.hunt.get_run(env.run_id)).item
        assert (run["status"], run["pause_by"], run["pause_reason"]) == (
            "paused",
            "limit",
            "cost_usd",
        )
        assert (await env.service.get_turn(turn_id)).item["error"] == "Cost limit reached"

    @pytest.mark.asyncio
    async def test_a_run_without_limits_is_unaffected(self, make_env, monkeypatch):
        """No ``run_limits`` (older run): the hook passes every call through."""
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        task_id = await _task(env)
        FakeLoop.behaviors[task_id] = {"result": _done()}
        llm = FakeLLMClient([_resp(cost=0.01) for _ in range(10)])
        monkeypatch.setattr(worker_module, "run_turn", _spending_calls())
        worker = _make_worker(env, llm=llm)
        turn_id = await _enqueue(env, "kickoff")

        await worker.start()
        try:
            await _wait_until(lambda: _turn_state(env, turn_id, "done"))
        finally:
            await worker.stop()

        run = (await env.hunt.get_run(env.run_id)).item
        assert (run["status"], run["run_limits"]) == ("running", None)
        assert (await env.service.get_turn(turn_id)).item["state"] == "done"
        assert len(llm.calls) == 6
        assert await _paused_events(env) == []

    @pytest.mark.asyncio
    async def test_raising_the_limit_and_resuming_continues_the_same_task(
        self, make_env, monkeypatch
    ):
        """After the pause the person raises ``llm_calls`` and resumes: the
        same task is still on the board, the run continues with a fresh turn
        and the resumed turn is the one that finishes it."""
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        task_id = await _task(env)
        FakeLoop.behaviors[task_id] = {"result": _done()}
        await _set_run_limits(env, {"llm_calls": 1})
        llm = FakeLLMClient([_resp(cost=0.01) for _ in range(10)])
        monkeypatch.setattr(worker_module, "run_turn", _spending_calls())
        worker = _make_worker(env, llm=llm)
        first = await _enqueue(env, "kickoff")

        await worker.start()
        try:
            await _wait_until(lambda: _turn_state(env, first, "cancelled"))
            # A limit that is no longer reached (raised well past usage).
            await _set_run_limits(env, {"llm_calls": 100})
            await autonomy_module.resume_run(env.engine, env.run_id, service=env.service)
            await _wait_until(lambda: _manual_turn_done(env))
        finally:
            await worker.stop()

        run = (await env.hunt.get_run(env.run_id)).item
        assert (run["status"], run["pause_by"]) == ("running", None)
        turns = await _turns(env)
        assert [(t["trigger"], t["state"]) for t in turns] == [
            ("kickoff", "cancelled"),
            ("manual", "done"),
        ]
        # The pause cut never released the task (it stays the same in_progress
        # row the resume continues from) and the resumed turn sent calls again.
        assert (await env.service.get_task(task_id)).item["status"] == "in_progress"
        assert (await env.service.get_turn(turns[1]["id"])).item["llm_calls"] == 6

    @pytest.mark.asyncio
    async def test_unreadable_usage_on_the_first_check_sends_nothing(
        self, make_env, monkeypatch
    ):
        """A first limit check that cannot measure the run refuses the call:
        the run must not spend unmeasured."""
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        task_id = await _task(env)
        FakeLoop.behaviors[task_id] = {"result": _done()}
        await _set_run_limits(env, {"llm_calls": 5})

        async def broken_usage(*args, **kwargs):
            raise RuntimeError("usage store down")

        monkeypatch.setattr(worker_module, "read_run_usage", broken_usage)
        llm = FakeLLMClient([_resp(cost=0.01) for _ in range(10)])
        monkeypatch.setattr(worker_module, "run_turn", _spending_calls())
        worker = _make_worker(env, llm=llm)
        turn_id = await _enqueue(env, "kickoff")

        await worker.start()
        try:
            await _wait_until(lambda: _turn_state(env, turn_id, "cancelled"))
        finally:
            await worker.stop()

        assert llm.calls == []
        turn = (await env.service.get_turn(turn_id)).item
        assert (turn["state"], turn["error"]) == ("cancelled", "Run usage could not be read")

    @pytest.mark.asyncio
    async def test_two_parallel_specialists_reaching_the_limit_pause_once(
        self, make_env, monkeypatch
    ):
        """Two specialist loops of a turn reach the run limit together.

        ``pause_run`` is held open by an Event when the first loop's hook
        reaches the limit: the pause is a separate shielded task, so the turn
        cancelling its loops (the observer's cut, or a sibling's
        ``RunLimitReached``) cannot cancel the pause in flight nor start a
        second one. The run must end ``paused`` with ``by = "limit"``, one
        ``run_paused`` event, one system notice, both tasks still
        ``in_progress``.
        """
        loop_cls = _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        first = await _task(env)
        second = await _task(env)
        # One call already spent by a finished turn: the next call reaches
        # the llm_calls limit of 1.
        await _set_run_limits(env, {"llm_calls": 1})
        from pwnproxy.services.pwnagent.storage import HuntTurnORM as _Turn

        factory = async_sessionmaker(env.engine, expire_on_commit=False)
        async with factory() as session:
            session.add(
                _Turn(
                    run_id=env.run_id, state="done", trigger="kickoff",
                    cost=0.01, cost_unknown_calls=0, llm_calls=1,
                    started_at="2026-01-01T00:00:00+00:00",
                    ended_at="2026-01-01T00:00:01+00:00",
                )
            )
            await session.commit()

        pause_started = asyncio.Event()
        release_pause = asyncio.Event()
        real_pause_run = worker_module.pause_run
        pause_calls: list[dict] = []

        async def slow_pause_run(engine, run_id, **kwargs):
            pause_calls.append(dict(kwargs))
            pause_started.set()
            await release_pause.wait()
            return await real_pause_run(engine, run_id, **kwargs)

        monkeypatch.setattr(worker_module, "pause_run", slow_pause_run)

        request = LLMRequest(messages=[LLMMessage(role="user", content="hi")])
        llm = FakeLLMClient([_resp(cost=0.01) for _ in range(10)])

        # The worker wraps the client in a MeteredLLM whose ``before_call`` is
        # the run-limit hook. The loops call the METERED client (not the raw
        # one) so the limit check is actually exercised.
        metered: list = []
        real_metered = worker_module.MeteredLLM

        class _CapturingMetered(real_metered):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                metered.append(self)

        monkeypatch.setattr(worker_module, "MeteredLLM", _CapturingMetered)

        both_started = asyncio.Event()
        state = {"started": 0}

        async def reach_limit_loop() -> None:
            state["started"] += 1
            if state["started"] == 2:
                both_started.set()
            await both_started.wait()
            # The gate admits one call at a time: the first hook creates the
            # pause task (held open) and awaits it shielded; the turn gets
            # cancelled from outside while ``pause_run`` is still in flight.
            await metered[0].generate(request)

        for task_id in (first, second):
            loop_cls.behaviors[task_id] = {"result": _done(), "during": reach_limit_loop}

        worker = _make_worker(env, llm=llm)
        turn_id = await _enqueue(env, "kickoff")

        await worker.start()
        try:
            await _wait_until(lambda: _event_set(pause_started))
            # Cut the turn from outside (the observer path) while pause_run
            # is still held open: the pause task must survive the cancel.
            await env.service.request_turn_cancel(env.run_id)
            await asyncio.sleep(0.2)
            release_pause.set()
            await _wait_until(lambda: _turn_state(env, turn_id, "cancelled"))
        finally:
            await worker.stop()

        run = (await env.hunt.get_run(env.run_id)).item
        assert (run["status"], run["pause_by"], run["pause_reason"]) == (
            "paused",
            "limit",
            "llm_calls",
        )
        assert [c["by"] for c in pause_calls] == ["limit"]
        assert [(e["event_type"], e["payload"]["pause_reason"])
                for e in await _paused_events(env)] == [("run_paused", "llm_calls")]
        assert await _system_bodies(env) == ["Model call limit reached"]
        assert (await env.service.get_task(first)).item["status"] == "in_progress"
        assert (await env.service.get_task(second)).item["status"] == "in_progress"
