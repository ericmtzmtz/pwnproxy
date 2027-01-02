"""The run supervisor wired into the worker (``PwnAgentWorker._supervise_run``).

A pwnagent run used to sit in ``Running`` forever when a turn finished and
nothing else woke the orchestrator. The worker now runs one supervisory pass
over the run after a finished turn and on the idle poll: it observes the turn
in the persisted supervisor state and applies the ONE decision of the pure
rules (:mod:`pwnproxy.services.pwnagent.supervisor`).

Rules under test:

1. a ``done`` turn that left no work in the queue -> one ``supervisor`` turn
   after the first backoff (30 s); a second pass queues nothing;
2. a ``done`` turn that ended a task -> the ``task_result`` turn, never a
   ``supervisor`` one;
3. five transient provider failures then a pause ``by="error"``,
   ``reason="provider_error"`` on the sixth;
4. a definitive error (HTTP 401) pauses ``by="error"``
   ``reason="configuration_error"``; after a resume the same old turn does
   not pause again;
5. ``idle_turns`` reached -> pause ``by="limit"``, ``reason="idle_turns"``
   and no ``task_result`` turn is queued before it;
6. only a person's approval left -> the run waits (no turns); once decided a
   ``supervisor`` turn is queued;
7. a process restart (a new worker over the same database with ``next_at``
   in the past) queues exactly one ``supervisor`` turn;
8. a run without a mode (``None``) or ``supervised`` is not supervised at all
   and its 20-turn brake still fires; in ``yolo`` that brake does not appear;
9. an engaged brake and a session scope that is off -> no ``supervisor`` turn.

Every database is under ``tmp_path``; never ``~/.pwnproxy``. No network, no
real LLM: the same doubles ``test_worker.py`` uses (a scripted specialist
loop and a scripted orchestrator turn).
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncEngine, async_sessionmaker, create_async_engine

from pwnproxy.ai.llm.testing import FakeLLMClient
from pwnproxy.services.agents.storage import AgentsStorage
from pwnproxy.services.hunt.service import HuntService
from pwnproxy.services.hunt.storage import HuntStorage
from pwnproxy.services.pwnagent import autonomy as autonomy_module
from pwnproxy.services.pwnagent import turn as turn_module
from pwnproxy.services.pwnagent.config import PwnAgentConfig
from pwnproxy.services.pwnagent.loop import LoopOutcome, LoopResult
from pwnproxy.services.pwnagent.orchestrator import OrchestratorTurnResult
from pwnproxy.services.pwnagent.service import PwnAgentService
from pwnproxy.services.pwnagent.storage import HuntTurnORM, PwnAgentStorage
from pwnproxy.services.pwnagent.worker import (
    SUPERVISOR_POLL_INTERVAL_S,
    PwnAgentWorker,
)
from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.services.session.store import TaskStore

ROLE = "api-audit"

#: The five run limits a run-mode launch stores (``run_limits.LIMITS_BY_KEY``).
LIMITS: dict[str, int | float] = {
    "cost_usd": 5.0,
    "duration_s": 14400,
    "llm_calls": 1000,
    "requests_per_host": 1000,
    "idle_turns": 5,
}


class FakeSessionManager:
    def __init__(self, engine: AsyncEngine, name: str | None = "session-a") -> None:
        self._engine = engine
        self._name = name

    @property
    def active_name(self) -> str | None:
        return self._name

    def get_hunt_engine(self) -> AsyncEngine:
        return self._engine


class _Env:
    def __init__(
        self,
        *,
        service: PwnAgentService,
        hunt: HuntService,
        engine: AsyncEngine,
        agents: AgentsStorage,
        session_manager: FakeSessionManager,
        task_store: TaskStore,
        run_id: str,
    ) -> None:
        self.service = service
        self.hunt = hunt
        self.engine = engine
        self.agents = agents
        self.session_manager = session_manager
        self.task_store = task_store
        self.run_id = run_id

    async def dispose(self) -> None:
        await self.task_store.cancel_all()
        await self.engine.dispose()
        await self.agents._engine.dispose()  # noqa: SLF001 - test teardown


async def _make_env(
    tmp_path,
    *,
    subdir: str = "env",
    mode: str | None = "ask_me",
    run_limits: dict | None = None,
) -> _Env:
    """A fresh temporary session with one pwnagent run in *mode*.

    The run is created with ``origin = "pwnagent"``, its own ``run_mode`` and
    ``run_limits`` (the launch's own copy), so it is a run the supervisor
    drives.
    """
    from pwnproxy.services.hunt.service import HuntRunOrigin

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
    run_id = (
        await hunt.create_run(
            origin=HuntRunOrigin.PWNAGENT,
            run_mode=mode,
            run_limits=dict(LIMITS) if run_limits is None else run_limits,
        )
    ).item["id"]
    return _Env(
        service=service,
        hunt=hunt,
        engine=engine,
        agents=agents,
        session_manager=FakeSessionManager(engine),
        task_store=TaskStore(engine),
        run_id=run_id,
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


# ── doubles (same shapes as test_worker.py) ─────────────────────────────────


class FakeLoop:
    """The specialist loop double: fabricated ``LoopResult`` per task."""

    behaviors: dict[str, LoopResult] = {}
    runs: list[str] = []

    def __init__(self, **kwargs) -> None:
        pass

    async def run(self, task_id: str, *, resume=None) -> LoopResult:
        cls = type(self)
        cls.runs.append(task_id)
        return cls.behaviors[task_id]


def _install_fake_loop(monkeypatch) -> type[FakeLoop]:
    FakeLoop.behaviors = {}
    FakeLoop.runs = []
    monkeypatch.setattr(turn_module, "SpecialistLoop", FakeLoop)
    return FakeLoop


def _install_fake_orchestrator(
    monkeypatch, *, failed: bool = False, error: str | None = None
) -> list[tuple[str, str | None]]:
    """Scripted orchestrator turn; returns the calls it recorded."""
    calls: list[tuple[str, str | None]] = []

    async def fake(deps, llm, *, run_id, trigger, trigger_ref, max_parallel_tasks):
        calls.append((trigger, trigger_ref))
        return OrchestratorTurnResult(
            applied=(),
            rejected=(),
            dispatched_task_ids=(),
            responses=(),
            failed=failed,
            error=error,
        )

    monkeypatch.setattr(turn_module, "run_orchestrator_turn", fake)
    return calls


_NO_SCOPE = object()


def _make_worker(
    env: _Env,
    *,
    scope: ScopeConfig | None | object = _NO_SCOPE,
    **config_kwargs,
) -> PwnAgentWorker:
    config_kwargs.setdefault("max_cost_per_run_usd", 1000.0)
    config_kwargs.setdefault("max_turns_without_human", 1000)
    if scope is _NO_SCOPE:
        scope = ScopeConfig({"enabled": True, "in_scope": ["example.com"], "out_of_scope": []})
    return PwnAgentWorker(
        service=env.service,
        hunt=env.hunt,
        agents=env.agents,
        get_scope=lambda: scope,
        llm=FakeLLMClient([]),
        config=PwnAgentConfig(**config_kwargs),
        task_store=env.task_store,
        session_manager=env.session_manager,
        poll_interval_s=0.02,
    )


def _done() -> LoopResult:
    return LoopResult(outcome=LoopOutcome.DONE, status="clean", summary="all clean")


async def _turns(env: _Env) -> list[dict]:
    factory = async_sessionmaker(env.engine, expire_on_commit=False)
    async with factory() as session:
        rows = (
            (await session.execute(select(HuntTurnORM).order_by(HuntTurnORM.id.asc())))
            .scalars()
            .all()
        )
    return [
        {
            "id": row.id,
            "run_id": row.run_id,
            "state": row.state,
            "trigger": row.trigger,
            "trigger_ref": row.trigger_ref,
            "error": row.error,
        }
        for row in rows
    ]


async def _enqueue(env: _Env, trigger: str, trigger_ref: str | None = None) -> int:
    return (
        await env.service.enqueue_turn(env.run_id, trigger=trigger, trigger_ref=trigger_ref)
    ).item["id"]


async def _task(env: _Env) -> str:
    change = await env.service.create_task(
        env.run_id,
        title="t",
        role=ROLE,
        created_by="agent:orchestrator",
        host="example.com",
        question="q?",
    )
    await env.service.patch_task(change.item["id"], status="in_progress")
    return change.item["id"]


async def _wait_until(predicate, *, timeout: float = 15.0) -> None:
    async def _check() -> None:
        while not await predicate():
            await asyncio.sleep(0.02)

    await asyncio.wait_for(_check(), timeout=timeout)


async def _turn_state(env: _Env, turn_id: int, expected: str) -> bool:
    row = (await env.service.get_turn(turn_id)).item
    return row["state"] == expected


async def _state_retries_in(env: _Env, expected: int) -> bool:
    """Whether the stored supervisor state already counted *expected* retries."""
    from pwnproxy.services.pwnagent.supervisor import ensure_supervisor_table, load_state

    await ensure_supervisor_table(env.engine)
    state = await load_state(env.engine, env.run_id)
    return state.retries == expected


async def _state_waiting(env: _Env) -> bool:
    """Whether the stored supervisor state is waiting for a person."""
    from pwnproxy.services.pwnagent.supervisor import ensure_supervisor_table, load_state

    await ensure_supervisor_table(env.engine)
    return (await load_state(env.engine, env.run_id)).waiting


async def _stop_worker(worker: PwnAgentWorker, env: _Env) -> None:
    """Stop *worker* and cancel its tracked loops (``stop()`` only sets the
    event: the poll loop lives until the next iteration to wake up, and a
    second worker on the same ``TaskStore`` would race it)."""
    await worker.stop()
    await env.task_store.cancel_tracked(("pwnagent-worker", "pwnagent-notifications"))


async def _set_next_at(
    env: _Env, *, run_id: str | None = None, seconds_ago: int = 60
) -> None:
    """Write the supervisor row's ``next_at`` into the past (a due wait)."""
    from dataclasses import replace

    from pwnproxy.services.pwnagent.supervisor import (
        ensure_supervisor_table,
        load_state,
        save_state,
    )

    run_id = run_id or env.run_id
    await ensure_supervisor_table(env.engine)
    state = await load_state(env.engine, run_id)
    past = (datetime.now(UTC) - timedelta(seconds=seconds_ago)).isoformat()
    await save_state(env.engine, replace(state, next_at=past))


# ── 1. a done turn that left no work -> one supervisor turn ─────────────────


class TestSupervisorWakesTheOrchestrator:
    @pytest.mark.asyncio
    async def test_done_turn_with_no_work_queues_one_supervisor_turn_after_backoff(
        self, make_env, monkeypatch
    ):
        """A ``done`` turn with no task on the board and nothing queued gets
        ONE ``supervisor`` turn 30 s later; a second pass queues nothing more."""
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        worker = _make_worker(env)
        kick = await _enqueue(env, "kickoff")

        await worker.start()
        try:
            await _wait_until(lambda: _turn_state(env, kick, "done"))
        finally:
            await _stop_worker(worker, env)

        # The finished turn was observed: the 30 s wait is stored, nothing
        # is queued yet.
        assert [(t["trigger"], t["state"]) for t in await _turns(env)] == [
            ("kickoff", "done")
        ]

        # Before the wait is due: a pass queues nothing.
        run_item = (await env.hunt.get_run(env.run_id)).item
        await worker._supervise_run(run_item)  # noqa: SLF001 - direct unit check
        assert len(await _turns(env)) == 1

        # The due next check: exactly one ``supervisor`` turn.
        await _set_next_at(env)
        await worker._supervise_run(run_item)  # noqa: SLF001 - direct unit check
        turns = await _turns(env)
        assert [(t["trigger"], t["state"], t["trigger_ref"]) for t in turns] == [
            ("kickoff", "done", None),
            ("supervisor", "queued", None),
        ]

        # A second pass over the same state queues nothing more.
        await worker._supervise_run(run_item)  # noqa: SLF001 - direct unit check
        assert len(await _turns(env)) == 2


# ── 2. a done turn with an ended task -> task_result, not supervisor ────────


class TestSupervisorLeavesTaskResultToTheWorker:
    @pytest.mark.asyncio
    async def test_done_task_queues_task_result_not_supervisor(self, make_env, monkeypatch):
        """The turn that hops the task to ``done`` queues the ``task_result``
        turn; the supervisor does not add a ``supervisor`` turn on top."""
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        task_id = await _task(env)
        FakeLoop.behaviors[task_id] = _done()
        worker = _make_worker(env)
        kick = await _enqueue(env, "kickoff")

        await worker.start()
        try:
            await _wait_until(lambda: _turn_state(env, kick, "done"))
            # The worker's poll claims the queued ``task_result`` turn right
            # away, so wait for it to END (``done``) instead of catching it
            # mid-flight (it may already be ``running``): a settled turn
            # proves the worker ran it and the supervisor queued no
            # ``supervisor`` turn next to it.
            await _wait_until(lambda: _has_done_turn(env, "task_result", task_id))
        finally:
            await _stop_worker(worker, env)

        turns = await _turns(env)
        assert [
            (t["trigger"], t["trigger_ref"], t["state"]) for t in turns
        ] == [
            ("kickoff", None, "done"),
            ("task_result", task_id, "done"),
        ]


async def _has_done_turn(env: _Env, trigger: str, trigger_ref: str) -> bool:
    return any(
        t["trigger"] == trigger
        and t["trigger_ref"] == trigger_ref
        and t["state"] == "done"
        for t in await _turns(env)
    )


# ── 3. five transient failures then a pause on the sixth ────────────────────


class TestSupervisorRetriesTransientFailures:
    @pytest.mark.asyncio
    async def test_five_transient_failures_then_pause_provider_error(
        self, make_env, monkeypatch
    ):
        """Five failed turns (transient provider errors) back off and retry; the
        sixth failed turn pauses the run ``by="error"``/``reason="provider_error"``."""
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        worker = _make_worker(env)

        # The first failed turn goes through the real worker path (kickoff).
        _install_orchestrator_failure(monkeypatch, error="HTTP 503 from openrouter")
        first = await _enqueue(env, "kickoff")
        await worker.start()
        try:
            await _wait_until(lambda: _turn_state(env, first, "failed"))
            # Wait for the supervisor pass that follows the turn (stopping the
            # worker cancels it); the pass observed the failure and stored it.
            from pwnproxy.services.pwnagent.supervisor import load_state

            await _wait_until(
                lambda: _state_retries_in(env, 1)  # noqa: B023 - awaited below
            )
        finally:
            await _stop_worker(worker, env)

        run_item = (await env.hunt.get_run(env.run_id)).item
        state = await load_state(env.engine, env.run_id)
        assert (state.retries, state.next_kind) == (1, "retry")
        # Fail four more turns through the due retry and the real worker path.
        for _ in range(4):
            await _set_next_at(env)
            await worker._supervise_run(run_item)  # noqa: SLF001
            turns = await _turns(env)
            assert (turns[-1]["trigger"], turns[-1]["state"]) == ("supervisor", "queued")
            turn_id = turns[-1]["id"]
            claimed = await env.service.claim_turn()
            assert claimed is not None and claimed.item["id"] == turn_id
            await worker._run_claimed_turn(claimed.item, session_name="session-a")  # noqa: SLF001

        state = await load_state(env.engine, env.run_id)
        assert state.retries == 5
        run = (await env.hunt.get_run(env.run_id)).item
        assert run["status"] == "running"  # five retries: still retrying

        # The sixth failed turn: retries > MAX_RETRIES -> the run pauses.
        await _set_next_at(env)
        await worker._supervise_run(run_item)  # noqa: SLF001
        turns = await _turns(env)
        turn_id = turns[-1]["id"]
        claimed = await env.service.claim_turn()
        assert claimed is not None and claimed.item["id"] == turn_id
        await worker._run_claimed_turn(claimed.item, session_name="session-a")  # noqa: SLF001

        run = (await env.hunt.get_run(env.run_id)).item
        assert (run["status"], run["pause_by"], run["pause_reason"]) == (
            "paused",
            "error",
            "provider_error",
        )
        assert [t["trigger"] for t in await _turns(env)] == ["kickoff"] + ["supervisor"] * 5
        assert {t["state"] for t in await _turns(env)} == {"failed"}


def _install_orchestrator_failure(monkeypatch, *, error: str) -> list[tuple[str, str | None]]:
    """An orchestrator turn that fails with *error* (recorded calls)."""
    calls: list[tuple[str, str | None]] = []

    async def fake(deps, llm, *, run_id, trigger, trigger_ref, max_parallel_tasks):
        calls.append((trigger, trigger_ref))
        return OrchestratorTurnResult(
            applied=(),
            rejected=(),
            dispatched_task_ids=(),
            responses=(),
            failed=True,
            error=error,
        )

    monkeypatch.setattr(turn_module, "run_orchestrator_turn", fake)
    return calls


# ── 4. a definitive error pauses; a resume does not re-pause on the old turn ─


class TestSupervisorPausesOnDefinitiveErrors:
    @pytest.mark.asyncio
    async def test_http_401_pauses_configuration_error_and_resume_does_not_repause(
        self, make_env, monkeypatch
    ):
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        worker = _make_worker(env)
        _install_orchestrator_failure(monkeypatch, error="HTTP 401 from openrouter")
        first = await _enqueue(env, "kickoff")

        await worker.start()
        try:
            await _wait_until(lambda: _turn_state(env, first, "failed"))
            # The supervisor pass runs right after the turn: wait for the
            # pause before stopping the worker (stopping cancels the pass).
            await _wait_until(lambda: _run_paused(env))
        finally:
            await _stop_worker(worker, env)

        run = (await env.hunt.get_run(env.run_id)).item
        assert (run["status"], run["pause_by"], run["pause_reason"]) == (
            "paused",
            "error",
            "configuration_error",
        )
        assert [t["trigger"] for t in await _turns(env)] == ["kickoff"]

        # The run is resumed through the real resume (it enqueues a manual turn
        # and moves the cursor forward). A failing supervisor pass over the OLD
        # failed turn must not pause again.
        resumed = await autonomy_module.resume_run(
            env.engine, env.run_id, service=env.service
        )
        assert resumed["run"]["status"] == "running"
        turns = await _turns(env)
        assert [t["trigger"] for t in turns] == ["kickoff", "manual"]
        await worker._supervise_run(resumed["run"])  # noqa: SLF001
        run = (await env.hunt.get_run(env.run_id)).item
        assert (run["status"], run["pause_by"]) == ("running", None)


# ── 5. idle_turns reached -> pause limit/idle_turns, no task_result turns ───


class TestSupervisorEnforcesIdleTurns:
    @pytest.mark.asyncio
    async def test_idle_turns_reached_pauses_limit_idle_turns_before_task_result(
        self, make_env, monkeypatch
    ):
        """``idle_turns = 1`` and a ``done`` turn that ended a task: the pause
        lands BEFORE the ``task_result`` turn, so none is queued."""
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env(run_limits={**LIMITS, "idle_turns": 1})
        task_id = await _task(env)
        FakeLoop.behaviors[task_id] = _done()
        worker = _make_worker(env)
        kick = await _enqueue(env, "kickoff")

        await worker.start()
        try:
            await _wait_until(lambda: _turn_state(env, kick, "done"))
            await _wait_until(lambda: _run_paused(env))
        finally:
            await _stop_worker(worker, env)

        run = (await env.hunt.get_run(env.run_id)).item
        assert (run["status"], run["pause_by"], run["pause_reason"]) == (
            "paused",
            "limit",
            "idle_turns",
        )
        # The task ended, but the pause came first: no task_result turn.
        assert [(t["trigger"], t["trigger_ref"], t["state"]) for t in await _turns(env)] == [
            ("kickoff", None, "done")
        ]
        assert (await env.service.get_task(task_id)).item["status"] == "done"


async def _run_paused(env: _Env) -> bool:
    return (await env.hunt.get_run(env.run_id)).item["status"] == "paused"


# ── 6. only a person's approval left -> wait, then continue when decided ────


class TestSupervisorWaitsForAPerson:
    @pytest.mark.asyncio
    async def test_person_approval_only_waits_then_continues_after_decision(
        self, make_env, monkeypatch
    ):
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        worker = _make_worker(env)
        # A task awaiting a person + a pending approval a PERSON decides (and
        # a question for it: the approval's own question carries approval_id,
        # which is not an open question).
        task_id = await _task(env)
        approval = await env.hunt.create_approval(
            env.run_id, action={"method": "repeater_send"}, decider="person"
        )
        approval_id = int(approval.item["id"])
        await env.service.patch_task(task_id, status="awaiting_human")
        kick = await _enqueue(env, "kickoff")

        await worker.start()
        try:
            await _wait_until(lambda: _turn_state(env, kick, "done"))
        finally:
            await _stop_worker(worker, env)

        run_item = (await env.hunt.get_run(env.run_id)).item
        await worker._supervise_run(run_item)  # noqa: SLF001 - observes the turn
        # Due right now: no turn, the run waits for the person.
        await _set_next_at(env)
        await worker._supervise_run(run_item)  # noqa: SLF001
        assert [(t["trigger"], t["state"]) for t in await _turns(env)] == [
            ("kickoff", "done")
        ]

        # The person decides: the wait ends and the next check is 30 s away.
        await env.hunt.decide_approval(
            approval_id, decision="approved", decided_by="person"
        )
        # The specialist resumes the task (awaiting_human -> in_progress -> done).
        await env.service.patch_task(task_id, status="in_progress")
        await env.service.patch_task(task_id, status="done")
        await worker._supervise_run(run_item)  # noqa: SLF001 - waiting ends
        await _set_next_at(env)
        await worker._supervise_run(run_item)  # noqa: SLF001 - now due
        assert [(t["trigger"], t["state"]) for t in await _turns(env)] == [
            ("kickoff", "done"),
            ("supervisor", "queued"),
        ]


# ── 7. restart: a new worker over the same DB queues exactly one turn ───────


class TestSupervisorSurvivesARestart:
    @pytest.mark.asyncio
    async def test_new_worker_over_the_same_db_with_due_next_at_queues_one_turn(
        self, make_env, monkeypatch
    ):
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        first_worker = _make_worker(env)
        kick = await _enqueue(env, "kickoff")

        await first_worker.start()
        try:
            await _wait_until(lambda: _turn_state(env, kick, "done"))
        finally:
            await _stop_worker(first_worker, env)

        # The old process observed the turn and stored the 30 s wait; it dies.
        run_item = (await env.hunt.get_run(env.run_id)).item
        await first_worker._supervise_run(run_item)  # noqa: SLF001
        assert [t["trigger"] for t in await _turns(env)] == ["kickoff"]
        await _set_next_at(env)

        # A new worker over the same database: its first idle poll sees the
        # due wait and queues exactly one supervisor turn (which its poll then
        # runs -- the orchestrator double answers it).
        second_worker = _make_worker(env)
        await second_worker.start()
        try:
            await _wait_until(lambda: _has_supervisor_turn(env))
            # Give the poll a couple of turns: still exactly one.
            await asyncio.sleep(SUPERVISOR_POLL_INTERVAL_S + 0.2)
        finally:
            await _stop_worker(second_worker, env)

        assert await _count_turns(env, "supervisor") == 1
        turns = await _turns(env)
        assert [(t["trigger"], t["state"]) for t in turns] == [
            ("kickoff", "done"),
            ("supervisor", "done"),
        ]


async def _count_turns(env: _Env, trigger: str) -> int:
    return sum(1 for t in await _turns(env) if t["trigger"] == trigger)


async def _has_supervisor_turn(env: _Env) -> bool:
    return await _count_turns(env, "supervisor") > 0


# ── 8. no mode / supervised: nothing changes, the 20-turn brake still fires ─


class TestSupervisorIsInertWithoutARunMode:
    @pytest.mark.asyncio
    @pytest.mark.parametrize("mode", [None, "supervised"])
    async def test_no_mode_and_supervised_do_not_supervise_and_the_brake_fires(
        self, make_env, monkeypatch, mode
    ):
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env(mode=mode)
        # The 20-turn brake: 20 automatic turns without a human engage it.
        worker = _make_worker(env, max_turns_without_human=20)
        # Run the turns by hand, not through the worker, so only the brake is
        # measured.
        for index in range(20):
            await _enqueue(env, "task_result", trigger_ref=str(index))
            claimed = await env.service.claim_turn()
            assert claimed is not None
            await env.service.finish_turn(claimed.item["id"], state="done")

        from pwnproxy.services.pwnagent.brake import brake_status

        status = await brake_status(env.engine, env.run_id, worker._config)  # noqa: SLF001
        assert (status.due, status.turns_without_human) == ("turns", 20)
        # The supervisor does not touch the run (and does not enqueue).
        run_item = (await env.hunt.get_run(env.run_id)).item
        assert await worker._supervise_run(run_item) is False  # noqa: SLF001
        assert await _count_turns(env, "supervisor") == 0

    @pytest.mark.asyncio
    async def test_yolo_retires_the_turn_brake(self, make_env):
        """In ``yolo`` with its own ``idle_turns`` the turns brake does not
        appear: the supervisor's idle limit is the one that pauses."""
        from pwnproxy.services.pwnagent.brake import brake_status

        env = await make_env(mode="yolo")
        for index in range(20):
            await _enqueue(env, "task_result", trigger_ref=str(index))
            claimed = await env.service.claim_turn()
            assert claimed is not None
            await env.service.finish_turn(claimed.item["id"], state="done")
        status = await brake_status(
            env.engine,
            env.run_id,
            PwnAgentConfig(max_cost_per_run_usd=1000.0, max_turns_without_human=20),
        )
        assert (status.due, status.turns_without_human) == (None, 20)
        assert status.cost_limit_usd == 5.0


# ── 9. an engaged brake and a scope that is off -> no enqueue ──────────────


class TestSupervisorRespectsBrakeAndScope:
    @pytest.mark.asyncio
    async def test_engaged_brake_queues_no_supervisor_turn(self, make_env, monkeypatch):
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        worker = _make_worker(env)
        kick = await _enqueue(env, "kickoff")
        await worker.start()
        try:
            await _wait_until(lambda: _turn_state(env, kick, "done"))
        finally:
            await _stop_worker(worker, env)

        run_item = (await env.hunt.get_run(env.run_id)).item
        await worker._supervise_run(run_item)  # noqa: SLF001 - observe the turn
        # An open brake question (the exact shape `engage_brake` writes: a
        # `question` message with `payload = {"brake": "cost"}`): the
        # supervisor never enqueues while it is.  A run with its own
        # `cost_usd` limit never trips the cost brake by itself, so the
        # question is posted directly.
        posted = await env.service.post_message(
            env.run_id,
            author_kind="system",
            author="system",
            kind="question",
            body="Brake: run cost reached the limit. Reply to continue.",
            payload={"brake": "cost"},
        )
        assert posted.item["payload"]["brake"] == "cost"
        from pwnproxy.services.pwnagent.brake import brake_status

        status = await brake_status(env.engine, env.run_id, worker._config)  # noqa: SLF001
        assert (status.engaged, status.due) == (True, None)
        await _set_next_at(env)
        await worker._supervise_run(run_item)  # noqa: SLF001
        assert [t["trigger"] for t in await _turns(env)] == ["kickoff"]
        # The open brake is remembered as a wait (no next_* step).
        from pwnproxy.services.pwnagent.supervisor import load_state

        state = await load_state(env.engine, env.run_id)
        assert (state.waiting, state.next_kind, state.next_at) == (True, None, None)

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "scope",
        [
            ScopeConfig({"enabled": False, "in_scope": [], "out_of_scope": []}),
            ScopeConfig({"enabled": True, "in_scope": [], "out_of_scope": []}),
            None,
        ],
    )
    async def test_scope_off_or_empty_queues_no_supervisor_turn(
        self, make_env, monkeypatch, scope
    ):
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        worker = _make_worker(env, scope=scope)
        kick = await _enqueue(env, "kickoff")
        await worker.start()
        try:
            await _wait_until(lambda: _turn_state(env, kick, "done"))
        finally:
            await _stop_worker(worker, env)

        run_item = (await env.hunt.get_run(env.run_id)).item
        await worker._supervise_run(run_item)  # noqa: SLF001 - observe the turn
        # The due check saves the wait but queues nothing: the scope is off,
        # and the next attempt is kept for when it opens again.
        await _set_next_at(env)
        await worker._supervise_run(run_item)  # noqa: SLF001
        assert [t["trigger"] for t in await _turns(env)] == ["kickoff"]
        from pwnproxy.services.pwnagent.supervisor import load_state

        state = await load_state(env.engine, env.run_id)
        if scope is None:
            # No scope at all: the turn is not even evaluated (there is
            # nothing to measure progress against), so nothing is scheduled.
            assert (
                state.evaluated_turn_id,
                state.idle_turns,
                state.waiting,
                state.next_kind,
            ) == (0, 0, False, None)
        else:
            assert (state.next_kind, state.next_at) == ("continue", state.next_at)
            assert state.next_at is not None


# ── 10. hardening rules: old DB, progress mark, pause order, person question,
# ──     brake wait, no write when unchanged


class TestSupervisorHardening:
    @pytest.mark.asyncio
    async def test_old_database_without_the_supervisor_table_is_created(
        self, make_env, monkeypatch
    ):
        """A database from before the table existed loads cleanly: the pass
        creates ``pwnagent_supervisor`` before reading it (``load_state`` is
        read-only and raises ``OperationalError`` on a missing table)."""
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        worker = _make_worker(env)
        kick = await _enqueue(env, "kickoff")
        # Simulate a database from before the table existed: drop it (the
        # story's ``create_table`` now includes it) and reset the module's
        # throttle so the pass really has to create it before ``load_state``
        # reads (a read-only call that raises ``OperationalError`` otherwise).
        from sqlalchemy import text

        async with env.engine.begin() as conn:
            await conn.execute(text("DROP TABLE IF EXISTS pwnagent_supervisor"))
        from pwnproxy.services.pwnagent import supervisor as supervisor_module

        supervisor_module._ENSURED_ENGINES.discard(env.engine)
        async with env.engine.connect() as conn:
            tables_before = await conn.run_sync(
                lambda s: s.dialect.get_table_names(s)
            )
        assert "pwnagent_supervisor" not in tables_before

        claimed = await env.service.claim_turn()
        assert claimed is not None and claimed.item["id"] == kick
        await worker._run_claimed_turn(claimed.item, session_name="session-a")  # noqa: SLF001

        from pwnproxy.services.pwnagent.supervisor import load_state

        state = await load_state(env.engine, env.run_id)
        assert (state.evaluated_turn_id, state.idle_turns) == (1, 1)

    @pytest.mark.asyncio
    async def test_progress_mark_is_stored_and_two_flat_turns_count_idle(
        self, make_env, monkeypatch
    ):
        """The mark of the observed turn is saved: a second turn with no new
        keys is compared against it and counts as another idle turn."""
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        worker = _make_worker(env)
        kick = await _enqueue(env, "kickoff")
        claimed = await env.service.claim_turn()
        assert claimed is not None and claimed.item["id"] == kick
        await worker._run_claimed_turn(claimed.item, session_name="session-a")  # noqa: SLF001

        from pwnproxy.services.pwnagent.supervisor import (
            ensure_supervisor_table,
            load_state,
        )

        await ensure_supervisor_table(env.engine)
        first = await load_state(env.engine, env.run_id)
        assert (first.evaluated_turn_id, first.idle_turns) == (1, 1)
        assert first.progress_mark is not None

        # A second turn that changes nothing on the board: idle 1 -> 2 (a
        # ``supervisor`` turn does not reset the idle count).
        second = await _enqueue(env, "supervisor")
        claimed = await env.service.claim_turn()
        assert claimed is not None and claimed.item["id"] == second
        await worker._run_claimed_turn(claimed.item, session_name="session-a")  # noqa: SLF001
        state = await load_state(env.engine, env.run_id)
        assert (state.evaluated_turn_id, state.idle_turns) == (2, 2)
        assert state.progress_mark == first.progress_mark

    @pytest.mark.asyncio
    async def test_pause_is_stored_after_the_pause_and_a_failed_pause_stores_nothing(
        self, make_env, monkeypatch
    ):
        """If ``pause_run`` raises, the state is NOT stored (the turn stays
        un-evaluated so the next pass retries); when it succeeds the state is
        stored after it."""
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        worker = _make_worker(env)
        _install_orchestrator_failure(monkeypatch, error="HTTP 401 from openrouter")
        first = await _enqueue(env, "kickoff")
        await worker.start()
        try:
            await _wait_until(lambda: _turn_state(env, first, "failed"))
        finally:
            await _stop_worker(worker, env)

        from pwnproxy.services.pwnagent.supervisor import (
            ensure_supervisor_table,
            load_state,
        )

        await ensure_supervisor_table(env.engine)
        run_item = (await env.hunt.get_run(env.run_id)).item
        # Make the pause fail once: nothing may be stored for the turn.
        async def boom(*args, **kwargs):
            raise RuntimeError("database is gone")

        monkeypatch.setattr(
            "pwnproxy.services.pwnagent.worker.pause_run", boom
        )
        await worker._supervise_run(run_item)  # noqa: SLF001
        state = await load_state(env.engine, env.run_id)
        assert state.evaluated_turn_id == 0
        assert (await env.hunt.get_run(env.run_id)).item["status"] == "running"

        # With the pause working again the next pass pauses and stores it.
        monkeypatch.undo()
        await worker._supervise_run(run_item)  # noqa: SLF001
        run = (await env.hunt.get_run(env.run_id)).item
        assert (run["status"], run["pause_by"], run["pause_reason"]) == (
            "paused",
            "error",
            "configuration_error",
        )
        state = await load_state(env.engine, env.run_id)
        assert (state.evaluated_turn_id, state.next_kind, state.next_at) == (
            1,
            None,
            None,
        )

    @pytest.mark.asyncio
    async def test_open_person_question_while_running_waits_instead_of_enqueueing(
        self, make_env, monkeypatch
    ):
        """A run still in ``running`` with an open question from a person
        waits: the board must be read on an observed turn even when the status
        is not ``awaiting_approval``."""
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        worker = _make_worker(env)
        kick = await _enqueue(env, "kickoff")
        await worker.start()
        try:
            await _wait_until(lambda: _turn_state(env, kick, "done"))
        finally:
            await _stop_worker(worker, env)

        # A question a person must answer, posted after the turn (so the
        # pass that observed the turn had no question yet).
        await env.service.post_message(
            env.run_id,
            author_kind="agent",
            author="agent:orchestrator",
            kind="question",
            body="Approve the login flow?",
        )
        run_item = (await env.hunt.get_run(env.run_id)).item
        await _set_next_at(env)
        await worker._supervise_run(run_item)  # noqa: SLF001
        assert [t["trigger"] for t in await _turns(env)] == ["kickoff"]
        from pwnproxy.services.pwnagent.supervisor import load_state

        state = await load_state(env.engine, env.run_id)
        assert (state.waiting, state.next_kind) == (True, None)

        # The person answers: the wait ends and a new continue step is set.
        await env.service.post_message(
            env.run_id,
            author_kind="human",
            author="human",
            kind="text",
            body="yes, go ahead",
            in_reply_to=1,
        )
        await worker._supervise_run(run_item)  # noqa: SLF001
        state = await load_state(env.engine, env.run_id)
        assert (state.waiting, state.next_kind, state.next_reason) == (
            False,
            "continue",
            "No new work after the last turn",
        )
        assert state.next_at is not None

    @pytest.mark.asyncio
    async def test_open_brake_waits_and_closing_it_sets_a_continue_step(
        self, make_env, monkeypatch
    ):
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        worker = _make_worker(env)
        kick = await _enqueue(env, "kickoff")
        await worker.start()
        try:
            await _wait_until(lambda: _turn_state(env, kick, "done"))
        finally:
            await _stop_worker(worker, env)

        posted = await env.service.post_message(
            env.run_id,
            author_kind="system",
            author="system",
            kind="question",
            body="Brake: run cost reached the limit. Reply to continue.",
            payload={"brake": "cost"},
        )
        brake_id = int(posted.item["id"])
        run_item = (await env.hunt.get_run(env.run_id)).item
        await _set_next_at(env)
        await worker._supervise_run(run_item)  # noqa: SLF001
        assert [t["trigger"] for t in await _turns(env)] == ["kickoff"]
        from pwnproxy.services.pwnagent.supervisor import load_state

        state = await load_state(env.engine, env.run_id)
        assert (state.waiting, state.next_kind, state.next_at) == (True, None, None)

        # The person answers the brake question (the brake closes).
        await env.service.post_message(
            env.run_id,
            author_kind="human",
            author="human",
            kind="text",
            body="open another tranche",
            in_reply_to=brake_id,
        )
        await worker._supervise_run(run_item)  # noqa: SLF001
        state = await load_state(env.engine, env.run_id)
        assert (state.waiting, state.next_kind, state.next_reason) == (
            False,
            "continue",
            "No new work after the last turn",
        )
        assert state.next_at is not None

    @pytest.mark.asyncio
    async def test_a_pass_with_no_change_does_not_write_the_state(
        self, make_env, monkeypatch
    ):
        """The poll runs every few seconds: a pass that changes nothing must
        not write the row again."""
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        worker = _make_worker(env)
        kick = await _enqueue(env, "kickoff")
        await worker.start()
        try:
            await _wait_until(lambda: _turn_state(env, kick, "done"))
            from pwnproxy.services.pwnagent.supervisor import load_state

            await _wait_until(lambda: _state_idle_in(env, 1))
        finally:
            await _stop_worker(worker, env)

        writes: list[object] = []

        async def spy(engine, state):
            writes.append(state)

        monkeypatch.setattr(worker, "_save_state", spy)
        run_item = (await env.hunt.get_run(env.run_id)).item
        # next_at is 30 s in the future: nothing is due, nothing changes.
        await worker._supervise_run(run_item)  # noqa: SLF001
        await worker._supervise_run(run_item)  # noqa: SLF001
        assert writes == []
        state = await load_state(env.engine, env.run_id)
        assert state.idle_turns == 1

    @pytest.mark.asyncio
    async def test_no_scope_means_the_turn_is_not_evaluated(
        self, make_env, monkeypatch
    ):
        """With no session scope the progress read has nothing to measure
        against: the turn is judged not at all (``evaluated_turn_id`` and
        ``idle_turns`` stay at zero) instead of counting as no progress."""
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        worker = _make_worker(env, scope=None)
        kick = await _enqueue(env, "kickoff")
        claimed = await env.service.claim_turn()
        assert claimed is not None and claimed.item["id"] == kick
        await worker._run_claimed_turn(claimed.item, session_name="session-a")  # noqa: SLF001

        from pwnproxy.services.pwnagent.supervisor import load_state

        state = await load_state(env.engine, env.run_id)
        assert (state.evaluated_turn_id, state.idle_turns) == (0, 0)

    @pytest.mark.asyncio
    async def test_waiting_run_leaves_the_wait_when_a_new_turn_finds_coverage_gaps(
        self, make_env, monkeypatch
    ):
        """Waiting on an open person question, a NEW finished turn re-reads
        the coverage: gaps are work, so the run stops waiting and a
        ``continue`` step is scheduled (even though the question is open)."""
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        worker = _make_worker(env)
        kick = await _enqueue(env, "kickoff")
        claimed = await env.service.claim_turn()
        assert claimed is not None and claimed.item["id"] == kick
        await worker._run_claimed_turn(claimed.item, session_name="session-a")  # noqa: SLF001

        # An open question from a person: the next due pass waits for them.
        await env.service.post_message(
            env.run_id,
            author_kind="agent",
            author="agent:orchestrator",
            kind="question",
            body="Approve the login flow?",
        )
        run_item = (await env.hunt.get_run(env.run_id)).item
        await _set_next_at(env)
        await worker._supervise_run(run_item)  # noqa: SLF001
        from pwnproxy.services.pwnagent.supervisor import load_state

        waiting_state = await load_state(env.engine, env.run_id)
        assert (waiting_state.waiting, waiting_state.next_kind) == (True, None)

        # Coverage with gaps, in the shape ``finish_blockers`` reads.
        async def fake_coverage(*args, **kwargs):
            return {
                "available": True,
                "gaps_total": 1,
                "gaps": [{"host": "example.com"}],
            }

        monkeypatch.setattr(
            "pwnproxy.services.pwnagent.worker.collect_coverage", fake_coverage
        )
        # A new turn finishes; its supervisory pass must see the gaps.
        second = await _enqueue(env, "supervisor")
        claimed = await env.service.claim_turn()
        assert claimed is not None and claimed.item["id"] == second
        await worker._run_claimed_turn(claimed.item, session_name="session-a")  # noqa: SLF001

        state = await load_state(env.engine, env.run_id)
        assert (state.waiting, state.next_kind) == (False, "continue")
        assert state.next_at is not None


async def _state_idle_in(env: _Env, expected: int) -> bool:
    """Whether the stored supervisor state already counted *expected* idle turns."""
    from pwnproxy.services.pwnagent.supervisor import ensure_supervisor_table, load_state

    await ensure_supervisor_table(env.engine)
    return (await load_state(env.engine, env.run_id)).idle_turns == expected
