"""Map bootstrap before a run's first turn (``map_bootstrap``).

Every test drives real temporary SQLite databases (hunt/pwnagent, tasks,
cartographer, agents) and the production ``PwnAgentWorker``; only the model
loops and the orchestrator are doubles, and the map waits are wired to a
small in-test fake so no wall-clock wait happens.

The rules covered:

- No completed Cartographer map -> the kickoff launches ONE pass (no static
  assets, no LLM), waits for it and THEN runs the turn.
- A completed map -> nothing is launched and the turn runs at once.
- A pass already in flight -> it is awaited, never a second one launched.
- A failed or timed-out pass -> the turn still runs and exactly ONE system
  message says so.
- Pause/close/session-switch while waiting -> the turn does NOT run; the
  pass THIS run launched is cancelled with the run's jobs, one started by
  somebody else is left alone.
- A trigger other than ``kickoff`` -> the bootstrap never runs.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncEngine, async_sessionmaker, create_async_engine

from pwnproxy.ai.llm.testing import FakeLLMClient
from pwnproxy.services.agents.storage import AgentsStorage
from pwnproxy.services.cartographer.schemas import CartographerRunSummary
from pwnproxy.services.cartographer.storage import CartographerStorage
from pwnproxy.services.hunt.service import HuntService
from pwnproxy.services.hunt.storage import HuntStorage
from pwnproxy.services.pwnagent import map_bootstrap
from pwnproxy.services.pwnagent import turn as turn_module
from pwnproxy.services.pwnagent.config import PwnAgentConfig
from pwnproxy.services.pwnagent.contracts import MessageKind
from pwnproxy.services.pwnagent.loop import LoopOutcome, LoopResult
from pwnproxy.services.pwnagent.map_bootstrap import (
    MAP_BOOTSTRAP_NOTICE_MARK,
    MAP_WAIT_TIMEOUT_S,
    MapOutcome,
    ensure_map_before_turn,
)
from pwnproxy.services.pwnagent.orchestrator import OrchestratorTurnResult
from pwnproxy.services.pwnagent.schedules import ExecutionResult
from pwnproxy.services.pwnagent.service import PwnAgentService
from pwnproxy.services.pwnagent.storage import PwnAgentStorage
from pwnproxy.services.pwnagent.worker import PwnAgentWorker
from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.services.session.store import TaskStore

SCOPE = ScopeConfig({"enabled": True, "in_scope": ["example.com"], "out_of_scope": []})
SESSION_NAME = "demo"


class _FakeSessionManager:
    """Minimal session manager: active name + hunt engine, no map engine."""

    def __init__(self, engine: AsyncEngine, name: str = SESSION_NAME) -> None:
        self._engine = engine
        self._name = name

    @property
    def active_name(self) -> str | None:
        return self._name

    def set_name(self, name: str) -> None:
        self._name = name

    def get_hunt_engine(self) -> AsyncEngine:
        return self._engine


@dataclass
class _Env:
    engine: AsyncEngine
    cartographer_engine: AsyncEngine
    service: PwnAgentService
    hunt: HuntService
    agents: AgentsStorage
    task_store: TaskStore
    session_manager: _FakeSessionManager
    cartographer: CartographerStorage
    run_id: str
    engines: tuple[AsyncEngine, ...] = field(default_factory=tuple)

    async def dispose(self) -> None:
        await self.task_store.cancel_all()
        for engine in self.engines:
            await engine.dispose()


async def _make_env(tmp_path, subdir: str = "env") -> _Env:
    base = tmp_path / subdir
    base.mkdir(parents=True, exist_ok=True)
    engine = create_async_engine(f"sqlite+aiosqlite:///{(base / 'hunt.db').as_posix()}")
    await HuntStorage(engine).create_table()
    await PwnAgentStorage(engine).create_table()
    task_engine = create_async_engine(f"sqlite+aiosqlite:///{(base / 'tasks.db').as_posix()}")
    task_store = TaskStore(task_engine)
    await task_store.init()
    cartographer_engine = create_async_engine(
        f"sqlite+aiosqlite:///{(base / 'cartographer.db').as_posix()}"
    )
    storage = CartographerStorage(cartographer_engine)
    await storage.create_table()
    agents_engine = create_async_engine(f"sqlite+aiosqlite:///{(base / 'agents.db').as_posix()}")
    agents = AgentsStorage(agents_engine)
    await agents.create_table()

    hunt = HuntService(engine)
    service = PwnAgentService(engine)
    run_id = (await hunt.create_run()).item["id"]
    return _Env(
        engine=engine,
        cartographer_engine=cartographer_engine,
        service=service,
        hunt=hunt,
        agents=agents,
        task_store=task_store,
        session_manager=_FakeSessionManager(engine),
        cartographer=storage,
        run_id=run_id,
        engines=(engine, task_engine, cartographer_engine, agents_engine),
    )


@pytest_asyncio.fixture
async def make_env(tmp_path):
    created: list[_Env] = []

    async def factory(subdir: str = "env") -> _Env:
        env = await _make_env(tmp_path, subdir)
        created.append(env)
        return env

    yield factory
    for env in created:
        await env.dispose()


# -- doubles ------------------------------------------------------------------


class _FakeLoop:
    """Specialist loop double: its task ends immediately."""

    behaviors: dict[str, LoopResult] = {}

    def __init__(self, **kwargs) -> None:
        self._kwargs = kwargs

    async def run(self, task_id: str, *, resume=None) -> LoopResult:
        return type(self).behaviors.get(task_id, _done())


def _done() -> LoopResult:
    return LoopResult(outcome=LoopOutcome.DONE, status="clean", summary="all clean")


def _install_fake_loop(monkeypatch) -> None:
    _FakeLoop.behaviors = {}
    monkeypatch.setattr(turn_module, "SpecialistLoop", _FakeLoop)


def _install_fake_orchestrator(monkeypatch) -> list[str]:
    calls: list[str] = []

    async def fake(deps, llm, *, run_id, trigger, trigger_ref, max_parallel_tasks):
        calls.append(trigger)
        return OrchestratorTurnResult(
            applied=(),
            rejected=(),
            dispatched_task_ids=(),
            responses=(),
            failed=False,
            error=None,
        )

    monkeypatch.setattr(turn_module, "run_orchestrator_turn", fake)
    return calls


def _worker(env: _Env, *, launch_map=None) -> PwnAgentWorker:
    return PwnAgentWorker(
        service=env.service,
        hunt=env.hunt,
        agents=env.agents,
        get_scope=lambda: SCOPE,
        llm=FakeLLMClient([]),
        config=PwnAgentConfig(max_cost_per_run_usd=1000.0, max_turns_without_human=1000),
        task_store=env.task_store,
        session_manager=env.session_manager,
        poll_interval_s=0.02,
        launch_map=launch_map,
    )


async def _turns(env: _Env) -> list[dict]:
    from pwnproxy.services.pwnagent.storage import HuntTurnORM

    factory = async_sessionmaker(env.engine, expire_on_commit=False)
    async with factory() as session:
        rows = (
            (await session.execute(select(HuntTurnORM).order_by(HuntTurnORM.id.asc())))
            .scalars()
            .all()
        )
    return [
        {"id": row.id, "state": row.state, "trigger": row.trigger, "error": row.error}
        for row in rows
    ]


async def _turn_state_is(env: _Env, turn_id: int, expected: str) -> bool:
    return (await env.service.get_turn(turn_id)).item["state"] == expected


async def _wait_turn_state(env: _Env, turn_id: int, expected: str) -> None:
    async def _check() -> None:
        while not await _turn_state_is(env, turn_id, expected):
            await asyncio.sleep(0.02)

    await asyncio.wait_for(_check(), timeout=15.0)


async def _messages(env: _Env) -> list[dict]:
    return (await env.service.list_messages(run_id=env.run_id, limit=1000)).item["messages"]


async def _enqueue(env: _Env, trigger: str) -> int:
    change = await env.service.enqueue_turn(env.run_id, trigger=trigger, trigger_ref=None)
    return int(change.item["id"])


async def _save_completed_run(env: _Env) -> None:
    await env.cartographer.save_run(
        CartographerRunSummary(run_id="r1", session_id=SESSION_NAME, status="completed")
    )


async def _save_run(env: _Env, run_id: str, status: str, *, started_at: str) -> None:
    """Persist one Cartographer run summary with an explicit start instant."""
    await env.cartographer.save_run(
        CartographerRunSummary(
            run_id=run_id,
            session_id=SESSION_NAME,
            status=status,
            started_at=started_at,
        )
    )


# -- the bootstrap itself -----------------------------------------------------


class TestEnsureMapBeforeTurn:
    @pytest.mark.asyncio
    async def test_no_map_launches_once_waits_and_runs_the_turn(self, make_env, monkeypatch):
        _install_fake_loop(monkeypatch)
        calls = _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        turn_id = await _enqueue(env, "kickoff")

        launches: list[int] = []
        launched_task = {"id": None}

        async def fake_launch(*, store, app, session_name, scope, launch):
            launches.append(1)
            task_id = await store.create("cartographer", {}, session_name=session_name)
            launched_task["id"] = task_id
            return ExecutionResult(
                acted=True,
                detail=f"started cartographer task {task_id}",
                task_id=task_id,
            )

        monkeypatch.setattr(
            map_bootstrap, "start_scheduled_cartographer", fake_launch
        )
        sleeps: list[float] = []

        async def fake_sleep(delay: float) -> None:
            sleeps.append(delay)
            # A pass goes queued -> running -> completed (the store refuses
            # any other path), so the runner advances it before it lands.
            await env.task_store.update(launched_task["id"], status="running")
            await env.task_store.update(launched_task["id"], status="completed")

        async def fake_wait_for(awaitable, *, timeout):
            assert timeout == MAP_WAIT_TIMEOUT_S
            return await awaitable

        launch_map = self._launch_map(env, fake_sleep, fake_wait_for)

        worker = _worker(env, launch_map=lambda *, run_id: launch_map(run_id=run_id))
        await worker.start()
        try:
            await _wait_turn_state(env, turn_id, "done")
        finally:
            await worker.stop()

        assert len(launches) == 1
        assert [t["trigger"] for t in await _turns(env)] == ["kickoff"]
        assert calls == ["kickoff"]
        # Exactly one poll waited: the task row was polled once and completed.
        assert sleeps == [1.0]
        assert (await _messages(env)) == []

    @pytest.mark.asyncio
    async def test_completed_map_launches_nothing(self, make_env, monkeypatch):
        _install_fake_loop(monkeypatch)
        calls = _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        await _save_completed_run(env)
        turn_id = await _enqueue(env, "kickoff")

        launches: list[int] = []

        async def fake_launch(**kwargs):
            launches.append(1)
            raise AssertionError("no launch expected with a completed map")

        monkeypatch.setattr(map_bootstrap, "start_scheduled_cartographer", fake_launch)
        launch_map = self._launch_map(env)
        worker = _worker(env, launch_map=lambda *, run_id: launch_map(run_id=run_id))
        await worker.start()
        try:
            await _wait_turn_state(env, turn_id, "done")
        finally:
            await worker.stop()

        assert launches == []
        assert calls == ["kickoff"]
        assert await env.task_store.list(task_type="cartographer", limit=20, session_name="") == []

    @pytest.mark.asyncio
    async def test_older_completed_with_a_newer_failed_run_launches_nothing(
        self, make_env, monkeypatch
    ):
        """The map exists while ANY run completed: a later failed pass does
        not hide it (an existence check, not the latest row)."""
        _install_fake_loop(monkeypatch)
        calls = _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        await _save_run(env, "old-good", "completed", started_at="2026-01-01T00:00:00+00:00")
        await _save_run(env, "new-bad", "failed", started_at="2026-01-02T00:00:00+00:00")
        turn_id = await _enqueue(env, "kickoff")

        launches: list[int] = []

        async def fake_launch(**kwargs):
            launches.append(1)
            raise AssertionError("no launch expected: an older map already completed")

        monkeypatch.setattr(map_bootstrap, "start_scheduled_cartographer", fake_launch)
        launch_map = self._launch_map(env)
        worker = _worker(env, launch_map=lambda *, run_id: launch_map(run_id=run_id))
        await worker.start()
        try:
            await _wait_turn_state(env, turn_id, "done")
        finally:
            await worker.stop()

        assert launches == []
        assert calls == ["kickoff"]
        assert (await env.cartographer.has_completed_run()) is True

    @pytest.mark.asyncio
    async def test_session_changed_on_entry_stops_without_launching(
        self, make_env, monkeypatch
    ):
        """A switch that landed before the call: no launch, no wait, ``stopped``."""
        env = await make_env()

        async def fake_launch(**kwargs):
            raise AssertionError("the session changed: never launch a pass")

        monkeypatch.setattr(map_bootstrap, "start_scheduled_cartographer", fake_launch)
        outcome = await ensure_map_before_turn(
            engine=env.engine,
            service=env.service,
            run_id=env.run_id,
            store=env.task_store,
            storage=env.cartographer,
            session_changed=lambda: True,
            scope=SCOPE,
            app=object(),
            session_name=SESSION_NAME,
        )

        assert outcome == MapOutcome(stopped=True, task_id=None, notice=None)
        assert await env.task_store.list(task_type="cartographer", limit=20, session_name="") == []
        assert await _messages(env) == []

    @pytest.mark.asyncio
    async def test_launch_map_raising_runs_the_turn_anyway(self, make_env, monkeypatch):
        """A broken bootstrap (e.g. get_scope raising) never kills the run."""
        _install_fake_loop(monkeypatch)
        calls = _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        turn_id = await _enqueue(env, "kickoff")

        async def broken_launch_map(*, run_id: str):
            raise RuntimeError("get_scope exploded")

        worker = _worker(env, launch_map=broken_launch_map)
        await worker.start()
        try:
            await _wait_turn_state(env, turn_id, "done")
        finally:
            await worker.stop()

        turn = (await env.service.get_turn(turn_id)).item
        assert (turn["state"], turn["error"]) == ("done", None)
        assert calls == ["kickoff"]

    @pytest.mark.asyncio
    async def test_cartographer_in_flight_is_awaited_not_relaunched(self, make_env, monkeypatch):
        _install_fake_loop(monkeypatch)
        calls = _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        turn_id = await _enqueue(env, "kickoff")

        existing_id = await env.task_store.create(
            "cartographer", {}, session_name=SESSION_NAME
        )
        await env.task_store.update(existing_id, status="running")

        # The real action refuses while a pass is active; the bootstrap must
        # then find THAT task and wait for it -- never launch another.
        refusals: list[str] = []

        async def refusing_launch(**kwargs):
            refusals.append(kwargs["session_name"])
            return ExecutionResult(
                acted=False, detail="skipped: a cartographer run is already active"
            )

        monkeypatch.setattr(map_bootstrap, "start_scheduled_cartographer", refusing_launch)
        sleeps: list[float] = []

        async def fake_sleep(delay: float) -> None:
            sleeps.append(delay)
            if len(sleeps) == 2:
                await env.task_store.update(existing_id, status="completed")

        async def fake_wait_for(awaitable, *, timeout):
            return await awaitable

        launch_map = self._launch_map(env, fake_sleep, fake_wait_for)
        worker = _worker(env, launch_map=lambda *, run_id: launch_map(run_id=run_id))
        await worker.start()
        try:
            await _wait_turn_state(env, turn_id, "done")
        finally:
            await worker.stop()

        # One attempt, refused; the pre-existing task is the one awaited and
        # the session ends with a single Cartographer task row.
        assert refusals == [SESSION_NAME]
        assert sleeps == [1.0, 1.0]
        rows = await env.task_store.list(task_type="cartographer", limit=20, session_name="")
        assert [(t["id"], t["status"]) for t in rows] == [(existing_id, "completed")]
        assert calls == ["kickoff"]

    @pytest.mark.asyncio
    async def test_failed_pass_runs_the_turn_and_posts_exactly_one_notice(
        self, make_env, monkeypatch
    ):
        _install_fake_loop(monkeypatch)
        calls = _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        turn_id = await _enqueue(env, "kickoff")

        async def fake_launch(*, store, app, session_name, scope, launch):
            task_id = await store.create("cartographer", {}, session_name=session_name)
            await store.update(task_id, status="failed", error="boom")
            return ExecutionResult(
                acted=True, detail=f"started cartographer task {task_id}", task_id=task_id
            )

        monkeypatch.setattr(map_bootstrap, "start_scheduled_cartographer", fake_launch)

        async def fake_wait_for(awaitable, *, timeout):
            return await awaitable

        launch_map = self._launch_map(env, wait_for=fake_wait_for)
        worker = _worker(env, launch_map=lambda *, run_id: launch_map(run_id=run_id))
        await worker.start()
        try:
            await _wait_turn_state(env, turn_id, "done")
        finally:
            await worker.stop()

        assert calls == ["kickoff"]
        notices = [m for m in await _messages(env) if m["kind"] == MessageKind.SYSTEM.value]
        assert len(notices) == 1
        payload = notices[0]["payload"]
        assert isinstance(payload, dict) and payload["mark"] == MAP_BOOTSTRAP_NOTICE_MARK
        assert notices[0]["author_kind"] == "system"

    @pytest.mark.asyncio
    async def test_timeout_runs_the_turn_and_posts_exactly_one_notice(
        self, make_env, monkeypatch
    ):
        _install_fake_loop(monkeypatch)
        calls = _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        turn_id = await _enqueue(env, "kickoff")

        async def fake_launch(*, store, app, session_name, scope, launch):
            task_id = await store.create("cartographer", {}, session_name=session_name)
            await store.update(task_id, status="running")
            return ExecutionResult(
                acted=True, detail=f"started cartographer task {task_id}", task_id=task_id
            )

        monkeypatch.setattr(map_bootstrap, "start_scheduled_cartographer", fake_launch)
        sleeps: list[float] = []

        async def fake_sleep(delay: float) -> None:
            sleeps.append(delay)

        async def fake_wait_for(awaitable, *, timeout):
            # The real ``asyncio.wait_for`` cancels the inner coroutine before
            # raising; a bare ``raise`` would leave it un-awaited.
            awaitable.close()
            raise TimeoutError

        launch_map = self._launch_map(
            env, sleep=fake_sleep, wait_for=fake_wait_for, timeout_s=2.0
        )
        worker = _worker(env, launch_map=lambda *, run_id: launch_map(run_id=run_id))
        await worker.start()
        try:
            await _wait_turn_state(env, turn_id, "done")
        finally:
            await worker.stop()

        assert calls == ["kickoff"]
        notices = [m for m in await _messages(env) if m["kind"] == MessageKind.SYSTEM.value]
        assert len(notices) == 1
        assert notices[0]["payload"] == {"mark": MAP_BOOTSTRAP_NOTICE_MARK}
        assert "2s" in notices[0]["body"]

    @pytest.mark.asyncio
    async def test_pause_while_waiting_cancels_own_job_and_not_a_foreign_one(
        self, make_env, monkeypatch
    ):
        _install_fake_loop(monkeypatch)
        # No orchestrator call expected: the turn never runs.
        calls = _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        # A pwnagent-origin run (the only kind ``pause_run`` accepts); close
        # the fixture's external run first (one active run per session).
        from pwnproxy.services.hunt.contracts import HuntRunOrigin

        await env.hunt.close_run(env.run_id, status="abandoned", summary="replaced")
        run_id = (
            await env.hunt.create_run(origin=HuntRunOrigin.PWNAGENT)
        ).item["id"]
        env.run_id = run_id
        turn_id = await _enqueue(env, "kickoff")

        own = {"id": None}
        foreign = {"id": None}

        async def fake_launch(*, store, app, session_name, scope, launch):
            task_id = await store.create("cartographer", {}, session_name=session_name)
            # The runner moves its task to ``running`` the moment it starts.
            await store.update(task_id, status="running")
            own["id"] = task_id
            # A pass that is NOT this run's (already in flight): the pause must
            # leave it alone -- only jobs this run launched are cancelled.
            other = await store.create("cartographer", {}, session_name=session_name)
            await store.update(other, status="running")
            foreign["id"] = other
            return ExecutionResult(
                acted=True, detail=f"started cartographer task {task_id}", task_id=task_id
            )

        monkeypatch.setattr(map_bootstrap, "start_scheduled_cartographer", fake_launch)
        sleeps: list[float] = []
        paused = {"value": False}

        async def fake_sleep(delay: float) -> None:
            sleeps.append(delay)
            if len(sleeps) == 1 and not paused["value"]:
                paused["value"] = True
                from pwnproxy.services.pwnagent.autonomy import pause_run

                await pause_run(
                    env.engine,
                    run_id,
                    task_store=env.task_store,
                    service=env.service,
                )

        async def fake_wait_for(awaitable, *, timeout):
            # Bounded, like the real ``asyncio.wait_for``: a sleep double that
            # never ends must not hang the wait (the poll checks the pause
            # right after each sleep, so one sleep is all this needs).
            return await asyncio.wait_for(awaitable, timeout=timeout)

        launch_map = self._launch_map(env, sleep=fake_sleep, wait_for=fake_wait_for)
        worker = _worker(env, launch_map=lambda *, run_id: launch_map(run_id=run_id))
        await worker.start()
        try:
            await _wait_turn_state(env, turn_id, "cancelled")
        finally:
            await worker.stop()

        # The turn did not execute and the orchestrator never ran.
        assert calls == []
        turn = (await env.service.get_turn(turn_id)).item
        # The turn was closed as cancelled ("map wait stopped" from the
        # bootstrap's own close, never the orchestrator's turn).
        assert (turn["state"], turn["error"]) == ("cancelled", "map wait stopped")
        # The pass this run launched was cancelled with the run's jobs...
        assert (await env.task_store.get(own["id"]))["status"] == "cancelled"
        # ...and the one that was already in flight is left alone.
        assert (await env.task_store.get(foreign["id"]))["status"] == "running"

    # -- helpers -------------------------------------------------------------

    def _launch_map(
        self,
        env: _Env,
        sleep=None,
        wait_for=None,
        *,
        timeout_s: float = MAP_WAIT_TIMEOUT_S,
    ):
        async def _ensure(*, run_id: str) -> MapOutcome:
            return await ensure_map_before_turn(
                engine=env.engine,
                service=env.service,
                run_id=run_id,
                store=env.task_store,
                storage=env.cartographer,
                session_changed=lambda: env.session_manager.active_name != SESSION_NAME,
                scope=SCOPE,
                app=object(),
                session_name=SESSION_NAME,
                sleep=sleep,
                timeout_s=timeout_s,
                poll_s=1.0,
                wait_for=wait_for,
            )

        return _ensure


class TestBootstrapTriggerGate:
    @pytest.mark.asyncio
    async def test_non_kickoff_trigger_never_launches(self, make_env, monkeypatch):
        _install_fake_loop(monkeypatch)
        calls = _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        turn_id = await _enqueue(env, "task_result")

        called: list[str] = []

        async def launch_map(*, run_id: str) -> MapOutcome:
            called.append(run_id)
            return MapOutcome(stopped=False, task_id=None, notice=None)

        worker = _worker(env, launch_map=launch_map)
        await worker.start()
        try:
            await _wait_turn_state(env, turn_id, "done")
        finally:
            await worker.stop()

        assert called == []
        assert calls == ["task_result"]
