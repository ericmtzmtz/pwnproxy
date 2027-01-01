"""The schedule clock and its executors (D9, tasks 6.2-6.3).

Drives :class:`ScheduleClock` over real temp SQLite stores and asserts the
spec's scenarios: the gates are the routes' own (a braked run refuses, an
active run refuses a second kick, the scope gate closes ``turn`` and
``kick``), a refused run records the reason in ``last_result`` with no turn,
missed firings collapse into one, two clocks claim one due instant once, and
a session switch stops touching the old session.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime

import pytest
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.services.hunt.service import HuntService
from pwnproxy.services.hunt.storage import HuntStorage
from pwnproxy.services.pwnagent import lifecycle
from pwnproxy.services.pwnagent.config import PwnAgentConfig
from pwnproxy.services.pwnagent.schedule_actions import (
    ACTIVE_RUN_EXISTS_REASON,
    BRAKED_REASON,
    NO_ACTIVE_RUN_REASON,
    SCOPE_OFF_REASON,
    enqueue_scheduled_turn,
    kick_scheduled_run,
)
from pwnproxy.services.pwnagent.schedule_service import PwnAgentScheduleService
from pwnproxy.services.pwnagent.schedules import (
    ScheduleClock,
    executor_from_actions,
)
from pwnproxy.services.pwnagent.service import PwnAgentService
from pwnproxy.services.pwnagent.storage import PwnAgentStorage
from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.services.session.store import TaskStore

pytestmark = pytest.mark.asyncio

OPEN_SCOPE = ScopeConfig({"enabled": True, "in_scope": ["*"]})


class _Clock:
    def __init__(self, moment: datetime) -> None:
        self.moment = moment

    def __call__(self) -> datetime:
        return self.moment

    def set(self, moment: datetime) -> None:
        self.moment = moment

    def now(self) -> datetime:
        return self.moment


class _Env:
    def __init__(self, engine, clock, task_store) -> None:
        self.engine = engine
        self.clock = clock
        self.task_store = task_store
        self.service = PwnAgentScheduleService(engine, clock=clock)
        self.hunt = HuntService(engine)
        self.pwn = PwnAgentService(engine)

    async def dispose(self) -> None:
        await self.task_store.cancel_all()
        await self.engine.dispose()


async def _make_env(tmp_path, name: str = "s1") -> _Env:
    engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / f'{name}.db').as_posix()}")
    await HuntStorage(engine).create_table()
    await PwnAgentStorage(engine).create_table()
    task_store = TaskStore(engine)
    await task_store.init()
    return _Env(engine, _Clock(datetime(2026, 1, 15, 12, 0, tzinfo=UTC)), task_store)


async def _brake_run(env: _Env, run_id: str) -> None:
    """An unanswered brake question: the run is braked (D4/D15)."""
    await env.pwn.post_message(
        run_id,
        author_kind="system",
        author="orchestrator",
        kind="question",
        body="Cost limit reached. Continue?",
        payload={"brake": "cost"},
    )


class _SavedDefaultsStorage:
    """Minimal ``AgentsStorage`` double: the saved run-limits payload."""

    def __init__(self, payload: dict) -> None:
        self._payload = payload

    async def get_run_limits(self) -> dict:
        return self._payload


class TestKickScheduledRunSettings:
    async def test_scheduled_kick_keeps_the_saved_defaults(self, tmp_path):
        """A scheduled kick resolves the saved mode/limits like POST /kick."""
        env = await _make_env(tmp_path)
        storage = _SavedDefaultsStorage(
            {"mode": "yolo", "limits": {"llm_calls": 250, "cost_usd": 12.5}}
        )
        result = await kick_scheduled_run(
            env.hunt, engine=env.engine, scope=OPEN_SCOPE, agents_storage=storage
        )
        assert result.acted is True
        runs = (await env.hunt.list_runs(limit=20)).item["runs"]
        assert [(r["run_mode"], r["run_limits"]) for r in runs] == [
            (
                "yolo",
                {
                    "cost_usd": 12.5,
                    "duration_s": 14400,
                    "llm_calls": 250,
                    "requests_per_host": 1000,
                    "idle_turns": 5,
                },
            )
        ]
        await env.dispose()

    async def test_scheduled_kick_without_storage_keeps_the_factory_values(self, tmp_path):
        env = await _make_env(tmp_path)
        result = await kick_scheduled_run(env.hunt, engine=env.engine, scope=OPEN_SCOPE)
        assert result.acted is True
        runs = (await env.hunt.list_runs(limit=20)).item["runs"]
        assert [(r["run_mode"], r["run_limits"]) for r in runs] == [
            (
                "ask_me",
                {
                    "cost_usd": 5,
                    "duration_s": 14400,
                    "llm_calls": 1000,
                    "requests_per_host": 1000,
                    "idle_turns": 5,
                },
            )
        ]
        await env.dispose()


class TestEnqueueScheduledTurn:
    async def test_no_active_run_records_reason(self, tmp_path):
        env = await _make_env(tmp_path)
        result = await enqueue_scheduled_turn(env.engine, PwnAgentConfig(), scope=OPEN_SCOPE)
        assert (result.acted, result.detail) == (False, NO_ACTIVE_RUN_REASON)
        await env.dispose()

    async def test_happy_path_enqueues_a_scheduled_turn(self, tmp_path):
        env = await _make_env(tmp_path)
        run_id = (await env.hunt.create_run()).item["id"]
        result = await enqueue_scheduled_turn(env.engine, PwnAgentConfig(), scope=OPEN_SCOPE)
        assert (result.acted, "scheduled" in result.detail) == (True, True)
        turns = (await env.pwn.list_turns(run_id)).item["turns"]
        assert [(t["trigger"], t["state"]) for t in turns] == [("scheduled", "queued")]
        await env.dispose()

    async def test_braked_run_refuses_and_enqueues_nothing(self, tmp_path):
        """Spec: braked run -> no turn, and last_result explains it."""
        env = await _make_env(tmp_path)
        run_id = (await env.hunt.create_run()).item["id"]
        await _brake_run(env, run_id)
        result = await enqueue_scheduled_turn(env.engine, PwnAgentConfig(), scope=OPEN_SCOPE)
        assert (result.acted, result.detail) == (False, BRAKED_REASON)
        turns = (await env.pwn.list_turns(run_id)).item["turns"]
        assert turns == []
        await env.dispose()

    async def test_terminal_run_refuses(self, tmp_path):
        env = await _make_env(tmp_path)
        run_id = (await env.hunt.create_run()).item["id"]
        await env.hunt.close_run(run_id, status="completed")
        result = await enqueue_scheduled_turn(env.engine, PwnAgentConfig(), scope=OPEN_SCOPE)
        assert (result.acted, result.detail) == (False, NO_ACTIVE_RUN_REASON)
        await env.dispose()

    async def test_scope_off_refuses_and_enqueues_nothing(self, tmp_path):
        """Spec: each trigger respects scope -- ``turn`` too."""
        env = await _make_env(tmp_path)
        run_id = (await env.hunt.create_run()).item["id"]
        scope = ScopeConfig({"enabled": False, "in_scope": ["*"]})
        result = await enqueue_scheduled_turn(env.engine, PwnAgentConfig(), scope=scope)
        assert (result.acted, result.detail) == (False, SCOPE_OFF_REASON)
        turns = (await env.pwn.list_turns(run_id)).item["turns"]
        assert turns == []
        await env.dispose()

    async def test_scope_without_includes_refuses(self, tmp_path):
        env = await _make_env(tmp_path)
        run_id = (await env.hunt.create_run()).item["id"]
        scope = ScopeConfig({"enabled": True, "in_scope": []})
        result = await enqueue_scheduled_turn(env.engine, PwnAgentConfig(), scope=scope)
        assert (result.acted, result.detail) == (False, SCOPE_OFF_REASON)
        assert (await env.pwn.list_turns(run_id)).item["turns"] == []
        await env.dispose()

    async def test_missing_scope_fails_closed(self, tmp_path):
        env = await _make_env(tmp_path)
        run_id = (await env.hunt.create_run()).item["id"]
        result = await enqueue_scheduled_turn(env.engine, PwnAgentConfig(), scope=None)
        assert (result.acted, result.detail) == (False, SCOPE_OFF_REASON)
        assert (await env.pwn.list_turns(run_id)).item["turns"] == []
        await env.dispose()


class TestKickScheduledRun:
    async def test_scope_off_refuses(self, tmp_path):
        env = await _make_env(tmp_path)
        scope = ScopeConfig({"enabled": False, "in_scope": ["*"]})
        result = await kick_scheduled_run(env.hunt, engine=env.engine, scope=scope)
        assert (result.acted, "scope" in result.detail) == (False, True)
        await env.dispose()

    async def test_kick_opens_a_run_and_queues_its_kickoff(self, tmp_path):
        env = await _make_env(tmp_path)
        result = await kick_scheduled_run(env.hunt, engine=env.engine, scope=OPEN_SCOPE)
        assert result.acted is True
        runs = (await env.hunt.list_runs(limit=10)).item["runs"]
        assert len(runs) == 1
        turns = (await env.pwn.list_turns(runs[0]["id"])).item["turns"]
        assert [(t["trigger"], t["state"]) for t in turns] == [("kickoff", "queued")]
        await env.dispose()

    async def test_active_run_refuses_a_second_kick(self, tmp_path):
        """Spec: active run + kick -> no new run, last_result explains."""
        env = await _make_env(tmp_path)
        first = await kick_scheduled_run(env.hunt, engine=env.engine, scope=OPEN_SCOPE)
        assert first.acted is True
        second = await kick_scheduled_run(env.hunt, engine=env.engine, scope=OPEN_SCOPE)
        assert (second.acted, second.detail) == (False, ACTIVE_RUN_EXISTS_REASON)
        assert len((await env.hunt.list_runs(limit=10)).item["runs"]) == 1
        await env.dispose()

    async def test_scheduled_kick_emits_run_started_once(self, tmp_path):
        """Lote 3/6 seam: a scheduled kick announces the run like the kick route does.

        Design D8: ``run_started`` fires ONCE per pwnagent-origin run, right
        after the commit that creates it. The schedule clock opens the run
        without a person pressing ``POST /kick``, so the subscriber (metrics,
        notices) must see the same event with the same ids/types-only payload
        and the ``scheduled`` trigger.
        """
        env = await _make_env(tmp_path)
        seen: list[dict] = []

        def _observer(event):
            seen.append(event.data)

        lifecycle.subscribe("schedule-test", lifecycle.RUN_STARTED, _observer)
        try:
            result = await kick_scheduled_run(env.hunt, engine=env.engine, scope=OPEN_SCOPE)
            assert result.acted is True
            runs = (await env.hunt.list_runs(limit=10)).item["runs"]
            assert [(s["run_id"], s["origin"], s["trigger"]) for s in seen] == [
                (runs[0]["id"], "pwnagent", "scheduled")
            ]
            # A refused kick emits nothing (no run was created).
            second = await kick_scheduled_run(env.hunt, engine=env.engine, scope=OPEN_SCOPE)
            assert second.acted is False
            assert len(seen) == 1
        finally:
            lifecycle.unsubscribe("schedule-test", lifecycle.RUN_STARTED)
            await env.dispose()


class TestScheduleClock:
    async def test_due_schedule_fires_once_and_records_result(self, tmp_path):
        env = await _make_env(tmp_path)
        created = (
            await env.service.create(
                kind="interval", spec={"minutes": 30}, tz="UTC", action="kick"
            )
        ).item
        clock = ScheduleClock(
            service=env.service,
            executor=executor_from_actions(
                {
                    "kick": lambda due: kick_scheduled_run(
                        env.hunt, engine=env.engine, scope=OPEN_SCOPE
                    ),
                }
            ),
            task_store=env.task_store,
        )
        env.clock.set(datetime(2026, 1, 15, 12, 30, tzinfo=UTC))
        results = await clock.tick()
        assert [r.acted for r in results] == [True]
        refreshed = (await env.service.get(created["id"])).item
        assert refreshed["last_result"] is not None
        assert "opened run" in refreshed["last_result"]
        assert datetime.fromisoformat(refreshed["next_run_at"]) == datetime(
            2026, 1, 15, 13, 0, tzinfo=UTC
        )
        await env.dispose()

    async def test_refusal_is_recorded_and_no_retry_loop(self, tmp_path):
        """A schedule that cannot act stores the reason and moves on."""
        env = await _make_env(tmp_path)
        created = (
            await env.service.create(
                kind="interval", spec={"minutes": 30}, tz="UTC", action="turn"
            )
        ).item
        clock = ScheduleClock(
            service=env.service,
            executor=executor_from_actions(
                {
                    "turn": lambda due: enqueue_scheduled_turn(
                        env.engine, PwnAgentConfig(), scope=OPEN_SCOPE
                    )
                }
            ),
            task_store=env.task_store,
        )
        env.clock.set(datetime(2026, 1, 15, 12, 30, tzinfo=UTC))
        results = await clock.tick()
        assert [r.acted for r in results] == [False]
        refreshed = (await env.service.get(created["id"])).item
        assert refreshed["last_result"] == NO_ACTIVE_RUN_REASON
        # The next run moved to the future: another tick at the same instant
        # has nothing due (no retry loop).
        assert await clock.tick() == []
        await env.dispose()

    async def test_turn_schedule_with_scope_off_records_scope_reason(self, tmp_path):
        """A ``turn`` schedule with the scope gate closed stores the reason."""
        env = await _make_env(tmp_path)
        run_id = (await env.hunt.create_run()).item["id"]
        closed = ScopeConfig({"enabled": False, "in_scope": ["*"]})
        created = (
            await env.service.create(
                kind="interval", spec={"minutes": 30}, tz="UTC", action="turn"
            )
        ).item
        clock = ScheduleClock(
            service=env.service,
            executor=executor_from_actions(
                {
                    "turn": lambda due: enqueue_scheduled_turn(
                        env.engine, PwnAgentConfig(), scope=closed
                    )
                }
            ),
            task_store=env.task_store,
        )
        env.clock.set(datetime(2026, 1, 15, 12, 30, tzinfo=UTC))
        results = await clock.tick()
        assert [r.acted for r in results] == [False]
        refreshed = (await env.service.get(created["id"])).item
        assert refreshed["last_result"] == SCOPE_OFF_REASON
        assert (await env.pwn.list_turns(run_id)).item["turns"] == []
        await env.dispose()

    async def test_eight_missed_firings_collapse_into_one(self, tmp_path):
        """Spec: app off, eight hourly misses -> one run, next_run_at future."""
        env = await _make_env(tmp_path)
        created = (
            await env.service.create(
                kind="interval", spec={"minutes": 60}, tz="UTC", action="kick"
            )
        ).item
        # next_run_at starts at 13:00; jump eight hours ahead (21:00).
        env.clock.set(datetime(2026, 1, 15, 21, 0, tzinfo=UTC))
        clock = ScheduleClock(
            service=env.service,
            executor=executor_from_actions(
                {
                    "kick": lambda due: kick_scheduled_run(
                        env.hunt, engine=env.engine, scope=OPEN_SCOPE
                    ),
                }
            ),
            task_store=env.task_store,
        )
        results = await clock.tick()
        assert [r.acted for r in results] == [True]
        # Only one run was created despite eight missed instants.
        assert len((await env.hunt.list_runs(limit=20)).item["runs"]) == 1
        refreshed = (await env.service.get(created["id"])).item
        assert datetime.fromisoformat(refreshed["next_run_at"]) > env.clock.now()
        await env.dispose()

    async def test_two_clocks_racing_fire_once(self, tmp_path):
        env = await _make_env(tmp_path)
        await env.service.create(kind="interval", spec={"minutes": 30}, tz="UTC", action="kick")
        env.clock.set(datetime(2026, 1, 15, 12, 30, tzinfo=UTC))
        executor = executor_from_actions(
            {"kick": lambda due: kick_scheduled_run(env.hunt, engine=env.engine, scope=OPEN_SCOPE)}
        )
        clock_a = ScheduleClock(service=env.service, executor=executor, task_store=env.task_store)
        clock_b = ScheduleClock(service=env.service, executor=executor, task_store=env.task_store)
        results = await asyncio.gather(clock_a.tick(), clock_b.tick())
        fired = sum(1 for batch in results for r in batch if r.acted)
        assert fired == 1
        assert len((await env.hunt.list_runs(limit=20)).item["runs"]) == 1
        await env.dispose()

    async def test_disabled_schedule_never_fires(self, tmp_path):
        env = await _make_env(tmp_path)
        created = (
            await env.service.create(
                kind="interval", spec={"minutes": 30}, tz="UTC", action="turn"
            )
        ).item
        await env.service.patch(created["id"], enabled=False)
        clock = ScheduleClock(
            service=env.service,
            executor=executor_from_actions(
                {
                    "turn": lambda due: enqueue_scheduled_turn(
                        env.engine, PwnAgentConfig(), scope=OPEN_SCOPE
                    )
                }
            ),
            task_store=env.task_store,
        )
        env.clock.set(datetime(2026, 1, 15, 12, 30, tzinfo=UTC))
        assert await clock.tick() == []
        await env.dispose()


class TestSessionIsolation:
    async def test_clock_of_session_a_does_not_fire_session_b(self, tmp_path):
        """Spec: a schedule due in session A with session B active does nothing.

        The clock reads only the ``hunt.db`` it was built over (session A).
        With session B active, a fresh clock reads session B and session A's
        due schedule is never claimed or executed.
        """
        env_a = await _make_env(tmp_path, "session-a")
        env_b = await _make_env(tmp_path, "session-b")
        await env_a.service.create(
            kind="interval", spec={"minutes": 30}, tz="UTC", action="turn"
        )
        # Session B's clock, at the due instant of A's schedule.
        clock_b = ScheduleClock(
            service=env_b.service,
            executor=executor_from_actions(
                {
                    "turn": lambda due: enqueue_scheduled_turn(
                        env_b.engine, PwnAgentConfig(), scope=OPEN_SCOPE
                    )
                }
            ),
            task_store=env_b.task_store,
        )
        env_b.clock.set(datetime(2026, 1, 15, 12, 30, tzinfo=UTC))
        assert await clock_b.tick() == []
        # Session A's schedule is untouched (still due).
        due_a = await env_a.service.due_now(datetime(2026, 1, 15, 12, 30, tzinfo=UTC))
        assert len(due_a) == 1
        await env_a.dispose()
        await env_b.dispose()
