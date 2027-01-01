"""Contract tests for :mod:`pwnproxy.services.pwnagent.limit_guard` and its
use by the autonomy object and the resume gate.

Pure cases cover the comparison: which key trips first, the exact boundary
(``used == limit`` is reached, just below is not), and that ``None`` limits
never trip. The integration cases run against a real temporary SQLite file
under ``tmp_path``; the REST case uses the shared ``test_pwnagent_autonomy``
fixture (kept in that file rather than duplicated here).
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from pwnproxy.services.hunt.contracts import HuntRunOrigin
from pwnproxy.services.hunt.service import HuntService
from pwnproxy.services.hunt.storage import HuntStorage
from pwnproxy.services.pwnagent import autonomy as autonomy_module
from pwnproxy.services.pwnagent.limit_guard import (
    ENFORCED_KEYS,
    PAUSE_BY_LIMIT,
    LimitReached,
    reached_limit,
)
from pwnproxy.services.pwnagent.run_usage import RunUsage, read_run_usage
from pwnproxy.services.pwnagent.storage import HuntTurnORM, PwnAgentStorage
from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.shared.hooks import HookBus
from pwnproxy.transport.rest.app import app

_BASE = datetime(2026, 12, 31, 12, 0, 0, tzinfo=UTC)


def _at(seconds: int) -> str:
    return (_BASE + timedelta(seconds=seconds)).isoformat()


def _usage(*, cost=0.0, unknown=0, calls=0, duration=0) -> RunUsage:
    return RunUsage(
        cost_usd=cost,
        cost_unknown_calls=unknown,
        llm_calls=calls,
        duration_s=duration,
    )


class TestReachedLimit:
    def test_checks_cost_duration_and_calls_in_that_order(self):
        usage = _usage(cost=5.0, calls=1000, duration=14400)
        hit = reached_limit(usage, {"cost_usd": 5, "duration_s": 14400, "llm_calls": 1000})
        assert hit == LimitReached(key="cost_usd", used=5.0, limit=5.0)
        assert (hit.text, hit.label_detail, hit.resume_blocked_reason) == (
            "Cost limit reached",
            "cost limit reached ($5.00 of $5.00)",
            "Raise the cost limit to continue",
        )
        assert ENFORCED_KEYS == ("cost_usd", "duration_s", "llm_calls")

    def test_duration_label_is_hours_and_minutes(self):
        usage = _usage(duration=14430)
        hit = reached_limit(usage, {"cost_usd": 100.0, "duration_s": 14400, "llm_calls": 10})
        assert (
            hit.key,
            hit.text,
            hit.label_detail,
            hit.resume_blocked_reason,
        ) == (
            "duration_s",
            "Duration limit reached",
            "duration limit reached (4h 0m of 4h 0m)",
            "Raise the duration limit to continue",
        )

    def test_calls_label_is_plain_numbers(self):
        usage = _usage(calls=1000)
        hit = reached_limit(usage, {"llm_calls": 1000})
        assert (
            hit.key,
            hit.text,
            hit.label_detail,
            hit.resume_blocked_reason,
        ) == (
            "llm_calls",
            "Model call limit reached",
            "model call limit reached (1000 of 1000)",
            "Raise the model call limit to continue",
        )

    def test_exact_boundary_per_key(self):
        just_below = {
            "cost_usd": _usage(cost=4.99),
            "duration_s": _usage(duration=14399),
            "llm_calls": _usage(calls=999),
        }
        exactly = {
            "cost_usd": (_usage(cost=5.0), {"cost_usd": 5}),
            "duration_s": (_usage(duration=14400), {"duration_s": 14400}),
            "llm_calls": (_usage(calls=1000), {"llm_calls": 1000}),
        }
        assert (
            reached_limit(just_below["cost_usd"], {"cost_usd": 5}),
            reached_limit(just_below["duration_s"], {"duration_s": 14400}),
            reached_limit(just_below["llm_calls"], {"llm_calls": 1000}),
        ) == (None, None, None)
        assert (
            reached_limit(*exactly["cost_usd"]).key,
            reached_limit(*exactly["duration_s"]).key,
            reached_limit(*exactly["llm_calls"]).key,
        ) == ("cost_usd", "duration_s", "llm_calls")

    def test_null_or_missing_limits_never_trip(self):
        usage = _usage(cost=999.0, calls=99999, duration=999999)
        assert (
            reached_limit(usage, None),
            reached_limit(usage, {}),
            reached_limit(usage, {"cost_usd": None, "duration_s": None, "llm_calls": None}),
        ) == (None, None, None)
        # A partially known map judges only the keys that have a value.
        assert reached_limit(usage, {"cost_usd": None, "idle_turns": 5}) is None
        assert reached_limit(usage, {"cost_usd": None, "llm_calls": 10}).key == "llm_calls"


class _Meter:
    """Stand-in for a running turn's ``MeteredLLM`` (the three figures)."""

    def __init__(self, *, cost=0.5, unknown=2, calls=6):
        self._cost = cost
        self._unknown = unknown
        self._calls = calls

    @property
    def known_cost_usd(self):
        return self._cost

    @property
    def unknown_calls(self):
        return self._unknown

    @property
    def calls(self):
        return self._calls


async def _engine(tmp_path):
    engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'hunt.db').as_posix()}")
    await HuntStorage(engine).create_table()
    await PwnAgentStorage(engine).create_table()
    return engine


async def _add_turn(
    engine,
    *,
    run_id: str,
    state: str,
    started_at: str,
    ended_at: str | None,
    cost: float | None = None,
    unknown: int = 0,
    calls: int = 0,
) -> None:
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with factory() as session:
        session.add(
            HuntTurnORM(
                run_id=run_id,
                state=state,
                trigger="kickoff",
                created_at=started_at,
                started_at=started_at,
                ended_at=ended_at,
                cost=cost,
                cost_unknown_calls=unknown,
                llm_calls=calls,
            )
        )
        await session.commit()


async def _create_run(engine, *, limits: dict | None) -> str:
    run_id = (
        await HuntService(engine).create_run(origin=HuntRunOrigin.PWNAGENT, run_limits=limits)
    ).item["id"]
    return str(run_id)


class TestAutonomyAndResumeWithLimits:
    @pytest.mark.asyncio
    async def test_running_checkpoint_is_published_and_not_double_counted(self, tmp_path):
        """With no live meter, the checkpointed figures of the running row are
        published once; with a meter, the row's figures are ignored."""
        engine = await _engine(tmp_path)
        try:
            await _add_turn(
                engine,
                run_id="run-1",
                state="done",
                started_at=_at(0),
                ended_at=_at(10),
                cost=0.25,
                unknown=1,
                calls=3,
            )
            await _add_turn(
                engine,
                run_id="run-1",
                state="running",
                started_at=_at(20),
                ended_at=None,
                cost=0.75,
                unknown=2,
                calls=7,
            )
            now = datetime(2026, 12, 31, 12, 0, 40, tzinfo=UTC)
            cold = await read_run_usage(engine, "run-1", now=now)
            assert cold == RunUsage(
                cost_usd=1.0, cost_unknown_calls=3, llm_calls=10, duration_s=30
            )
            live = await read_run_usage(engine, "run-1", metered=_Meter(), now=now)
            assert live == RunUsage(
                cost_usd=0.75, cost_unknown_calls=3, llm_calls=9, duration_s=30
            )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_limit_pause_publishes_label_and_blocks_resume(self, tmp_path):
        """A run paused by the cost limit with that limit still reached:
        ``state_label`` names the limit, ``can_resume`` is False and the
        reason says what to raise; resume is refused before changing anything."""
        engine = await _engine(tmp_path)
        try:
            run_id = await _create_run(engine, limits={"cost_usd": 5, "llm_calls": 1000})
            await _add_turn(
                engine,
                run_id=run_id,
                state="done",
                started_at=_at(0),
                ended_at=_at(10),
                cost=5.02,
                unknown=1,
                calls=4,
            )
            await HuntService(engine).pause_run(
                run_id, pause_by=PAUSE_BY_LIMIT, pause_reason="cost_usd"
            )
            autonomy = await autonomy_module.autonomy_for_run(
                engine, (await HuntService(engine).get_run(run_id)).item
            )
            assert (
                autonomy["state"],
                autonomy["state_label"],
                autonomy["can_resume"],
                autonomy["resume_blocked_reason"],
                autonomy["pause"],
                autonomy["usage"],
            ) == (
                "paused",
                "Paused: cost limit reached ($5.02 of $5.00)",
                False,
                "Raise the cost limit to continue",
                {
                    "by": "limit",
                    "reason": "cost_usd",
                    "text": "Cost limit reached",
                    "since": autonomy["pause"]["since"],
                },
                {
                    "cost_usd": 5.02,
                    "cost_unknown_calls": 1,
                    "llm_calls": 4,
                    "duration_s": 10,
                    "idle_turns": None,
                    "requests": None,
                },
            )
            with pytest.raises(autonomy_module.PauseRefused) as raised:
                await autonomy_module.resume_run(engine, run_id)
            assert (raised.value.code, raised.value.text) == (
                "limit_reached",
                "Raise the cost limit to continue",
            )
            # Nothing changed: the run is still paused.
            assert (await HuntService(engine).get_run(run_id)).item["status"] == "paused"
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_resume_allowed_below_the_limit_and_older_run_without_limits(self, tmp_path):
        """Usage below the limit resumes; a run whose ``run_limits`` is NULL
        (created before the column) never trips and resumes even with a big
        usage."""
        engine = await _engine(tmp_path)
        try:
            bounded = await _create_run(engine, limits={"cost_usd": 5})
            await _add_turn(
                engine,
                run_id=bounded,
                state="done",
                started_at=_at(0),
                ended_at=_at(10),
                cost=4.99,
                calls=2,
            )
            await HuntService(engine).pause_run(
                bounded, pause_by="person", pause_reason="requested"
            )
            resumed = await autonomy_module.resume_run(engine, bounded)
            assert (
                resumed["run"]["status"],
                resumed["run"]["autonomy"]["state"],
                resumed["run"]["autonomy"]["can_resume"],
                resumed["run"]["autonomy"]["usage"]["cost_usd"],
            ) == ("running", "running", False, 4.99)

            # Close the first run: only one pwnagent run may be active at a time.
            await HuntService(engine).close_run(bounded, status="completed")
            older = await _create_run(engine, limits=None)
            await _add_turn(
                engine,
                run_id=older,
                state="done",
                started_at=_at(0),
                ended_at=_at(10),
                cost=99.0,
                calls=999,
            )
            await HuntService(engine).pause_run(
                older, pause_by="person", pause_reason="requested"
            )
            settled = await autonomy_module.autonomy_for_run(
                engine, (await HuntService(engine).get_run(older)).item
            )
            assert (
                settled["state"],
                settled["state_label"],
                settled["can_resume"],
                settled["resume_blocked_reason"],
                settled["limits"],
                settled["usage"],
            ) == (
                "paused",
                "Paused: Paused by a person",
                True,
                None,
                None,
                {
                    "cost_usd": 99.0,
                    "cost_unknown_calls": 0,
                    "llm_calls": 999,
                    "duration_s": 10,
                    "idle_turns": None,
                    "requests": None,
                },
            )
            back = await autonomy_module.resume_run(engine, older)
            assert back["run"]["status"] == "running"
        finally:
            await engine.dispose()

    def test_resume_returns_409_limit_reached_through_rest(self, pwnagent_app):
        """A paused run that still reaches its limit answers 409
        ``limit_reached`` and changes nothing."""
        client = pwnagent_app.client
        run_id = client.post("/api/v1/pwnagent/kick", json={"limits": {"cost_usd": 0.5}}).json()[
            "run"
        ]["id"]
        asyncio.run(
            _add_turn(
                pwnagent_app.engine,
                run_id=run_id,
                state="done",
                started_at=_at(0),
                ended_at=_at(10),
                cost=0.5,
            )
        )
        # The run is paused by a person: the limit still blocks the resume.
        assert client.post(f"/api/v1/pwnagent/runs/{run_id}/pause").status_code == 200
        response = client.post(f"/api/v1/pwnagent/runs/{run_id}/resume")
        assert (response.status_code, response.json()) == (
            409,
            {"detail": {"code": "limit_reached", "text": "Raise the cost limit to continue"}},
        )
        state = client.get(
            "/api/v1/pwnagent/state", params={"run_id": run_id}
        ).json()["run"]
        assert (
            state["status"],
            state["autonomy"]["can_resume"],
            state["autonomy"]["resume_blocked_reason"],
        ) == ("paused", False, "Raise the cost limit to continue")


@pytest.fixture
def pwnagent_app(api_client, tmp_path):
    """The real API app over a fresh ``hunt.db`` (same shape as the
    ``test_pwnagent_autonomy`` fixture; kept local so this file stands alone)."""
    previous_agents_storage = getattr(app.state, "agents_storage", None)
    if hasattr(app.state, "agents_storage"):
        delattr(app.state, "agents_storage")
    engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'hunt.db').as_posix()}")

    async def _init() -> None:
        await HuntStorage(engine).create_table()
        await PwnAgentStorage(engine).create_table()

    asyncio.run(_init())
    sm = MagicMock()
    sm.has_active_session = True
    sm.active_name = "demo"
    sm.get_hunt_engine.return_value = engine
    sm.scope = ScopeConfig({"enabled": True, "in_scope": ["*"]})
    app.state.session_manager = sm
    app.state.hook_bus = HookBus()
    try:
        with api_client(app) as client:
            yield SimpleNamespace(client=client, sm=sm, engine=engine, tmp_path=tmp_path)
    finally:
        route_storage = getattr(app.state, "agents_storage", None)
        if route_storage is not None and route_storage is not previous_agents_storage:
            route_engine = getattr(route_storage, "engine", None)
            if route_engine is not None:
                asyncio.run(route_engine.dispose())
        if previous_agents_storage is None:
            if hasattr(app.state, "agents_storage"):
                delattr(app.state, "agents_storage")
        else:
            app.state.agents_storage = previous_agents_storage
        asyncio.run(engine.dispose())
        for attribute in ("session_manager", "hook_bus", "hunt_engine"):
            if hasattr(app.state, attribute):
                delattr(app.state, attribute)
