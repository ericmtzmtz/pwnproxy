"""Contract tests for :mod:`pwnproxy.services.pwnagent.run_usage`.

``read_run_usage`` measures what a run consumed: known cost, unpriced calls,
model calls sent and working time. Everything runs against a real temporary
SQLite file under ``tmp_path``.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from pwnproxy.services.hunt.service import HuntService
from pwnproxy.services.hunt.storage import HuntStorage
from pwnproxy.services.pwnagent.run_usage import RunUsage, read_run_usage
from pwnproxy.services.pwnagent.service import PwnAgentService
from pwnproxy.services.pwnagent.storage import HuntTurnORM, PwnAgentStorage


class _Meter:
    """Stand-in for a running turn's ``MeteredLLM`` (the three figures)."""

    def __init__(self, *, cost, unknown, calls):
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


_BASE = datetime(2026, 12, 31, 12, 0, 0, tzinfo=UTC)


def _at(seconds: int) -> str:
    return (_BASE + timedelta(seconds=seconds)).isoformat()


async def _engine(tmp_path, *, with_hunt: bool = False):
    engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'hunt.db').as_posix()}")
    if with_hunt:
        await HuntStorage(engine).create_table()
    await PwnAgentStorage(engine).create_table()
    return engine


async def _add_turn(
    engine,
    *,
    run_id: str,
    state: str,
    started_at: str | None,
    ended_at: str | None,
    cost: float | None = None,
    cost_unknown_calls: int = 0,
    llm_calls: int = 0,
) -> None:
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with factory() as session:
        session.add(
            HuntTurnORM(
                run_id=run_id,
                state=state,
                trigger="kickoff",
                created_at=started_at or "",
                started_at=started_at,
                ended_at=ended_at,
                cost=cost,
                cost_unknown_calls=cost_unknown_calls,
                llm_calls=llm_calls,
            )
        )
        await session.commit()


class TestReadRunUsage:
    @pytest.mark.asyncio
    async def test_sums_several_finished_turns(self, tmp_path):
        engine = await _engine(tmp_path)
        try:
            await _add_turn(
                engine,
                run_id="run-1",
                state="done",
                started_at=_at(0),
                ended_at=_at(10),
                cost=0.25,
                cost_unknown_calls=1,
                llm_calls=3,
            )
            await _add_turn(
                engine,
                run_id="run-1",
                state="failed",
                started_at=_at(100),
                ended_at=_at(105),
                cost=0.125,
                cost_unknown_calls=2,
                llm_calls=4,
            )
            await _add_turn(
                engine,
                run_id="run-1",
                state="cancelled",
                started_at=_at(200),
                ended_at=_at(200),
                cost=None,
                cost_unknown_calls=1,
                llm_calls=1,
            )
            usage = await read_run_usage(engine, "run-1", now=datetime(2026, 12, 31, 13, 0, tzinfo=UTC))
            assert usage == RunUsage(
                cost_usd=0.375,
                cost_unknown_calls=4,
                llm_calls=8,
                duration_s=15,
            )
            assert usage.as_dict() == {
                "cost_usd": 0.375,
                "cost_unknown_calls": 4,
                "llm_calls": 8,
                "duration_s": 15,
            }
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_no_turns_reads_as_zeros(self, tmp_path):
        engine = await _engine(tmp_path)
        try:
            usage = await read_run_usage(engine, "run-empty")
            assert usage.as_dict() == {
                "cost_usd": 0.0,
                "cost_unknown_calls": 0,
                "llm_calls": 0,
                "duration_s": 0,
            }
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_running_turn_comes_from_the_live_meter_only(self, tmp_path):
        """The running row's own figures are NOT read from SQL -- they are
        still zero until its ``finish_turn`` lands them; the live meter is
        added once, so nothing is counted twice."""
        engine = await _engine(tmp_path)
        try:
            await _add_turn(
                engine,
                run_id="run-1",
                state="done",
                started_at=_at(0),
                ended_at=_at(10),
                cost=0.25,
                cost_unknown_calls=1,
                llm_calls=3,
            )
            await _add_turn(
                engine,
                run_id="run-1",
                state="running",
                started_at=_at(20),
                ended_at=None,
                cost=99.0,  # a stale/garbage figure the SQL side must ignore
                cost_unknown_calls=50,
                llm_calls=50,
            )
            usage = await read_run_usage(
                engine,
                "run-1",
                metered=_Meter(cost=0.5, unknown=2, calls=6),
                now=datetime(2026, 12, 31, 12, 0, 25, tzinfo=UTC),
            )
            assert usage == RunUsage(
                cost_usd=0.75,
                cost_unknown_calls=3,
                llm_calls=9,
                duration_s=15,
            )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_time_between_turns_is_not_counted(self, tmp_path):
        engine = await _engine(tmp_path)
        try:
            await _add_turn(
                engine,
                run_id="run-1",
                state="done",
                started_at=_at(0),
                ended_at=_at(10),
                cost=0.0,
                llm_calls=1,
            )
            # A 1000-second gap (paused / waiting for a person) before the next turn.
            await _add_turn(
                engine,
                run_id="run-1",
                state="done",
                started_at=_at(1010),
                ended_at=_at(1015),
                cost=0.0,
                llm_calls=1,
            )
            usage = await read_run_usage(engine, "run-1")
            assert usage.duration_s == 15
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_another_runs_turns_are_ignored(self, tmp_path):
        engine = await _engine(tmp_path)
        try:
            await _add_turn(
                engine,
                run_id="run-1",
                state="done",
                started_at=_at(0),
                ended_at=_at(10),
                cost=0.25,
                cost_unknown_calls=1,
                llm_calls=2,
            )
            await _add_turn(
                engine,
                run_id="run-2",
                state="done",
                started_at=_at(0),
                ended_at=_at(500),
                cost=9.0,
                cost_unknown_calls=7,
                llm_calls=42,
            )
            usage = await read_run_usage(engine, "run-1")
            assert usage == RunUsage(
                cost_usd=0.25,
                cost_unknown_calls=1,
                llm_calls=2,
                duration_s=10,
            )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_broken_dates_and_negative_spans_count_zero(self, tmp_path):
        engine = await _engine(tmp_path)
        try:
            # Missing started_at: no span.
            await _add_turn(
                engine,
                run_id="run-1",
                state="done",
                started_at=None,
                ended_at=_at(10),
                llm_calls=1,
            )
            # Unreadable dates: no span.
            await _add_turn(
                engine,
                run_id="run-1",
                state="done",
                started_at="not-a-date",
                ended_at="also-not-a-date",
                llm_calls=1,
            )
            # A span that goes backwards (clock skew): 0, never negative.
            await _add_turn(
                engine,
                run_id="run-1",
                state="done",
                started_at=_at(50),
                ended_at=_at(10),
                llm_calls=1,
            )
            # One good span, so the sum is not trivially 0.
            await _add_turn(
                engine,
                run_id="run-1",
                state="done",
                started_at=_at(100),
                ended_at=_at(107),
                llm_calls=1,
            )
            usage = await read_run_usage(engine, "run-1")
            assert usage == RunUsage(
                cost_usd=0.0,
                cost_unknown_calls=0,
                llm_calls=4,
                duration_s=7,
            )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_running_turn_counts_up_to_now_when_no_meter_is_given(self, tmp_path):
        engine = await _engine(tmp_path)
        try:
            await _add_turn(
                engine,
                run_id="run-1",
                state="running",
                started_at=_at(0),
                ended_at=None,
                llm_calls=0,
            )
            usage = await read_run_usage(
                engine, "run-1", now=datetime(2026, 12, 31, 12, 0, 42, tzinfo=UTC)
            )
            assert usage.duration_s == 42
        finally:
            await engine.dispose()


class TestCheckpointRecovery:
    """A turn killed mid-flight: its checkpointed figures survive, and the
    working time stops at ``last_seen_at`` instead of at the next boot."""

    @pytest.mark.asyncio
    async def test_checkpoint_then_recovery_keeps_figures_and_stops_time_at_last_seen_at(
        self, tmp_path
    ):
        engine = await _engine(tmp_path, with_hunt=True)
        try:
            service = PwnAgentService(engine)
            run_id = (await HuntService(engine).create_run()).item["id"]
            await service.enqueue_turn(run_id, trigger="kickoff")
            turn_id = (await service.claim_turn()).item["id"]
            # Checkpoint at a known instant, then the server dies.
            checkpoint_at = "2026-12-31T12:00:40+00:00"
            factory = async_sessionmaker(engine, expire_on_commit=False)
            async with factory() as session:
                row = await session.get(HuntTurnORM, turn_id)
                assert row is not None
                row.started_at = _at(0)
                row.last_seen_at = checkpoint_at
                row.cost = 0.75
                row.cost_unknown_calls = 2
                row.llm_calls = 7
                await session.commit()

            await service.recover_interrupted()

            # A day later the clock would have counted ~86400 seconds of
            # downtime; the turn must count only up to its last checkpoint.
            usage = await read_run_usage(
                engine, run_id, now=datetime(2027, 1, 1, 12, 0, 40, tzinfo=UTC)
            )
            assert usage == RunUsage(
                cost_usd=0.75,
                cost_unknown_calls=2,
                llm_calls=7,
                duration_s=40,
            )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_recovery_without_a_checkpoint_counts_zero_seconds(self, tmp_path):
        engine = await _engine(tmp_path, with_hunt=True)
        try:
            service = PwnAgentService(engine)
            run_id = (await HuntService(engine).create_run()).item["id"]
            await service.enqueue_turn(run_id, trigger="kickoff")
            turn_id = (await service.claim_turn()).item["id"]
            factory = async_sessionmaker(engine, expire_on_commit=False)
            async with factory() as session:
                row = await session.get(HuntTurnORM, turn_id)
                assert row is not None
                row.started_at = _at(0)
                await session.commit()

            await service.recover_interrupted()

            usage = await read_run_usage(
                engine, run_id, now=datetime(2027, 1, 1, 12, 0, 40, tzinfo=UTC)
            )
            assert usage == RunUsage(
                cost_usd=0.0,
                cost_unknown_calls=0,
                llm_calls=0,
                duration_s=0,
            )
        finally:
            await engine.dispose()
