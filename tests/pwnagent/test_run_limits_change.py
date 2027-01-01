"""Contract tests for :mod:`pwnproxy.services.pwnagent.run_limits_change`.

``change_run_limits`` updates SOME limits of an existing PwnAgent run, merging
into its saved copy; the mode is never touched. Everything runs against a real
temporary SQLite file under ``tmp_path``.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from pwnproxy.services.hunt.contracts import HuntRunOrigin
from pwnproxy.services.hunt.service import HuntRunNotFound, HuntService
from pwnproxy.services.hunt.storage import HuntRunORM, HuntStorage
from pwnproxy.services.pwnagent.run_limits import LimitViolation
from pwnproxy.services.pwnagent.run_limits_change import (
    RunLimitsRefused,
    _apply_run_limits,
    change_run_limits,
    restore_run_limits,
)
from pwnproxy.services.pwnagent.storage import HuntTurnORM, PwnAgentStorage

_BASE = datetime(2026, 12, 31, 12, 0, 0, tzinfo=UTC)

_DEFAULTS = {
    "cost_usd": 5,
    "duration_s": 14400,
    "llm_calls": 1000,
    "requests_per_host": 1000,
    "idle_turns": 5,
}


def _at(seconds: int) -> str:
    return (_BASE + timedelta(seconds=seconds)).isoformat()


async def _engine(tmp_path):
    engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'hunt.db').as_posix()}")
    await HuntStorage(engine).create_table()
    await PwnAgentStorage(engine).create_table()
    return engine


async def _make_run(
    engine,
    *,
    origin=HuntRunOrigin.PWNAGENT,
    run_mode="ask_me",
    run_limits=None,
):
    hunt = HuntService(engine)
    change = await hunt.create_run(origin=origin, run_mode=run_mode, run_limits=run_limits)
    return change.item["id"]


async def _set_status(engine, run_id: str, status: str) -> None:
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with factory() as session:
        row = await session.get(HuntRunORM, run_id)
        assert row is not None
        row.status = status
        await session.commit()


async def _stored_limits(engine, run_id: str) -> dict:
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with factory() as session:
        row = await session.get(HuntRunORM, run_id)
        assert row is not None
        import json

        return json.loads(row.run_limits) if row.run_limits else None


async def _add_turn(
    engine,
    *,
    run_id: str,
    state: str,
    started_at: str | None,
    ended_at: str | None,
    cost: float | None = None,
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
                llm_calls=llm_calls,
            )
        )
        await session.commit()


class TestChangeRunLimits:
    @pytest.mark.asyncio
    async def test_merge_keeps_the_other_keys_and_mode(self, tmp_path):
        engine = await _engine(tmp_path)
        try:
            run_id = await _make_run(engine, run_mode="yolo", run_limits=dict(_DEFAULTS))
            result = await change_run_limits(engine, run_id, {"cost_usd": 9})
            expected = dict(_DEFAULTS)
            expected["cost_usd"] = 9
            assert result == expected
            # The mode is a separate column and is never touched.
            factory = async_sessionmaker(engine, expire_on_commit=False)
            async with factory() as session:
                row = await session.get(HuntRunORM, run_id)
                assert row.run_mode == "yolo"
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_equal_to_usage_refused_and_greater_accepted(self, tmp_path):
        engine = await _engine(tmp_path)
        try:
            run_id = await _make_run(engine, run_limits=dict(_DEFAULTS))
            # llm_calls usage is 10 (the catalogue minimum, a valid value in
            # range), so the equal case passes validate_value and is caught by
            # the usage judgement.
            await _add_turn(
                engine, run_id=run_id, state="done",
                started_at=_at(0), ended_at=_at(10), cost=0.375, llm_calls=10,
            )
            # Equal to the measured usage is refused.
            with pytest.raises(LimitViolation) as exc:
                await change_run_limits(engine, run_id, {"llm_calls": 10})
            assert exc.value.field == "limits.llm_calls"
            assert exc.value.message == (
                "llm_calls must be greater than what the run already used (10)"
            )
            # A value strictly greater is accepted; the untouched key keeps its value.
            result = await change_run_limits(
                engine, run_id, {"llm_calls": 11, "cost_usd": 1.5}
            )
            assert result["llm_calls"] == 11
            assert result["cost_usd"] == 1.5
            assert result["duration_s"] == _DEFAULTS["duration_s"]
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_duration_judged_with_a_fixed_now(self, tmp_path):
        engine = await _engine(tmp_path)
        try:
            run_id = await _make_run(engine, run_limits=dict(_DEFAULTS))
            # A still-running turn counts its working seconds up to the fixed
            # ``now``: 600 seconds of span -> duration_s usage 600 (the
            # catalogue minimum, so the equal case passes validate_value).
            await _add_turn(engine, run_id=run_id, state="running", started_at=_at(0), ended_at=None)
            now = _BASE + timedelta(seconds=600)
            # Equal to the measured working seconds (600) is refused.
            with pytest.raises(LimitViolation) as equal:
                await change_run_limits(engine, run_id, {"duration_s": 600}, now=now)
            assert equal.value.field == "limits.duration_s"
            assert equal.value.message == (
                "duration_s must be greater than what the run already used (600)"
            )
            result = await change_run_limits(engine, run_id, {"duration_s": 601}, now=now)
            assert result["duration_s"] == 601
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_all_or_nothing_with_one_valid_and_one_invalid_key(self, tmp_path):
        engine = await _engine(tmp_path)
        try:
            run_id = await _make_run(engine, run_limits=dict(_DEFAULTS))
            # ``llm_calls: 0`` is below its minimum (10): the whole change is
            # refused and NOTHING is written.
            with pytest.raises(LimitViolation) as exc:
                await change_run_limits(engine, run_id, {"cost_usd": 9, "llm_calls": 0})
            assert exc.value.field == "limits.llm_calls"
            assert await _stored_limits(engine, run_id) == _DEFAULTS
        finally:
            await engine.dispose()

    @pytest.mark.parametrize(
        ("limits", "field"),
        [
            ({}, "limits"),
            ([], "limits"),
            ({"nope": 5}, "limits.nope"),
            ({"cost_usd": None}, "limits.cost_usd"),
            ({"cost_usd": True}, "limits.cost_usd"),
            ({"cost_usd": float("inf")}, "limits.cost_usd"),
            ({"cost_usd": 0.1}, "limits.cost_usd"),  # below minimum
            ({"cost_usd": 501}, "limits.cost_usd"),  # above maximum
            ({"duration_s": 1.5}, "limits.duration_s"),  # wrong kind
        ],
    )
    @pytest.mark.asyncio
    async def test_invalid_inputs_raise_LimitViolation_with_the_exact_field(
        self, tmp_path, limits, field
    ):
        engine = await _engine(tmp_path)
        try:
            run_id = await _make_run(engine, run_limits=dict(_DEFAULTS))
            with pytest.raises(LimitViolation) as exc:
                await change_run_limits(engine, run_id, limits)
            assert exc.value.field == field
            assert await _stored_limits(engine, run_id) == _DEFAULTS
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_refusal_codes_and_unknown_run(self, tmp_path):
        engine = await _engine(tmp_path)
        try:
            # External run.
            external_id = await _make_run(engine, origin=HuntRunOrigin.EXTERNAL)
            with pytest.raises(RunLimitsRefused) as ext:
                await change_run_limits(engine, external_id, {"cost_usd": 5})
            assert ext.value.detail() == {"code": "external_run", "text": "Only PwnAgent runs can change limits"}

            # Closed pwnagent run.
            closed_id = await _make_run(engine, run_limits=dict(_DEFAULTS))
            await _set_status(engine, closed_id, "completed")
            with pytest.raises(RunLimitsRefused) as closed:
                await change_run_limits(engine, closed_id, {"cost_usd": 5})
            assert closed.value.detail() == {"code": "run_closed", "text": "The run is closed"}

            # No saved limits (run created before limits existed).
            no_limits_id = await _make_run(engine, run_limits=None)
            with pytest.raises(RunLimitsRefused) as none:
                await change_run_limits(engine, no_limits_id, {"cost_usd": 5})
            assert none.value.detail() == {
                "code": "no_limits",
                "text": "The run has no saved limits to change",
            }

            # Unknown run.
            with pytest.raises(HuntRunNotFound):
                await change_run_limits(engine, "nope", {"cost_usd": 5})
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_two_engines_changing_different_keys_both_survive(self, tmp_path):
        engine_a = await _engine(tmp_path)
        try:
            run_id = await _make_run(engine_a, run_limits=dict(_DEFAULTS))
            engine_b = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'hunt.db').as_posix()}")
            try:
                results = await asyncio.gather(
                    change_run_limits(engine_a, run_id, {"cost_usd": 1}),
                    change_run_limits(engine_b, run_id, {"llm_calls": 42}),
                )
                limits_a, limits_b = results
                # Each answer carries at least its own change merged on top of
                # the stored limits it read.
                assert limits_a["cost_usd"] == 1
                assert limits_b["llm_calls"] == 42
                # The transaction serializes the two writers (BEGIN IMMEDIATE):
                # the second re-reads the first's commit, so BOTH changes land
                # in the stored limits.
                stored = await _stored_limits(engine_a, run_id)
                expected = dict(_DEFAULTS)
                expected["cost_usd"] = 1
                expected["llm_calls"] = 42
                assert stored == expected
            finally:
                await engine_b.dispose()
        finally:
            await engine_a.dispose()

    @pytest.mark.asyncio
    async def test_unsent_limit_already_exceeded_does_not_block_another(self, tmp_path):
        engine = await _engine(tmp_path)
        try:
            # The run already used cost_usd 9, more than the stored cost_usd 5.
            run_id = await _make_run(engine, run_limits=dict(_DEFAULTS))
            await _add_turn(
                engine, run_id=run_id, state="done",
                started_at=_at(0), ended_at=_at(1), cost=9.0, llm_calls=1,
            )
            # cost_usd is not sent, so its stored value (5 < usage 9) does not
            # block changing llm_calls.
            result = await change_run_limits(engine, run_id, {"llm_calls": 50})
            assert result["llm_calls"] == 50
            assert result["cost_usd"] == _DEFAULTS["cost_usd"]
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_restore_keeps_a_concurrent_change_to_the_same_key(self, tmp_path):
        """``restore_run_limits`` puts back exactly what the change wrote and
        never a key another writer changed in the meantime."""
        engine = await _engine(tmp_path)
        try:
            run_id = await _make_run(engine, run_limits=dict(_DEFAULTS))
            previous, written = await _apply_run_limits(
                engine, run_id, {"cost_usd": 9}
            )
            # Another writer changes the SAME key after our change: the stored
            # value is no longer what we wrote, so the undo must leave it.
            await change_run_limits(engine, run_id, {"cost_usd": 42})
            restored = await restore_run_limits(engine, run_id, previous, written)
            assert restored["cost_usd"] == 42
            assert await _stored_limits(engine, run_id) == restored

            # With the key untouched, the undo puts the previous value back.
            previous, written = await _apply_run_limits(
                engine, run_id, {"llm_calls": 50}
            )
            restored = await restore_run_limits(engine, run_id, previous, written)
            expected = dict(restored)
            expected["llm_calls"] = _DEFAULTS["llm_calls"]
            assert restored["llm_calls"] == _DEFAULTS["llm_calls"]
            assert await _stored_limits(engine, run_id) == expected
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_several_limits_violated_at_once_report_limits_cost_usd(self, tmp_path):
        """All three judged limits are violated at once: the reported one is
        the first in the fixed order, not a set's arbitrary iteration order."""
        engine = await _engine(tmp_path)
        try:
            run_id = await _make_run(engine, run_limits=dict(_DEFAULTS))
            await _add_turn(
                engine, run_id=run_id, state="done",
                started_at=_at(0), ended_at=_at(10), cost=0.375, llm_calls=10,
            )
            # cost_usd, duration_s and llm_calls are all equal to or below the
            # usage (0.375, 10, 10).
            with pytest.raises(LimitViolation) as exc:
                await change_run_limits(
                    engine, run_id, {"cost_usd": 0.1, "duration_s": 1, "llm_calls": 10}
                )
            assert exc.value.field == "limits.cost_usd"
        finally:
            await engine.dispose()
