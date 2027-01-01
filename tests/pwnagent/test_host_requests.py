"""The per-run, per-host request counter: cap, reserve, settle, usage.

Covers the cap being exact (not one request over), the partial grant when
little is left, two callers on two engines of the same file racing for one
budget, settle below and above the grant, independence of runs and hosts, two
spellings of one host sharing a counter, the stale release after a restart,
and every refusal of the input contract.

Every database is a ``tmp_path`` file created by ``PwnAgentStorage`` itself;
nothing touches the user's own ``~/.pwnproxy``.
"""

from __future__ import annotations

import asyncio

import pytest
from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy.sql import text

from pwnproxy.services.pwnagent.host_requests import (
    normalize_counter_host,
    release_stale,
    reserve,
    settle,
    usage,
)
from pwnproxy.services.pwnagent.storage import PwnAgentStorage


def _engine(tmp_path, name="hunt.db"):
    return create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / name).as_posix()}")


async def _ready(tmp_path):
    """A ``hunt.db`` with every pwnagent table, created the normal way."""
    engine = _engine(tmp_path)
    await PwnAgentStorage(engine).create_table()
    return engine


async def _row(engine, run_id, host):
    async with engine.connect() as conn:
        row = (
            await conn.execute(
                text(
                    "SELECT sent, reserved FROM hunt_host_requests "
                    "WHERE run_id = :run_id AND host = :host"
                ),
                {"run_id": run_id, "host": host},
            )
        ).first()
    return None if row is None else (int(row[0]), int(row[1]))


class TestReserveCap:
    @pytest.mark.asyncio
    async def test_cap_is_exact_and_never_one_over(self, tmp_path):
        engine = await _ready(tmp_path)
        granted = [await reserve(engine, "run-1", "shop.test", wanted=4, cap=10) for _ in range(3)]
        assert granted == [4, 4, 2]
        assert await reserve(engine, "run-1", "shop.test", wanted=4, cap=10) == 0
        assert await _row(engine, "run-1", "shop.test") == (0, 10)
        assert await usage(engine, "run-1", cap=10) == [
            {"host": "shop.test", "sent": 0, "exhausted": True}
        ]
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_partial_grant_when_only_a_few_are_left(self, tmp_path):
        engine = await _ready(tmp_path)
        assert await reserve(engine, "run-1", "shop.test", wanted=8, cap=9) == 8
        assert await reserve(engine, "run-1", "shop.test", wanted=5, cap=9) == 1
        assert await reserve(engine, "run-1", "shop.test", wanted=5, cap=9) == 0
        assert await _row(engine, "run-1", "shop.test") == (0, 9)
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_two_concurrent_callers_on_separate_engines_never_exceed_the_cap(self, tmp_path):
        engine_a = await _ready(tmp_path)
        engine_b = _engine(tmp_path)
        assert engine_a is not engine_b

        async def caller(engine):
            return [
                await reserve(engine, "run-1", "shop.test", wanted=3, cap=10) for _ in range(6)
            ]

        batches = await asyncio.gather(caller(engine_a), caller(engine_b))
        granted = [value for batch in batches for value in batch]
        assert sum(granted) == 10
        assert max(granted) <= 3
        assert await _row(engine_a, "run-1", "shop.test") == (0, 10)
        await engine_b.dispose()
        await engine_a.dispose()

    @pytest.mark.asyncio
    async def test_invalid_arguments_are_refused(self, tmp_path):
        engine = await _ready(tmp_path)
        with pytest.raises(ValueError):
            await reserve(engine, "run-1", "shop.test", wanted=0, cap=10)
        with pytest.raises(ValueError):
            await reserve(engine, "run-1", "shop.test", wanted=1, cap=0)
        with pytest.raises(ValueError):
            await reserve(engine, "run-1", "", wanted=1, cap=10)
        with pytest.raises(ValueError):
            await reserve(engine, "run-1", "shop.test", wanted=-1, cap=10)
        with pytest.raises(ValueError):
            normalize_counter_host("   ")
        with pytest.raises(ValueError):
            await settle(engine, "run-1", "shop.test", granted=-1, sent=0)
        with pytest.raises(ValueError):
            await settle(engine, "run-1", "shop.test", granted=1, sent=-1)
        with pytest.raises(ValueError):
            await usage(engine, "run-1", cap=0)
        await engine.dispose()


class TestSettle:
    @pytest.mark.asyncio
    async def test_settle_below_and_above_the_grant(self, tmp_path):
        engine = await _ready(tmp_path)
        granted = await reserve(engine, "run-1", "shop.test", wanted=5, cap=10)
        assert granted == 5
        await settle(engine, "run-1", "shop.test", granted=granted, sent=2)
        assert await _row(engine, "run-1", "shop.test") == (2, 0)

        # A redirect chain sent more than it asked for: the truth is counted.
        granted = await reserve(engine, "run-1", "shop.test", wanted=2, cap=10)
        assert granted == 2
        await settle(engine, "run-1", "shop.test", granted=granted, sent=3)
        assert await _row(engine, "run-1", "shop.test") == (5, 0)
        assert await usage(engine, "run-1", cap=10) == [
            {"host": "shop.test", "sent": 5, "exhausted": False}
        ]

        # Nothing went out: the grant is returned and nothing is counted.
        granted = await reserve(engine, "run-1", "shop.test", wanted=4, cap=10)
        assert granted == 4
        await settle(engine, "run-1", "shop.test", granted=granted, sent=0)
        assert await _row(engine, "run-1", "shop.test") == (5, 0)
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_reserved_never_goes_negative(self, tmp_path):
        engine = await _ready(tmp_path)
        granted = await reserve(engine, "run-1", "shop.test", wanted=2, cap=10)
        assert granted == 2
        await settle(engine, "run-1", "shop.test", granted=granted, sent=2)
        # A second settle of the same grant must not push reserved below zero.
        await settle(engine, "run-1", "shop.test", granted=2, sent=0)
        assert await _row(engine, "run-1", "shop.test") == (2, 0)
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_settle_without_a_counter_is_refused(self, tmp_path):
        engine = await _ready(tmp_path)
        with pytest.raises(ValueError):
            await settle(engine, "run-1", "never-seen.test", granted=1, sent=1)
        assert await _row(engine, "run-1", "never-seen.test") is None
        await engine.dispose()


class TestIndependenceAndNormalization:
    @pytest.mark.asyncio
    async def test_runs_and_hosts_are_independent(self, tmp_path):
        engine = await _ready(tmp_path)
        assert await reserve(engine, "run-1", "shop.test", wanted=10, cap=10) == 10
        assert await reserve(engine, "run-2", "shop.test", wanted=1, cap=10) == 1
        assert await reserve(engine, "run-1", "other.test", wanted=1, cap=10) == 1
        assert await usage(engine, "run-1", cap=10) == [
            {"host": "other.test", "sent": 0, "exhausted": False},
            {"host": "shop.test", "sent": 0, "exhausted": True},
        ]
        assert await usage(engine, "run-2", cap=10) == [
            {"host": "shop.test", "sent": 0, "exhausted": False}
        ]
        # Without a cap nothing is exhausted.
        assert await usage(engine, "run-1", cap=None) == [
            {"host": "other.test", "sent": 0, "exhausted": False},
            {"host": "shop.test", "sent": 0, "exhausted": False},
        ]
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_shop_test_port_and_plain_name_share_one_counter(self, tmp_path):
        engine = await _ready(tmp_path)
        assert await reserve(engine, "run-1", "Shop.Test.:8080", wanted=6, cap=10) == 6
        assert await reserve(engine, "run-1", "shop.test", wanted=6, cap=10) == 4
        assert await _row(engine, "run-1", "shop.test") == (0, 10)
        assert normalize_counter_host("HTTPS://Shop.Test.:8443/a") == "shop.test"
        assert normalize_counter_host("Shop.Test.") == "shop.test"
        await engine.dispose()


class TestReleaseStale:
    @pytest.mark.asyncio
    async def test_release_stale_turns_reservations_into_sent(self, tmp_path):
        engine = await _ready(tmp_path)
        assert await reserve(engine, "run-1", "shop.test", wanted=4, cap=10) == 4
        assert await reserve(engine, "run-2", "shop.test", wanted=7, cap=10) == 7
        await release_stale(engine, "run-1")
        assert await _row(engine, "run-1", "shop.test") == (4, 0)
        # Another run's reservations are untouched.
        assert await _row(engine, "run-2", "shop.test") == (0, 7)
        # Running it again, or for a run with no counters, changes nothing.
        await release_stale(engine, "run-1")
        await release_stale(engine, "no-such-run")
        assert await _row(engine, "run-1", "shop.test") == (4, 0)
        assert await _row(engine, "no-such-run", "shop.test") is None
        await engine.dispose()
