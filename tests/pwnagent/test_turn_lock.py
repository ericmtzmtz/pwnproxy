"""Contract tests for :mod:`pwnproxy.services.pwnagent.turn_lock` (D16, lote F).

Real in-process behaviour (no doubles of the code under test) plus a
hand-written Redis double implementing only ``set``/``eval`` -- the two
commands the adapter calls. No ``fakeredis``, no new dependency.

Premise for the "absent package" test: the ``redis`` package is genuinely
not installed in this environment (D16: it is not installed in this
change), so building the adapter with a configured URL and no injected
client fails for real at the lazy import and must fall back -- nothing
about ``ImportError`` is mocked.
"""

from __future__ import annotations

import asyncio
import logging
import time

import pytest

from pwnproxy.services.pwnagent.config import PwnAgentConfig
from pwnproxy.services.pwnagent.turn_lock import (
    InProcessTurnLock,
    RedisTurnLock,
    build_turn_lock,
)

LOCK_LOGGER = "pwnproxy.services.pwnagent.turn_lock"
KEY = "turn:42"


class FakeClock:
    """Mutable monotonic clock: tests advance time instead of sleeping."""

    def __init__(self, now: float = 1_000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


class FakeRedisClient:
    """In-memory stand-in for the ``set``/``eval`` slice of ``redis.asyncio``.

    ``set`` honours NX against unexpired keys and records the PX it was
    given; ``eval`` executes the release script's semantics (delete only
    when the stored value equals our token) and records the call. Set
    ``fail_eval`` to make the release command itself fail.
    """

    def __init__(self, *, fail_eval: bool = False) -> None:
        self.store: dict[str, tuple[str, float]] = {}
        self.set_calls: list[tuple[str, str, bool, int]] = []
        self.eval_calls: list[tuple[str, int, tuple[str, ...]]] = []
        self.fail_eval = fail_eval

    async def set(self, name: str, value: str, *, nx: bool, px: int) -> bool | None:
        self.set_calls.append((name, value, nx, px))
        current = self.store.get(name)
        if nx and current is not None and current[1] > time.monotonic():
            return None
        self.store[name] = (value, time.monotonic() + px / 1000)
        return True

    async def eval(self, script: str, numkeys: int, *keys_and_args: str) -> int:
        self.eval_calls.append((script, numkeys, keys_and_args))
        if self.fail_eval:
            raise RuntimeError("eval blew up")
        key, token = keys_and_args
        current = self.store.get(key)
        if current is not None and current[0] == token and current[1] > time.monotonic():
            del self.store[key]
            return 1
        return 0


class FailingRedisClient:
    """A Redis that is configured and "reachable" but errors on every command."""

    async def set(self, name: str, value: str, *, nx: bool, px: int) -> bool | None:
        raise RuntimeError("redis is down")

    async def eval(self, script: str, numkeys: int, *keys_and_args: str) -> int:
        raise RuntimeError("redis is down")


class AlwaysGrantingRedisClient:
    """A Redis that says yes to everything -- the lying accelerator."""

    async def set(self, name: str, value: str, *, nx: bool, px: int) -> bool:
        return True

    async def eval(self, script: str, numkeys: int, *keys_and_args: str) -> int:
        return 1


def _errors(caplog) -> list[str]:
    return [r.getMessage() for r in caplog.records if r.levelno == logging.ERROR]


class TestInProcessTurnLock:
    @pytest.mark.asyncio
    async def test_concurrent_tasks_get_exactly_one_winner(self):
        lock = InProcessTurnLock()
        results = await asyncio.gather(
            lock.try_acquire(KEY, ttl_s=30),
            lock.try_acquire(KEY, ttl_s=30),
        )
        assert sorted(results) == [False, True]

    @pytest.mark.asyncio
    async def test_second_acquire_fails_until_release(self):
        lock = InProcessTurnLock()
        assert await lock.try_acquire(KEY, ttl_s=30) is True
        assert await lock.try_acquire(KEY, ttl_s=30) is False
        await lock.release(KEY)
        assert await lock.try_acquire(KEY, ttl_s=30) is True

    @pytest.mark.asyncio
    async def test_other_keys_are_independent(self):
        lock = InProcessTurnLock()
        assert await lock.try_acquire("turn:1", ttl_s=30) is True
        assert await lock.try_acquire("turn:2", ttl_s=30) is True
        await lock.release("turn:1")
        await lock.release("turn:never-held")  # releasing an unheld key is a no-op
        assert await lock.try_acquire("turn:2", ttl_s=30) is False

    @pytest.mark.asyncio
    async def test_ttl_expiry_frees_the_key_without_release(self):
        clock = FakeClock()
        lock = InProcessTurnLock(clock=clock)
        assert await lock.try_acquire(KEY, ttl_s=10) is True
        clock.now += 9  # still inside the TTL
        assert await lock.try_acquire(KEY, ttl_s=10) is False
        clock.now += 2  # past it
        assert await lock.try_acquire(KEY, ttl_s=10) is True

    @pytest.mark.asyncio
    async def test_non_positive_ttl_never_acquires(self):
        lock = InProcessTurnLock()
        assert await lock.try_acquire(KEY, ttl_s=0) is False
        assert await lock.try_acquire(KEY, ttl_s=-5) is False
        assert await lock.try_acquire(KEY, ttl_s=30) is True


class TestRedisTurnLockFallback:
    @pytest.mark.asyncio
    async def test_absent_redis_package_falls_back_to_in_process(self, caplog):
        # Honest premise (see module docstring): ``redis`` is not installed,
        # no client is injected, so the lazy import fails for real and every
        # call is served by the in-process fallback, with an ERROR naming
        # the key.
        lock = RedisTurnLock("redis://127.0.0.1:6399/0")
        with caplog.at_level(logging.ERROR, logger=LOCK_LOGGER):
            assert await lock.try_acquire(KEY, ttl_s=30) is True
            assert await lock.try_acquire(KEY, ttl_s=30) is False  # fallback holds it now
            await lock.release(KEY)
            assert await lock.try_acquire(KEY, ttl_s=30) is True
        errors = _errors(caplog)
        assert errors != []
        assert any(KEY in message for message in errors)

    @pytest.mark.asyncio
    async def test_command_failure_falls_back_to_in_process_and_logs(self, caplog):
        lock = RedisTurnLock("redis://127.0.0.1:6379/0", client=FailingRedisClient())
        with caplog.at_level(logging.ERROR, logger=LOCK_LOGGER):
            assert await lock.try_acquire(KEY, ttl_s=30) is True
            assert await lock.try_acquire(KEY, ttl_s=30) is False
            await lock.release(KEY)
            assert await lock.try_acquire(KEY, ttl_s=30) is True
        errors = _errors(caplog)
        assert errors != []
        assert any(KEY in message and "RuntimeError" in message for message in errors)

    @pytest.mark.asyncio
    async def test_release_failure_is_logged_not_raised(self, caplog):
        client = FakeRedisClient(fail_eval=True)
        lock = RedisTurnLock("redis://127.0.0.1:6379/0", client=client)
        assert await lock.try_acquire(KEY, ttl_s=30) is True
        assert client.store[KEY][0] != ""  # a token was stored in Redis
        with caplog.at_level(logging.ERROR, logger=LOCK_LOGGER):
            await lock.release(KEY)  # eval raises inside; release must not
        errors = _errors(caplog)
        assert any(KEY in message and "RuntimeError" in message for message in errors)


class TestRedisTurnLockWithWorkingDouble:
    @pytest.mark.asyncio
    async def test_acquire_uses_set_nx_with_px_and_release_uses_token_script(self):
        client = FakeRedisClient()
        lock = RedisTurnLock("redis://127.0.0.1:6379/0", client=client)
        assert await lock.try_acquire(KEY, ttl_s=30) is True
        assert await lock.try_acquire(KEY, ttl_s=30) is False  # NX: Redis itself refuses
        assert [(name, nx, px) for name, _value, nx, px in client.set_calls] == [
            (KEY, True, 30_000),
            (KEY, True, 30_000),
        ]
        stored_token = client.set_calls[0][1]
        assert stored_token != ""
        await lock.release(KEY)
        assert len(client.eval_calls) == 1
        _script, numkeys, args = client.eval_calls[0]
        assert (numkeys, args) == (1, (KEY, stored_token))
        assert KEY not in client.store
        assert await lock.try_acquire(KEY, ttl_s=30) is True

    @pytest.mark.asyncio
    async def test_redis_granting_twice_does_not_replace_the_db_cas_truth(self):
        # The real turn-exclusion guarantee lives in hunt.db: claim_turn's
        # conditional UPDATE ... WHERE state='queued' + rowcount check (D3),
        # outside this module. A lying Redis granting the same key twice
        # proves this lock is only an accelerator -- two "winners" here
        # would still collapse to one claimed turn at the CAS. This test
        # pins that TurnLock neither hides nor replaces that truth: it does
        # not consult, store, or decide anything beyond the Redis answer.
        lock = RedisTurnLock("redis://127.0.0.1:6379/0", client=AlwaysGrantingRedisClient())
        assert await lock.try_acquire(KEY, ttl_s=30) is True
        assert await lock.try_acquire(KEY, ttl_s=30) is True


class TestBuildTurnLock:
    def test_empty_redis_url_builds_the_in_process_lock(self):
        assert isinstance(build_turn_lock(PwnAgentConfig()), InProcessTurnLock)

    def test_configured_redis_url_builds_the_redis_adapter(self):
        lock = build_turn_lock(PwnAgentConfig(redis_url="redis://127.0.0.1:6379/0"))
        assert isinstance(lock, RedisTurnLock)
