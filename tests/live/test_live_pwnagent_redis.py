"""Live verification of the D16 seams against a real Redis (opt-in, never in CI).

Run with::

    $env:PWNPROXY_TEST_REDIS_URL = "redis://your-host:6379/15"
    $env:PYTHONPATH = "C:\\path\\to\\redis-live"   # the optional ``redis`` package
    pytest tests/live/test_live_pwnagent_redis.py -m live -v

The URL comes from ``PWNPROXY_TEST_REDIS_URL`` (no default, no host in this
file). Without the variable the whole module skips.

Safety contract for the shared server:

* only the database named in the URL is touched (never another index);
* every key and pub/sub channel this file creates carries a random suffix;
* nothing is flushed, listed by pattern or reconfigured: cleanup deletes, by
  exact name, the keys this test created;
* "Redis down" and "Redis silent" use a closed loopback port and a loopback
  socket that accepts and never answers -- the shared server is never stopped
  or slowed.

The five points of the task, each pinned against the real adapters:

1. two PROCESSES contending for one lock: one wins, the other gets in after release;
2. an owner that dies without releasing: the TTL frees the key, and a late
   release with an expired token does not remove the new owner's lock;
3. the lock is free while the claimed turn runs;
4. two installations with a same-named session in different paths do not block;
5. presence: the participant who acts appears, another does not, and it expires;
6. Redis closed and Redis silent: the turn still runs, within the time bound.
"""

from __future__ import annotations

import asyncio
import json
import os
import socket
import subprocess
import sys
import time
import uuid

import pytest

pytestmark = [
    pytest.mark.live,
    pytest.mark.skipif(
        not os.environ.get("PWNPROXY_TEST_REDIS_URL"),
        reason="live Redis tests require PWNPROXY_TEST_REDIS_URL",
    ),
]

#: The per-run suffix that keeps every key and channel private.
SUFFIX = uuid.uuid4().hex[:12]


def _redis_url() -> str:
    return os.environ["PWNPROXY_TEST_REDIS_URL"]


def _key(name: str) -> str:
    return f"pwnagent:test:{SUFFIX}:{name}"


def _subprocess_env() -> dict[str, str]:
    """The child env: keeps the optional ``redis`` package importable."""
    env = dict(os.environ)
    target = os.environ.get("PWNPROXY_REDIS_TARGET")
    if target and target not in env.get("PYTHONPATH", "").split(os.pathsep):
        existing = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = target + (os.pathsep + existing if existing else "")
    return env


async def _delete_exact(keys: list[str]) -> None:
    """Delete ONLY the exact names this run created (no pattern, no flush)."""
    import redis.asyncio as redis_asyncio

    client = redis_asyncio.Redis.from_url(
        _redis_url(),
        decode_responses=True,
        socket_connect_timeout=3,
        socket_timeout=3,
    )
    try:
        if keys:
            await client.delete(*keys)
    finally:
        await client.aclose()


async def _read(key: str):
    import redis.asyncio as redis_asyncio

    client = redis_asyncio.Redis.from_url(
        _redis_url(),
        decode_responses=True,
        socket_connect_timeout=3,
        socket_timeout=3,
    )
    try:
        return await client.get(key)
    finally:
        await client.aclose()


def _closed_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()  # now nothing listens there
    return port


def _silent_server() -> tuple[socket.socket, int]:
    """A loopback socket that accepts connections and never answers."""
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(5)
    return server, server.getsockname()[1]


# ── helpers: a real worker over a real hunt.db, no LLM call needed ─────────


class _NoopTaskStore:
    def track(self, task_id: str, coro) -> None:
        coro.close()


class _NoopLLM:
    async def generate(self, *args, **kwargs):
        from pwnproxy.ai.llm.models import LLMResponse

        return LLMResponse(text='{"actions": []}', provider="fake", model="fake")


class _SessionManager:
    has_active_session = True
    active_name = "a"

    def __init__(self, engine) -> None:
        from pwnproxy.services.session.manager import ScopeConfig

        self._engine = engine
        self.scope = ScopeConfig({"enabled": True, "in_scope": ["*"]})
        self.task_store = _NoopTaskStore()

    def get_scope(self):
        return self.scope

    def get_hunt_engine(self):
        return self._engine


async def _make_engine(base):
    from sqlalchemy.ext.asyncio import create_async_engine

    from pwnproxy.services.hunt.storage import HuntStorage
    from pwnproxy.services.pwnagent.storage import PwnAgentStorage

    base.mkdir(parents=True, exist_ok=True)
    engine = create_async_engine(f"sqlite+aiosqlite:///{(base / 'hunt.db').as_posix()}")
    await HuntStorage(engine).create_table()
    await PwnAgentStorage(engine).create_table()
    return engine


async def _make_worker(engine, *, lock):
    from sqlalchemy.ext.asyncio import create_async_engine

    from pwnproxy.services.agents.storage import AgentsStorage
    from pwnproxy.services.hunt.service import HuntService
    from pwnproxy.services.pwnagent.config import PwnAgentConfig
    from pwnproxy.services.pwnagent.service import PwnAgentService
    from pwnproxy.services.pwnagent.worker import PwnAgentWorker

    agents_engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    agents = AgentsStorage(agents_engine)
    await agents.create_table()
    return PwnAgentWorker(
        service=PwnAgentService(engine),
        hunt=HuntService(engine),
        agents=agents,
        get_scope=lambda: _SessionManager(engine).get_scope(),
        llm=_NoopLLM(),
        config=PwnAgentConfig(),
        task_store=_NoopTaskStore(),  # type: ignore[arg-type]
        session_manager=_SessionManager(engine),
        turn_lock=lock,
    ), agents_engine


async def _enqueue_turn(engine) -> str:
    from pwnproxy.services.hunt.service import HuntService
    from pwnproxy.services.pwnagent.service import PwnAgentService

    run_id = str((await HuntService(engine).create_run()).item["id"])
    await PwnAgentService(engine).enqueue_turn(run_id, trigger="manual")
    return run_id


# ── 1. Two processes contend for one lock ───────────────────────────────────


_CHILD_CONTEND = r"""
import asyncio, sys, json
from pwnproxy.services.pwnagent.turn_lock import RedisTurnLock

url, key = sys.argv[1], sys.argv[2]
state = {"acquired": None}

async def main():
    lock = RedisTurnLock(url)
    try:
        got = await lock.try_acquire(key, ttl_s=10)
        state["acquired"] = got
        if got:
            await asyncio.sleep(1.0)
    finally:
        if state["acquired"]:
            await lock.release(key)

asyncio.run(main())
print(json.dumps(state))
"""


def test_two_processes_contend_for_one_lock():
    """Two separate processes: exactly one wins; the key is gone after release."""
    key = _key("contend")
    env = _subprocess_env()

    procs = [
        subprocess.Popen(
            [sys.executable, "-c", _CHILD_CONTEND, _redis_url(), key],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        for _ in range(2)
    ]
    outputs = [proc.communicate(timeout=30) for proc in procs]
    acquired = []
    for stdout, stderr in outputs:
        assert stderr.strip() == "", stderr
        acquired.append(json.loads(stdout.strip().splitlines()[-1])["acquired"])
    assert sorted(acquired) == [False, True]
    assert asyncio.run(_read(key)) is None  # released by the winner
    asyncio.run(_delete_exact([key]))


# ── 2. An owner that dies without releasing: TTL frees it ───────────────────


_CHILD_DIE = r"""
import asyncio, os, sys
from pwnproxy.services.pwnagent.turn_lock import RedisTurnLock

url, key = sys.argv[1], sys.argv[2]

async def main():
    lock = RedisTurnLock(url)
    got = await lock.try_acquire(key, ttl_s=2.0)
    print("acquired", got, flush=True)
    os._exit(0)

asyncio.run(main())
"""


def test_owner_that_dies_without_releasing_is_freed_by_ttl():
    """A process that dies holding the key: after the TTL the next owner gets in."""
    from pwnproxy.services.pwnagent.turn_lock import RedisTurnLock

    key = _key("dies")
    env = _subprocess_env()
    proc = subprocess.run(
        [sys.executable, "-c", _CHILD_DIE, _redis_url(), key],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert "acquired True" in proc.stdout, proc.stdout + proc.stderr

    async def scenario() -> None:
        lock = RedisTurnLock(_redis_url())
        assert await lock.try_acquire(key, ttl_s=10) is False  # still held
        await asyncio.sleep(2.4)  # the dead owner's TTL expires
        assert await lock.try_acquire(key, ttl_s=10) is True   # now free
        await lock.release(key)

    asyncio.run(scenario())
    asyncio.run(_delete_exact([key]))


def test_a_late_release_with_an_expired_token_does_not_remove_the_new_owners_lock():
    """Owner A's token expires; B acquires; A's late release leaves B's lock."""
    from pwnproxy.services.pwnagent.turn_lock import RedisTurnLock

    key = _key("late")

    async def scenario() -> None:
        lock_a = RedisTurnLock(_redis_url())
        lock_b = RedisTurnLock(_redis_url())
        assert await lock_a.try_acquire(key, ttl_s=0.4) is True
        await asyncio.sleep(0.7)
        assert await lock_b.try_acquire(key, ttl_s=10) is True
        holder = await _read(key)
        await lock_a.release(key)
        assert await _read(key) == holder  # B's value still there
        await lock_b.release(key)

    asyncio.run(scenario())
    asyncio.run(_delete_exact([key]))


# ── 3. The lock is free while the claimed turn runs ─────────────────────────


def test_the_lock_is_free_while_the_claimed_turn_runs(tmp_path):
    """The claim holds the lock; the turn does not (a second lock wins inside it)."""
    from pwnproxy.services.pwnagent.turn_lock import RedisTurnLock

    async def scenario() -> None:
        engine = await _make_engine(tmp_path / "turn")
        try:
            lock = RedisTurnLock(_redis_url())
            worker, agents_engine = await _make_worker(engine, lock=lock)
            try:
                key = worker._turn_lock_key("a")
                observations: list[bool] = []
                real_claim = worker._service.claim_turn
                real_run = worker._run_claimed_turn

                async def claim_probe():
                    # Inside claim_turn the lock IS held: a second acquire loses.
                    observations.append(await lock.try_acquire(key, ttl_s=5))
                    return await real_claim()

                async def run_probe(turn, *, session_name):
                    # By the time the turn starts, the lock is released.
                    observations.append(await lock.try_acquire(key, ttl_s=5))
                    if observations[-1]:
                        await lock.release(key)
                    return await real_run(turn, session_name=session_name)

                worker._service.claim_turn = claim_probe  # type: ignore[method-assign]
                worker._run_claimed_turn = run_probe  # type: ignore[method-assign]
                await _enqueue_turn(engine)
                await worker._poll_once()
                assert observations == [False, True]
            finally:
                await agents_engine.dispose()
        finally:
            await engine.dispose()

    asyncio.run(scenario())


# ── 4. Two installations with a same-named session do not block ─────────────


def test_two_installations_with_the_same_session_name_in_different_paths_do_not_block(tmp_path):
    """The lock key includes the hunt.db digest: two homes, same session name, no contention."""
    from pwnproxy.services.pwnagent.turn_lock import RedisTurnLock

    async def scenario() -> None:
        lock = RedisTurnLock(_redis_url())
        engines = []
        keys: list[str] = []
        try:
            for home in ("one", "two"):
                engine = await _make_engine(tmp_path / home)
                engines.append(engine)
                worker, agents_engine = await _make_worker(engine, lock=lock)
                engines.append(agents_engine)
                keys.append(worker._turn_lock_key("same"))
            assert keys[0] != keys[1]
            assert str(tmp_path) not in keys[0]  # the path is never in clear
            assert await lock.try_acquire(keys[0], ttl_s=5) is True
            assert await lock.try_acquire(keys[1], ttl_s=5) is True
            await lock.release(keys[0])
            await lock.release(keys[1])
        finally:
            for engine in engines:
                await engine.dispose()
            await _delete_exact(keys)

    asyncio.run(scenario())


# ── 5. Presence: the actor appears, another does not, and it expires ────────


def test_presence_marks_the_actor_only_and_expires():
    """Real RedisPresence: mark A, B absent, and the mark expires by the window."""
    from pwnproxy.services.pwnagent.presence import InProcessPresence, RedisPresence

    session_key = _key("presence")

    async def scenario() -> None:
        local = InProcessPresence(window_s=1.0)
        presence = RedisPresence(_redis_url(), local=local)
        try:
            await presence.mark_present(session_key, "alice")
            assert await presence.list_present(session_key) == ["alice"]
            assert "bob" not in await presence.list_present(session_key)
            await asyncio.sleep(1.2)
            assert await presence.list_present(session_key) == []
        finally:
            await presence.aclose()

    asyncio.run(scenario())


# ── 6. Redis closed and Redis silent: the turn still runs, bounded ─────────


def test_turn_runs_with_redis_closed_and_with_a_silent_redis(tmp_path):
    """Redis unreachable AND Redis silent: the turn still runs, within a short bound."""
    from pwnproxy.services.pwnagent.service import PwnAgentService
    from pwnproxy.services.pwnagent.turn_lock import RedisTurnLock

    async def run_with(url: str, name: str) -> None:
        engine = await _make_engine(tmp_path / name)
        try:
            worker, agents_engine = await _make_worker(engine, lock=RedisTurnLock(url))
            try:
                run_id = await _enqueue_turn(engine)
                started = time.monotonic()
                await asyncio.wait_for(worker._poll_once(), timeout=20)
                assert time.monotonic() - started < 20
                turns = (await PwnAgentService(engine).list_turns(run_id)).item["turns"]
                assert [(t["trigger"], t["state"]) for t in turns] == [("manual", "done")]
            finally:
                await agents_engine.dispose()
        finally:
            await engine.dispose()

    closed_port = _closed_port()
    asyncio.run(run_with(f"redis://127.0.0.1:{closed_port}/0", "closed"))

    silent, silent_port = _silent_server()
    try:
        asyncio.run(run_with(f"redis://127.0.0.1:{silent_port}/0", "silent"))
    finally:
        silent.close()
