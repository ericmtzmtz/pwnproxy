"""D16 seams (``TurnLock``/``Presence``) wired by ``install_pwnagent_worker_wiring`` (task 1.8).

The production wiring (``apps/api/server.py``) builds BOTH seams ONCE per
process from ``[pwnagent] redis_url`` and keeps them on ``app.state``. The
turn lock is handed to every worker it creates (the worker is rebuilt per
session, the seams are not); the presence roster is NOT, because presence
means "this participant just did something" and is marked by the REST
dependency that attributes a write (``_participant_for_write``). The three
states the requirement names are pinned here against the REAL wiring:

* ``redis_url`` empty: exactly today's behaviour (``InProcessTurnLock`` and
  ``InProcessPresence``), and ``redis.asyncio`` is never imported.
* Redis available: the worker's lock is the Redis adapter, proven with a fake
  ``redis.asyncio`` module installed in ``sys.modules`` at the client boundary
  (SET NX PX honoured for real, token-conditioned delete honoured for real --
  not a MagicMock).
* Redis down / invalid URL / package absent / a Redis that never answers:
  the app still boots, turns still run (the DB's ``claim_turn`` CAS keeps one
  winner), the warning is logged ONCE per outage without the URL or its
  credentials, and no poll waits on a silent Redis.

Turn uniqueness is never Redis's job: two workers must not run the same
turn with Redis down or dropping mid-way, because ``claim_turn``'s
conditional ``UPDATE ... WHERE state='queued'`` and its rowcount check
already decide the winner.
"""

from __future__ import annotations

import asyncio
import importlib
import json
import logging
import sys
import time
import types

import pytest
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.ai.llm.testing import FakeLLMClient
from pwnproxy.services.agents.storage import AgentsStorage
from pwnproxy.services.hunt.service import HuntService
from pwnproxy.services.hunt.storage import HuntStorage
from pwnproxy.services.pwnagent.config import PwnAgentConfig
from pwnproxy.services.pwnagent.presence import InProcessPresence, RedisPresence, session_key
from pwnproxy.services.pwnagent.service import PwnAgentService
from pwnproxy.services.pwnagent.storage import PwnAgentStorage
from pwnproxy.services.pwnagent.turn_lock import (
    COMMAND_TIMEOUT_S,
    InProcessTurnLock,
    RedisTurnLock,
    TurnLock,
    build_turn_lock,
)
from pwnproxy.services.pwnagent.worker import TURN_LOCK_TTL_S, PwnAgentWorker
from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.transport.rest.app import app

LOCK_LOGGER = "pwnproxy.services.pwnagent.turn_lock"
PRESENCE_LOGGER = "pwnproxy.services.pwnagent.presence"
SECRET = "s3cr3t-passw0rd"


class _NoopTaskStore:
    """TaskStore double: accepts the worker's tracked coroutine and closes it."""

    def track(self, task_id: str, coro) -> None:  # noqa: ANN001 - mirrors TaskStore.track
        coro.close()


class _FakeManager:
    """Just the surface the wiring touches: active session + its engines."""

    def __init__(self, engines: dict[str, object]) -> None:
        self._engines = engines
        self.active_name: str | None = "a"
        self.has_active_session = True
        self.scope = ScopeConfig({"enabled": True, "in_scope": ["*"]})
        self.task_store = _NoopTaskStore()
        self._on_session_change = None

    def get_scope(self) -> ScopeConfig:
        return self.scope

    def get_hunt_engine(self):
        return self._engines[self.active_name]

    def get_scanner_engine(self):
        # The digest reads the session's findings, and this double shares the
        # hunt engine, so the finding list comes back empty (swallowed by design).
        return self._engines[self.active_name]


class _RecordingBus:
    def __init__(self) -> None:
        self.published: list[tuple[str, dict]] = []

    def publish(self, channel: str, data: dict) -> None:
        self.published.append((channel, data))


# ── The fake ``redis.asyncio`` boundary (no MagicMock) ──────────────────────


class FakeRedis:
    """A real in-memory stand-in for ``redis.asyncio.Redis`` over ``from_url``.

    Implements the commands the seams call, with the semantics Redis really
    gives:

    * ``set(name, value, nx=True, px=<ms>)``: NX refuses an unexpired key,
      PX stores the expiry;
    * ``eval(script, 1, key, token)``: the release script deletes ONLY when
      the stored value equals ``token`` (a late release cannot delete a lock
      another holder re-acquired);
    * ``publish(channel, message)``: records the publication.

    ``fail_on`` makes a command raise a connection error -- the "Redis is
    configured but unreachable" case, and the "drops mid-way" case when
    flipped after a successful ``set``. ``silent_on`` makes a command never
    answer (it sleeps forever), the "Redis accepted the connection and went
    quiet" case.
    """

    def __init__(self) -> None:
        self.store: dict[str, tuple[str, float]] = {}
        self.set_calls: list[tuple[str, str, bool, int]] = []
        self.eval_calls: list[tuple[str, int, tuple[str, ...]]] = []
        self.published: list[tuple[str, str]] = []
        self.fail_on: set[str] = set()
        self.silent_on: set[str] = set()
        self.closed = 0

    def _maybe_fail(self, command: str) -> None:
        if "all" in self.fail_on or command in self.fail_on:
            raise ConnectionError("Error 111 connecting to redis: Connection refused")

    async def _maybe_hang(self, command: str) -> None:
        if "all" in self.silent_on or command in self.silent_on:
            await asyncio.sleep(3600)

    async def set(self, name: str, value: str, *, nx: bool, px: int) -> bool | None:
        self._maybe_fail("set")
        await self._maybe_hang("set")
        self.set_calls.append((name, value, nx, px))
        current = self.store.get(name)
        if nx and current is not None and current[1] > time.monotonic():
            return None
        self.store[name] = (value, time.monotonic() + px / 1000)
        return True

    async def eval(self, script: str, numkeys: int, *keys_and_args: str) -> int:
        self._maybe_fail("eval")
        await self._maybe_hang("eval")
        self.eval_calls.append((script, numkeys, keys_and_args))
        key, token = keys_and_args
        current = self.store.get(key)
        if current is not None and current[0] == token and current[1] > time.monotonic():
            del self.store[key]
            return 1
        return 0

    async def publish(self, channel: str, message: str) -> int:
        self._maybe_fail("publish")
        await self._maybe_hang("publish")
        self.published.append((channel, message))
        return 1

    async def aclose(self) -> None:
        self.closed += 1


def _fake_redis_asyncio(monkeypatch, redis: FakeRedis) -> None:
    """Install a fake ``redis.asyncio`` module at the import boundary.

    The seams do ``importlib.import_module("redis.asyncio")`` and
    ``redis_asyncio.Redis.from_url(url, decode_responses=True, ...)``; the fake
    module answers exactly that, returning *redis* (the single shared double).
    ``monkeypatch.setitem(sys.modules, ...)`` is undone at teardown, and
    ``redis`` is not installed in this environment in the first place.
    """

    class _RedisFactory:
        @staticmethod
        def from_url(
            url: str,
            *,
            decode_responses: bool = False,
            socket_connect_timeout: float | None = None,
            socket_timeout: float | None = None,
        ) -> FakeRedis:
            _RedisFactory.last_kwargs = {
                "decode_responses": decode_responses,
                "socket_connect_timeout": socket_connect_timeout,
                "socket_timeout": socket_timeout,
            }
            return redis

    module = types.ModuleType("redis.asyncio")
    module.Redis = _RedisFactory  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "redis.asyncio", module)


def _orchestrator_llm() -> FakeLLMClient:
    """A scripted LLM whose orchestrator turn applies no action (a clean no-op)."""
    return FakeLLMClient([json.dumps({"actions": []})])


def _write_config(config_dir, redis_url: str) -> None:
    """Write ``[pwnagent] redis_url = ...`` into the isolated config dir."""
    config_dir.mkdir(parents=True, exist_ok=True)
    (config_dir / "config.toml").write_text(
        f'[pwnagent]\nredis_url = "{redis_url}"\n', encoding="utf-8"
    )


def _cleanup_state() -> None:
    for attribute in (
        "pwnagent_worker",
        "pwnagent_api",
        "agents_storage",
        "pwnagent_turn_lock",
        "pwnagent_presence",
    ):
        if hasattr(app.state, attribute):
            delattr(app.state, attribute)


async def _make_engine(tmp_path, name: str = "a"):
    engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / f'{name}.db').as_posix()}")
    await HuntStorage(engine).create_table()
    await PwnAgentStorage(engine).create_table()
    return engine


# ── Empty redis_url: exactly today's behaviour ───────────────────────────────


def test_empty_redis_url_builds_in_process_seams_and_never_imports_redis(tmp_path, monkeypatch):
    """``redis_url == ""``: in-process lock + presence, no ``redis`` import at all."""
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(tmp_path / "cfg"))
    (tmp_path / "cfg").mkdir(parents=True, exist_ok=True)

    # A sentinel that fails the test if anything tries to import redis for real.
    monkeypatch.delitem(sys.modules, "redis.asyncio", raising=False)
    monkeypatch.delitem(sys.modules, "redis", raising=False)

    real_import = importlib.import_module

    def forbid_redis(name, *args, **kwargs):
        if name == "redis" or name.startswith("redis."):
            raise AssertionError(f"redis was imported with an empty redis_url: {name}")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(importlib, "import_module", forbid_redis)

    async def scenario() -> None:
        from apps.api.server import install_pwnagent_worker_wiring

        engine = await _make_engine(tmp_path)
        manager = _FakeManager({"a": engine})
        agents_engine = create_async_engine(
            f"sqlite+aiosqlite:///{(tmp_path / 'agents.db').as_posix()}"
        )
        await AgentsStorage(agents_engine).create_table()
        app.state.agents_storage = AgentsStorage(agents_engine)
        try:
            worker = await install_pwnagent_worker_wiring(
                manager, hook_bus=_RecordingBus(), llm=object()
            )
            assert worker is not None
            # The wiring built the seams once, in-process, and the worker holds the lock.
            assert (
                type(app.state.pwnagent_turn_lock),
                type(app.state.pwnagent_presence),
                type(worker._turn_lock),
                worker._turn_lock is app.state.pwnagent_turn_lock,
            ) == (InProcessTurnLock, InProcessPresence, InProcessTurnLock, True)
        finally:
            await worker.stop()
            _cleanup_state()
            await engine.dispose()
            await agents_engine.dispose()

    asyncio.run(scenario())


# ── Redis available: the worker gets the Redis lock ─────────────────────────


def test_configured_redis_url_builds_redis_seams_and_worker_uses_them(tmp_path, monkeypatch):
    """Available Redis: the worker's lock is the Redis adapter and it really talks to Redis.

    Claiming a turn does a ``SET ... NX PX`` and a token-conditioned delete on
    release, with the short TTL of a claim attempt. The worker holds NO
    presence: a turn marks nobody present (presence places belong to the REST
    write path).
    """
    config_dir = tmp_path / "cfg"
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(config_dir))
    _write_config(config_dir, "redis://127.0.0.1:6399/0")
    redis = FakeRedis()
    _fake_redis_asyncio(monkeypatch, redis)

    async def scenario() -> None:
        from apps.api.server import install_pwnagent_worker_wiring

        engine = await _make_engine(tmp_path)
        manager = _FakeManager({"a": engine})
        agents_engine = create_async_engine(
            f"sqlite+aiosqlite:///{(tmp_path / 'agents.db').as_posix()}"
        )
        agents = AgentsStorage(agents_engine)
        await agents.create_table()
        await agents.create_agent("orchestrator", name="Orchestrator", description="coord", enabled=True)
        app.state.agents_storage = agents
        worker = None
        try:
            worker = await install_pwnagent_worker_wiring(
                manager, hook_bus=_RecordingBus(), llm=_orchestrator_llm()
            )
            assert worker is not None
            # Redis adapters built once and shared with the worker; no presence on the worker.
            assert (
                type(app.state.pwnagent_turn_lock),
                type(app.state.pwnagent_presence),
                worker._turn_lock is app.state.pwnagent_turn_lock,
                hasattr(worker, "_presence"),
            ) == (RedisTurnLock, RedisPresence, True, False)

            # A participant exists in the session's catalog; the turn must not mark anybody.
            created = await PwnAgentService(engine).create_participant("alice")
            participant_id = str(created.item["id"])

            run_id = str((await HuntService(engine).create_run()).item["id"])
            await PwnAgentService(engine).enqueue_turn(run_id, trigger="manual")
            await worker._poll_once()

            assert redis.set_calls != []
            assert redis.set_calls[0][2:4] == (True, 5_000)  # TTL of a claim attempt
            assert redis.eval_calls != [] and redis.eval_calls[-1][1] == 1
            # The release script is the token-conditioned one, and the key is gone.
            assert redis.store == {}
            # A worker turn marks nobody present: no publish reached Redis, the
            # roster stays empty, and the catalog participant stays exactly as
            # created (the turn did not mark it present or alter its row).
            assert redis.published == []
            assert await app.state.pwnagent_presence.list_present("a") == []
            assert [
                p["id"] for p in (await PwnAgentService(engine).list_participants()).item["participants"]
            ] == [participant_id]
            # The key is qualified by the hunt.db digest, not the bare session name.
            assert redis.set_calls[0][0] == f"pwnagent:turn:a:{_digest(engine)}"
        finally:
            if worker is not None:
                await worker.stop()
            _cleanup_state()
            await engine.dispose()
            await agents_engine.dispose()

    asyncio.run(scenario())


def _digest(engine) -> str:
    """The 12-char sha256 digest of the engine's database path (mirrors the worker)."""
    import hashlib

    return hashlib.sha256(str(engine.url.database).encode("utf-8")).hexdigest()[:12]


# ── Redis down / invalid URL / package absent / silent Redis ────────────────


def test_redis_down_logs_without_secret_and_still_runs_the_turn(tmp_path, monkeypatch, caplog):
    """Redis unreachable: the app boots, the turn runs, and the warning hides the URL.

    The URL embeds a password; the log must name the operation/key and the
    exception, NEVER the URL.
    """
    config_dir = tmp_path / "cfg"
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(config_dir))
    url = f"redis://:{SECRET}@127.0.0.1:6399/0"
    _write_config(config_dir, url)
    redis = FakeRedis()
    redis.fail_on = {"all"}
    _fake_redis_asyncio(monkeypatch, redis)

    async def scenario() -> None:
        from apps.api.server import install_pwnagent_worker_wiring

        engine = await _make_engine(tmp_path)
        manager = _FakeManager({"a": engine})
        agents_engine = create_async_engine(
            f"sqlite+aiosqlite:///{(tmp_path / 'agents.db').as_posix()}"
        )
        agents = AgentsStorage(agents_engine)
        await agents.create_table()
        await agents.create_agent("orchestrator", name="Orchestrator", description="coord", enabled=True)
        app.state.agents_storage = agents
        worker = None
        try:
            worker = await install_pwnagent_worker_wiring(
                manager, hook_bus=_RecordingBus(), llm=_orchestrator_llm()
            )
            assert worker is not None
            # The configured URL did build the Redis lock; it is what fails, not
            # what the wiring refused to construct.
            assert (
                type(worker._turn_lock),
                type(app.state.pwnagent_presence),
            ) == (RedisTurnLock, RedisPresence)
            run_id = str((await HuntService(engine).create_run()).item["id"])
            await PwnAgentService(engine).enqueue_turn(run_id, trigger="manual")
            # The poll runs the turn even though every Redis command fails.
            await worker._poll_once()
            turns = (await PwnAgentService(engine).list_turns(run_id)).item["turns"]
            assert [(t["trigger"], t["state"]) for t in turns] == [("manual", "done")]
            # The Redis failure was logged by the seam (naming the operation).
            lock_errors = [
                r.getMessage()
                for r in caplog.records
                if r.levelno == logging.ERROR and r.name == LOCK_LOGGER
            ]
            assert any("TurnLock try_acquire" in message for message in lock_errors)
        finally:
            if worker is not None:
                await worker.stop()
            _cleanup_state()
            await engine.dispose()
            await agents_engine.dispose()

    asyncio.run(scenario())
    everything_logged = "\n".join(r.getMessage() for r in caplog.records)
    assert SECRET not in everything_logged
    assert "127.0.0.1:6399" not in everything_logged


def test_one_error_per_outage_then_one_info_on_recovery(tmp_path, monkeypatch, caplog):
    """Several polls against a dead Redis log ONE error; recovering logs one INFO.

    The poll loop runs every second: repeating the ERROR on every poll would
    flood the log. The adapter logs the drop once and the recovery once.
    """
    config_dir = tmp_path / "cfg"
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(config_dir))
    _write_config(config_dir, "redis://127.0.0.1:6399/0")
    redis = FakeRedis()
    redis.fail_on = {"all"}
    _fake_redis_asyncio(monkeypatch, redis)

    async def scenario() -> None:
        from apps.api.server import install_pwnagent_worker_wiring

        engine = await _make_engine(tmp_path)
        manager = _FakeManager({"a": engine})
        agents_engine = create_async_engine(
            f"sqlite+aiosqlite:///{(tmp_path / 'agents.db').as_posix()}"
        )
        await AgentsStorage(agents_engine).create_table()
        app.state.agents_storage = AgentsStorage(agents_engine)
        worker = None
        try:
            worker = await install_pwnagent_worker_wiring(
                manager, hook_bus=_RecordingBus(), llm=object()
            )
            assert worker is not None
            lock = worker._turn_lock
            with caplog.at_level(logging.INFO, logger=LOCK_LOGGER):
                # Four polls in a row while Redis is dead: one ERROR, not four.
                for _ in range(4):
                    assert await lock.try_acquire("k", ttl_s=5) is True
                    await lock.release("k")
                errors = [r for r in caplog.records if r.levelno == logging.ERROR]
                assert len(errors) == 1
                # Redis comes back: one INFO on the first success, then silence.
                redis.fail_on = set()
                assert await lock.try_acquire("k", ttl_s=5) is True
                await lock.release("k")
                assert await lock.try_acquire("k", ttl_s=5) is True
                await lock.release("k")
                infos = [r for r in caplog.records if r.levelno == logging.INFO]
                assert len(infos) == 1
                assert "recovered" in infos[0].getMessage()
        finally:
            if worker is not None:
                await worker.stop()
            _cleanup_state()
            await engine.dispose()
            await agents_engine.dispose()

    asyncio.run(scenario())


def test_invalid_redis_url_and_absent_package_still_boot(tmp_path, monkeypatch, caplog):
    """A malformed URL (and a missing package) leave the app running in-process.

    ``redis`` is genuinely not installed in this environment; a bad URL also
    fails ``from_url``. Either way the seams fall back and the wiring returns
    a worker.
    """
    config_dir = tmp_path / "cfg"
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(config_dir))
    bad_url = "not-a-redis-url://nope"
    _write_config(config_dir, bad_url)
    monkeypatch.delitem(sys.modules, "redis.asyncio", raising=False)
    monkeypatch.delitem(sys.modules, "redis", raising=False)

    async def scenario() -> None:
        from apps.api.server import install_pwnagent_worker_wiring

        engine = await _make_engine(tmp_path)
        manager = _FakeManager({"a": engine})
        agents_engine = create_async_engine(
            f"sqlite+aiosqlite:///{(tmp_path / 'agents.db').as_posix()}"
        )
        agents = AgentsStorage(agents_engine)
        await agents.create_table()
        await agents.create_agent("orchestrator", name="Orchestrator", description="coord", enabled=True)
        app.state.agents_storage = agents
        worker = None
        try:
            worker = await install_pwnagent_worker_wiring(
                manager, hook_bus=_RecordingBus(), llm=_orchestrator_llm()
            )
            assert worker is not None
            # The Redis adapter is chosen (a URL is configured), and the worker's
            # turn still runs because the database decides.
            assert type(worker._turn_lock) is RedisTurnLock
            run_id = str((await HuntService(engine).create_run()).item["id"])
            await PwnAgentService(engine).enqueue_turn(run_id, trigger="manual")
            await worker._poll_once()
            turns = (await PwnAgentService(engine).list_turns(run_id)).item["turns"]
            assert [(t["trigger"], t["state"]) for t in turns] == [("manual", "done")]
        finally:
            if worker is not None:
                await worker.stop()
            _cleanup_state()
            await engine.dispose()
            await agents_engine.dispose()

    asyncio.run(scenario())
    messages = "\n".join(r.getMessage() for r in caplog.records)
    assert bad_url not in messages


def test_a_redis_that_never_answers_does_not_freeze_the_turn(tmp_path, monkeypatch):
    """A silent Redis (connection accepted, no reply) is bounded by the command timeout.

    The turn must still run: a stuck command is the same fail-open edge as a
    connection error, not a hang.
    """
    config_dir = tmp_path / "cfg"
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(config_dir))
    _write_config(config_dir, "redis://127.0.0.1:6399/0")
    redis = FakeRedis()
    redis.silent_on = {"all"}
    _fake_redis_asyncio(monkeypatch, redis)

    async def scenario() -> None:
        from apps.api.server import install_pwnagent_worker_wiring

        engine = await _make_engine(tmp_path)
        manager = _FakeManager({"a": engine})
        agents_engine = create_async_engine(
            f"sqlite+aiosqlite:///{(tmp_path / 'agents.db').as_posix()}"
        )
        agents = AgentsStorage(agents_engine)
        await agents.create_table()
        await agents.create_agent("orchestrator", name="Orchestrator", description="coord", enabled=True)
        app.state.agents_storage = agents
        worker = None
        try:
            worker = await install_pwnagent_worker_wiring(
                manager, hook_bus=_RecordingBus(), llm=_orchestrator_llm()
            )
            assert worker is not None
            # Shorten the command timeout for the test only; the default is 2 s.
            worker._turn_lock._command_timeout_s = 0.05
            run_id = str((await HuntService(engine).create_run()).item["id"])
            await PwnAgentService(engine).enqueue_turn(run_id, trigger="manual")
            started = time.monotonic()
            await worker._poll_once()
            elapsed = time.monotonic() - started
            turns = (await PwnAgentService(engine).list_turns(run_id)).item["turns"]
            assert [(t["trigger"], t["state"]) for t in turns] == [("manual", "done")]
            assert elapsed < 1.0  # bounded by the timeout, not the 3600 s sleep
        finally:
            if worker is not None:
                await worker.stop()
            _cleanup_state()
            await engine.dispose()
            await agents_engine.dispose()

    asyncio.run(scenario())


def test_redis_client_is_built_with_short_socket_timeouts(monkeypatch):
    """``from_url`` gets the connect and socket timeouts, so a silent server cannot hang it."""
    calls: list[dict[str, object]] = []

    class _RedisFactory:
        @staticmethod
        def from_url(url: str, **kwargs: object):
            calls.append(kwargs)
            return FakeRedis()

    module = types.ModuleType("redis.asyncio")
    module.Redis = _RedisFactory  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "redis.asyncio", module)

    lock = RedisTurnLock("redis://127.0.0.1:6399/0")
    presence = RedisPresence("redis://127.0.0.1:6399/0")

    async def scenario() -> None:
        assert await lock.try_acquire("k", ttl_s=1) is True
        await presence.mark_present("a", "p1")

    asyncio.run(scenario())
    # Both adapters build their client with the same short timeouts.
    assert [
        (seen.get("socket_connect_timeout"), seen.get("socket_timeout")) for seen in calls
    ] == [(COMMAND_TIMEOUT_S, COMMAND_TIMEOUT_S), (COMMAND_TIMEOUT_S, COMMAND_TIMEOUT_S)]
    assert COMMAND_TIMEOUT_S == 2.0


def test_aclose_of_a_silent_client_is_bounded_too(monkeypatch):
    """A close that never answers cannot block shutdown either."""

    class _SilentClose:
        async def set(self, name: str, value: str, *, nx: bool, px: int):
            return True

        async def publish(self, channel: str, message: str):
            return 1

        async def aclose(self) -> None:
            await asyncio.sleep(3600)

    lock = RedisTurnLock("redis://127.0.0.1:6399/0", client=_SilentClose(), command_timeout_s=0.05)
    presence = RedisPresence("redis://127.0.0.1:6399/0", client=_SilentClose(), command_timeout_s=0.05)

    async def scenario() -> None:
        started = time.monotonic()
        await lock.aclose()
        await presence.aclose()
        assert time.monotonic() - started < 1.0

    asyncio.run(scenario())


# ── Turn uniqueness is the DB's, with Redis down or dropping mid-way ────────


async def _two_workers_over_one_db(tmp_path):
    """Two workers over ONE ``hunt.db`` (the multi-process shape, one loop)."""
    engine = await _make_engine(tmp_path, "shared")
    agents_engine = create_async_engine(
        f"sqlite+aiosqlite:///{(tmp_path / 'agents.db').as_posix()}"
    )
    agents = AgentsStorage(agents_engine)
    await agents.create_table()
    await agents.create_agent("orchestrator", name="Orchestrator", description="coord", enabled=True)
    service_a = PwnAgentService(engine)
    service_b = PwnAgentService(engine)
    scope = ScopeConfig({"enabled": True, "in_scope": ["*"]})
    task_store = _NoopTaskStore()
    worker_a = PwnAgentWorker(
        service=service_a,
        hunt=HuntService(engine),
        agents=agents,
        get_scope=lambda: scope,
        llm=object(),
        config=PwnAgentConfig(),
        task_store=task_store,  # type: ignore[arg-type]
        session_manager=_FakeManager({"a": engine}),
    )
    worker_b = PwnAgentWorker(
        service=service_b,
        hunt=HuntService(engine),
        agents=agents,
        get_scope=lambda: scope,
        llm=object(),
        config=PwnAgentConfig(),
        task_store=task_store,  # type: ignore[arg-type]
        session_manager=_FakeManager({"a": engine}),
    )
    return engine, agents_engine, agents, worker_a, worker_b


def test_two_workers_do_not_run_the_same_turn_when_redis_is_down(tmp_path, monkeypatch):
    """Redis unreachable: the DB CAS still leaves exactly one winner per turn."""
    config_dir = tmp_path / "cfg"
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(config_dir))
    _write_config(config_dir, "redis://127.0.0.1:6399/0")
    redis = FakeRedis()
    redis.fail_on = {"all"}
    _fake_redis_asyncio(monkeypatch, redis)

    async def scenario() -> None:
        engine, agents_engine, _agents, worker_a, worker_b = await _two_workers_over_one_db(tmp_path)
        try:
            run_id = str((await HuntService(engine).create_run()).item["id"])
            await PwnAgentService(engine).enqueue_turn(run_id, trigger="manual")
            winners = await asyncio.gather(worker_a._service.claim_turn(), worker_b._service.claim_turn())
            claimed = [w for w in winners if w is not None]
            assert len(claimed) == 1
        finally:
            await engine.dispose()
            await agents_engine.dispose()

    asyncio.run(scenario())


def test_lock_ttl_expiry_does_not_allow_double_execution(tmp_path, monkeypatch):
    """A turn longer than the lock TTL: the lock expires, the DB still decides."""
    config_dir = tmp_path / "cfg"
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(config_dir))
    _write_config(config_dir, "redis://127.0.0.1:6399/0")
    redis = FakeRedis()
    _fake_redis_asyncio(monkeypatch, redis)

    lock = RedisTurnLock("redis://127.0.0.1:6399/0")

    async def scenario() -> None:
        engine = await _make_engine(tmp_path, "ttl")
        try:
            first = await lock.try_acquire("k", ttl_s=0.05)
            assert first is True
            await asyncio.sleep(0.1)  # the lock's TTL has now expired
            # The key is expired in Redis: a second acquire succeeds (the lock
            # does not block a newcomer after expiry).
            assert await lock.try_acquire("k", ttl_s=0.05) is True

            # Holding *two* lock winners still leaves exactly one DB claim.
            run_id = str((await HuntService(engine).create_run()).item["id"])
            await PwnAgentService(engine).enqueue_turn(run_id, trigger="manual")
            a, b = await asyncio.gather(
                PwnAgentService(engine).claim_turn(), PwnAgentService(engine).claim_turn()
            )
            claimed = [c for c in (a, b) if c is not None]
            assert len(claimed) == 1
        finally:
            await engine.dispose()

    asyncio.run(scenario())


def test_late_release_does_not_delete_another_holders_lock(tmp_path, monkeypatch):
    """A late release (after TTL expiry + re-acquire) leaves the new holder's lock."""
    config_dir = tmp_path / "cfg"
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(config_dir))
    _write_config(config_dir, "redis://127.0.0.1:6399/0")
    redis = FakeRedis()
    _fake_redis_asyncio(monkeypatch, redis)

    lock_a = RedisTurnLock("redis://127.0.0.1:6399/0")
    lock_b = RedisTurnLock("redis://127.0.0.1:6399/0")

    async def scenario() -> None:
        assert await lock_a.try_acquire("k", ttl_s=0.05) is True
        await asyncio.sleep(0.1)  # A's TTL expired
        assert await lock_b.try_acquire("k", ttl_s=10) is True  # B holds it now
        b_token = redis.set_calls[-1][1]
        await lock_a.release("k")  # A's late release: must NOT delete B's key
        assert redis.store["k"][0] == b_token
        await lock_b.release("k")

    asyncio.run(scenario())


def test_redis_dropping_mid_way_keeps_one_winner(tmp_path, monkeypatch, caplog):
    """Redis drops after granting a key: the release does not raise, the key expires by TTL."""
    config_dir = tmp_path / "cfg"
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(config_dir))
    _write_config(config_dir, "redis://127.0.0.1:6399/0")
    redis = FakeRedis()
    _fake_redis_asyncio(monkeypatch, redis)

    lock = RedisTurnLock("redis://127.0.0.1:6399/0")

    async def scenario() -> None:
        assert await lock.try_acquire("k", ttl_s=10) is True
        redis.fail_on = {"all"}  # Redis goes down mid-way (before the release)
        with caplog.at_level(logging.ERROR, logger=LOCK_LOGGER):
            await lock.release("k")  # must not raise, logs the failed release
        errs = [r.getMessage() for r in caplog.records if r.levelno == logging.ERROR]
        assert any("TurnLock release" in message for message in errs)
        assert "k" in redis.store

    asyncio.run(scenario())


def test_the_lock_is_free_while_the_claimed_turn_runs(tmp_path, monkeypatch):
    """The lock covers the claim attempt ONLY: it is released before the turn runs.

    A long turn in one process must not block another run's claims: while the
    turn body runs, the lock is already free and a second acquire wins.
    """
    config_dir = tmp_path / "cfg"
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(config_dir))
    _write_config(config_dir, "redis://127.0.0.1:6399/0")
    redis = FakeRedis()
    _fake_redis_asyncio(monkeypatch, redis)

    observations: list[bool] = []

    class _ProbeWorker(PwnAgentWorker):
        async def _run_claimed_turn(self, turn, *, session_name):  # noqa: ANN001
            # Inside the turn: the lock must already be released.
            lock = self._turn_lock
            observations.append(await lock.try_acquire(self._turn_lock_key(session_name), ttl_s=5))
            await lock.release(self._turn_lock_key(session_name))
            await super()._run_claimed_turn(turn, session_name=session_name)

    async def scenario() -> None:
        from apps.api.server import install_pwnagent_worker_wiring

        engine = await _make_engine(tmp_path)
        manager = _FakeManager({"a": engine})
        agents_engine = create_async_engine(
            f"sqlite+aiosqlite:///{(tmp_path / 'agents.db').as_posix()}"
        )
        agents = AgentsStorage(agents_engine)
        await agents.create_table()
        await agents.create_agent("orchestrator", name="Orchestrator", description="coord", enabled=True)
        app.state.agents_storage = agents
        worker = None
        try:
            worker = await install_pwnagent_worker_wiring(
                manager, hook_bus=_RecordingBus(), llm=_orchestrator_llm()
            )
            assert worker is not None
            probe = _ProbeWorker(
                service=worker._service,
                hunt=worker._hunt,
                agents=worker._agents,
                get_scope=worker._get_scope,
                llm=worker._llm,
                config=worker._config,
                task_store=worker._task_store,
                session_manager=worker._session_manager,
                turn_lock=worker._turn_lock,
            )
            run_id = str((await HuntService(engine).create_run()).item["id"])
            await PwnAgentService(engine).enqueue_turn(run_id, trigger="manual")
            await probe._poll_once()
            turns = (await PwnAgentService(engine).list_turns(run_id)).item["turns"]
            assert [(t["trigger"], t["state"]) for t in turns] == [("manual", "done")]
            # A second acquire inside the turn body succeeded: the lock was free.
            assert observations == [True]
        finally:
            if worker is not None:
                await worker.stop()
            _cleanup_state()
            await engine.dispose()
            await agents_engine.dispose()

    asyncio.run(scenario())


def test_the_turn_lock_ttl_is_short_enough_for_a_claim_attempt():
    """The lock is held only for ``claim_turn``: its TTL is seconds, not a turn's length."""
    assert TURN_LOCK_TTL_S == 5.0


# ── Seams are shared across the per-session worker rebuild, closed on shutdown ─


def test_seams_are_shared_across_session_switch_and_closed_on_shutdown(tmp_path, monkeypatch):
    """Session switch rebuilds the worker but NOT the seams; shutdown closes them."""
    config_dir = tmp_path / "cfg"
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(config_dir))
    _write_config(config_dir, "redis://127.0.0.1:6399/0")
    redis = FakeRedis()
    _fake_redis_asyncio(monkeypatch, redis)

    async def scenario() -> None:
        from apps.api.server import close_pwnagent_worker_wiring, install_pwnagent_worker_wiring

        engine_a = await _make_engine(tmp_path, "a")
        engine_b = await _make_engine(tmp_path, "b")
        manager = _FakeManager({"a": engine_a, "b": engine_b})
        agents_engine = create_async_engine(
            f"sqlite+aiosqlite:///{(tmp_path / 'agents.db').as_posix()}"
        )
        await AgentsStorage(agents_engine).create_table()
        app.state.agents_storage = AgentsStorage(agents_engine)
        worker_b = None
        try:
            worker_a = await install_pwnagent_worker_wiring(
                manager, hook_bus=_RecordingBus(), llm=object()
            )
            assert worker_a is not None
            lock_before = app.state.pwnagent_turn_lock
            presence_before = app.state.pwnagent_presence

            manager.active_name = "b"
            manager.task_store = _NoopTaskStore()
            await manager._on_session_change("b")
            worker_b = app.state.pwnagent_worker

            assert (
                worker_b is not worker_a,
                worker_b._turn_lock is lock_before,
                app.state.pwnagent_turn_lock is lock_before,
                app.state.pwnagent_presence is presence_before,
            ) == (True, True, True, True)
            # Still open: no close happened on the switch (no client even built yet).
            assert redis.closed == 0

            # Use both adapters so their lazy clients exist, then close.
            assert await lock_before.try_acquire("k", ttl_s=5) is True
            await presence_before.mark_present("a", "p1")
            assert redis.set_calls != [] and redis.published != []

            await close_pwnagent_worker_wiring()
            # The clients were closed once each (turn lock client + presence client).
            assert redis.closed == 2
            assert not hasattr(app.state, "pwnagent_turn_lock")
            assert not hasattr(app.state, "pwnagent_presence")
            # Idempotent second call is a no-op.
            await close_pwnagent_worker_wiring()
            assert redis.closed == 2
        finally:
            if worker_b is not None:
                await worker_b.stop()
            _cleanup_state()
            await engine_a.dispose()
            await engine_b.dispose()
            await agents_engine.dispose()

    asyncio.run(scenario())


def test_build_turn_lock_and_presence_honor_redis_url():
    """The seam builders (used by the wiring) pick Redis only when a URL is set."""
    assert isinstance(build_turn_lock(PwnAgentConfig()), InProcessTurnLock)
    assert type(build_turn_lock(PwnAgentConfig(redis_url="redis://x"))) is RedisTurnLock


@pytest.mark.parametrize("redis_url", ["", "redis://127.0.0.1:6399/0"])
def test_wiring_builds_exactly_one_pair_of_seams_per_install(tmp_path, monkeypatch, redis_url):
    """Installing twice (idempotent wiring) never builds a second pair."""
    config_dir = tmp_path / "cfg"
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(config_dir))
    _write_config(config_dir, redis_url)
    redis = FakeRedis()
    _fake_redis_asyncio(monkeypatch, redis)

    async def scenario() -> None:
        from apps.api.server import install_pwnagent_worker_wiring

        engine = await _make_engine(tmp_path)
        manager = _FakeManager({"a": engine})
        agents_engine = create_async_engine(
            f"sqlite+aiosqlite:///{(tmp_path / 'agents.db').as_posix()}"
        )
        await AgentsStorage(agents_engine).create_table()
        app.state.agents_storage = AgentsStorage(agents_engine)
        try:
            first = await install_pwnagent_worker_wiring(
                manager, hook_bus=_RecordingBus(), llm=object()
            )
            lock = app.state.pwnagent_turn_lock
            presence = app.state.pwnagent_presence
            second = await install_pwnagent_worker_wiring(
                manager, hook_bus=_RecordingBus(), llm=object()
            )
            assert (
                second is first,
                app.state.pwnagent_turn_lock is lock,
                app.state.pwnagent_presence is presence,
            ) == (True, True, True)
        finally:
            if app.state.pwnagent_worker is not None:
                await app.state.pwnagent_worker.stop()
            _cleanup_state()
            await engine.dispose()
            await agents_engine.dispose()

    asyncio.run(scenario())


# ── Keys are qualified by the hunt.db, not the bare session name ────────────


def test_session_key_and_lock_key_qualify_by_the_database_path(tmp_path):
    """Two same-named sessions in different homes must not share a key or channel."""
    assert session_key("a", "/home/eric/.pwnproxy/sessions/a/hunt.db") == (
        "a:" + _sha12("/home/eric/.pwnproxy/sessions/a/hunt.db")
    )
    # Same name, different database -> different key; the path is not in clear.
    one = session_key("a", "/home/one/sessions/a/hunt.db")
    two = session_key("a", "/home/two/sessions/a/hunt.db")
    assert one != two
    assert "/home/one" not in one and "hunt.db" not in one
    # No path -> bare name (backwards compatible).
    assert session_key("a") == "a"


def _sha12(text: str) -> str:
    import hashlib

    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]


def test_two_installations_with_a_same_named_session_do_not_contend(tmp_path, monkeypatch):
    """The lock key of the worker includes the hunt.db digest, not just the session name."""
    config_dir = tmp_path / "cfg"
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(config_dir))
    _write_config(config_dir, "redis://127.0.0.1:6399/0")
    redis = FakeRedis()
    _fake_redis_asyncio(monkeypatch, redis)

    async def scenario() -> None:
        engines = {}
        for home in ("one", "two"):
            sub = tmp_path / home
            sub.mkdir()
            engine = create_async_engine(
                f"sqlite+aiosqlite:///{(sub / 'hunt.db').as_posix()}"
            )
            await HuntStorage(engine).create_table()
            await PwnAgentStorage(engine).create_table()
            engines[home] = engine
        agents_engine = create_async_engine(
            f"sqlite+aiosqlite:///{(tmp_path / 'agents.db').as_posix()}"
        )
        agents = AgentsStorage(agents_engine)
        await agents.create_table()
        scope = ScopeConfig({"enabled": True, "in_scope": ["*"]})
        lock_one = RedisTurnLock("redis://127.0.0.1:6399/0")
        lock_two = RedisTurnLock("redis://127.0.0.1:6399/0")
        workers = []
        for home, engine in engines.items():
            workers.append(
                PwnAgentWorker(
                    service=PwnAgentService(engine),
                    hunt=HuntService(engine),
                    agents=agents,
                    get_scope=lambda scope=scope: scope,
                    llm=object(),
                    config=PwnAgentConfig(),
                    task_store=_NoopTaskStore(),  # type: ignore[arg-type]
                    session_manager=_FakeManager({"a": engine}),
                    turn_lock=lock_one if home == "one" else lock_two,
                )
            )
        try:
            key_one = workers[0]._turn_lock_key("a")
            key_two = workers[1]._turn_lock_key("a")
            assert key_one != key_two
            # Both sessions hold their own key at once: no contention.
            assert await lock_one.try_acquire(key_one, ttl_s=5) is True
            assert await lock_two.try_acquire(key_two, ttl_s=5) is True
            assert set(redis.store) == {key_one, key_two}
        finally:
            await lock_one.release(workers[0]._turn_lock_key("a"))
            await lock_two.release(workers[1]._turn_lock_key("a"))
            for engine in engines.values():
                await engine.dispose()
            await agents_engine.dispose()

    asyncio.run(scenario())


def test_turn_lock_protocol_has_aclose():
    """``TurnLock`` is a Protocol with the three methods the wiring calls."""
    assert {"try_acquire", "release", "aclose"} <= set(TurnLock.__protocol_attrs__)  # type: ignore[attr-defined]
