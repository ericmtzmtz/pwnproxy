"""Contract tests for :mod:`pwnproxy.services.pwnagent.presence` (D16, lote F).

Real in-memory behaviour (time is fabricated through the injected clock,
never slept) plus a hand-written Redis double implementing only
``publish``. No ``fakeredis``, no new dependency.

Premise for the "absent package" test: the ``redis`` package is genuinely
not installed in this environment (D16: it is not installed in this
change), so the adapter with a configured URL and no injected client
publishes through a lazy import that fails for real -- and must keep
serving from its own memory. Nothing about ``ImportError`` is mocked.
"""

from __future__ import annotations

import logging

import pytest

from pwnproxy.services.pwnagent.config import PwnAgentConfig
from pwnproxy.services.pwnagent.presence import (
    InProcessPresence,
    RedisPresence,
    build_presence,
)

PRESENCE_LOGGER = "pwnproxy.services.pwnagent.presence"
SESSION = "session-a"


class FakeClock:
    """Mutable monotonic clock: tests advance time instead of sleeping."""

    def __init__(self, now: float = 1_000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


class FakeRedisClient:
    """Stand-in for the ``publish`` slice of ``redis.asyncio``; records every call."""

    def __init__(self, *, fail: bool = False) -> None:
        self.published: list[tuple[str, str]] = []
        self.fail = fail

    async def publish(self, channel: str, message: str) -> int:
        if self.fail:
            raise RuntimeError("redis is down")
        self.published.append((channel, message))
        return 1


def _errors(caplog) -> list[str]:
    return [r.getMessage() for r in caplog.records if r.levelno == logging.ERROR]


class TestInProcessPresence:
    @pytest.mark.asyncio
    async def test_marking_twice_does_not_duplicate(self):
        presence = InProcessPresence(clock=FakeClock())
        await presence.mark_present(SESSION, "alice")
        await presence.mark_present(SESSION, "alice")
        assert await presence.list_present(SESSION) == ["alice"]

    @pytest.mark.asyncio
    async def test_two_participants_in_one_session_are_both_listed_sorted(self):
        presence = InProcessPresence(clock=FakeClock())
        await presence.mark_present(SESSION, "bob")
        await presence.mark_present(SESSION, "alice")
        assert await presence.list_present(SESSION) == ["alice", "bob"]

    @pytest.mark.asyncio
    async def test_sessions_are_isolated_and_unknown_session_is_empty(self):
        presence = InProcessPresence(clock=FakeClock())
        await presence.mark_present(SESSION, "alice")
        assert await presence.list_present("session-b") == []
        assert await presence.list_present(SESSION) == ["alice"]

    @pytest.mark.asyncio
    async def test_expired_mark_disappears_and_refreshed_one_survives(self):
        clock = FakeClock()
        presence = InProcessPresence(clock=clock)  # default window: 90 s
        await presence.mark_present(SESSION, "alice")
        await presence.mark_present(SESSION, "bob")
        clock.now += 80  # both marks are 80 s old: still inside the window
        await presence.mark_present(SESSION, "bob")  # refresh bob only
        clock.now += 20  # alice: 100 s (expired); bob: 20 s (fresh)
        assert await presence.list_present(SESSION) == ["bob"]

    def test_non_positive_window_is_rejected(self):
        with pytest.raises(ValueError, match="presence window"):
            InProcessPresence(window_s=0)


class TestRedisPresence:
    @pytest.mark.asyncio
    async def test_absent_redis_package_keeps_serving_from_local_memory(self, caplog):
        # Honest premise (see module docstring): ``redis`` is not installed,
        # no client injected -- publishing must not raise, and the roster
        # still comes from this process's memory.
        presence = RedisPresence("redis://127.0.0.1:6399/0")
        with caplog.at_level(logging.ERROR, logger=PRESENCE_LOGGER):
            await presence.mark_present(SESSION, "alice")
            assert await presence.list_present(SESSION) == ["alice"]
        errors = _errors(caplog)
        assert errors != []
        assert any("pwnagent:presence:session-a" in message for message in errors)

    @pytest.mark.asyncio
    async def test_mark_publishes_channel_and_payload_and_reads_local_memory(self):
        client = FakeRedisClient()
        presence = RedisPresence("redis://127.0.0.1:6379/0", client=client)
        await presence.mark_present(SESSION, "alice")
        assert client.published == [
            (
                "pwnagent:presence:session-a",
                '{"participant_id": "alice", "session_name": "session-a"}',
            )
        ]
        # The readable truth is the local copy: listing works without Redis
        # ever being asked to store or return a roster.
        assert await presence.list_present(SESSION) == ["alice"]

    @pytest.mark.asyncio
    async def test_failed_publish_never_blocks_the_local_mark(self, caplog):
        client = FakeRedisClient(fail=True)
        presence = RedisPresence("redis://127.0.0.1:6379/0", client=client)
        with caplog.at_level(logging.ERROR, logger=PRESENCE_LOGGER):
            await presence.mark_present(SESSION, "alice")  # must not raise
        assert client.published == []
        assert await presence.list_present(SESSION) == ["alice"]
        errors = _errors(caplog)
        assert any(
            "pwnagent:presence:session-a" in message and "RuntimeError" in message
            for message in errors
        )


class TestBuildPresence:
    def test_empty_redis_url_builds_the_in_process_presence(self):
        assert isinstance(build_presence(PwnAgentConfig()), InProcessPresence)

    def test_configured_redis_url_builds_the_redis_adapter(self):
        presence = build_presence(PwnAgentConfig(redis_url="redis://127.0.0.1:6379/0"))
        assert isinstance(presence, RedisPresence)
