"""``TurnLock`` seam (D16): an optional cross-process accelerator, never the truth.

Turn exclusion does NOT come from this module. It already lives in
``hunt.db``: :meth:`PwnAgentService.claim_turn
<pwnproxy.services.pwnagent.service.PwnAgentService.claim_turn>` performs a
conditional ``UPDATE ... WHERE id = ? AND state = 'queued'`` and checks the
rowcount, so two concurrent claims of the same turn leave exactly one winner
(the unique-index / CAS story of D3). That guarantee holds with one process
and with many, Redis or no Redis.

What this seam adds is only noise reduction once several processes share one
``hunt.db``: a best-effort lock try-acquire around a claim attempt, so the
losing processes do not all hammer the same conditional UPDATE at once. If
the lock says "someone else has it", the caller can skip the attempt this
poll; correctness never depends on that answer. The lock is held for the
claim attempt ONLY -- never for the turn that the claim started -- so a long
turn in one process cannot block another run's claims for its whole duration.

Two implementations, selected by ``[pwnagent] redis_url``
(:func:`build_turn_lock`):

* :class:`InProcessTurnLock` -- the default (``redis_url == ""``). An
  in-memory per-process lock: two asyncio tasks in this process asking for
  the same key get exactly one winner, until release or TTL expiry. It does
  not coordinate between processes -- with a single process (the only setup
  today) that coordination is unnecessary.
* :class:`RedisTurnLock` -- an accelerator for multi-process setups.
  Acquire is ``SET key token NX PX <ttl>``; release is a Lua script that
  deletes the key only if it still holds our token, so a late release
  cannot delete a lock someone else re-acquired after our TTL expired.
  Every failure -- the ``redis`` package not installed, a bad URL, a
  connection/command error, a command that never answers -- is logged
  (naming the operation, the key and the exception) and that single call
  falls back to the in-process lock. Fail-open: Redis trouble never raises
  into the caller.

The interface is a :class:`Protocol` rather than an ABC because implementations
share no state or behaviour to inherit: callers depend on exactly three methods
(``try_acquire``, ``release``, ``aclose``), and the in-process / Redis pair are
independent classes that happen to satisfy the same shape.

The ``redis.asyncio`` import is lazy and dynamic
(:func:`importlib.import_module` inside the client builder): the package is
an optional dependency that this change deliberately does not install, so a
static import would be unresolvable both at runtime and for the type checker
while the package is absent. Constructing the client never connects; the
first command does, and its failure is what triggers the fallback. The client
is built with :data:`COMMAND_TIMEOUT_S` connect and socket timeouts, and every
command -- including ``aclose`` -- is additionally bounded by an
:func:`asyncio.wait_for` at :data:`COMMAND_TIMEOUT_S`: a Redis that accepts
the connection and then goes silent must not freeze the poll loop.

Built by ``install_pwnagent_worker_wiring`` (``apps/api/server.py``) once per
process and shared by every worker it builds; the worker takes it around its
``claim_turn`` call only.
"""

from __future__ import annotations

import asyncio
import importlib
import logging
import time
import uuid
from collections.abc import Callable
from typing import Any, Protocol

from pwnproxy.services.pwnagent.config import PwnAgentConfig

logger = logging.getLogger(__name__)

#: Upper bound in seconds for one Redis command (and for the client's connect
#: and socket timeouts). The whole point of this seam is that it never makes
#: the poll loop wait on a stuck Redis: a command that has not answered by
#: then is treated exactly like a command error (log + fall back).
COMMAND_TIMEOUT_S = 2.0

# Delete the key only while it still carries our token: after our TTL has
# expired another process may hold the same key, and releasing must not
# delete theirs.
_RELEASE_SCRIPT = """
if redis.call('get', KEYS[1]) == ARGV[1] then
    return redis.call('del', KEYS[1])
else
    return 0
end
""".strip()


class TurnLock(Protocol):
    """A best-effort, expiring lock by key. Accelerator only -- see module docstring."""

    async def try_acquire(self, key: str, *, ttl_s: float) -> bool:
        """Try to take ``key`` for ``ttl_s`` seconds; ``False`` if already held.

        A non-positive ``ttl_s`` never acquires (returns ``False``): there is
        no meaningful lock to grant, in either implementation.
        """
        ...

    async def release(self, key: str) -> None:
        """Release ``key`` if this lock holds it; a no-op otherwise."""
        ...

    async def aclose(self) -> None:
        """Close any underlying client (app shutdown); no-op for the in-process lock."""
        ...


class InProcessTurnLock:
    """Per-process lock: correct between asyncio tasks, blind across processes.

    ``try_acquire`` contains no ``await`` between the check and the set, so
    concurrent tasks in one event loop cannot interleave inside it: exactly
    one of them wins a given key. Expiry is lazy -- stale entries are dropped
    on the next acquire; no background cleanup task exists.

    Args:
        clock: Monotonic time source in seconds (injectable for tests).
    """

    def __init__(self, *, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._held_until: dict[str, float] = {}

    async def try_acquire(self, key: str, *, ttl_s: float) -> bool:
        if ttl_s <= 0:
            return False
        now = self._clock()
        self._drop_expired(now)
        if key in self._held_until:
            return False
        self._held_until[key] = now + ttl_s
        return True

    async def release(self, key: str) -> None:
        self._held_until.pop(key, None)

    async def aclose(self) -> None:
        """Nothing to close: the lock is a dict in this process's memory."""
        self._held_until.clear()

    def _drop_expired(self, now: float) -> None:
        expired = [held for held, until in self._held_until.items() if until <= now]
        for held in expired:
            del self._held_until[held]


class _RedisClient(Protocol):
    """The slice of ``redis.asyncio.Redis`` this adapter actually calls."""

    async def set(self, name: str, value: str, *, nx: bool, px: int) -> Any:
        """``SET`` -- returns a truthy value when the key was set, falsy (``None``) otherwise."""
        ...

    async def eval(self, script: str, numkeys: int, *keys_and_args: str) -> Any:
        """``EVAL`` -- run the release script."""
        ...


class RedisTurnLock:
    """Redis-backed lock with fail-open fallback to :class:`InProcessTurnLock`.

    Args:
        redis_url: ``redis://`` URL handed to ``redis.asyncio``. Never logged
            (it may embed credentials).
        client: An already-built client (or test double) implementing
            :class:`_RedisClient`. When given, it is used as-is and the lazy
            import never happens; otherwise the real client is built on first
            use.
        fallback: Lock used for any single call Redis cannot serve. Defaults
            to a fresh :class:`InProcessTurnLock`.
        command_timeout_s: Upper bound for one Redis command, in seconds.
    """

    def __init__(
        self,
        redis_url: str,
        *,
        client: _RedisClient | None = None,
        fallback: TurnLock | None = None,
        command_timeout_s: float = COMMAND_TIMEOUT_S,
    ) -> None:
        self._redis_url = redis_url
        self._client: _RedisClient | None = client
        self._fallback: TurnLock = fallback if fallback is not None else InProcessTurnLock()
        self._command_timeout_s = command_timeout_s
        # key -> ownership token for locks Redis granted us. Entries whose
        # TTL lapsed are pruned on acquire (tracked alongside their expiry).
        self._tokens: dict[str, tuple[str, float]] = {}
        #: ``True`` while Redis is failing. Kept so a 1 s poll loop logs the
        #: failure ONCE (at the drop) instead of an ERROR every poll; the
        #: recovery is logged once too, by whoever calls next.
        self._redis_down = False

    async def try_acquire(self, key: str, *, ttl_s: float) -> bool:
        if ttl_s <= 0:
            return False
        client = self._get_client("try_acquire", key)
        if client is None:
            return await self._fallback.try_acquire(key, ttl_s=ttl_s)
        self._drop_expired_tokens()
        token = uuid.uuid4().hex
        try:
            # redis-py answers True when the NX set landed, None when the key
            # was already taken -- ``bool(...)`` normalises b"OK" too.
            acquired = await self._command(
                client.set(key, token, nx=True, px=max(1, round(ttl_s * 1000)))
            )
        except Exception as exc:  # fail-open edge (D16): log and use the local lock for this call
            self._log_failure("try_acquire", key, exc)
            return await self._fallback.try_acquire(key, ttl_s=ttl_s)
        self._note_recovery("try_acquire", key)
        if not acquired:
            return False
        self._tokens[key] = (token, time.monotonic() + ttl_s)
        return True

    async def release(self, key: str) -> None:
        entry = self._tokens.pop(key, None)
        if entry is not None:
            token, _expires_at = entry
            client = self._get_client("release", key)
            if client is not None:
                try:
                    await self._command(client.eval(_RELEASE_SCRIPT, 1, key, token))
                except Exception as exc:  # fail-open edge (D16): the TTL is the backstop
                    self._log_failure("release", key, exc)
                else:
                    self._note_recovery("release", key)
        # Harmless when Redis granted the lock (the fallback holds nothing for
        # this key); essential when this key was acquired via the fallback.
        await self._fallback.release(key)

    async def aclose(self) -> None:
        """Close the Redis client, if one was ever built (app shutdown).

        Best effort: a client whose transport is already gone must not raise
        out of a shutdown path, and a close that never answers is bounded by
        the command timeout like any other command. The client reference is
        dropped either way, so a later call rebuilds from ``redis_url``
        instead of reusing a dead one.
        """
        client = self._client
        self._client = None
        if client is not None:
            close = getattr(client, "aclose", None)
            if close is not None:
                try:
                    await self._command(close())
                except Exception as exc:  # fail-open edge (D16): closing is cleanup, never a failure
                    logger.error(
                        "TurnLock aclose failed (%s: %s); the client is dropped anyway",
                        type(exc).__name__,
                        exc,
                    )
        await self._fallback.aclose()

    async def _command(self, coro: Any) -> Any:
        """Await one Redis command, bounded by ``command_timeout_s``.

        Wraps the *coroutine* rather than trusting the client's own socket
        timeout: a client that accepts the connection and then goes silent
        must not hold the poll loop. A ``TimeoutError`` raised by the wait is
        the same fail-open edge as a connection error (the caller logs it and
        falls back).
        """
        return await asyncio.wait_for(coro, timeout=self._command_timeout_s)

    def _log_failure(self, operation: str, key: str, exc: BaseException) -> None:
        """Record a Redis failure, once per outage (see ``_redis_down``)."""
        if self._redis_down:
            return
        self._redis_down = True
        logger.error(
            "TurnLock %s for key %r failed in Redis (%s: %s); "
            "falling back to the in-process lock (further failures are silent until it recovers)",
            operation,
            key,
            type(exc).__name__,
            exc,
        )

    def _note_recovery(self, operation: str, key: str) -> None:
        """Record that Redis answered again, once, after an outage."""
        if not self._redis_down:
            return
        self._redis_down = False
        logger.info("TurnLock %s for key %r recovered: Redis answered again", operation, key)

    def _get_client(self, operation: str, key: str) -> _RedisClient | None:
        """The cached/injected client, building the real one lazily on first use.

        Returns ``None`` -- after logging -- when the client cannot be built
        (package absent, unusable URL): the caller then serves this one call
        from the fallback. A failed build is not cached, so a later call
        retries instead of pinning a transient failure, and its repeat is
        silent until the build succeeds again.
        """
        if self._client is not None:
            return self._client
        try:
            redis_asyncio = importlib.import_module("redis.asyncio")
            self._client = redis_asyncio.Redis.from_url(
                self._redis_url,
                decode_responses=True,
                socket_connect_timeout=self._command_timeout_s,
                socket_timeout=self._command_timeout_s,
            )
        except Exception as exc:  # fail-open edge (D16): import or construction failure
            self._log_failure(operation, key, exc)
            return None
        self._note_recovery(operation, key)
        return self._client

    def _drop_expired_tokens(self) -> None:
        now = time.monotonic()
        expired = [held for held, (_token, until) in self._tokens.items() if until <= now]
        for held in expired:
            del self._tokens[held]


def build_turn_lock(config: PwnAgentConfig) -> TurnLock:
    """Pick the ``TurnLock`` implementation for ``config`` (D16).

    Empty ``redis_url`` (the default) builds the in-process lock; a configured
    URL builds the Redis adapter (which still falls back per call when Redis
    cannot serve).
    """
    if not config.redis_url:
        return InProcessTurnLock()
    return RedisTurnLock(config.redis_url)
