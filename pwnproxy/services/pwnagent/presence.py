"""``Presence`` seam (D16): who is connected/active right now, per session.

Presence is ephemeral state -- "this participant was seen a moment ago" -- and
is deliberately NOT the ``hunt_participants`` catalog in ``hunt.db`` (that
table answers "who may participate, in which role", a durable fact). Nothing
here is persisted; the truth, such as it is, lives in each process's own
memory.

A mark means "this participant just did something" (a REST write attributed
to them by the ``X-PwnAgent-Participant`` header); it is never a blanket
"everyone in the catalog is here" sweep. See :func:`presence_key` for how a
session is named on the wire: two sessions that share a name but not their
``hunt.db`` must not share a channel.

That inverts the usual adapter shape on purpose, exactly as D16 words it
("pub/sub of presence", not "a presence store"):

* :meth:`InProcessPresence.mark_present` records ``participant_id`` under the
  session key with the current time; re-marking refreshes it instead of
  duplicating it.
* :meth:`InProcessPresence.list_present` returns the participants marked
  within the last :data:`PRESENCE_WINDOW_S` seconds (90 s: long enough that
  sporadic participant-tagged writes do not flap the roster, short enough
  that a closed laptop drops out within a couple of minutes). Expired
  entries are filtered -- and pruned -- at read time; there is no background
  cleanup task.
* :class:`RedisPresence` keeps that same in-memory copy as its ONLY copy.
  ``mark_present`` additionally publishes a best-effort JSON message on the
  ``pwnagent:presence:<key>`` channel so other processes running this class
  can learn about the mark and refresh their own copies. ``list_present``
  NEVER reads Redis: the local memory is the answer, even while Redis is
  down. Publication failures (package absent, bad URL, connection/command
  error, a command that never answers) are logged naming the channel and
  swallowed -- the local mark, made first, is the truth and is never rolled
  back.

Only the publishing side is implemented in this lote. The subscribing side
(a background task that receives other processes' messages, with a
start/stop lifecycle tied to the app lifespan) has no meaning without
someone wiring that lifecycle, which is integration work (lote G or later),
not part of this seam. Until then a second process would simply not hear
about the first one's marks; each still lists its own correctly.

The ``redis.asyncio`` import follows the same lazy, dynamic pattern as
:mod:`pwnproxy.services.pwnagent.turn_lock`: the package is optional and not
installed by this change, so it is imported inside the client builder,
wrapped so any failure logs and falls back instead of raising. The client is
built with :data:`COMMAND_TIMEOUT_S` connect and socket timeouts and every
command -- including ``aclose`` -- is bounded by an :func:`asyncio.wait_for`
at the same value: a silent Redis must not freeze the request that merely
wanted to mark a participant present.

Built by ``install_pwnagent_worker_wiring`` (``apps/api/server.py``) once per
process; ``_participant_for_write`` in
``pwnproxy/transport/rest/pwnagent.py`` marks the participant a write names.
"""

from __future__ import annotations

import asyncio
import hashlib
import importlib
import json
import logging
import time
from collections.abc import Callable
from typing import Any, Protocol

from pwnproxy.services.pwnagent.config import PwnAgentConfig

logger = logging.getLogger(__name__)

#: How long a mark stays visible without a refresh, in seconds (see module docstring).
PRESENCE_WINDOW_S = 90.0

#: Upper bound in seconds for one Redis command, mirroring
#: :data:`pwnproxy.services.pwnagent.turn_lock.COMMAND_TIMEOUT_S`. Duplicated
#: rather than imported to keep the two seams independent.
COMMAND_TIMEOUT_S = 2.0


def session_key(session_name: str, db_path: str | None = None) -> str:
    """The presence key for a session: its name, qualified by its ``hunt.db``.

    A bare session name is not unique across installations -- two processes
    using the same Redis with a session of the same name in different homes
    would share a roster. When *db_path* is given, a short digest of its
    absolute path is appended (``<name>:<digest12>``) so the channel is tied
    to the database it describes, without ever writing the path in clear.
    """
    if not db_path:
        return session_name
    digest = hashlib.sha256(str(db_path).encode("utf-8")).hexdigest()[:12]
    return f"{session_name}:{digest}"


class Presence(Protocol):
    """Ephemeral per-session presence roster. See the module docstring for the truth model."""

    async def mark_present(self, session_name: str, participant_id: str) -> None:
        """Record that ``participant_id`` was just seen in ``session_name`` (refreshing any prior mark)."""
        ...

    async def list_present(self, session_name: str) -> list[str]:
        """Participant ids seen within the window for ``session_name``, sorted; ``[]`` when none."""
        ...

    async def aclose(self) -> None:
        """Close any underlying client (app shutdown); no-op for the in-memory roster."""
        ...


class InProcessPresence:
    """In-memory presence roster: ``session_key -> {participant_id: last_seen}``.

    Args:
        window_s: Visibility window in seconds; a mark older than this is
            expired. Must be positive.
        clock: Monotonic time source in seconds (injectable for tests).

    Raises:
        ValueError: ``window_s`` is not positive.
    """

    def __init__(
        self,
        *,
        window_s: float = PRESENCE_WINDOW_S,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if window_s <= 0:
            raise ValueError(f"presence window must be positive, got {window_s!r}")
        self._window_s = window_s
        self._clock = clock
        self._seen: dict[str, dict[str, float]] = {}

    async def mark_present(self, session_name: str, participant_id: str) -> None:
        self._seen.setdefault(session_name, {})[participant_id] = self._clock()

    async def list_present(self, session_name: str) -> list[str]:
        entries = self._seen.get(session_name)
        if not entries:
            return []
        now = self._clock()
        fresh = [participant for participant, seen_at in entries.items() if now - seen_at < self._window_s]
        # Prune at read time: drop the expired ids (and the scope when empty)
        # so the maps cannot grow with sessions nobody visits again before
        # they are read -- and a later re-mark starts from only fresh data.
        if len(fresh) != len(entries):
            if fresh:
                self._seen[session_name] = {participant: entries[participant] for participant in fresh}
            else:
                del self._seen[session_name]
        return sorted(fresh)

    async def aclose(self) -> None:
        """Nothing to close: the roster is a dict in this process's memory."""
        self._seen.clear()


class _RedisPublishClient(Protocol):
    """The slice of ``redis.asyncio.Redis`` this adapter actually calls."""

    async def publish(self, channel: str, message: str) -> Any:
        """``PUBLISH`` -- returns the number of subscribers that received the message."""
        ...


class RedisPresence:
    """Presence with local memory as truth and Redis pub/sub as notification only.

    Args:
        redis_url: ``redis://`` URL handed to ``redis.asyncio``. Never logged
            (it may embed credentials).
        client: An already-built client (or test double) implementing
            :class:`_RedisPublishClient`. When given, it is used as-is and
            the lazy import never happens; otherwise the real client is
            built on first publish.
        local: The in-memory roster that backs every read. Defaults to a
            fresh :class:`InProcessPresence`.
        command_timeout_s: Upper bound for one Redis command, in seconds.
    """

    def __init__(
        self,
        redis_url: str,
        *,
        client: _RedisPublishClient | None = None,
        local: InProcessPresence | None = None,
        command_timeout_s: float = COMMAND_TIMEOUT_S,
    ) -> None:
        self._redis_url = redis_url
        self._client: _RedisPublishClient | None = client
        self._local: InProcessPresence = local if local is not None else InProcessPresence()
        self._command_timeout_s = command_timeout_s
        #: ``True`` while Redis is failing; keeps a busy write path from
        #: logging an ERROR per write during one outage.
        self._redis_down = False

    async def mark_present(self, session_name: str, participant_id: str) -> None:
        # Local first, unconditionally: this copy is the truth every read
        # serves, so Redis trouble can never lose or delay a mark.
        await self._local.mark_present(session_name, participant_id)
        channel = f"pwnagent:presence:{session_name}"
        client = self._get_client(channel, participant_id)
        if client is None:
            return
        message = json.dumps(
            {"participant_id": participant_id, "session_name": session_name},
            sort_keys=True,
        )
        try:
            await self._command(client.publish(channel, message))
        except Exception as exc:  # fail-open edge (D16): publish is best-effort, never rolls back the mark
            self._log_failure("publish", channel, participant_id, exc)
        else:
            self._note_recovery("publish", channel, participant_id)

    async def list_present(self, session_name: str) -> list[str]:
        # Deliberately no Redis here: presence truth is this process's memory.
        return await self._local.list_present(session_name)

    async def aclose(self) -> None:
        """Close the Redis client, if one was ever built (app shutdown).

        Best effort: a client whose transport is already gone must not raise
        out of a shutdown path, and a close that never answers is bounded by
        the command timeout like any other command. The local roster is kept
        (it is the truth every read serves; closing is about the Redis
        connection, not the memory).
        """
        client = self._client
        self._client = None
        if client is None:
            return
        close = getattr(client, "aclose", None)
        if close is None:
            return
        try:
            await self._command(close())
        except Exception as exc:  # fail-open edge (D16): closing is cleanup, never a failure
            logger.error(
                "Presence aclose failed (%s: %s); the client is dropped anyway",
                type(exc).__name__,
                exc,
            )

    async def _command(self, coro: Any) -> Any:
        """Await one Redis command, bounded by ``command_timeout_s``."""
        return await asyncio.wait_for(coro, timeout=self._command_timeout_s)

    def _log_failure(
        self, operation: str, channel: str, participant_id: str, exc: BaseException
    ) -> None:
        """Record a Redis failure, once per outage (see ``_redis_down``)."""
        if self._redis_down:
            return
        self._redis_down = True
        logger.error(
            "Presence %s on channel %r for participant %r failed (%s: %s); "
            "the local mark stands (further failures are silent until it recovers)",
            operation,
            channel,
            participant_id,
            type(exc).__name__,
            exc,
        )

    def _note_recovery(self, operation: str, channel: str, participant_id: str) -> None:
        if not self._redis_down:
            return
        self._redis_down = False
        logger.info(
            "Presence %s on channel %r recovered: Redis answered again",
            operation,
            channel,
        )

    def _get_client(self, channel: str, participant_id: str) -> _RedisPublishClient | None:
        """The cached/injected client, building the real one lazily on first publish.

        Returns ``None`` -- after logging -- when the client cannot be built
        (package absent, unusable URL). A failed build is not cached, so a
        later publish retries; its repeat is silent until the build succeeds.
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
            self._log_failure("publish", channel, participant_id, exc)
            return None
        self._note_recovery("publish", channel, participant_id)
        return self._client


def build_presence(config: PwnAgentConfig) -> Presence:
    """Pick the ``Presence`` implementation for ``config`` (D16).

    Empty ``redis_url`` (the default) builds the in-memory roster; a
    configured URL additionally publishes marks to Redis pub/sub (still with
    the local copy as the only readable truth).
    """
    if not config.redis_url:
        return InProcessPresence()
    return RedisPresence(config.redis_url)
