"""``Presence`` seam (D16): who is connected/active right now, per session.

Presence is ephemeral state -- "this participant was seen a moment ago" -- and
is deliberately NOT the ``hunt_participants`` catalog in ``hunt.db`` (that
table answers "who may participate, in which role", a durable fact). Nothing
here is persisted; the truth, such as it is, lives in each process's own
memory.

That inverts the usual adapter shape on purpose, exactly as D16 words it
("pub/sub of presence", not "a presence store"):

* :meth:`InProcessPresence.mark_present` records ``participant_id`` under
  ``session_name`` with the current time; re-marking refreshes it instead of
  duplicating it.
* :meth:`InProcessPresence.list_present` returns the participants marked
  within the last :data:`PRESENCE_WINDOW_S` seconds (90 s: long enough that
  sporadic participant-tagged writes do not flap the roster, short enough
  that a closed laptop drops out within a couple of minutes). Expired
  entries are filtered -- and pruned -- at read time; there is no background
  cleanup task.
* :class:`RedisPresence` keeps that same in-memory copy as its ONLY copy.
  ``mark_present`` additionally publishes a best-effort JSON message on the
  ``pwnagent:presence:<session_name>`` channel so other processes running
  this class can learn about the mark and refresh their own copies.
  ``list_present`` NEVER reads Redis: the local memory is the answer, even
  while Redis is down. Publication failures (package absent, bad URL,
  connection/command error) are logged naming the channel and swallowed --
  the local mark, made first, is the truth and is never rolled back.

Only the publishing side is implemented in this lote. The subscribing side
(a background task that receives other processes' messages, with a
start/stop lifecycle tied to the app lifespan) has no meaning without
someone wiring that lifecycle, which is integration work (lote G or later),
not part of this seam. Until then a second process would simply not hear
about the first one's marks; each still lists its own correctly.

The ``redis.asyncio`` import follows the same lazy, dynamic pattern as
:mod:`pwnproxy.services.pwnagent.turn_lock`: the package is optional and not
installed by this change, so it is imported inside the client builder,
wrapped so any failure logs and falls back instead of raising.

Built and tested in isolation (lote F); deliberately not wired into the
``pwnagent.presence`` bus publication yet -- that plug-in point belongs to
whoever integrates this seam.
"""

from __future__ import annotations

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


class Presence(Protocol):
    """Ephemeral per-session presence roster. See the module docstring for the truth model."""

    async def mark_present(self, session_name: str, participant_id: str) -> None:
        """Record that ``participant_id`` was just seen in ``session_name`` (refreshing any prior mark)."""
        ...

    async def list_present(self, session_name: str) -> list[str]:
        """Participant ids seen within the window for ``session_name``, sorted; ``[]`` when none."""
        ...


class InProcessPresence:
    """In-memory presence roster: ``session_name -> {participant_id: last_seen}``.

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
    """

    def __init__(
        self,
        redis_url: str,
        *,
        client: _RedisPublishClient | None = None,
        local: InProcessPresence | None = None,
    ) -> None:
        self._redis_url = redis_url
        self._client: _RedisPublishClient | None = client
        self._local: InProcessPresence = local if local is not None else InProcessPresence()

    async def mark_present(self, session_name: str, participant_id: str) -> None:
        # Local first, unconditionally: this copy is the truth every read
        # serves, so Redis trouble can never lose or delay a mark.
        await self._local.mark_present(session_name, participant_id)
        channel = f"pwnagent:presence:{session_name}"
        client = self._get_client(channel)
        if client is None:
            return
        message = json.dumps(
            {"participant_id": participant_id, "session_name": session_name},
            sort_keys=True,
        )
        try:
            await client.publish(channel, message)
        except Exception as exc:  # fail-open edge (D16): publish is best-effort, never rolls back the mark
            logger.error(
                "Presence publish on channel %r for participant %r failed (%s: %s); "
                "the local mark stands",
                channel,
                participant_id,
                type(exc).__name__,
                exc,
            )

    async def list_present(self, session_name: str) -> list[str]:
        # Deliberately no Redis here: presence truth is this process's memory.
        return await self._local.list_present(session_name)

    def _get_client(self, channel: str) -> _RedisPublishClient | None:
        """The cached/injected client, building the real one lazily on first publish.

        Returns ``None`` -- after logging -- when the client cannot be built
        (package absent, unusable URL). A failed build is not cached, so a
        later publish retries (and logs again) instead of pinning a
        transient failure.
        """
        if self._client is not None:
            return self._client
        try:
            redis_asyncio = importlib.import_module("redis.asyncio")
            self._client = redis_asyncio.Redis.from_url(self._redis_url, decode_responses=True)
        except Exception as exc:  # fail-open edge (D16): import or construction failure
            logger.error(
                "Presence publish on channel %r cannot build a Redis client (%s: %s); "
                "keeping the local mark only",
                channel,
                type(exc).__name__,
                exc,
            )
            return None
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
