from __future__ import annotations

import asyncio
import contextlib
import logging
from collections.abc import AsyncIterator, Callable
from typing import Any

from pwnproxy.shared.bus import Envelope, MessageBus
from pwnproxy.shared.bus.qos import QoSClassifiedQueue
from pwnproxy.shared.bus.topics import DEFAULT_QOS, HOOKBUS_QOS

logger = logging.getLogger(__name__)


class InProcessBus(MessageBus):
    """In-process topic bus with per-subscriber bounded QoS queues.

    Each subscriber owns a ``QoSClassifiedQueue`` whose class comes from the
    topic's QoS mapping. Publishing is non-blocking (``put_nowait``): a slow
    consumer never stalls the producer — BEST_EFFORT events may drop under
    pressure, IMPORTANT coalesce, CRITICAL retry in-memory until drained.

    A subscriber is unregistered when the iterator returned by
    :meth:`subscribe` terminates for any reason — consumer task cancellation,
    ``aclose()`` or leaving the ``async for`` — so toggling a plugin off and on
    does not leave dead queues behind. The removal is idempotent (the queue
    cannot be removed twice) and :meth:`publish` iterates a **copy** of the
    topic's queue list, so an unregistration fired during a publish never
    mutates the list in flight. The unregistration can happen a moment after
    ``cancel()`` (the async generator finalizer decides when), not necessarily
    before the cancellation returns.
    """

    def __init__(self):
        self._subscribers: dict[str, list[QoSClassifiedQueue]] = {}

    async def publish(self, topic: str, data: Any, *, source: str = "") -> None:
        # Iterate a copy: a ``finally`` fired during the publish (a consumer
        # being cancelled) must not mutate the list in flight.
        for q in list(self._subscribers.get(topic, [])):
            q.put_nowait(topic, data)

    def subscribe(
        self,
        topic: str,
        *,
        label: str = "",
        on_drop: Callable[[int], None] | None = None,
    ) -> AsyncIterator[Envelope]:
        """Subscribe to ``topic``.

        ``label`` names the subscriber in full-queue warnings (a scanner name
        from the plugin loader); ``on_drop`` is called with the number of
        events lost whenever this subscriber's queue is full.
        """
        qos = HOOKBUS_QOS.get(topic, DEFAULT_QOS)
        q: QoSClassifiedQueue = QoSClassifiedQueue(qos, label=label or topic, on_drop=on_drop)
        self._subscribers.setdefault(topic, []).append(q)
        return self._iter_queue(topic, q)

    async def _iter_queue(self, topic: str, q: QoSClassifiedQueue) -> AsyncIterator[Envelope]:
        """Yield envelopes from ``q``, unregistering ``q`` when the loop ends.

        The ``finally`` runs on cancellation, on ``aclose()`` and when the
        ``async for`` leaves; it may run more than once (the generator can be
        closed after being cancelled), so the removal is suppressed when the
        queue is already gone, and the topic key is deleted once its list is
        empty (``subscriber_count`` then reports ``0``). The queue tuple is
        unpacked into its own names so the ``finally`` always unsubscribes the
        subscribed topic, never the one of the last delivered event.
        """
        try:
            while True:
                try:
                    subscribed_topic, event_data = await q.get()
                except TimeoutError:
                    # Empty period — QoS get raises ~every 0.5s; keep blocking
                    # so `async for` waits for the next event (Queue contract).
                    continue
                yield Envelope(topic=subscribed_topic, data=event_data)
        except asyncio.CancelledError:
            pass
        finally:
            queues = self._subscribers.get(topic)
            if queues is not None:
                with contextlib.suppress(ValueError):
                    queues.remove(q)
                if not queues:
                    del self._subscribers[topic]

    def subscriber_count(self, topic: str) -> int:
        return len(self._subscribers.get(topic, []))
