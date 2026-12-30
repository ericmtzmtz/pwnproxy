import logging
from collections.abc import Callable
from typing import Any

from pwnproxy.shared.bus.qos import QoSClassifiedQueue
from pwnproxy.shared.bus.topics import DEFAULT_QOS, HOOKBUS_QOS

logger = logging.getLogger(__name__)

# Pending-message buffer cap for channels with no subscribers yet. Bounded so a
# publisher that outruns its first subscriber cannot grow memory without limit.
_PENDING_CAP = 200


class _HookChannelQueue:
    """Per-subscriber queue adapter: QoS enqueue + plain-data dequeue.

    HookBus is fan-out per channel (each subscriber gets every event). Each
    ``register`` creates one of these backed by a ``QoSClassifiedQueue`` whose
    class comes from the channel's QoS mapping. The channel/topic is constant
    for the whole queue, so ``get()`` unwraps and returns only the payload —
    preserving the pre-QoS contract every consumer relies on
    (``await queue.get()`` → data).
    """

    def __init__(self, channel: str, qos_queue: QoSClassifiedQueue):
        self._channel = channel
        self._q = qos_queue

    def put_nowait(self, data: Any) -> bool:
        return self._q.put_nowait(self._channel, data)

    def get_nowait(self) -> Any:
        """Non-blocking dequeue of a single payload; raises QueueEmpty if none."""
        _topic, data = self._q.get_nowait()
        return data

    async def get(self) -> Any:
        """Block until a payload is available, returning only the data.

        ``QoSClassifiedQueue.get()`` raises ``TimeoutError`` every ~0.5s while
        the queue is empty (its internal wait_for also services the CRITICAL
        retry buffer). Consumers of HookBus expect a blocking ``asyncio.Queue``
        contract, so we loop on the empty-timeout instead of propagating it.
        """
        while True:
            try:
                _topic, data = await self._q.get()
                return data
            except TimeoutError:
                # Empty period — QoS get raises periodically; keep blocking.
                continue

    @property
    def qsize(self) -> int:
        return self._q.qsize

    @property
    def has_data(self) -> bool:
        return self._q.has_data

    @property
    def dropped(self) -> int:
        return self._q.dropped

    @property
    def coalesced(self) -> int:
        return self._q.coalesced

    def set_drop_metrics(
        self, label: str, on_drop: Callable[[int], None] | None
    ) -> None:
        """Name the subscriber in warnings and observe its drops."""
        self._q.set_label(label)
        self._q.set_on_drop(on_drop)


class HookBus:
    """Async event bus with dynamic channel registration and QoS backpressure.

    Every subscriber of a channel owns a bounded queue classified by the
    channel's QoS mapping (CRITICAL persist/retry, IMPORTANT coalesce,
    BEST_EFFORT drop). Publishing never blocks the producer and never silently
    drops CRITICAL events (they retry in-memory until the consumer drains).
    """

    def __init__(self):
        self._subscribers: dict[str, list[_HookChannelQueue]] = {}
        self._subscriber_counts: dict[str, int] = {}
        self._pending: dict[str, list[Any]] = {}
        self._warned_channels: set[str] = set()


    def set_scope_filter(self, filter_fn: Callable[[Any], bool] | None) -> None:
        import warnings
        warnings.warn("HookBus.set_scope_filter() is deprecated. Use FlowFilter instead.", DeprecationWarning, stacklevel=2)


    def register_channel(self, channel_name: str) -> None:
        if channel_name not in self._subscribers:
            self._subscribers[channel_name] = []
            self._subscriber_counts[channel_name] = 0

    def register(self, channel_name: str) -> _HookChannelQueue:
        """Subscribe the caller to a channel, returning its private queue.

        Design decision (why per channel x subscriber, not one queue per
        channel): HookBus is fan-out — every subscriber of a channel must
        receive every event published to it. A single shared queue per channel
        would make subscribers race each other for events: the first consumer
        to dequeue would steal an event the others never see, silently
        breaking fan-out and every one of the ~20 consumers that relies on
        ``await queue.get() -> data``. Giving each ``register`` its own
        ``QoSClassifiedQueue`` (classified by the channel's QoS mapping) keeps
        fan-out intact at the cost of one bounded queue per subscriber, which
        is the accepted trade-off. The discarded alternative — one QoS queue
        per channel plus re-broadcast to subscribers — was rejected as it
        duplicated buffering state and reintroduced the same races between the
        re-broadcast step and the subscribers.
        """
        self.register_channel(channel_name)
        qos = HOOKBUS_QOS.get(channel_name, DEFAULT_QOS)
        queue = _HookChannelQueue(channel_name, QoSClassifiedQueue(qos))
        self._subscribers[channel_name].append(queue)
        self._subscriber_counts[channel_name] += 1
        pending = self._pending.pop(channel_name, [])
        for msg in pending:
            try:
                queue.put_nowait(msg)
            except Exception:
                logger.debug("could not deliver pending message to %s", channel_name, exc_info=True)
        return queue

    def unregister(
        self,
        channel_name: str | _HookChannelQueue,
        queue: _HookChannelQueue | None = None,
    ) -> bool:
        """Remove one subscription created by :meth:`register`.

        Every long-lived consumer must call this when it goes away (a closed
        WebSocket, a deactivated plugin consumer, a stopped dispatcher):
        without it the subscriber's bounded queue stays in the channel
        forever and every later publish keeps feeding a dead queue.

        Args:
            channel_name: Channel the queue subscribed to. As a convenience
                the queue returned by ``register`` may be passed as the only
                argument, in which case its channel is located from the
                queue itself.
            queue: The queue returned by ``register`` for that channel.

        Returns:
            ``True`` when the queue was subscribed and has been removed;
            ``False`` otherwise. Unregistering twice, or an unknown
            channel/queue, is an idempotent no-op — never a negative count.
        """
        target: _HookChannelQueue | None = queue
        channel: str | None = None
        if target is None:
            if not isinstance(channel_name, _HookChannelQueue):
                return False
            target = channel_name
            channel = target._channel
        elif isinstance(channel_name, str):
            channel = channel_name
        if channel is None:
            return False
        queues = self._subscribers.get(channel)
        if not queues or target not in queues:
            return False
        queues.remove(target)
        self._subscriber_counts[channel] = max(0, self._subscriber_counts.get(channel, 0) - 1)
        return True

    def publish(self, channel_name: str, data: Any) -> None:
        if channel_name not in self._subscribers or self._subscriber_counts.get(channel_name, 0) == 0:
            pending = self._pending.setdefault(channel_name, [])
            pending.append(data)
            overflow = len(pending) - _PENDING_CAP
            if overflow > 0:
                # Bounded: drop the OLDEST buffered messages (keep the newest),
                # with a metric/log.
                del pending[:overflow]
                logger.warning(
                    "HookBus pending buffer for '%s' exceeded %d; dropped %d oldest buffered message(s) (no subscriber yet)",
                    channel_name, _PENDING_CAP, overflow,
                )
            if channel_name not in self._warned_channels:
                logger.warning(f"Publishing to empty channel '{channel_name}'")
                self._warned_channels.add(channel_name)
            return

        # Iterate a copy: a drop callback fired during the publish must not
        # mutate the subscriber list in flight.
        for queue in list(self._subscribers[channel_name]):
            try:
                queue.put_nowait(data)
            except Exception:
                logger.debug("HookBus enqueue failed for '%s'", channel_name, exc_info=True)

    def get_subscriber_count(self, channel_name: str) -> int:
        return self._subscriber_counts.get(channel_name, 0)

    def get_channel_stats(self) -> dict[str, int]:
        return dict(self._subscriber_counts)

    def has_subscribers(self, channel_name: str) -> bool:
        return self._subscriber_counts.get(channel_name, 0) > 0
