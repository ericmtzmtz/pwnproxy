"""Unsubscription of ``InProcessBus``: a finished consumer leaves no queue behind.

Contract in ``specs/event-qos/spec.md`` of the change
``backlog-hardening-2026-12``: cancelling the consumer task, ``aclose()`` or
leaving the ``async for`` must release the queue — possibly a moment **after**
``cancel()`` (the async generator finalizer decides when), so every count
assertion goes through :func:`_wait_for_count`, which gives control to the
loop with a short ceiling instead of a fixed sleep. Publishing iterates a copy
of the queue list and the removal is idempotent.
"""

from __future__ import annotations

import asyncio
import contextlib

import pytest

from pwnproxy.shared.bus.transports.inprocess import InProcessBus


@pytest.fixture
def bus():
    return InProcessBus()


async def _wait_for_count(bus, topic: str, expected: int, timeout: float = 1.0) -> None:
    """Wait until ``subscriber_count`` reaches ``expected``, failing on a short ceiling.

    The unregistration can run a moment after ``cancel()`` (design §4 of the
    change), so the assertion never races it: the loop keeps yielding control
    until the count arrives, and fails within ``timeout`` instead of hanging.
    """
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while bus.subscriber_count(topic) != expected:
        assert loop.time() < deadline, (
            f"subscriber_count({topic!r}) never reached {expected} "
            f"(stuck at {bus.subscriber_count(topic)})"
        )
        await asyncio.sleep(0.01)


async def _wait_for(predicate, timeout: float = 1.0) -> None:
    """Wait until ``predicate()`` is true, failing instead of hanging."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while not predicate():
        assert loop.time() < deadline, "the expected state never arrived"
        await asyncio.sleep(0.01)


class TestUnsubscribe:
    @pytest.mark.asyncio
    async def test_cancelling_the_consumer_releases_its_queue(self, bus):
        async def consume():
            async for _ in bus.subscribe("flow"):
                pass

        task = asyncio.create_task(consume())
        await _wait_for_count(bus, "flow", 1)

        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task

        await _wait_for_count(bus, "flow", 0)

    @pytest.mark.asyncio
    async def test_aclose_releases_the_queue(self, bus):
        iterator = bus.subscribe("flow")
        await _wait_for_count(bus, "flow", 1)

        publishing = asyncio.create_task(bus.publish("flow", "x"))
        envelope = await iterator.__anext__()
        await publishing

        assert (envelope.topic, envelope.data) == ("flow", "x")
        await iterator.aclose()

        await _wait_for_count(bus, "flow", 0)

    @pytest.mark.asyncio
    async def test_leaving_the_async_for_releases_the_queue(self, bus):
        received = []

        async def consume_once():
            async for envelope in bus.subscribe("flow"):
                received.append(envelope.data)
                break  # leaving the loop closes the generator

        publishing = asyncio.create_task(bus.publish("flow", "x"))
        await consume_once()
        await publishing

        assert received == ["x"]
        await _wait_for_count(bus, "flow", 0)

    @pytest.mark.asyncio
    async def test_the_unsubscribe_is_idempotent(self, bus):
        """The ``finally`` may run more than once; closing twice never raises.

        The generator is started first: a registered queue whose generator is
        never iterated never reaches the ``finally`` (accepted limit of design
        §4 — ``_run_consumer`` always iterates), so there is nothing to
        unregister in that shape.
        """
        iterator = bus.subscribe("flow")
        publishing = asyncio.create_task(bus.publish("flow", "x"))
        await iterator.__anext__()  # start the generator so its finally exists
        await publishing

        await iterator.aclose()
        await _wait_for_count(bus, "flow", 0)
        await iterator.aclose()  # already closed: no exception, count unchanged

        assert bus.subscriber_count("flow") == 0

    @pytest.mark.asyncio
    async def test_cancelled_mid_handler_returns_the_count_to_its_previous_value(self, bus):
        """Design §4: cancelled inside the handler body, the ``finally`` runs
        via the async generator finalizer — the count drops once control goes
        back to the loop, not necessarily before ``cancel()`` returns."""
        entered = asyncio.Event()
        never = asyncio.Event()

        async def consume():
            async for _ in bus.subscribe("flow"):
                entered.set()
                await never.wait()  # suspended mid-handler

        task = asyncio.create_task(consume())
        await _wait_for_count(bus, "flow", 1)
        await bus.publish("flow", "x")
        await entered.wait()

        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task

        await _wait_for_count(bus, "flow", 0)


class TestOtherSubscribers:
    @pytest.mark.asyncio
    async def test_the_other_subscriber_still_receives_after_one_is_cancelled(self, bus):
        received = []

        async def consume():
            async for envelope in bus.subscribe("flow"):
                received.append(envelope.data)

        tasks = [asyncio.create_task(consume()) for _ in range(2)]
        await _wait_for_count(bus, "flow", 2)

        tasks[0].cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await tasks[0]
        await _wait_for_count(bus, "flow", 1)

        await bus.publish("flow", "still-here")
        await _wait_for(lambda: received == ["still-here"])

    @pytest.mark.asyncio
    async def test_publishing_while_cancelling_a_subscriber_does_not_raise(self, bus):
        """``publish`` iterates a copy: an unregistration in flight is safe."""
        started = asyncio.Event()
        blocked = asyncio.Event()

        async def consume():
            async for _ in bus.subscribe("flow"):
                started.set()
                await blocked.wait()  # suspended mid-handler

        task = asyncio.create_task(consume())
        await _wait_for_count(bus, "flow", 1)
        await bus.publish("flow", "x")
        await started.wait()

        task.cancel()
        await bus.publish("flow", "y")  # must not raise while the queue goes away
        with contextlib.suppress(asyncio.CancelledError):
            await task

        await _wait_for_count(bus, "flow", 0)


class TestNoSubscribers:
    @pytest.mark.asyncio
    async def test_publishing_without_subscribers_does_not_fail(self, bus):
        await bus.publish("flow", "x")

        assert bus.subscriber_count("flow") == 0


class TestDropMetrics:
    @pytest.mark.asyncio
    async def test_subscribe_forwards_label_and_drop_callback(self, bus):
        """A subscriber can label its queue and observe every dropped event."""
        dropped: list[int] = []
        iterator = bus.subscribe("flow", label="sqli", on_drop=dropped.append)
        try:
            # BEST_EFFORT holds 64; nothing consumes while publishing.
            for index in range(67):
                await bus.publish("flow", index)
        finally:
            await iterator.aclose()

        assert dropped == [1, 1, 1]
