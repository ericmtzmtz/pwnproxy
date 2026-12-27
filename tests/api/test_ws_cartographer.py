"""``cartographer.completed`` and ``cartographer.discards_changed`` reach
``/ws/events`` and route to rooms.

Same envelope discipline as every other event: the global stream forwards
``{"type": "cartographer.completed", **payload}`` (and the same for
``cartographer.discards_changed``). The RoomDispatcher fans the
``cartographer.completed`` payload out to the job room (its ``task_id``), falls
back to the session room when there is no ``task_id`` but a ``session_id`` is
present, and does NOT fan out (counted as untagged) when neither tag is
present. ``cartographer.discards_changed`` (D19, J2b) carries no job at all:
it always goes to the session room of the session whose audit log changed.
"""

import asyncio
import json
import tempfile
from pathlib import Path

import pytest
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.shared.bus.topics import CARTOGRAPHER_DISCARDS_CHANGED
from pwnproxy.shared.hooks import HookBus
from pwnproxy.transport.rest.app import app

CARTOGRAPHER_PAYLOAD = {
    "task_id": "t-77",
    "session_id": "demo",
    "run_id": "run-abc123",
    "summary": {
        "run_id": "run-abc123",
        "session_id": "demo",
        "status": "completed",
        "bundles_scanned": 2,
        "shadow_endpoints_count": 5,
    },
    "timestamp": "2026-12-22T00:00:00+00:00",
}


class _FakeWS:
    def __init__(self):
        self.sent = []

    async def accept(self):
        pass

    async def send_text(self, message):
        self.sent.append(message)


@pytest.fixture
def events_app(api_client):
    """The real app with only the pieces ``/ws/events`` needs."""
    hook_bus = HookBus()
    app.state.hook_bus = hook_bus
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        traffic_engine = create_async_engine(f"sqlite+aiosqlite:///{Path(tmp) / 'traffic.db'}")
        scanner_engine = create_async_engine(f"sqlite+aiosqlite:///{Path(tmp) / 'scanner.db'}")
        app.state.traffic_engine = traffic_engine
        app.state.scanner_engine = scanner_engine
        with api_client(app) as client:
            yield client, hook_bus
        asyncio.run(traffic_engine.dispose())
        asyncio.run(scanner_engine.dispose())
    del app.state.hook_bus


def _wait_for_subscriber(bus, channel: str, timeout: float = 5.0) -> None:
    """Wait until the socket handler registered its queue (same race as every WS test)."""
    import time

    deadline = time.monotonic() + timeout
    while bus.get_subscriber_count(channel) == 0:
        assert time.monotonic() < deadline, f"{channel} never subscribed"
        time.sleep(0.01)


class TestEventsStream:
    def test_cartographer_completed_envelope_is_relayed(self, events_app):
        client, bus = events_app
        with client.websocket_connect("/ws/events") as ws:
            _wait_for_subscriber(bus, "cartographer.completed")
            bus.publish("cartographer.completed", CARTOGRAPHER_PAYLOAD)
            event = ws.receive_json()

        assert event.pop("timestamp") == CARTOGRAPHER_PAYLOAD["timestamp"]
        expected = {
            "type": "cartographer.completed",
            **{k: v for k, v in CARTOGRAPHER_PAYLOAD.items() if k != "timestamp"},
        }
        assert event == expected


class TestRoomRouting:
    @pytest.mark.asyncio
    async def test_cartographer_with_task_id_routes_to_job_room(self):
        from pwnproxy.transport.ws.events import RoomDispatcher, RoomManager

        hook_bus = HookBus()
        rm = RoomManager()
        disp = RoomDispatcher(hook_bus, rm)
        await disp.start()

        ws_job = _FakeWS()
        ws_other = _FakeWS()
        await rm.connect("job:t-77", ws_job)
        await rm.connect("job:other", ws_other)

        hook_bus.publish("cartographer.completed", CARTOGRAPHER_PAYLOAD)
        await asyncio.sleep(0.3)

        assert len(ws_job.sent) == 1
        assert len(ws_other.sent) == 0
        envelope = json.loads(ws_job.sent[0])
        assert envelope["type"] == "cartographer.completed"
        assert envelope["job_id"] == "t-77"
        assert envelope["session_id"] == "demo"
        assert envelope["data"]["run_id"] == "run-abc123"
        assert envelope["data"]["summary"]["status"] == "completed"

        await disp.stop()

    @pytest.mark.asyncio
    async def test_cartographer_without_task_id_falls_back_to_session_room(self):
        from pwnproxy.transport.ws.events import RoomDispatcher, RoomManager

        hook_bus = HookBus()
        rm = RoomManager()
        disp = RoomDispatcher(hook_bus, rm)
        await disp.start()

        ws_session = _FakeWS()
        ws_other = _FakeWS()
        await rm.connect("session:demo", ws_session)
        await rm.connect("session:other", ws_other)

        payload = {k: v for k, v in CARTOGRAPHER_PAYLOAD.items() if k != "task_id"}
        hook_bus.publish("cartographer.completed", payload)
        await asyncio.sleep(0.3)

        assert len(ws_session.sent) == 1
        assert len(ws_other.sent) == 0
        envelope = json.loads(ws_session.sent[0])
        assert envelope["type"] == "cartographer.completed"
        assert envelope["session_id"] == "demo"
        assert envelope["job_id"] is None

        await disp.stop()

    @pytest.mark.asyncio
    async def test_cartographer_without_tags_is_not_fanned_out(self):
        from pwnproxy.transport.ws.events import RoomDispatcher, RoomManager

        hook_bus = HookBus()
        rm = RoomManager()
        disp = RoomDispatcher(hook_bus, rm)
        await disp.start()

        ws_demo = _FakeWS()
        await rm.connect("traffic:demo", ws_demo)

        untagged = {
            k: v
            for k, v in CARTOGRAPHER_PAYLOAD.items()
            if k not in ("task_id", "session_id")
        }
        hook_bus.publish("cartographer.completed", untagged)
        await asyncio.sleep(0.2)

        # No session_id and no task_id: nothing to route to (same rule as scan.*).
        assert len(ws_demo.sent) == 0
        assert disp._untagged == 1

        await disp.stop()


# ── cartographer.discards_changed (D19, J2b) ─────────────────────────────────

DISCARDS_PAYLOAD = {
    "session_id": "demo",
    "id": 7,
    "status": "active",
    "counts": {"proposed": 0, "active": 1, "rejected": 0, "revoked": 0},
    "timestamp": "2026-12-27T00:00:00+00:00",
}


class TestDiscardsChangedStream:
    def test_discards_changed_envelope_is_relayed(self, events_app):
        client, bus = events_app
        with client.websocket_connect("/ws/events") as ws:
            _wait_for_subscriber(bus, CARTOGRAPHER_DISCARDS_CHANGED)
            bus.publish(CARTOGRAPHER_DISCARDS_CHANGED, DISCARDS_PAYLOAD)
            event = ws.receive_json()

        assert event == {"type": CARTOGRAPHER_DISCARDS_CHANGED, **DISCARDS_PAYLOAD}


class TestDiscardsRoomRouting:
    @pytest.mark.asyncio
    async def test_discards_changed_goes_to_the_session_room_only(self):
        from pwnproxy.transport.ws.events import RoomDispatcher, RoomManager

        hook_bus = HookBus()
        rm = RoomManager()
        disp = RoomDispatcher(hook_bus, rm)
        await disp.start()

        ws_session = _FakeWS()
        ws_other = _FakeWS()
        ws_job = _FakeWS()
        await rm.connect("session:demo", ws_session)
        await rm.connect("session:other", ws_other)
        await rm.connect("job:7", ws_job)

        hook_bus.publish(CARTOGRAPHER_DISCARDS_CHANGED, DISCARDS_PAYLOAD)
        await asyncio.sleep(0.3)

        assert (
            len(ws_session.sent),
            len(ws_other.sent),
            len(ws_job.sent),
        ) == (1, 0, 0)
        envelope = json.loads(ws_session.sent[0])
        assert envelope == {
            "type": CARTOGRAPHER_DISCARDS_CHANGED,
            "session_id": "demo",
            "job_id": None,
            "data": DISCARDS_PAYLOAD,
        }
        await disp.stop()

    @pytest.mark.asyncio
    async def test_discards_changed_without_session_is_not_fanned_out(self):
        from pwnproxy.transport.ws.events import RoomDispatcher, RoomManager

        hook_bus = HookBus()
        rm = RoomManager()
        disp = RoomDispatcher(hook_bus, rm)
        await disp.start()

        ws_demo = _FakeWS()
        await rm.connect("session:demo", ws_demo)
        untagged = {k: v for k, v in DISCARDS_PAYLOAD.items() if k != "session_id"}

        hook_bus.publish(CARTOGRAPHER_DISCARDS_CHANGED, untagged)
        await asyncio.sleep(0.2)

        assert (len(ws_demo.sent), disp._untagged) == (0, 1)
        await disp.stop()