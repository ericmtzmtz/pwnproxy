"""``scan.coverage`` reaches ``/ws/events`` and routes to ``job:<task_id>`` rooms.

Same envelope discipline as every other event: the global stream forwards
``{"type": "scan.coverage", **payload}`` and the RoomDispatcher fans the tagged
payload out to the job room (its ``task_id``) with the channel name as type.
"""

import asyncio
import json
import tempfile
from pathlib import Path

import pytest
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.shared.hooks import HookBus
from pwnproxy.transport.rest.app import app

COVERAGE_PAYLOAD = {
    "task_id": "t-42",
    "session_id": "demo",
    "scanners": {
        "xss": {
            "scanner": "xss",
            "points_total": 12,
            "points_truncated": 3,
            "points": [{"name": "id", "location": "query", "truncated": True}],
            "capped": True,
        }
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
    def test_scan_coverage_envelope_is_relayed(self, events_app):
        client, bus = events_app
        with client.websocket_connect("/ws/events") as ws:
            _wait_for_subscriber(bus, "scan.coverage")
            bus.publish("scan.coverage", COVERAGE_PAYLOAD)
            event = ws.receive_json()

        assert event.pop("timestamp") == COVERAGE_PAYLOAD["timestamp"]
        rest = {k: v for k, v in event.items()}
        expected = {"type": "scan.coverage", **{k: v for k, v in COVERAGE_PAYLOAD.items() if k != "timestamp"}}
        assert rest == expected


class TestRoomRouting:
    @pytest.mark.asyncio
    async def test_coverage_with_task_id_routes_to_job_room(self):
        from pwnproxy.transport.ws.events import RoomDispatcher, RoomManager

        hook_bus = HookBus()
        rm = RoomManager()
        disp = RoomDispatcher(hook_bus, rm)
        await disp.start()

        ws_job = _FakeWS()
        ws_other = _FakeWS()
        await rm.connect("job:t-42", ws_job)
        await rm.connect("job:other", ws_other)

        hook_bus.publish("scan.coverage", COVERAGE_PAYLOAD)
        await asyncio.sleep(0.3)

        assert len(ws_job.sent) == 1
        assert len(ws_other.sent) == 0
        envelope = json.loads(ws_job.sent[0])
        assert envelope["type"] == "scan.coverage"
        assert envelope["job_id"] == "t-42"
        assert envelope["session_id"] == "demo"
        assert envelope["data"]["scanners"] == COVERAGE_PAYLOAD["scanners"]

        await disp.stop()

    @pytest.mark.asyncio
    async def test_coverage_without_tags_is_not_fanned_out(self):
        from pwnproxy.transport.ws.events import RoomDispatcher, RoomManager

        hook_bus = HookBus()
        rm = RoomManager()
        disp = RoomDispatcher(hook_bus, rm)
        await disp.start()

        ws_demo = _FakeWS()
        await rm.connect("traffic:demo", ws_demo)

        untagged = {k: v for k, v in COVERAGE_PAYLOAD.items() if k not in ("task_id", "session_id")}
        hook_bus.publish("scan.coverage", untagged)
        await asyncio.sleep(0.2)

        # No session_id and no task_id: nothing to route to (same rule as scan.*).
        assert len(ws_demo.sent) == 0
        assert disp._untagged == 1

        await disp.stop()