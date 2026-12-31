"""REST routes for schedules and external messages (D9/D11, tasks 6.4 + 7.5).

The routes mirror the rest of the pwnagent API: ``422`` for a bad body,
``409``/``503`` for session/engine, ``403`` for an ``agent`` token on schedule
writes, ``404`` unknown id. The external message route accepts the ``agent``
token, fixes ``author_kind = external`` and caps the body.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from pwnproxy.services.hunt.storage import HuntStorage
from pwnproxy.services.pwnagent.storage import PwnAgentStorage
from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.shared.api_token import SCOPE_AGENT, write_token
from pwnproxy.shared.hooks import HookBus
from pwnproxy.transport.rest.app import app

BASE = "/api/v1/pwnagent"
AGENT_TOKEN = "test-agent-token-pwnagent-schedules-5d1f"
NO_ENGINE = "Pwnagent storage engine not available"


async def _drain_queued_turns(engine, run_id: str) -> None:
    """Mark the run's queued turns done, so the next enqueue makes a new one."""
    from sqlalchemy import update

    from pwnproxy.services.pwnagent.storage import HuntTurnORM

    async with async_sessionmaker(engine, expire_on_commit=False)() as session:
        await session.execute(
            update(HuntTurnORM)
            .where(HuntTurnORM.run_id == run_id, HuntTurnORM.state == "queued")
            .values(state="completed")
        )
        await session.commit()


async def _post_brake_question(engine, run_id: str) -> None:
    """A brake question with no human reply: the run is braked (D4/D15)."""
    from pwnproxy.services.pwnagent.service import PwnAgentService

    await PwnAgentService(engine).post_message(
        run_id,
        author_kind="system",
        author="orchestrator",
        kind="question",
        body="Cost limit reached. Continue?",
        payload={"brake": "cost"},
    )


class _RecordingBus:
    """Sync bus double recording every publish (mirrors ``test_pwnagent``)."""

    def __init__(self) -> None:
        self.published: list[tuple[str, dict]] = []

    def publish(self, channel: str, data: dict) -> None:
        self.published.append((channel, data))


@pytest.fixture
def schedule_app(api_client, tmp_path):
    engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'hunt.db').as_posix()}")

    async def _init() -> None:
        await HuntStorage(engine).create_table()
        await PwnAgentStorage(engine).create_table()

    asyncio.run(_init())
    sm = MagicMock()
    sm.has_active_session = True
    sm.active_name = "demo"
    sm.get_hunt_engine.return_value = engine
    sm.scope = ScopeConfig({"enabled": True, "in_scope": ["*"]})
    app.state.session_manager = sm
    app.state.hook_bus = HookBus()
    with api_client(app) as client:
        yield SimpleNamespace(client=client, sm=sm, engine=engine, tmp_path=tmp_path)
    asyncio.run(engine.dispose())
    for attribute in ("session_manager", "hook_bus", "hunt_engine"):
        if hasattr(app.state, attribute):
            delattr(app.state, attribute)


@pytest.fixture
def agent_headers(tmp_path, monkeypatch):
    config_dir = tmp_path / "agent-config"
    config_dir.mkdir()
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(config_dir))
    write_token(SCOPE_AGENT, AGENT_TOKEN)
    return {"Authorization": f"Bearer {AGENT_TOKEN}"}


def _make_schedule(client, **overrides):
    body = {"kind": "interval", "spec": {"minutes": 30}, "tz": "UTC", "action": "turn"}
    body.update(overrides)
    response = client.post(f"{BASE}/schedules", json=body)
    assert response.status_code == 201, response.text
    return response.json()


class TestScheduleRoutes:
    def test_create_returns_the_item(self, schedule_app):
        response = schedule_app.client.post(
            f"{BASE}/schedules",
            json={"kind": "interval", "spec": {"minutes": 45}, "tz": "UTC", "action": "kick"},
        )
        item = response.json()
        assert (
            response.status_code,
            item["kind"],
            item["spec"],
            item["tz"],
            item["action"],
            item["enabled"],
        ) == (201, "interval", {"minutes": 45}, "UTC", "kick", True)

    def test_interval_under_15_minutes_is_422(self, schedule_app):
        response = schedule_app.client.post(
            f"{BASE}/schedules",
            json={"kind": "interval", "spec": {"minutes": 5}, "tz": "UTC", "action": "turn"},
        )
        assert (response.status_code, response.json()) == (
            422,
            {"detail": "interval must be at least 15 minutes"},
        )

    def test_invalid_timezone_is_422(self, schedule_app):
        response = schedule_app.client.post(
            f"{BASE}/schedules",
            json={"kind": "daily", "spec": {"time": "03:00"}, "tz": "Mars/Olympus", "action": "turn"},
        )
        assert response.status_code == 422, response.text
        assert "Mars/Olympus" in response.json()["detail"]

    def test_list_returns_created_schedules(self, schedule_app):
        created = _make_schedule(schedule_app.client)
        listing = schedule_app.client.get(f"{BASE}/schedules").json()
        assert [s["id"] for s in listing["data"]] == [created["id"]]

    def test_patch_disables_a_schedule(self, schedule_app):
        created = _make_schedule(schedule_app.client)
        patched = schedule_app.client.patch(
            f"{BASE}/schedules/{created['id']}", json={"enabled": False}
        ).json()
        assert (patched["enabled"], patched["next_run_at"]) == (False, None)

    def test_patch_unknown_is_404(self, schedule_app):
        response = schedule_app.client.patch(
            f"{BASE}/schedules/does-not-exist", json={"enabled": False}
        )
        assert (response.status_code, response.json()) == (
            404,
            {"detail": "Schedule not found"},
        )

    def test_delete_removes_then_404(self, schedule_app):
        created = _make_schedule(schedule_app.client)
        deleted = schedule_app.client.delete(f"{BASE}/schedules/{created['id']}")
        assert deleted.status_code == 204
        again = schedule_app.client.delete(f"{BASE}/schedules/{created['id']}")
        assert (again.status_code, again.json()) == (
            404,
            {"detail": "Schedule not found"},
        )

    def test_agent_token_cannot_create_a_schedule(self, schedule_app, agent_headers):
        response = schedule_app.client.post(
            f"{BASE}/schedules",
            json={"kind": "interval", "spec": {"minutes": 30}, "tz": "UTC", "action": "turn"},
            headers=agent_headers,
        )
        assert (response.status_code, response.json()) == (
            403,
            {"detail": "This token does not grant access to this resource"},
        )

    def test_agent_token_can_read_schedules(self, schedule_app, agent_headers):
        _make_schedule(schedule_app.client)
        response = schedule_app.client.get(f"{BASE}/schedules", headers=agent_headers)
        assert response.status_code == 200, response.text

    def test_malformed_body_beats_scope_403(self, schedule_app, agent_headers):
        response = schedule_app.client.post(
            f"{BASE}/schedules", json={"kind": "interval"}, headers=agent_headers
        )
        assert response.status_code == 422, response.text


class TestExternalMessageRoute:
    def _kick(self, client):
        response = client.post(f"{BASE}/kick", json={})
        assert response.status_code == 201, response.text
        return response.json()["run"]["id"]

    def test_external_message_with_agent_token(self, schedule_app, agent_headers):
        run_id = self._kick(schedule_app.client)
        # Drain the queued kickoff turn so the external message raises its own.
        asyncio.run(_drain_queued_turns(schedule_app.engine, run_id))
        response = schedule_app.client.post(
            f"{BASE}/external/messages",
            json={"text": "hello from MCP", "run_id": run_id, "author": "mcp"},
            headers=agent_headers,
        )
        payload = response.json()
        assert (
            response.status_code,
            payload["message"]["author_kind"],
            payload["message"]["author"],
            payload["message"]["body"],
            payload["turn"]["trigger"],
        ) == (201, "external", "external:mcp", "hello from MCP", "external_message")

    def test_external_message_coalesces_into_queued_kickoff(self, schedule_app, agent_headers):
        """A queued kickoff turn absorbs the trigger; the message is still stored."""
        run_id = self._kick(schedule_app.client)
        response = schedule_app.client.post(
            f"{BASE}/external/messages",
            json={"text": "hello from MCP", "run_id": run_id, "author": "mcp"},
            headers=agent_headers,
        )
        payload = response.json()
        assert (
            response.status_code,
            payload["message"]["author_kind"],
            payload["turn"]["trigger"],
        ) == (201, "external", "kickoff")

    def test_no_active_run_is_409(self, schedule_app, agent_headers):
        response = schedule_app.client.post(
            f"{BASE}/external/messages",
            json={"text": "hello"},
            headers=agent_headers,
        )
        assert (response.status_code, response.json()) == (
            409,
            {"detail": "No active pwnagent run — kick one first"},
        )

    def test_body_over_cap_is_422(self, schedule_app, agent_headers):
        run_id = self._kick(schedule_app.client)
        response = schedule_app.client.post(
            f"{BASE}/external/messages",
            json={"text": "x" * 5000, "run_id": run_id},
            headers=agent_headers,
        )
        assert response.status_code == 422, response.text

    def test_no_author_kind_override_in_body(self, schedule_app, agent_headers):
        run_id = self._kick(schedule_app.client)
        response = schedule_app.client.post(
            f"{BASE}/external/messages",
            json={"text": "hi", "run_id": run_id, "author_kind": "human"},
            headers=agent_headers,
        )
        assert response.status_code == 422, response.text

    def test_rate_limit_is_per_session_across_authors_http_429(self, schedule_app, agent_headers):
        """D11: the 11th external message is 429 whatever author it names."""
        run_id = self._kick(schedule_app.client)
        asyncio.run(_drain_queued_turns(schedule_app.engine, run_id))
        for index in range(10):
            response = schedule_app.client.post(
                f"{BASE}/external/messages",
                json={"text": f"m{index}", "run_id": run_id, "author": f"ci-{index}"},
                headers=agent_headers,
            )
            assert response.status_code == 201, response.text
        refused = schedule_app.client.post(
            f"{BASE}/external/messages",
            json={"text": "eleven", "run_id": run_id, "author": "fresh-name"},
            headers=agent_headers,
        )
        retry_after = refused.headers.get("retry-after")
        assert (
            refused.status_code,
            refused.json(),
            retry_after is not None and int(retry_after) >= 1,
        ) == (429, {"detail": "Too many external messages; retry later"}, True)

    def test_braked_run_stores_the_message_and_returns_turn_null(self, schedule_app, agent_headers):
        """D11: a braked run takes no turn from a machine client (turn is null)."""
        run_id = self._kick(schedule_app.client)
        asyncio.run(_post_brake_question(schedule_app.engine, run_id))
        response = schedule_app.client.post(
            f"{BASE}/external/messages",
            json={"text": "hello", "run_id": run_id, "author": "mcp"},
            headers=agent_headers,
        )
        payload = response.json()
        assert (
            response.status_code,
            payload["message"]["body"],
            payload["message"]["author_kind"],
            payload["turn"],
        ) == (201, "hello", "external", None)

    def test_external_message_publishes_the_same_topics_as_chat(self, schedule_app, agent_headers):
        """D14: the route uses ``context.service`` and publishes like ``/chat``."""
        run_id = self._kick(schedule_app.client)
        asyncio.run(_drain_queued_turns(schedule_app.engine, run_id))
        bus = _RecordingBus()
        app.state.hook_bus = bus
        response = schedule_app.client.post(
            f"{BASE}/external/messages",
            json={"text": "hello", "run_id": run_id, "author": "mcp"},
            headers=agent_headers,
        )
        assert response.status_code == 201, response.text
        topics = {topic for topic, _ in bus.published}
        assert ("pwnagent.message" in topics, "pwnagent.turn" in topics, "hunt.event" in topics) == (
            True,
            True,
            True,
        )
        turns = [payload for topic, payload in bus.published if topic == "pwnagent.turn"]
        messages = [payload for topic, payload in bus.published if topic == "pwnagent.message"]
        assert (
            any(t.get("trigger") == "external_message" for t in turns),
            any(m.get("author_kind") == "external" for m in messages),
            all(p.get("session_id") == "demo" for topic, p in bus.published if topic != "hunt.event"),
        ) == (True, True, True)


class TestScheduledActionsPublish:
    """D14: a schedule fires with server authority and publishes like the route.

    The clock wiring builds ``make_pwnagent_on_change(hook_bus, session_name)``
    and passes the bus down to the action, so a scheduled turn/kick reaches the
    Web tab on the same topics (``pwnagent.turn``, ``pwnagent.message``,
    ``hunt.event``) a person's ``POST /turns``/``POST /kick`` would.
    """

    def _bus(self):
        bus = _RecordingBus()
        app.state.hook_bus = bus
        return bus

    def test_scheduled_turn_publishes_the_same_topics_as_post_turns(self, schedule_app):
        from pwnproxy.services.pwnagent.config import PwnAgentConfig
        from pwnproxy.services.pwnagent.schedule_actions import enqueue_scheduled_turn
        from pwnproxy.transport.rest.pwnagent import make_pwnagent_on_change

        run_id = schedule_app.client.post(f"{BASE}/kick", json={}).json()["run"]["id"]
        asyncio.run(_drain_queued_turns(schedule_app.engine, run_id))
        bus = self._bus()
        on_change = make_pwnagent_on_change(bus, "demo")
        result = asyncio.run(
            enqueue_scheduled_turn(
                schedule_app.engine,
                PwnAgentConfig(),
                run_id=run_id,
                scope=schedule_app.sm.scope,
                on_change=on_change,
                hook_bus=bus,
                session_name="demo",
            )
        )
        assert (result.acted, "scheduled" in result.detail) == (True, True)
        topics = {topic for topic, _ in bus.published}
        turns = [payload for topic, payload in bus.published if topic == "pwnagent.turn"]
        events = [payload for topic, payload in bus.published if topic == "hunt.event"]
        assert (
            "pwnagent.turn" in topics,
            "hunt.event" in topics,
            [t.get("trigger") for t in turns],
            all(t.get("session_id") == "demo" for t in turns),
            all(e.get("session_id") == "demo" for e in events),
        ) == (True, True, ["scheduled"], True, True)

    def test_scheduled_kick_publishes_the_same_topics_as_post_kick(self, schedule_app):
        from pwnproxy.services.hunt.service import HuntService
        from pwnproxy.services.pwnagent.schedule_actions import kick_scheduled_run
        from pwnproxy.transport.rest.pwnagent import make_pwnagent_on_change

        bus = self._bus()
        on_change = make_pwnagent_on_change(bus, "demo")
        result = asyncio.run(
            kick_scheduled_run(
                HuntService(schedule_app.engine),
                engine=schedule_app.engine,
                scope=schedule_app.sm.scope,
                on_change=on_change,
                hook_bus=bus,
                session_name="demo",
            )
        )
        assert result.acted is True
        topics = {topic for topic, _ in bus.published}
        turns = [payload for topic, payload in bus.published if topic == "pwnagent.turn"]
        events = [payload for topic, payload in bus.published if topic == "hunt.event"]
        assert (
            "pwnagent.turn" in topics,
            "hunt.event" in topics,
            [t.get("trigger") for t in turns],
            all(t.get("session_id") == "demo" for t in turns),
            all(e.get("session_id") == "demo" for e in events),
        ) == (True, True, ["kickoff"], True, True)
