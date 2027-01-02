"""REST contract tests for pwnagent (D13/D14, tasks 5.1/5.3/5.4).

Eleven routes under ``/api/v1/pwnagent`` over the active session's
``hunt.db`` (:mod:`pwnproxy.transport.rest.pwnagent`), mirroring the
hunt REST contract: body ``422`` -> session/engine ``409``/``503`` ->
scope ``403`` -> not-found ``404`` -> conflict ``409``. Writes need the
``full`` token; the optional ``X-PwnAgent-Participant`` header (D10) is
cooperative attribution -- unknown id ``422``, ``auditor`` ``403``, and
absent header the write proceeds as ``"human"`` (asserted explicitly).

Publishing (D14): ``pwnagent.message``/``.board``/``.turn`` carry the
committed item plus ``session_id``; the hunt mirror rides ``hunt.event``
as before, and a dead bus never fails a committed request.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import update
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from pwnproxy.services.hunt.storage import HuntStorage
from pwnproxy.services.pwnagent.service import PwnAgentService
from pwnproxy.services.pwnagent.storage import HuntParticipantORM, PwnAgentStorage
from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.shared.api_token import SCOPE_AGENT, write_token
from pwnproxy.shared.bus.topics import (
    PWN_AGENT_BOARD,
    PWN_AGENT_MESSAGE,
    PWN_AGENT_PRESENCE,
    PWN_AGENT_TURN,
    TOPIC_QOS,
    QoSClass,
)
from pwnproxy.shared.hooks import HookBus
from pwnproxy.transport.rest.app import app

BASE = "/api/v1/pwnagent"
AGENT_TOKEN = "test-agent-token-pwnagent-3f8a1c9e2b7d"
NO_ENGINE = "Pwnagent storage engine not available"


# ── Helpers ──────────────────────────────────────────────────────────────────


def _kick(client, **body):
    response = client.post(f"{BASE}/kick", json=body)
    assert response.status_code == 201, response.text
    return response.json()


def _participant(client, name: str = "eric") -> dict:
    response = client.post(f"{BASE}/participants", json={"name": name})
    assert response.status_code == 201, response.text
    return response.json()


async def _set_participant_cap(engine, participant_id: str, cap: str) -> None:
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with factory() as session:
        await session.execute(
            update(HuntParticipantORM).where(HuntParticipantORM.id == participant_id).values(cap=cap)
        )
        await session.commit()


async def _post_brake_question(engine, run_id: str) -> None:
    """A brake question with no human reply: the run is braked (D4/D15)."""
    await PwnAgentService(engine).post_message(
        run_id,
        author_kind="system",
        author="orchestrator",
        kind="question",
        body="Cost limit reached. Continue?",
        payload={"brake": "cost"},
    )


class _RecordingBus:
    """Sync bus double recording every publish (mirrors the hunt tests)."""

    def __init__(self) -> None:
        self.published: list[tuple[str, dict]] = []

    def publish(self, channel: str, data: dict) -> None:
        self.published.append((channel, data))


class _ExplodingBus:
    """Sync bus double whose publish always fails."""

    def publish(self, channel: str, data: dict) -> None:
        raise RuntimeError("bus down")


# ── Fixtures ─────────────────────────────────────────────────────────────────


@pytest.fixture
def pwnagent_app(api_client, tmp_path):
    """The real API app over a fresh ``hunt.db`` of session ``demo``.

    Clears a leftover ``app.state.agents_storage`` before yielding (the kick
    route resolves it) and disposes the engine the route created on teardown,
    so a previous test's temporary ``agents.db`` never leaks in.
    """
    previous_agents_storage = getattr(app.state, "agents_storage", None)
    if hasattr(app.state, "agents_storage"):
        delattr(app.state, "agents_storage")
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
    try:
        with api_client(app) as client:
            yield SimpleNamespace(client=client, sm=sm, engine=engine, tmp_path=tmp_path)
    finally:
        route_storage = getattr(app.state, "agents_storage", None)
        if route_storage is not None and route_storage is not previous_agents_storage:
            route_engine = getattr(route_storage, "engine", None)
            if route_engine is not None:
                asyncio.run(route_engine.dispose())
        if previous_agents_storage is None:
            if hasattr(app.state, "agents_storage"):
                delattr(app.state, "agents_storage")
        else:
            app.state.agents_storage = previous_agents_storage
        asyncio.run(engine.dispose())
        for attribute in ("session_manager", "hook_bus", "hunt_engine"):
            if hasattr(app.state, attribute):
                delattr(app.state, attribute)


@pytest.fixture
def agent_headers(tmp_path, monkeypatch):
    """Headers of an ``agent`` token written to a temporary config dir."""
    config_dir = tmp_path / "agent-config"
    config_dir.mkdir()
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(config_dir))
    write_token(SCOPE_AGENT, AGENT_TOKEN)
    return {"Authorization": f"Bearer {AGENT_TOKEN}"}


# ── Authentication and session/engine gates ─────────────────────────────────


class TestGates:
    def test_no_token_is_401(self, pwnagent_app):
        response = TestClient(app).get(f"{BASE}/state")
        assert (response.status_code, response.json()) == (
            401,
            {"detail": "Missing or invalid API token"},
        )

    def test_agent_token_cannot_write(self, pwnagent_app, agent_headers):
        run_id = _kick(pwnagent_app.client)["run"]["id"]
        response = pwnagent_app.client.post(
            f"{BASE}/turns", json={"run_id": run_id}, headers=agent_headers
        )
        assert (response.status_code, response.json()) == (
            403,
            {"detail": "This token does not grant access to this resource"},
        )

    def test_agent_token_can_read(self, pwnagent_app, agent_headers):
        _kick(pwnagent_app.client)
        response = pwnagent_app.client.get(f"{BASE}/state", headers=agent_headers)
        assert response.status_code == 200, response.text

    def test_no_session_is_409(self, pwnagent_app):
        pwnagent_app.sm.has_active_session = False
        response = pwnagent_app.client.get(f"{BASE}/state")
        assert response.status_code == 409, response.text

    def test_no_engine_is_503(self, pwnagent_app):
        pwnagent_app.sm.get_hunt_engine.return_value = None
        response = pwnagent_app.client.get(f"{BASE}/state")
        assert (response.status_code, response.json()) == (503, {"detail": NO_ENGINE})

    def test_malformed_body_beats_scope_403(self, pwnagent_app, agent_headers):
        """Error order (D13): body ``422`` before the scope ``403``."""
        response = pwnagent_app.client.post(
            f"{BASE}/chat", json={"text": ""}, headers=agent_headers
        )
        assert response.status_code == 422, response.text


# ── Kick + state ─────────────────────────────────────────────────────────────


class TestKickAndState:
    def test_kick_happy_path_goal_lands_in_chat(self, pwnagent_app):
        client = pwnagent_app.client
        kicked = _kick(client, goal="Assess the test shop", title="Shop audit")
        run, turn = kicked["run"], kicked["turn"]
        chat = client.get(f"{BASE}/chat", params={"run_id": run["id"]}).json()
        assert (
            run["status"],
            run["ended_at"],
            turn["run_id"],
            turn["state"],
            turn["trigger"],
            turn["trigger_ref"],
            [(m["author_kind"], m["author"], m["kind"], m["body"]) for m in chat["data"]],
        ) == (
            "running",
            None,
            run["id"],
            "queued",
            "kickoff",
            str(chat["data"][0]["id"]),
            [("human", "human", "text", "Shop audit\n\nAssess the test shop")],
        )

    def test_kick_run_origin_is_pwnagent(self, pwnagent_app):
        kicked = _kick(pwnagent_app.client)
        assert kicked["run"]["origin"] == "pwnagent"
        state = pwnagent_app.client.get(f"{BASE}/state").json()
        assert state["run"]["origin"] == "pwnagent"

    def test_kick_without_body(self, pwnagent_app):
        response = pwnagent_app.client.post(f"{BASE}/kick")
        assert response.status_code == 201, response.text
        assert response.json()["turn"]["trigger"] == "kickoff"

    def test_kick_stores_and_publishes_same_app_and_ignore_history(self, pwnagent_app):
        client = pwnagent_app.client
        kicked = _kick(client, same_app=True, ignore_history=True)
        run_id = kicked["run"]["id"]

        async def _stored() -> tuple:
            from sqlalchemy.ext.asyncio import async_sessionmaker

            from pwnproxy.services.hunt.storage import HuntRunORM

            factory = async_sessionmaker(pwnagent_app.engine, expire_on_commit=False)
            async with factory() as session:
                row = await session.get(HuntRunORM, run_id)
                assert row is not None
                return row.same_app, row.ignore_history

        state = client.get(f"{BASE}/state", params={"run_id": run_id}).json()["run"]
        assert (
            kicked["run"]["same_app"],
            kicked["run"]["ignore_history"],
            state["same_app"],
            state["ignore_history"],
            asyncio.run(_stored()),
        ) == (True, True, True, True, (True, True))

    def test_kick_defaults_are_false(self, pwnagent_app):
        kicked = _kick(pwnagent_app.client)
        assert (
            kicked["run"]["same_app"],
            kicked["run"]["ignore_history"],
        ) == (False, False)

    def test_kick_non_boolean_history_flag_is_422(self, pwnagent_app):
        response = pwnagent_app.client.post(
            f"{BASE}/kick", json={"same_app": "yes"}
        )
        assert response.status_code == 422
        assert response.json()["detail"][0]["loc"] == ["body", "same_app"]
        assert pwnagent_app.client.get(f"{BASE}/turns").status_code == 409

    def test_old_hunt_db_run_reads_both_history_flags_false(self, tmp_path, api_client):
        """A ``hunt_runs`` table predating the columns migrates and reads false."""
        from sqlalchemy import text
        from sqlalchemy.ext.asyncio import create_async_engine

        old_engine = create_async_engine(
            f"sqlite+aiosqlite:///{(tmp_path / 'old-hunt.db').as_posix()}"
        )

        async def _seed() -> None:
            async with old_engine.begin() as conn:
                await conn.execute(
                    text(
                        "CREATE TABLE hunt_runs ("
                        "id VARCHAR(36) NOT NULL, origin VARCHAR(20) NOT NULL DEFAULT 'external', "
                        "status VARCHAR(20) NOT NULL DEFAULT 'running', "
                        "started_at VARCHAR(40) NOT NULL DEFAULT '', ended_at VARCHAR(40), "
                        "model_policy TEXT NOT NULL DEFAULT '{}', host_request_budget INTEGER, "
                        "summary TEXT, pause_by VARCHAR(20), pause_reason VARCHAR(40), "
                        "pause_since VARCHAR(40), end_reason VARCHAR(40), PRIMARY KEY (id))"
                    )
                )
                await conn.execute(
                    text(
                        "INSERT INTO hunt_runs (id, origin, status, started_at) "
                        "VALUES ('old-run', 'pwnagent', 'running', '2026-01-01T00:00:00+00:00')"
                    )
                )

        async def _migrate() -> None:
            await HuntStorage(old_engine).create_table()
            await PwnAgentStorage(old_engine).create_table()

        asyncio.run(_seed())
        asyncio.run(_migrate())
        sm = MagicMock()
        sm.has_active_session = True
        sm.active_name = "demo"
        sm.get_hunt_engine.return_value = old_engine
        sm.scope = ScopeConfig({"enabled": True, "in_scope": ["*"]})
        app.state.session_manager = sm
        app.state.hook_bus = HookBus()
        try:
            with api_client(app) as client:
                state = client.get(f"{BASE}/state", params={"run_id": "old-run"}).json()
        finally:
            asyncio.run(old_engine.dispose())
            for attribute in ("session_manager", "hook_bus", "hunt_engine"):
                if hasattr(app.state, attribute):
                    delattr(app.state, attribute)
        assert (
            state["run"]["same_app"],
            state["run"]["ignore_history"],
        ) == (False, False)

    def test_second_kick_while_active_is_409(self, pwnagent_app):
        _kick(pwnagent_app.client)
        response = pwnagent_app.client.post(f"{BASE}/kick", json={})
        assert (response.status_code, response.json()) == (
            409,
            {"detail": "A pwnagent run is already active"},
        )

    def test_kick_with_scope_off_is_409(self, pwnagent_app):
        pwnagent_app.sm.scope = ScopeConfig({"enabled": False, "in_scope": ["*"]})
        response = pwnagent_app.client.post(f"{BASE}/kick", json={})
        assert (response.status_code, response.json()) == (
            409,
            {
                "detail": "Pwnagent not started: the scope is off. "
                "Turn the scope on and add at least one target."
            },
        )

    def test_state_without_active_run_is_409(self, pwnagent_app):
        response = pwnagent_app.client.get(f"{BASE}/state")
        assert (response.status_code, response.json()) == (
            409,
            {"detail": "No active pwnagent run — kick one first"},
        )

    def test_state_unknown_run_is_404(self, pwnagent_app):
        response = pwnagent_app.client.get(f"{BASE}/state", params={"run_id": "no-such-run"})
        assert response.status_code == 404, response.text

    def test_state_composes_run_counts_approvals_participants(self, pwnagent_app):
        client = pwnagent_app.client
        run_id = _kick(client)["run"]["id"]
        participant = _participant(client)
        task = client.post(
            f"{BASE}/board", json={"title": "probe export", "role": "pentest-discovery"}
        ).json()
        message = client.post(f"{BASE}/chat", json={"text": "hello"}).json()["message"]

        state = client.get(f"{BASE}/state", params={"run_id": run_id}).json()
        assert (
            state["run"]["id"],
            state["counts"],
            state["pending_approvals"],
            state["last_message_id"],
            [p["id"] for p in state["participants"]],
            task["id"],
        ) == (
            run_id,
            {
                "proposed": 1,
                "in_progress": 0,
                "awaiting_human": 0,
                "blocked": 0,
                "done": 0,
                "discarded": 0,
            },
            [],
            message["id"],
            [participant["id"]],
            task["id"],
        )


# ── Chat (D8/D10) ────────────────────────────────────────────────────────────


class TestChat:
    def test_post_without_active_run_is_409(self, pwnagent_app):
        response = pwnagent_app.client.post(f"{BASE}/chat", json={"text": "hello"})
        assert response.status_code == 409, response.text

    def test_post_with_participant_header_attributes_and_coalesces(self, pwnagent_app):
        client = pwnagent_app.client
        participant = _participant(client)
        kicked = _kick(client)
        posted = client.post(
            f"{BASE}/chat",
            json={"text": "first findings attached"},
            headers={"X-PwnAgent-Participant": participant["id"]},
        )
        assert posted.status_code == 201, posted.text
        body = posted.json()
        assert (
            body["message"]["author"],
            body["message"]["author_kind"],
            body["message"]["kind"],
            body["message"]["body"],
            body["turn"]["id"],
            body["turn"]["trigger"],
        ) == (
            participant["id"],
            "human",
            "text",
            "first findings attached",
            kicked["turn"]["id"],  # grouped into the already-queued kickoff
            "kickoff",
        )

    def test_unknown_participant_header_is_422(self, pwnagent_app):
        _kick(pwnagent_app.client)
        response = pwnagent_app.client.post(
            f"{BASE}/chat",
            json={"text": "hello"},
            headers={"X-PwnAgent-Participant": "no-such-participant"},
        )
        assert (response.status_code, response.json()) == (
            422,
            {"detail": "Unknown X-PwnAgent-Participant"},
        )

    def test_auditor_header_is_403_but_omitting_it_writes(self, pwnagent_app):
        """D10 cooperative attribution: the auditor ``403`` fires only
        when the header is sent; without it the same write proceeds."""
        client = pwnagent_app.client
        auditor = _participant(client, "audrey")
        asyncio.run(_set_participant_cap(pwnagent_app.engine, auditor["id"], "auditor"))
        _kick(client)

        refused = client.post(
            f"{BASE}/chat",
            json={"text": "from the auditor"},
            headers={"X-PwnAgent-Participant": auditor["id"]},
        )
        allowed = client.post(f"{BASE}/chat", json={"text": "from the auditor"})
        assert (
            refused.status_code,
            refused.json(),
            allowed.status_code,
            allowed.json()["message"]["author"],
        ) == (
            403,
            {"detail": "Participant capability does not allow writes"},
            201,
            "human",
        )

    def test_in_reply_to_unknown_message_is_404(self, pwnagent_app):
        _kick(pwnagent_app.client)
        response = pwnagent_app.client.post(
            f"{BASE}/chat", json={"text": "answer", "in_reply_to": 9999}
        )
        assert response.status_code == 404, response.text

    def test_cursor_pages_ascending(self, pwnagent_app):
        client = pwnagent_app.client
        run_id = _kick(client, goal="goal")["run"]["id"]
        first = client.post(f"{BASE}/chat", json={"text": "one"}).json()["message"]
        second = client.post(f"{BASE}/chat", json={"text": "two"}).json()["message"]

        page = client.get(
            f"{BASE}/chat", params={"run_id": run_id, "after_id": first["id"]}
        ).json()
        assert [(m["id"], m["body"]) for m in page["data"]] == [(second["id"], "two")]

    def test_chat_for_unknown_run_is_404(self, pwnagent_app):
        response = pwnagent_app.client.get(f"{BASE}/chat", params={"run_id": "nope"})
        assert response.status_code == 404, response.text


# ── Board ────────────────────────────────────────────────────────────────────


class TestBoard:
    def test_create_list_patch_happy_path(self, pwnagent_app):
        client = pwnagent_app.client
        run_id = _kick(client)["run"]["id"]
        created = client.post(
            f"{BASE}/board",
            json={
                "title": "probe /export",
                "role": "pentest-discovery",
                "host": "a.test",
                "priority": 10,
            },
        )
        assert created.status_code == 201, created.text
        task = created.json()
        listed = client.get(
            f"{BASE}/board", params={"run_id": run_id, "status": "proposed"}
        ).json()
        moved = client.patch(f"{BASE}/board/{task['id']}", json={"status": "in_progress"})
        reprioritized = client.patch(f"{BASE}/board/{task['id']}", json={"priority": 5})
        assert (
            (task["status"], task["created_by"], task["priority"], task["host"]),
            listed,
            (moved.status_code, moved.json()["status"]),
            (reprioritized.status_code, reprioritized.json()["priority"]),
        ) == (
            ("proposed", "human", 10, "a.test"),
            {"data": [task]},
            (200, "in_progress"),
            (200, 5),
        )

    def test_create_for_unknown_run_is_404(self, pwnagent_app):
        response = pwnagent_app.client.post(
            f"{BASE}/board",
            json={"run_id": "no-such-run", "title": "x", "role": "pentest-discovery"},
        )
        assert response.status_code == 404, response.text

    def test_create_without_active_run_is_409(self, pwnagent_app):
        response = pwnagent_app.client.post(
            f"{BASE}/board", json={"title": "x", "role": "pentest-discovery"}
        )
        assert response.status_code == 409, response.text

    def test_illegal_transition_is_409_and_unknown_task_404(self, pwnagent_app):
        client = pwnagent_app.client
        _kick(client)
        task = client.post(
            f"{BASE}/board", json={"title": "x", "role": "pentest-discovery"}
        ).json()
        illegal = client.patch(f"{BASE}/board/{task['id']}", json={"status": "done"})
        missing = client.patch(f"{BASE}/board/no-such-task", json={"status": "in_progress"})
        assert (illegal.status_code, missing.status_code) == (409, 404)

    def test_empty_patch_is_422(self, pwnagent_app):
        _kick(pwnagent_app.client)
        task = pwnagent_app.client.post(
            f"{BASE}/board", json={"title": "x", "role": "pentest-discovery"}
        ).json()
        response = pwnagent_app.client.patch(f"{BASE}/board/{task['id']}", json={})
        assert response.status_code == 422, response.text


# ── Turns + stop ─────────────────────────────────────────────────────────────


class TestTurns:
    def test_manual_turn_is_idempotent(self, pwnagent_app):
        client = pwnagent_app.client
        run_id = _kick(client)["run"]["id"]
        # Claim the kickoff so the manual enqueue creates a fresh queued row.
        asyncio.run(PwnAgentService(pwnagent_app.engine).claim_turn())
        first = client.post(f"{BASE}/turns", json={"run_id": run_id, "reason": "sigue"})
        second = client.post(f"{BASE}/turns", json={"run_id": run_id})
        assert (first.status_code, second.status_code, second.json()) == (
            202,
            202,
            {"turn": {**first.json()["turn"]}},
        )
        assert first.json()["turn"]["trigger"] == "manual"
        listed = client.get(f"{BASE}/turns", params={"run_id": run_id}).json()
        assert [(t["trigger"], t["state"]) for t in listed["data"]] == [
            ("kickoff", "running"),
            ("manual", "queued"),
        ]

    def test_manual_turn_unknown_run_is_404(self, pwnagent_app):
        response = pwnagent_app.client.post(f"{BASE}/turns", json={"run_id": "nope"})
        assert response.status_code == 404, response.text

    def test_manual_turn_on_terminal_run_is_409(self, pwnagent_app):
        client = pwnagent_app.client
        run_id = _kick(client)["run"]["id"]
        closed = client.post(
            f"/api/v1/hunt/runs/{run_id}/close", json={"status": "completed"}
        )
        assert closed.status_code == 200, closed.text
        response = client.post(f"{BASE}/turns", json={"run_id": run_id})
        assert (response.status_code, response.json()) == (
            409,
            {"detail": "Hunt run is already terminal"},
        )

    def test_manual_turn_while_braked_is_409(self, pwnagent_app):
        client = pwnagent_app.client
        run_id = _kick(client)["run"]["id"]
        asyncio.run(_post_brake_question(pwnagent_app.engine, run_id))
        response = client.post(f"{BASE}/turns", json={"run_id": run_id})
        assert (response.status_code, response.json()) == (
            409,
            {"detail": "Run is braked; answer the brake question in chat first"},
        )

    def test_stop_route_is_gone_404_and_queued_turn_untouched(self, pwnagent_app):
        """The stop route was removed (pause/resume replace it): the path
        answers the exact FastAPI 404 for an existing run and its queued
        turn stays ``queued`` -- nothing cancelled, nothing flagged."""
        client = pwnagent_app.client
        run_id = _kick(client)["run"]["id"]
        response = client.post(f"{BASE}/runs/{run_id}/stop")
        turns = client.get(f"{BASE}/turns", params={"run_id": run_id}).json()["data"]
        assert (
            response.status_code,
            response.json(),
            [(t["state"], t["cancel_requested"]) for t in turns],
        ) == (
            404,
            {"detail": "Not Found"},
            [("queued", False)],
        )


# ── Participants ─────────────────────────────────────────────────────────────


class TestParticipants:
    def test_create_first_owner_second_tester_duplicate_409(self, pwnagent_app):
        client = pwnagent_app.client
        first = client.post(f"{BASE}/participants", json={"name": "eric"})
        second = client.post(f"{BASE}/participants", json={"name": "audrey"})
        duplicate = client.post(f"{BASE}/participants", json={"name": "eric"})
        assert (
            first.status_code,
            first.json()["name"],
            first.json()["cap"],
            sorted(first.json()),
            second.json()["cap"],
            duplicate.status_code,
        ) == (201, "eric", "owner", ["cap", "id", "name"], "tester", 409)



# ── D16 presence on writes: only the participant who wrote is marked ────────


class _RecordingPresence:
    """A ``Presence`` double that records marks and can be made to raise."""

    def __init__(self, *, fail: bool = False) -> None:
        self.marks: list[tuple[str, str]] = []
        self.fail = fail

    async def mark_present(self, session_name: str, participant_id: str) -> None:
        if self.fail:
            raise RuntimeError("presence store exploded")
        self.marks.append((session_name, participant_id))

    async def list_present(self, session_name: str) -> list[str]:
        return [pid for name, pid in self.marks if name == session_name]

    async def aclose(self) -> None:
        return None


class TestPresenceOnWrites:
    def test_the_participant_who_writes_is_marked_present(self, pwnagent_app):
        """A write carrying the participant header marks that participant present."""
        from pwnproxy.services.pwnagent.presence import session_key

        presence = _RecordingPresence()
        app.state.pwnagent_presence = presence
        client = pwnagent_app.client
        alice = _participant(client, "alice")
        _kick(client)
        posted = client.post(
            f"{BASE}/chat",
            json={"text": "hi"},
            headers={"X-PwnAgent-Participant": alice["id"]},
        )
        expected_session_key = session_key(
            "demo", str(pwnagent_app.engine.url.database)
        )
        assert (posted.status_code, presence.marks) == (
            201,
            [(expected_session_key, alice["id"])],
        )

    def test_another_participant_is_not_marked(self, pwnagent_app):
        """Only the writer is marked: a second participant in the catalog is not."""
        presence = _RecordingPresence()
        app.state.pwnagent_presence = presence
        client = pwnagent_app.client
        alice = _participant(client, "alice")
        bob = _participant(client, "bob")
        _kick(client)
        client.post(
            f"{BASE}/chat",
            json={"text": "hi"},
            headers={"X-PwnAgent-Participant": alice["id"]},
        )
        marked = [pid for _key, pid in presence.marks]
        assert (marked, bob["id"] not in marked) == ([alice["id"]], True)

    def test_a_write_without_the_header_marks_nobody(self, pwnagent_app):
        """Absent header: attributed to ``human`` and no presence mark at all."""
        presence = _RecordingPresence()
        app.state.pwnagent_presence = presence
        client = pwnagent_app.client
        _participant(client, "alice")
        _kick(client)
        posted = client.post(f"{BASE}/chat", json={"text": "hi"})
        assert (posted.status_code, presence.marks) == (201, [])

    def test_a_failing_presence_does_not_change_the_response(self, pwnagent_app):
        """A presence backend that raises must not alter the write's answer."""
        app.state.pwnagent_presence = _RecordingPresence(fail=True)
        client = pwnagent_app.client
        alice = _participant(client, "alice")
        _kick(client)
        response = client.post(
            f"{BASE}/chat",
            json={"text": "hi"},
            headers={"X-PwnAgent-Participant": alice["id"]},
        )
        assert (response.status_code, response.json()["message"]["author"]) == (
            201,
            alice["id"],
        )

    def test_no_presence_on_state_is_a_normal_write(self, pwnagent_app):
        """Without the worker wiring there is no roster; the write still succeeds."""
        if hasattr(app.state, "pwnagent_presence"):
            delattr(app.state, "pwnagent_presence")
        client = pwnagent_app.client
        alice = _participant(client, "alice")
        _kick(client)
        response = client.post(
            f"{BASE}/chat",
            json={"text": "hi"},
            headers={"X-PwnAgent-Participant": alice["id"]},
        )
        assert response.status_code == 201, response.text


# ── Publishing (D14) ─────────────────────────────────────────────────────────


class TestPublishing:
    def test_committed_changes_publish_pwnagent_topics_and_hunt_mirror(self, pwnagent_app):
        bus = _RecordingBus()
        app.state.hook_bus = bus
        client = pwnagent_app.client
        run_id = _kick(client, goal="goal")["run"]["id"]
        message = client.post(f"{BASE}/chat", json={"text": "hello"}).json()["message"]
        task = client.post(
            f"{BASE}/board", json={"title": "t", "role": "pentest-discovery"}
        ).json()
        goal_id = client.get(f"{BASE}/chat", params={"run_id": run_id}).json()["data"][0]["id"]

        by_topic: dict[str, list[dict]] = {}
        for topic, payload in bus.published:
            by_topic.setdefault(topic, []).append(payload)
        assert (
            [p["id"] for p in by_topic["pwnagent.message"]],
            by_topic["pwnagent.message"][0]["session_id"],
            [p["id"] for p in by_topic["pwnagent.board"]],
            any(p["trigger"] == "kickoff" for p in by_topic["pwnagent.turn"]),
            all(p["session_id"] == "demo" for p in by_topic["hunt.event"]),
            task["run_id"],
        ) == (
            [goal_id, message["id"]],  # the kick's goal message publishes too
            "demo",
            [task["id"]],
            True,
            True,
            run_id,
        )

    def test_dead_bus_still_answers_committed_request(self, pwnagent_app):
        app.state.hook_bus = _ExplodingBus()
        _kick(pwnagent_app.client)
        response = pwnagent_app.client.post(f"{BASE}/chat", json={"text": "hello"})
        assert response.status_code == 201, response.text


# ── Bus topics and rooms (D14) ───────────────────────────────────────────────


class TestBusTopics:
    def test_qos_classes_match_d14(self):
        assert (
            TOPIC_QOS[PWN_AGENT_MESSAGE],
            TOPIC_QOS[PWN_AGENT_BOARD],
            TOPIC_QOS[PWN_AGENT_TURN],
            TOPIC_QOS[PWN_AGENT_PRESENCE],
        ) == (
            QoSClass.CRITICAL,
            QoSClass.IMPORTANT,
            QoSClass.IMPORTANT,
            QoSClass.BEST_EFFORT,
        )

    def test_topics_route_to_the_session_hunt_room(self):
        from pwnproxy.transport.ws.events import RoomDispatcher, RoomManager

        dispatcher = RoomDispatcher(HookBus(), RoomManager())
        rooms = {
            topic: dispatcher._room_for(topic, "demo", None)
            for topic in (
                PWN_AGENT_MESSAGE,
                PWN_AGENT_BOARD,
                PWN_AGENT_TURN,
                PWN_AGENT_PRESENCE,
            )
        }
        untagged = dispatcher._room_for(PWN_AGENT_MESSAGE, None, None)
        assert (rooms, untagged) == (
            {
                PWN_AGENT_MESSAGE: "hunt:demo",
                PWN_AGENT_BOARD: "hunt:demo",
                PWN_AGENT_TURN: "hunt:demo",
                PWN_AGENT_PRESENCE: "hunt:demo",
            },
            None,
        )

    def test_topics_are_subscribed_channels(self):
        from pwnproxy.transport.ws.events import RoomDispatcher

        assert set(RoomDispatcher._CHANNELS) >= {
            PWN_AGENT_MESSAGE,
            PWN_AGENT_BOARD,
            PWN_AGENT_TURN,
            PWN_AGENT_PRESENCE,
        }


# ── Lifecycle events at the task boundaries (tasks 3.1, D8) ──────────────────


class TestLifecycleEvents:
    def test_kick_and_two_turns_emit_run_started_once(self, pwnagent_app):
        """Point 3: ``run_started`` is ONCE per run (the kick), not per turn."""
        from pwnproxy.services.pwnagent import lifecycle

        events: list[tuple[str, dict]] = []

        def on_started(event) -> None:
            events.append((event.name, dict(event.data)))

        lifecycle.subscribe("test-run-started", lifecycle.RUN_STARTED, on_started)
        try:
            client = pwnagent_app.client
            kicked = _kick(client)
            run_id = kicked["run"]["id"]
            service = PwnAgentService(pwnagent_app.engine)

            async def _claim_and_finish() -> None:
                claimed = await service.claim_turn()
                assert claimed is not None
                await service.finish_turn(claimed.item["id"], state="done")

            # Claim + finish the kickoff turn, then add and claim + finish a
            # manual turn: two turns, one run, so ONE ``run_started``.
            asyncio.run(_claim_and_finish())
            client.post(f"{BASE}/turns", json={"run_id": run_id})
            asyncio.run(_claim_and_finish())
        finally:
            lifecycle.unsubscribe("test-run-started", lifecycle.RUN_STARTED)

        started = [data for name, data in events if name == "run_started"]
        assert started == [
            {"run_id": run_id, "origin": "pwnagent", "trigger": "kick"}
        ]

    def test_chat_message_emits_message_received(self, pwnagent_app):
        """Point 4: ``/chat`` (``post_human_message``) emits ``message_received``."""
        from pwnproxy.services.pwnagent import lifecycle

        messages: list[dict] = []

        def on_message(event) -> None:
            messages.append(dict(event.data))

        lifecycle.subscribe("test-message-received", lifecycle.MESSAGE_RECEIVED, on_message)
        try:
            client = pwnagent_app.client
            run_id = _kick(client)["run"]["id"]  # creates the run + kickoff turn
            messages.clear()  # ignore the kickoff goal's own message
            reply = client.post(
                f"{BASE}/chat", json={"text": "hello from eric", "run_id": run_id}
            )
            assert reply.status_code == 201, reply.text
        finally:
            lifecycle.unsubscribe("test-message-received", lifecycle.MESSAGE_RECEIVED)

        assert len(messages) == 1
        assert messages[0]["run_id"] == run_id
        assert messages[0]["author_kind"] == "human"
        assert messages[0]["kind"] == "text"
        assert "hello from eric" not in str(messages[0])


# ── Task 1.7: model_policy and the unusable-model chat notice ───────────────


@pytest.fixture
def kick_agents(pwnagent_app, tmp_path, monkeypatch):
    """A temporary ``agents.db`` behind ``app.state.agents_storage`` plus an
    isolated config dir so ``load_llm_config()`` sees no provider keys."""
    from pwnproxy.services.agents.storage import AgentsStorage

    config_dir = tmp_path / "kick-config"
    config_dir.mkdir()
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(config_dir))
    for var in (
        "PWNPROXY_AI_PROVIDER",
        "PWNPROXY_AI_FALLBACK_CHAIN",
        "PWNPROXY_AI_OPENAI_API_KEY",
        "PWNPROXY_AI_ANTHROPIC_API_KEY",
        "PWNPROXY_AI_OLLAMA_MODEL",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
    ):
        monkeypatch.delenv(var, raising=False)

    engine = create_async_engine(
        f"sqlite+aiosqlite:///{(tmp_path / 'agents.db').as_posix()}"
    )
    storage = AgentsStorage(engine)
    asyncio.run(storage.create_table())
    app.state.agents_storage = storage
    pwnagent_app.agents = storage
    yield pwnagent_app
    asyncio.run(engine.dispose())
    if hasattr(app.state, "agents_storage"):
        delattr(app.state, "agents_storage")


class TestKickModelPolicy:
    def test_kick_records_resolved_models_per_enabled_role(self, kick_agents):
        storage = kick_agents.agents
        asyncio.run(
            storage.create_agent(
                "api-audit",
                name="API Audit",
                llm={
                    "provider": "openai",
                    "model": "vendor/model-a",
                    "effort": "low",
                    "thinking": None,
                },
            )
        )
        asyncio.run(storage.create_agent("web-vulns", name="Web Vulns"))
        asyncio.run(storage.create_agent("disabled-role", name="Off", enabled=False))
        kicked = _kick(kick_agents.client)
        policy = kicked["run"]["model_policy"]
        assert set(policy["roles"]) == {"api-audit", "web-vulns"}
        assert policy["roles"]["api-audit"] == {
            "provider": "openai",
            "model": "vendor/model-a",
            "effort": "low",
            "thinking": None,
            "usable": False,
            "reason": "No API key configured",
        }
        # A role with nothing pinned follows the [ai] config: the auto chain's
        # head is ollama (not named in [ai], so not usable), same as list.
        assert policy["roles"]["web-vulns"] == {
            "provider": "ollama",
            "model": "llama3.2",
            "effort": None,
            "thinking": None,
            "usable": False,
            "reason": "Not named in [ai]",
        }
        assert policy["agent_defaults"] == {
            "provider": None,
            "model": None,
            "effort": None,
            "thinking": None,
        }

    def test_unusable_role_model_posts_a_system_chat_notice(self, kick_agents):
        storage = kick_agents.agents
        asyncio.run(
            storage.create_agent(
                "api-audit",
                name="API Audit",
                llm={
                    "provider": "anthropic",
                    "model": "claude-x",
                    "effort": None,
                    "thinking": None,
                },
            )
        )
        kicked = _kick(kick_agents.client)
        run_id = kicked["run"]["id"]
        chat = kick_agents.client.get(f"{BASE}/chat", params={"run_id": run_id}).json()
        system = [m for m in chat["data"] if m["author_kind"] == "system"]
        assert len(system) == 1
        body = system[0]["body"]
        assert "api-audit" in body
        assert "No API key configured" in body
        assert kicked["run"]["status"] == "running"

    def test_no_unusable_roles_means_no_system_notice(self, kick_agents):
        storage = kick_agents.agents
        asyncio.run(
            storage.create_agent(
                "api-audit",
                name="API Audit",
                llm={
                    "provider": "openai",
                    "model": "vendor/model-a",
                    "effort": None,
                    "thinking": None,
                },
            )
        )
        # Configure openai so the role is usable.
        config = kick_agents.tmp_path / "kick-config" / "config.toml"
        config.parent.mkdir(parents=True, exist_ok=True)
        config.write_text(
            "[ai]\nprovider = \"openai\"\n\n[ai.openai]\n"
            "model = \"vendor/model-a\"\napi_key = \"sk-test-0123456789\"\n"
            "base_url = \"https://openrouter.ai/api/v1\"\n",
            encoding="utf-8",
        )
        kicked = _kick(kick_agents.client)
        chat = kick_agents.client.get(
            f"{BASE}/chat", params={"run_id": kicked["run"]["id"]}
        ).json()
        assert [m for m in chat["data"] if m["author_kind"] == "system"] == []
        assert kicked["run"]["model_policy"]["roles"]["api-audit"]["usable"] is True
