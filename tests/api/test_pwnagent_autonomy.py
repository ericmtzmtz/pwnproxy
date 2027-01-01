"""REST contract tests for pwnagent pause/resume (pwnagent-autonomy, part A).

Covers ``contracts/autonomy-api.md`` sections 1 (the ``autonomy`` object,
part A fields), 4 (``POST /runs/{run_id}/pause`` and ``/resume``) and 9
(person pauses emit no event), over the real API app and a fresh ``hunt.db``.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from pwnproxy.services.hunt.service import HuntService
from pwnproxy.services.hunt.storage import HuntRunORM, HuntStorage, utc_now_iso
from pwnproxy.services.pwnagent.storage import HuntTurnORM, PwnAgentStorage
from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.shared.api_token import SCOPE_AGENT, write_token
from pwnproxy.shared.hooks import HookBus
from pwnproxy.transport.rest.app import app

BASE = "/api/v1/pwnagent"
AGENT_TOKEN = "test-agent-token-pwnagent-autonomy-5c1d"


def _kick(client, **body):
    response = client.post(f"{BASE}/kick", json=body)
    assert response.status_code == 201, response.text
    return response.json()


def _pause(client, run_id: str):
    return client.post(f"{BASE}/runs/{run_id}/pause")


def _resume(client, run_id: str):
    return client.post(f"{BASE}/runs/{run_id}/resume")


@pytest.fixture
def pwnagent_app(api_client, tmp_path, monkeypatch):
    """The real API app over a fresh ``hunt.db`` of session ``demo``.

    The kick route resolves the global role-catalog storage over
    ``app.state.agents_storage`` (creating it if absent); this fixture clears
    that attribute before yielding and restores whatever was there before on
    teardown (disposing the engine this test's route created), so a
    temporary ``agents.db`` never leaks into the next test of the process.

    It also points ``PWNPROXY_CONFIG_DIR`` at a per-test directory before
    anything resolves a storage: the saved run limits live in the shared
    per-process config directory, so without this a limits PUT here would
    leak into the next test file's factory defaults.
    """
    config_dir = tmp_path / "config"
    config_dir.mkdir()
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(config_dir))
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
    config_dir = tmp_path / "agent-config"
    config_dir.mkdir()
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(config_dir))
    write_token(SCOPE_AGENT, AGENT_TOKEN)
    return {"Authorization": f"Bearer {AGENT_TOKEN}"}


async def _make_running_turn(engine, run_id: str) -> int:
    """Insert a ``running`` turn for *run_id* (the cut in flight).

    ``started_at``/``created_at`` are the current UTC instant: a running
    turn's duration counts up to *now*, so a fixed past date would read as
    hours of work and reach the run's duration limit."""
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with factory() as session:
        now = utc_now_iso()
        row = HuntTurnORM(
            run_id=run_id,
            state="running",
            trigger="kickoff",
            created_at=now,
            started_at=now,
        )
        session.add(row)
        await session.commit()
        return int(row.id)


class TestPauseHappyPath:
    def test_pause_answers_paused_run_with_autonomy_object(self, pwnagent_app):
        client = pwnagent_app.client
        # The kickoff turn is queued (nothing in flight): the pause lands
        # immediately as ``paused``; the queued turn SURVIVES (claim_turn
        # skips a paused run, and resume coalesces into it).
        run_id = _kick(client)["run"]["id"]
        response = _pause(client, run_id)
        body = response.json()["run"]
        assert (
            response.status_code,
            body["id"],
            body["status"],
            body["pause_by"],
            body["pause_reason"],
            body["pause_since"] is not None,
            body["autonomy"],
        ) == (
            200,
            run_id,
            "paused",
            "person",
            "requested",
            True,
            {
                "state": "paused",
                "state_label": "Paused: Paused by a person",
                "can_pause": False,
                "can_resume": True,
                "resume_blocked_reason": None,
                "pause": {
                    "by": "person",
                    "reason": "requested",
                    "text": "Paused by a person",
                    "since": body["pause_since"],
                },
                "end_reason": None,
                "mode": "ask_me",
                "next_attempt": None,
                "limits": {
                    "cost_usd": 5,
                    "duration_s": 14400,
                    "llm_calls": 1000,
                    "requests_per_host": 1000,
                    "idle_turns": 5,
                },
                "usage": {
                    "cost_usd": 0.0,
                    "cost_unknown_calls": 0,
                    "llm_calls": 0,
                    "duration_s": 0,
                    "idle_turns": None,
                    "requests": None,
                },
            },
        )
        turns = client.get(f"{BASE}/turns", params={"run_id": run_id}).json()["data"]
        assert [t["state"] for t in turns] == ["queued"]

    def test_repeat_pause_is_idempotent(self, pwnagent_app):
        """Contract section 4: repeating pause answers the same item -- the
        pause bookkeeping and the autonomy object do not change (only
        ``last_event_id`` may grow, from the first pause's own cancelled-turn
        progress event)."""
        client = pwnagent_app.client
        run_id = _kick(client)["run"]["id"]
        first = _pause(client, run_id)
        second = _pause(client, run_id)
        first_run = first.json()["run"]
        second_run = second.json()["run"]
        assert (first.status_code, second.status_code) == (200, 200)
        assert {k: v for k, v in second_run.items() if k != "last_event_id"} == {
            k: v for k, v in first_run.items() if k != "last_event_id"
        }

    def test_pause_while_turn_running_reports_pausing(self, pwnagent_app):
        """With a turn still running, the cut has not landed: ``pausing``."""
        client = pwnagent_app.client
        run_id = _kick(client)["run"]["id"]
        asyncio.run(_make_running_turn(pwnagent_app.engine, run_id))
        body = _pause(client, run_id).json()["run"]
        assert (body["status"], body["autonomy"]["state"], body["autonomy"]["can_resume"]) == (
            "paused",
            "pausing",
            True,
        )

    def test_resume_answers_running_and_enqueues_a_continuation_turn(self, pwnagent_app):
        client = pwnagent_app.client
        run_id = _kick(client)["run"]["id"]
        _pause(client, run_id)
        response = _resume(client, run_id)
        body = response.json()["run"]
        assert (
            response.status_code,
            body["status"],
            body["pause_by"],
            body["pause_reason"],
            body["pause_since"],
            body["autonomy"]["state"],
            body["autonomy"]["can_pause"],
            body["autonomy"]["can_resume"],
            body["autonomy"]["pause"],
        ) == (200, "running", None, None, None, "running", True, False, None)
        turns = client.get(f"{BASE}/turns", params={"run_id": run_id}).json()["data"]
        # The queued kickoff turn survived the pause; the resume's turn
        # coalesces into it (one queued turn, not two).
        assert [(t["trigger"], t["trigger_ref"], t["state"]) for t in turns] == [
            ("kickoff", None, "queued"),
        ]

    def test_resume_when_already_running_is_idempotent(self, pwnagent_app):
        client = pwnagent_app.client
        run_id = _kick(client)["run"]["id"]
        state_before = client.get(f"{BASE}/state", params={"run_id": run_id}).json()["run"]
        response = _resume(client, run_id)
        turns = client.get(f"{BASE}/turns", params={"run_id": run_id}).json()["data"]
        assert (
            response.status_code,
            response.json()["run"]["status"],
            [(t["trigger"], t["state"]) for t in turns],
        ) == (200, "running", [("kickoff", "queued")])
        assert state_before["status"] == "running"

    def test_resume_cancels_the_cancel_flag_of_a_pausing_turn(self, pwnagent_app):
        """Resume during ``pausing`` cancels the pause: the running turn's
        cancel flag is cleared so the observer does not cut it after all."""
        client = pwnagent_app.client
        run_id = _kick(client)["run"]["id"]

        async def _flag_running_turn() -> None:
            factory = async_sessionmaker(pwnagent_app.engine, expire_on_commit=False)
            async with factory() as session:
                now = utc_now_iso()
                row = HuntTurnORM(
                    run_id=run_id,
                    state="running",
                    trigger="kickoff",
                    created_at=now,
                    started_at=now,
                )
                session.add(row)
                await session.commit()

        asyncio.run(_flag_running_turn())
        # Pause flags the running turn for the cut (cancel_requested=True).
        _pause(client, run_id)

        async def _cancel_requested() -> bool:
            factory = async_sessionmaker(pwnagent_app.engine, expire_on_commit=False)
            async with factory() as session:
                row = (
                    await session.execute(
                        select(HuntTurnORM).where(HuntTurnORM.state == "running")
                    )
                ).scalars().one()
                return bool(row.cancel_requested)

        assert asyncio.run(_cancel_requested()) is True
        body = _resume(client, run_id).json()["run"]
        assert (body["status"], asyncio.run(_cancel_requested())) == ("running", False)


class TestStateAutonomy:
    def test_state_carries_autonomy_for_a_pwnagent_run(self, pwnagent_app):
        client = pwnagent_app.client
        run_id = _kick(client)["run"]["id"]
        state = client.get(f"{BASE}/state", params={"run_id": run_id}).json()
        assert state["run"]["autonomy"] == {
            "state": "running",
            "state_label": "Running",
            "can_pause": True,
            "can_resume": False,
            "resume_blocked_reason": None,
            "pause": None,
            "end_reason": None,
            "mode": "ask_me",
            "next_attempt": None,
            "limits": {
                "cost_usd": 5,
                "duration_s": 14400,
                "llm_calls": 1000,
                "requests_per_host": 1000,
                "idle_turns": 5,
            },
            "usage": {
                "cost_usd": 0.0,
                "cost_unknown_calls": 0,
                "llm_calls": 0,
                "duration_s": 0,
                "idle_turns": None,
                "requests": None,
            },
        }

    def test_closed_run_autonomy_carries_closed_by_person_end_reason(self, pwnagent_app):
        """A run closed by a person publishes ``end_reason`` as ``{code, text}``."""
        client = pwnagent_app.client
        run_id = _kick(client)["run"]["id"]
        asyncio.run(
            HuntService(pwnagent_app.engine).close_run(
                run_id, status="completed", end_reason="closed_by_person"
            )
        )
        state = client.get(f"{BASE}/state", params={"run_id": run_id}).json()
        assert (
            state["run"]["status"],
            state["run"]["autonomy"]["state"],
            state["run"]["autonomy"]["end_reason"],
        ) == (
            "completed",
            "closed",
            {"code": "closed_by_person", "text": "Closed by a person"},
        )

    def test_swept_run_autonomy_carries_the_inactive_end_reason(self, pwnagent_app):
        """An ``inactive``-ended run publishes that code with its text.

        The sweep itself recording ``inactive`` is covered in
        ``tests/hunt/test_service.py``; here the row is set to the state the
        sweep leaves it in, so this test proves the API publishes it.
        """
        client = pwnagent_app.client
        run_id = _kick(client)["run"]["id"]

        async def _swept() -> None:
            factory = async_sessionmaker(pwnagent_app.engine, expire_on_commit=False)
            async with factory() as session:
                row = await session.get(HuntRunORM, run_id)
                assert row is not None
                row.status = "abandoned"
                row.ended_at = "2026-12-31T00:00:00+00:00"
                row.end_reason = "inactive"
                await session.commit()

        asyncio.run(_swept())
        state = client.get(f"{BASE}/state", params={"run_id": run_id}).json()
        assert (
            state["run"]["status"],
            state["run"]["autonomy"]["state"],
            state["run"]["autonomy"]["end_reason"],
        ) == (
            "abandoned",
            "closed",
            {"code": "inactive", "text": "Ended after a period without activity"},
        )

    def test_ended_row_without_end_reason_publishes_null(self, pwnagent_app):
        """A run that ended before the column existed publishes ``null``."""
        client = pwnagent_app.client
        run_id = _kick(client)["run"]["id"]

        async def _legacy_end() -> None:
            factory = async_sessionmaker(pwnagent_app.engine, expire_on_commit=False)
            async with factory() as session:
                row = await session.get(HuntRunORM, run_id)
                assert row is not None
                row.status = "completed"
                row.ended_at = "2026-12-31T00:00:00+00:00"
                row.end_reason = None
                await session.commit()

        asyncio.run(_legacy_end())
        state = client.get(f"{BASE}/state", params={"run_id": run_id}).json()
        assert (
            state["run"]["status"],
            state["run"]["autonomy"]["state"],
            state["run"]["autonomy"]["end_reason"],
        ) == ("completed", "closed", None)

    def test_terminal_row_with_unknown_end_reason_publishes_null(self, pwnagent_app):
        """An ``end_reason`` code this server does not know publishes ``null``."""
        client = pwnagent_app.client
        run_id = _kick(client)["run"]["id"]

        async def _unknown_code() -> None:
            factory = async_sessionmaker(pwnagent_app.engine, expire_on_commit=False)
            async with factory() as session:
                row = await session.get(HuntRunORM, run_id)
                assert row is not None
                row.status = "completed"
                row.ended_at = "2026-12-31T00:00:00+00:00"
                row.end_reason = "some_future_code"
                await session.commit()

        asyncio.run(_unknown_code())
        state = client.get(f"{BASE}/state", params={"run_id": run_id}).json()
        assert (
            state["run"]["status"],
            state["run"]["autonomy"]["state"],
            state["run"]["autonomy"]["end_reason"],
        ) == ("completed", "closed", None)

    def test_state_external_run_has_null_autonomy(self, pwnagent_app):
        client = pwnagent_app.client
        run_id = asyncio.run(HuntService(pwnagent_app.engine).create_run()).item["id"]
        state = client.get(f"{BASE}/state", params={"run_id": run_id}).json()
        assert (state["run"]["origin"], state["run"]["autonomy"]) == ("external", None)

    def test_state_awaiting_approval_run_is_waiting(self, pwnagent_app):
        client = pwnagent_app.client
        run_id = _kick(client)["run"]["id"]
        asyncio.run(
            HuntService(pwnagent_app.engine).create_approval(
                run_id, action={"method": "POST", "host": "a.test", "route_template": "/x"}
            )
        )
        state = client.get(f"{BASE}/state", params={"run_id": run_id}).json()
        assert state["run"]["autonomy"]["state"] == "waiting"

    def test_state_paused_run_keeps_can_resume_false_while_another_is_active(self, pwnagent_app):
        client = pwnagent_app.client
        first = _kick(client)["run"]["id"]
        _pause(client, first)
        second = _kick(client)["run"]["id"]
        state = client.get(f"{BASE}/state", params={"run_id": first}).json()
        autonomy = state["run"]["autonomy"]
        assert (
            autonomy["state"],
            autonomy["can_resume"],
            autonomy["resume_blocked_reason"] is not None,
            second != first,
        ) == ("paused", False, True, True)


class TestPauseErrors:
    def test_agent_token_cannot_pause_or_resume(self, pwnagent_app, agent_headers):
        client = pwnagent_app.client
        run_id = _kick(client)["run"]["id"]
        pause = client.post(f"{BASE}/runs/{run_id}/pause", headers=agent_headers)
        resume = client.post(f"{BASE}/runs/{run_id}/resume", headers=agent_headers)
        assert (pause.status_code, resume.status_code) == (403, 403)

    def test_unknown_run_is_404(self, pwnagent_app):
        client = pwnagent_app.client
        assert (_pause(client, "no-such").status_code, _resume(client, "no-such").status_code) == (
            404,
            404,
        )

    def test_external_run_is_409_external_run(self, pwnagent_app):
        client = pwnagent_app.client
        run_id = asyncio.run(HuntService(pwnagent_app.engine).create_run()).item["id"]
        expected = {
            "detail": {"code": "external_run", "text": "Only PwnAgent runs can be paused"}
        }
        assert (_pause(client, run_id).status_code, _pause(client, run_id).json()) == (409, expected)
        resumed = _resume(client, run_id)
        assert (resumed.status_code, resumed.json()["detail"]["code"]) == (409, "external_run")

    def test_closed_run_is_409_run_closed(self, pwnagent_app):
        client = pwnagent_app.client
        run_id = _kick(client)["run"]["id"]
        asyncio.run(HuntService(pwnagent_app.engine).close_run(run_id, status="completed"))
        response = _pause(client, run_id)
        assert (response.status_code, response.json()) == (
            409,
            {"detail": {"code": "run_closed", "text": "The run is closed"}},
        )

    def test_kick_is_allowed_while_a_run_is_paused(self, pwnagent_app):
        client = pwnagent_app.client
        first = _kick(client)["run"]["id"]
        _pause(client, first)
        second = _kick(client)
        assert second["run"]["status"] == "running"

    def test_resume_while_other_run_active_is_409_with_run_id(self, pwnagent_app):
        client = pwnagent_app.client
        first = _kick(client)["run"]["id"]
        _pause(client, first)
        second = _kick(client)["run"]["id"]
        response = _resume(client, first)
        assert (response.status_code, response.json()) == (
            409,
            {
                "detail": {
                    "code": "other_run_active",
                    "text": "Another PwnAgent run is already active",
                    "run_id": second,
                }
            },
        )

    def test_second_kick_while_active_still_409_with_the_old_string(self, pwnagent_app):
        client = pwnagent_app.client
        _kick(client)
        response = client.post(f"{BASE}/kick", json={})
        assert (response.status_code, response.json()) == (
            409,
            {"detail": "A pwnagent run is already active"},
        )


class TestPausePublications:
    def test_person_pause_publishes_no_run_paused_event(self, pwnagent_app):
        """Contract section 9: a person pause does not announce itself."""
        client = pwnagent_app.client
        published: list[tuple[str, dict]] = []

        def _capture(topic: str, data: dict) -> None:
            published.append((topic, data))

        # The fixture keeps the bus on app.state; swap its publish.
        _ = pwnagent_app.sm
        bus = app.state.hook_bus
        original = bus.publish

        def _publish(topic, data):
            _capture(topic, data)
            return original(topic, data)

        bus.publish = _publish  # type: ignore[method-assign]
        run_id = _kick(client)["run"]["id"]
        published.clear()
        _pause(client, run_id)
        # The pause itself is not announced: no run_paused, and nothing else
        # either (the queued turn survives the pause, so no turn event at all).
        assert [
            data.get("event_type")
            for topic, data in published
            if topic == "hunt.event"
        ] == []

    def test_non_person_pause_publishes_run_paused_and_resume_publishes_run_resumed(
        self, pwnagent_app
    ):
        """The reusable internal pause with a non-person reason emits the
        events of contract section 9 on ``hunt.event``."""
        published: list[tuple[str, dict]] = []
        bus = app.state.hook_bus
        original = bus.publish

        def _publish(topic, data):
            published.append((topic, data))
            return original(topic, data)

        bus.publish = _publish  # type: ignore[method-assign]
        from pwnproxy.transport.rest.pwnagent import _publish_hunt_events

        engine = pwnagent_app.engine

        from pwnproxy.services.hunt.contracts import HuntRunOrigin

        async def _flow():
            hunt = HuntService(engine)
            run_id = (await hunt.create_run(origin=HuntRunOrigin.PWNAGENT)).item["id"]
            paused = await hunt.pause_run(run_id, pause_by="limit", pause_reason="cost_usd")
            resumed = await hunt.resume_run(run_id)
            return run_id, paused, resumed

        run_id, paused, resumed = asyncio.run(_flow())
        request = SimpleNamespace(app=app)
        _publish_hunt_events(
            request,
            session_id="demo",
            events=(*paused.events, *resumed.events),
        )
        assert [
            (data["event_type"], data["run_id"], data["session_id"])
            for topic, data in published
            if topic == "hunt.event"
        ] == [
            ("run_paused", run_id, "demo"),
            ("run_resumed", run_id, "demo"),
        ]

class TestResumeScopeGate:
    def test_resume_answers_409_scope_disabled_when_scope_is_off(self, pwnagent_app):
        """The resume puts a paused run back to work: the same scope gate
        kick applies (D15). Scope off -> 409 scope_disabled."""
        client = pwnagent_app.client
        run_id = _kick(client)["run"]["id"]
        _pause(client, run_id)
        pwnagent_app.sm.scope = ScopeConfig({"enabled": False, "in_scope": ["*"]})
        response = _resume(client, run_id)
        assert (response.status_code, response.json()) == (
            409,
            {
                "detail": {
                    "code": "scope_disabled",
                    "text": "The scope is off. Turn the scope on and add at least one target.",
                }
            },
        )
        # The refused resume changes nothing: the run stays paused and its
        # queued turn was not cancelled by the pause (claim_turn skips it).
        state = client.get(f"{BASE}/state", params={"run_id": run_id}).json()["run"]
        turns = client.get(f"{BASE}/turns", params={"run_id": run_id}).json()["data"]
        assert (state["status"], [t["state"] for t in turns]) == ("paused", ["queued"])

    def test_resume_answers_409_scope_disabled_when_no_include_rule(self, pwnagent_app):
        client = pwnagent_app.client
        run_id = _kick(client)["run"]["id"]
        _pause(client, run_id)
        pwnagent_app.sm.scope = ScopeConfig({"enabled": True, "in_scope": []})
        response = _resume(client, run_id)
        assert (response.status_code, response.json()) == (
            409,
            {
                "detail": {
                    "code": "scope_disabled",
                    "text": "The scope has no include rules. Add at least one target.",
                }
            },
        )

    def test_scope_gate_does_not_run_when_already_active(self, pwnagent_app):
        """Idempotent 200 for an active run, even with the scope off."""
        client = pwnagent_app.client
        run_id = _kick(client)["run"]["id"]
        pwnagent_app.sm.scope = ScopeConfig({"enabled": False, "in_scope": []})
        response = _resume(client, run_id)
        assert (response.status_code, response.json()["run"]["status"]) == (200, "running")

    def test_scope_disabled_loses_to_404_external_and_closed(self, pwnagent_app):
        """404/external/closed win over the scope gate."""
        client = pwnagent_app.client
        pwnagent_app.sm.scope = ScopeConfig({"enabled": False, "in_scope": []})
        assert _resume(client, "no-such").status_code == 404
        external = asyncio.run(HuntService(pwnagent_app.engine).create_run()).item["id"]
        assert _resume(client, external).json()["detail"]["code"] == "external_run"
        assert _resume(client, external).status_code == 409


class TestOneActiveRunAtATime:
    def test_two_simultaneous_kicks_leave_exactly_one_run(self, pwnagent_app):
        """The single-active guard is enforced by the database too: one of two
        concurrent kicks succeeds, the other answers the same 409 string."""
        import concurrent.futures

        client = pwnagent_app.client

        def _kick_now() -> int:
            return client.post(f"{BASE}/kick", json={}).status_code

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            statuses = sorted(pool.submit(_kick_now).result() for _ in range(2))
        runs = asyncio.run(HuntService(pwnagent_app.engine).list_runs()).item["runs"]
        assert (
            statuses,
            [r["status"] for r in runs],
        ) == ([201, 409], ["running"])


# ── The run's own copy of mode and limits (run_settings) ────────────────────

FACTORY_LIMITS = {
    "cost_usd": 5,
    "duration_s": 14400,
    "llm_calls": 1000,
    "requests_per_host": 1000,
    "idle_turns": 5,
}


class TestRunModeAndLimits:
    """A run keeps its own copy of mode and limits, taken at launch."""

    def test_kick_without_body_uses_the_saved_defaults(self, pwnagent_app, api_client):
        """Saved defaults (PUT /limits) are the copy a body-less kick keeps; a
        later PUT of the defaults does not change the existing run."""
        client = pwnagent_app.client
        saved = client.put(
            f"{BASE}/limits", json={"mode": "yolo", "limits": {"llm_calls": 250}}
        )
        assert saved.status_code == 200, saved.text

        run_id = _kick(client)["run"]["id"]
        run = client.get(f"{BASE}/state", params={"run_id": run_id}).json()["run"]
        assert (
            run["run_mode"],
            run["run_limits"],
            run["autonomy"]["mode"],
            run["autonomy"]["limits"],
        ) == (
            "yolo",
            {**FACTORY_LIMITS, "llm_calls": 250},
            "yolo",
            {**FACTORY_LIMITS, "llm_calls": 250},
        )

        changed = client.put(
            f"{BASE}/limits", json={"mode": "ask_me", "limits": {"llm_calls": 5000}}
        )
        assert changed.status_code == 200, changed.text
        after = client.get(f"{BASE}/state", params={"run_id": run_id}).json()["run"]
        assert (after["run_mode"], after["run_limits"]) == (
            "yolo",
            {**FACTORY_LIMITS, "llm_calls": 250},
        )

    def test_kick_with_mode_and_limits_overrides_only_those(self, pwnagent_app):
        """Explicit values win for this run only; the saved defaults stay."""
        client = pwnagent_app.client
        client.put(f"{BASE}/limits", json={"mode": "yolo", "limits": {"llm_calls": 250}})
        kicked = _kick(client, mode="ask_me", limits={"cost_usd": 12.5})
        assert (kicked["run"]["run_mode"], kicked["run"]["run_limits"]) == (
            "ask_me",
            {**FACTORY_LIMITS, "cost_usd": 12.5, "llm_calls": 250},
        )
        # The saved defaults were not touched by the per-run override.
        assert client.get(f"{BASE}/limits").json()["mode"] == "yolo"

    @pytest.mark.parametrize(
        ("body", "field"),
        [
            ({"mode": "turbo"}, "mode"),
            ({"mode": None}, "mode"),
            ({"limits": {"paused": 1}}, "limits.paused"),
            ({"limits": {"llm_calls": None}}, "limits.llm_calls"),
            ({"limits": {"cost_usd": 501}}, "limits.cost_usd"),
            ({"limits": {"llm_calls": 12.5}}, "limits.llm_calls"),
            ({"limits": {"cost_usd": True}}, "limits.cost_usd"),
        ],
    )
    def test_invalid_kick_value_is_422_and_creates_no_run(self, pwnagent_app, body, field):
        client = pwnagent_app.client
        response = client.post(f"{BASE}/kick", json=body)
        assert (response.status_code, response.json()["detail"]["field"]) == (422, field)
        assert client.get(f"{BASE}/turns").status_code == 409

    def test_old_hunt_db_run_publishes_null_mode_and_limits(self, tmp_path, api_client):
        """A run created before the columns existed has NULL mode and limits."""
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
            state["run"]["run_mode"],
            state["run"]["run_limits"],
            state["run"]["autonomy"]["mode"],
            state["run"]["autonomy"]["limits"],
        ) == (None, None, None, None)
