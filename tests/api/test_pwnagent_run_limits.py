"""REST contract tests for ``PATCH /pwnagent/runs/{run_id}/limits``.

Autonomy contract section 5 (``openspec/changes/pwnagent-autonomy/contracts/
autonomy-api.md``): a ``full`` token changes some limits of an EXISTING run
(merging into its saved copy, never touching its ``mode``) and, with
``resume: true``, resumes it as one operation -- if the resume is refused,
nothing changes. Runs over the real API app and a fresh ``hunt.db``.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.services.hunt.service import HuntService
from pwnproxy.services.hunt.storage import HuntRunORM, HuntStorage
from pwnproxy.services.pwnagent.storage import HuntTurnORM, PwnAgentStorage
from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.shared.api_token import SCOPE_AGENT, write_token
from pwnproxy.shared.hooks import HookBus
from pwnproxy.transport.rest.app import app

BASE = "/api/v1/pwnagent"
AGENT_TOKEN = "test-agent-token-pwnagent-run-limits-7a2c"

_DEFAULTS = {
    "cost_usd": 5,
    "duration_s": 14400,
    "llm_calls": 1000,
    "requests_per_host": 1000,
    "idle_turns": 5,
}


def _kick(client, **body):
    response = client.post(f"{BASE}/kick", json=body)
    assert response.status_code == 201, response.text
    return response.json()


def _patch(client, run_id: str, **body):
    return client.patch(f"{BASE}/runs/{run_id}/limits", json=body)


def _stored_limits(engine, run_id: str):
    import json

    from sqlalchemy.ext.asyncio import async_sessionmaker

    async def _read():
        factory = async_sessionmaker(engine, expire_on_commit=False)
        async with factory() as session:
            row = await session.get(HuntRunORM, run_id)
            assert row is not None
            return json.loads(row.run_limits) if row.run_limits else None

    return asyncio.run(_read())


@pytest.fixture
def pwnagent_app(api_client, tmp_path, monkeypatch):
    """The real API app over a fresh ``hunt.db`` of session ``demo``.

    Same fixture as ``test_pwnagent_autonomy.py``: the kick route resolves the
    global role-catalog storage over ``app.state.agents_storage`` (creating it
    if absent); this fixture clears that attribute before yielding and restores
    whatever was there before on teardown (disposing the engine this test's
    route created), so a temporary ``agents.db`` never leaks into the next test
    of the process.

    It also points ``PWNPROXY_CONFIG_DIR`` at a per-test directory before
    anything resolves a storage: the saved run limits live in the shared
    per-process config directory, so without this the factory defaults asserted
    here would depend on what an earlier test file wrote there.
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


class TestChangeRunLimitsRoute:
    def test_changes_sent_limits_and_answers_the_run_item_with_autonomy(self, pwnagent_app):
        client = pwnagent_app.client
        run_id = _kick(client, mode="yolo")["run"]["id"]
        response = _patch(client, run_id, limits={"cost_usd": 9})
        body = response.json()["run"]
        expected_limits = dict(_DEFAULTS)
        expected_limits["cost_usd"] = 9
        assert (
            response.status_code,
            body["id"],
            body["status"],
            body["run_mode"],
            body["autonomy"]["mode"],
            body["autonomy"]["limits"],
            body["autonomy"]["state"],
        ) == (
            200,
            run_id,
            "running",
            "yolo",
            "yolo",
            expected_limits,
            "running",
        )
        # The stored copy is the merged limits, with the mode untouched.
        assert _stored_limits(pwnagent_app.engine, run_id) == expected_limits

    def test_agent_token_is_403(self, pwnagent_app, agent_headers):
        client = pwnagent_app.client
        run_id = _kick(client)["run"]["id"]
        response = client.patch(
            f"{BASE}/runs/{run_id}/limits",
            json={"limits": {"cost_usd": 9}},
            headers=agent_headers,
        )
        assert (response.status_code, _stored_limits(pwnagent_app.engine, run_id)) == (
            403,
            _DEFAULTS,
        )

    def test_422_bodies(self, pwnagent_app):
        client = pwnagent_app.client
        run_id = _kick(client)["run"]["id"]

        async def _exhaust() -> None:
            from sqlalchemy.ext.asyncio import async_sessionmaker

            factory = async_sessionmaker(pwnagent_app.engine, expire_on_commit=False)
            async with factory() as session:
                session.add(
                    HuntTurnORM(
                        run_id=run_id,
                        state="done",
                        trigger="kickoff",
                        created_at="2026-12-31T00:00:00+00:00",
                        started_at="2026-12-31T00:00:00+00:00",
                        ended_at="2026-12-31T00:00:10+00:00",
                        cost=0.375,
                        llm_calls=10,
                    )
                )
                await session.commit()

        asyncio.run(_exhaust())
        # Equal to the measured usage: refused with the exact field/message.
        not_above = _patch(client, run_id, limits={"llm_calls": 10})
        assert (not_above.status_code, not_above.json()) == (
            422,
            {
                "detail": {
                    "field": "limits.llm_calls",
                    "message": "llm_calls must be greater than what the run already used (10)",
                }
            },
        )
        # ``mode`` is not a key of this body (422, the mode is never changed).
        with_mode = _patch(client, run_id, limits={"cost_usd": 9}, mode="yolo")
        assert with_mode.status_code == 422
        assert with_mode.json()["detail"][0]["loc"] == ["body", "mode"]
        # An empty limits object is refused too.
        empty = _patch(client, run_id, limits={})
        assert (empty.status_code, empty.json()) == (
            422,
            {"detail": {"field": "limits", "message": "limits must not be empty"}},
        )
        # A non-boolean resume is a 422 as well.
        bad_resume = _patch(client, run_id, limits={"cost_usd": 9}, resume="yes")
        assert bad_resume.status_code == 422
        assert bad_resume.json()["detail"][0]["loc"] == ["body", "resume"]
        # Nothing was written by any of the refused bodies.
        assert _stored_limits(pwnagent_app.engine, run_id) == _DEFAULTS

    def test_closed_run_is_409_and_unknown_run_is_404(self, pwnagent_app):
        client = pwnagent_app.client
        run_id = _kick(client)["run"]["id"]
        asyncio.run(
            HuntService(pwnagent_app.engine).close_run(run_id, status="completed")
        )
        closed = _patch(client, run_id, limits={"cost_usd": 9})
        assert (closed.status_code, closed.json()) == (
            409,
            {"detail": {"code": "run_closed", "text": "The run is closed"}},
        )
        unknown = _patch(client, "no-such", limits={"cost_usd": 9})
        assert unknown.status_code == 404

    def test_resume_true_on_a_paused_run_resumes_it(self, pwnagent_app):
        client = pwnagent_app.client
        run_id = _kick(client)["run"]["id"]
        assert client.post(f"{BASE}/runs/{run_id}/pause").status_code == 200
        response = _patch(client, run_id, limits={"cost_usd": 9}, resume=True)
        body = response.json()["run"]
        expected_limits = dict(_DEFAULTS)
        expected_limits["cost_usd"] = 9
        assert (
            response.status_code,
            body["status"],
            body["pause_by"],
            body["autonomy"]["state"],
            body["autonomy"]["limits"],
        ) == (200, "running", None, "running", expected_limits)
        assert _stored_limits(pwnagent_app.engine, run_id) == expected_limits

    def test_resume_true_with_scope_off_is_409_scope_disabled_and_limits_unchanged(
        self, pwnagent_app
    ):
        client = pwnagent_app.client
        run_id = _kick(client)["run"]["id"]
        assert client.post(f"{BASE}/runs/{run_id}/pause").status_code == 200
        pwnagent_app.sm.scope = ScopeConfig({"enabled": False, "in_scope": ["*"]})
        response = _patch(client, run_id, limits={"cost_usd": 9}, resume=True)
        assert (response.status_code, response.json()) == (
            409,
            {
                "detail": {
                    "code": "scope_disabled",
                    "text": "The scope is off. Turn the scope on and add at least one target.",
                }
            },
        )
        # The change was undone: the stored limits are exactly the previous ones.
        assert _stored_limits(pwnagent_app.engine, run_id) == _DEFAULTS
        state = client.get(f"{BASE}/state", params={"run_id": run_id}).json()
        assert state["run"]["status"] == "paused"
