"""API tests of ``GET /api/v1/pwnagent/readiness``.

Contract (fixed): any valid token may read it, no active session is needed,
it only informs (changes and blocks nothing), and the body is
``{"roles": [{"key", "status", "text"}, {"key", "status", "text"}]}`` in the
order ``orchestrator``, ``reviewer``.

- Both roles in place and enabled -> both ``ok``, ``text`` null.
- ``orchestrator`` absent -> ``missing``; disabled -> ``disabled`` with the
  sentence saying the turn still uses it (the turn reads it with no
  ``enabled`` check; D9 state + consequence).
- ``reviewer`` absent -> ``missing``; disabled -> ``disabled``.
- An ``agent`` token reads it (``200``), no token is ``401``, and with no
  session manager mounted (no active session) it still answers ``200``.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.services.agents.storage import AgentsStorage
from pwnproxy.shared.api_token import SCOPE_AGENT, write_token
from pwnproxy.transport.rest.app import app

BASE = "/api/v1/pwnagent/readiness"
AGENT_TOKEN = "test-agent-token-readiness-7c1e5a9d2b4f"

ORCHESTRATOR_OK = {"key": "orchestrator", "status": "ok", "text": None}
ORCHESTRATOR_MISSING = {
    "key": "orchestrator",
    "status": "missing",
    "text": "Runs use generic instructions and the default model",
}
ORCHESTRATOR_DISABLED = {
    "key": "orchestrator",
    "status": "disabled",
    "text": "The orchestrator is disabled but runs still use it",
}
REVIEWER_OK = {"key": "reviewer", "status": "ok", "text": None}
REVIEWER_MISSING = {
    "key": "reviewer",
    "status": "missing",
    "text": "Reviews stay blocked until an enabled reviewer role exists",
}
REVIEWER_DISABLED = {
    "key": "reviewer",
    "status": "disabled",
    "text": "Reviews stay blocked until the reviewer role is enabled",
}


@pytest.fixture
def readiness_app(api_client, tmp_path):
    """The real API app over a fresh global catalog, no session manager."""
    engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'agents.db').as_posix()}")
    storage = AgentsStorage(engine)

    async def _empty() -> None:
        await storage.create_table()

    asyncio.run(_empty())
    app.state.agents_storage = storage
    with api_client(app) as client:
        yield SimpleNamespace(client=client, storage=storage, engine=engine)
    asyncio.run(engine.dispose())
    if hasattr(app.state, "agents_storage"):
        delattr(app.state, "agents_storage")


@pytest.fixture
def agent_headers(tmp_path, monkeypatch):
    """Headers of an ``agent`` token written to a temporary config dir."""
    config_dir = tmp_path / "agent-config"
    config_dir.mkdir()
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(config_dir))
    write_token(SCOPE_AGENT, AGENT_TOKEN)
    return {"Authorization": f"Bearer {AGENT_TOKEN}"}


def _seed(storage: AgentsStorage, **roles: bool) -> None:
    """Create each named role with the given ``enabled`` flag (default True)."""

    async def _create() -> None:
        for key, enabled in roles.items():
            await storage.create_agent(key, name=key.title(), enabled=enabled)

    asyncio.run(_create())


class TestReadinessBody:
    def test_both_roles_present_and_enabled(self, readiness_app):
        _seed(readiness_app.storage, orchestrator=True, reviewer=True)
        response = readiness_app.client.get(BASE)
        assert (response.status_code, response.json()) == (
            200,
            {"roles": [ORCHESTRATOR_OK, REVIEWER_OK]},
        )

    def test_empty_catalog_reports_both_missing(self, readiness_app):
        response = readiness_app.client.get(BASE)
        assert (response.status_code, response.json()) == (
            200,
            {"roles": [ORCHESTRATOR_MISSING, REVIEWER_MISSING]},
        )

    def test_disabled_orchestrator_is_disabled_and_still_used(self, readiness_app):
        _seed(readiness_app.storage, orchestrator=False, reviewer=True)
        response = readiness_app.client.get(BASE)
        assert (response.status_code, response.json()) == (
            200,
            {"roles": [ORCHESTRATOR_DISABLED, REVIEWER_OK]},
        )

    def test_disabled_reviewer_is_reported_disabled(self, readiness_app):
        _seed(readiness_app.storage, orchestrator=True, reviewer=False)
        response = readiness_app.client.get(BASE)
        assert (response.status_code, response.json()) == (
            200,
            {"roles": [ORCHESTRATOR_OK, REVIEWER_DISABLED]},
        )

    def test_missing_orchestrator_and_disabled_reviewer(self, readiness_app):
        _seed(readiness_app.storage, reviewer=False)
        response = readiness_app.client.get(BASE)
        assert (response.status_code, response.json()) == (
            200,
            {"roles": [ORCHESTRATOR_MISSING, REVIEWER_DISABLED]},
        )

    def test_the_route_only_informs_and_changes_nothing(self, readiness_app):
        _seed(readiness_app.storage, reviewer=False)
        first = readiness_app.client.get(BASE).json()
        stored = asyncio.run(readiness_app.storage.list_agents())
        second = readiness_app.client.get(BASE).json()
        assert (
            first,
            second,
            [(record.key, record.enabled) for record in stored],
        ) == (
            {"roles": [ORCHESTRATOR_MISSING, REVIEWER_DISABLED]},
            {"roles": [ORCHESTRATOR_MISSING, REVIEWER_DISABLED]},
            [("reviewer", False)],
        )


class TestReadinessAccess:
    def test_an_agent_token_reads_it_with_no_active_session(self, readiness_app, agent_headers):
        # No session_manager mounted: no active session exists and it still reads.
        response = readiness_app.client.get(BASE, headers=agent_headers)
        assert (response.status_code, response.json()) == (
            200,
            {"roles": [ORCHESTRATOR_MISSING, REVIEWER_MISSING]},
        )

    def test_without_a_token_it_is_401(self, readiness_app):
        response = TestClient(app).get(BASE)
        assert (response.status_code, response.json()) == (
            401,
            {"detail": "Missing or invalid API token"},
        )
