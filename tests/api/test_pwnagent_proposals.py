"""REST contract of ``POST /api/v1/pwnagent/board/proposals`` (Lot 2b, 2b.1/2b.2).

The specialist write in the board: a lead lands as a ``proposed`` task and
never dispatches. Deliberately NOT behind ``require_scope("full")`` (an
``agent`` token may call it: the same exception hunt's candidate routes
carry); every other board write stays ``full`` only.

Status contract: body ``422`` -> session/engine ``409``/``503`` -> not-found
``404`` -> refused/conflict ``409`` (body ``{"error": "proposal_refused",
"code", "detail"}``).
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.services.agents.storage import AgentsStorage
from pwnproxy.services.hunt.storage import HuntStorage
from pwnproxy.services.pwnagent.storage import PwnAgentStorage
from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.shared.api_token import SCOPE_AGENT, write_token
from pwnproxy.transport.rest.app import app

BASE = "/api/v1/pwnagent"
AGENT_TOKEN = "test-agent-token-proposals-5c1d2e3f4a5b"


@pytest.fixture
def proposals_app(api_client, tmp_path):
    engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'hunt.db').as_posix()}")
    agents_engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'agents.db').as_posix()}")
    agents = AgentsStorage(agents_engine)

    async def _init() -> None:
        await HuntStorage(engine).create_table()
        await PwnAgentStorage(engine).create_table()
        await agents.create_table()
        await agents.create_agent("api-audit", name="API Audit", enabled=True)
        await agents.create_agent("web-vulns", name="Web Vulns", enabled=True)
        await agents.create_agent("disabled-role", name="Off", enabled=False)
        async with engine.begin() as conn:
            await conn.execute(
                text(
                    "CREATE TABLE IF NOT EXISTS flows (id INTEGER PRIMARY KEY, "
                    "method VARCHAR(16), url TEXT, status_code INTEGER, timestamp TEXT)"
                )
            )
            await conn.execute(
                text(
                    "INSERT INTO flows (id, method, url, status_code, timestamp) "
                    "VALUES (7, 'GET', 'http://a.example.com/x', 200, '2026-12-31T00:00:00Z')"
                )
            )

    asyncio.run(_init())
    sm = MagicMock()
    sm.has_active_session = True
    sm.active_name = "demo"
    sm.get_hunt_engine.return_value = engine
    sm.scope = ScopeConfig({"enabled": True, "in_scope": ["*"]})
    app.state.session_manager = sm
    app.state.agents_storage = agents
    with api_client(app) as client:
        yield SimpleNamespace(client=client, sm=sm, engine=engine, agents=agents, tmp_path=tmp_path)
    asyncio.run(agents_engine.dispose())
    asyncio.run(engine.dispose())
    for attribute in ("session_manager", "agents_storage", "hunt_engine"):
        if hasattr(app.state, attribute):
            delattr(app.state, attribute)


@pytest.fixture
def agent_headers(tmp_path, monkeypatch):
    config_dir = tmp_path / "agent-config"
    config_dir.mkdir()
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(config_dir))
    write_token(SCOPE_AGENT, AGENT_TOKEN)
    return {"Authorization": f"Bearer {AGENT_TOKEN}"}


def _kick(client) -> str:
    response = client.post(f"{BASE}/kick", json={"goal": "probe the shop"})
    assert response.status_code == 201, response.text
    return response.json()["run"]["id"]


def _origin(client, *, status: str = "in_progress") -> dict:
    """A board task to propose from: created then dispatched (only an
    ``in_progress`` task may leave a lead), like the specialist working it."""
    response = client.post(
        f"{BASE}/board",
        json={"title": "check the users endpoint", "role": "api-audit", "host": "a.example.com"},
    )
    assert response.status_code == 201, response.text
    origin = response.json()
    if status != "proposed":
        patched = client.patch(f"{BASE}/board/{origin['id']}", json={"status": status})
        assert patched.status_code == 200, patched.text
        origin = patched.json()
    return origin


def _proposal_body(origin_id: str, **overrides) -> dict:
    body = {
        "origin_task_id": origin_id,
        "suggested_role": "web-vulns",
        "title": "lead",
        "reason": "the endpoint leaked another user's email",
        "question": "does it read another user's record?",
        "evidence_flow_ids": [7],
        "host": "a.example.com",
    }
    body.update(overrides)
    return body


class TestCreateProposalRoute:
    def test_happy_path_creates_a_proposed_task_and_selects_the_shape(self, proposals_app):
        client = proposals_app.client
        run_id = _kick(client)
        origin = _origin(client)
        response = client.post(f"{BASE}/board/proposals", json=_proposal_body(origin["id"]))
        assert response.status_code == 201, response.text
        item = response.json()
        assert (
            item["status"],
            item["role"],
            item["title"],
            item["host"],
            item["question"],
            item["parent_id"],
            item["depth"],
            item["created_by"],
            item["kind"],
            item["proposal"],
            item["run_id"],
        ) == (
            "proposed",
            "web-vulns",
            "lead",
            "a.example.com",
            "does it read another user's record?",
            origin["id"],
            1,
            "agent:proposal",
            "work",
            {
                "by_role": "api-audit",
                "reason": "the endpoint leaked another user's email",
                "evidence": [{"type": "flow", "id": "7"}],
            },
            run_id,
        )
        # The board lists both: the origin is the task in progress, the lead
        # sits as proposed (nothing started it).
        listed = client.get(f"{BASE}/board", params={"run_id": run_id}).json()
        assert [(t["id"], t["status"]) for t in listed["data"]] == [
            (origin["id"], "in_progress"),
            (item["id"], "proposed"),
        ]

    def test_agent_token_may_leave_a_lead(self, proposals_app, agent_headers):
        """The specialist's own write: an ``agent`` token is accepted here
        (the same exception as hunt's candidate routes)."""
        client = proposals_app.client
        _kick(client)
        origin = _origin(client)
        response = client.post(
            f"{BASE}/board/proposals",
            json=_proposal_body(origin["id"]),
            headers=agent_headers,
        )
        assert response.status_code == 201, response.text

    def test_agent_token_still_cannot_patch_the_board(self, proposals_app, agent_headers):
        client = proposals_app.client
        _kick(client)
        origin = _origin(client)
        response = client.patch(
            f"{BASE}/board/{origin['id']}", json={"priority": 1}, headers=agent_headers
        )
        assert (response.status_code, response.json()) == (
            403,
            {"detail": "This token does not grant access to this resource"},
        )

    def test_unknown_origin_is_404(self, proposals_app):
        client = proposals_app.client
        _kick(client)
        response = client.post(
            f"{BASE}/board/proposals", json=_proposal_body("no-such-task")
        )
        assert response.status_code == 404, response.text

    def test_proposed_origin_is_409_origin_not_active(self, proposals_app):
        """Only a task being worked on may leave a lead: proposing from a
        task that is still ``proposed`` is refused and writes nothing."""
        client = proposals_app.client
        run_id = _kick(client)
        origin = _origin(client, status="proposed")
        response = client.post(f"{BASE}/board/proposals", json=_proposal_body(origin["id"]))
        assert (response.status_code, response.json()) == (
            409,
            {
                "detail": {
                    "error": "proposal_refused",
                    "code": "origin_not_active",
                    "detail": f"origin task {origin['id']} is proposed, not in_progress",
                }
            },
        )
        listed = client.get(f"{BASE}/board", params={"run_id": run_id}).json()
        assert [(t["id"], t["status"]) for t in listed["data"]] == [
            (origin["id"], "proposed"),
        ]

    def test_bad_body_shape_is_422(self, proposals_app):
        client = proposals_app.client
        _kick(client)
        origin = _origin(client)
        missing_role = _proposal_body(origin["id"])
        missing_role.pop("suggested_role")
        unknown_field = {**_proposal_body(origin["id"]), "depth": 9}
        too_long = _proposal_body(origin["id"], question="q" * 2049)

        responses = [
            client.post(f"{BASE}/board/proposals", json=missing_role),
            client.post(f"{BASE}/board/proposals", json=unknown_field),
            client.post(f"{BASE}/board/proposals", json=too_long),
        ]
        assert [r.status_code for r in responses] == [422, 422, 422]

    def test_refusals_are_409_with_the_proposal_refused_body(self, proposals_app):
        client = proposals_app.client
        run_id = _kick(client)
        origin = _origin(client)
        # Unknown/disabled role -> role_not_assignable
        unknown = client.post(
            f"{BASE}/board/proposals",
            json=_proposal_body(origin["id"], suggested_role="ghost-role"),
        )
        assert (unknown.status_code, unknown.json()) == (
            409,
            {
                "detail": {
                    "error": "proposal_refused",
                    "code": "role_not_assignable",
                    "detail": "unknown or disabled role ghost-role",
                }
            },
        )
        # Missing evidence flow id -> evidence_not_found; nothing written.
        missing_flow = client.post(
            f"{BASE}/board/proposals",
            json=_proposal_body(origin["id"], evidence_flow_ids=[7, 999]),
        )
        assert missing_flow.status_code == 409
        assert missing_flow.json()["detail"]["code"] == "evidence_not_found"
        # The first accepted lead is still there; the refused ones wrote nothing.
        first = client.post(f"{BASE}/board/proposals", json=_proposal_body(origin["id"]))
        assert first.status_code == 201
        duplicate = client.post(
            f"{BASE}/board/proposals", json=_proposal_body(origin["id"], title="again")
        )
        assert (duplicate.status_code, duplicate.json()["detail"]["code"]) == (409, "duplicate")
        listed = client.get(f"{BASE}/board", params={"run_id": run_id}).json()
        assert len(listed["data"]) == 2

    def test_suggesting_the_orchestrator_or_reviewer_is_409(self, proposals_app):
        client = proposals_app.client
        _kick(client)
        origin = _origin(client)
        for role in ("orchestrator", "reviewer"):
            response = client.post(
                f"{BASE}/board/proposals", json=_proposal_body(origin["id"], suggested_role=role)
            )
            assert (response.status_code, response.json()["detail"]["code"]) == (
                409,
                "role_not_assignable",
            )
