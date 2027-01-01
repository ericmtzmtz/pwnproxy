"""REST contract tests for the pwnagent hardening policies (task 3.2).

Five routes under ``/api/v1/agents/policies`` over the GLOBAL ``agents.db``
(:mod:`pwnproxy.transport.rest.agent_policies`): reads accept any token,
writes need ``full``. The load-bearing rules under test: body ``422`` beats
the scope ``403``; a policy with no filter or ``effect: allow`` is refused;
``unknown id`` is ``404``; the list is ordered by id.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.services.agents.storage import AgentsStorage
from pwnproxy.services.pwnagent.permissions import AgentPoliciesStorage
from pwnproxy.shared.api_token import SCOPE_AGENT, write_token
from pwnproxy.transport.rest.app import app

BASE = "/api/v1/agents/policies"
AGENT_TOKEN = "test-agent-token-policies-7a2f9c1d3e4b"


@pytest.fixture
def policies_app(api_client, tmp_path):
    """A temp ``agents.db`` shared by the role catalog and the policies.

    Both storages are injected on ``app.state`` over the SAME engine (point 2):
    the routes must resolve the policies storage from ``agents_storage.engine``
    and never fall back to the real ``~/.pwnproxy``.
    """
    engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'agents.db').as_posix()}")
    agents_storage = AgentsStorage(engine)
    storage = AgentPoliciesStorage(engine)

    async def _create() -> None:
        await agents_storage.create_table()
        await storage.create_table()
        await agents_storage.create_agent("api-audit", name="API audit")

    asyncio.run(_create())
    app.state.agents_storage = agents_storage
    app.state.agent_policies_storage = storage
    with api_client(app) as client:
        yield SimpleNamespace(client=client, storage=storage, engine=engine)
    asyncio.run(engine.dispose())
    for attr in ("agents_storage", "agent_policies_storage"):
        if hasattr(app.state, attr):
            delattr(app.state, attr)


@pytest.fixture
def agent_headers(tmp_path, monkeypatch):
    config_dir = tmp_path / "agent-config"
    config_dir.mkdir()
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(config_dir))
    write_token(SCOPE_AGENT, AGENT_TOKEN)
    return {"Authorization": f"Bearer {AGENT_TOKEN}"}


class _StubMcpManager:
    """A stand-in ``McpManager`` exposing one accepted, offered ``mcp.files.read``."""

    def __init__(self):
        remote = SimpleNamespace(
            server="files",
            name="read",
            description="Read one file.",
            schema={"type": "object"},
            fingerprint="fp",
            accepted=True,
            full_name="mcp.files.read",
            offered=True,
        )
        self.tools = {
            "files": SimpleNamespace(name="files", available=True, reason=None, tools=[remote])
        }


@pytest.fixture
def mcp_policies_app(policies_app, tmp_path, monkeypatch):
    """``policies_app`` plus a config with an accepted MCP tool and its manager."""
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(tmp_path))
    (tmp_path / "config.toml").write_text(
        "\n".join(
            [
                "[pwnagent.mcp_servers.files]",
                'command = "echo"',
                "trusted = false",
            ]
        ),
        encoding="utf-8",
    )
    app.state.mcp_manager = _StubMcpManager()
    try:
        yield policies_app
    finally:
        if hasattr(app.state, "mcp_manager"):
            delattr(app.state, "mcp_manager")


class TestExceptMethodsAndAskPerson:
    """Design D8 / contract §8: ``except_methods`` and ``ask_person`` over REST."""

    def test_create_with_except_methods_returns_the_stored_list(self, policies_app):
        response = policies_app.client.post(
            BASE,
            json={
                "role": "api-audit",
                "tool": "replay_flow",
                "except_methods": ["get", "GET", "head"],
                "effect": "ask",
                "reason": "everything but GET",
            },
        )
        assert response.status_code == 201, response.text
        assert response.json() == {
            "id": 1,
            "role": "api-audit",
            "tool": "replay_flow",
            "host_glob": None,
            "method": None,
            "except_methods": ["GET", "HEAD"],
            "effect": "ask",
            "reason": "everything but GET",
            "enabled": True,
        }

    def test_except_methods_with_method_is_422(self, policies_app):
        response = policies_app.client.post(
            BASE, json={"tool": "replay_flow", "method": "GET", "except_methods": ["POST"]}
        )
        assert response.status_code == 422
        assert "mutually exclusive" in response.text

    def test_empty_except_methods_is_422(self, policies_app):
        response = policies_app.client.post(BASE, json={"tool": "replay_flow", "except_methods": []})
        assert response.status_code == 422
        assert "must not be empty" in response.text

    def test_bad_item_in_except_methods_is_422(self, policies_app):
        response = policies_app.client.post(
            BASE, json={"tool": "replay_flow", "except_methods": ["GET", "P0ST"]}
        )
        assert response.status_code == 422
        assert "except_methods must be an HTTP method token" in response.text

    def test_ask_person_effect_is_accepted(self, policies_app):
        response = policies_app.client.post(
            BASE, json={"tool": "replay_flow", "effect": "ask_person"}
        )
        assert response.status_code == 201, response.text
        assert response.json()["effect"] == "ask_person"

    def test_agent_token_cannot_write_except_methods_or_ask_person(self, policies_app, agent_headers):
        client = policies_app.client
        created = client.post(
            BASE, json={"tool": "repeater_send", "except_methods": ["GET"], "effect": "ask_person"}
        )
        assert created.status_code == 201, created.text
        post = client.post(
            BASE,
            json={"tool": "repeater_send", "except_methods": ["GET"], "effect": "ask_person"},
            headers=agent_headers,
        )
        put = client.put(
            f"{BASE}/{created.json()['id']}",
            json={"tool": "repeater_send", "except_methods": ["GET"], "effect": "ask_person"},
            headers=agent_headers,
        )
        assert (post.status_code, put.status_code) == (403, 403)

    def test_put_replaces_except_methods(self, policies_app):
        created = policies_app.client.post(
            BASE, json={"tool": "replay_flow", "except_methods": ["GET"], "effect": "ask"}
        ).json()
        response = policies_app.client.put(
            f"{BASE}/{created['id']}",
            json={"tool": "replay_flow", "except_methods": ["GET", "HEAD"], "effect": "ask_person"},
        )
        assert response.status_code == 200, response.text
        assert response.json()["except_methods"] == ["GET", "HEAD"]
        assert response.json()["effect"] == "ask_person"


class TestGates:
    def test_no_token_is_401(self, policies_app):
        response = TestClient(app).get(BASE)
        assert (response.status_code, response.json()) == (
            401,
            {"detail": "Missing or invalid API token"},
        )

    def test_agent_token_can_read_but_not_create(self, policies_app, agent_headers):
        client = policies_app.client
        read = client.get(BASE, headers=agent_headers)
        write = client.post(
            BASE,
            json={"tool": "repeater_send", "effect": "deny"},
            headers=agent_headers,
        )
        assert (read.status_code, write.status_code, write.json()) == (
            200,
            403,
            {"detail": "This token does not grant access to this resource"},
        )

    def test_agent_token_cannot_update_or_delete(self, policies_app, agent_headers):
        client = policies_app.client
        created = client.post(BASE, json={"tool": "repeater_send", "effect": "deny"}).json()
        put = client.put(
            f"{BASE}/{created['id']}",
            json={"tool": "repeater_send", "effect": "ask"},
            headers=agent_headers,
        )
        delete = client.delete(f"{BASE}/{created['id']}", headers=agent_headers)
        assert (put.status_code, delete.status_code) == (403, 403)

    def test_bad_body_beats_scope_403(self, policies_app, agent_headers):
        response = policies_app.client.post(
            BASE, json={"effect": "deny"}, headers=agent_headers
        )
        assert response.status_code == 422, response.text


class TestCreate:
    def test_create_returns_201_and_the_stored_row(self, policies_app):
        response = policies_app.client.post(
            BASE,
            json={
                "tool": "repeater_send",
                "host_glob": "*.example.com",
                "method": "post",
                "effect": "deny",
                "reason": "no POSTs",
            },
        )
        assert response.status_code == 201, response.text
        assert response.json() == {
            "id": 1,
            "role": None,
            "tool": "repeater_send",
            "host_glob": "*.example.com",
            "method": "POST",
            "except_methods": None,
            "effect": "deny",
            "reason": "no POSTs",
            "enabled": True,
        }

    def test_created_policy_appears_in_the_list(self, policies_app):
        policies_app.client.post(BASE, json={"tool": "repeater_send", "effect": "deny"})
        policies_app.client.post(BASE, json={"role": "api-audit", "effect": "ask"})
        listing = policies_app.client.get(BASE)
        assert listing.status_code == 200
        assert [p["id"] for p in listing.json()["data"]] == [1, 2]

    def test_effect_allow_is_422(self, policies_app):
        response = policies_app.client.post(
            BASE, json={"tool": "repeater_send", "effect": "allow"}
        )
        assert response.status_code == 422
        assert "effect must be 'ask', 'ask_person' or 'deny'" in response.text

    def test_no_filter_is_422(self, policies_app):
        response = policies_app.client.post(BASE, json={"effect": "deny"})
        assert response.status_code == 422
        assert "at least one filter" in response.text

    def test_bad_method_is_422(self, policies_app):
        response = policies_app.client.post(
            BASE, json={"method": "P0ST", "effect": "deny"}
        )
        assert response.status_code == 422
        assert "method must be an HTTP method token" in response.text

    def test_reason_over_limit_is_422(self, policies_app):
        response = policies_app.client.post(
            BASE, json={"tool": "repeater_send", "reason": "x" * 501}
        )
        assert response.status_code == 422

    def test_unknown_tool_is_422(self, policies_app):
        """A policy naming a non-registry tool would never match (point 6)."""
        response = policies_app.client.post(
            BASE, json={"tool": "delete_everything", "effect": "deny"}
        )
        assert response.status_code == 422
        assert "Unknown tool: 'delete_everything'" in response.text

    def test_lesson_tools_from_lote_4_are_known(self, policies_app):
        """Lote 3/4 seam: the lesson tools join the real registry (26 -> 26).

        ``_known_tool_names`` is built from ``build_tool_registry``; the two
        tools lote 4 added (``recall_lessons`` / ``propose_lesson``) must be
        accepted by a policy instead of 422.
        """
        for tool in ("recall_lessons", "propose_lesson"):
            response = policies_app.client.post(BASE, json={"tool": tool, "effect": "ask"})
            assert response.status_code == 201, response.text
            assert response.json()["tool"] == tool

    def test_policy_on_an_offered_mcp_tool_is_accepted(self, mcp_policies_app):
        """D12/D13: an accepted MCP tool can be granted to a role, so a policy
        naming it must be accepted too (the route forwards the request so the
        live external surface is consulted)."""
        response = mcp_policies_app.client.post(
            BASE, json={"tool": "mcp.files.read", "effect": "ask"}
        )
        assert response.status_code == 201, response.text
        assert response.json() == {
            "id": 1,
            "role": None,
            "tool": "mcp.files.read",
            "host_glob": None,
            "method": None,
            "except_methods": None,
            "effect": "ask",
            "reason": "",
            "enabled": True,
        }

    def test_unknown_mcp_tool_is_422(self, mcp_policies_app):
        response = mcp_policies_app.client.post(
            BASE, json={"tool": "mcp.files.write", "effect": "deny"}
        )
        assert (response.status_code, response.json()) == (
            422,
            {"detail": "Unknown tool: 'mcp.files.write'"},
        )

    def test_unknown_role_is_422(self, policies_app):
        """A policy naming a role not in the catalog would never match (point 6)."""
        response = policies_app.client.post(
            BASE, json={"role": "ghost-role", "effect": "deny"}
        )
        assert response.status_code == 422
        assert "Unknown role: 'ghost-role'" in response.text

    def test_known_role_is_accepted(self, policies_app):
        response = policies_app.client.post(
            BASE, json={"role": "api-audit", "effect": "ask"}
        )
        assert response.status_code == 201, response.text
        assert response.json()["role"] == "api-audit"

    def test_host_glob_with_scheme_is_422(self, policies_app):
        response = policies_app.client.post(
            BASE, json={"host_glob": "https://pay.example.test", "effect": "deny"}
        )
        assert response.status_code == 422
        assert "host_glob must be a host pattern" in response.text

    def test_host_glob_with_port_is_422(self, policies_app):
        response = policies_app.client.post(
            BASE, json={"host_glob": "pay.example.test:8443", "effect": "deny"}
        )
        assert response.status_code == 422


class TestReadUpdateDelete:
    def test_get_unknown_id_is_404(self, policies_app):
        response = policies_app.client.get(f"{BASE}/999")
        assert (response.status_code, response.json()) == (
            404,
            {"detail": "No policy with id 999"},
        )

    def test_update_replaces_the_row(self, policies_app):
        created = policies_app.client.post(
            BASE, json={"tool": "repeater_send", "effect": "deny", "reason": "r"}
        ).json()
        response = policies_app.client.put(
            f"{BASE}/{created['id']}",
            json={"tool": "repeater_send", "effect": "ask", "reason": "r2", "enabled": False},
        )
        assert response.status_code == 200
        assert response.json() == {
            "id": created["id"],
            "role": None,
            "tool": "repeater_send",
            "host_glob": None,
            "method": None,
            "except_methods": None,
            "effect": "ask",
            "reason": "r2",
            "enabled": False,
        }

    def test_update_unknown_id_is_404(self, policies_app):
        response = policies_app.client.put(
            f"{BASE}/999", json={"tool": "repeater_send", "effect": "ask"}
        )
        assert response.status_code == 404

    def test_delete_removes_and_then_is_404(self, policies_app):
        created = policies_app.client.post(
            BASE, json={"tool": "repeater_send", "effect": "deny"}
        ).json()
        first = policies_app.client.delete(f"{BASE}/{created['id']}")
        second = policies_app.client.delete(f"{BASE}/{created['id']}")
        assert (first.status_code, second.status_code) == (204, 404)
        assert policies_app.client.get(BASE).json() == {"data": []}

    def test_put_bad_body_beats_scope_403(self, policies_app, agent_headers):
        created = policies_app.client.post(
            BASE, json={"tool": "repeater_send", "effect": "deny"}
        ).json()
        response = policies_app.client.put(
            f"{BASE}/{created['id']}",
            json={"effect": "deny"},
            headers=agent_headers,
        )
        assert response.status_code == 422


class TestRouteOrderAndStorage:
    def test_policies_route_is_not_swallowed_by_role_key_route(self, policies_app):
        """``/policies`` must not be read as a role key (mounted before agents)."""
        response = policies_app.client.get(BASE)
        assert response.status_code == 200
        assert response.json() == {"data": []}

    def test_reserved_role_key_policies_is_422(self, policies_app):
        """``POST /api/v1/agents`` refuses a role key that shadows a sub-prefix."""
        response = policies_app.client.post(
            "/api/v1/agents",
            json={"key": "policies", "name": "Policies"},
        )
        assert response.status_code == 422
        assert "reserved" in response.text.lower()

    def test_policies_table_lives_in_the_catalog_engine(self, policies_app, tmp_path):
        """Point 2: the policies table is created in the injected ``agents.db``."""
        # POST a policy: this creates the agent_policies table in that engine.
        created = policies_app.client.post(
            BASE, json={"tool": "repeater_send", "effect": "deny"}
        )
        assert created.status_code == 201, created.text

        async def _has_table() -> bool:
            from sqlalchemy import text

            async with policies_app.engine.connect() as conn:
                rows = await conn.execute(
                    text("SELECT name FROM sqlite_master WHERE type='table' AND name='agent_policies'")
                )
                return rows.first() is not None

        assert asyncio.run(_has_table()) is True
        # …and no second agents.db was created next to the temp one.
        assert [p.name for p in tmp_path.glob("*.db")] == ["agents.db"]
