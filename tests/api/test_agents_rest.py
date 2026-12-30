"""REST contract tests for the native role catalog (D11/D13, task 5.2).

Eight routes under ``/api/v1/agents`` over the GLOBAL ``agents.db``
(:mod:`pwnproxy.transport.rest.agents`): reads accept any token, writes
need ``full``. The load-bearing rules under test: body ``422`` beats the
scope ``403``; ``PUT /{key}`` applies the edit and only THEN bumps the
version (the snapshot records the new state, and an omitted ``model``
leaves the pin untouched while ``model: ""`` clears it); the D11 caps
(32 KB prompt, 16 KB skill, 10 skills per role); tool names validated
against the real registry.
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

BASE = "/api/v1/agents"
AGENT_TOKEN = "test-agent-token-agents-5c1d8e2a4b9f"
PROMPT_LIMIT = 32 * 1024
SKILL_LIMIT = 16 * 1024


@pytest.fixture
def agents_app(api_client, tmp_path):
    """The real API app over a fresh global catalog with one seeded role."""
    engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'agents.db').as_posix()}")
    storage = AgentsStorage(engine)

    async def _seed() -> None:
        await storage.create_table()
        await storage.create_agent(
            "demo",
            name="Demo",
            description="demo role",
            system_prompt="v1 prompt",
            version=1,
        )
        await storage.set_tool("demo", "search_flows", "allow")
        await storage.add_skill("demo", "first skill", "do the thing", position=0)

    asyncio.run(_seed())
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


class TestGates:
    def test_no_token_is_401(self, agents_app):
        response = TestClient(app).get(BASE)
        assert (response.status_code, response.json()) == (
            401,
            {"detail": "Missing or invalid API token"},
        )

    def test_agent_token_can_read_but_not_write(self, agents_app, agent_headers):
        client = agents_app.client
        read = client.get(f"{BASE}/demo", headers=agent_headers)
        write = client.put(
            f"{BASE}/demo", json={"name": "Renamed"}, headers=agent_headers
        )
        assert (read.status_code, write.status_code, write.json()) == (
            200,
            403,
            {"detail": "This token does not grant access to this resource"},
        )

    def test_oversized_prompt_beats_scope_403(self, agents_app, agent_headers):
        """Error order: body ``422`` before the scope ``403``."""
        response = agents_app.client.put(
            f"{BASE}/demo",
            json={"system_prompt": "x" * (PROMPT_LIMIT + 1)},
            headers=agent_headers,
        )
        assert response.status_code == 422, response.text


class TestReads:
    def test_list_reports_tools_count(self, agents_app):
        response = agents_app.client.get(BASE)
        assert response.status_code == 200, response.text
        assert response.json() == {
            "data": [
                {
                    "key": "demo",
                    "name": "Demo",
                    "enabled": True,
                    "model": None,
                    "version": 1,
                    "tools_count": 1,
                }
            ]
        }

    def test_detail_carries_skills_and_tools(self, agents_app):
        detail = agents_app.client.get(f"{BASE}/demo").json()
        assert (
            detail["key"],
            detail["system_prompt"],
            [(s["name"], s["content"]) for s in detail["skills"]],
            detail["tools"],
        ) == ("demo", "v1 prompt", [("first skill", "do the thing")], {"search_flows": "allow"})

    def test_unknown_role_is_404_everywhere(self, agents_app):
        client = agents_app.client
        responses = [
            client.get(f"{BASE}/nope"),
            client.get(f"{BASE}/nope/versions"),
            client.put(f"{BASE}/nope", json={"name": "X"}),
            client.post(f"{BASE}/nope/skills", json={"name": "s", "content": "c"}),
            client.put(f"{BASE}/nope/tools", json=[{"tool": "search_flows", "mode": "allow"}]),
        ]
        assert [r.status_code for r in responses] == [404, 404, 404, 404, 404]


class TestCreate:
    def test_create_returns_201_detail_and_appears_in_list(self, agents_app):
        client = agents_app.client
        created = client.post(
            BASE,
            json={
                "key": "my-role",
                "name": "My Role",
                "description": "a custom role",
                "system_prompt": "be helpful",
                "model": "openrouter/meta/muse#HIGH",
            },
        )
        detail = client.get(f"{BASE}/my-role")
        listing = client.get(BASE).json()["data"]
        body = created.json()
        assert (
            created.status_code,
            body["key"],
            body["name"],
            body["description"],
            body["system_prompt"],
            body["model"],
            body["enabled"],
            body["version"],
            body["skills"],
            body["tools"],
            detail.status_code,
            detail.json()["name"],
            listing,
        ) == (
            201,
            "my-role",
            "My Role",
            "a custom role",
            "be helpful",
            "openrouter/meta/muse#high",
            True,
            1,
            [],
            {},
            200,
            "My Role",
            [
                {
                    "key": "demo",
                    "name": "Demo",
                    "enabled": True,
                    "model": None,
                    "version": 1,
                    "tools_count": 1,
                },
                {
                    "key": "my-role",
                    "name": "My Role",
                    "enabled": True,
                    "model": "openrouter/meta/muse#high",
                    "version": 1,
                    "tools_count": 0,
                },
            ],
        )

    def test_duplicate_key_is_409(self, agents_app):
        response = agents_app.client.post(
            BASE, json={"key": "demo", "name": "Demo Again"}
        )
        assert (response.status_code, response.json()) == (
            409,
            {"detail": "Agent with key 'demo' already exists"},
        )

    def test_invalid_key_slug_is_422(self, agents_app):
        client = agents_app.client
        responses = [
            client.post(BASE, json={"key": key, "name": "X"})
            for key in ("MyRole", "my role", "1role", "my_role", "-role", "a" * 65, "")
        ]
        assert [r.status_code for r in responses] == [422] * 7

    def test_oversized_system_prompt_and_bad_model_are_422(self, agents_app):
        client = agents_app.client
        oversized = client.post(
            BASE,
            json={
                "key": "big-role",
                "name": "Big",
                "system_prompt": "x" * (PROMPT_LIMIT + 1),
            },
        )
        bad_model = client.post(
            BASE, json={"key": "bad-model", "name": "Bad", "model": "nope"}
        )
        assert [oversized.status_code, bad_model.status_code] == [422, 422]

    def test_agent_token_cannot_create(self, agents_app, agent_headers):
        response = agents_app.client.post(
            BASE,
            json={"key": "my-role", "name": "My Role"},
            headers=agent_headers,
        )
        assert (response.status_code, response.json()) == (
            403,
            {"detail": "This token does not grant access to this resource"},
        )


class TestUpdateAndVersioning:
    def test_put_applies_then_bumps_and_versions_grow(self, agents_app):
        client = agents_app.client
        first = client.put(f"{BASE}/demo", json={"name": "Demo v2"})
        second = client.put(
            f"{BASE}/demo", json={"system_prompt": "v2 prompt"}
        )
        versions = client.get(f"{BASE}/demo/versions").json()["data"]
        assert (
            first.status_code,
            first.json()["name"],
            first.json()["version"],
            second.json()["system_prompt"],
            second.json()["version"],
            [v["version"] for v in versions],
        ) == (200, "Demo v2", 2, "v2 prompt", 3, [2, 3])

    def test_omitted_model_keeps_pin_empty_model_clears_it(self, agents_app):
        client = agents_app.client
        pinned = client.put(f"{BASE}/demo", json={"model": "openrouter/meta/muse#HIGH"})
        renamed = client.put(f"{BASE}/demo", json={"name": "Still pinned"})
        cleared = client.put(f"{BASE}/demo", json={"model": ""})
        assert (
            pinned.json()["model"],
            renamed.json()["model"],
            cleared.json()["model"],
        ) == ("openrouter/meta/muse#high", "openrouter/meta/muse#high", None)

    def test_invalid_models_are_422(self, agents_app):
        client = agents_app.client
        responses = [
            client.put(f"{BASE}/demo", json={"model": model})
            for model in ("nope", "provider/", "/model", "has space/model", "p/m#bogus")
        ]
        assert [r.status_code for r in responses] == [422, 422, 422, 422, 422]

    def test_oversized_system_prompt_is_422(self, agents_app):
        response = agents_app.client.put(
            f"{BASE}/demo", json={"system_prompt": "x" * (PROMPT_LIMIT + 1)}
        )
        assert response.status_code == 422, response.text


class TestSkills:
    def test_create_update_delete_round_trip(self, agents_app):
        client = agents_app.client
        created = client.post(
            f"{BASE}/demo/skills", json={"name": "second", "content": "more", "position": 1}
        )
        skill_id = created.json()["id"]
        updated = client.put(
            f"{BASE}/demo/skills/{skill_id}", json={"content": "edited", "enabled": False}
        )
        deleted = client.delete(f"{BASE}/demo/skills/{skill_id}")
        detail = client.get(f"{BASE}/demo").json()
        assert (
            created.status_code,
            (updated.json()["content"], updated.json()["enabled"]),
            deleted.status_code,
            [s["name"] for s in detail["skills"]],
        ) == (201, ("edited", False), 204, ["first skill"])

    def test_eleventh_skill_is_409(self, agents_app):
        client = agents_app.client
        statuses = [
            client.post(
                f"{BASE}/demo/skills", json={"name": f"s{i}", "content": "c"}
            ).status_code
            for i in range(9)
        ]
        eleventh = client.post(f"{BASE}/demo/skills", json={"name": "s9", "content": "c"})
        assert (*statuses, eleventh.status_code, eleventh.json()) == (
            *([201] * 9),
            409,
            {"detail": "A role carries at most 10 skills"},
        )

    def test_oversized_skill_is_422_and_unknown_skill_404(self, agents_app):
        client = agents_app.client
        oversized = client.post(
            f"{BASE}/demo/skills", json={"name": "big", "content": "x" * (SKILL_LIMIT + 1)}
        )
        unknown_put = client.put(f"{BASE}/demo/skills/9999", json={"content": "c"})
        unknown_delete = client.delete(f"{BASE}/demo/skills/9999")
        assert [r.status_code for r in (oversized, unknown_put, unknown_delete)] == [422, 404, 404]

    def test_skill_id_of_another_role_is_404(self, agents_app):
        asyncio.run(agents_app.storage.create_agent("other", name="Other"))
        other_skill = asyncio.run(
            agents_app.storage.add_skill("other", "theirs", "content")
        )
        put = agents_app.client.put(
            f"{BASE}/demo/skills/{other_skill.id}", json={"content": "mine now"}
        )
        delete = agents_app.client.delete(f"{BASE}/demo/skills/{other_skill.id}")
        assert (put.status_code, delete.status_code) == (404, 404)


class TestToolGrants:
    def test_put_tools_replaces_grants(self, agents_app):
        response = agents_app.client.put(
            f"{BASE}/demo/tools",
            json=[
                {"tool": "search_flows", "mode": "ask"},
                {"tool": "get_flow", "mode": "allow"},
            ],
        )
        assert (response.status_code, response.json()) == (
            200,
            {"key": "demo", "tools": {"search_flows": "ask", "get_flow": "allow"}},
        )

    def test_unknown_tool_and_bad_mode_are_422(self, agents_app):
        client = agents_app.client
        unknown = client.put(
            f"{BASE}/demo/tools", json=[{"tool": "definitely_not_a_tool", "mode": "allow"}]
        )
        bad_mode = client.put(
            f"{BASE}/demo/tools", json=[{"tool": "search_flows", "mode": "maybe"}]
        )
        assert (unknown.status_code, bad_mode.status_code) == (422, 422)
