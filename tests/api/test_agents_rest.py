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
import json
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
            tools={"search_flows": "allow"},
            skills=[{"name": "first skill", "content": "do the thing", "enabled": True, "position": 0}],
        )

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
                    "llm": {
                        "provider": None,
                        "model": None,
                        "effort": None,
                        "thinking": None,
                    },
                    "legacy_pin": None,
                    "version": 1,
                    "tools_count": 1,
                    "model_route": {
                        "provider": "ollama",
                        "model": "llama3.2",
                        "effort": None,
                        "thinking": None,
                        "sources": {
                            "model": "ai_config",
                            "effort": "none",
                            "thinking": "none",
                        },
                        "usable": False,
                        "reason": "Not named in [ai]",
                        "listed": None,
                        "ignored": [],
                    },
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
                    "llm": {
                        "provider": None,
                        "model": None,
                        "effort": None,
                        "thinking": None,
                    },
                    "legacy_pin": None,
                    "version": 1,
                    "tools_count": 1,
                    "model_route": {
                        "provider": "ollama",
                        "model": "llama3.2",
                        "effort": None,
                        "thinking": None,
                        "sources": {
                            "model": "ai_config",
                            "effort": "none",
                            "thinking": "none",
                        },
                        "usable": False,
                        "reason": "Not named in [ai]",
                        "listed": None,
                        "ignored": [],
                    },
                },
                {
                    "key": "my-role",
                    "name": "My Role",
                    "enabled": True,
                    "model": "openrouter/meta/muse#high",
                    "llm": {
                        "provider": None,
                        "model": None,
                        "effort": None,
                        "thinking": None,
                    },
                    "legacy_pin": "openrouter/meta/muse#high",
                    "version": 1,
                    "tools_count": 0,
                    "model_route": {
                        "provider": None,
                        "model": None,
                        "effort": "high",
                        "thinking": None,
                        "sources": {
                            "model": "role",
                            "effort": "role",
                            "thinking": "none",
                        },
                        "usable": False,
                        "reason": "Unknown provider 'openrouter'",
                        "listed": None,
                        "ignored": [],
                    },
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
        # Contract v2 §0: the seeded role's create already recorded its v1
        # snapshot, so the two PUTs grow the history to [1, 2, 3].
        assert (
            first.status_code,
            first.json()["name"],
            first.json()["version"],
            second.json()["system_prompt"],
            second.json()["version"],
            [v["version"] for v in versions],
        ) == (200, "Demo v2", 2, "v2 prompt", 3, [1, 2, 3])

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


class TestLlmWrite:
    """Contract §0/§3: the ``llm`` object on role create/update."""

    def test_create_with_llm_saves_and_publishes_model_route(self, agents_app):
        client = agents_app.client
        created = client.post(
            BASE,
            json={
                "key": "llm-role",
                "name": "LLM Role",
                "llm": {
                    "provider": "anthropic",
                    "model": "claude-x",
                    "effort": "low",
                    "thinking": None,
                },
            },
        )
        detail = client.get(f"{BASE}/llm-role").json()
        assert (created.status_code, detail["llm"]) == (
            201,
            {
                "provider": "anthropic",
                "model": "claude-x",
                "effort": "low",
                "thinking": None,
            },
        )
        # The role's own pin wins; its provider is not configured in the
        # isolated test config, so `usable` is false with a reason.
        assert (
            detail["model_route"]["provider"],
            detail["model_route"]["model"],
            detail["model_route"]["effort"],
            detail["model_route"]["sources"]["model"],
            detail["model_route"]["sources"]["effort"],
            detail["model_route"]["usable"],
        ) == ("anthropic", "claude-x", "low", "role", "role", False)
        assert detail["model_route"]["reason"]

    def test_put_llm_replaces_object_whole_and_omitting_keeps_it(self, agents_app):
        client = agents_app.client
        saved = client.put(
            f"{BASE}/demo",
            json={
                "llm": {
                    "provider": "ollama",
                    "model": "llama3.2",
                    "effort": None,
                    "thinking": "on",
                }
            },
        )
        renamed = client.put(f"{BASE}/demo", json={"name": "Renamed"})
        assert (saved.json()["llm"], renamed.json()["llm"]) == (
            {"provider": "ollama", "model": "llama3.2", "effort": None, "thinking": "on"},
            {"provider": "ollama", "model": "llama3.2", "effort": None, "thinking": "on"},
        )

    def test_put_all_null_clears_llm_back_to_default(self, agents_app):
        client = agents_app.client
        client.put(
            f"{BASE}/demo",
            json={
                "llm": {
                    "provider": "anthropic",
                    "model": "claude-x",
                    "effort": "low",
                    "thinking": None,
                }
            },
        )
        cleared = client.put(
            f"{BASE}/demo",
            json={"llm": {"provider": None, "model": None, "effort": None, "thinking": None}},
        )
        assert cleared.json()["llm"] == {
            "provider": None,
            "model": None,
            "effort": None,
            "thinking": None,
        }

    def test_put_legacy_pin_is_kept_and_translated_on_read(self, agents_app):
        client = agents_app.client
        client.put(f"{BASE}/demo", json={"model": "anthropic/claude-x#low"})
        detail = client.get(f"{BASE}/demo").json()
        # §5: no llm saved; the read translates the pin into `llm` and
        # `model_route`. A pin that translates carries no `legacy_pin` text:
        # that field is only for pins that cannot be translated (the UI shows
        # it and asks for another model). The transition field `model` keeps
        # the original text.
        assert (
            detail["llm"],
            detail["legacy_pin"],
            detail["model"],
            detail["model_route"]["provider"],
            detail["model_route"]["model"],
            detail["model_route"]["effort"],
            detail["model_route"]["usable"],
            detail["model_route"]["reason"],
        ) == (
            {"provider": "anthropic", "model": "claude-x", "effort": "low", "thinking": None},
            None,
            "anthropic/claude-x#low",
            "anthropic",
            "claude-x",
            "low",
            False,
            "No API key configured",
        )

    def test_pin_with_an_unknown_effort_suffix_is_untranslatable(self, agents_app):
        """A pin saved before the suffix was validated (`#max`) is not
        translated: four nulls, the text stays in `legacy_pin`, not usable."""
        asyncio.run(
            agents_app.storage.create_agent(
                "old-pin", name="Old Pin", model="openai/gpt-4o-mini#max"
            )
        )
        detail = agents_app.client.get(f"{BASE}/old-pin").json()
        assert (
            detail["llm"],
            detail["legacy_pin"],
            detail["model"],
            detail["model_route"],
        ) == (
            {"provider": None, "model": None, "effort": None, "thinking": None},
            "openai/gpt-4o-mini#max",
            "openai/gpt-4o-mini#max",
            {
                "provider": None,
                "model": None,
                "effort": None,
                "thinking": None,
                "sources": {"model": "role", "effort": "none", "thinking": "none"},
                "usable": False,
                "reason": "Unknown effort 'max'; expected one of: none, minimal, low, medium, high, xhigh",
                "listed": None,
                "ignored": [],
            },
        )

    def test_untranslatable_pin_keeps_the_text_and_is_not_usable(self, agents_app):
        client = agents_app.client
        # `openrouter` is not a native provider and `[ai.openai]` has no own
        # base_url in the isolated test config -> no D1 row applies.
        client.put(f"{BASE}/demo", json={"model": "openrouter/meta/muse#high"})
        detail = client.get(f"{BASE}/demo").json()
        assert (
            detail["llm"],
            detail["legacy_pin"],
            detail["model"],
            detail["model_route"],
        ) == (
            {"provider": None, "model": None, "effort": None, "thinking": None},
            "openrouter/meta/muse#high",
            "openrouter/meta/muse#high",
            {
                "provider": None,
                "model": None,
                "effort": "high",
                "thinking": None,
                "sources": {"model": "role", "effort": "role", "thinking": "none"},
                "usable": False,
                "reason": "Unknown provider 'openrouter'",
                "listed": None,
                "ignored": [],
            },
        )

    def test_put_with_all_null_llm_replaces_the_legacy_pin(self, agents_app):
        """§5: a PUT carrying `llm` replaces a legacy pin -- even with the four
        nulls (back to Default) or with only an effort."""
        client = agents_app.client
        client.put(f"{BASE}/demo", json={"model": "anthropic/claude-x#low"})
        cleared = client.put(
            f"{BASE}/demo",
            json={"llm": {"provider": None, "model": None, "effort": None, "thinking": None}},
        )
        detail = cleared.json()
        assert (
            detail["model"],
            detail["llm"],
            detail["legacy_pin"],
            detail["model_route"],
        ) == (
            None,
            {"provider": None, "model": None, "effort": None, "thinking": None},
            None,
            {
                "provider": "ollama",
                "model": "llama3.2",
                "effort": None,
                "thinking": None,
                "sources": {"model": "ai_config", "effort": "none", "thinking": "none"},
                "usable": False,
                "reason": "Not named in [ai]",
                "listed": None,
                "ignored": [],
            },
        )
        # The recorded version snapshot no longer carries the pin either.
        snapshot = asyncio.run(
            agents_app.storage.get_version("demo", detail["version"])
        ).snapshot
        assert (json.loads(snapshot)["model"], json.loads(snapshot)["llm"]) == (
            None,
            {"provider": None, "model": None, "effort": None, "thinking": None},
        )

    def test_put_effort_only_llm_also_replaces_the_legacy_pin(self, agents_app):
        client = agents_app.client
        client.put(f"{BASE}/demo", json={"model": "anthropic/claude-x#low"})
        replaced = client.put(
            f"{BASE}/demo",
            json={"llm": {"provider": None, "model": None, "effort": "medium", "thinking": None}},
        )
        detail = replaced.json()
        # The stored `llm` keeps the medium effort; the route resolves to the
        # `[ai]` chain head (ollama), which exposes no effort level, so the
        # route reports it ignored and does not publish it.
        assert (
            detail["model"],
            detail["llm"],
            detail["legacy_pin"],
            detail["model_route"]["provider"],
            detail["model_route"]["model"],
            detail["model_route"]["effort"],
            detail["model_route"]["sources"],
            detail["model_route"]["ignored"],
        ) == (
            None,
            {"provider": None, "model": None, "effort": "medium", "thinking": None},
            None,
            "ollama",
            "llama3.2",
            None,
            {"model": "ai_config", "effort": "none", "thinking": "none"},
            [
                {
                    "field": "effort",
                    "value": "medium",
                    "reason": "Not supported by this provider",
                }
            ],
        )

    def test_put_without_llm_keeps_the_legacy_pin(self, agents_app):
        client = agents_app.client
        client.put(f"{BASE}/demo", json={"model": "anthropic/claude-x#low"})
        renamed = client.put(f"{BASE}/demo", json={"name": "Renamed"}).json()
        assert (
            renamed["name"],
            renamed["model"],
            renamed["llm"],
            renamed["model_route"]["provider"],
            renamed["model_route"]["effort"],
        ) == (
            "Renamed",
            "anthropic/claude-x#low",
            {"provider": "anthropic", "model": "claude-x", "effort": "low", "thinking": None},
            "anthropic",
            "low",
        )

    def test_list_and_detail_publish_the_same_llm_legacy_pin_and_route(self, agents_app):
        """Contract §3: both reads go through one function, so they agree."""
        client = agents_app.client
        client.put(f"{BASE}/demo", json={"model": "anthropic/claude-x#low"})
        client.post(
            BASE,
            json={
                "key": "untranslatable",
                "name": "Untranslatable",
                "model": "openrouter/meta/muse#high",
            },
        )
        listing = {item["key"]: item for item in client.get(BASE).json()["data"]}
        for key in ("demo", "untranslatable"):
            detail = client.get(f"{BASE}/{key}").json()
            listed = listing[key]
            assert (
                listed["llm"],
                listed["legacy_pin"],
                listed["model_route"],
            ) == (
                detail["llm"],
                detail["legacy_pin"],
                detail["model_route"],
            )

    def test_incomplete_model_is_contract_422(self, agents_app):
        client = agents_app.client
        response = client.put(
            f"{BASE}/demo",
            json={"llm": {"provider": "anthropic", "model": None, "effort": None, "thinking": None}},
        )
        assert (response.status_code, response.json()) == (
            422,
            {
                "detail": {
                    "reason": "incomplete_model",
                    "field": "model",
                    "message": "Provider and model go together: set both or leave both in Default",
                }
            },
        )

    def test_conflicting_reasoning_is_contract_422(self, agents_app):
        client = agents_app.client
        response = client.put(
            f"{BASE}/demo",
            json={"llm": {"provider": None, "model": None, "effort": "high", "thinking": "off"}},
        )
        assert (response.status_code, response.json()["detail"]["reason"]) == (
            422,
            "conflicting_reasoning",
        )

    def test_conflicting_fields_is_contract_422(self, agents_app):
        client = agents_app.client
        response = client.put(
            f"{BASE}/demo",
            json={
                "model": "anthropic/claude-x",
                "llm": {
                    "provider": "anthropic",
                    "model": "claude-x",
                    "effort": None,
                    "thinking": None,
                },
            },
        )
        assert (response.status_code, response.json()["detail"]["reason"]) == (
            422,
            "conflicting_fields",
        )

    def test_missing_llm_field_is_shape_422_list(self, agents_app):
        client = agents_app.client
        response = client.put(
            f"{BASE}/demo",
            json={"llm": {"provider": None, "model": None, "effort": None}},
        )
        assert response.status_code == 422
        assert isinstance(response.json()["detail"], list)

    def test_unknown_effort_is_shape_422_list(self, agents_app):
        client = agents_app.client
        response = client.put(
            f"{BASE}/demo",
            json={"llm": {"provider": None, "model": None, "effort": "extreme", "thinking": None}},
        )
        assert response.status_code == 422
        assert isinstance(response.json()["detail"], list)

    def test_put_a_different_legacy_pin_clears_the_stored_llm(self, agents_app):
        client = agents_app.client
        pinned_llm = {"provider": "openai", "model": "vendor/model-a", "effort": None, "thinking": None}
        created = client.post(
            BASE,
            json={"key": "llm-role", "name": "LLM Role", "llm": pinned_llm},
        )
        assert created.status_code == 201, created.text
        updated = client.put(f"{BASE}/llm-role", json={"model": "anthropic/claude-x"})
        detail = client.get(f"{BASE}/llm-role").json()
        assert (
            updated.status_code,
            detail["model"],
            detail["llm"],
            detail["legacy_pin"],
            detail["model_route"]["provider"],
            detail["model_route"]["model"],
            detail["model_route"]["effort"],
        ) == (
            200,
            "anthropic/claude-x",
            {"provider": "anthropic", "model": "claude-x", "effort": None, "thinking": None},
            None,
            "anthropic",
            "claude-x",
            None,
        )

    def test_put_the_same_legacy_pin_leaves_the_stored_llm_alone(self, agents_app):
        client = agents_app.client
        pinned_llm = {"provider": "openai", "model": "vendor/model-a", "effort": None, "thinking": None}
        client.post(BASE, json={"key": "llm-role", "name": "LLM Role", "llm": pinned_llm})
        # Same pin as stored (both null): no change to the stored llm.
        same = client.put(f"{BASE}/llm-role", json={"model": None}).json()
        # `model: ""` normalizes to None, equal to the stored None too.
        empty = client.put(f"{BASE}/llm-role", json={"model": ""}).json()
        assert (
            same["llm"],
            empty["llm"],
            same["model_route"]["provider"],
            empty["model_route"]["provider"],
        ) == (pinned_llm, pinned_llm, "openai", "openai")

    def test_put_a_different_legacy_pin_clears_stored_llm_and_sets_the_new_pin(self, agents_app):
        client = agents_app.client
        pinned_llm = {"provider": "openai", "model": "vendor/model-a", "effort": None, "thinking": None}
        client.post(BASE, json={"key": "llm-role", "name": "LLM Role", "llm": pinned_llm})
        client.put(f"{BASE}/llm-role", json={"model": "anthropic/claude-x"})
        client.put(f"{BASE}/llm-role", json={"model": "anthropic/claude-y"})
        detail = client.get(f"{BASE}/llm-role").json()
        assert (
            detail["model"],
            detail["llm"],
            detail["model_route"]["model"],
        ) == (
            "anthropic/claude-y",
            {"provider": "anthropic", "model": "claude-y", "effort": None, "thinking": None},
            "claude-y",
        )

    def test_agent_token_gets_contract_422_for_the_llm_body(self, agents_app, agent_headers):
        """Error order: the contract ``llm`` body 422 beats the scope 403 for
        any token, not only ``full`` -- ``_llm_capability_post`` must not
        swallow ``incomplete_model`` / ``conflicting_reasoning``."""
        client = agents_app.client
        incomplete = {"llm": {"provider": "anthropic", "model": None, "effort": None, "thinking": None}}
        conflicting = {"llm": {"provider": None, "model": None, "effort": "high", "thinking": "off"}}
        post_incomplete = client.post(
            BASE,
            json={"key": "x-role", "name": "X", **incomplete},
            headers=agent_headers,
        )
        put_incomplete = client.put(f"{BASE}/demo", json=incomplete, headers=agent_headers)
        put_conflicting = client.put(f"{BASE}/demo", json=conflicting, headers=agent_headers)
        assert [
            (response.status_code, response.json())
            for response in (post_incomplete, put_incomplete, put_conflicting)
        ] == [
            (
                422,
                {
                    "detail": {
                        "reason": "incomplete_model",
                        "field": "model",
                        "message": "Provider and model go together: set both or leave both in Default",
                    }
                },
            ),
            (
                422,
                {
                    "detail": {
                        "reason": "incomplete_model",
                        "field": "model",
                        "message": "Provider and model go together: set both or leave both in Default",
                    }
                },
            ),
            (
                422,
                {
                    "detail": {
                        "reason": "conflicting_reasoning",
                        "field": "effort",
                        "message": "Thinking is off, so effort must be 'none' or Default",
                    }
                },
            ),
        ]

    def test_unconfigured_provider_still_saves(self, agents_app):
        client = agents_app.client
        response = client.put(
            f"{BASE}/demo",
            json={
                "llm": {
                    "provider": "anthropic",
                    "model": "claude-x",
                    "effort": None,
                    "thinking": None,
                }
            },
        )
        assert (response.status_code, response.json()["llm"]["provider"]) == (200, "anthropic")
