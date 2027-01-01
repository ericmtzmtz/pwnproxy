"""Tests for the published tool catalog (task 1.9 of ``pwnagent-framework-gaps``).

Contract: ``openspec/changes/pwnagent-framework-gaps/contracts/tools-catalog-api.md``.

- Every tool of the real registry has a non-empty label and description, a valid
  group and effect; no text exists for a tool that does not exist; every
  ``request``-class tool has effect ``request``; no duplicate names or labels;
  no group is published empty.
- ``GET /api/v1/pwnagent/tools``: any token, no active session, exact root keys,
  modes, effects, group order and tool order, exact entries for ``replay_flow``
  and ``finish_task``.
- ``tools_count`` on ``GET /api/v1/agents`` counts only configurable tools in
  ``ask`` or ``allow``; changing one to ``deny`` through ``PUT .../tools``
  lowers the count.
- A guard: every tool published as configurable is accepted by the real
  ``PUT /api/v1/agents/{key}/tools``.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.services.agents.storage import AgentsStorage
from pwnproxy.services.pwnagent.tool_catalog import (
    EFFECTS,
    GROUPS,
    MODES,
    NON_CONFIGURABLE,
    TOOL_TEXTS,
    build_tool_catalog,
)
from pwnproxy.services.pwnagent.tools import build_tool_registry
from pwnproxy.shared.api_token import SCOPE_AGENT, write_token
from pwnproxy.transport.rest.app import app

TOOLS_BASE = "/api/v1/pwnagent/tools"
AGENTS_BASE = "/api/v1/agents"
AGENT_TOKEN = "test-agent-token-catalog-4d2b7a9c1e6f"


class _NamesOnlyApi:
    """Stub API so the registry can be built for its names and classes."""

    async def call(self, method, path, *, params=None, json=None):  # pragma: no cover - never called
        raise AssertionError("tool registry built for names only")


def _registry():
    return build_tool_registry(_NamesOnlyApi(), sleep=_no_sleep)


async def _no_sleep(_seconds: float) -> None:
    return None


@pytest.fixture
def catalog_app(api_client, tmp_path):
    """The real API app over a fresh global catalog with one role with grants."""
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
        await storage.set_tool("demo", "get_flow", "ask")
        await storage.set_tool("demo", "list_findings", "deny")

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


# ── Texts against the real registry ──────────────────────────────────────────


class TestCatalogTexts:
    def test_every_registry_tool_has_a_complete_entry(self):
        registry = _registry()
        catalog = build_tool_catalog(registry)
        published = [tool.name for tool in catalog.tools]
        assert sorted(published) == sorted(registry)
        for tool in catalog.tools:
            assert tool.label.strip(), tool.name
            assert tool.description.strip(), tool.name
            assert tool.group in {group["id"] for group in GROUPS}, tool.name
            assert tool.effect in {effect["id"] for effect in EFFECTS}, tool.name

    def test_no_text_for_a_tool_that_does_not_exist(self):
        registry = _registry()
        catalog = build_tool_catalog(registry)
        assert set(TOOL_TEXTS) == set(registry)
        assert {tool.name for tool in catalog.tools} == set(registry)

    def test_no_duplicate_names_or_labels(self):
        catalog = build_tool_catalog(_registry())
        names = [tool.name for tool in catalog.tools]
        labels = [tool.label for tool in catalog.tools]
        assert len(names) == len(set(names))
        assert len(labels) == len(set(labels))

    def test_every_request_class_tool_has_effect_request(self):
        registry = _registry()
        catalog = build_tool_catalog(registry)
        by_name = {tool.name: tool for tool in catalog.tools}
        for name, definition in registry.items():
            if definition.tool_class == "request":
                assert by_name[name].effect == "request", name

    def test_no_empty_group_is_published(self):
        catalog = build_tool_catalog(_registry()).as_dict()
        used = {tool["group"] for tool in catalog["tools"]}
        assert {group["id"] for group in catalog["groups"]} == used
        assert all(group["label"].strip() for group in catalog["groups"])

    def test_an_empty_text_is_refused_not_published(self):
        registry = _registry()
        original = TOOL_TEXTS["get_flow"]
        TOOL_TEXTS["get_flow"] = {**original, "label": " "}
        try:
            with pytest.raises(ValueError, match="get_flow"):
                build_tool_catalog(registry)
        finally:
            TOOL_TEXTS["get_flow"] = original

    def test_a_text_for_an_unknown_tool_is_refused(self):
        registry = _registry()
        TOOL_TEXTS["definitely_not_a_tool"] = {
            "label": "X",
            "description": "Y",
            "group": "traffic",
            "effect": "read",
        }
        try:
            with pytest.raises(ValueError, match="definitely_not_a_tool"):
                build_tool_catalog(registry)
        finally:
            del TOOL_TEXTS["definitely_not_a_tool"]

    def test_a_request_tool_declaring_another_effect_is_refused(self):
        registry = _registry()
        original = TOOL_TEXTS["replay_flow"]
        TOOL_TEXTS["replay_flow"] = {**original, "effect": "write"}
        try:
            with pytest.raises(ValueError, match="replay_flow"):
                build_tool_catalog(registry)
        finally:
            TOOL_TEXTS["replay_flow"] = original


# ── The route ────────────────────────────────────────────────────────────────


class TestToolsRoute:
    def test_root_shape_modes_effects_group_and_tool_order(self, catalog_app):
        response = catalog_app.client.get(TOOLS_BASE)
        assert response.status_code == 200, response.text
        body = response.json()
        assert (
            list(body),
            body["default_mode"],
            body["modes"],
            body["effects"],
            body["groups"],
            [tool["name"] for tool in body["tools"]],
        ) == (
            ["default_mode", "modes", "effects", "groups", "tools"],
            "deny",
            [
                {"id": "deny", "label": "Off", "description": "The role cannot use this tool."},
                {"id": "ask", "label": "Ask first", "description": "Each use waits for a person's approval."},
                {
                    "id": "allow",
                    "label": "Allowed",
                    "description": (
                        "The role can use it without asking, inside the session scope, "
                        "unless a policy restricts it."
                    ),
                },
            ],
            [
                {"id": "read", "label": "Reads data", "description": "Only reads data stored in pwnproxy."},
                {
                    "id": "write",
                    "label": "Saves data",
                    "description": "Saves or changes data in pwnproxy. Sends nothing to the target.",
                },
                {
                    "id": "request",
                    "label": "Contacts the target",
                    "description": "Can send traffic to the target.",
                },
            ],
            [
                {"id": "traffic", "label": "Captured traffic"},
                {"id": "map", "label": "Application map"},
                {"id": "scans", "label": "Scans and plugins"},
                {"id": "send", "label": "Send requests"},
                {"id": "findings", "label": "Findings and candidates"},
                {"id": "memory", "label": "Lessons"},
                {"id": "report", "label": "Reports"},
                {"id": "data", "label": "Data tools"},
                {"id": "context", "label": "Scope and people"},
                {"id": "control", "label": "Task control"},
            ],
            [
                "search_flows",
                "get_flow",
                "get_app_map",
                "get_app_tree",
                "list_discards",
                "propose_discard",
                "run_cartographer",
                "trigger_scan",
                "get_scan_results",
                "get_task",
                "plugin_action",
                "plugin_collection_list",
                "replay_flow",
                "repeater_send",
                "request_canary",
                "list_findings",
                "add_finding",
                "set_finding_cvss",
                "propose_chain_candidate",
                "update_chain_candidate",
                "triage_candidate",
                "recall_lessons",
                "propose_lesson",
                "save_report",
                "transform_data",
                "compare_flows",
                "get_scope",
                "ask_human",
                "finish_task",
                "finish_review",
                "propose_task",
            ],
        )

    def test_replay_flow_and_finish_task_entries(self, catalog_app):
        body = catalog_app.client.get(TOOLS_BASE).json()
        by_name = {tool["name"]: tool for tool in body["tools"]}
        assert (
            by_name["replay_flow"],
            by_name["finish_task"],
        ) == (
            {
                "name": "replay_flow",
                "label": "Repeat a captured request",
                "description": (
                    "Sends a captured request again, with changes if needed, reusing its saved login."
                ),
                "group": "send",
                "effect": "request",
                "configurable": True,
            },
            {
                "name": "finish_task",
                "label": "Finish the task",
                "description": "Closes the task with its result.",
                "group": "control",
                "effect": "write",
                "configurable": False,
            },
        )

    def test_lesson_tools_are_published_in_the_memory_group(self, catalog_app):
        body = catalog_app.client.get(TOOLS_BASE).json()
        by_name = {tool["name"]: tool for tool in body["tools"]}
        assert (
            by_name["recall_lessons"],
            by_name["propose_lesson"],
        ) == (
            {
                "name": "recall_lessons",
                "label": "Recall lessons",
                "description": "Searches lessons a person approved in earlier work.",
                "group": "memory",
                "effect": "read",
                "configurable": True,
            },
            {
                "name": "propose_lesson",
                "label": "Suggest a lesson",
                "description": "Suggests something worth remembering. A person must approve it.",
                "group": "memory",
                "effect": "write",
                "configurable": True,
            },
        )

    def test_any_token_reads_it_and_no_active_session_is_needed(self, catalog_app, agent_headers):
        # No session_manager mounted on the app: an agent token still reads.
        response = catalog_app.client.get(TOOLS_BASE, headers=agent_headers)
        assert (response.status_code, list(response.json())) == (
            200,
            ["default_mode", "modes", "effects", "groups", "tools"],
        )

    def test_without_a_token_it_is_401(self, catalog_app):
        response = TestClient(app).get(TOOLS_BASE)
        assert (response.status_code, response.json()) == (
            401,
            {"detail": "Missing or invalid API token"},
        )


# ── tools_count ──────────────────────────────────────────────────────────────


class TestToolsCount:
    def test_only_ask_and_allow_grants_are_counted(self, catalog_app):
        body = catalog_app.client.get(AGENTS_BASE).json()
        assert body == {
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
                    "tools_count": 2,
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

    def test_changing_a_grant_to_deny_lowers_the_count(self, catalog_app):
        before = catalog_app.client.get(AGENTS_BASE).json()["data"][0]["tools_count"]
        put = catalog_app.client.put(
            f"{AGENTS_BASE}/demo/tools", json=[{"tool": "search_flows", "mode": "deny"}]
        )
        after = catalog_app.client.get(AGENTS_BASE).json()["data"][0]["tools_count"]
        assert (put.status_code, before, after) == (200, 2, 1)


# ── Guard: configurable names accepted by the real PUT ───────────────────────


class TestConfigurableNamesGuard:
    def test_every_configurable_name_is_accepted_by_put_tools(self, catalog_app):
        body = catalog_app.client.get(TOOLS_BASE).json()
        configurable = [tool["name"] for tool in body["tools"] if tool["configurable"]]
        response = catalog_app.client.put(
            f"{AGENTS_BASE}/demo/tools",
            json=[{"tool": name, "mode": "ask"} for name in configurable],
        )
        # Every configurable name is stored as `ask`; the role's older rows for
        # those same names (`search_flows` allow, `get_flow` ask,
        # `list_findings` deny) are updated in place.
        assert (response.status_code, response.json()) == (
            200,
            {"key": "demo", "tools": {name: "ask" for name in configurable}},
        )

    def test_a_non_configurable_name_is_never_published_as_configurable(self, catalog_app):
        body = catalog_app.client.get(TOOLS_BASE).json()
        configurable = {tool["name"] for tool in body["tools"] if tool["configurable"]}
        assert configurable & NON_CONFIGURABLE == set()
        # Lot 2 adds ``finish_review``, which the specialist loop owns as a
        # signal exactly like ``finish_task`` (tools-catalog-api.md section 3).
        assert set(NON_CONFIGURABLE) == {"finish_task", "finish_review"}

    def test_modes_are_the_three_grant_modes_of_the_storage(self):
        assert MODES == (
            {"id": "deny", "label": "Off", "description": "The role cannot use this tool."},
            {"id": "ask", "label": "Ask first", "description": "Each use waits for a person's approval."},
            {
                "id": "allow",
                "label": "Allowed",
                "description": (
                    "The role can use it without asking, inside the session scope, "
                    "unless a policy restricts it."
                ),
            },
        )
