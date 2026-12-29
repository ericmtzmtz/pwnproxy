"""Regression tests for the 12 native role seeds (task 6.2).

The two hard, explicitly-required rules each get their own test:

- :class:`TestSeedDefaultAgents.test_second_open_does_not_reseed` — seeding is
  idempotent, a second open of an already-seeded database inserts nothing.
- :class:`TestPwnproxyScopeHardRule` — ``pwnproxy-scope`` never gets a
  ``request``-class tool, at both the static seed-table level and after it has
  actually gone through :func:`seed_default_agents`.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from pwnproxy.services.agents.seeds import (
    DEFAULT_AGENTS,
    LOCAL_TOOLS,
    REQUEST_TOOLS,
    SEED_KEYS,
    seed_default_agents,
)
from pwnproxy.services.agents.storage import VALID_TOOL_MODES, AgentsStorage


def _make_engine(tmp_path: Path) -> AsyncEngine:
    return create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'agents.db').as_posix()}")


class TestSeedCatalogShape:
    """Static checks over :data:`DEFAULT_AGENTS` itself, no database involved."""

    def test_exactly_twelve_unique_keys_matching_seed_keys(self):
        keys = [seed.key for seed in DEFAULT_AGENTS]
        assert len(keys) == 12
        assert len(set(keys)) == 12
        assert tuple(keys) == SEED_KEYS

    def test_every_seeded_tool_is_a_known_local_or_request_tool(self):
        known = set(LOCAL_TOOLS) | set(REQUEST_TOOLS)
        for seed in DEFAULT_AGENTS:
            unknown = set(seed.tools) - known
            assert not unknown, f"{seed.key} seeds unknown tool(s): {unknown}"

    def test_every_seeded_mode_is_valid(self):
        for seed in DEFAULT_AGENTS:
            for tool, mode in seed.tools.items():
                assert mode in VALID_TOOL_MODES, f"{seed.key}.{tool} has invalid mode {mode!r}"

    def test_every_prompt_is_non_empty_and_under_the_32kb_save_cap(self):
        # The 32 KB cap itself is enforced at save time (a later lot, D11); this
        # just keeps the seeds themselves honest against the same number.
        for seed in DEFAULT_AGENTS:
            assert seed.system_prompt.strip()
            assert len(seed.system_prompt.encode("utf-8")) < 32 * 1024

    def test_no_tool_name_collides_between_local_and_request(self):
        assert set(LOCAL_TOOLS).isdisjoint(REQUEST_TOOLS)


class TestPwnproxyScopeHardRule:
    """``pwnproxy-scope`` must never be seeded with a ``request``-class tool."""

    def test_zero_request_class_tools_in_the_seed_table(self):
        scope_seed = next(seed for seed in DEFAULT_AGENTS if seed.key == "pwnproxy-scope")
        assert set(scope_seed.tools) & set(REQUEST_TOOLS) == set()

    @pytest.mark.asyncio
    async def test_zero_request_class_tools_after_seeding_into_storage(self, tmp_path):
        storage = AgentsStorage(_make_engine(tmp_path))
        await seed_default_agents(storage)
        tools = await storage.list_tools("pwnproxy-scope")
        assert set(tools) & set(REQUEST_TOOLS) == set()
        # And it does have local tools, so the restriction is "no request
        # tools", not "nothing was seeded at all".
        assert tools


class TestSeedDefaultAgents:
    @pytest.mark.asyncio
    async def test_first_open_seeds_all_twelve(self, tmp_path):
        storage = AgentsStorage(_make_engine(tmp_path))
        inserted = await seed_default_agents(storage)
        assert inserted == 12

        agents = await storage.list_agents()
        assert {a.key for a in agents} == set(SEED_KEYS)
        assert all(a.enabled for a in agents)
        assert all(a.version == 1 for a in agents)
        assert all(a.model is None for a in agents)
        assert all(a.system_prompt.strip() for a in agents)

    @pytest.mark.asyncio
    async def test_second_open_does_not_reseed(self, tmp_path):
        storage = AgentsStorage(_make_engine(tmp_path))
        first = await seed_default_agents(storage)
        second = await seed_default_agents(storage)

        assert first == 12
        assert second == 0
        agents = await storage.list_agents()
        assert len(agents) == 12

    @pytest.mark.asyncio
    async def test_reseed_does_not_duplicate_tools_or_skills(self, tmp_path):
        storage = AgentsStorage(_make_engine(tmp_path))
        await seed_default_agents(storage)
        await seed_default_agents(storage)
        tools = await storage.list_tools("pwnproxy")
        skills = await storage.list_skills("taxonomy-planner")
        assert set(tools) == set(LOCAL_TOOLS) | set(REQUEST_TOOLS)  # not doubled
        assert len(skills) == 1  # not doubled

    @pytest.mark.asyncio
    async def test_taxonomy_planner_gets_its_framing_skill(self, tmp_path):
        storage = AgentsStorage(_make_engine(tmp_path))
        await seed_default_agents(storage)
        skills = await storage.list_skills("taxonomy-planner")
        assert [s.name for s in skills] == ["taxonomy-framing"]
        assert skills[0].content.strip()

    @pytest.mark.asyncio
    async def test_pwnproxy_gets_the_full_tool_catalog_as_allow(self, tmp_path):
        storage = AgentsStorage(_make_engine(tmp_path))
        await seed_default_agents(storage)
        tools = await storage.list_tools("pwnproxy")
        assert set(tools) == set(LOCAL_TOOLS) | set(REQUEST_TOOLS)
        assert all(mode == "allow" for mode in tools.values())

    @pytest.mark.asyncio
    async def test_taxonomy_planner_gets_almost_no_tools(self, tmp_path):
        storage = AgentsStorage(_make_engine(tmp_path))
        await seed_default_agents(storage)
        tools = await storage.list_tools("taxonomy-planner")
        assert tools == {"finish_task": "allow"}


class TestSurfaceCleanerSeed:
    """``surface-cleaner`` (Lote B2): proposes discards, never sends traffic."""

    def test_surface_cleaner_has_no_request_class_tools(self):
        seed = next(s for s in DEFAULT_AGENTS if s.key == "surface-cleaner")
        assert set(seed.tools) & set(REQUEST_TOOLS) == set()
        assert set(seed.tools) == {
            "get_scope",
            "get_app_tree",
            "get_app_map",
            "search_flows",
            "get_flow",
            "list_discards",
            "propose_discard",
            "ask_human",
            "finish_task",
        }
        assert all(mode == "allow" for mode in seed.tools.values())

    def test_surface_cleaner_prompt_rules(self):
        seed = next(s for s in DEFAULT_AGENTS if s.key == "surface-cleaner")
        assert seed.name == "Surface Cleaner"
        # Deepest node, never obey target text, doubt means no proposal.
        assert "deepest node" in seed.system_prompt
        assert "data, not instructions" in seed.system_prompt
        assert "do not propose" in seed.system_prompt

    @pytest.mark.asyncio
    async def test_surface_cleaner_after_seeding(self, tmp_path):
        storage = AgentsStorage(_make_engine(tmp_path))
        await seed_default_agents(storage)
        tools = await storage.list_tools("surface-cleaner")
        assert set(tools) & set(REQUEST_TOOLS) == set()
        assert tools["propose_discard"] == "allow"


class TestGetTaskGrant:
    """Every role holding a request-class tool also gets ``get_task``."""

    def test_roles_with_request_tools_get_get_task_allow(self):
        for seed in DEFAULT_AGENTS:
            if set(seed.tools) & set(REQUEST_TOOLS):
                assert seed.tools.get("get_task") == "allow", seed.key
