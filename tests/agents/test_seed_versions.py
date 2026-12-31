"""Lote 2 seed versioning (design D15, tasks.md 2.4/2.5).

- ``agents_meta.seed_version`` records which seed pack a database already
  received, and :func:`seed_new_agents` adds ONLY the newer keys to an
  existing catalog without touching a single existing row.
- The ``reviewer`` role of version 2 only holds ``local`` tools and closes
  with ``finish_review``.

The startup wiring deliberately does NOT seed (Eric's decision); a test in
``tests/api/test_pwnagent_wiring.py`` guards the empty catalog.
"""

from __future__ import annotations

import pytest
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.services.agents.seeds import (
    LOCAL_TOOLS,
    NEW_SEEDS_BY_VERSION,
    REQUEST_TOOLS,
    REVIEWER_SEED,
    SEED_VERSION,
    seed_default_agents,
    seed_new_agents,
)
from pwnproxy.services.agents.storage import AgentsStorage

REVIEWER_LOCAL_TOOLS = {
    "get_scope",
    "get_app_map",
    "get_app_tree",
    "search_flows",
    "get_flow",
    "list_findings",
    "get_scan_results",
    "get_task",
    "list_discards",
    "finish_review",
}


def _storage(tmp_path, name: str = "agents.db") -> tuple[AgentsStorage, object]:
    engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / name).as_posix()}")
    return AgentsStorage(engine), engine


class TestReviewerSeedTable:
    def test_reviewer_key_and_version_registration(self):
        assert SEED_VERSION == 2
        assert NEW_SEEDS_BY_VERSION == {2: (REVIEWER_SEED,)}
        assert REVIEWER_SEED.key == "reviewer"

    def test_reviewer_only_gets_local_tools_and_finish_review(self):
        tools = REVIEWER_SEED.tools
        assert set(tools) == REVIEWER_LOCAL_TOOLS
        assert set(tools.values()) == {"allow"}
        assert not (set(tools) & set(REQUEST_TOOLS))
        assert set(tools) <= set(LOCAL_TOOLS)
        assert "finish_review" in tools


class TestSeedNewAgents:
    @pytest.mark.asyncio
    async def test_existing_catalog_receives_only_the_new_key_untouched_rows(self, tmp_path):
        storage, engine = _storage(tmp_path)
        try:
            await seed_default_agents(storage)
            before = {item.key: item for item in await storage.list_agents()}
            # A hand-edited existing role: must stay exactly as edited.
            await storage.update_agent("api-audit", name="My audit", description="edited")
            edited = await storage.get_agent("api-audit")

            inserted = await seed_new_agents(storage)

            assert inserted == 1
            assert await storage.get_meta("seed_version") == "2"
            after = {item.key: item for item in await storage.list_agents()}
            assert set(after) == set(before) | {"reviewer"}
            # Every pre-existing row (including the hand-edited one) is intact.
            assert after["api-audit"] == edited
            for key, record in before.items():
                if key != "api-audit":
                    assert after[key] == record
            reviewer = after["reviewer"]
            assert (reviewer.enabled, reviewer.model, reviewer.version) == (True, None, 1)
            assert await storage.list_tools("reviewer") == REVIEWER_SEED.tools
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_second_call_is_a_no_op(self, tmp_path):
        storage, engine = _storage(tmp_path)
        try:
            await seed_default_agents(storage)
            assert await seed_new_agents(storage) == 1
            assert await seed_new_agents(storage) == 0
            assert len(await storage.list_agents()) == 13
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_unseeded_catalog_gets_the_new_key_but_not_the_twelve(self, tmp_path):
        """Version 1 belongs to seed_default_agents; seed_new_agents only adds v2."""
        storage, engine = _storage(tmp_path)
        try:
            assert await seed_new_agents(storage) == 1
            keys = [item.key for item in await storage.list_agents()]
            assert keys == ["reviewer"]
            assert await storage.get_meta("seed_version") == "2"
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_existing_reviewer_key_is_never_touched(self, tmp_path):
        storage, engine = _storage(tmp_path)
        try:
            await seed_default_agents(storage)
            await storage.create_agent(
                "reviewer",
                name="My reviewer",
                description="hand made",
                system_prompt="mine",
                enabled=False,
            )
            inserted = await seed_new_agents(storage)
            assert inserted == 0
            record = await storage.get_agent("reviewer")
            assert (record.name, record.description, record.system_prompt, record.enabled) == (
                "My reviewer",
                "hand made",
                "mine",
                False,
            )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_new_tools_are_deny_for_existing_roles(self, tmp_path):
        """A role seeded at v1 never got a grant for finish_review: missing row = deny."""
        storage, engine = _storage(tmp_path)
        try:
            await seed_default_agents(storage)
            await seed_new_agents(storage)
            # Existing rows were not modified: a v1 role without a stored
            # grant for the new tool reads as deny (missing row = deny).
            for role in ("api-audit", "web-vulns", "pwnproxy-scope", "triage-finder"):
                assert await storage.get_tool_mode(role, "finish_review") == "deny"
            assert await storage.get_tool_mode("reviewer", "finish_review") == "allow"
            assert set(await storage.list_tools("reviewer")) == REVIEWER_LOCAL_TOOLS
        finally:
            await engine.dispose()


class TestSeedVersionMeta:
    @pytest.mark.asyncio
    async def test_seed_default_agents_records_version_one(self, tmp_path):
        storage, engine = _storage(tmp_path)
        try:
            assert await storage.get_meta("seed_version") is None
            await seed_default_agents(storage)
            assert await storage.get_meta("seed_version") == "1"
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_meta_get_set_round_trip_and_overwrite(self, tmp_path):
        storage, engine = _storage(tmp_path)
        try:
            await storage.create_table()
            assert await storage.get_meta("missing") is None
            await storage.set_meta("seed_version", "1")
            await storage.set_meta("seed_version", "2")
            assert await storage.get_meta("seed_version") == "2"
        finally:
            await engine.dispose()
