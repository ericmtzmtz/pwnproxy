"""Persistence contract tests for :mod:`pwnproxy.services.agents.storage`.

Covers: fresh-database table creation, ``agents``/``agent_tools``/``agent_skills``
CRUD round trips, the "missing row means deny" read rule for tool modes,
version bumping with its append-only snapshot history, and that
:func:`default_agents_engine` builds its database path from ``config_dir()`` —
the same global-database pattern as ``ai_usage.db``
(:mod:`pwnproxy.ai.llm.usage`), which is what keeps it inside test isolation
(``tests/home_guard.py``) instead of ever touching the developer's real
``~/.pwnproxy``.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from sqlalchemy import inspect
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from pwnproxy.services.agents.storage import (
    AgentNotFoundError,
    AgentsStorage,
    default_agents_engine,
)

EXPECTED_TABLES = {"agents", "agent_skills", "agent_tools", "agent_versions"}


def _make_engine(tmp_path: Path) -> AsyncEngine:
    return create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'agents.db').as_posix()}")


def _table_names(sync_conn) -> set[str]:
    return set(inspect(sync_conn).get_table_names())


class TestCreateTable:
    @pytest.mark.asyncio
    async def test_fresh_database_creates_four_tables(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = AgentsStorage(engine)
        await storage.create_table()

        async with engine.connect() as conn:
            names = await conn.run_sync(_table_names)
        assert names >= EXPECTED_TABLES

    @pytest.mark.asyncio
    async def test_create_table_is_idempotent(self, tmp_path):
        storage = AgentsStorage(_make_engine(tmp_path))
        await storage.create_table()
        await storage.create_table()  # must not raise ("table already exists")


class TestAgentCrud:
    @pytest.mark.asyncio
    async def test_create_then_get_round_trips_every_field(self, tmp_path):
        storage = AgentsStorage(_make_engine(tmp_path))
        await storage.create_agent(
            "demo",
            name="Demo",
            description="desc",
            system_prompt="prompt",
            model="anthropic/claude-3-5-haiku-latest",
            enabled=False,
            version=3,
        )
        record = await storage.get_agent("demo")
        assert record is not None
        assert record.key == "demo"
        assert record.name == "Demo"
        assert record.description == "desc"
        assert record.system_prompt == "prompt"
        assert record.model == "anthropic/claude-3-5-haiku-latest"
        assert record.enabled is False
        assert record.version == 3

    @pytest.mark.asyncio
    async def test_get_missing_agent_returns_none(self, tmp_path):
        storage = AgentsStorage(_make_engine(tmp_path))
        assert await storage.get_agent("nope") is None

    @pytest.mark.asyncio
    async def test_fields_default_to_null_model_and_version_one(self, tmp_path):
        storage = AgentsStorage(_make_engine(tmp_path))
        await storage.create_agent("demo", name="Demo")
        record = await storage.get_agent("demo")
        assert record is not None
        assert record.model is None
        assert record.enabled is True
        assert record.version == 1

    @pytest.mark.asyncio
    async def test_list_agents_orders_by_key_and_filters_enabled(self, tmp_path):
        storage = AgentsStorage(_make_engine(tmp_path))
        await storage.create_agent("zeta", name="Zeta", enabled=True)
        await storage.create_agent("alpha", name="Alpha", enabled=False)

        every_agent = await storage.list_agents()
        assert [a.key for a in every_agent] == ["alpha", "zeta"]

        enabled_only = await storage.list_agents(enabled_only=True)
        assert [a.key for a in enabled_only] == ["zeta"]


class TestToolModes:
    @pytest.mark.asyncio
    async def test_missing_row_defaults_to_deny(self, tmp_path):
        storage = AgentsStorage(_make_engine(tmp_path))
        assert await storage.get_tool_mode("demo", "trigger_scan") == "deny"

    @pytest.mark.asyncio
    async def test_set_then_get_round_trips(self, tmp_path):
        storage = AgentsStorage(_make_engine(tmp_path))
        await storage.set_tool("demo", "get_scope", "allow")
        assert await storage.get_tool_mode("demo", "get_scope") == "allow"

    @pytest.mark.asyncio
    async def test_set_tool_twice_replaces_instead_of_duplicating(self, tmp_path):
        storage = AgentsStorage(_make_engine(tmp_path))
        await storage.set_tool("demo", "get_scope", "allow")
        await storage.set_tool("demo", "get_scope", "ask")
        assert await storage.get_tool_mode("demo", "get_scope") == "ask"
        assert await storage.list_tools("demo") == {"get_scope": "ask"}

    @pytest.mark.asyncio
    async def test_invalid_mode_raises_value_error(self, tmp_path):
        storage = AgentsStorage(_make_engine(tmp_path))
        with pytest.raises(ValueError):
            await storage.set_tool("demo", "get_scope", "maybe")  # type: ignore[arg-type]
        # The rejected write must not have landed.
        assert await storage.get_tool_mode("demo", "get_scope") == "deny"

    @pytest.mark.asyncio
    async def test_list_tools_only_returns_rows_for_that_agent(self, tmp_path):
        storage = AgentsStorage(_make_engine(tmp_path))
        await storage.set_tool("demo-a", "get_scope", "allow")
        await storage.set_tool("demo-b", "trigger_scan", "ask")
        assert await storage.list_tools("demo-a") == {"get_scope": "allow"}
        assert await storage.list_tools("demo-b") == {"trigger_scan": "ask"}


class TestSkills:
    @pytest.mark.asyncio
    async def test_add_then_list_in_position_order(self, tmp_path):
        storage = AgentsStorage(_make_engine(tmp_path))
        await storage.add_skill("demo", "second", "b", position=1)
        await storage.add_skill("demo", "first", "a", position=0)
        skills = await storage.list_skills("demo")
        assert [s.name for s in skills] == ["first", "second"]
        assert [s.content for s in skills] == ["a", "b"]

    @pytest.mark.asyncio
    async def test_enabled_only_filters_out_disabled_skills(self, tmp_path):
        storage = AgentsStorage(_make_engine(tmp_path))
        await storage.add_skill("demo", "on", "x", enabled=True, position=0)
        await storage.add_skill("demo", "off", "y", enabled=False, position=1)
        enabled = await storage.list_skills("demo", enabled_only=True)
        assert [s.name for s in enabled] == ["on"]
        every_skill = await storage.list_skills("demo")
        assert [s.name for s in every_skill] == ["on", "off"]


class TestBumpVersion:
    @pytest.mark.asyncio
    async def test_bump_increments_version_and_records_snapshot(self, tmp_path):
        storage = AgentsStorage(_make_engine(tmp_path))
        await storage.create_agent("demo", name="Demo", system_prompt="v1 prompt")
        await storage.set_tool("demo", "get_scope", "allow")
        await storage.add_skill("demo", "s1", "content", position=0)

        new_version = await storage.bump_version("demo", created_by="eric")

        assert new_version == 2
        record = await storage.get_agent("demo")
        assert record is not None
        assert record.version == 2

        versions = await storage.list_versions("demo")
        assert [v.version for v in versions] == [2]
        assert versions[0].created_by == "eric"

        snapshot = json.loads(versions[0].snapshot)
        assert snapshot["key"] == "demo"
        assert snapshot["version"] == 2
        assert snapshot["system_prompt"] == "v1 prompt"
        assert snapshot["tools"] == {"get_scope": "allow"}
        assert snapshot["skills"] == [{"name": "s1", "content": "content", "enabled": True, "position": 0}]

    @pytest.mark.asyncio
    async def test_bump_missing_agent_raises_agent_not_found(self, tmp_path):
        storage = AgentsStorage(_make_engine(tmp_path))
        with pytest.raises(AgentNotFoundError):
            await storage.bump_version("nope")

    @pytest.mark.asyncio
    async def test_bump_twice_keeps_both_snapshots_append_only(self, tmp_path):
        storage = AgentsStorage(_make_engine(tmp_path))
        await storage.create_agent("demo", name="Demo")
        await storage.bump_version("demo")
        await storage.bump_version("demo")
        versions = await storage.list_versions("demo")
        assert [v.version for v in versions] == [2, 3]
        record = await storage.get_agent("demo")
        assert record is not None
        assert record.version == 3


class TestDefaultAgentsEngine:
    def test_db_path_is_under_config_dir(self, tmp_path, monkeypatch):
        monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(tmp_path))
        engine = default_agents_engine()
        # Compare through the URL object's own `.database`, not a string
        # match on `str(engine.url)`: SQLAlchemy percent-encodes the path
        # there (a Windows drive letter's `:` becomes `%3A`).
        database = engine.url.database
        assert database is not None
        assert Path(database) == (tmp_path / "agents.db").absolute()
