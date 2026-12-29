"""UsageLedger's ``agent`` column + additive migration (pwnagent lote A1, task 1.4).

Covers: a pre-existing ``ai_usage`` table (today's schema, without the new
``agent`` column) survives being reopened through ``UsageLedger`` — the
column is added via ``ALTER TABLE`` and the legacy row already in the table
keeps reading back (with ``agent IS NULL``, since it predates the column) —
and both ``record_ok`` and ``record_error`` persist an explicit ``agent``
value on the new column once migrated. Uses a real on-disk SQLite file (not
``:memory:``) since the old schema must actually persist across the
"legacy writer" connection and the ``UsageLedger`` that reopens it.
"""

from __future__ import annotations

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.ai.llm.models import LLMResponse
from pwnproxy.ai.llm.usage import UsageLedger

# Today's ai_usage schema, by hand, deliberately WITHOUT the `agent` column —
# this is what every database created before this change looks like on disk.
_OLD_SCHEMA = """
CREATE TABLE ai_usage (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts VARCHAR(40),
    provider VARCHAR(30) NOT NULL,
    model VARCHAR(100),
    status VARCHAR(10) NOT NULL,
    input_tokens INTEGER,
    output_tokens INTEGER,
    latency_ms INTEGER,
    error TEXT,
    request_summary TEXT,
    workflow VARCHAR(30),
    operation VARCHAR(30),
    fallback_from VARCHAR(30),
    fallback_to VARCHAR(30),
    circuit_state VARCHAR(15),
    schema_retry INTEGER,
    success BOOLEAN
)
"""


async def _seed_legacy_table(engine) -> None:
    """Write the old schema plus one legacy row, as a previous release would have."""
    async with engine.begin() as conn:
        await conn.execute(text(_OLD_SCHEMA))
        await conn.execute(
            text(
                "INSERT INTO ai_usage (ts, provider, model, status, input_tokens, "
                "output_tokens, latency_ms, success) VALUES "
                "('2026-01-01T00:00:00+00:00', 'openai', 'gpt-4', 'ok', 10, 20, 150, 1)"
            )
        )


class TestAgentColumnMigration:
    @pytest.mark.asyncio
    async def test_legacy_table_gains_the_agent_column(self, tmp_path):
        engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'legacy.db'}")
        await _seed_legacy_table(engine)

        ledger = UsageLedger(engine)
        await ledger._ensure_table()

        async with engine.connect() as conn:
            columns = {row[1] for row in (await conn.execute(text("PRAGMA table_info(ai_usage)"))).fetchall()}
        assert "agent" in columns
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_legacy_row_still_reads_back_with_agent_none(self, tmp_path):
        engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'legacy.db'}")
        await _seed_legacy_table(engine)

        ledger = UsageLedger(engine)
        await ledger._ensure_table()

        async with engine.connect() as conn:
            row = (await conn.execute(text("SELECT provider, agent FROM ai_usage WHERE id = 1"))).one()
        assert row[0] == "openai"
        assert row[1] is None
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_record_ok_persists_an_explicit_agent_after_migration(self, tmp_path):
        engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'legacy.db'}")
        await _seed_legacy_table(engine)

        ledger = UsageLedger(engine)
        resp = LLMResponse(
            text="ok", provider="anthropic", model="claude", input_tokens=5, output_tokens=7, latency_ms=50
        )
        await ledger.record_ok(resp, agent="orchestrator")

        async with engine.connect() as conn:
            row = (await conn.execute(text("SELECT agent FROM ai_usage WHERE provider = 'anthropic'"))).one()
        assert row[0] == "orchestrator"
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_record_error_persists_an_explicit_agent_after_migration(self, tmp_path):
        engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'legacy.db'}")
        await _seed_legacy_table(engine)

        ledger = UsageLedger(engine)
        await ledger.record_error("openai", "error", "boom", agent="pwnproxy")

        async with engine.connect() as conn:
            row = (await conn.execute(text("SELECT agent FROM ai_usage WHERE status = 'error'"))).one()
        assert row[0] == "pwnproxy"
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_no_agent_keeps_the_column_null_like_workflow_and_operation(self, tmp_path):
        # Mirrors the existing `workflow`/`operation` convention: omitting the
        # kwarg must store NULL, never an empty string, so a later query can
        # tell "not recorded" apart from an agent key that is legitimately "".
        engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'fresh.db'}")
        ledger = UsageLedger(engine)
        await ledger.record_ok(LLMResponse(text="ok", provider="openai", model="gpt-4"))

        async with engine.connect() as conn:
            row = (await conn.execute(text("SELECT agent FROM ai_usage WHERE provider = 'openai'"))).one()
        assert row[0] is None
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_fresh_table_already_has_the_agent_column_with_nothing_to_migrate(self, tmp_path):
        # A brand-new database (created straight from today's ORM via
        # create_all) already has `agent`; _additive_migration() still runs
        # but finds nothing missing — the "nothing to migrate" branch.
        engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'fresh.db'}")
        ledger = UsageLedger(engine)
        await ledger.record_ok(LLMResponse(text="ok", provider="openai", model="gpt-4"), agent="scanner")

        async with engine.connect() as conn:
            row = (await conn.execute(text("SELECT agent FROM ai_usage WHERE provider = 'openai'"))).one()
        assert row[0] == "scanner"
        await engine.dispose()
