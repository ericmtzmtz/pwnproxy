"""Lot 2b additive migration of ``hunt_tasks`` (tasks.md 2b.1/2b.3/2b.6/2b.7).

The collaboration columns added by this lot are additive (``ALTER TABLE ADD
COLUMN``): an old database with rows must open, keep every row, read the new
fields as the contract's "not recorded" values and still accept new rows.
"""

from __future__ import annotations

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from pwnproxy.services.pwnagent.storage import HuntTaskORM, PwnAgentStorage

L2B_COLUMNS = {
    "depth",
    "proposal",
    "waiting_kind",
    "discard_reason",
    "proposal_decision",
}

OLD_TABLE_DDL = """
CREATE TABLE hunt_tasks (
    id VARCHAR(36) NOT NULL,
    run_id VARCHAR(36) NOT NULL DEFAULT '',
    title VARCHAR(300) NOT NULL DEFAULT '',
    role VARCHAR(64) NOT NULL DEFAULT '',
    status VARCHAR(20) NOT NULL DEFAULT 'proposed',
    priority INTEGER NOT NULL DEFAULT 50,
    created_by VARCHAR(64) NOT NULL DEFAULT '',
    created_at VARCHAR(40) NOT NULL DEFAULT '',
    updated_at VARCHAR(40) NOT NULL DEFAULT '',
    PRIMARY KEY (id)
)
"""


def _make_engine(tmp_path):
    return create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'hunt.db').as_posix()}")


class TestL2bAdditiveMigration:
    @pytest.mark.asyncio
    async def test_old_table_gains_every_l2b_column_and_keeps_legacy_rows(self, tmp_path):
        engine = _make_engine(tmp_path)
        try:
            async with engine.begin() as conn:
                await conn.execute(text(OLD_TABLE_DDL))
                await conn.execute(
                    text(
                        "INSERT INTO hunt_tasks (id, run_id, title, role, status, created_by) "
                        "VALUES ('legacy-task', 'run-1', 'legacy', 'api-audit', 'done', 'orchestrator')"
                    )
                )
            storage = PwnAgentStorage(engine)
            await storage.create_table()

            async with engine.connect() as conn:
                columns = {
                    row[1]
                    for row in (
                        await conn.execute(text("PRAGMA table_info(hunt_tasks)"))
                    ).fetchall()
                }
            assert columns >= L2B_COLUMNS

            factory = async_sessionmaker(engine, expire_on_commit=False)
            async with factory() as session:
                legacy = await session.get(HuntTaskORM, "legacy-task")
                assert legacy is not None
                # Legacy row reads the contract's "not recorded" values.
                assert (
                    legacy.depth,
                    legacy.proposal,
                    legacy.waiting_kind,
                    legacy.discard_reason,
                    legacy.proposal_decision,
                ) == (0, None, None, None, None)
                assert legacy.status == "done"

                session.add(
                    HuntTaskORM(
                        id="new-lead",
                        run_id="run-1",
                        title="lead",
                        role="web-vulns",
                        status="proposed",
                        created_by="agent:proposal",
                        created_at="2026-12-31T00:00:00+00:00",
                        updated_at="2026-12-31T00:00:00+00:00",
                        parent_id="legacy-task",
                        depth=1,
                        proposal=(
                            '{"by_role": "api-audit", "reason": "leaked email", '
                            '"evidence": [{"type": "flow", "id": "7"}]}'
                        ),
                        waiting_kind="account",
                        discard_reason="not now",
                        proposal_decision='{"dispatched": true, "discarded": false}',
                    )
                )
                await session.commit()

            async with factory() as session:
                fresh = await session.get(HuntTaskORM, "new-lead")
                assert fresh is not None
                assert (
                    fresh.depth,
                    fresh.parent_id,
                    fresh.proposal,
                    fresh.waiting_kind,
                    fresh.discard_reason,
                    fresh.proposal_decision,
                ) == (
                    1,
                    "legacy-task",
                    '{"by_role": "api-audit", "reason": "leaked email", '
                    '"evidence": [{"type": "flow", "id": "7"}]}',
                    "account",
                    "not now",
                    '{"dispatched": true, "discarded": false}',
                )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_migration_is_idempotent(self, tmp_path):
        engine = _make_engine(tmp_path)
        try:
            async with engine.begin() as conn:
                await conn.execute(text(OLD_TABLE_DDL))
            storage = PwnAgentStorage(engine)
            await storage.create_table()
            await storage.create_table()  # second pass must not fail
            async with engine.connect() as conn:
                columns = {
                    row[1]
                    for row in (
                        await conn.execute(text("PRAGMA table_info(hunt_tasks)"))
                    ).fetchall()
                }
            assert columns >= L2B_COLUMNS
        finally:
            await engine.dispose()
