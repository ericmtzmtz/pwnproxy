"""Lot 2 additive migration of ``hunt_tasks`` (tasks.md 2.1, design D4).

The verification columns added by this lot are additive (``ALTER TABLE ADD
COLUMN``): an old database with rows must open, keep every row, read the new
fields as the contract's "not recorded" values and still accept new rows.
"""

from __future__ import annotations

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from pwnproxy.services.pwnagent.storage import HuntTaskORM, PwnAgentStorage


def _make_engine(tmp_path):
    return create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'hunt.db').as_posix()}")

L2_COLUMNS = {
    "acceptance",
    "criteria_result",
    "kind",
    "candidate_id",
    "review_requested",
    "result",
    "verdict",
    "verdict_reasons",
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


class TestL2AdditiveMigration:
    @pytest.mark.asyncio
    async def test_old_table_gains_every_l2_column_and_keeps_legacy_rows(self, tmp_path):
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
            assert columns >= L2_COLUMNS

            factory = async_sessionmaker(engine, expire_on_commit=False)
            async with factory() as session:
                legacy = await session.get(HuntTaskORM, "legacy-task")
                assert legacy is not None
                # Legacy row reads the contract's "not recorded" values. The
                # service maps these to null (kind stays "work").
                assert (
                    legacy.acceptance,
                    legacy.criteria_result,
                    legacy.candidate_id,
                    legacy.result,
                    legacy.verdict,
                    legacy.verdict_reasons,
                ) == (None, None, None, None, None, None)
                assert (legacy.kind, legacy.review_requested) == ("work", False)
                assert legacy.status == "done"

                # A new row with every L2 field saves on the migrated table.
                session.add(
                    HuntTaskORM(
                        id="new-task",
                        run_id="run-1",
                        title="new",
                        role="api-audit",
                        status="done",
                        created_by="orchestrator",
                        created_at="2026-12-31T00:00:00+00:00",
                        updated_at="2026-12-31T00:00:00+00:00",
                        acceptance='[{"id": "c1", "text": "the answer is recorded"}]',
                        criteria_result='[{"id": "c1", "met": "yes", "evidence": "flow 1"}]',
                        kind="work",
                        candidate_id="3",
                        review_requested=True,
                        result="candidate",
                        verdict=None,
                        verdict_reasons=None,
                    )
                )
                await session.commit()

            async with factory() as session:
                fresh = await session.get(HuntTaskORM, "new-task")
                assert fresh is not None
                assert (
                    fresh.acceptance,
                    fresh.criteria_result,
                    fresh.candidate_id,
                    fresh.result,
                    fresh.review_requested,
                    fresh.kind,
                ) == (
                    '[{"id": "c1", "text": "the answer is recorded"}]',
                    '[{"id": "c1", "met": "yes", "evidence": "flow 1"}]',
                    "3",
                    "candidate",
                    True,
                    "work",
                )
                review = HuntTaskORM(
                    id="review-task",
                    run_id="run-1",
                    title="Review: new",
                    role="reviewer",
                    status="done",
                    created_by="agent:verification",
                    created_at="2026-12-31T00:00:00+00:00",
                    updated_at="2026-12-31T00:00:00+00:00",
                    kind="review",
                    parent_id="new-task",
                    verdict="upheld",
                    verdict_reasons="the flow shows the read",
                )
                session.add(review)
                await session.commit()
            async with factory() as session:
                stored = await session.get(HuntTaskORM, "review-task")
                assert stored is not None
                assert (
                    stored.kind,
                    stored.parent_id,
                    stored.verdict,
                    stored.verdict_reasons,
                ) == ("review", "new-task", "upheld", "the flow shows the read")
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
            assert columns >= L2_COLUMNS
        finally:
            await engine.dispose()
