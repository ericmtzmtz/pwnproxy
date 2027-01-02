"""Persistence contract tests for :mod:`pwnproxy.services.pwnagent.storage` (D1, D3, D4, task 2.2).

Covers: fresh-database creation (the full EXPECTED_TABLES set + WAL) alongside
hunt's own four tables in the SAME file, the additive migration over a
pre-existing ``hunt_tasks`` table missing columns, and the two partial unique
indexes on ``hunt_turns`` -- tested here directly through the ORM (bypassing
:mod:`pwnproxy.services.pwnagent.service`'s own friendlier pre-checks) so
that removing an index itself turns this test red, independent of the
service's own guard.
"""

from __future__ import annotations

import pytest
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.sql import text

from pwnproxy.services.hunt.storage import HuntStorage
from pwnproxy.services.pwnagent.storage import (
    HuntParticipantORM,
    HuntTaskORM,
    HuntTurnORM,
    PwnAgentStorage,
)

EXPECTED_TABLES = {
    "hunt_tasks",
    "hunt_messages",
    "hunt_turns",
    "hunt_participants",
    # D9 (lot 6): the session's schedules.
    "hunt_schedules",
    # Saved reports (hunt_reports): stored Run reports served as Markdown.
    "hunt_reports",
    # D11 repeat cutoff: the one reopen per line per run.
    "hunt_line_reopens",
    "pwnagent_background_jobs",
    # Self-cleanup memory: resources a run created with a POST.
    "hunt_created_resources",
    # Requests measured per run and host, with a cap.
    "hunt_host_requests",
    # What a specialist task did, one row per assistant message of an attempt.
    "pwnagent_task_steps",
    # The run supervisor's per-run state (idle/retry counters, next action).
    "pwnagent_supervisor",
}

#: Hunt's own four tables -- D1's additive pass must coexist with these in
#: the SAME file, never replace or drop them.
EXPECTED_HUNT_TABLES = {
    "hunt_runs",
    "hunt_events",
    "hunt_chain_candidates",
    "hunt_approvals",
}


def _make_engine(tmp_path):
    return create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'hunt.db').as_posix()}")


class TestCreateTable:
    @pytest.mark.asyncio
    async def test_fresh_database_creates_expected_tables_with_wal(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = PwnAgentStorage(engine)
        await storage.create_table()
        async with engine.connect() as conn:
            names = {
                row[0]
                for row in (
                    await conn.execute(text("SELECT name FROM sqlite_master WHERE type='table'"))
                ).fetchall()
            }
            journal = (await conn.execute(text("PRAGMA journal_mode"))).scalar()
        assert names == EXPECTED_TABLES
        assert journal == "wal"
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_create_table_is_idempotent(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = PwnAgentStorage(engine)
        await storage.create_table()
        await storage.create_table()  # must not raise, must not duplicate anything
        async with engine.connect() as conn:
            names = {
                row[0]
                for row in (
                    await conn.execute(text("SELECT name FROM sqlite_master WHERE type='table'"))
                ).fetchall()
            }
        assert names == EXPECTED_TABLES
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_coexists_with_hunt_tables_on_the_same_engine(self, tmp_path):
        """D1: pwnagent's tables are an additive pass over the SAME hunt.db
        -- both schemas must be able to share one engine without clobbering
        each other, in either creation order."""
        engine = _make_engine(tmp_path)
        await HuntStorage(engine).create_table()
        await PwnAgentStorage(engine).create_table()
        async with engine.connect() as conn:
            names = {
                row[0]
                for row in (
                    await conn.execute(text("SELECT name FROM sqlite_master WHERE type='table'"))
                ).fetchall()
            }
        assert names == EXPECTED_TABLES | EXPECTED_HUNT_TABLES
        await engine.dispose()


class TestAdditiveMigration:
    @pytest.mark.asyncio
    async def test_old_tasks_table_migrates_and_keeps_rows_readable(self, tmp_path):
        """A pre-existing ``hunt_tasks`` WITHOUT ``agent_state``/``summary``
        must be migrated with ``ALTER TABLE``, keeping the legacy row intact."""
        engine = _make_engine(tmp_path)
        async with engine.begin() as conn:
            await conn.execute(
                text(
                    """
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
                )
            )
            await conn.execute(
                text(
                    "INSERT INTO hunt_tasks (id, run_id, title, role, status, created_by) "
                    "VALUES ('legacy-task', 'run-1', 'legacy', 'orchestrator', 'done', 'orchestrator')"
                )
            )
        storage = PwnAgentStorage(engine)
        await storage.create_table()

        async with engine.connect() as conn:
            columns = {
                row[1]
                for row in (await conn.execute(text("PRAGMA table_info(hunt_tasks)"))).fetchall()
            }
        assert {"agent_state", "summary", "closed_at", "host", "budget"} <= columns

        factory = async_sessionmaker(engine, expire_on_commit=False)
        async with factory() as session:
            legacy = await session.get(HuntTaskORM, "legacy-task")
            assert legacy is not None
            assert legacy.status == "done"
            assert legacy.agent_state is None  # additive default (nullable)
            assert legacy.summary is None

            # And new tasks save fine on the migrated table.
            session.add(
                HuntTaskORM(
                    id="new-task",
                    run_id="run-1",
                    title="new",
                    role="orchestrator",
                    status="proposed",
                    created_by="orchestrator",
                    created_at="2026-12-29T00:00:00+00:00",
                    updated_at="2026-12-29T00:00:00+00:00",
                )
            )
            await session.commit()
            fresh = await session.get(HuntTaskORM, "new-task")
            assert fresh is not None
        await engine.dispose()


class TestTurnsPartialUniqueIndexes:
    """D4: ``UNIQUE(run_id) WHERE state='running'`` and
    ``UNIQUE(run_id) WHERE state='queued'`` at the raw DB level.

    Inserts directly through the ORM, bypassing
    :mod:`pwnproxy.services.pwnagent.service`'s own pre-checks entirely, so
    this test only passes while the indexes themselves exist.
    """

    @pytest.mark.asyncio
    async def test_second_running_turn_for_same_run_violates_the_index(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = PwnAgentStorage(engine)
        await storage.create_table()
        factory = async_sessionmaker(engine, expire_on_commit=False)

        async with factory() as session:
            async with session.begin():
                session.add(HuntTurnORM(run_id="run-1", state="running", trigger="kickoff"))
                await session.flush()

        with pytest.raises(IntegrityError):
            async with factory() as session:
                async with session.begin():
                    session.add(
                        HuntTurnORM(run_id="run-1", state="running", trigger="manual")
                    )
                    await session.flush()

        # Closed states are history: the same run_id may repeat there.
        async with factory() as session:
            async with session.begin():
                session.add(HuntTurnORM(run_id="run-1", state="done", trigger="manual"))
                await session.flush()

        # A different run_id is an entirely separate key.
        async with factory() as session:
            async with session.begin():
                session.add(HuntTurnORM(run_id="run-2", state="running", trigger="kickoff"))
                await session.flush()
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_second_queued_turn_for_same_run_violates_the_index(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = PwnAgentStorage(engine)
        await storage.create_table()
        factory = async_sessionmaker(engine, expire_on_commit=False)

        async with factory() as session:
            async with session.begin():
                session.add(HuntTurnORM(run_id="run-1", state="queued", trigger="kickoff"))
                await session.flush()

        with pytest.raises(IntegrityError):
            async with factory() as session:
                async with session.begin():
                    session.add(
                        HuntTurnORM(run_id="run-1", state="queued", trigger="human_message")
                    )
                    await session.flush()
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_one_running_and_one_queued_turn_coexist_for_the_same_run(self, tmp_path):
        """The two indexes are independent: a run may have one of EACH at once."""
        engine = _make_engine(tmp_path)
        storage = PwnAgentStorage(engine)
        await storage.create_table()
        factory = async_sessionmaker(engine, expire_on_commit=False)

        async with factory() as session:
            async with session.begin():
                session.add(HuntTurnORM(run_id="run-1", state="running", trigger="kickoff"))
                session.add(
                    HuntTurnORM(run_id="run-1", state="queued", trigger="human_message")
                )
                await session.flush()
        await engine.dispose()


class TestParticipantsUniqueName:
    @pytest.mark.asyncio
    async def test_duplicate_name_violates_the_unique_constraint(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = PwnAgentStorage(engine)
        await storage.create_table()
        factory = async_sessionmaker(engine, expire_on_commit=False)

        async with factory() as session:
            async with session.begin():
                session.add(
                    HuntParticipantORM(id="p-1", name="eric", cap="owner", joined_at="t1")
                )
                await session.flush()

        with pytest.raises(IntegrityError):
            async with factory() as session:
                async with session.begin():
                    session.add(
                        HuntParticipantORM(id="p-2", name="eric", cap="tester", joined_at="t2")
                    )
                    await session.flush()
        await engine.dispose()
