"""Persistence contract tests for :mod:`pwnproxy.services.hunt.storage` (D1, D2, task 1.2/1.4).

Covers: fresh-database creation (four tables + WAL), the additive migration
over a pre-existing ``hunt_runs`` table missing columns, and the partial
unique index on ``hunt_approvals`` — tested here directly through the ORM
(bypassing :mod:`pwnproxy.services.hunt.service`'s own friendly pre-check) so
that removing the index itself turns this test red, independent of the
service's own guard (task 5.4 mutation list).
"""

from __future__ import annotations

import pytest
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.sql import text

from pwnproxy.services.hunt.storage import HuntApprovalORM, HuntRunORM, HuntStorage

EXPECTED_TABLES = {
    "hunt_runs",
    "hunt_events",
    "hunt_chain_candidates",
    "hunt_approvals",
}


def _make_engine(tmp_path):
    return create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'hunt.db').as_posix()}")


class TestCreateTable:
    @pytest.mark.asyncio
    async def test_fresh_database_creates_four_tables_with_wal(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = HuntStorage(engine)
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
        storage = HuntStorage(engine)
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


class TestAdditiveMigration:
    @pytest.mark.asyncio
    async def test_old_runs_table_migrates_and_keeps_rows_readable(self, tmp_path):
        """A pre-existing ``hunt_runs`` WITHOUT ``host_request_budget``/``summary``
        must be migrated with ``ALTER TABLE``, keeping the legacy row intact."""
        engine = _make_engine(tmp_path)
        async with engine.begin() as conn:
            await conn.execute(
                text(
                    """
                    CREATE TABLE hunt_runs (
                        id VARCHAR(36) NOT NULL,
                        status VARCHAR(20) NOT NULL DEFAULT 'running',
                        started_at VARCHAR(40) NOT NULL DEFAULT '',
                        ended_at VARCHAR(40),
                        model_policy TEXT NOT NULL DEFAULT '{}',
                        PRIMARY KEY (id)
                    )
                    """
                )
            )
            await conn.execute(
                text(
                    "INSERT INTO hunt_runs (id, status, started_at) "
                    "VALUES ('legacy-run', 'completed', '2026-01-01T00:00:00+00:00')"
                )
            )
        storage = HuntStorage(engine)
        await storage.create_table()

        async with engine.connect() as conn:
            columns = {
                row[1]
                for row in (await conn.execute(text("PRAGMA table_info(hunt_runs)"))).fetchall()
            }
        assert {"host_request_budget", "summary"} <= columns

        factory = async_sessionmaker(engine, expire_on_commit=False)
        async with factory() as session:
            legacy = await session.get(HuntRunORM, "legacy-run")
            assert legacy is not None
            assert legacy.status == "completed"
            assert legacy.host_request_budget is None  # additive default (nullable)
            assert legacy.summary is None

            # And new runs save fine on the migrated table.
            session.add(
                HuntRunORM(
                    id="new-run",
                    status="running",
                    started_at="2026-12-29T00:00:00+00:00",
                    model_policy="{}",
                )
            )
            await session.commit()
            fresh = await session.get(HuntRunORM, "new-run")
            assert fresh is not None
        await engine.dispose()


class TestOriginAdditiveMigration:
    """``hunt_runs.origin`` added to a pre-existing table: default
    ``external`` for everyone, backfilled to ``pwnagent`` only for runs
    with a ``kickoff`` turn, and only at the moment the column appears."""

    async def _seed_old_table(self, engine, with_turns: bool) -> None:
        async with engine.begin() as conn:
            await conn.execute(
                text(
                    """
                    CREATE TABLE hunt_runs (
                        id VARCHAR(36) NOT NULL,
                        status VARCHAR(20) NOT NULL DEFAULT 'running',
                        started_at VARCHAR(40) NOT NULL DEFAULT '',
                        ended_at VARCHAR(40),
                        model_policy TEXT NOT NULL DEFAULT '{}',
                        PRIMARY KEY (id)
                    )
                    """
                )
            )
            await conn.execute(
                text(
                    "INSERT INTO hunt_runs (id, status, started_at) VALUES "
                    "('kickoff-run', 'running', '2026-01-01T00:00:00+00:00'), "
                    "('plain-run', 'running', '2026-01-01T00:00:00+00:00')"
                )
            )
            if with_turns:
                await conn.execute(
                    text(
                        """
                        CREATE TABLE hunt_turns (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            run_id VARCHAR(36) NOT NULL DEFAULT '',
                            trigger VARCHAR(20) NOT NULL DEFAULT ''
                        )
                        """
                    )
                )
                await conn.execute(
                    text(
                        "INSERT INTO hunt_turns (run_id, trigger) VALUES "
                        "('kickoff-run', 'kickoff'), ('plain-run', 'human_message')"
                    )
                )

    async def _origins(self, engine) -> dict[str, str]:
        async with engine.connect() as conn:
            rows = (
                await conn.execute(text("SELECT id, origin FROM hunt_runs ORDER BY id"))
            ).fetchall()
        return {row[0]: row[1] for row in rows}

    @pytest.mark.asyncio
    async def test_backfills_pwnagent_only_for_kickoff_turns(self, tmp_path):
        engine = _make_engine(tmp_path)
        await self._seed_old_table(engine, with_turns=True)
        await HuntStorage(engine).create_table()
        assert await self._origins(engine) == {
            "kickoff-run": "pwnagent",
            "plain-run": "external",
        }
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_without_hunt_turns_everything_stays_external(self, tmp_path):
        engine = _make_engine(tmp_path)
        await self._seed_old_table(engine, with_turns=False)
        await HuntStorage(engine).create_table()
        assert await self._origins(engine) == {
            "kickoff-run": "external",
            "plain-run": "external",
        }
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_second_create_table_does_not_rebackfill(self, tmp_path):
        engine = _make_engine(tmp_path)
        await self._seed_old_table(engine, with_turns=True)
        storage = HuntStorage(engine)
        await storage.create_table()
        async with engine.begin() as conn:
            await conn.execute(
                text("UPDATE hunt_runs SET origin = 'external' WHERE id = 'kickoff-run'")
            )
        await storage.create_table()
        assert await self._origins(engine) == {
            "kickoff-run": "external",
            "plain-run": "external",
        }
        await engine.dispose()


class TestEndReasonAdditiveMigration:
    """``hunt_runs.end_reason`` added to a pre-existing table that lacks it:
    the old table gains the nullable column and keeps its rows untouched."""

    @pytest.mark.asyncio
    async def test_old_runs_table_gains_end_reason_and_keeps_its_rows(self, tmp_path):
        engine = _make_engine(tmp_path)
        async with engine.begin() as conn:
            await conn.execute(
                text(
                    """
                    CREATE TABLE hunt_runs (
                        id VARCHAR(36) NOT NULL,
                        origin VARCHAR(20) NOT NULL DEFAULT 'external',
                        status VARCHAR(20) NOT NULL DEFAULT 'running',
                        started_at VARCHAR(40) NOT NULL DEFAULT '',
                        ended_at VARCHAR(40),
                        model_policy TEXT NOT NULL DEFAULT '{}',
                        host_request_budget INTEGER,
                        summary TEXT,
                        pause_by VARCHAR(20),
                        pause_reason VARCHAR(40),
                        pause_since VARCHAR(40),
                        PRIMARY KEY (id)
                    )
                    """
                )
            )
            await conn.execute(
                text(
                    "INSERT INTO hunt_runs (id, origin, status, started_at, ended_at) "
                    "VALUES ('old-ended', 'pwnagent', 'completed', "
                    "'2026-01-01T00:00:00+00:00', '2026-01-01T01:00:00+00:00')"
                )
            )
        await HuntStorage(engine).create_table()

        async with engine.connect() as conn:
            columns = {
                row[1]
                for row in (await conn.execute(text("PRAGMA table_info(hunt_runs)"))).fetchall()
            }
            row = (
                await conn.execute(
                    text("SELECT id, status, ended_at, end_reason FROM hunt_runs")
                )
            ).one()
        assert (columns >= {"end_reason"}, tuple(row)) == (
            True,
            ("old-ended", "completed", "2026-01-01T01:00:00+00:00", None),
        )
        await engine.dispose()


class TestApprovalsPartialUniqueIndex:
    """D2/R3: ``UNIQUE(run_id) WHERE status='pending'`` at the raw DB level.

    Inserts directly through the ORM, bypassing
    :meth:`pwnproxy.services.hunt.service.HuntService.create_approval`'s own
    ``SELECT``-based pre-check entirely, so this test only passes while the
    index itself exists.
    """

    @pytest.mark.asyncio
    async def test_second_pending_approval_for_same_run_violates_the_index(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = HuntStorage(engine)
        await storage.create_table()
        factory = async_sessionmaker(engine, expire_on_commit=False)

        async with factory() as session:
            async with session.begin():
                session.add(
                    HuntApprovalORM(run_id="run-1", action="{}", status="pending", requested_at="t1")
                )
                await session.flush()

        with pytest.raises(IntegrityError):
            async with factory() as session:
                async with session.begin():
                    session.add(
                        HuntApprovalORM(
                            run_id="run-1", action="{}", status="pending", requested_at="t2"
                        )
                    )
                    await session.flush()

        # Closed statuses are history: the same run_id may repeat there.
        async with factory() as session:
            async with session.begin():
                session.add(
                    HuntApprovalORM(
                        run_id="run-1", action="{}", status="cancelled", requested_at="t3"
                    )
                )
                await session.flush()

        # A different run_id is an entirely separate key.
        async with factory() as session:
            async with session.begin():
                session.add(
                    HuntApprovalORM(run_id="run-2", action="{}", status="pending", requested_at="t4")
                )
                await session.flush()
        await engine.dispose()
