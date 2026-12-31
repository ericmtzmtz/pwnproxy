"""Persistence, atomic claim and collapse for ``hunt_schedules`` (D9, 6.1-6.3).

These tests drive :class:`PwnAgentScheduleService` against a real temp
``hunt.db``: the CRUD contract, the conditional-claim race (two concurrent
claimers -> one winner) and the collapse of missed runs.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime

import pytest
import pytest_asyncio
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.services.pwnagent.schedule_calc import ScheduleSpecError
from pwnproxy.services.pwnagent.schedule_service import (
    PwnAgentScheduleNotFound,
    PwnAgentScheduleService,
)
from pwnproxy.services.pwnagent.schedules import ExecutionResult, ScheduleClock
from pwnproxy.services.pwnagent.storage import PwnAgentStorage

pytestmark = pytest.mark.asyncio


class _Clock:
    """A frozen, advanceable clock for deterministic schedule tests."""

    def __init__(self, moment: datetime) -> None:
        self.moment = moment

    def __call__(self) -> datetime:
        return self.moment

    def set(self, moment: datetime) -> None:
        self.moment = moment

    def now(self) -> datetime:
        return self.moment


@pytest_asyncio.fixture
async def schedule_env(tmp_path):
    engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'hunt.db').as_posix()}")
    await PwnAgentStorage(engine).create_table()
    clock = _Clock(datetime(2026, 1, 15, 12, 0, tzinfo=UTC))
    service = PwnAgentScheduleService(engine, clock=clock)
    yield service, clock, engine
    await engine.dispose()


class TestCreateAndList:
    async def test_create_returns_the_published_item(self, schedule_env):
        service, clock, _ = schedule_env
        change = await service.create(
            kind="interval", spec={"minutes": 60}, tz="UTC", action="turn"
        )
        item = change.item
        assert (
            item["kind"],
            item["spec"],
            item["tz"],
            item["action"],
            item["enabled"],
            item["next_run_at"],
            item["last_result"],
        ) == (
            "interval",
            {"minutes": 60},
            "UTC",
            "turn",
            True,
            "2026-01-15T13:00:00+00:00",
            None,
        )

    async def test_create_rejects_interval_under_15_minutes(self, schedule_env):
        service, _, _ = schedule_env
        with pytest.raises(ScheduleSpecError, match="at least 15 minutes"):
            await service.create(kind="interval", spec={"minutes": 5}, tz="UTC", action="turn")

    async def test_create_rejects_unknown_action(self, schedule_env):
        service, _, _ = schedule_env
        with pytest.raises(ScheduleSpecError, match="action must be one of"):
            await service.create(kind="interval", spec={"minutes": 30}, tz="UTC", action="explode")

    async def test_list_is_oldest_first(self, schedule_env):
        service, clock, _ = schedule_env
        first = (
            await service.create(kind="interval", spec={"minutes": 30}, tz="UTC", action="turn")
        ).item
        clock.set(datetime(2026, 1, 15, 12, 1, tzinfo=UTC))
        second = (
            await service.create(kind="interval", spec={"minutes": 60}, tz="UTC", action="kick")
        ).item
        listing = await service.list()
        assert [s["id"] for s in listing.item["schedules"]] == [first["id"], second["id"]]

    async def test_get_unknown_is_not_found(self, schedule_env):
        service, _, _ = schedule_env
        with pytest.raises(PwnAgentScheduleNotFound):
            await service.get("does-not-exist")


class TestPatchAndDelete:
    async def test_patch_disabling_clears_next_run(self, schedule_env):
        service, _, _ = schedule_env
        created = (
            await service.create(kind="interval", spec={"minutes": 30}, tz="UTC", action="turn")
        ).item
        patched = (await service.patch(created["id"], enabled=False)).item
        assert (patched["enabled"], patched["next_run_at"]) == (False, None)

    async def test_patch_timing_recomputes_next_run_from_now(self, schedule_env):
        service, clock, _ = schedule_env
        created = (
            await service.create(kind="interval", spec={"minutes": 30}, tz="UTC", action="turn")
        ).item
        clock.set(datetime(2026, 1, 15, 12, 10, tzinfo=UTC))
        patched = (await service.patch(created["id"], spec={"minutes": 45})).item
        assert patched["next_run_at"] == "2026-01-15T12:55:00+00:00"

    async def test_patch_unknown_is_404(self, schedule_env):
        service, _, _ = schedule_env
        with pytest.raises(PwnAgentScheduleNotFound):
            await service.patch("nope", enabled=False)

    async def test_delete_removes_then_is_404(self, schedule_env):
        service, _, _ = schedule_env
        created = (
            await service.create(kind="interval", spec={"minutes": 30}, tz="UTC", action="turn")
        ).item
        await service.delete(created["id"])
        with pytest.raises(PwnAgentScheduleNotFound):
            await service.get(created["id"])


class TestClaim:
    async def test_due_now_lists_only_due_enabled_schedules(self, schedule_env):
        service, clock, _ = schedule_env
        due = (
            await service.create(kind="interval", spec={"minutes": 30}, tz="UTC", action="turn")
        ).item
        later = (
            await service.create(kind="interval", spec={"minutes": 60}, tz="UTC", action="turn")
        ).item
        clock.set(datetime(2026, 1, 15, 12, 30, tzinfo=UTC))
        listed = await service.due_now()
        ids = [s["id"] for s in listed]
        assert due["id"] in ids
        assert later["id"] not in ids

    async def test_two_concurrent_claims_have_exactly_one_winner(self, schedule_env):
        """Two clocks racing for the same due instant: one fires."""
        service, clock, _ = schedule_env
        created = (
            await service.create(kind="interval", spec={"minutes": 30}, tz="UTC", action="turn")
        ).item
        clock.set(datetime(2026, 1, 15, 12, 30, tzinfo=UTC))
        due_at = created["next_run_at"]
        assert due_at is not None
        results = await asyncio.gather(
            service.claim_due(created["id"], due_at),
            service.claim_due(created["id"], due_at),
        )
        winners = [r for r in results if r is not None]
        assert len(winners) == 1

    async def test_claim_advances_next_run_to_the_future(self, schedule_env):
        service, clock, _ = schedule_env
        created = (
            await service.create(kind="interval", spec={"minutes": 60}, tz="UTC", action="turn")
        ).item
        clock.set(datetime(2026, 1, 15, 12, 0, tzinfo=UTC))
        assert created["next_run_at"] == "2026-01-15T13:00:00+00:00"
        # App was off: claimed at 06:00 the next day with eight misses behind.
        clock.set(datetime(2026, 1, 16, 6, 0, tzinfo=UTC))
        claimed = await service.claim_due(created["id"], created["next_run_at"])
        assert claimed is not None
        refreshed = (await service.get(created["id"])).item
        assert refreshed["next_run_at"] == "2026-01-16T07:00:00+00:00"
        assert datetime.fromisoformat(refreshed["next_run_at"]) > clock.now()

    async def test_claim_loses_when_next_run_moved(self, schedule_env):
        service, clock, _ = schedule_env
        created = (
            await service.create(kind="interval", spec={"minutes": 30}, tz="UTC", action="turn")
        ).item
        clock.set(datetime(2026, 1, 15, 13, 0, tzinfo=UTC))
        claimed = await service.claim_due(created["id"], created["next_run_at"])
        assert claimed is not None
        # A second claim with the OLD due instant must lose.
        second = await service.claim_due(created["id"], created["next_run_at"])
        assert second is None

    async def test_claim_of_disabled_schedule_is_none(self, schedule_env):
        service, clock, _ = schedule_env
        created = (
            await service.create(kind="interval", spec={"minutes": 30}, tz="UTC", action="turn")
        ).item
        await service.patch(created["id"], enabled=False)
        clock.set(datetime(2026, 1, 15, 12, 30, tzinfo=UTC))
        assert await service.claim_due(created["id"], "2026-01-15T12:30:00+00:00") is None

    async def test_record_result_updates_last_result(self, schedule_env):
        service, _, _ = schedule_env
        created = (
            await service.create(kind="interval", spec={"minutes": 30}, tz="UTC", action="turn")
        ).item
        updated = await service.record_result(created["id"], "skipped: no active run")
        assert updated is not None
        assert updated["last_result"] == "skipped: no active run"

    async def test_record_result_of_deleted_schedule_is_none(self, schedule_env):
        service, _, _ = schedule_env
        assert await service.record_result("gone", "x") is None

    async def test_claim_of_an_unparsable_row_returns_none_and_keeps_the_reason(self, schedule_env):
        """A row whose definition cannot be interpreted is never executed (lote 3/6 seam).

        ``claim_due`` returns ``None`` for it -- the clock therefore skips the
        action -- while the row is parked a year ahead with the literal reason
        kept in ``last_result`` (no retry loop, and the reason is not
        overwritten by an executor's ``not executed`` bookkeeping).
        """
        service, clock, engine = schedule_env
        created = (
            await service.create(kind="interval", spec={"minutes": 30}, tz="UTC", action="turn")
        ).item
        # Corrupt the stored time zone so resolve_timezone raises ScheduleSpecError.
        async with engine.begin() as conn:
            await conn.execute(
                text("UPDATE hunt_schedules SET tz = :tz WHERE id = :id"),
                {"tz": "Not/A_Zone", "id": created["id"]},
            )
        clock.set(datetime(2026, 1, 15, 12, 30, tzinfo=UTC))
        claimed = await service.claim_due(created["id"], created["next_run_at"])
        assert claimed is None
        refreshed = (await service.get(created["id"])).item
        assert refreshed["last_result"] == "invalid schedule definition"
        assert datetime.fromisoformat(refreshed["next_run_at"]) == datetime(
            2027, 1, 15, 12, 30, tzinfo=UTC
        )

    async def test_clock_skips_an_unparsable_row_and_runs_no_action(self, schedule_env):
        """The clock never hands an unparsable row to the executor (lote 3/6 seam)."""
        service, clock, engine = schedule_env
        created = (
            await service.create(kind="interval", spec={"minutes": 30}, tz="UTC", action="turn")
        ).item
        async with engine.begin() as conn:
            await conn.execute(
                text("UPDATE hunt_schedules SET tz = :tz WHERE id = :id"),
                {"tz": "Not/A_Zone", "id": created["id"]},
            )
        clock.set(datetime(2026, 1, 15, 12, 30, tzinfo=UTC))
        executed: list[str] = []

        async def _executor(due):
            executed.append(due.schedule_id)
            return ExecutionResult(acted=True, detail="should not run")

        task_store = _TaskStoreStub()
        clock_obj = ScheduleClock(
            service=service, executor=_executor, task_store=task_store
        )
        results = await clock_obj.tick()
        assert executed == []
        assert results == []
        refreshed = (await service.get(created["id"])).item
        assert refreshed["last_result"] == "invalid schedule definition"


class _TaskStoreStub:
    """Minimal TaskStore stand-in: the clock only calls ``track``."""

    def track(self, name, coro):
        coro.close()


class TestOldDatabaseMigration:
    async def test_schedules_table_is_additive_over_an_old_db_with_data(self, tmp_path):
        """Opening an old hunt.db (no schedules table) keeps its rows and adds the table."""
        engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'old.db').as_posix()}")
        await PwnAgentStorage(engine).create_table()
        # Drop the new table to simulate an OLD database before lot 6.
        async with engine.begin() as conn:
            await conn.execute(text("DROP TABLE hunt_schedules"))
            await conn.execute(
                text(
                    "INSERT INTO hunt_tasks (id, run_id, role, status, title, priority, "
                    "created_by, created_at, updated_at) VALUES ('t1','r1','api-audit','done','x',"
                    "50,'human','2026-01-01T00:00:00+00:00','2026-01-01T00:00:00+00:00')"
                )
            )
        await PwnAgentStorage(engine).create_table()  # additive pass
        async with engine.connect() as conn:
            tables = {
                row[0]
                for row in (
                    await conn.execute(text("SELECT name FROM sqlite_master WHERE type='table'"))
                )
            }
            rows = (await conn.execute(text("SELECT id FROM hunt_tasks"))).all()
        assert "hunt_schedules" in tables
        assert [r[0] for r in rows] == ["t1"]
        await engine.dispose()
