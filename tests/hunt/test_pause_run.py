"""Contract tests for the ``paused`` run state (pwnagent-autonomy D1, task 1.1).

Expected values come from ``openspec/changes/pwnagent-autonomy/design.md`` D1
and the ``hunt-session-tracking`` / ``pwnagent-autonomy`` specs: ``paused`` is
a non-terminal HuntStatus that is entered/left only by the autonomy capability,
never abandoned by inactivity, closable like any other open run; approvals
created/decided while paused keep the run paused; one active pwnagent run at a
time; pause bookkeeping is stored as codes; a person pause emits no event.
"""

from __future__ import annotations

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from pwnproxy.services.hunt.contracts import HuntRunOrigin
from pwnproxy.services.hunt.service import (
    HuntActiveRunConflict,
    HuntRunNotFound,
    HuntRunTerminal,
    HuntService,
)
from pwnproxy.services.hunt.storage import HuntRunORM, HuntStorage

ANCIENT_ISO = "2000-01-01T00:00:00+00:00"
ACTION = {"method": "POST", "host": "a.test", "route_template": "/users"}


async def _make_service(tmp_path) -> tuple[HuntService, object]:
    engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'hunt.db').as_posix()}")
    await HuntStorage(engine).create_table()
    return HuntService(engine), engine


async def _backdate_started_at(engine, run_id: str, iso: str) -> None:
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with factory() as session:
        run = await session.get(HuntRunORM, run_id)
        assert run is not None
        run.started_at = iso
        await session.commit()


class TestPauseTransition:
    @pytest.mark.asyncio
    async def test_pause_running_sets_status_and_codes(self, tmp_path):
        service, engine = await _make_service(tmp_path)
        try:
            run_id = (await service.create_run()).item["id"]
            change = await service.pause_run(
                run_id, pause_by="person", pause_reason="requested"
            )
            item = change.item
            assert (
                item["status"],
                item["pause_by"],
                item["pause_reason"],
                item["pause_since"] is not None,
                item["ended_at"],
                change.events,
            ) == ("paused", "person", "requested", True, None, ())
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_repeat_pause_is_idempotent_and_keeps_since(self, tmp_path):
        service, engine = await _make_service(tmp_path)
        try:
            run_id = (await service.create_run()).item["id"]
            first = await service.pause_run(
                run_id, pause_by="person", pause_reason="requested"
            )
            second = await service.pause_run(
                run_id, pause_by="limit", pause_reason="cost_usd"
            )
            assert (second.item, second.events) == (first.item, ())
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_pause_unknown_run_is_404_and_terminal_is_409(self, tmp_path):
        service, engine = await _make_service(tmp_path)
        try:
            with pytest.raises(HuntRunNotFound):
                await service.pause_run("no-such", pause_by="person", pause_reason="requested")
            run_id = (await service.create_run()).item["id"]
            await service.close_run(run_id, status="completed")
            with pytest.raises(HuntRunTerminal):
                await service.pause_run(run_id, pause_by="person", pause_reason="requested")
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_pause_awaiting_approval_run(self, tmp_path):
        service, engine = await _make_service(tmp_path)
        try:
            run_id = (await service.create_run()).item["id"]
            await service.create_approval(run_id, action=ACTION)
            change = await service.pause_run(
                run_id, pause_by="person", pause_reason="requested"
            )
            assert change.item["status"] == "paused"
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_resume_running_without_pending_approval_clears_codes(self, tmp_path):
        service, engine = await _make_service(tmp_path)
        try:
            run_id = (await service.create_run()).item["id"]
            await service.pause_run(run_id, pause_by="person", pause_reason="requested")
            change = await service.resume_run(run_id)
            assert (
                change.item["status"],
                change.item["pause_by"],
                change.item["pause_reason"],
                change.item["pause_since"],
                change.events,
            ) == ("running", None, None, None, ())
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_resume_with_pending_approval_returns_to_awaiting_approval(self, tmp_path):
        """Spec: a paused run that still has a pending approval resumes to
        ``awaiting_approval``."""
        service, engine = await _make_service(tmp_path)
        try:
            run_id = (await service.create_run()).item["id"]
            await service.create_approval(run_id, action=ACTION)
            await service.pause_run(run_id, pause_by="person", pause_reason="requested")
            change = await service.resume_run(run_id)
            assert change.item["status"] == "awaiting_approval"
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_resume_already_active_is_idempotent(self, tmp_path):
        service, engine = await _make_service(tmp_path)
        try:
            run_id = (await service.create_run()).item["id"]
            before = (await service.get_run(run_id)).item
            change = await service.resume_run(run_id)
            assert (change.item, change.events) == (before, ())
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_resume_terminal_is_409_and_unknown_is_404(self, tmp_path):
        service, engine = await _make_service(tmp_path)
        try:
            with pytest.raises(HuntRunNotFound):
                await service.resume_run("no-such")
            run_id = (await service.create_run()).item["id"]
            await service.close_run(run_id, status="failed")
            with pytest.raises(HuntRunTerminal):
                await service.resume_run(run_id)
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_close_from_paused_is_allowed_and_cancels_pending_approval(self, tmp_path):
        service, engine = await _make_service(tmp_path)
        try:
            run_id = (await service.create_run()).item["id"]
            await service.create_approval(run_id, action=ACTION)
            await service.pause_run(run_id, pause_by="person", pause_reason="requested")
            closed = await service.close_run(run_id, status="completed")
            approvals = (await service.list_approvals(run_id)).item["approvals"]
            assert (closed.item["status"], [a["status"] for a in approvals]) == (
                "completed",
                ["cancelled"],
            )
        finally:
            await engine.dispose()


class TestApprovalsWhilePaused:
    @pytest.mark.asyncio
    async def test_creating_an_approval_does_not_leave_paused(self, tmp_path):
        service, engine = await _make_service(tmp_path)
        try:
            run_id = (await service.create_run()).item["id"]
            await service.pause_run(run_id, pause_by="person", pause_reason="requested")
            await service.create_approval(run_id, action=ACTION)
            assert (await service.get_run(run_id)).item["status"] == "paused"
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_deciding_an_approval_in_pause_is_saved_and_stays_paused(self, tmp_path):
        service, engine = await _make_service(tmp_path)
        try:
            run_id = (await service.create_run()).item["id"]
            await service.create_approval(run_id, action=ACTION)
            await service.pause_run(run_id, pause_by="person", pause_reason="requested")
            approval_id = (await service.list_approvals(run_id)).item["approvals"][0]["id"]
            await service.decide_approval(
                approval_id, decision="approved", decided_by="full"
            )
            approvals = (await service.list_approvals(run_id)).item["approvals"]
            assert ([a["status"] for a in approvals], (await service.get_run(run_id)).item["status"]) == (
                ["approved"],
                "paused",
            )
        finally:
            await engine.dispose()


class TestSweepAndUniqueness:
    @pytest.mark.asyncio
    async def test_paused_run_is_never_abandoned_by_inactivity(self, tmp_path):
        """Spec: ``paused`` is not terminal and is not swept by inactivity."""
        service, engine = await _make_service(tmp_path)
        try:
            run_id = (await service.create_run()).item["id"]
            await service.pause_run(run_id, pause_by="person", pause_reason="requested")
            await _backdate_started_at(engine, run_id, ANCIENT_ISO)
            listing = await service.list_runs()
            assert (
                [run["status"] for run in listing.item["runs"]],
                listing.events,
            ) == (["paused"], ())
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_second_active_pwnagent_run_is_409_and_names_the_first(self, tmp_path):
        service, engine = await _make_service(tmp_path)
        try:
            first = await service.create_run(origin=HuntRunOrigin.PWNAGENT)
            with pytest.raises(HuntActiveRunConflict) as exc_info:
                await service.create_run(origin=HuntRunOrigin.PWNAGENT)
            assert exc_info.value.run_id == first.item["id"]
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_paused_run_does_not_block_a_new_pwnagent_run(self, tmp_path):
        service, engine = await _make_service(tmp_path)
        try:
            first = await service.create_run(origin=HuntRunOrigin.PWNAGENT)
            await service.pause_run(
                first.item["id"], pause_by="person", pause_reason="requested"
            )
            second = await service.create_run(origin=HuntRunOrigin.PWNAGENT)
            assert (first.item["id"] != second.item["id"], second.item["status"]) == (
                True,
                "running",
            )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_resuming_while_another_pwnagent_run_is_active_is_409(self, tmp_path):
        service, engine = await _make_service(tmp_path)
        try:
            first = await service.create_run(origin=HuntRunOrigin.PWNAGENT)
            await service.pause_run(
                first.item["id"], pause_by="person", pause_reason="requested"
            )
            second = await service.create_run(origin=HuntRunOrigin.PWNAGENT)
            with pytest.raises(HuntActiveRunConflict) as exc_info:
                await service.resume_run(first.item["id"])
            assert exc_info.value.run_id == second.item["id"]
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_external_runs_are_not_constrained_by_the_single_active_rule(self, tmp_path):
        service, engine = await _make_service(tmp_path)
        try:
            active = await service.create_run(origin=HuntRunOrigin.PWNAGENT)
            first_external = await service.create_run()
            second_external = await service.create_run()
            assert (
                active.item["status"],
                first_external.item["origin"],
                second_external.item["origin"],
            ) == ("running", "external", "external")
        finally:
            await engine.dispose()


class TestPauseEvents:
    @pytest.mark.asyncio
    async def test_person_pause_emits_no_event(self, tmp_path):
        """Contract section 9: a person-requested pause does not announce."""
        service, engine = await _make_service(tmp_path)
        try:
            run_id = (await service.create_run(origin=HuntRunOrigin.PWNAGENT)).item["id"]
            change = await service.pause_run(
                run_id, pause_by="person", pause_reason="requested"
            )
            events = (await service.list_events(run_id=run_id)).item["events"]
            assert (change.events, events) == ((), [])
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_non_person_pause_emits_run_paused_and_resume_emits_run_resumed(self, tmp_path):
        service, engine = await _make_service(tmp_path)
        try:
            run_id = (await service.create_run(origin=HuntRunOrigin.PWNAGENT)).item["id"]
            paused = await service.pause_run(
                run_id, pause_by="limit", pause_reason="cost_usd"
            )
            resumed = await service.resume_run(run_id)
            events = (await service.list_events(run_id=run_id)).item["events"]
            assert (
                [(e["event_type"], e["role"], e["payload"]) for e in paused.events],
                [(e["event_type"], e["role"], e["payload"]) for e in resumed.events],
                [(e["event_type"], e["payload"]["run_id"]) for e in events],
            ) == (
                [
                    (
                        "run_paused",
                        "system",
                        {
                            "run_id": run_id,
                            "status": "paused",
                            "pause_by": "limit",
                            "pause_reason": "cost_usd",
                        },
                    )
                ],
                [
                    (
                        "run_resumed",
                        "system",
                        {"run_id": run_id, "status": "running", "pause_by": "limit"},
                    )
                ],
                [("run_paused", run_id), ("run_resumed", run_id)],
            )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_resuming_a_person_pause_emits_nothing(self, tmp_path):
        service, engine = await _make_service(tmp_path)
        try:
            run_id = (await service.create_run(origin=HuntRunOrigin.PWNAGENT)).item["id"]
            await service.pause_run(run_id, pause_by="person", pause_reason="requested")
            resumed = await service.resume_run(run_id)
            events = (await service.list_events(run_id=run_id)).item["events"]
            assert (resumed.events, events) == ((), [])
        finally:
            await engine.dispose()


class TestPausedMigration:
    @pytest.mark.asyncio
    async def test_old_hunt_runs_table_gains_pause_columns_and_index_keeping_rows(self, tmp_path):
        """An old ``hunt_runs`` (no pause columns, no unique index) migrates
        additively: rows survive, columns exist, the index is created."""
        engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'hunt.db').as_posix()}")
        try:
            async with engine.begin() as conn:
                await conn.execute(
                    text(
                        "CREATE TABLE hunt_runs (id VARCHAR(36) PRIMARY KEY, "
                        "origin VARCHAR(20) NOT NULL DEFAULT 'external', "
                        "status VARCHAR(20) NOT NULL DEFAULT 'running', "
                        "started_at VARCHAR(40) NOT NULL DEFAULT '', "
                        "ended_at VARCHAR(40), model_policy TEXT, "
                        "host_request_budget INTEGER, summary TEXT)"
                    )
                )
                await conn.execute(
                    text(
                        "INSERT INTO hunt_runs (id, origin, status, started_at) "
                        "VALUES ('old-run', 'external', 'running', '2026-01-01T00:00:00+00:00')"
                    )
                )
            storage = HuntStorage(engine)
            await storage.create_table()
            async with engine.connect() as conn:
                columns = {
                    row[0]
                    for row in (
                        await conn.execute(text("SELECT name FROM pragma_table_info('hunt_runs')"))
                    ).fetchall()
                }
                indexes = {
                    row[0]
                    for row in (
                        await conn.execute(
                            text("SELECT name FROM sqlite_master WHERE type='index'")
                        )
                    ).fetchall()
                }
                row = (
                    await conn.execute(
                        text(
                            "SELECT id, origin, status, pause_by, pause_reason, pause_since, "
                            "end_reason FROM hunt_runs"
                        )
                    )
                ).one()
            assert (
                {"pause_by", "pause_reason", "pause_since", "end_reason"} <= columns,
                "uq_hunt_runs_one_active_pwnagent" in indexes,
                tuple(row),
            ) == (True, True, ("old-run", "external", "running", None, None, None, None))
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_legacy_duplicate_active_runs_do_not_lose_rows(self, tmp_path):
        """A legacy database already holding two active pwnagent runs keeps
        both rows: the index is skipped with a warning, not by deleting rows."""
        engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'hunt.db').as_posix()}")
        try:
            async with engine.begin() as conn:
                await conn.execute(
                    text(
                        "CREATE TABLE hunt_runs (id VARCHAR(36) PRIMARY KEY, "
                        "origin VARCHAR(20) NOT NULL DEFAULT 'external', "
                        "status VARCHAR(20) NOT NULL DEFAULT 'running', "
                        "started_at VARCHAR(40) NOT NULL DEFAULT '', "
                        "ended_at VARCHAR(40), model_policy TEXT, "
                        "host_request_budget INTEGER, summary TEXT)"
                    )
                )
                await conn.execute(
                    text(
                        "INSERT INTO hunt_runs (id, origin, status, started_at) VALUES "
                        "('a', 'pwnagent', 'running', '2026-01-01T00:00:00+00:00'), "
                        "('b', 'pwnagent', 'running', '2026-01-01T00:00:00+00:00')"
                    )
                )
            await HuntStorage(engine).create_table()
            async with engine.connect() as conn:
                count = await conn.scalar(text("SELECT COUNT(*) FROM hunt_runs"))
            assert count == 2
        finally:
            await engine.dispose()
