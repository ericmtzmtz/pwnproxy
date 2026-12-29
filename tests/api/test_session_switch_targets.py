"""What is crawled and scanned follows the active session, not the one it started in.

Three places kept the database of the session the process booted with: the
crawler event relay (``traffic.db``), ``_run_scan``'s ``scan_log`` rows and the
workers strip (``TaskStore``). After switching from session A to session B
each one now asks the ``SessionManager`` at the moment of use; the engines the
API captured at startup (``app.state``) are only a fallback when there is no
session manager at all.

The tests use two real sessions in a temporary folder: the process starts in
A, loads B, and what happens afterwards must land in B with not one new row in
A.
"""

from __future__ import annotations

import asyncio
import contextlib
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import pytest
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import sessionmaker

from pwnproxy.services.crawler.republish import relay_crawler_event
from pwnproxy.services.hunt.service import HuntRunNotFound, HuntService
from pwnproxy.services.pwnagent.service import PwnAgentService, PwnAgentTaskNotFound
from pwnproxy.services.session.manager import SessionManager
from pwnproxy.services.session.storage import TokenStorage
from pwnproxy.shared.db import FlowRecord
from pwnproxy.shared.hooks import HookBus
from pwnproxy.shared.models import Flow
from pwnproxy.transport.rest.workers import workers_status


async def _make_manager(tmp_path: Path) -> SessionManager:
    return SessionManager(
        traffic_engine=create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'traffic_root.db'}"),
        scanner_engine=create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'scanner_root.db'}"),
        token_storage=TokenStorage(db_path=str(tmp_path / "tokens_root.db")),
    )


async def _dispose_manager(mgr: SessionManager) -> None:
    with contextlib.suppress(asyncio.CancelledError):
        await mgr.stop()
    for engine in (
        mgr.get_traffic_engine(),
        mgr.get_scanner_engine(),
        mgr.get_crawler_engine(),
        mgr.get_cartographer_engine(),
        mgr.get_hunt_engine(),
    ):
        if engine is not None:
            await engine.dispose()
    if mgr.task_store is not None:
        await mgr.task_store.dispose()
    await mgr.get_token_storage().engine.dispose()


@pytest.fixture
def sessions_root(monkeypatch, tmp_path):
    root = tmp_path / "sessions"
    root.mkdir()
    monkeypatch.setattr("pwnproxy.services.session.manager.SESSIONS_ROOT", root)
    monkeypatch.setattr(
        "pwnproxy.services.session.manager.LAST_SESSION_FILE", root / ".last_session"
    )
    return root


async def _drain() -> None:
    """Let the task ``relay_crawler_event`` scheduled finish."""
    current = asyncio.current_task()
    pending = [t for t in asyncio.all_tasks() if t is not current]
    if pending:
        await asyncio.gather(*pending, return_exceptions=True)


async def _count_rows(db_path: Path, table: str) -> int:
    """Count rows of *table* in a SQLite file; 0 when the file/table is missing."""
    if not db_path.exists():
        return 0
    engine = create_async_engine(f"sqlite+aiosqlite:///{db_path}")
    try:
        factory = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
        async with factory() as session:
            value = (await session.execute(text(f'SELECT COUNT(*) FROM "{table}"'))).scalar()
        return int(value or 0)
    except Exception:
        return 0
    finally:
        await engine.dispose()


async def _flow_urls(db_path: Path) -> list[str]:
    engine = create_async_engine(f"sqlite+aiosqlite:///{db_path}")
    try:
        factory = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
        async with factory() as session:
            rows = (await session.execute(select(FlowRecord.url))).scalars().all()
        return list(rows)
    finally:
        await engine.dispose()


class TestCrawledFlowFollowsTheActiveSession:
    @pytest.mark.asyncio
    async def test_a_crawled_flow_lands_in_b_and_a_gets_no_new_row(
        self, sessions_root, tmp_path
    ):
        mgr = await _make_manager(tmp_path)
        try:
            await mgr.create("A")
            await mgr.create("B")
            await mgr.load("A")
            startup_engine = mgr.get_traffic_engine()
            await mgr.load("B")

            hook_bus = HookBus()
            stored = hook_bus.register("flow_stored")
            payload = {
                "method": "GET",
                "url": "http://b.test/x",
                "request_headers": {"host": "b.test"},
                "status_code": 200,
                "response_headers": {},
                "response_body": "ok",
            }
            relay_crawler_event(
                "crawler.flow",
                payload,
                hook_bus=hook_bus,
                session_manager=mgr,
                traffic_engine=startup_engine,
                scan_gate=None,
            )
            await _drain()

            assert (
                await _flow_urls(sessions_root / "B" / "traffic.db"),
                await _flow_urls(sessions_root / "A" / "traffic.db"),
                stored.get_nowait(),
                payload["session_id"],
                mgr.active_name,
            ) == (
                ["http://b.test/x"],
                [],
                {"id": 1, "method": "GET", "url": "http://b.test/x", "status_code": 200, "session_id": "B"},
                "B",
                "B",
            )
        finally:
            await _dispose_manager(mgr)


class TestScanLogFollowsTheActiveSession:
    @pytest.mark.asyncio
    async def test_scan_log_rows_land_in_b_and_a_gets_no_new_row(
        self, sessions_root, tmp_path
    ):
        import importlib

        tasks_mod = importlib.import_module("pwnproxy.transport.rest.tasks")
        from pwnproxy.services.scan import runner as runner_mod

        mgr = await _make_manager(tmp_path)
        try:
            await mgr.create("A")
            await mgr.create("B")
            await mgr.load("A")
            startup_scanner_engine = mgr.get_scanner_engine()
            await mgr.load("B")
            store = mgr.task_store
            assert store is not None
            task_id = await store.create("scan", {"url": "http://b.test/"}, session_name="B")

            request = SimpleNamespace(
                app=SimpleNamespace(
                    state=SimpleNamespace(
                        session_manager=mgr,
                        scanner_engine=startup_scanner_engine,
                        hook_bus=None,
                        plugin_loader=None,
                    )
                )
            )

            async def fake_scan_target(loader, url, timeout, **kwargs):
                flow = Flow(id="f-scan", method="GET", url=url, request_headers={})
                await runner_mod._log_scan_to_db(
                    flow, [], {"sqli": {"status": "ran"}}, 1.0, kwargs.get("db_path")
                )
                return []

            with mock.patch(
                "pwnproxy.services.scan.runner.scan_target", fake_scan_target
            ), mock.patch(
                "pwnproxy.plugins.core.catalog.build_scan_loader",
                mock.AsyncMock(return_value=mock.MagicMock()),
            ):
                await tasks_mod._run_scan({"url": "http://b.test/"}, task_id, store, request)

            assert (
                await _count_rows(sessions_root / "B" / "scanner_results.db", "scan_log"),
                await _count_rows(sessions_root / "A" / "scanner_results.db", "scan_log"),
                (await store.get(task_id))["status"],
            ) == (1, 0, "completed")
        finally:
            await _dispose_manager(mgr)


class TestWorkersFollowTheActiveSession:
    @pytest.mark.asyncio
    async def test_running_tasks_of_b_are_listed_and_a_keeps_only_its_own(
        self, sessions_root, tmp_path
    ):
        mgr = await _make_manager(tmp_path)
        try:
            await mgr.create("A")
            await mgr.create("B")
            await mgr.load("A")
            store_a = mgr.task_store
            task_a = await store_a.create("scan", {"url": "http://a.test/"}, session_name="A")
            await store_a.update(task_a, status="running")
            await mgr.load("B")
            task_b = await mgr.task_store.create("scan", {"url": "http://b.test/"}, session_name="B")
            await mgr.task_store.update(task_b, status="running")
            a_rows_before = await store_a.count(task_type="scan", session_name="A")

            request = SimpleNamespace(
                app=SimpleNamespace(
                    state=SimpleNamespace(
                        session_manager=mgr,
                        task_store=store_a,  # what the API captured at startup
                        crawler_process=None,
                        autoscan_tracker=None,
                    )
                )
            )
            response = await workers_status(request)

            assert (
                [(t.id, t.type, t.status) for t in response.tasks],
                await store_a.count(task_type="scan", session_name="A"),
                a_rows_before,
            ) == ([(task_b, "scan", "running")], 1, 1)
        finally:
            await _dispose_manager(mgr)


class TestHuntFollowsTheActiveSession:
    """D1/D9, task 1.5: hunt run tracking keeps its own per-session ``hunt.db``,
    disposed and recreated by ``SessionManager`` exactly like ``cartographer.db``.
    """

    @pytest.mark.asyncio
    async def test_a_run_created_in_a_is_invisible_from_b_and_a_gets_no_new_row(
        self, sessions_root, tmp_path
    ):
        mgr = await _make_manager(tmp_path)
        try:
            await mgr.create("A")
            await mgr.create("B")
            await mgr.load("A")
            startup_engine = mgr.get_hunt_engine()
            assert startup_engine is not None
            run_a = (await HuntService(startup_engine).create_run()).item["id"]

            await mgr.load("B")
            switched_engine = mgr.get_hunt_engine()
            assert switched_engine is not None
            assert switched_engine is not startup_engine
            service_b = HuntService(switched_engine)

            # A's run does not exist from B's point of view.
            with pytest.raises(HuntRunNotFound):
                await service_b.get_run(run_a)

            run_b = (await service_b.create_run()).item["id"]
            listing_b = await service_b.list_runs()
            assert [run["id"] for run in listing_b.item["runs"]] == [run_b]

            # A's own file, read independently, kept its run and got no new row
            # from the create_run() issued while B was active.
            fresh_a_engine = create_async_engine(
                f"sqlite+aiosqlite:///{sessions_root / 'A' / 'hunt.db'}"
            )
            try:
                listing_a = await HuntService(fresh_a_engine).list_runs()
                assert [run["id"] for run in listing_a.item["runs"]] == [run_a]
            finally:
                await fresh_a_engine.dispose()
        finally:
            await _dispose_manager(mgr)


class TestPwnAgentFollowsTheActiveSession:
    """pwnagent task 2.4: its tables are an additive pass over the SAME
    ``hunt.db`` hunt itself uses (task 2.2/2.4), so they follow the active
    session for free once ``_point_engines`` creates them there (task 2.4's
    one-line wiring) -- exactly like :class:`TestHuntFollowsTheActiveSession`
    above, just one storage layer up.
    """

    @pytest.mark.asyncio
    async def test_a_task_created_in_a_is_a_404_from_b_and_a_gets_no_new_row(
        self, sessions_root, tmp_path
    ):
        mgr = await _make_manager(tmp_path)
        try:
            await mgr.create("A")
            await mgr.create("B")
            await mgr.load("A")
            startup_engine = mgr.get_hunt_engine()
            assert startup_engine is not None
            run_a = (await HuntService(startup_engine).create_run()).item["id"]
            task_a = (
                await PwnAgentService(startup_engine).create_task(
                    run_a,
                    title="probe /export for IDOR",
                    role="pentest-discovery",
                    created_by="agent:orchestrator",
                )
            ).item["id"]

            await mgr.load("B")
            switched_engine = mgr.get_hunt_engine()
            assert switched_engine is not None
            assert switched_engine is not startup_engine
            service_b = PwnAgentService(switched_engine)

            # A's task does not exist from B's point of view.
            with pytest.raises(PwnAgentTaskNotFound):
                await service_b.get_task(task_a)

            run_b = (await HuntService(switched_engine).create_run()).item["id"]
            task_b = (
                await service_b.create_task(
                    run_b, title="b's own task", role="pentest-discovery", created_by="agent:orchestrator"
                )
            ).item["id"]
            listing_b = await service_b.list_tasks(run_b)
            assert [task["id"] for task in listing_b.item["tasks"]] == [task_b]

            # A's own file, read independently, kept its task and got no new
            # row from the create_task() issued while B was active.
            fresh_a_engine = create_async_engine(
                f"sqlite+aiosqlite:///{sessions_root / 'A' / 'hunt.db'}"
            )
            try:
                listing_a = await PwnAgentService(fresh_a_engine).list_tasks(run_a)
                assert [task["id"] for task in listing_a.item["tasks"]] == [task_a]
            finally:
                await fresh_a_engine.dispose()
        finally:
            await _dispose_manager(mgr)

    @pytest.mark.asyncio
    async def test_a_message_posted_in_a_is_invisible_from_b(self, sessions_root, tmp_path):
        mgr = await _make_manager(tmp_path)
        try:
            await mgr.create("A")
            await mgr.create("B")
            await mgr.load("A")
            startup_engine = mgr.get_hunt_engine()
            assert startup_engine is not None
            run_a = (await HuntService(startup_engine).create_run()).item["id"]
            await PwnAgentService(startup_engine).post_message(
                run_a, author_kind="human", author="eric", kind="text", body="only in A"
            )

            await mgr.load("B")
            switched_engine = mgr.get_hunt_engine()
            assert switched_engine is not None
            service_b = PwnAgentService(switched_engine)
            run_b = (await HuntService(switched_engine).create_run()).item["id"]
            await service_b.post_message(
                run_b, author_kind="human", author="eric", kind="text", body="only in B"
            )

            listing_b = await service_b.list_messages(run_id=run_b)
            assert [m["body"] for m in listing_b.item["messages"]] == ["only in B"]

            fresh_a_engine = create_async_engine(
                f"sqlite+aiosqlite:///{sessions_root / 'A' / 'hunt.db'}"
            )
            try:
                listing_a = await PwnAgentService(fresh_a_engine).list_messages(run_id=run_a)
                assert [m["body"] for m in listing_a.item["messages"]] == ["only in A"]
            finally:
                await fresh_a_engine.dispose()
        finally:
            await _dispose_manager(mgr)
