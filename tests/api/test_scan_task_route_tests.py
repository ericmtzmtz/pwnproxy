"""A scan task stores its own route-test probes BEFORE it reads ``completed``.

Contract: the terminal task update happens only after the probe rows the scan
produced are written to the session's cartographer database, so a client that
reloads the map on the terminal event already sees them. When the database
cannot be written the task still finishes ``completed`` and the pending
annotations stay pending for the next attempt; with no recorder installed the
task finishes unchanged. These tests drive the real recorder against a real
sqlite database and launch the task through the real REST endpoint — the only
mock is the scanner itself.
"""

from __future__ import annotations

import asyncio
import importlib
import sqlite3
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from sqlalchemy.ext.asyncio import create_async_engine
from starlette.requests import Request as StarletteRequest

from pwnproxy.services.cartographer import route_tests
from pwnproxy.services.cartographer.route_tests import (
    create_route_test_tables,
    install_route_tests_sink,
)
from pwnproxy.services.session.store import TaskStore
from pwnproxy.shared.hooks import HookBus
from pwnproxy.shared.task_model import create_task_engine, init_task_db
from pwnproxy.shared.tested_routes import record_tested, set_sink

plugins_rest = importlib.import_module("pwnproxy.transport.rest.plugins")

#: What the fake scanner answers: ONE probe against a real-shaped URL. The
#: query string never reaches the database — the row is keyed by the route.
PROBE_URL = "http://target.local/api/items/7?q=1"

#: The single row the probe becomes once written (numeric segment -> ``{id}``).
PROBE_ROW = ("target.local", "GET", "/api/items/{id}", "", "scan", 1, 200)


def _rows(db_path: Path) -> list[tuple]:
    """Every route-test row as tuples, ordered for stable comparison."""
    con = sqlite3.connect(db_path)
    try:
        return con.execute(
            "SELECT host, method, path_template, operation_key, tool,"
            " request_count, last_status FROM cartographer_route_tests"
            " ORDER BY tool, method, host, operation_key"
        ).fetchall()
    finally:
        con.close()


async def _engine_for(tmp_path: Path, name: str = "cartographer.db", **kwargs):
    """A fresh session-shaped database with the route-test tables created."""
    db = tmp_path / name
    engine = create_async_engine(f"sqlite+aiosqlite:///{db}", **kwargs)
    await create_route_test_tables(engine)
    return engine, db


@pytest.fixture(autouse=True)
def no_leaked_recorder():
    """No recorder or sink leaks INTO these tests or OUT of them."""
    route_tests._recorder = None
    set_sink(None)
    yield
    route_tests._recorder = None
    set_sink(None)


async def _wait_terminal(store, task_id, timeout_s=5.0):
    deadline = asyncio.get_event_loop().time() + timeout_s
    while asyncio.get_event_loop().time() < deadline:
        task = await store.get(task_id)
        if task and task["status"] in ("completed", "failed", "cancelled"):
            return task
        await asyncio.sleep(0.02)
    raise AssertionError("scan task did not reach terminal state in time")


async def _complete_a_scan(
    tmp_path: Path, store: TaskStore, *, before_completed=None
):
    """Launch one scan task through the REST endpoint and wait for it.

    The fake scanner records exactly one answered probe. ``before_completed``
    runs at the exact instant the terminal update is about to land, BEFORE it
    delegates — read whatever the database says AT that moment there.
    """
    original_update = store.update

    async def observing_update(task_id, *args, **kwargs):
        if kwargs.get("status") == "completed" and before_completed is not None:
            before_completed()
        return await original_update(task_id, *args, **kwargs)

    store.update = observing_update  # type: ignore[method-assign]

    bus = HookBus()
    mgr = SimpleNamespace(active_name="demo", task_store=store)
    app = SimpleNamespace(state=SimpleNamespace(
        session_manager=mgr, task_store=store, hook_bus=bus, plugin_loader=None,
    ))
    request = StarletteRequest({"type": "http", "app": app})

    async def fake_scan_target(loader, url, timeout, **kwargs):
        record_tested("scan", "GET", PROBE_URL, 200)
        return []

    with patch("pwnproxy.services.scan.runner.scan_target", new=fake_scan_target), \
         patch("pwnproxy.plugins.core.catalog.build_scan_loader",
               new=AsyncMock(return_value=SimpleNamespace())):
        resp = await plugins_rest.launch_scan(request=request, url="http://target.local/")
        task = await _wait_terminal(store, resp["task_id"])
    return task


class TestScanTaskFlushesProbes:
    @pytest.mark.asyncio
    async def test_completed_arrives_with_the_probe_row_already_written(
        self, tmp_path, no_leaked_recorder
    ):
        """The rule: when the task reads ``completed``, its probe is stored.

        Read at the very instant the terminal update lands (before it
        delegates): red without the flush — the 2 s write window has not
        elapsed yet, so the row would be missing.
        """
        engine = create_task_engine(str(tmp_path / "tasks.db"))
        await init_task_db(engine)
        store = TaskStore(engine)
        await store.init()

        cartographer_engine, db = await _engine_for(tmp_path)
        rec = install_route_tests_sink(lambda: cartographer_engine)
        observed: list[list[tuple]] = []
        try:
            task = await _complete_a_scan(
                tmp_path, store,
                before_completed=lambda: observed.append(_rows(db)),
            )
            assert task["status"] == "completed", task.get("error")
            assert observed == [[PROBE_ROW]]
        finally:
            rec.shutdown()
            await cartographer_engine.dispose()
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_unwritable_database_still_completes_and_keeps_pending(
        self, tmp_path, no_leaked_recorder
    ):
        """A locked database refuses the write: the task STILL finishes
        ``completed`` and the annotation stays pending for the next attempt.
        The failure is a real sqlite lock (an EXCLUSIVE transaction held by
        another connection), not a mocked flush."""
        engine = create_task_engine(str(tmp_path / "tasks.db"))
        await init_task_db(engine)
        store = TaskStore(engine)
        await store.init()

        cartographer_engine, db = await _engine_for(
            tmp_path, connect_args={"timeout": 0.2}
        )
        rec = install_route_tests_sink(lambda: cartographer_engine)
        blocker = sqlite3.connect(db)
        try:
            # An EXCLUSIVE transaction locks the whole database for writers:
            # the flush cannot commit and must keep what it had.
            blocker.execute("BEGIN EXCLUSIVE")
            task = await _complete_a_scan(tmp_path, store)
            assert task["status"] == "completed", task.get("error")
            assert rec.pending_count == 1  # nothing written, nothing lost
        finally:
            rec.shutdown()
            blocker.close()  # discards the exclusive transaction
            await cartographer_engine.dispose()
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_without_a_recorder_installed_the_task_completes(
        self, tmp_path, no_leaked_recorder
    ):
        """No sink installed (standalone scan): recording and flushing are
        no-ops and the task finishes exactly as before."""
        engine = create_task_engine(str(tmp_path / "tasks.db"))
        await init_task_db(engine)
        store = TaskStore(engine)
        await store.init()

        try:
            task = await _complete_a_scan(tmp_path, store)
            assert task["status"] == "completed", task.get("error")
            assert route_tests._recorder is None
        finally:
            await engine.dispose()