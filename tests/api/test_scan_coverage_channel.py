"""REST scan task carries coverage: ``result.coverage`` + ``scan.coverage`` event.

Contract (openspec/changes/scan-coverage-channel, units C/D): after a scan the
task result gains a ``coverage`` key (``{scanner: ScanCoverage.to_dict()}``)
and the API publishes one ``scan.coverage`` HookBus event right next to
``scan.completed`` — same ``task_id``/``session_id`` tags so RoomDispatcher can
route it to ``job:<task_id>``. ``scan.completed`` keeps its exact old shape.
"""

import asyncio
import importlib
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from starlette.requests import Request as StarletteRequest

from pwnproxy.services.session.store import TaskStore
from pwnproxy.shared.hooks import HookBus
from pwnproxy.shared.task_model import create_task_engine, init_task_db

plugins_rest = importlib.import_module("pwnproxy.transport.rest.plugins")

#: What the (mocked) scan reports back through ``coverage_out``.
COVERAGE = {
    "xss": {
        "scanner": "xss",
        "points_total": 3,
        "points_truncated": 1,
        "points": [{"name": "id", "location": "query", "truncated": True}],
        "capped": True,
    }
}


async def _wait_terminal(store, task_id, timeout_s=5.0):
    deadline = asyncio.get_event_loop().time() + timeout_s
    while asyncio.get_event_loop().time() < deadline:
        task = await store.get(task_id)
        if task and task["status"] in ("completed", "failed", "cancelled"):
            return task
        await asyncio.sleep(0.02)
    raise AssertionError("scan task did not reach terminal state in time")


@pytest.mark.asyncio
async def test_task_result_and_event_carry_the_scan_coverage(tmp_path):
    engine = create_task_engine(str(tmp_path / "tasks.db"))
    await init_task_db(engine)
    store = TaskStore(engine)
    await store.init()

    bus = HookBus()
    coverage_queue = bus.register("scan.coverage")  # subscribe BEFORE launching

    async def fake_scan_target(loader, url, timeout, **kwargs):
        out = kwargs.get("coverage_out")
        if isinstance(out, dict):
            out.update(COVERAGE)
        return []

    mgr = SimpleNamespace(active_name="demo", task_store=store)
    app = SimpleNamespace(state=SimpleNamespace(
        session_manager=mgr, task_store=store, hook_bus=bus, plugin_loader=None,
    ))
    request = StarletteRequest({"type": "http", "app": app})

    with patch("pwnproxy.services.scan.runner.scan_target", new=fake_scan_target), \
         patch("pwnproxy.plugins.core.catalog.build_scan_loader",
               new=AsyncMock(return_value=SimpleNamespace())):
        resp = await plugins_rest.launch_scan(request=request, url="http://target.local/")
        task = await _wait_terminal(store, resp["task_id"])

    assert task["status"] == "completed", task.get("error")

    # D: the task result gained the coverage key, findings/count untouched.
    result = task["result"]
    assert result["count"] == 0
    assert result["findings"] == []
    assert result["coverage"] == COVERAGE

    # C: exactly one scan.coverage event, tagged for the job room, before the
    # terminal scan.completed (which keeps its old shape).
    event = await asyncio.wait_for(coverage_queue.get(), timeout=2.0)
    assert event["task_id"] == resp["task_id"]
    assert event["session_id"] == "demo"
    assert event["scanners"] == COVERAGE
    assert "timestamp" in event
    assert set(event) == {"task_id", "session_id", "scanners", "timestamp"}

    await engine.dispose()


@pytest.mark.asyncio
async def test_scan_completed_shape_is_unchanged(tmp_path):
    """The terminal event does not grow coverage keys (contract C)."""
    engine = create_task_engine(str(tmp_path / "tasks.db"))
    await init_task_db(engine)
    store = TaskStore(engine)
    await store.init()

    bus = HookBus()
    completed_queue = bus.register("scan.completed")

    mgr = SimpleNamespace(active_name="", task_store=store)
    app = SimpleNamespace(state=SimpleNamespace(
        session_manager=mgr, task_store=store, hook_bus=bus, plugin_loader=None,
    ))
    request = StarletteRequest({"type": "http", "app": app})

    with patch("pwnproxy.services.scan.runner.scan_target",
               new=AsyncMock(return_value=[])), \
         patch("pwnproxy.plugins.core.catalog.build_scan_loader",
               new=AsyncMock(return_value=SimpleNamespace())):
        resp = await plugins_rest.launch_scan(request=request, url="http://target.local/")
        task = await _wait_terminal(store, resp["task_id"])

    assert task["status"] == "completed"
    event = await asyncio.wait_for(completed_queue.get(), timeout=2.0)
    assert set(event) == {"task_id", "findings_count", "duration_ms", "session_id", "timestamp"}

    await engine.dispose()