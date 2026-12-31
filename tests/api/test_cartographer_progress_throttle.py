"""Cartographer progress writes are throttled; the in-memory detail is not.

A real session slices 700+ bundles. Writing the task row once per bundle
would hammer ``tasks.db``; the contract limits progress WRITES to the first
report, the last one and every phase change, plus at most one write per
``PROGRESS_WRITE_INTERVAL_S`` within a phase — while the in-memory detail
(``store.progress_detail``) is updated on EVERY callback so a poll always
sees the freshest counters. The final result and the phase order do not
change.
"""

from __future__ import annotations

import asyncio
import time
from unittest.mock import MagicMock

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import sessionmaker

from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.services.session.store import TaskStore
from pwnproxy.shared.db import Base as CoreBase
from pwnproxy.shared.db import FlowRecord
from pwnproxy.shared.hooks import HookBus
from pwnproxy.shared.task_model import create_task_engine, init_task_db
from pwnproxy.transport.rest.app import app
from pwnproxy.transport.rest.tasks import PROGRESS_WRITE_INTERVAL_S

#: Twelve DIFFERENT bundles: each one must be sliced (no local-cache hit), so
#: a real run produces 12 slicing callbacks. The DB writes must stay far below.
BUNDLES = 12


def _bundle_js(index: int) -> str:
    return f'fetch("https://app.example.com/api/endpoint-{index}");\n'


def _flows() -> list[dict]:
    return [
        {
            "method": "GET",
            "url": f"https://app.example.com/static/chunk-{i}.js",
            "request_headers": {},
            "status_code": 200,
            "response_headers": {"Content-Type": "application/javascript"},
            "response_body": _bundle_js(i).encode(),
            "response_body_truncated": False,
        }
        for i in range(BUNDLES)
    ]


async def _seed(engine, flows: list[dict]) -> None:
    factory = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with factory() as session:
        for flow in flows:
            session.add(
                FlowRecord(
                    method=flow["method"],
                    url=flow["url"],
                    request_headers=flow.get("request_headers") or {},
                    request_body=flow.get("request_body"),
                    status_code=flow.get("status_code"),
                    response_headers=flow.get("response_headers") or {},
                    response_body=flow.get("response_body"),
                    response_body_truncated=flow.get("response_body_truncated", False),
                )
            )
        await session.commit()


@pytest.fixture
def progress_app(api_client, tmp_path):
    traffic_engine = create_async_engine(
        f"sqlite+aiosqlite:///{(tmp_path / 'traffic.db').as_posix()}"
    )
    cartographer_engine = create_async_engine(
        f"sqlite+aiosqlite:///{(tmp_path / 'cartographer.db').as_posix()}"
    )
    task_engine = create_task_engine(str(tmp_path))

    async def _init() -> None:
        async with traffic_engine.begin() as conn:
            await conn.run_sync(CoreBase.metadata.create_all)
        await init_task_db(task_engine)

    asyncio.run(_init())
    task_store = TaskStore(task_engine)
    asyncio.run(task_store.init())

    sm = MagicMock()
    sm.has_active_session = True
    sm.active_name = "demo"
    sm.active_path = tmp_path / "session"
    sm.scope = ScopeConfig({"enabled": True, "in_scope": ["*://app.example.com/*"]})
    sm.get_traffic_engine.return_value = traffic_engine
    sm.get_cartographer_engine.return_value = cartographer_engine
    sm.task_store = task_store

    app.state.session_manager = sm
    app.state.hook_bus = HookBus()
    app.state.llm_client = None

    with api_client(app) as client:
        yield client, task_store, traffic_engine, cartographer_engine

    asyncio.run(traffic_engine.dispose())
    asyncio.run(cartographer_engine.dispose())
    asyncio.run(task_engine.dispose())
    for attribute in ("session_manager", "hook_bus", "llm_client",
                      "cartographer_engine", "traffic_engine", "task_store"):
        if hasattr(app.state, attribute):
            delattr(app.state, attribute)


def _wait_for_task(client, task_id: str, timeout_s: float = 60.0) -> dict:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        resp = client.get(f"/api/v1/tasks/{task_id}")
        assert resp.status_code == 200
        body = resp.json()
        if body["status"] in ("completed", "failed", "cancelled"):
            return body
        time.sleep(0.05)
    raise AssertionError(f"task {task_id} did not finish in {timeout_s}s")


class TestProgressWriteThrottle:
    def test_twelve_bundles_do_not_mean_twelve_progress_writes(self, progress_app):
        client, task_store, traffic_engine, _cartographer_engine = progress_app
        asyncio.run(_seed(traffic_engine, _flows()))

        # Count the progress writes of THIS run: every store.update call with a
        # ``progress`` argument (status="running" and progress set).
        writes: list[int] = []
        real_update = task_store.update

        async def spy_update(task_id, status=None, progress=None, total=None,
                             result=None, error=None):
            if progress is not None:
                writes.append(progress)
            return await real_update(
                task_id, status=status, progress=progress, total=total,
                result=result, error=error,
            )

        task_store.update = spy_update  # type: ignore[method-assign]

        resp = client.post("/api/v1/cartographer/run", json={})
        assert resp.status_code == 202, resp.text
        task_id = resp.json()["task_id"]
        task = _wait_for_task(client, task_id)

        assert task["status"] == "completed", task.get("error")
        # 12 slicing callbacks + 9 phase reports = 21 callbacks, but the write
        # throttle keeps the DB writes well below one per callback.
        # Rule guarantees: first (5), phase changes (manifest 15, slicing 30,
        # saving 85, 100 at the end) and at most one per 0.5 s in between.
        assert len(writes) < BUNDLES, writes
        assert writes[0] == 5
        assert writes[-1] == 100

    def test_in_memory_detail_is_always_fresher_than_the_row(self, progress_app):
        """The detail updates on every callback, even when the write is skipped."""
        client, task_store, traffic_engine, _cartographer_engine = progress_app
        asyncio.run(_seed(traffic_engine, _flows()))

        seen_details: list[dict] = []
        real_set = task_store.set_progress_detail

        def spy_set(task_id, phase, current=None, total=None, cached=None):
            seen_details.append(
                {"phase": phase, "current": current, "total": total, "cached": cached}
            )
            return real_set(task_id, phase, current, total, cached)

        task_store.set_progress_detail = spy_set  # type: ignore[method-assign]

        resp = client.post("/api/v1/cartographer/run", json={})
        assert resp.status_code == 202, resp.text
        task_id = resp.json()["task_id"]
        task = _wait_for_task(client, task_id)

        assert task["status"] == "completed", task.get("error")
        # Every slicing counter 0..12 was recorded in memory (13 reports: the
        # opening 0 + one per finished bundle), even though far fewer writes
        # reached the database (see the other test).
        slicing_currents = [
            d["current"] for d in seen_details if d["phase"] == "slicing"
        ]
        assert slicing_currents == list(range(BUNDLES + 1))
        # The interval constant is the one the module actually uses.
        assert PROGRESS_WRITE_INTERVAL_S == 0.5
