"""The scheduled ``cartographer`` action over the REAL task runner (D9).

``start_scheduled_cartographer`` must dispatch through the same shared
``_launch_task_runner`` ``POST /api/v1/cartographer/run`` uses, with the
runner's own ``request.app.state`` access. That means the request stand-in
it hands the runner has to expose ``.app.state``; handing the raw FastAPI app
used to end in ``'FastAPI' object has no attribute 'app'`` and the task
stayed ``failed`` while ``last_result`` claimed it started. This file drives
the real runner over temporary SQLite databases and a temporary session: the
task reaches ``completed``, a second firing while one is active refuses, and
the stored config carries the defaults plus the server-set ``enforce_scope``
mark with ``use_llm`` false.
"""

from __future__ import annotations

import asyncio
import time
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.services.hunt.storage import HuntStorage
from pwnproxy.services.pwnagent.schedule_actions import (
    CARTOGRAPHER_ACTIVE_REASON,
    NO_TASK_STORE_REASON,
    start_scheduled_cartographer,
)
from pwnproxy.services.pwnagent.storage import PwnAgentStorage
from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.services.session.store import TaskStore
from pwnproxy.shared.db import Base as CoreBase
from pwnproxy.shared.hooks import HookBus
from pwnproxy.shared.task_model import create_task_engine, init_task_db
from pwnproxy.transport.rest.app import app
from pwnproxy.transport.rest.tasks import _launch_task_runner


@pytest.fixture
def scheduled_cartographer_app(api_client, tmp_path):
    """The real API app over fresh traffic/cartographer/hunt/task DBs."""
    traffic_engine = create_async_engine(
        f"sqlite+aiosqlite:///{(tmp_path / 'traffic.db').as_posix()}"
    )
    cartographer_engine = create_async_engine(
        f"sqlite+aiosqlite:///{(tmp_path / 'cartographer.db').as_posix()}"
    )
    hunt_engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'hunt.db').as_posix()}")
    task_engine = create_task_engine(str(tmp_path))

    async def _init() -> None:
        async with traffic_engine.begin() as conn:
            await conn.run_sync(CoreBase.metadata.create_all)
        await HuntStorage(hunt_engine).create_table()
        await PwnAgentStorage(hunt_engine).create_table()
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
    sm.get_hunt_engine.return_value = hunt_engine
    sm.task_store = task_store

    app.state.session_manager = sm
    app.state.hook_bus = HookBus()
    app.state.llm_client = None

    with api_client(app) as client:
        yield SimpleNamespace(
            client=client,
            sm=sm,
            tmp_path=tmp_path,
            task_store=task_store,
            task_engine=task_engine,
            traffic_engine=traffic_engine,
            cartographer_engine=cartographer_engine,
            hunt_engine=hunt_engine,
        )
        # Cancel before the TestClient closes its loop: ``TaskStore._running_tasks``
        # is bound to that loop and ``cancel_all`` on a fresh ``asyncio.run`` loop
        # would touch a closed one.
        client.portal.call(task_store.cancel_all)

    asyncio.run(traffic_engine.dispose())
    asyncio.run(cartographer_engine.dispose())
    asyncio.run(hunt_engine.dispose())
    asyncio.run(task_engine.dispose())
    for attribute in (
        "session_manager",
        "hook_bus",
        "llm_client",
        "cartographer_engine",
        "traffic_engine",
        "hunt_engine",
        "task_store",
    ):
        if hasattr(app.state, attribute):
            delattr(app.state, attribute)


def _wait_for_task(client, task_id: str, timeout_s: float = 30.0) -> dict:
    """Poll the task through the API until it reaches a terminal state."""
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        response = client.get(f"/api/v1/tasks/{task_id}")
        assert response.status_code == 200
        body = response.json()
        if body["status"] in ("completed", "failed", "cancelled"):
            return body
        time.sleep(0.05)
    raise AssertionError(f"cartographer task {task_id} did not finish in {timeout_s}s")


def _start(scene):
    """Run the scheduled action on the TestClient's own event loop.

    ``store.track`` calls ``asyncio.create_task``, so the coroutine has to be
    scheduled on the live portal loop (the same one the runner task needs to
    keep running). ``BlockingPortal.call`` takes positional args only.
    """
    return scene.client.portal.call(
        lambda: start_scheduled_cartographer(
            store=scene.task_store,
            app=app,
            session_name="demo",
            scope=scene.sm.scope,
            launch=_launch_task_runner,
        )
    )


class TestScheduledCartographer:
    def test_real_runner_completes_the_task(self, scheduled_cartographer_app):
        scene = scheduled_cartographer_app
        result = _start(scene)
        assert result.acted is True
        task_id = result.detail.rsplit(" ", 1)[-1]
        record = _wait_for_task(scene.client, task_id)
        assert (record["status"], record.get("error")) == ("completed", None)

    def test_stored_config_has_defaults_enforce_scope_and_no_llm(
        self, scheduled_cartographer_app
    ):
        scene = scheduled_cartographer_app
        result = _start(scene)
        task_id = result.detail.rsplit(" ", 1)[-1]
        record = _wait_for_task(scene.client, task_id)
        config = record["config"]
        assert (
            config["fetch_static_assets"],
            config["use_llm"],
            config["max_llm_slices"],
            config["max_static_requests"],
            config["extension_dir"],
            config["enforce_scope"],
        ) == (False, False, 40, 35, None, True)

    def test_second_firing_while_one_is_active_refuses(self, scheduled_cartographer_app):
        scene = scheduled_cartographer_app
        active_id = scene.client.portal.call(
            lambda: scene.task_store.create(
                "cartographer", {"fetch_static_assets": False}, session_name="demo"
            )
        )
        result = _start(scene)
        assert (result.acted, result.detail) == (False, CARTOGRAPHER_ACTIVE_REASON)
        scene.client.portal.call(lambda: scene.task_store.update(active_id, status="completed"))

    def test_missing_task_store_refuses_in_the_wiring(self):
        """The wiring owns the refusal when there is no TaskStore to dispatch."""
        assert NO_TASK_STORE_REASON == "skipped: no task store"
