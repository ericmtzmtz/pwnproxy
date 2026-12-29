"""``POST /api/v1/scan`` validates depth, evasion and headers before creating a task.

Contract in ``specs/scan-request-target/spec.md`` of the change
``backlog-hardening-2026-12``: an unknown ``detection_depth``/``evasion_level``
answers ``400`` with the exact ``detail`` and creates **no** task (the task
store stays empty); ``headers`` must be a JSON object whose values are strings
— valid JSON that is not an object answers ``400`` with ``"headers must be a
valid JSON object"``, a non-string value with ``"each headers value must be a
string"`` — also without creating a task. The valid values still create the
task and land in its stored config; omitted parameters keep ``fast``/``none``.

Like ``test_scan_catalog.py``, the route runs directly (no HTTP) with
``scan_target`` patched: no network, and the stored task is what the tests
inspect.
"""

import asyncio
import importlib
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from fastapi import HTTPException
from starlette.requests import Request as StarletteRequest

from pwnproxy.services.session.store import TaskStore
from pwnproxy.shared.task_model import create_task_engine, init_task_db

plugins_rest = importlib.import_module("pwnproxy.transport.rest.plugins")

#: The target from the spec scenarios; the runner is patched, never dialed.
TARGET = "http://127.0.0.1:9/"


@pytest.fixture
def store(tmp_path):
    engine = create_task_engine(str(tmp_path / "tasks.db"))
    asyncio.run(init_task_db(engine))
    task_store = TaskStore(engine)
    asyncio.run(task_store.init())
    yield task_store
    asyncio.run(engine.dispose())


def _request(store) -> StarletteRequest:
    mgr = SimpleNamespace(active_name="default", task_store=store)
    app = SimpleNamespace(
        state=SimpleNamespace(
            session_manager=mgr, task_store=store, hook_bus=None, plugin_loader=None
        )
    )
    return StarletteRequest({"type": "http", "app": app})


async def _wait_terminal(store, task_id, timeout_s=10.0):
    deadline = asyncio.get_event_loop().time() + timeout_s
    while asyncio.get_event_loop().time() < deadline:
        task = await store.get(task_id)
        if task and task["status"] in ("completed", "failed", "cancelled"):
            return task
        await asyncio.sleep(0.02)
    raise AssertionError("scan task did not reach terminal state in time")


async def _launch(store, **params):
    """Run the ``POST /scan`` route with no network; return (response, task)."""
    with patch("pwnproxy.services.scan.runner.scan_target", new=AsyncMock(return_value=[])):
        response = await plugins_rest.launch_scan(request=_request(store), **params)
        task = await _wait_terminal(store, response["task_id"])
    return response, task


class TestDepthAndEvasionValidation:
    @pytest.mark.asyncio
    async def test_an_unknown_depth_is_400_and_creates_no_task(self, store):
        with pytest.raises(HTTPException) as exc:
            await plugins_rest.launch_scan(
                request=_request(store), url=TARGET, detection_depth="ultra"
            )

        assert (exc.value.status_code, exc.value.detail) == (
            400,
            "detection_depth must be one of: fast, standard, deep, hunt",
        )
        assert await store.count(task_type="scan") == 0

    @pytest.mark.asyncio
    async def test_an_unknown_evasion_is_400_and_creates_no_task(self, store):
        with pytest.raises(HTTPException) as exc:
            await plugins_rest.launch_scan(
                request=_request(store), url=TARGET, evasion_level="max"
            )

        assert (exc.value.status_code, exc.value.detail) == (
            400,
            "evasion_level must be one of: none, light, aggressive",
        )
        assert await store.count(task_type="scan") == 0

    @pytest.mark.asyncio
    async def test_a_valid_depth_reaches_the_task(self, store):
        response, task = await _launch(store, url=TARGET, detection_depth="deep")

        assert (
            response["status"],
            task["status"],
            task["config"]["detection_depth"],
        ) == ("running", "completed", "deep")

    @pytest.mark.asyncio
    async def test_a_valid_evasion_reaches_the_task(self, store):
        response, task = await _launch(store, url=TARGET, evasion_level="aggressive")

        assert (
            response["status"],
            task["status"],
            task["config"]["evasion_level"],
        ) == ("running", "completed", "aggressive")

    @pytest.mark.asyncio
    async def test_the_defaults_still_work(self, store):
        """Omitted parameters keep ``fast`` and ``none`` (no behavior change)."""
        response, task = await _launch(store, url=TARGET)

        assert (
            response["status"],
            task["status"],
            task["config"]["detection_depth"],
            task["config"]["evasion_level"],
        ) == ("running", "completed", "fast", "none")


class TestHeadersValidation:
    @pytest.mark.parametrize(
        "headers",
        ["not json", "[]", "5", '"text"', "null"],
    )
    @pytest.mark.asyncio
    async def test_a_headers_json_that_is_not_an_object_is_400(self, store, headers):
        with pytest.raises(HTTPException) as exc:
            await plugins_rest.launch_scan(request=_request(store), url=TARGET, headers=headers)

        assert (exc.value.status_code, exc.value.detail) == (
            400,
            "headers must be a valid JSON object",
        )
        assert await store.count(task_type="scan") == 0

    @pytest.mark.parametrize(
        "headers",
        [
            '{"X-A": [1]}',
            '{"X-A": 1}',
            '{"X-A": {"a": "b"}}',
            '{"X-A": null}',
            '{"X-A": true}',
        ],
    )
    @pytest.mark.asyncio
    async def test_a_non_string_header_value_is_400_and_creates_no_task(self, store, headers):
        with pytest.raises(HTTPException) as exc:
            await plugins_rest.launch_scan(request=_request(store), url=TARGET, headers=headers)

        assert (exc.value.status_code, exc.value.detail) == (
            400,
            "each headers value must be a string",
        )
        assert await store.count(task_type="scan") == 0

    @pytest.mark.asyncio
    async def test_valid_headers_reach_the_task(self, store):
        response, task = await _launch(store, url=TARGET, headers='{"X-A": "1"}')

        assert (
            response["status"],
            task["status"],
            task["config"]["headers"],
        ) == ("running", "completed", {"X-A": "1"})
