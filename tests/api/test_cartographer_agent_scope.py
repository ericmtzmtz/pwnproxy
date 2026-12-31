"""Scope contract for cartographer runs (task 0.6 of ``pwnagent-framework-gaps``).

Two things live here, both about ``POST /api/v1/cartographer/run`` (the only
cartographer ingress: ``POST /api/v1/tasks`` rejects ``type="cartographer"``
with ``422`` at the request model, a test below pins that):

1. **The server-set ``enforce_scope`` mark.** A run created with a token
   that is not ``full`` carries ``config["enforce_scope"] = True``; with a
   ``full`` token the key does not exist in the stored row. Whatever the
   client sends under that key is discarded (``agent`` + ``false`` stays
   guarded, ``full`` + ``true`` stays unmarked). The runner only honours
   ``is True``.

2. **The harvester in strict mode.** With the mark, every asset URL is
   judged by ``ScopeConfig.target_blocked_reason`` of the LIVE scope (read
   from the session manager on each request): the referenced-CDN exception
   does not apply, a URL outside the scope is not fetched (zero requests
   reach the transport), a missing scope fails closed as ``scope_off``, and
   the omissions are counted per reason in ``result["static_assets_skipped"]``
   (present only for strict runs that asked for static assets).

Everything runs over temporary SQLite databases and a temporary config dir
(``agent_client`` writes its token under ``tmp_path``); no test touches
``~/.pwnproxy`` or the real network — asset downloads go through an
``httpx.MockTransport`` that records every request.
"""

from __future__ import annotations

import asyncio
import importlib
import time
from types import SimpleNamespace
from unittest.mock import MagicMock

import httpx
import pytest
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import sessionmaker

from pwnproxy.services.cartographer import service as cartographer_service
from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.services.session.store import TaskStore
from pwnproxy.shared.db import Base as CoreBase
from pwnproxy.shared.db import FlowRecord
from pwnproxy.shared.hooks import HookBus
from pwnproxy.shared.task_model import create_task_engine, init_task_db
from pwnproxy.transport.rest.app import app

_NO_SESSION_DETAIL = "No active session — select or create a session first"

#: CDN the page references (a lazy chunk via dynamic import) — the manifest
#: path a third-party asset shows up on. Not covered by any scope rule.
CDN_URL = "https://cdn.example.net/vendor/lib.js"
#: In-scope asset (the session scope includes ``*://app.example.com/*``).
IN_SCOPE_ASSET = "https://app.example.com/assets/app.js"


async def _seed_traffic(engine, flows: list[dict]) -> None:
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


def _page_referencing(*urls: str) -> dict:
    """One HTML page whose body references *urls* as lazy chunks."""
    body = "".join(f'import("{url}");' for url in urls)
    return {
        "method": "GET",
        "url": "https://app.example.com/",
        "request_headers": {},
        "status_code": 200,
        "response_headers": {"Content-Type": "text/html"},
        "response_body": body.encode(),
        "response_body_truncated": False,
    }


def _wait_for_task(client, task_id: str, timeout_s: float = 30.0) -> dict:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        resp = client.get(f"/api/v1/tasks/{task_id}")
        assert resp.status_code == 200
        body = resp.json()
        if body["status"] in ("completed", "failed", "cancelled"):
            return body
        time.sleep(0.05)
    raise AssertionError(f"cartographer task {task_id} did not finish in {timeout_s}s")


@pytest.fixture
def strict_app(api_client, tmp_path):
    """Real engines + TaskStore + a recording MockTransport for the harvester."""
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

    # Every asset download of a run goes through this transport: it records
    # the request and answers 200 with a tiny JS body. A refused URL never
    # reaches it, which is what the assertions count.
    fetch_calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        fetch_calls.append(request)
        return httpx.Response(
            200,
            content=b'fetch("/api/from-asset", {method: "GET"});\n',
            headers={"content-type": "application/javascript"},
        )

    transport = httpx.MockTransport(handler)

    def make_client() -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=transport, follow_redirects=False)

    # The runner builds ``CartographerService`` with ``http_client=None``; the
    # fixture patches the constructor so its client is our MockTransport.
    original_init = cartographer_service.CartographerService.__init__

    def patched_init(self, *args, **kwargs):
        kwargs.setdefault("http_client", make_client())
        original_init(self, *args, **kwargs)

    cartographer_service.CartographerService.__init__ = patched_init  # type: ignore[method-assign]
    try:
        with api_client(app) as client:
            yield SimpleNamespace(
                client=client,
                sm=sm,
                tmp_path=tmp_path,
                task_store=task_store,
                traffic_engine=traffic_engine,
                cartographer_engine=cartographer_engine,
                fetch_calls=fetch_calls,
            )
    finally:
        cartographer_service.CartographerService.__init__ = original_init  # type: ignore[method-assign]

    asyncio.run(traffic_engine.dispose())
    asyncio.run(cartographer_engine.dispose())
    asyncio.run(task_engine.dispose())
    for attribute in ("session_manager", "hook_bus", "llm_client",
                      "cartographer_engine", "traffic_engine", "task_store"):
        if hasattr(app.state, attribute):
            delattr(app.state, attribute)


def _task_config(store: TaskStore, task_id: str) -> dict:
    record = asyncio.run(store.get(task_id))
    return record["config"]


def _task_count(store: TaskStore) -> int:
    return asyncio.run(store.count(task_type="cartographer", session_name="demo"))


# ── 1. The server-set enforce_scope mark ────────────────────────────────────


class TestEnforceScopeMark:
    def test_agent_run_via_cartographer_route_is_marked(
        self, strict_app, agent_client
    ):
        agent_client.__enter__()
        try:
            resp = agent_client.post("/api/v1/cartographer/run", json={})
            assert resp.status_code == 202, resp.text
            task_id = resp.json()["task_id"]
            task = _wait_for_task(agent_client, task_id)
        finally:
            agent_client.__exit__(None, None, None)
        assert task["status"] == "completed", task.get("error")
        assert task["config"]["enforce_scope"] is True

    def test_full_run_via_cartographer_route_has_no_mark(self, strict_app):
        resp = strict_app.client.post("/api/v1/cartographer/run", json={})
        assert resp.status_code == 202, resp.text
        task = _wait_for_task(strict_app.client, resp.json()["task_id"])
        assert task["status"] == "completed", task.get("error")
        assert "enforce_scope" not in task["config"]

    def test_agent_sending_false_on_the_cartographer_route_stays_marked(
        self, strict_app, agent_client
    ):
        agent_client.__enter__()
        try:
            # The CartographerRunRequest model has no enforce_scope field, so
            # a client ``false`` is dropped by the model and the server mark
            # is unconditional for an agent token.
            resp = agent_client.post(
                "/api/v1/cartographer/run",
                json={"enforce_scope": False, "fetch_static_assets": False},
            )
            assert resp.status_code == 202, resp.text
            task = _wait_for_task(agent_client, resp.json()["task_id"])
        finally:
            agent_client.__exit__(None, None, None)
        assert task["status"] == "completed", task.get("error")
        assert task["config"]["enforce_scope"] is True

    def test_full_sending_true_stays_unmarked_via_cartographer_route(self, strict_app):
        # The route body model drops unknown keys; the stored config has no mark.
        resp = strict_app.client.post(
            "/api/v1/cartographer/run", json={"enforce_scope": True}
        )
        assert resp.status_code == 202, resp.text
        task = _wait_for_task(strict_app.client, resp.json()["task_id"])
        assert task["status"] == "completed", task.get("error")
        assert "enforce_scope" not in task["config"]


class TestClientSentMarkDiscardedByRunner:
    """The runner only honours ``is True`` — a truthy leftover is not a mark."""

    def test_truthy_non_true_value_does_not_enable_the_strict_harvest(
        self, strict_app
    ):
        # A ``cartographer`` config with a non-boolean value reaching the
        # runner (e.g. a row written by hand): ``1`` must NOT turn it strict.
        assert strict_app.sm is not None
        asyncio.run(_seed_traffic(strict_app.traffic_engine, [_page_referencing(CDN_URL)]))
        config = {"fetch_static_assets": True, "enforce_scope": 1}
        task_id = asyncio.run(
            strict_app.task_store.create("cartographer", config, session_name="demo")
        )
        request = SimpleNamespace(app=app)
        tasks_rest = importlib.import_module("pwnproxy.transport.rest.tasks")
        asyncio.run(
            tasks_rest._launch_task_runner(
                "cartographer", config, task_id, strict_app.task_store, request  # type: ignore[arg-type]
            )
        )
        task = asyncio.run(strict_app.task_store.get(task_id))
        assert task["status"] == "completed", task.get("error")
        # Not strict -> the referenced CDN is downloaded (historical rule) and
        # no skip count appears.
        assert [r.url.host for r in strict_app.fetch_calls] == ["cdn.example.net"]
        assert "static_assets_skipped" not in task["result"]


# ── 2. The strict harvester: agent vs full, live scope, counting ────────────


class TestStrictHarvestThroughApi:
    def test_agent_and_referenced_cdn_is_not_downloaded_and_counted(
        self, strict_app, agent_client
    ):
        asyncio.run(_seed_traffic(strict_app.traffic_engine, [_page_referencing(CDN_URL)]))
        agent_client.__enter__()
        try:
            resp = agent_client.post(
                "/api/v1/cartographer/run", json={"fetch_static_assets": True}
            )
            assert resp.status_code == 202, resp.text
            task = _wait_for_task(agent_client, resp.json()["task_id"])
        finally:
            agent_client.__exit__(None, None, None)
        assert task["status"] == "completed", task.get("error")
        assert strict_app.fetch_calls == []  # zero downloads
        assert task["result"]["static_assets_skipped"] == {"out_of_scope": 1}
        assert task["result"]["static_assets_fetched"] == 0

    def test_full_and_same_cdn_is_downloaded_as_before(self, strict_app):
        asyncio.run(_seed_traffic(strict_app.traffic_engine, [_page_referencing(CDN_URL)]))
        resp = strict_app.client.post(
            "/api/v1/cartographer/run", json={"fetch_static_assets": True}
        )
        assert resp.status_code == 202, resp.text
        task = _wait_for_task(strict_app.client, resp.json()["task_id"])
        assert task["status"] == "completed", task.get("error")
        assert [r.url.host for r in strict_app.fetch_calls] == ["cdn.example.net"]
        assert task["result"]["static_assets_fetched"] == 1
        assert "static_assets_skipped" not in task["result"]

    def test_agent_and_in_scope_asset_is_downloaded(self, strict_app, agent_client):
        asyncio.run(
            _seed_traffic(strict_app.traffic_engine, [_page_referencing(IN_SCOPE_ASSET)])
        )
        agent_client.__enter__()
        try:
            resp = agent_client.post(
                "/api/v1/cartographer/run", json={"fetch_static_assets": True}
            )
            assert resp.status_code == 202, resp.text
            task = _wait_for_task(agent_client, resp.json()["task_id"])
        finally:
            agent_client.__exit__(None, None, None)
        assert task["status"] == "completed", task.get("error")
        assert [r.url.host for r in strict_app.fetch_calls] == ["app.example.com"]
        assert task["result"]["static_assets_fetched"] == 1
        assert task["result"]["static_assets_skipped"] == {}

    def test_scope_turned_off_before_the_run_counts_scope_off_and_sends_nothing(
        self, strict_app
    ):
        # The pre-launch 409 only refuses the request when the gate is ALREADY
        # closed. A run created while the gate was open whose scope is closed
        # before the runner reaches the harvest (here: the row is created
        # directly, exactly what the runner sees after a scope edit) must
        # fail closed: zero downloads and the omission counted as scope_off.
        asyncio.run(_seed_traffic(strict_app.traffic_engine, [_page_referencing(CDN_URL)]))
        config = {"fetch_static_assets": True, "enforce_scope": True}
        task_id = asyncio.run(
            strict_app.task_store.create("cartographer", config, session_name="demo")
        )
        strict_app.sm.scope = ScopeConfig({"enabled": False, "in_scope": []})
        tasks_rest = importlib.import_module("pwnproxy.transport.rest.tasks")
        asyncio.run(
            tasks_rest._launch_task_runner(
                "cartographer",
                config,
                task_id,
                strict_app.task_store,
                SimpleNamespace(app=app),  # type: ignore[arg-type]
            )
        )
        task = asyncio.run(strict_app.task_store.get(task_id))
        assert task["status"] == "completed", task.get("error")
        assert strict_app.fetch_calls == []
        assert task["result"]["static_assets_skipped"] == {"scope_off": 1}
        assert task["result"]["static_assets_fetched"] == 0


# ── 3. POST /tasks is not a cartographer ingress ────────────────────────────


class TestTaskRouteRejectsCartographer:
    """``POST /tasks`` rejects ``type="cartographer"`` at the request model.

    The task-creation model only knows ``scan``/``intruder``/``repeater``:
    ``POST /tasks`` was never a cartographer ingress (the 422 is raised by
    ``TaskCreateRequest.type_must_be_valid`` before the route body runs),
    whatever the token — a refusal leaves zero task rows behind.
    """

    @pytest.mark.parametrize("as_agent", [True, False])
    def test_cartographer_type_on_tasks_is_422_and_creates_no_row(
        self, strict_app, agent_client, as_agent
    ):
        client = agent_client if as_agent else strict_app.client
        if as_agent:
            agent_client.__enter__()
        try:
            resp = client.post(
                "/api/v1/tasks", json={"type": "cartographer", "config": {}}
            )
        finally:
            if as_agent:
                agent_client.__exit__(None, None, None)
        assert resp.status_code == 422
        body = resp.json()
        assert list(body) == ["detail"]
        (entry,) = body["detail"]
        assert (entry["type"], entry["loc"], entry["input"]) == (
            "value_error",
            ["body", "type"],
            "cartographer",
        )
        # The set's order in the message is hash-randomized across processes,
        # so compare the leading wording and the three allowed types.
        msg = entry["msg"]
        assert msg.startswith("Value error, type must be one of {"), msg
        assert set(msg[msg.index("{") + 1 : msg.index("}")].split(", ")) == {
            "'scan'",
            "'intruder'",
            "'repeater'",
        }
        assert _task_count(strict_app.task_store) == 0
