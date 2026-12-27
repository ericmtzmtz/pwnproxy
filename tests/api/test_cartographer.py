"""REST contract tests for ``/api/v1/cartographer/*`` (Lote 3A).

Covers the frozen contract (D11) of the two cartographer endpoints:

- ``GET /api/v1/cartographer/map`` before any run answers ``200`` with
  ``has_run: false`` and empty lists — an empty map is a valid state.
- ``POST /api/v1/cartographer/run`` answers ``202`` with ``task_id`` +
  ``"queued"``, the task reaches ``completed`` through the shared runner and
  the persisted map exposes every section (endpoints, ghost fields,
  websockets) with the ``risk``/``host``/``limit``/``offset``/``run_id``
  filters; invalid query params and body bounds answer ``422``.
- ``503`` when the cartographer (or traffic) engine is not available.

The happy-path run is a real end-to-end pass: a temporary ``traffic.db`` is
seeded with a JS bundle + a 403 blocked route + a POST/GET ghost-field pair,
the task runs through the API's own runner and the map is read back through
the endpoint.
"""

from __future__ import annotations

import asyncio
import time
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import sessionmaker

from pwnproxy.services.cartographer.schemas import CartographerRunSummary, EndpointEntry
from pwnproxy.services.cartographer.storage import CartographerStorage
from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.services.session.store import TaskStore
from pwnproxy.shared.db import Base as CoreBase
from pwnproxy.shared.db import FlowRecord
from pwnproxy.shared.hooks import HookBus
from pwnproxy.shared.task_model import create_task_engine, init_task_db
from pwnproxy.transport.rest.app import app

#: One shadow route (absolute URL -> host resolved) + one WebSocket route.
JS_BUNDLE = (
    'fetch("https://app.example.com/api/admin/panel", {method: "GET"});\n'
    'const socket = new WebSocket("wss://app.example.com/live");\n'
)


def _scenario_flows() -> list[dict]:
    """The proven cartographer scenario: bundle + 403 + ghost-field pair."""
    return [
        {
            "method": "GET",
            "url": "https://app.example.com/static/app.js",
            "request_headers": {},
            "status_code": 200,
            "response_headers": {"Content-Type": "application/javascript"},
            "response_body": JS_BUNDLE.encode(),
            "response_body_truncated": False,
        },
        {
            "method": "GET",
            "url": "https://app.example.com/api/secret",
            "request_headers": {},
            "status_code": 403,
            "response_headers": {},
            "response_body": b"",
            "response_body_truncated": False,
        },
        {
            "method": "POST",
            "url": "https://app.example.com/api/user",
            "request_headers": {"Content-Type": "application/json"},
            "request_body": b'{"name": "x"}',
            "status_code": 200,
            "response_headers": {"Content-Type": "application/json"},
            "response_body": b'{"ok": true}',
            "response_body_truncated": False,
        },
        {
            "method": "GET",
            "url": "https://app.example.com/api/user",
            "request_headers": {},
            "status_code": 200,
            "response_headers": {"Content-Type": "application/json"},
            "response_body": b'{"name": "x", "institutionAdmin": true}',
            "response_body_truncated": False,
        },
    ]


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


def _wait_for_task(client, task_id: str, timeout_s: float = 30.0) -> dict:
    """Poll ``GET /api/v1/tasks/{id}`` until the task reaches a terminal state."""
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
def cartographer_app(api_client, tmp_path):
    """Mount a session manager + real engines + TaskStore on the API app.

    The engines are real SQLite files under ``tmp_path`` and the task store
    is the production ``TaskStore``: the run dispatched by ``POST /run`` is
    the same coroutine the CLI/MCP would trigger.
    """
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
        yield SimpleNamespace(
            client=client,
            sm=sm,
            tmp_path=tmp_path,
            task_store=task_store,
            hook_bus=app.state.hook_bus,
            traffic_engine=traffic_engine,
            cartographer_engine=cartographer_engine,
        )

    asyncio.run(traffic_engine.dispose())
    asyncio.run(cartographer_engine.dispose())
    asyncio.run(task_engine.dispose())
    for attribute in ("session_manager", "hook_bus", "llm_client",
                      "cartographer_engine", "traffic_engine", "task_store"):
        if hasattr(app.state, attribute):
            delattr(app.state, attribute)


class TestMapBeforeAnyRun:
    def test_empty_map_is_200_not_an_error(self, cartographer_app):
        resp = cartographer_app.client.get("/api/v1/cartographer/map")
        assert resp.status_code == 200
        body = resp.json()
        assert body["has_run"] is False
        assert body["run_id"] is None
        assert body["summary"] is None
        for section in ("endpoints", "ghost_fields", "chunks", "websockets", "boundaries"):
            assert body[section] == []
        # D13: no run -> the seven counters exist at zero; the legacy flag is gone.
        assert body["category_counts"] == {
            "in_scope": 0,
            "related": 0,
            "unknown": 0,
            "third_party": 0,
            "static": 0,
            "noise": 0,
            "out_of_scope": 0,
        }
        assert "excluded_legacy_runs" not in body


class TestRunEndToEnd:
    def test_run_completes_and_map_exposes_every_section(self, cartographer_app):
        client = cartographer_app.client
        asyncio.run(_seed_traffic(cartographer_app.traffic_engine, _scenario_flows()))

        resp = client.post("/api/v1/cartographer/run", json={})
        assert resp.status_code == 202, resp.text
        body = resp.json()
        assert body["status"] == "queued"
        assert body["task_id"]

        task = _wait_for_task(client, body["task_id"])
        assert task["status"] == "completed", task.get("error")

        m = client.get("/api/v1/cartographer/map").json()
        assert m["has_run"] is True
        run_id = m["run_id"]
        assert run_id

        # section=endpoints: the shadow route and the 403-blocked route.
        m = client.get("/api/v1/cartographer/map", params={"section": "endpoints"}).json()
        paths = {ep["path_template"] for ep in m["endpoints"]}
        assert "/api/admin/panel" in paths  # shadow (referenced, never requested)
        assert "/api/secret" in paths  # blocked (403 in traffic)

        # risk=high: only the blocked route.
        m = client.get(
            "/api/v1/cartographer/map", params={"section": "endpoints", "risk": "high"}
        ).json()
        assert {ep["path_template"] for ep in m["endpoints"]} == {"/api/secret"}

        # host filter: the whole scenario lives on app.example.com.
        m = client.get(
            "/api/v1/cartographer/map", params={"section": "endpoints", "host": "app.example.com"}
        ).json()
        assert m["endpoints"]
        assert all(ep["host"] == "app.example.com" for ep in m["endpoints"])
        m = client.get(
            "/api/v1/cartographer/map", params={"section": "endpoints", "host": "nowhere.example"}
        ).json()
        assert m["endpoints"] == []

        # section=ghost_fields: the unsent entity field from the POST/GET pair.
        m = client.get("/api/v1/cartographer/map", params={"section": "ghost_fields"}).json()
        ghost = next(
            g for g in m["ghost_fields"] if g["field_key"] == "institutionAdmin"
        )
        assert ghost["classification"] == "high"

        # section=websockets: the bundle's wss route.
        m = client.get("/api/v1/cartographer/map", params={"section": "websockets"}).json()
        assert len(m["websockets"]) == 1
        assert m["websockets"][0]["url_template"] == "wss://app.example.com/live"

        # Pagination against the full ordered list (same ordering rule).
        full = client.get(
            "/api/v1/cartographer/map", params={"section": "endpoints", "limit": 1000}
        ).json()["endpoints"]
        assert len(full) >= 2
        first_page = client.get(
            "/api/v1/cartographer/map", params={"section": "endpoints", "limit": 1, "offset": 0}
        ).json()["endpoints"]
        assert len(first_page) == 1
        assert first_page[0] == full[0]
        past_end = client.get(
            "/api/v1/cartographer/map",
            params={"section": "endpoints", "limit": 1, "offset": len(full)},
        ).json()["endpoints"]
        assert past_end == []

        # Explicit run_id round-trips; an unknown id is the empty envelope.
        m = client.get("/api/v1/cartographer/map", params={"run_id": run_id}).json()
        assert (m["has_run"], m["run_id"]) == (True, run_id)
        m = client.get("/api/v1/cartographer/map", params={"run_id": "no-such-run"}).json()
        assert m["has_run"] is False
        assert m["run_id"] is None


def _categorized_endpoint(path: str, category: str, *, host: str = "app.example.com") -> EndpointEntry:
    return EndpointEntry(
        kind="shadow",
        method="GET",
        host=host,
        path_template=path,
        risk="medium",
        category=category,
        host_source="literal",
    )


def _seed_categorized_map(engine) -> None:
    """4 in_scope + 2 third_party + 1 static + 1 noise (D13 fixture)."""
    entries = [
        *[_categorized_endpoint(f"/api/scope-{index}", "in_scope") for index in range(4)],
        *[_categorized_endpoint(f"/api/ext-{index}", "third_party", host="other.test") for index in range(2)],
        _categorized_endpoint("/static/app.js", "static"),
        _categorized_endpoint("/api/bad path", "noise"),
    ]
    storage = CartographerStorage(engine)

    async def _seed() -> None:
        await storage.create_table()
        await storage.save_run(
            CartographerRunSummary(run_id="run-1", session_id="demo", status="completed"),
            endpoints=entries,
        )

    asyncio.run(_seed())


class TestCategoryContract:
    """D13: ``category`` / ``include_hidden`` / ``category_counts`` over REST."""

    def test_category_and_include_hidden_reach_the_storage(self, cartographer_app, monkeypatch):
        captured: list[dict] = []
        original = CartographerStorage.get_map

        async def _spy(self, **kwargs):
            captured.append(kwargs)
            return await original(self, **kwargs)

        monkeypatch.setattr(CartographerStorage, "get_map", _spy)

        resp = cartographer_app.client.get(
            "/api/v1/cartographer/map",
            params={
                "section": "endpoints",
                "category": "third_party",
                "include_hidden": "true",
                "host": "other.test",
                "limit": 5,
            },
        )

        assert resp.status_code == 200, resp.text
        assert captured == [
            {
                "section": "endpoints",
                "risk": None,
                "host": "other.test",
                "category": "third_party",
                "include_hidden": True,
                "limit": 5,
                "offset": 0,
                "run_id": None,
                "session_id": "demo",
            }
        ]

    def test_invalid_category_is_400_in_words_not_500(self, cartographer_app):
        resp = cartographer_app.client.get(
            "/api/v1/cartographer/map", params={"category": "banana"}
        )
        assert resp.status_code == 400
        assert resp.json() == {
            "detail": (
                "category must be one of: in_scope, related, unknown, "
                "third_party, static, noise, out_of_scope"
            )
        }

    def test_hidden_excluded_by_default_and_counted(self, cartographer_app):
        _seed_categorized_map(cartographer_app.cartographer_engine)
        client = cartographer_app.client

        default = client.get("/api/v1/cartographer/map", params={"section": "endpoints"})
        assert default.status_code == 200
        body = default.json()
        assert len(body["endpoints"]) == 4
        assert {ep["category"] for ep in body["endpoints"]} == {"in_scope"}
        assert body["category_counts"] == {
            "in_scope": 4,
            "related": 0,
            "unknown": 0,
            "third_party": 2,
            "static": 1,
            "noise": 1,
            "out_of_scope": 0,
        }

        all_rows = client.get(
            "/api/v1/cartographer/map",
            params={"section": "endpoints", "include_hidden": "true"},
        ).json()
        assert len(all_rows["endpoints"]) == 8
        assert all_rows["category_counts"] == body["category_counts"]

        explicit = client.get(
            "/api/v1/cartographer/map",
            params={"section": "endpoints", "category": "third_party"},
        ).json()
        assert [ep["category"] for ep in explicit["endpoints"]] == ["third_party", "third_party"]
        # Explicit category still counts every row (category/include_hidden
        # never alter category_counts).
        assert explicit["category_counts"] == body["category_counts"]

        limited = client.get(
            "/api/v1/cartographer/map",
            params={"section": "endpoints", "limit": 2},
        ).json()
        assert len(limited["endpoints"]) == 2
        assert {ep["category"] for ep in limited["endpoints"]} == {"in_scope"}

    def test_rows_carry_new_fields_without_bundle_offset(self, cartographer_app):
        _seed_categorized_map(cartographer_app.cartographer_engine)

        body = cartographer_app.client.get(
            "/api/v1/cartographer/map",
            params={"section": "endpoints", "include_hidden": "true"},
        ).json()

        assert "excluded_legacy_runs" not in body
        for row in body["endpoints"]:
            assert row["category"] in {
                "in_scope",
                "related",
                "unknown",
                "third_party",
                "static",
                "noise",
                "out_of_scope",
            }
            assert isinstance(row["host_source"], str)
            assert isinstance(row["candidate_hosts"], list)
            assert "bundle_offset" not in row
        assert next(ep for ep in body["endpoints"] if ep["category"] == "in_scope")[
            "candidate_hosts"
        ] == ["app.example.com"]


class TestValidation:
    def test_invalid_section_is_422(self, cartographer_app):
        resp = cartographer_app.client.get(
            "/api/v1/cartographer/map", params={"section": "invalid"}
        )
        assert resp.status_code == 422

    def test_unknown_risk_is_422(self, cartographer_app):
        resp = cartographer_app.client.get(
            "/api/v1/cartographer/map", params={"risk": "critical"}
        )
        assert resp.status_code == 422

    def test_pagination_bounds_are_422(self, cartographer_app):
        assert cartographer_app.client.get(
            "/api/v1/cartographer/map", params={"limit": 0}
        ).status_code == 422
        assert cartographer_app.client.get(
            "/api/v1/cartographer/map", params={"limit": 1001}
        ).status_code == 422
        assert cartographer_app.client.get(
            "/api/v1/cartographer/map", params={"offset": -1}
        ).status_code == 422

    @pytest.mark.parametrize(
        "payload",
        [
            {"max_llm_slices": 999},
            {"max_llm_slices": 0},
            {"max_static_requests": 101},
            {"max_static_requests": 0},
        ],
    )
    def test_run_body_bounds_are_422(self, cartographer_app, payload):
        resp = cartographer_app.client.post("/api/v1/cartographer/run", json=payload)
        assert resp.status_code == 422, resp.text


class TestEngineAvailability:
    def test_missing_cartographer_engine_is_503(self, cartographer_app):
        cartographer_app.sm.get_cartographer_engine.return_value = None
        resp = cartographer_app.client.post("/api/v1/cartographer/run", json={})
        assert resp.status_code == 503
        assert resp.json() == {"detail": "Cartographer storage engine not available"}
        resp = cartographer_app.client.get("/api/v1/cartographer/map")
        assert resp.status_code == 503
        assert resp.json() == {"detail": "Cartographer storage engine not available"}

    def test_missing_traffic_engine_is_503(self, cartographer_app):
        cartographer_app.sm.get_traffic_engine.return_value = None
        resp = cartographer_app.client.post("/api/v1/cartographer/run", json={})
        assert resp.status_code == 503
        assert resp.json() == {"detail": "Cartographer storage engine not available"}

    def test_map_without_session_manager_uses_app_state_engines(self, cartographer_app):
        """With no session manager the endpoint reads ``app.state`` directly."""
        engine = create_async_engine(
            f"sqlite+aiosqlite:///{(cartographer_app.tmp_path / 'loose.db').as_posix()}"
        )
        app.state.cartographer_engine = engine
        del app.state.session_manager
        try:
            resp = cartographer_app.client.get("/api/v1/cartographer/map")
            assert resp.status_code == 200
            assert resp.json()["has_run"] is False
        finally:
            asyncio.run(engine.dispose())
            del app.state.cartographer_engine
            app.state.session_manager = cartographer_app.sm

class TestCanTargetContract:
    """`can_target` is published by REST for concrete and placeholder hosts alike."""

    def test_rows_publish_can_target(self, cartographer_app):
        storage = CartographerStorage(cartographer_app.cartographer_engine)

        async def _seed() -> None:
            await storage.create_table()
            await storage.save_run(
                CartographerRunSummary(
                    run_id="run-1", session_id="demo", status="completed"
                ),
                endpoints=[
                    _categorized_endpoint("/api/a", "in_scope", host="app.acme.example"),
                    _categorized_endpoint(
                        "/api/b", "in_scope", host="api.acme.example:8443"
                    ),
                    _categorized_endpoint("/api/c", "unknown", host="www.{param}"),
                    _categorized_endpoint(
                        "/api/d", "unknown", host="api{param}.acme.example"
                    ),
                    _categorized_endpoint(
                        "/api/e", "in_scope", host="{param}.app.acme.example"
                    ),
                    EndpointEntry(
                        kind="shadow",
                        method="GET",
                        host="",
                        path_template="/api/f",
                        category="unknown",
                        host_source="",
                    ),
                ],
            )

        asyncio.run(_seed())
        body = cartographer_app.client.get(
            "/api/v1/cartographer/map",
            params={"section": "endpoints", "include_hidden": "true"},
        ).json()
        assert body["endpoints"] and {
            row["host"]: row["can_target"] for row in body["endpoints"]
        } == {
            "app.acme.example": True,
            "api.acme.example:8443": True,
            "www.{param}": False,
            "api{param}.acme.example": False,
            "{param}.app.acme.example": False,
            "": False,
        }
