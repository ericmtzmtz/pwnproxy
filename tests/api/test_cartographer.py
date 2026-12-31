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

from pwnproxy.services.cartographer.schemas import (
    CartographerRunSummary,
    EndpointEntry,
    GhostFieldEntry,
)
from pwnproxy.services.cartographer.storage import CartographerStorage, DiscardORM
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
        # D13/D20: no run -> the eight counters exist at zero; the legacy flag
        # is gone and the kind counters are 0 too.
        assert body["category_counts"] == {
            "in_scope": 0,
            "related": 0,
            "unknown": 0,
            "third_party": 0,
            "static": 0,
            "noise": 0,
            "out_of_scope": 0,
            "unconfirmed": 0,
        }
        assert body["kind_counts"] == {"shadow": 0, "blocked": 0, "observed": 0}
        assert (
            body["discarded_count"],
            body["discarded_new_count"],
            body["discarded_ghost_fields_count"],
        ) == (0, 0, 0)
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
                "kind": None,
                "host": "other.test",
                "category": "third_party",
                "include_hidden": True,
                "include_discarded": False,
                "limit": 5,
                "offset": 0,
                "run_id": None,
                "session_id": "demo",
                "tested": None,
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
                "third_party, static, noise, out_of_scope, unconfirmed"
            )
        }

    def test_invalid_kind_is_400_in_words_on_both_routes(self, cartographer_app):
        # ``observed`` joined the vocabulary with D20, so the invalid probe is
        # a value the table never had.
        for path in ("/api/v1/cartographer/map", "/api/v1/cartographer/tree"):
            resp = cartographer_app.client.get(path, params={"kind": "banana"})
            assert resp.status_code == 400, path
            assert resp.json() == {
                "detail": "kind must be one of: shadow, blocked, observed"
            }, path

    def test_empty_kind_is_400_like_empty_category_today(self, cartographer_app):
        """``?kind=`` (empty) is an unknown value, not "no filter"."""
        for path in ("/api/v1/cartographer/map", "/api/v1/cartographer/tree"):
            resp = cartographer_app.client.get(path, params={"kind": ""})
            assert resp.status_code == 400, path
            assert resp.json() == {
                "detail": "kind must be one of: shadow, blocked, observed"
            }, path

    def test_kind_filters_rows_on_both_routes_without_a_spy(self, cartographer_app):
        """D20 over REST, no spies: one visible ``blocked`` (403) and one
        visible ``shadow`` row. ``kind=blocked`` returns only the first on
        ``/map`` and on ``/tree`` (root ``endpoint_count`` and the opened
        node's rows); ``kind_counts`` carries both kinds and never moves
        with ``kind``."""
        entries = [
            _tree_entry("/api/denied", risk="high", kind="blocked", statuses=[403], hit_count=1),
            # Distinct first segments so neither row becomes a path node:
            # both ride in the HOST node's ``endpoints``.
            _tree_entry(
                "/other/seen-in-js",
                source_asset="https://app.acme.example/app.js",
            ),
        ]
        storage = CartographerStorage(cartographer_app.cartographer_engine)

        async def _seed() -> None:
            await storage.create_table()
            await storage.save_run(
                CartographerRunSummary(run_id="run-1", session_id="demo", status="completed"),
                endpoints=entries,
            )

        asyncio.run(_seed())
        client = cartographer_app.client

        # -- /map ---------------------------------------------------------
        plain = client.get(
            "/api/v1/cartographer/map", params={"section": "endpoints"}
        ).json()
        blocked = client.get(
            "/api/v1/cartographer/map",
            params={"section": "endpoints", "kind": "blocked"},
        ).json()
        shadow = client.get(
            "/api/v1/cartographer/map",
            params={"section": "endpoints", "kind": "shadow"},
        ).json()
        assert [ep["path_template"] for ep in plain["endpoints"]] == [
            "/api/denied",
            "/other/seen-in-js",
        ]
        assert [ep["path_template"] for ep in blocked["endpoints"]] == ["/api/denied"]
        assert [ep["path_template"] for ep in shadow["endpoints"]] == [
            "/other/seen-in-js"
        ]
        assert plain["kind_counts"] == {"shadow": 1, "blocked": 1, "observed": 0}
        assert blocked["kind_counts"] == plain["kind_counts"]
        assert shadow["kind_counts"] == plain["kind_counts"]

        # -- /tree ----------------------------------------------------------
        root = client.get("/api/v1/cartographer/tree").json()
        root_blocked = client.get(
            "/api/v1/cartographer/tree", params={"kind": "blocked"}
        ).json()
        assert root["kind_counts"] == {"shadow": 1, "blocked": 1, "observed": 0}
        assert root_blocked["kind_counts"] == root["kind_counts"]
        assert sum(child["endpoint_count"] for child in root["children"]) == 2
        assert sum(child["endpoint_count"] for child in root_blocked["children"]) == 1

        category = client.get(
            "/api/v1/cartographer/tree", params={"node": "in_scope"}
        ).json()
        host_id = category["children"][0]["id"]
        opened = client.get(
            "/api/v1/cartographer/tree", params={"node": host_id}
        ).json()
        assert {row["path_template"] for row in opened["endpoints"]} == {
            "/api/denied",
            "/other/seen-in-js",
        }
        opened_blocked = client.get(
            "/api/v1/cartographer/tree",
            params={"node": host_id, "kind": "blocked"},
        ).json()
        assert [row["path_template"] for row in opened_blocked["endpoints"]] == [
            "/api/denied"
        ]
        assert opened_blocked["kind_counts"] == opened["kind_counts"]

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
            "unconfirmed": 0,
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


# ── D17 (J1): GET /api/v1/cartographer/tree ─────────────────────────────────


def _tree_entry(
    path: str,
    category: str = "in_scope",
    *,
    host: str = "app.acme.example",
    risk: str = "medium",
    kind: str = "shadow",
    method: str = "GET",
    host_source: str = "literal",
    statuses: list[int] | None = None,
    hit_count: int = 0,
    source_asset: str = "",
    query_keys: list[str] | None = None,
    operation_key: str = "",
) -> EndpointEntry:
    return EndpointEntry(
        kind=kind,  # type: ignore[arg-type]
        method=method,
        host=host,
        path_template=path,
        operation_key=operation_key,
        source_asset=source_asset,
        risk=risk,  # type: ignore[arg-type]
        query_keys=list(query_keys or []),
        observed_statuses=list(statuses or []),
        hit_count=hit_count,
        category=category,
        host_source=host_source,
    )


def _seed_tree_map(engine) -> None:
    entries = [
        _tree_entry(
            "/api/v1/users",
            risk="high",
            method="POST",
            operation_key="createUser",
            statuses=[200],
            hit_count=3,
            source_asset="https://app.acme.example/main.js",
            query_keys=["user_id"],
        ),
        _tree_entry(
            "/api/v1/users/{id}",
            query_keys=["user_id"],
        ),
        _tree_entry(
            "/api/secret",
            risk="high",
            # D20: a ``shadow`` 404-only row is mentioned by a script and stays
            # visible (a 404-only row with no script mention is hidden as
            # ``unconfirmed``).
            kind="shadow",
            statuses=[404],
        ),
        _tree_entry("/embed", "related", host="www.{param}.acme.example"),
        _tree_entry("/bare", "unknown", host="", risk="low"),
        _tree_entry("/vendor/x", "third_party", host="cdn.globex.test", risk="low"),
    ]
    storage = CartographerStorage(engine)

    async def _seed() -> None:
        await storage.create_table()
        await storage.save_run(
            CartographerRunSummary(run_id="run-1", session_id="demo", status="completed"),
            endpoints=entries,
        )

    asyncio.run(_seed())


def _add_discard(
    engine,
    *,
    host: str,
    path_prefix: str = "",
    status: str = "active",
    reason: str = "static_content",
    decided_run_id: str | None = "run-1",
) -> None:
    """Insert one discard through the ORM (J2a has no creation route yet)."""
    factory = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    decided = status != "proposed"

    async def _add() -> None:
        async with factory() as session:
            session.add(
                DiscardORM(
                    host=host,
                    path_prefix=path_prefix,
                    reason=reason,
                    detail="",
                    status=status,
                    created_by="user" if decided else "agent",
                    decided_by="user" if decided else None,
                    created_at="2026-12-27T00:00:00+00:00",
                    decided_at="2026-12-27T00:00:00+00:00" if decided else None,
                    decided_run_id=decided_run_id if decided else None,
                    rows_at_decision=None,
                )
            )
            await session.commit()

    asyncio.run(_add())


EMPTY_TREE_CONNECTIONS = {
    "source_assets": [],
    "entities": [],
    "shared_id_keys": [],
    "totals": {"source_assets": 0, "entities": 0, "shared_id_keys": 0},
}


class TestTreeEndpoint:
    def test_empty_tree_before_any_run_is_200(self, cartographer_app):
        resp = cartographer_app.client.get("/api/v1/cartographer/tree")
        assert resp.status_code == 200
        assert resp.json() == {
            "has_run": False,
            "run_id": None,
            "category_counts": {
                "in_scope": 0,
                "related": 0,
                "unknown": 0,
                "third_party": 0,
                "static": 0,
                "noise": 0,
                "out_of_scope": 0,
                "unconfirmed": 0,
            },
            "kind_counts": {"shadow": 0, "blocked": 0, "observed": 0},
            "node": None,
            "children": [],
            "total_children": 0,
            "endpoints": [],
            "total_endpoints": 0,
            "connections": EMPTY_TREE_CONNECTIONS,
            "trail": [],
            "discarded_count": 0,
            "discarded_new_count": 0,
            "tested_count": None,
            "tested_since": None,
            "tested_truncated": None,
        }

    def test_unknown_run_id_is_the_empty_tree(self, cartographer_app):
        _seed_tree_map(cartographer_app.cartographer_engine)
        resp = cartographer_app.client.get(
            "/api/v1/cartographer/tree", params={"run_id": "no-such-run"}
        )
        assert resp.status_code == 200
        body = resp.json()
        assert (body["has_run"], body["run_id"]) == (False, None)
        assert body["children"] == []
        assert body["category_counts"]["in_scope"] == 0

    def test_root_level_categories_hidden_and_counts(self, cartographer_app):
        _seed_tree_map(cartographer_app.cartographer_engine)
        client = cartographer_app.client

        resp = client.get("/api/v1/cartographer/tree")
        assert resp.status_code == 200
        body = resp.json()
        assert body["has_run"] is True
        assert body["run_id"] == "run-1"
        assert body["node"] is None
        assert body["endpoints"] == []
        assert body["total_endpoints"] == 0
        assert body["connections"] == EMPTY_TREE_CONNECTIONS
        assert body["category_counts"] == {
            "in_scope": 3,
            "related": 1,
            "unknown": 1,
            "third_party": 1,
            "static": 0,
            "noise": 0,
            "out_of_scope": 0,
            "unconfirmed": 0,
        }
        # kind_counts is the same request without kind: the hidden third_party
        # row is not counted here (category_counts does count it).
        assert body["kind_counts"] == {"shadow": 5, "blocked": 0, "observed": 0}
        assert (body["discarded_count"], body["discarded_new_count"]) == (0, 0)
        assert [child["id"] for child in body["children"]] == [
            "in_scope",
            "related",
            "unknown",
        ]
        assert body["total_children"] == 3
        in_scope = body["children"][0]
        assert in_scope == {
            "id": "in_scope",
            "level": "category",
            "label": "in_scope",
            "llm_label": None,
            "category": "in_scope",
            "host": "",
            "path_prefix": "",
            "endpoint_count": 3,
            "tested_count": 0,
            "not_found_only_count": 1,
            "kind_counts": {"shadow": 3, "blocked": 0, "observed": 0},
            "risk_counts": {"high": 2, "medium": 1, "low": 0},
            "expandable": True,
            "discard": None,
        }

        hidden = client.get(
            "/api/v1/cartographer/tree", params={"include_hidden": "true"}
        ).json()
        assert [child["id"] for child in hidden["children"]] == [
            "in_scope",
            "related",
            "unknown",
            "third_party",
        ]
        assert hidden["category_counts"] == body["category_counts"]

    def test_root_sum_equals_the_map_endpoint_total_with_filters(self, cartographer_app):
        _seed_tree_map(cartographer_app.cartographer_engine)
        client = cartographer_app.client

        for params in (
            {},
            {"risk": "high"},
            {"host": "www.{param}.acme.example"},
            {"include_hidden": "true"},
            {"category": "third_party"},
            {"risk": "low", "include_hidden": "true"},
        ):
            tree = client.get(
                "/api/v1/cartographer/tree", params={"limit": 1000, **params}
            ).json()
            mapped = client.get(
                "/api/v1/cartographer/map",
                params={"section": "endpoints", "limit": 1000, **params},
            ).json()
            assert (
                sum(child["endpoint_count"] for child in tree["children"])
                == len(mapped["endpoints"])
            ), params
            assert tree["category_counts"] == mapped["category_counts"], params

    def test_walks_the_returned_ids_down_to_the_endpoint_rows(self, cartographer_app):
        _seed_tree_map(cartographer_app.cartographer_engine)
        client = cartographer_app.client

        def _get(**params):
            resp = client.get("/api/v1/cartographer/tree", params=params)
            assert resp.status_code == 200, resp.text
            return resp.json()

        category = _get(node="in_scope")
        assert category["node"]["id"] == "in_scope"
        assert [child["label"] for child in category["children"]] == ["app.acme.example"]

        host = _get(node=category["children"][0]["id"])
        assert host["node"]["label"] == "app.acme.example"
        assert host["node"]["level"] == "host"
        assert [child["label"] for child in host["children"]] == ["/api"]
        assert host["connections"]["source_assets"] == [
            {
                "asset": "https://app.acme.example/main.js",
                "loaded_from": None,
                "endpoint_count": 1,
            }
        ]
        assert host["connections"]["totals"] == {
            "source_assets": 1,
            "entities": 0,
            "shared_id_keys": 0,
        }

        api = _get(node=host["children"][0]["id"])
        assert api["node"]["level"] == "path"
        assert api["node"]["path_prefix"] == "/api"
        # The single-row /api/secret branch is exposed here; /api/v1 has one
        # child (/users) and no own rows, so the chain compresses to it.
        assert [ep["path_template"] for ep in api["endpoints"]] == ["/api/secret"]
        assert api["endpoints"][0]["observed_statuses"] == [404]
        assert [child["label"] for child in api["children"]] == ["/api/v1/users"]

        users = _get(node=api["children"][0]["id"])
        assert users["node"]["path_prefix"] == "/api/v1/users"
        assert users["children"] == []
        assert [ep["path_template"] for ep in users["endpoints"]] == [
            "/api/v1/users",
            "/api/v1/users/{id}",
        ]
        assert users["endpoints"][0] == {
            "kind": "shadow",
            "risk": "high",
            "category": "in_scope",
            "evidence": "confirmed",
            "in_js": True,
            "method": "POST",
            "host": "app.acme.example",
            "path_template": "/api/v1/users",
            "operation_key": "createUser",
            "observed_statuses": [200],
            "hit_count": 3,
            "can_target": True,
            "access_varies": False,
            "source_asset": "https://app.acme.example/main.js",
            "candidate_hosts": ["app.acme.example"],
            "discarded": False,
            "discard": None,
            "node": None,
            "tested": None,
        }

    def test_param_host_and_empty_host_nodes_round_trip(self, cartographer_app):
        _seed_tree_map(cartographer_app.cartographer_engine)
        client = cartographer_app.client

        related = client.get("/api/v1/cartographer/tree", params={"node": "related"}).json()
        param_child = related["children"][0]
        assert param_child["host"] == "www.{param}.acme.example"
        opened = client.get(
            "/api/v1/cartographer/tree", params={"node": param_child["id"]}
        ).json()
        assert opened["node"]["host"] == "www.{param}.acme.example"
        assert [ep["path_template"] for ep in opened["endpoints"]] == ["/embed"]
        assert opened["endpoints"][0]["can_target"] is False

        unknown = client.get(
            "/api/v1/cartographer/tree", params={"node": "unknown"}
        ).json()
        empty_child = unknown["children"][0]
        assert (empty_child["label"], empty_child["host"]) == ("(no host)", "")
        bare = client.get(
            "/api/v1/cartographer/tree", params={"node": empty_child["id"]}
        ).json()
        assert bare["node"]["label"] == "(no host)"
        assert [ep["path_template"] for ep in bare["endpoints"]] == ["/bare"]

    def test_explicit_run_id_tree(self, cartographer_app):
        _seed_tree_map(cartographer_app.cartographer_engine)
        body = cartographer_app.client.get(
            "/api/v1/cartographer/tree", params={"run_id": "run-1"}
        ).json()
        assert (body["has_run"], body["run_id"]) == (True, "run-1")
        assert body["category_counts"]["in_scope"] == 3

    def test_well_formed_missing_node_is_404(self, cartographer_app):
        _seed_tree_map(cartographer_app.cartographer_engine)
        client = cartographer_app.client
        for node in (
            "in_scope|nowhere.acme.example",
            "in_scope|app.acme.example|/nope",
            "related|app.acme.example",
            # Syntactically valid, at the depth cap (32 segments): 404, never 500.
            "in_scope|app.acme.example|/" + "/".join(["x"] * 32),
        ):
            resp = client.get("/api/v1/cartographer/tree", params={"node": node})
            assert resp.status_code == 404, node
            assert resp.json() == {"detail": "node not found"}

    @pytest.mark.parametrize(
        "node",
        [
            "banana",
            "in_scope|app.acme.example|/api|extra",
            "in_scope|app.acme.example|api",
            "in_scope|app.acme.example|/api/",
            "in_scope' OR 1=1",
            "<script>alert(1)</script>",
            "in_scope|app.acme.example|" + "x" * 5000,
            # One segment past the D17.1 depth cap: malformed, never 404/500.
            "in_scope|app.acme.example|/" + "/".join(["x"] * 33),
        ],
    )
    def test_malformed_node_is_400_never_500(self, cartographer_app, node):
        _seed_tree_map(cartographer_app.cartographer_engine)
        resp = cartographer_app.client.get(
            "/api/v1/cartographer/tree", params={"node": node}
        )
        assert resp.status_code == 400, node
        assert "Traceback" not in resp.text
        assert "banana" not in resp.text
        assert "OR 1=1" not in resp.text

    def test_invalid_category_is_400_in_words(self, cartographer_app):
        resp = cartographer_app.client.get(
            "/api/v1/cartographer/tree", params={"category": "banana"}
        )
        assert resp.status_code == 400
        assert resp.json() == {
            "detail": (
                "category must be one of: in_scope, related, unknown, "
                "third_party, static, noise, out_of_scope, unconfirmed"
            )
        }

    def test_pagination_bounds_and_risk_validation_are_422(self, cartographer_app):
        client = cartographer_app.client
        assert client.get("/api/v1/cartographer/tree", params={"limit": 0}).status_code == 422
        assert client.get("/api/v1/cartographer/tree", params={"limit": 1001}).status_code == 422
        assert client.get("/api/v1/cartographer/tree", params={"offset": -1}).status_code == 422
        assert client.get("/api/v1/cartographer/tree", params={"risk": "critical"}).status_code == 422

    def test_pagination_returns_totals_before_paging(self, cartographer_app):
        _seed_tree_map(cartographer_app.cartographer_engine)
        body = cartographer_app.client.get(
            "/api/v1/cartographer/tree",
            params={"node": "in_scope|app.acme.example|/api/v1/users", "limit": 1},
        ).json()
        assert body["total_endpoints"] == 2
        assert len(body["endpoints"]) == 1
        assert body["endpoints"][0]["path_template"] == "/api/v1/users"

    def test_hidden_category_node_opens_with_only_its_returned_id(self, cartographer_app):
        """D17.2: opening a hidden-category node is the explicit request."""
        _seed_tree_map(cartographer_app.cartographer_engine)
        client = cartographer_app.client

        root = client.get("/api/v1/cartographer/tree")
        assert root.status_code == 200
        body = root.json()
        assert [child["id"] for child in body["children"]] == [
            "in_scope",
            "related",
            "unknown",
        ]
        assert body["category_counts"]["third_party"] == 1

        opened = client.get("/api/v1/cartographer/tree", params={"node": "third_party"})
        assert opened.status_code == 200
        category = opened.json()
        assert (category["node"]["id"], category["node"]["level"]) == (
            "third_party",
            "category",
        )
        assert [child["host"] for child in category["children"]] == ["cdn.globex.test"]

        host = client.get(
            "/api/v1/cartographer/tree",
            params={"node": category["children"][0]["id"]},
        )
        assert host.status_code == 200
        assert [ep["path_template"] for ep in host.json()["endpoints"]] == [
            "/vendor/x"
        ]

        explicit = client.get(
            "/api/v1/cartographer/tree",
            params={"node": "third_party", "include_hidden": "true"},
        )
        assert explicit.status_code == 200
        assert explicit.json() == category

    def test_hidden_node_keeps_filters_and_conflicting_category_is_404(
        self, cartographer_app
    ):
        _seed_tree_map(cartographer_app.cartographer_engine)
        client = cartographer_app.client

        conflict = client.get(
            "/api/v1/cartographer/tree",
            params={"node": "third_party", "category": "in_scope"},
        )
        assert conflict.status_code == 404
        assert conflict.json() == {"detail": "node not found"}

        low = client.get(
            "/api/v1/cartographer/tree",
            params={"node": "third_party", "risk": "low"},
        )
        assert low.status_code == 200
        assert [child["host"] for child in low.json()["children"]] == [
            "cdn.globex.test"
        ]

        high = client.get(
            "/api/v1/cartographer/tree",
            params={"node": "third_party", "risk": "high"},
        )
        assert high.status_code == 404
        assert high.json() == {"detail": "node not found"}

        wrong_host = client.get(
            "/api/v1/cartographer/tree",
            params={"node": "third_party", "host": "app.acme.example"},
        )
        assert wrong_host.status_code == 404
        assert wrong_host.json() == {"detail": "node not found"}


def _deep_segments(count: int) -> list[str]:
    return [f"s{index}" for index in range(1, count + 1)]


def _deep_path(segments: list[str]) -> str:
    return "/" + "/".join(segments)


def _seed_deep_tree_map(engine) -> None:
    shared = _deep_segments(1199)
    entries = [
        _tree_entry(_deep_path(shared + ["tail_a"])),
        _tree_entry(_deep_path(shared + ["tail_b"])),
    ]
    storage = CartographerStorage(engine)

    async def _seed() -> None:
        await storage.create_table()
        await storage.save_run(
            CartographerRunSummary(run_id="run-1", session_id="demo", status="completed"),
            endpoints=entries,
        )

    asyncio.run(_seed())


def _seed_kind_tree_map(engine) -> None:
    """Two rows under /api/v1 with different kinds (kind-filter trail tests)."""
    entries = [
        _tree_entry("/api/v1/users"),
        _tree_entry("/api/v1/admin", kind="blocked", statuses=[403]),
    ]
    storage = CartographerStorage(engine)

    async def _seed() -> None:
        await storage.create_table()
        await storage.save_run(
            CartographerRunSummary(run_id="run-1", session_id="demo", status="completed"),
            endpoints=entries,
        )

    asyncio.run(_seed())


def _seed_ghost_trails(engine) -> None:
    """Rows + ghost fields for the connection-trail tests.

    Two ghosts on the node ``in_scope|app.acme.example|/api/v1/users``:
    - ``org/plan``: the write side IS the opened node's own route; the read
      side has no row (null trail).
    - ``user/state``: the write side is the row-level branch below the node;
      the read side is a real route on another host.
    """
    entries = [
        _tree_entry("/api/v1/users", risk="high", method="POST", operation_key="createUser"),
        _tree_entry("/api/v1/users/{id}", query_keys=["user_id"]),
        _tree_entry("/v2/profile", host="api.acme.example", query_keys=["user_id"]),
    ]
    ghosts = [
        GhostFieldEntry(
            direction="unsent_entity_field",
            entity_family="org",
            write_method="PUT",
            write_host="app.acme.example",
            write_path_template="/api/v1/users",
            read_host="other.acme.example",
            read_path_template="/nowhere",
            field_key="plan",
            classification="high",
        ),
        GhostFieldEntry(
            direction="unsent_entity_field",
            entity_family="user",
            write_method="PUT",
            write_host="app.acme.example",
            write_path_template="/api/v1/users/{id}",
            read_host="api.acme.example",
            read_path_template="/v2/profile",
            field_key="state",
            classification="high",
        ),
    ]
    storage = CartographerStorage(engine)

    async def _seed() -> None:
        await storage.create_table()
        await storage.save_run(
            CartographerRunSummary(run_id="run-1", session_id="demo", status="completed"),
            endpoints=entries,
            ghost_fields=ghosts,
        )

    asyncio.run(_seed())


class TestTreeTrailAndFull:
    """``trail`` and ``full=true`` over the HTTP endpoint."""

    TREE_URL = "/api/v1/cartographer/tree"

    def _child_ids(self, client, node: str | None, **params) -> list[str]:
        """Collect every children page of one level (``limit=1`` forces pages)."""
        ids: list[str] = []
        offset = 0
        while True:
            query = {"limit": 1, "offset": offset, **params}
            if node is not None:
                query["node"] = node
            resp = client.get(self.TREE_URL, params=query)
            assert resp.status_code == 200
            body = resp.json()
            ids.extend(child["id"] for child in body["children"])
            offset += len(body["children"])
            if not body["children"] or offset >= body["total_children"]:
                return ids

    def test_trail_walks_from_the_root_through_children_over_http(self, cartographer_app):
        _seed_tree_map(cartographer_app.cartographer_engine)
        client = cartographer_app.client
        trail = [
            "in_scope",
            "in_scope|app.acme.example",
            "in_scope|app.acme.example|/api",
            # /api/v1 has no own rows and a single child: it compresses into
            # /api/v1/users, so that is the id ``children`` returns.
            "in_scope|app.acme.example|/api/v1/users",
        ]
        parent: str | None = None
        for depth, expected in enumerate(trail):
            # Every trail id is a child of the level before it (paginated).
            assert expected in self._child_ids(client, parent)
            query: dict = {}
            if parent is not None:
                query["node"] = parent
            resp = client.get(self.TREE_URL, params=query)
            assert resp.status_code == 200
            assert resp.json()["trail"] == trail[:depth]
            parent = expected
        final = client.get(self.TREE_URL, params={"node": parent}).json()
        assert final["trail"] == trail
        assert final["node"]["id"] == trail[-1]

    def test_kind_filter_shapes_the_view_and_the_trail(self, cartographer_app):
        _seed_kind_tree_map(cartographer_app.cartographer_engine)
        client = cartographer_app.client
        admin = "in_scope|app.acme.example|/api/v1/admin"
        # Without the filter the blocked row's node exists (row-level).
        resp = client.get(self.TREE_URL, params={"node": admin})
        assert resp.status_code == 200
        assert resp.json()["trail"] == [
            "in_scope",
            "in_scope|app.acme.example",
            "in_scope|app.acme.example|/api/v1",
            admin,
        ]
        # kind=shadow drops the row from the view: the node is gone (404).
        resp = client.get(self.TREE_URL, params={"node": admin, "kind": "shadow"})
        assert resp.status_code == 404
        # The parent node still opens under the filter, trail intact.
        resp = client.get(
            self.TREE_URL,
            params={"node": "in_scope|app.acme.example|/api/v1", "kind": "shadow"},
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["trail"] == [
            "in_scope",
            "in_scope|app.acme.example",
            "in_scope|app.acme.example|/api/v1",
        ]
        assert body["total_endpoints"] == 1

    def test_hidden_category_node_trail(self, cartographer_app):
        _seed_tree_map(cartographer_app.cartographer_engine)
        client = cartographer_app.client
        node = "third_party|cdn.globex.test|/vendor"
        # Opening a hidden-category node is the explicit request (200).
        resp = client.get(self.TREE_URL, params={"node": node})
        assert resp.status_code == 200
        body = resp.json()
        assert body["node"]["id"] == node
        assert body["trail"] == [
            "third_party",
            "third_party|cdn.globex.test",
            node,
        ]

    def test_connection_trails_over_http(self, cartographer_app):
        _seed_ghost_trails(cartographer_app.cartographer_engine)
        client = cartographer_app.client
        node = "in_scope|app.acme.example|/api/v1/users"
        body = client.get(self.TREE_URL, params={"node": node}).json()
        assert body["connections"]["entities"] == [
            {
                "entity_family": "org",
                "field_key": "plan",
                "direction": "unsent_entity_field",
                "write": {
                    "method": "PUT",
                    "host": "app.acme.example",
                    "path_template": "/api/v1/users",
                    # The node's own route: the trail ends at the opened node.
                    "trail": [
                        "in_scope",
                        "in_scope|app.acme.example",
                        node,
                    ],
                },
                "read": {
                    "host": "other.acme.example",
                    "path_template": "/nowhere",
                    # No row for the read side: not in the view.
                    "trail": None,
                },
            },
            {
                "entity_family": "user",
                "field_key": "state",
                "direction": "unsent_entity_field",
                "write": {
                    "method": "PUT",
                    "host": "app.acme.example",
                    "path_template": "/api/v1/users/{id}",
                    "trail": [
                        "in_scope",
                        "in_scope|app.acme.example",
                        node,
                        "in_scope|app.acme.example|/api/v1/users/%7Bid%7D",
                    ],
                },
                "read": {
                    "host": "api.acme.example",
                    "path_template": "/v2/profile",
                    # A real route on another host: its own trail.
                    "trail": [
                        "in_scope",
                        "in_scope|api.acme.example",
                        "in_scope|api.acme.example|/v2/profile",
                    ],
                },
            },
        ]

    def test_discarded_route_loses_its_trail_unless_included(self, cartographer_app):
        engine = cartographer_app.cartographer_engine
        _seed_ghost_trails(engine)
        _add_discard(engine, host="app.acme.example", path_prefix="/api/v1/users/{id}")
        client = cartographer_app.client
        node = "in_scope|app.acme.example|/api/v1/users"

        def _state(body: dict) -> dict:
            entity = next(
                item
                for item in body["connections"]["entities"]
                if item["field_key"] == "state"
            )
            return entity["write"]

        # Default: the discarded row is not in the view -> null trail (the
        # entity is still listed: its side falls in the node structurally).
        body = client.get(self.TREE_URL, params={"node": node}).json()
        assert _state(body)["trail"] is None
        # Included: the row is in the view again -> the full trail.
        body = client.get(
            self.TREE_URL,
            params={"node": node, "include_discarded": True},
        ).json()
        assert _state(body)["trail"] == [
            "in_scope",
            "in_scope|app.acme.example",
            node,
            "in_scope|app.acme.example|/api/v1/users/%7Bid%7D",
        ]

    def test_full_rows_over_http_match_map_and_paginate(self, cartographer_app):
        _seed_tree_map(cartographer_app.cartographer_engine)
        client = cartographer_app.client
        # The node whose branches expose rows (the host node itself exposes
        # none: every row lives under /api).
        node = "in_scope|app.acme.example|/api/v1/users"
        paths = {"/api/v1/users", "/api/v1/users/{id}"}
        full = client.get(
            self.TREE_URL, params={"node": node, "full": "true"}
        ).json()
        assert full["total_endpoints"] == 2
        mapped = client.get(
            "/api/v1/cartographer/map",
            params={"section": "endpoints", "limit": 100},
        ).json()
        map_rows = {
            row["path_template"]: row
            for row in mapped["endpoints"]
            if row["path_template"] in paths
        }
        assert len(map_rows) == 2
        expected_nodes = {
            # The own row of the opened node publishes no row-level id.
            "/api/v1/users": None,
            "/api/v1/users/{id}": "in_scope|app.acme.example|/api/v1/users/%7Bid%7D",
        }
        for row in full["endpoints"]:
            copy = dict(row)
            discard = copy.pop("discard")
            row_node = copy.pop("node")
            # Everything else is exactly the /map row for the same endpoint.
            assert copy == map_rows[row["path_template"]]
            assert discard is None
            assert row_node == expected_nodes[row["path_template"]]
        # Pagination applies to the full rows too.
        page = client.get(
            self.TREE_URL,
            params={"node": node, "full": "true", "limit": 1},
        ).json()
        assert len(page["endpoints"]) == 1
        assert page["total_endpoints"] == 2
        # Two identical reads: the cached view is not polluted.
        again = client.get(self.TREE_URL, params={"node": node, "full": "true"}).json()
        assert again == full
        # The default stays compact.
        compact = client.get(self.TREE_URL, params={"node": node}).json()
        assert "semantic_notes" not in compact["endpoints"][0]
        assert "slice_snippet" not in compact["endpoints"][0]


class TestTreeDepthCap:
    def test_deep_rows_walk_at_the_cap_and_a_33_segment_node_is_400(
        self, cartographer_app
    ):
        _seed_deep_tree_map(cartographer_app.cartographer_engine)
        client = cartographer_app.client
        shared = _deep_segments(1199)
        cap_prefix = _deep_path(shared[:32])

        def _get(**params):
            resp = client.get("/api/v1/cartographer/tree", params=params)
            assert resp.status_code == 200, resp.text
            return resp.json()

        root = _get()
        assert [(child["id"], child["endpoint_count"]) for child in root["children"]] == [
            ("in_scope", 2)
        ]
        category = _get(node="in_scope")
        assert [child["host"] for child in category["children"]] == [
            "app.acme.example"
        ]
        host = _get(node=category["children"][0]["id"])
        assert [child["path_prefix"] for child in host["children"]] == [cap_prefix]
        node = host["children"][0]
        assert (node["endpoint_count"], node["expandable"]) == (2, False)

        opened = _get(node=node["id"])
        assert opened["node"]["path_prefix"] == cap_prefix
        assert opened["children"] == []
        assert opened["total_endpoints"] == 2
        assert [ep["path_template"] for ep in opened["endpoints"]] == [
            _deep_path(shared + ["tail_a"]),
            _deep_path(shared + ["tail_b"]),
        ]

        too_deep = client.get(
            "/api/v1/cartographer/tree",
            params={"node": "in_scope|app.acme.example|" + _deep_path(shared[:33])},
        )
        assert too_deep.status_code == 400
        assert too_deep.json() == {"detail": "node path prefix is invalid"}


class TestSharedCartographerReading:
    def test_map_and_tree_resolve_the_engine_through_the_same_helper(
        self, cartographer_app, monkeypatch
    ):
        import importlib

        rest_module = importlib.import_module("pwnproxy.transport.rest.cartographer")

        calls: list[int] = []
        original = rest_module._resolve_cartographer_storage

        def _spy(request):
            calls.append(1)
            return original(request)

        monkeypatch.setattr(rest_module, "_resolve_cartographer_storage", _spy)
        client = cartographer_app.client
        assert client.get("/api/v1/cartographer/map").status_code == 200
        assert client.get("/api/v1/cartographer/tree").status_code == 200
        assert calls == [1, 1]


class TestTreeEngineAvailability:
    def test_missing_cartographer_engine_is_503_for_tree(self, cartographer_app):
        cartographer_app.sm.get_cartographer_engine.return_value = None
        resp = cartographer_app.client.get("/api/v1/cartographer/tree")
        assert resp.status_code == 503
        assert resp.json() == {"detail": "Cartographer storage engine not available"}


class TestDiscardEndpointContract:
    def test_map_hides_active_discard_and_include_discarded_shows_it(self, cartographer_app):
        _seed_tree_map(cartographer_app.cartographer_engine)
        _add_discard(
            cartographer_app.cartographer_engine,
            host="app.acme.example",
            path_prefix="/api/v1/users",
            reason="framework_internal",
        )
        client = cartographer_app.client

        default = client.get(
            "/api/v1/cartographer/map",
            params={"section": "endpoints", "limit": 1000},
        )
        assert default.status_code == 200, default.text
        body = default.json()
        assert sorted(row["path_template"] for row in body["endpoints"]) == [
            "/api/secret",
            "/bare",
            "/embed",
        ]
        assert all(row["discarded"] is False for row in body["endpoints"])
        assert body["discarded_count"] == 2
        assert body["discarded_new_count"] == 0
        # The endpoints-only projection does not read ghost fields.
        assert body["discarded_ghost_fields_count"] is None
        assert body["category_counts"] == {
            "in_scope": 3,
            "related": 1,
            "unknown": 1,
            "third_party": 1,
            "static": 0,
            "noise": 0,
            "out_of_scope": 0,
            "unconfirmed": 0,
        }
        full = client.get(
            "/api/v1/cartographer/map", params={"limit": 1000}
        ).json()
        assert full["ghost_fields"] == []
        assert full["discarded_ghost_fields_count"] == 0
        assert full["category_counts"] == body["category_counts"]

        shown = client.get(
            "/api/v1/cartographer/map",
            params={
                "section": "endpoints",
                "include_discarded": "true",
                "limit": 1000,
            },
        ).json()
        assert sorted(row["path_template"] for row in shown["endpoints"]) == [
            "/api/secret",
            "/api/v1/users",
            "/api/v1/users/{id}",
            "/bare",
            "/embed",
        ]
        assert sorted(
            row["path_template"] for row in shown["endpoints"] if row["discarded"]
        ) == ["/api/v1/users", "/api/v1/users/{id}"]
        assert len(shown["endpoints"]) == len(body["endpoints"]) + body["discarded_count"]
        assert shown["discarded_count"] == body["discarded_count"]
        assert shown["discarded_new_count"] == body["discarded_new_count"]
        assert shown["category_counts"] == body["category_counts"]

        summary = client.get(
            "/api/v1/cartographer/map", params={"section": "summary"}
        ).json()
        assert (
            summary["discarded_count"],
            summary["discarded_new_count"],
            summary["discarded_ghost_fields_count"],
        ) == (None, None, None)

    def test_tree_covered_node_opens_and_empty_node_is_200_over_rest(
        self, cartographer_app
    ):
        _seed_tree_map(cartographer_app.cartographer_engine)
        _add_discard(
            cartographer_app.cartographer_engine,
            host="app.acme.example",
            path_prefix="/api/v1/users",
            reason="framework_internal",
        )
        client = cartographer_app.client
        annotation = {
            "id": 1,
            "status": "active",
            "reason": "framework_internal",
            "node": "in_scope|app.acme.example|/api/v1/users",
        }

        covered = client.get(
            "/api/v1/cartographer/tree",
            params={"node": "in_scope|app.acme.example|/api/v1/users"},
        )
        assert covered.status_code == 200, covered.text
        body = covered.json()
        assert body["node"]["discard"] == annotation
        assert body["node"]["endpoint_count"] == 2
        assert (body["discarded_count"], body["discarded_new_count"]) == (2, 0)
        assert [ep["path_template"] for ep in body["endpoints"]] == [
            "/api/v1/users",
            "/api/v1/users/{id}",
        ]
        assert all(ep["discarded"] is True for ep in body["endpoints"])
        assert all(ep["discard"] == annotation for ep in body["endpoints"])

        emptied = client.get(
            "/api/v1/cartographer/tree",
            params={"node": "in_scope|app.acme.example|/api/v1"},
        )
        assert emptied.status_code == 200, emptied.text
        empty_body = emptied.json()
        assert empty_body["node"]["endpoint_count"] == 0
        assert empty_body["node"]["expandable"] is False
        assert empty_body["node"]["discard"] is None
        assert (empty_body["children"], empty_body["endpoints"]) == ([], [])
        assert empty_body["total_endpoints"] == 0
        assert (empty_body["discarded_count"], empty_body["discarded_new_count"]) == (
            2,
            0,
        )

        missing = client.get(
            "/api/v1/cartographer/tree",
            params={"node": "in_scope|app.acme.example|/api/v1/nope"},
        )
        assert missing.status_code == 404

    @pytest.mark.parametrize("include_discarded", ["false", "true"])
    def test_root_sum_and_counters_match_the_map_in_both_modes(
        self, cartographer_app, include_discarded
    ):
        _seed_tree_map(cartographer_app.cartographer_engine)
        _add_discard(
            cartographer_app.cartographer_engine,
            host="app.acme.example",
            path_prefix="/api/v1/users",
            reason="framework_internal",
        )
        client = cartographer_app.client
        for params in (
            {},
            {"risk": "high"},
            {"host": "app.acme.example"},
            {"include_hidden": "true"},
            {"category": "in_scope"},
        ):
            query = {"limit": 1000, "include_discarded": include_discarded, **params}
            tree = client.get("/api/v1/cartographer/tree", params=query).json()
            mapped = client.get(
                "/api/v1/cartographer/map",
                params={"section": "endpoints", **query},
            ).json()
            assert sum(child["endpoint_count"] for child in tree["children"]) == len(
                mapped["endpoints"]
            ), query
            assert tree["category_counts"] == mapped["category_counts"], query
            assert tree["discarded_count"] == mapped["discarded_count"], query
            assert tree["discarded_new_count"] == mapped["discarded_new_count"], query

    def test_tree_node_emptied_by_discards_answers_200_over_rest(self, cartographer_app):
        engine = cartographer_app.cartographer_engine
        storage = CartographerStorage(engine)

        async def _seed() -> None:
            await storage.create_table()
            await storage.save_run(
                CartographerRunSummary(run_id="run-1", session_id="demo", status="completed"),
                endpoints=[
                    _tree_entry(
                        "/api/v1/x", "in_scope", host="g.acme.example", host_source="page"
                    ),
                    _tree_entry(
                        "/api/v1/x", "related", host="h.acme.test", host_source="page"
                    ),
                ],
            )

        asyncio.run(_seed())
        _add_discard(engine, host="g.acme.example", path_prefix="")
        _add_discard(engine, host="h.acme.test", path_prefix="/api/v1")
        client = cartographer_app.client

        resp = client.get(
            "/api/v1/cartographer/tree", params={"node": "related|h.acme.test"}
        )
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["node"] == {
            "id": "related|h.acme.test",
            "level": "host",
            "label": "h.acme.test",
            "llm_label": None,
            "category": "related",
            "host": "h.acme.test",
            "path_prefix": "",
            "endpoint_count": 0,
            "tested_count": 0,
            "not_found_only_count": 0,
            "kind_counts": {"shadow": 0, "blocked": 0, "observed": 0},
            "risk_counts": {"high": 0, "medium": 0, "low": 0},
            "expandable": False,
            "discard": None,
        }
        assert (body["children"], body["total_children"]) == ([], 0)
        assert (body["endpoints"], body["total_endpoints"]) == ([], 0)
        assert body["connections"] == EMPTY_TREE_CONNECTIONS
        assert (body["discarded_count"], body["discarded_new_count"]) == (1, 0)

        shown = client.get(
            "/api/v1/cartographer/tree",
            params={"node": "related|h.acme.test", "include_discarded": "true"},
        ).json()
        assert [ep["path_template"] for ep in shown["endpoints"]] == ["/api/v1/x"]
        assert shown["endpoints"][0]["discarded"] is True
        assert (
            client.get(
                "/api/v1/cartographer/tree", params={"node": "related"}
            ).status_code
            == 404
        )
        assert (
            client.get(
                "/api/v1/cartographer/tree", params={"node": "in_scope|h.acme.test"}
            ).status_code
            == 404
        )


class TestTaskProgressDetail:
    """``progress_detail`` on the task endpoints during and after a run.

    The contract: ``GET /tasks/{id}`` and every item of ``GET /tasks`` (with
    and without ``detail``) carry ``progress_detail`` — ``None`` unless the
    task is running in THIS process, in which case it names the cartographer
    phase and the counters that phase can really count. No URL, host or file
    name ever travels in it.
    """

    def test_finished_task_answers_null_progress_detail(self, cartographer_app):
        client = cartographer_app.client
        asyncio.run(_seed_traffic(cartographer_app.traffic_engine, _scenario_flows()))

        resp = client.post("/api/v1/cartographer/run", json={})
        assert resp.status_code == 202, resp.text
        task_id = resp.json()["task_id"]
        task = _wait_for_task(client, task_id)

        assert task["status"] == "completed"
        assert task["progress_detail"] is None
        listed = client.get("/api/v1/tasks", params={"type": "cartographer"})
        assert listed.status_code == 200
        assert [
            t["progress_detail"] for t in listed.json()["tasks"] if t["id"] == task_id
        ] == [None]
        detailed = client.get(
            "/api/v1/tasks", params={"type": "cartographer", "detail": "true"}
        )
        assert detailed.status_code == 200
        assert [
            t["progress_detail"]
            for t in detailed.json()["tasks"]
            if t["id"] == task_id
        ] == [None]

    def test_live_detail_names_the_phase_and_never_leaks_urls_or_names(
        self, cartographer_app, monkeypatch
    ):
        """A real run reports phases + real slicing counters through the API.

        ``_slice_bundle_cpu`` is wrapped (never mocked) to slow the run down
        while the test reads ``GET /tasks/{id}`` mid-slicing: the row must
        carry the ``slicing`` detail with the real ``current``/``total`` and
        nothing of the bundle text, URL or asset name.
        """
        from pwnproxy.services.cartographer.service import CartographerService

        client = cartographer_app.client
        asyncio.run(_seed_traffic(cartographer_app.traffic_engine, _scenario_flows()))

        real_cpu = CartographerService._slice_bundle_cpu

        def spy_cpu(self, source, source_asset):
            # Hold the worker thread briefly: the event loop stays free to
            # answer /tasks while the first bundle is being sliced.
            time.sleep(0.4)
            return real_cpu(self, source, source_asset)

        monkeypatch.setattr(CartographerService, "_slice_bundle_cpu", spy_cpu)

        resp = client.post("/api/v1/cartographer/run", json={})
        assert resp.status_code == 202, resp.text
        task_id = resp.json()["task_id"]

        observed_details = []
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            r = client.get(f"/api/v1/tasks/{task_id}")
            assert r.status_code == 200
            body = r.json()
            detail = body["progress_detail"]
            if detail is not None:
                observed_details.append(detail)
                assert set(detail) == {"phase", "current", "total", "cached"}
                serialized = str(detail)
                assert "app.js" not in serialized
                assert "example.com" not in serialized
                assert "/api/" not in serialized
            if body["status"] in ("completed", "failed", "cancelled"):
                break
            time.sleep(0.02)

        assert observed_details, "no progress_detail observed during the run"
        phases = {d["phase"] for d in observed_details}
        assert "slicing" in phases
        slicing = [d for d in observed_details if d["phase"] == "slicing"]
        assert any(d["current"] is not None and d["total"] == 1 for d in slicing)

        final = client.get(f"/api/v1/tasks/{task_id}").json()
        assert final["status"] == "completed", final.get("error")
        assert final["progress_detail"] is None
