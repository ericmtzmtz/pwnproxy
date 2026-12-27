"""Contract tests for :mod:`pwnproxy.services.cartographer.traffic_diff`.

Covers: shadow-vs-blocked classification (403-only traffic never seen in JS),
GraphQL operations that must NOT collapse into one ``POST /graphql`` row
(``UpdateRole`` vs ``GetViewer``), ghost fields (``unsent_entity_field`` with
``institutionAdmin`` inferred as ``boolean`` — never ``number`` — and
``blind_write_field``), entity-noun alias pairing (``user`` <-> ``userinfo``),
the signal-map rules of task C1 (``Origin``/``Referer`` host-only catalog
fields, the newest 2xx read sample, the read schema ignoring ``>= 400``
responses, the single ``NON_RPC_SUFFIXES`` definition, the route-level shadow
fallback for inferred hosts and the RPC operation-key tail comparison), and
loading the catalog both from an
``AsyncEngine`` and from a ``?mode=ro`` ``sqlite3`` connection with
gzip-compressed bodies.

New-test fixtures are synthetic (``*.acme.example`` scope, ``cdn.globex.test``
third party); the pre-existing ``example.com`` fixtures above are untouched.
"""

from __future__ import annotations

import gzip
import json
from dataclasses import asdict
from pathlib import Path

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import sessionmaker

from pwnproxy.services.cartographer.schemas import EndpointEntry
from pwnproxy.services.cartographer.traffic_diff import (
    CatalogFlow,
    TrafficCatalog,
    compute_traffic_diff,
    extract_json_schema_keys,
    extract_operation_key,
    load_traffic_catalog_from_engine,
    load_traffic_catalog_from_sqlite,
    normalize_path_template,
)
from pwnproxy.shared.db import Base, FlowRecord


def _make_engine(tmp_path: Path):
    return create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'traffic.db').as_posix()}")


async def _init_db(engine) -> None:
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)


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
                )
            )
        await session.commit()


def _endpoint(
    method: str,
    host: str,
    path: str,
    operation_key: str = "",
    host_source: str = "",
) -> EndpointEntry:
    return EndpointEntry(
        kind="shadow",
        method=method,
        host=host,
        path_template=path,
        operation_key=operation_key,
        host_source=host_source,
    )


def _json_body(payload: dict) -> bytes:
    return json.dumps(payload).encode("utf-8")


_JSON_HEADERS = {"Content-Type": "application/json"}


class TestShadowVsBlocked:
    @pytest.mark.asyncio
    async def test_403_only_traffic_is_blocked_not_shadow(self, tmp_path):
        engine = _make_engine(tmp_path)
        await _init_db(engine)
        await _seed(
            engine,
            [
                {
                    "method": "GET",
                    "url": "https://app.example.com/api/secret",
                    "status_code": 403,
                },
                {
                    "method": "POST",
                    "url": "https://app.example.com/api/known",
                    "status_code": 200,
                    "request_body": _json_body({"a": 1}),
                },
                {
                    "method": "GET",
                    "url": "https://app.example.com/api/notfound",
                    "status_code": 404,
                },
            ],
        )
        catalog = await load_traffic_catalog_from_engine(engine)
        await engine.dispose()

        js_endpoints = [
            _endpoint("GET", "app.example.com", "/api/secret"),
            _endpoint("POST", "app.example.com", "/api/known"),
            _endpoint("GET", "app.example.com", "/api/ghost-only"),
        ]
        result = compute_traffic_diff(catalog, js_endpoints)

        # Only the never-observed candidate is a shadow endpoint; the 403 one
        # WAS observed (1 hit), so it is blocked, not shadow.
        assert [ep.path_template for ep in result.shadow_endpoints] == ["/api/ghost-only"]
        assert result.shadow_endpoints[0].kind == "shadow"

        blocked_by_path = {ep.path_template: ep for ep in result.blocked_endpoints}
        assert set(blocked_by_path) == {"/api/secret", "/api/notfound"}
        secret = blocked_by_path["/api/secret"]
        assert secret.kind == "blocked"
        assert secret.risk == "high"  # 403
        assert secret.observed_statuses == [403]
        assert secret.hit_count == 1
        assert secret.method == "GET"
        notfound = blocked_by_path["/api/notfound"]
        assert notfound.risk == "medium"  # only 404
        assert notfound.observed_statuses == [404]

    @pytest.mark.asyncio
    async def test_graphql_operations_do_not_collapse(self, tmp_path):
        engine = _make_engine(tmp_path)
        await _init_db(engine)
        await _seed(
            engine,
            [
                {
                    "method": "POST",
                    "url": "https://app.example.com/v1/graphql",
                    "request_headers": _JSON_HEADERS,
                    "request_body": _json_body(
                        {
                            "query": "mutation UpdateRole($id: ID!) { updateRole(id: $id) }",
                            "operationName": "UpdateRole",
                        }
                    ),
                    "status_code": 200,
                },
                {
                    "method": "POST",
                    "url": "https://app.example.com/v1/graphql",
                    "request_headers": _JSON_HEADERS,
                    "request_body": _json_body(
                        {
                            "query": "query GetViewer { viewer { id } }",
                            "operationName": "GetViewer",
                        }
                    ),
                    "status_code": 403,
                },
            ],
        )
        catalog = await load_traffic_catalog_from_engine(engine)
        await engine.dispose()

        js_endpoints = [
            _endpoint("POST", "app.example.com", "/v1/graphql", operation_key="UpdateRole"),
            _endpoint("POST", "app.example.com", "/v1/graphql", operation_key="GetViewer"),
        ]
        result = compute_traffic_diff(catalog, js_endpoints)

        # Both operations were observed (one with 403) => neither is shadow.
        assert result.shadow_endpoints == []
        # Exactly ONE blocked row: GetViewer. If the two operations collapsed
        # into a single POST /graphql group, statuses would be {200, 403} and
        # NOTHING would be blocked.
        assert len(result.blocked_endpoints) == 1
        blocked = result.blocked_endpoints[0]
        assert blocked.path_template == "/v1/graphql"
        assert blocked.operation_key == "GetViewer"
        assert blocked.risk == "high"

    def test_extract_operation_key_rules(self):
        assert (
            extract_operation_key(
                "/v1/graphql", {"query": "mutation UpdateRole($id: ID!) { x }"}
            )
            == "UpdateRole"
        )
        assert extract_operation_key("/v1/graphql", None) == ""
        assert (
            extract_operation_key("/~backend/v3/sessions.signInWithAuthCode", None)
            == "signInWithAuthCode"
        )
        assert extract_operation_key("/assets/app.js", None) == ""
        assert extract_operation_key("/api/users", None) == ""
        # operationName wins over the name inside the query text.
        assert (
            extract_operation_key(
                "/graphql",
                {"query": "query Ignored { x }", "operationName": "Chosen"},
            )
            == "Chosen"
        )


class TestGhostFields:
    @pytest.mark.asyncio
    async def test_unsent_and_blind_write_fields(self, tmp_path):
        engine = _make_engine(tmp_path)
        await _init_db(engine)
        await _seed(
            engine,
            [
                {
                    "method": "GET",
                    "url": "https://app.example.com/auth/v3/user",
                    "request_headers": _JSON_HEADERS,
                    "response_headers": _JSON_HEADERS,
                    "response_body": _json_body(
                        {"institutionAdmin": True, "id": 7, "name": "n"}
                    ),
                    "status_code": 200,
                },
                {
                    "method": "POST",
                    "url": "https://app.example.com/auth/v3/user",
                    "request_headers": _JSON_HEADERS,
                    "request_body": _json_body({"name": "n", "blindFlag": True}),
                    "status_code": 200,
                },
            ],
        )
        catalog = await load_traffic_catalog_from_engine(engine)
        await engine.dispose()

        result = compute_traffic_diff(catalog, [])
        by_direction = {}
        for ghost in result.ghost_fields:
            by_direction.setdefault(ghost.direction, {})[ghost.field_key] = ghost

        read_flow = next(flow for flow in catalog.flows if flow.method == "GET")
        write_flow = next(flow for flow in catalog.flows if flow.method == "POST")

        unsent = by_direction["unsent_entity_field"]
        assert set(unsent) == {"institutionAdmin", "id"}  # "name" is sent by both
        admin = unsent["institutionAdmin"]
        # bool is a subclass of int: True MUST infer as boolean, never number.
        assert admin.inferred_value_type == "boolean"
        assert admin.inferred_value_type != "number"
        assert admin.classification == "high"
        assert admin.entity_family == "user"
        assert admin.sample_write_flow_id == write_flow.flow_id
        assert admin.sample_read_flow_id == read_flow.flow_id
        assert unsent["id"].classification == "low"

        blind = by_direction["blind_write_field"]
        assert set(blind) == {"blindFlag"}
        assert blind["blindFlag"].inferred_value_type == "boolean"
        assert blind["blindFlag"].classification == "medium"
        assert blind["blindFlag"].sample_write_flow_id == write_flow.flow_id
        assert blind["blindFlag"].sample_read_flow_id == read_flow.flow_id

    @pytest.mark.asyncio
    async def test_entity_alias_pairing_user_userinfo(self, tmp_path):
        engine = _make_engine(tmp_path)
        await _init_db(engine)
        await _seed(
            engine,
            [
                {
                    "method": "GET",
                    "url": "https://app.example.com/auth/v5/api/userinfo",
                    "request_headers": _JSON_HEADERS,
                    "response_headers": _JSON_HEADERS,
                    "response_body": _json_body({"institutionAdmin": True, "id": 1}),
                    "status_code": 200,
                },
                {
                    "method": "POST",
                    "url": "https://app.example.com/auth/v3/user",
                    "request_headers": _JSON_HEADERS,
                    "request_body": _json_body({"name": "x"}),
                    "status_code": 200,
                },
                # Same path shape on ANOTHER host must not pair.
                {
                    "method": "POST",
                    "url": "https://other.example.com/auth/v3/user",
                    "request_headers": _JSON_HEADERS,
                    "request_body": _json_body({"name": "x"}),
                    "status_code": 200,
                },
            ],
        )
        catalog = await load_traffic_catalog_from_engine(engine)
        await engine.dispose()

        result = compute_traffic_diff(catalog, [])
        unsent = [ghost for ghost in result.ghost_fields if ghost.direction == "unsent_entity_field"]
        assert [ghost.field_key for ghost in unsent] == ["id", "institutionAdmin"]
        paired = next(ghost for ghost in unsent if ghost.field_key == "institutionAdmin")
        assert paired.entity_family == "user"
        assert paired.write_path_template == "/auth/v3/user"
        assert paired.read_path_template == "/auth/v5/api/userinfo"
        # The other-host write route found no read counterpart: no ghost fields.
        assert all(ghost.write_host == "app.example.com" for ghost in result.ghost_fields)


class TestGhostFieldReadSampleAndReadSchema:
    @pytest.mark.asyncio
    async def test_read_sample_is_newest_2xx_and_errors_never_add_keys(self, tmp_path):
        engine = _make_engine(tmp_path)
        await _init_db(engine)
        await _seed(
            engine,
            [
                {
                    "method": "POST",
                    "url": "https://app.acme.example/api/profile",
                    "request_headers": _JSON_HEADERS,
                    "request_body": _json_body({"display_name": "n"}),
                    "status_code": 200,
                    "response_headers": _JSON_HEADERS,
                    "response_body": _json_body({"ok": True}),
                },
                {
                    "method": "GET",
                    "url": "https://app.acme.example/api/profile",
                    "request_headers": _JSON_HEADERS,
                    "response_headers": _JSON_HEADERS,
                    "response_body": _json_body({"display_name": "n", "legacyFlag": True}),
                    "status_code": 200,
                },
                {
                    "method": "GET",
                    "url": "https://app.acme.example/api/profile",
                    "request_headers": _JSON_HEADERS,
                    "response_headers": _JSON_HEADERS,
                    "response_body": _json_body({"display_name": "n", "redirectHint": "x"}),
                    "status_code": 302,
                },
                {
                    "method": "GET",
                    "url": "https://app.acme.example/api/profile",
                    "request_headers": _JSON_HEADERS,
                    "response_headers": _JSON_HEADERS,
                    "response_body": _json_body({"display_name": "n", "is_admin": True}),
                    "status_code": 200,
                },
                {
                    "method": "GET",
                    "url": "https://app.acme.example/api/profile",
                    "request_headers": _JSON_HEADERS,
                    "response_headers": _JSON_HEADERS,
                    "response_body": _json_body({"code": "unauthorized", "message": "nope"}),
                    "status_code": 401,
                },
                {
                    "method": "GET",
                    "url": "https://app.acme.example/api/profile",
                    "request_headers": _JSON_HEADERS,
                    "response_headers": _JSON_HEADERS,
                    "response_body": _json_body({"code": "rate_limited", "message": "slow"}),
                    "status_code": 429,
                },
            ],
        )
        catalog = await load_traffic_catalog_from_engine(engine)
        await engine.dispose()

        result = compute_traffic_diff(catalog, [])
        newest_2xx = max(
            flow.flow_id
            for flow in catalog.flows
            if flow.method == "GET" and flow.status_code == 200
        )
        write_id = min(flow.flow_id for flow in catalog.flows if flow.method == "POST")
        ghosts = result.ghost_fields

        assert {
            "keys": sorted(g.field_key for g in ghosts),
            "directions": {g.direction for g in ghosts},
            "read_samples": {g.sample_read_flow_id for g in ghosts},
            "write_samples": {g.sample_write_flow_id for g in ghosts},
            "types": {g.field_key: g.inferred_value_type for g in ghosts},
        } == {
            # 401/429 keys (`code`, `message`) are absent; the 302 still adds keys.
            "keys": ["is_admin", "legacyFlag", "redirectHint"],
            "directions": {"unsent_entity_field"},
            "read_samples": {newest_2xx},
            "write_samples": {write_id},
            "types": {"is_admin": "boolean", "legacyFlag": "boolean", "redirectHint": "string"},
        }

    @pytest.mark.asyncio
    async def test_read_schema_ignores_all_error_responses(self, tmp_path):
        engine = _make_engine(tmp_path)
        await _init_db(engine)
        await _seed(
            engine,
            [
                {
                    "method": "POST",
                    "url": "https://app.acme.example/api/notes",
                    "request_headers": _JSON_HEADERS,
                    "request_body": _json_body({"note": "x"}),
                    "status_code": 200,
                    "response_headers": _JSON_HEADERS,
                    "response_body": _json_body({"ok": True}),
                },
                {
                    "method": "GET",
                    "url": "https://app.acme.example/api/notes",
                    "request_headers": _JSON_HEADERS,
                    "response_headers": _JSON_HEADERS,
                    "response_body": _json_body({"code": "not_found", "message": "gone"}),
                    "status_code": 404,
                },
                {
                    "method": "GET",
                    "url": "https://app.acme.example/api/notes",
                    "request_headers": _JSON_HEADERS,
                    "response_headers": _JSON_HEADERS,
                    "response_body": _json_body({"code": "rate_limited", "detail": "slow"}),
                    "status_code": 429,
                },
                {
                    "method": "GET",
                    "url": "https://app.acme.example/api/notes",
                    "request_headers": _JSON_HEADERS,
                    "response_headers": _JSON_HEADERS,
                    "response_body": _json_body({"code": "unavailable", "trace": "t"}),
                    "status_code": 503,
                },
            ],
        )
        catalog = await load_traffic_catalog_from_engine(engine)
        await engine.dispose()

        result = compute_traffic_diff(catalog, [])
        latest_read = max(flow.flow_id for flow in catalog.flows if flow.method == "GET")
        write_id = min(flow.flow_id for flow in catalog.flows if flow.method == "POST")
        ghosts = result.ghost_fields

        assert {
            "unsent": [g.field_key for g in ghosts if g.direction == "unsent_entity_field"],
            "blind": [g.field_key for g in ghosts if g.direction == "blind_write_field"],
            "read_samples": {g.sample_read_flow_id for g in ghosts},
            "write_samples": {g.sample_write_flow_id for g in ghosts},
            "types": {g.field_key: g.inferred_value_type for g in ghosts},
        } == {
            # No 2xx read: the read schema is empty and the sample is the newest flow.
            "unsent": [],
            "blind": ["note"],
            "read_samples": {latest_read},
            "write_samples": {write_id},
            "types": {"note": "string"},
        }

    def test_extract_operation_key_uses_the_single_non_rpc_suffix_definition(self):
        from pwnproxy.services.cartographer import traffic_diff
        from pwnproxy.services.cartographer.schemas import NON_RPC_SUFFIXES

        assert traffic_diff.NON_RPC_SUFFIXES is NON_RPC_SUFFIXES
        assert {
            "/assets/app.js": extract_operation_key("/assets/app.js", None),
            "/assets/app.js.map": extract_operation_key("/assets/app.js.map", None),
            "/assets/app.css": extract_operation_key("/assets/app.css", None),
            # A file suffix can never be an RPC method name, so the whole
            # family returns "" (one definition shared with the slicer).
            "/api/users.json": extract_operation_key("/api/users.json", None),
            "/api/page.html": extract_operation_key("/api/page.html", None),
            "/api/legacy.htm": extract_operation_key("/api/legacy.htm", None),
            "/api/schema.xml": extract_operation_key("/api/schema.xml", None),
            "/api/notes.txt": extract_operation_key("/api/notes.txt", None),
            "/src/app/app.tsx": extract_operation_key("/src/app/app.tsx", None),
            "/src/app/app.ts": extract_operation_key("/src/app/app.ts", None),
            "/src/app/app.scss": extract_operation_key("/src/app/app.scss", None),
            "/v3/sessions.signIn": extract_operation_key("/v3/sessions.signIn", None),
            # Documents / installers / archives disqualified too (never static).
            "/docs/agent.md": extract_operation_key("/docs/agent.md", None),
            "/download/setup.exe": extract_operation_key("/download/setup.exe", None),
            "/download/app.msi": extract_operation_key("/download/app.msi", None),
            "/download/app.dmg": extract_operation_key("/download/app.dmg", None),
            "/download/app.pkg": extract_operation_key("/download/app.pkg", None),
            "/download/app.deb": extract_operation_key("/download/app.deb", None),
            "/download/app.rpm": extract_operation_key("/download/app.rpm", None),
            "/download/app.apk": extract_operation_key("/download/app.apk", None),
            "/download/bundle.zip": extract_operation_key("/download/bundle.zip", None),
            "/download/chunk.gz": extract_operation_key("/download/chunk.gz", None),
            "/docs/guide.pdf": extract_operation_key("/docs/guide.pdf", None),
        } == {
            "/assets/app.js": "",
            "/assets/app.js.map": "",
            "/assets/app.css": "",
            "/api/users.json": "",
            "/api/page.html": "",
            "/api/legacy.htm": "",
            "/api/schema.xml": "",
            "/api/notes.txt": "",
            "/src/app/app.tsx": "",
            "/src/app/app.ts": "",
            "/src/app/app.scss": "",
            "/v3/sessions.signIn": "signIn",
            "/docs/agent.md": "",
            "/download/setup.exe": "",
            "/download/app.msi": "",
            "/download/app.dmg": "",
            "/download/app.pkg": "",
            "/download/app.deb": "",
            "/download/app.rpm": "",
            "/download/app.apk": "",
            "/download/bundle.zip": "",
            "/download/chunk.gz": "",
            "/docs/guide.pdf": "",
        }


class TestCatalogFlowHeaderHosts:
    @pytest.mark.asyncio
    async def test_only_origin_and_referer_hosts_are_kept(self, tmp_path):
        engine = _make_engine(tmp_path)
        await _init_db(engine)
        await _seed(
            engine,
            [
                {
                    "method": "GET",
                    "url": "https://app.acme.example/static/app.js",
                    "request_headers": {
                        "Cookie": "session=secretcookievalue",
                        "Authorization": "Bearer sk-live-secret",
                        "Origin": "https://app.acme.example:8443",
                        "Referer": "https://app.acme.example:443/static/app.js?token=1",
                    },
                    "status_code": 200,
                },
                {
                    "method": "GET",
                    "url": "https://app.acme.example/static/b.js",
                    "request_headers": {
                        "origin": "http://app.acme.example:80",
                        "referer": "https://app.acme.example:8443/page?x=1",
                    },
                    "status_code": 200,
                },
                {
                    "method": "GET",
                    "url": "https://app.acme.example/static/c.js",
                    "request_headers": {
                        "Origin": "null",
                        "Referer": "chrome-extension://abcdefghijklmnop",
                    },
                    "status_code": 200,
                },
                {
                    "method": "GET",
                    "url": "https://app.acme.example/static/d.js",
                    "request_headers": {},
                    "status_code": 200,
                },
            ],
        )
        catalog = await load_traffic_catalog_from_engine(engine)
        await engine.dispose()

        hosts = {
            flow.path: {"origin_host": flow.origin_host, "referer_host": flow.referer_host}
            for flow in catalog.flows
        }
        assert hosts == {
            "/static/app.js": {
                "origin_host": "app.acme.example:8443",
                "referer_host": "app.acme.example",
            },
            "/static/b.js": {
                "origin_host": "app.acme.example",
                "referer_host": "app.acme.example:8443",
            },
            "/static/c.js": {"origin_host": "", "referer_host": ""},
            "/static/d.js": {"origin_host": "", "referer_host": ""},
        }
        blob = json.dumps([asdict(flow) for flow in catalog.flows], default=str)
        assert [
            forbidden
            for forbidden in (
                "secretcookievalue",
                "sk-live-secret",
                "Cookie",
                "Authorization",
                "token=1",
            )
            if forbidden in blob
        ] == []


class TestShadowWithResolvedHosts:
    def test_route_fallback_applies_only_to_inferred_hosts(self):
        catalog = TrafficCatalog(
            flows=[
                CatalogFlow(
                    flow_id=1,
                    method="GET",
                    host="gateway.acme.example",
                    path="/api/items",
                    status_code=200,
                    operation_key="",
                )
            ]
        )
        js_endpoints = [
            _endpoint("GET", "app.acme.example", "/api/items", host_source="page"),
            _endpoint("GET", "assets.acme.example", "/api/items", host_source="asset"),
            _endpoint("GET", "cdn.globex.test", "/api/items", host_source="literal"),
            _endpoint("GET", "cfg.acme.example", "/api/items", host_source="config"),
            _endpoint("GET", "other.acme.example", "/api/items", host_source=""),
        ]
        result = compute_traffic_diff(catalog, js_endpoints)

        assert [
            (ep.host, ep.path_template, ep.host_source) for ep in result.shadow_endpoints
        ] == [
            ("cdn.globex.test", "/api/items", "literal"),
            ("cfg.acme.example", "/api/items", "config"),
            ("other.acme.example", "/api/items", ""),
        ]


class TestShadowOperationKeyTail:
    """The slicer publishes ``sessions.signIn``; traffic keeps ``signIn``.

    The shadow lookup compares the trailing dotted segment of the operation
    key (path is already part of the key); the published ``operation_key`` of
    either side never changes and GraphQL names (no dot) compare as before.
    """

    def _catalog(self, *, host: str, path: str, operation_key: str) -> TrafficCatalog:
        return TrafficCatalog(
            flows=[
                CatalogFlow(
                    flow_id=1,
                    method="POST",
                    host=host,
                    path=path,
                    status_code=200,
                    operation_key=operation_key,
                )
            ]
        )

    def test_observed_rpc_route_with_dotted_slicer_key_is_not_shadow(self):
        catalog = self._catalog(
            host="app.acme.example", path="/v3/sessions.signIn", operation_key="signIn"
        )
        endpoint = _endpoint(
            "POST", "app.acme.example", "/v3/sessions.signIn", operation_key="sessions.signIn"
        )
        result = compute_traffic_diff(catalog, [endpoint])

        assert (result.shadow_endpoints, result.blocked_endpoints) == ([], [])

    def test_observed_rpc_route_matches_through_the_inferred_host_fallback(self):
        catalog = self._catalog(
            host="gateway.acme.example", path="/v3/sessions.signIn", operation_key="signIn"
        )
        endpoint = EndpointEntry(
            kind="shadow",
            method="POST",
            host="app.acme.example",
            path_template="/v3/sessions.signIn",
            operation_key="sessions.signIn",
            host_source="page",
        )
        result = compute_traffic_diff(catalog, [endpoint])

        assert result.shadow_endpoints == []

    def test_same_tail_on_a_different_route_stays_shadow(self):
        catalog = self._catalog(
            host="app.acme.example", path="/v3/sessions.signIn", operation_key="signIn"
        )
        endpoint = _endpoint(
            "POST", "app.acme.example", "/v4/sessions.signIn", operation_key="sessions.signIn"
        )
        result = compute_traffic_diff(catalog, [endpoint])

        assert [
            (e.host, e.path_template, e.operation_key) for e in result.shadow_endpoints
        ] == [("app.acme.example", "/v4/sessions.signIn", "sessions.signIn")]

    def test_graphql_operations_still_compare_whole(self):
        catalog = self._catalog(
            host="app.acme.example", path="/graphql", operation_key="GetViewer"
        )
        endpoints = [
            _endpoint("POST", "app.acme.example", "/graphql", operation_key="UpdateRole"),
            _endpoint("POST", "app.acme.example", "/graphql", operation_key="GetViewer"),
            _endpoint("POST", "app.acme.example", "/graphql", operation_key=""),
        ]
        result = compute_traffic_diff(catalog, endpoints)

        assert [e.operation_key for e in result.shadow_endpoints] == ["UpdateRole", ""]


class TestCatalogLoading:
    @pytest.mark.asyncio
    async def test_engine_and_readonly_sqlite_agree_with_gzip_bodies(self, tmp_path):
        engine = _make_engine(tmp_path)
        await _init_db(engine)
        await _seed(
            engine,
            [
                {
                    "method": "POST",
                    "url": "https://app.example.com/api/import?page=2",
                    "request_headers": _JSON_HEADERS,
                    "request_body": gzip.compress(
                        _json_body({"name": "gzipUser", "blindFlag": True})
                    ),
                    "response_headers": _JSON_HEADERS,
                    "response_body": gzip.compress(_json_body({"institutionAdmin": False})),
                    "status_code": 200,
                },
                {
                    "method": "GET",
                    "url": "https://app.example.com/api/import",
                    "request_headers": _JSON_HEADERS,
                    "response_headers": _JSON_HEADERS,
                    "response_body": _json_body({"id": 5}),
                    "status_code": 200,
                },
            ],
        )

        catalog_engine = await load_traffic_catalog_from_engine(engine)
        # Checkpoint the WAL so the read-only sqlite3 connection sees the data.
        async with engine.begin() as conn:
            await conn.execute(text("PRAGMA wal_checkpoint(TRUNCATE)"))
        await engine.dispose()
        catalog_sqlite = load_traffic_catalog_from_sqlite(tmp_path / "traffic.db")

        assert len(catalog_engine.flows) == 2
        assert len(catalog_sqlite.flows) == len(catalog_engine.flows)

        gzipped_engine = next(f for f in catalog_engine.flows if f.method == "POST")
        gzipped_sqlite = next(f for f in catalog_sqlite.flows if f.method == "POST")
        assert gzipped_engine.request_schema == {"name": "string", "blindFlag": "boolean"}
        assert gzipped_engine.response_schema == {"institutionAdmin": "boolean"}
        assert gzipped_engine.query_keys == ["page"]
        # The read-only loader produces the identical PII-safe shape.
        assert gzipped_sqlite.request_schema == gzipped_engine.request_schema
        assert gzipped_sqlite.response_schema == gzipped_engine.response_schema
        assert gzipped_sqlite.query_keys == gzipped_engine.query_keys

    def test_extract_json_schema_keys_bool_before_number(self):
        payload = {
            "flag": True,
            "count": 3,
            "text": "x",
            "nothing": None,
            "items": [1, 2],
            "nested": {"k": "v"},
            "rows": [{"admin": True}],
        }
        assert extract_json_schema_keys(payload) == {
            "flag": "boolean",
            "count": "number",
            "text": "string",
            "nothing": "null",
            "items": "array",
            "nested": "object",
            "nested.k": "string",
            "rows": "array",
            "rows.admin": "boolean",
        }

    def test_extract_json_schema_keys_caps_concatenated_path_length(self):
        # D8 regression: per-segment sanitising alone let 70-113-char dot
        # paths through on real sessions (25-char segments × 3 levels). The
        # CONCATENATED path must obey MAX_KEY_LENGTH, and an over-long path's
        # subtree must never be descended (the leaf value never appears).
        # 25-char segments: letters only, not pure hex and no digits (avoids
        # the hex-hash and base64url heuristics), so per-segment sanitising
        # passes each one — only the concatenated length can reject them.
        seg = "keyXXcharsabcdefghijkmnop"
        assert len(seg) == 25
        payload = {seg: {seg: {seg: "v"}}}
        result = extract_json_schema_keys(payload)
        # Level 1 (25) and level 2 (51) fit; level 3 (77) is dropped whole.
        assert result == {seg: "object", f"{seg}.{seg}": "object"}
        assert all(len(key) <= 64 for key in result)

    def test_normalize_path_template(self):
        assert normalize_path_template("/users/123/orders") == "/users/{id}/orders"
        assert (
            normalize_path_template("/users/550e8400-e29b-41d4-a716-446655440000")
            == "/users/{id}"
        )
        assert normalize_path_template("/blob/0123456789abcdef") == "/blob/{id}"
        # Only WHOLE segments are dynamic: filenames survive.
        assert normalize_path_template("/assets/app.abc123.js") == "/assets/app.abc123.js"

class TestEncodedUrlPathSegment:
    """Rule 2: a percent-encoded http(s) URL inside a path segment is ``{url}``."""

    def test_normalize_path_template_collapses_encoded_url_segment(self):
        cases = {
            "/img/fetch/http%3A%2F%2Fexample.com%2F": "/img/fetch/{url}",
            "/img/fetch/https%3A%2F%2Fexample.com%2Fpath%3Fq%3D1": "/img/fetch/{url}",
            "/img/fetch/HTTP%3a%2f%2fEXAMPLE.COM%2F": "/img/fetch/{url}",
            "/img/fetch/http%253A%252F%252Fexample.com%252F": "/img/fetch/{url}",
            "/img/fetch/https%253a%252f%252fexample.com%252fa": "/img/fetch/{url}",
            "/proxy/https%3A%2F%2Fexample.com%2F%3Furl%3Dhttp%253A%252F%252Fother.example%2F": "/proxy/{url}",
            "/img/fetch/https://example.com/": "/img/fetch/https://example.com/",
            "/img/fetch/http%3Aplain": "/img/fetch/http%3Aplain",
            "/%3E%3Cpath fill=": "/%3E%3Cpath fill=",
            "/,greedy:http%3A": "/,greedy:http%3A",
            "/http/http": "/http/http",
            "/users/123/http%3A%2F%2Fexample.com%2F": "/users/{id}/{url}",
        }
        assert {path: normalize_path_template(path) for path in cases} == cases

    def test_extract_operation_key_never_derived_from_encoded_url_segment(self):
        cases = {
            "/img/fetch/http%3A%2F%2Fexample.com%2F": "",
            "/img/fetch/http%3A%2F%2F127.0.0.1%3A80%2F": "",
            "/img/fetch/http%3A%2F%2Fadmin.example.com%2F": "",
            "/img/fetch/https%3A%2F%2Fexample.com%2Fstatus%2F404": "",
            "/img/fetch/http%253A%252F%252Fexample.com%252Fsessions.signIn": "",
            "/img/fetch/http%3A%2F%2Fexample.com%2F/": "",
            "/~backend/v3/sessions.signInWithAuthCode": "signInWithAuthCode",
            "/api/users": "",
            "/assets/app.js": "",
        }
        assert {path: extract_operation_key(path, None) for path in cases} == cases
