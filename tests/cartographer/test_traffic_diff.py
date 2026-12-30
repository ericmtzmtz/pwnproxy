"""Contract tests for :mod:`pwnproxy.services.cartographer.traffic_diff`.

Covers: the run's route rows built by ``build_traffic_routes`` (403-only
traffic never seen in JS comes out ``blocked``, a 404-only group ``observed``
per the D20 kind table), GraphQL operations that must NOT collapse into one
``POST /graphql`` row (``UpdateRole`` vs ``GetViewer``), ghost fields
(``unsent_entity_field`` with ``institutionAdmin`` inferred as ``boolean`` —
never ``number`` — and ``blind_write_field``), entity-noun alias pairing
(``user`` <-> ``userinfo``), the signal-map rules of task C1
(``Origin``/``Referer`` host-only catalog fields, the newest 2xx read sample,
the read schema ignoring ``>= 400`` responses, the single ``NON_RPC_SUFFIXES``
definition, the route-level fallback for inferred hosts and the RPC
operation-key tail comparison — now through the ONE matcher — and loading the
catalog both from an ``AsyncEngine`` and from a ``?mode=ro`` ``sqlite3``
connection with gzip-compressed bodies.

New-test fixtures are synthetic (``*.acme.example`` scope, ``cdn.globex.test``
third party); the pre-existing ``example.com`` fixtures above are untouched.
"""

from __future__ import annotations

import gzip
import json
import re
import time
from dataclasses import asdict
from pathlib import Path
from urllib.parse import quote

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import sessionmaker

from pwnproxy.services.cartographer.classification import normalize_host
from pwnproxy.services.cartographer.schemas import EndpointEntry
from pwnproxy.services.cartographer.traffic_diff import (
    MAX_BLOCK_PAGE_BYTES,
    CatalogFlow,
    TrafficCatalog,
    _build_catalog_flow,
    _remove_url_occurrences,
    compute_ghost_fields,
    extract_json_schema_keys,
    extract_operation_key,
    load_traffic_catalog_from_engine,
    load_traffic_catalog_from_sqlite,
    normalize_path_template,
)
from pwnproxy.services.cartographer.traffic_routes import build_traffic_routes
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
        routes = build_traffic_routes(catalog, js_endpoints)
        by_path = {row.path_template: row for row in routes.rows}

        # Only the never-observed candidate is a shadow row; the 403 one WAS
        # observed (1 hit), so it is blocked, not shadow.
        assert [row.path_template for row in routes.rows if row.kind == "shadow"] == [
            "/api/ghost-only"
        ]
        ghost_only = by_path["/api/ghost-only"]
        assert ghost_only.kind == "shadow"
        assert ghost_only.evidence == "none"  # no traffic ever asked it
        assert ghost_only.in_js is True

        secret = by_path["/api/secret"]
        assert [row.path_template for row in routes.rows if row.kind == "blocked"] == [
            "/api/secret"
        ]
        assert secret.kind == "blocked"
        assert secret.risk == "high"  # 403
        assert secret.observed_statuses == [403]
        assert secret.hit_count == 1
        assert secret.method == "GET"
        # D20 kind table: a 404-only group is NOT blocked (blocked needs a
        # 401/403 with nothing below 400); it is observed, low risk.
        notfound = by_path["/api/notfound"]
        assert notfound.kind == "observed"
        assert notfound.risk == "low"  # only 404, access does not vary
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
        routes = build_traffic_routes(catalog, js_endpoints)

        # Both operations were observed (one with 403) => neither is shadow.
        assert [row for row in routes.rows if row.kind == "shadow"] == []
        # Exactly ONE blocked row: GetViewer. If the two operations collapsed
        # into a single POST /graphql group, statuses would be {200, 403} and
        # NOTHING would be blocked.
        blocked = [row for row in routes.rows if row.kind == "blocked"]
        assert len(blocked) == 1
        assert blocked[0].path_template == "/v1/graphql"
        assert blocked[0].operation_key == "GetViewer"
        assert blocked[0].risk == "high"

    def test_extract_operation_key_rules(self):
        assert (
            extract_operation_key(
                "/v1/graphql", {"query": "mutation UpdateRole($id: ID!) { x }"}
            )
            == "UpdateRole"
        )
        assert extract_operation_key("/v1/graphql", None) == ""
        assert (
            extract_operation_key(
                "/~backend/v3/sessions.signInWithAuthCode", None, method="POST"
            )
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

    def test_extract_operation_key_dot_rpc_requires_post_or_api_path(self):
        # A dotted last segment alone used to mint an operation key for ANY
        # request, so a static asset fetch (GET /assets/x.splinecode) posed
        # as an RPC call named "splinecode". The dotted shape now requires a
        # POST or an API-looking base path, and never fires under a static
        # assets prefix.
        cases = {
            ("/assets/x.splinecode", "GET"): "",
            ("/assets/x.splinecode", "POST"): "",
            ("/assets/x.splinecode", ""): "",
            ("/v3/sessions.signInWithAuthCode", "POST"): "signInWithAuthCode",
            ("/v3/sessions.signInWithAuthCode", "GET"): "signInWithAuthCode",
            ("/api/trpc/user.getUser", "GET"): "getUser",
            ("/~backend/v3/sessions.signIn", ""): "signIn",
            ("/foo/bar.baz", "GET"): "",
            ("/foo/bar.baz", ""): "",
            ("/foo/bar.baz", "POST"): "baz",
        }
        assert {
            case: extract_operation_key(case[0], None, method=case[1]) for case in cases
        } == cases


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

        ghosts = compute_ghost_fields(catalog)
        by_direction = {}
        for ghost in ghosts:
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

        ghosts = compute_ghost_fields(catalog)
        unsent = [ghost for ghost in ghosts if ghost.direction == "unsent_entity_field"]
        assert [ghost.field_key for ghost in unsent] == ["id", "institutionAdmin"]
        paired = next(ghost for ghost in unsent if ghost.field_key == "institutionAdmin")
        assert paired.entity_family == "user"
        assert paired.write_path_template == "/auth/v3/user"
        assert paired.read_path_template == "/auth/v5/api/userinfo"
        # The other-host write route found no read counterpart: no ghost fields.
        assert all(ghost.write_host == "app.example.com" for ghost in ghosts)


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

        ghosts = compute_ghost_fields(catalog)
        newest_2xx = max(
            flow.flow_id
            for flow in catalog.flows
            if flow.method == "GET" and flow.status_code == 200
        )
        write_id = min(flow.flow_id for flow in catalog.flows if flow.method == "POST")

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

        ghosts = compute_ghost_fields(catalog)
        latest_read = max(flow.flow_id for flow in catalog.flows if flow.method == "GET")
        write_id = min(flow.flow_id for flow in catalog.flows if flow.method == "POST")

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

    @pytest.mark.asyncio
    async def test_catalog_operation_key_uses_the_flow_method(self, tmp_path):
        # The catalog builder must thread the flow's HTTP method into the
        # extractor: the same dotted path mints an RPC key on POST and none
        # on the GET that fetched a static asset.
        engine = _make_engine(tmp_path)
        await _init_db(engine)
        await _seed(
            engine,
            [
                {
                    "method": "GET",
                    "url": "https://app.acme.example/assets/x.splinecode",
                    "request_headers": {},
                    "status_code": 200,
                },
                {
                    "method": "POST",
                    "url": "https://app.acme.example/v3/sessions.signInWithAuthCode",
                    "request_headers": _JSON_HEADERS,
                    "request_body": _json_body({"code": "abc"}),
                    "status_code": 200,
                },
            ],
        )
        catalog = await load_traffic_catalog_from_engine(engine)
        await engine.dispose()

        assert {flow.method: flow.operation_key for flow in catalog.flows} == {
            "GET": "",
            "POST": "signInWithAuthCode",
        }


class TestShadowWithResolvedHosts:
    def test_route_fallback_applies_only_to_inferred_hosts(self):
        catalog = TrafficCatalog(
            flows=[
                CatalogFlow(
                    flow_id=1,
                    method="GET",
                    host="gateway.acme.example",
                    authority="gateway.acme.example",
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
        routes = build_traffic_routes(catalog, js_endpoints)

        # The matcher keeps the inferred-host fallback: page/asset mentions
        # join the confirmed foreign route; literal/config/unknown sources
        # stay strict by their own host and remain shadows.
        assert [
            (row.host, row.path_template, row.host_source)
            for row in routes.rows
            if row.kind == "shadow"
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
                    authority=host,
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
        routes = build_traffic_routes(catalog, [endpoint])

        assert (
            [row for row in routes.rows if row.kind == "shadow"],
            [row for row in routes.rows if row.kind == "blocked"],
        ) == ([], [])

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
        routes = build_traffic_routes(catalog, [endpoint])

        assert [row for row in routes.rows if row.kind == "shadow"] == []

    def test_same_tail_on_a_different_route_stays_shadow(self):
        catalog = self._catalog(
            host="app.acme.example", path="/v3/sessions.signIn", operation_key="signIn"
        )
        endpoint = _endpoint(
            "POST", "app.acme.example", "/v4/sessions.signIn", operation_key="sessions.signIn"
        )
        routes = build_traffic_routes(catalog, [endpoint])

        assert [
            (row.host, row.path_template, row.operation_key)
            for row in routes.rows
            if row.kind == "shadow"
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
        routes = build_traffic_routes(catalog, endpoints)

        # Named operations still compare WHOLE (UpdateRole never joins the
        # GetViewer traffic). The mention WITHOUT operation is the documented
        # exception of the ONE matcher (route_match: "a mention WITHOUT
        # operation matches any operation (/graphql)"), so it joins the
        # GetViewer row and is not a shadow anymore — the retired diff engine
        # compared tails literally and kept it out.
        assert [row.operation_key for row in routes.rows if row.kind == "shadow"] == [
            "UpdateRole"
        ]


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


# ── J3b: CatalogFlow run signals (authority, page_requested, block_page) ─────
# Synthetic hosts only (*.acme.example scope); the pre-existing fixtures above
# are untouched. These tests append only — nothing above them changed.

_SIGNAL_URL = "https://app.acme.example/api/x?a=1&b=2"
_HTML_HEADERS = {"Content-Type": "text/html"}
_BASE_PAGE = b"<html><body><p>Access denied</p></body></html>"


def _signal_flow(
    url: str = _SIGNAL_URL,
    *,
    status: int | None = 200,
    request_headers: dict[str, str] | None = None,
    response_headers: dict[str, str] | None = None,
    response_body: bytes | None = None,
) -> CatalogFlow:
    """One catalog flow through the real builder (end to end wiring)."""
    return _build_catalog_flow(
        1, "get", url, request_headers or {}, None, status, response_headers or {}, response_body
    )


def _fingerprint(
    body: bytes,
    *,
    url: str = _SIGNAL_URL,
    status: int = 403,
    headers: dict[str, str] | None = None,
) -> str:
    """The ``block_page`` fingerprint the builder gives one 401/403 response."""
    if headers is None:
        headers = _HTML_HEADERS
    return _signal_flow(
        url, status=status, response_headers=headers, response_body=body
    ).block_page


class TestAuthorityField:
    def test_new_fields_default_so_old_constructors_keep_working(self):
        minimal = CatalogFlow(
            flow_id=9, method="GET", host="app.acme.example", path="/x", status_code=None, operation_key=""
        )
        assert (minimal.authority, minimal.page_requested, minimal.block_page) == ("", False, "")

    @pytest.mark.parametrize(
        ("url", "expected"),
        [
            ("https://App.Acme.Example/api", "app.acme.example"),
            ("https://app.acme.example:443/api", "app.acme.example"),
            ("http://app.acme.example:80/api", "app.acme.example"),
            ("http://app.acme.example/api", "app.acme.example"),
            ("https://app.acme.example:8443/api", "app.acme.example:8443"),
            ("http://user:pass@app.acme.example:8080/x?y=1#f", "app.acme.example:8080"),
            ("https://[2001:db8::1]/x", "2001:db8::1"),
            ("https://[2001:db8::1]:8443/x", "2001:db8::1:8443"),
            ("", ""),
        ],
    )
    def test_authority_is_the_persisted_host_form(self, url: str, expected: str):
        # ONE definition of the host shape: identical to normalize_host on
        # well-formed URLs (traffic_diff may not import classification at
        # load time — cycle — so it computes the same form with urlsplit).
        assert _signal_flow(url).authority == expected
        assert _signal_flow(url).authority == normalize_host(url)

    def test_unreadable_port_leaves_the_host_alone_and_never_raises(self):
        # A weird URL must not take the run down; a port that CANNOT BE READ
        # leaves the HOST ALONE (no cache: whole URLs as keys would hold
        # their tokens long after the session closed).
        assert _signal_flow("https://app.acme.example:999999999999/x").authority == "app.acme.example"
        assert _signal_flow("https://app.acme.example:abc/x").authority == "app.acme.example"
        flow = _signal_flow("https://app.acme.example:999999999999/x")
        assert flow.host == "app.acme.example"


class TestPageRequestedField:
    @pytest.mark.parametrize(
        ("value", "expected"),
        [
            ("same-origin", True),
            (" Same-Origin ", True),
            ("CROSS-SITE", True),
            ("same-site", True),
            ("none", False),
            ("", False),
            ("nested", False),
        ],
    )
    def test_sec_fetch_site_values(self, value: str, expected: bool):
        flow = _signal_flow(request_headers={"Sec-Fetch-Site": value})
        assert flow.page_requested is expected

    def test_header_name_case_and_missing_header(self):
        assert _signal_flow(request_headers={"sec-fetch-site": "same-site"}).page_requested is True
        assert _signal_flow().page_requested is False


class TestBlockPageGates:
    @pytest.mark.parametrize("status", [200, 400, 404, 500])
    def test_only_401_and_403_get_a_fingerprint(self, status: int):
        assert _fingerprint(_BASE_PAGE, status=status) == ""

    def test_401_and_charset_variants_and_hex_shape(self):
        plain = _fingerprint(_BASE_PAGE)
        assert plain == _fingerprint(_BASE_PAGE, headers={"Content-Type": "text/html; charset=utf-8"})
        assert plain == _fingerprint(_BASE_PAGE, status=401)
        assert re.fullmatch(r"[0-9a-f]{64}", plain)  # sha256 hex, never the body

    @pytest.mark.parametrize(
        "headers",
        [{}, {"Content-Type": "application/json"}, {"Content-Type": "text/plain"}],
    )
    def test_non_html_never_fingerprints(self, headers: dict[str, str]):
        assert _fingerprint(_BASE_PAGE, headers=headers) == ""

    @pytest.mark.parametrize("body", [b"", None])
    def test_empty_decompressed_body_never_fingerprints(self, body: bytes | None):
        assert _fingerprint(body) == ""


class TestBlockPageScrub:
    @pytest.mark.parametrize(
        ("tail_a", "tail_b"),
        [
            (b" 2026-12-27T10:00:00Z", b" 2025-01-02T03:04:05Z"),  # ISO datetimes, T-separated
            (b" 2026-12-27 10:00", b" 2025-01-02 03:04"),  # ISO date + space-separated time
            (
                b" 123e4567-e89b-12d3-a456-426614174000",
                b" 00000000-aaaa-bbbb-cccc-000000000000",
            ),  # UUIDs
            (
                b" d41d8cd98f00b204e9800998ecf8427e",
                b" 000000000000000000000000deadbeef",
            ),  # 32-char hex digests
            (b" 4032", b" 987654"),  # hit-counter numbers of different lengths
            (
                b" abcdef1234567890abcdef1234",
                b" aaaaaaaaaa1111111111222222",
            ),  # identifier-shaped values carrying digits
        ],
    )
    def test_volatile_markers_collapse_to_one_token(self, tail_a: bytes, tail_b: bytes):
        assert _fingerprint(_BASE_PAGE + tail_a) == _fingerprint(_BASE_PAGE + tail_b)

    def test_digit_runs_of_any_length_collapse(self):
        # D20: ONE digit anywhere in a maximal strip collapses it WHOLE,
        # whatever its length — measured: hit counters made block pages
        # fingerprint once per value.
        assert _fingerprint(_BASE_PAGE + b" 4032") == _fingerprint(_BASE_PAGE + b" 403")

    def test_short_hex_words_with_a_digit_collapse(self):
        # Short hex-shaped values collapse too when they carry a digit: both
        # strips become the single marker.
        assert _fingerprint(_BASE_PAGE + b" cafe12") == _fingerprint(_BASE_PAGE + b" dead12")

    def test_identifier_runs_without_a_digit_survive(self):
        assert _fingerprint(_BASE_PAGE + b" abcdefghijklmnopqrst") != _fingerprint(
            _BASE_PAGE + b" abcdefghijklmnopqrst1"
        )

    def test_glued_neighbours_collapse_with_their_strip(self):
        # Adjacent characters belong to the MAXIMAL strip, so glued runs
        # collapse WHOLE ("x-deadbeef1" is one strip carrying digits,
        # "q-cafe12" another).
        assert _fingerprint(_BASE_PAGE + b" x-deadbeef1") == _fingerprint(_BASE_PAGE + b" q-cafe12")

    def test_cloudflare_style_r_and_t_tokens_collapse(self):
        # Measured motivation (D20): the Cloudflare page carries a fresh
        # r:'...' nonce (16 hex chars) and the hour as base64 in t:'...'
        # (16 chars incl. "=="); left visible they fingerprinted the page
        # once PER SECOND (105 routes, 31 fingerprints).
        tail_a = b" r:'0123456789abcdef'; t:'MTc5Njk5OTE2Nw=='"
        tail_b = b" r:'fedcba9876543210'; t:'4tC5Njk5OTE2Nw=='"
        assert _fingerprint(_BASE_PAGE + tail_a) == _fingerprint(_BASE_PAGE + tail_b)

    def test_measured_volatile_forms_collapse(self):
        # The remaining volatile forms D20 names must collapse: dotted
        # references, short numbers, dates, UUIDs and IPs alike.
        assert _fingerprint(_BASE_PAGE + b" 18.9f0a3117.1700000000.12ab34c") == _fingerprint(
            _BASE_PAGE + b" 18.9f0a3117.1700000450.9ffe01"
        )  # Akamai-style reference: dots ARE strip characters
        assert _fingerprint(_BASE_PAGE + b" RT(3)") == _fingerprint(_BASE_PAGE + b" RT(17)")  # 1-3-digit numbers
        assert _fingerprint(_BASE_PAGE + b" 2026-12-27") == _fingerprint(_BASE_PAGE + b" 2025-01-02")  # ISO date
        assert _fingerprint(_BASE_PAGE + b" 123e4567-e89b-12d3-a456-426614174000") == _fingerprint(
            _BASE_PAGE + b" d41d8cd9-e89b-12d3-a456-426614174000"
        )  # UUID
        assert _fingerprint(_BASE_PAGE + b" 172.16.254.3") == _fingerprint(_BASE_PAGE + b" 10.0.0.1")  # IPv4
        # The guard: text WITHOUT digits is stable page content and must stay
        # distinguishable (the rule never over-scrubs).
        assert _fingerprint(_BASE_PAGE + b" zone alpha") != _fingerprint(_BASE_PAGE + b" zone beta")


class TestBlockPageUrlRemoval:
    def test_raw_url_occurrence_removed(self):
        wrapped_clean = _fingerprint(_BASE_PAGE + b" ")
        assert _fingerprint(_BASE_PAGE + b" " + _SIGNAL_URL.encode()) == wrapped_clean

    @pytest.mark.parametrize(
        "variant",
        [
            quote(_SIGNAL_URL, safe=""),  # percent-encoded whole URL
            "/api/x?a=1&b=2",  # path + query
            "/api/x",  # path only
        ],
    )
    def test_path_variants_removed(self, variant: str):
        wrapped_clean = _fingerprint(_BASE_PAGE + b" ")
        assert _fingerprint(_BASE_PAGE + b" " + variant.encode()) == wrapped_clean

    def test_entity_encoded_url_removed_akamai_style(self):
        # Akamai writes the URL with HTML entities (&#47;, &#63;).
        entity_url = _SIGNAL_URL.replace("/", "&#47;").replace("?", "&#63;")
        wrapped_clean = _fingerprint(_BASE_PAGE + b" ")
        assert _fingerprint(_BASE_PAGE + b" " + entity_url.encode()) == wrapped_clean

    def test_backslash_slash_url_removed_cloudflare_style(self):
        # Cloudflare writes JSON-in-HTML URLs with \/ separators.
        escaped = _SIGNAL_URL.replace("/", "\\/")
        wrapped_clean = _fingerprint(_BASE_PAGE + b" ")
        assert _fingerprint(_BASE_PAGE + b" " + escaped.encode()) == wrapped_clean

    def test_substring_occurrences_survive(self):
        # "/apiary" and "/api/v1" are NOT the requested "/api/x": whole tokens only.
        base_fp = _fingerprint(_BASE_PAGE)
        assert _fingerprint(_BASE_PAGE + b" /apiary") != base_fp
        assert _fingerprint(_BASE_PAGE + b" /api/v1") != base_fp

    def test_whole_token_rule_for_short_paths(self):
        api_url = "https://app.acme.example/api"
        control = _fingerprint(_BASE_PAGE + b" see  ok", url=api_url)
        assert _fingerprint(_BASE_PAGE + b" see /api ok", url=api_url) == control
        # "/apifoo": the occurrence is followed by a letter -> KEPT whole.
        # The kept body must stay distinguishable from the one where the
        # needle WAS removed leaving "foo" behind.
        kept = _fingerprint(_BASE_PAGE + b" see /apifoo ok", url=api_url)
        assert kept != control
        assert kept != _fingerprint(_BASE_PAGE + b" see foo ok", url=api_url)

    def test_tag_context_is_not_the_requested_path(self):
        # With route /h1, "</h1>" is markup behind a "<", never the path.
        # Dropping ONLY the "/h1" needle from the tag would leave "<>": the
        # guarded body and the "<>" body must keep different fingerprints.
        h1_url = "https://app.acme.example/h1"
        assert _fingerprint(b"before </h1> after", url=h1_url) != _fingerprint(
            b"before <> after", url=h1_url
        )

    def test_gives_up_after_a_thousand_rejections_but_removes_bulk_hits(self):
        # Measured: an 8,000-char route against 256 KB of "/a" took 3.6 s
        # because EVERY rejected occurrence advanced the scan one character.
        # After 1,000 rejections of ONE variant the search stops for it —
        # nothing is removable here (every candidate is followed by "/"), so
        # the text stays whole. The cap counts REJECTIONS, not occurrences:
        # 5,000 stray hits of "/x1" are still removed ENTIRE.
        needle = "/a" * 4_000
        haystack = "/a" * (MAX_BLOCK_PAGE_BYTES // 2)
        started = time.perf_counter()
        result = _remove_url_occurrences(haystack, needle)
        elapsed = time.perf_counter() - started
        assert elapsed < 1.0
        assert result == haystack
        scattered = " ".join(["/x1"] * 5_000)
        assert _remove_url_occurrences(scattered, "/x1") == " " * 4_999


class TestBlockPageCapAndLinearity:
    def test_only_the_first_256kib_are_read(self):
        chunk = b"<p>denied</p>" * 20_000  # ~254 KiB, under the cap
        big = chunk + b"y" * 400_000
        assert _fingerprint(big) == _fingerprint(big[:MAX_BLOCK_PAGE_BYTES])

    def test_hostile_256kib_stays_linear(self):
        # The HTML is written by the site being probed: a full strip of
        # identifier-shaped characters (or of one single letter) must not hang
        # the run. Linear scrubbing answers in milliseconds; any quadratic
        # scanning of 262,144 characters would take minutes.
        hostile_runs = b"a1" * (MAX_BLOCK_PAGE_BYTES // 2)
        flat = b"q" * MAX_BLOCK_PAGE_BYTES
        for body in (hostile_runs, flat):
            started = time.perf_counter()
            digest = _fingerprint(body)
            elapsed = time.perf_counter() - started
            assert re.fullmatch(r"[0-9a-f]{64}", digest)
            assert elapsed < 5.0


class TestBlockPageRootPath:
    def test_root_path_never_eats_markup_slashes(self):
        # The path-with-query base exists only when there IS a query; the
        # bare path only when it is not "/". Removing "/" as a base would eat
        # EVERY slash of the markup and make the SAME page under "/" and
        # under "/zz" fingerprint differently.
        body = b"<html><body><br />see /api</body></html>"
        assert _fingerprint(body, url="https://app.acme.example/") == _fingerprint(
            body, url="https://app.acme.example/zz"
        )

    def test_bare_path_removed_when_it_is_not_root(self):
        # No query anywhere: the bare path still goes (it is the request's
        # own path), so the page fingerprints like one without it.
        foo_url = "https://app.acme.example/foo"
        assert _fingerprint(b"denied at /foo here", url=foo_url) == _fingerprint(
            b"denied at  here", url=foo_url
        )


class TestBlockPageHostileEntities:
    def test_huge_numeric_entity_does_not_crash_the_run(self):
        # html.unescape() trips Python's int() limit (4,300 digits) on
        # "&#999...;" — and this HTML is written by the site being probed.
        # On failure the RAW text is kept and the scrubbing carries on.
        body = b"<p>&#" + b"9" * 5_000 + b";after</p>"
        digest = _fingerprint(body)
        assert re.fullmatch(r"[0-9a-f]{64}", digest)
        # The raw entity survived; everything around it still processes, so
        # two bodies differing ONLY after the entity stay distinguishable.
        assert digest != _fingerprint(b"<p>&#" + b"9" * 5_000 + b";X</p>")


class TestUnparsableUrlsStayOutOfCatalog:
    """A URL ``urlsplit`` cannot split stays OUT of the catalog (D20).

    All three raise inside ``urlsplit`` itself on every supported Python
    (mismatched IPv6 brackets, bad bracketed host, NFKC-invalid netloc —
    checked against the 3.12 sources and the local 3.14 runtime). The request
    is dropped and the rest of the load goes on; ONLY the parse is guarded,
    so a real bug anywhere else keeps raising.
    """

    @pytest.mark.parametrize(
        "url",
        ["https://[zz]/q", "https://[::1/x", "https://\u2100.test/x"],
    )
    def test_builder_returns_none_instead_of_raising(self, url: str):
        assert _build_catalog_flow(1, "GET", url, {}, None, 200, {}, None) is None

    @pytest.mark.asyncio
    async def test_weird_url_in_the_middle_leaves_the_other_requests_alone(self, tmp_path):
        engine = _make_engine(tmp_path)
        await _init_db(engine)
        await _seed(
            engine,
            [
                {"method": "GET", "url": "https://app.acme.example/api/one", "status_code": 200},
                {"method": "GET", "url": "https://[zz]/q", "status_code": 200},
                {"method": "POST", "url": "https://app.acme.example/api/three", "status_code": 200},
            ],
        )
        catalog_engine = await load_traffic_catalog_from_engine(engine)
        # Checkpoint the WAL so the read-only sqlite3 connection sees the data.
        async with engine.begin() as conn:
            await conn.execute(text("PRAGMA wal_checkpoint(TRUNCATE)"))
        await engine.dispose()
        catalog_sqlite = load_traffic_catalog_from_sqlite(tmp_path / "traffic.db")

        for catalog in (catalog_engine, catalog_sqlite):
            assert [(f.method, f.host, f.path) for f in catalog.flows] == [
                ("GET", "app.acme.example", "/api/one"),
                ("POST", "app.acme.example", "/api/three"),
            ]
