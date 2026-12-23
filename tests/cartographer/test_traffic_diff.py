"""Contract tests for :mod:`pwnproxy.services.cartographer.traffic_diff`.

Covers: shadow-vs-blocked classification (403-only traffic never seen in JS),
GraphQL operations that must NOT collapse into one ``POST /graphql`` row
(``UpdateRole`` vs ``GetViewer``), ghost fields (``unsent_entity_field`` with
``institutionAdmin`` inferred as ``boolean`` — never ``number`` — and
``blind_write_field``), entity-noun alias pairing (``user`` <-> ``userinfo``),
and loading the catalog both from an ``AsyncEngine`` and from a ``?mode=ro``
``sqlite3`` connection with gzip-compressed bodies.
"""

from __future__ import annotations

import gzip
import json
from pathlib import Path

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import sessionmaker

from pwnproxy.services.cartographer.schemas import EndpointEntry
from pwnproxy.services.cartographer.traffic_diff import (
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


def _endpoint(method: str, host: str, path: str, operation_key: str = "") -> EndpointEntry:
    return EndpointEntry(
        kind="shadow", method=method, host=host, path_template=path, operation_key=operation_key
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