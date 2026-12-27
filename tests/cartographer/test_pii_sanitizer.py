"""PII-safety contract tests for :mod:`pwnproxy.services.cartographer.traffic_diff`.

Two halves:

1. Unit level — :func:`sanitize_field_key` / :func:`sanitize_key_path` discard
   emails, whitespace/control characters, over-long keys, pure integers, raw
   UUIDs and hex/base64url dynamic hashes.
2. End-to-end level — secret VALUES seeded into ``FlowRecord`` bodies and
   headers (``sk-live-secret``, a bearer JWT, a session cookie) must never
   surface in any ``EndpointEntry``/``GhostFieldEntry`` field produced by
   :func:`build_traffic_routes` / :func:`compute_ghost_fields`, nor anywhere
   in the ``CartographerStorage`` round-trip (``save_run`` -> ``get_map``).
"""

from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import sessionmaker

from pwnproxy.services.cartographer.schemas import CartographerRunSummary, EndpointEntry
from pwnproxy.services.cartographer.storage import CartographerStorage
from pwnproxy.services.cartographer.traffic_diff import (
    compute_ghost_fields,
    load_traffic_catalog_from_engine,
    sanitize_field_key,
    sanitize_key_path,
)
from pwnproxy.services.cartographer.traffic_routes import build_traffic_routes
from pwnproxy.shared.db import Base, FlowRecord

SECRET_VALUE = "sk-live-secret"
SECRET_BEARER = "Bearer eyJhbGciOiJIUzI1NiJ9.payload.signature"
SECRET_COOKIE = "session=abc123secretvalue"


class TestSanitizeFieldKey:
    @pytest.mark.parametrize(
        ("key", "expected"),
        [
            ("victim@example.com", None),  # email-shaped
            ("first name", None),  # space
            ("tab\tkey", None),  # tab
            ("new\nline", None),  # newline
            ("nul\x00byte", None),  # control character
            ("a" * 65, None),  # longer than 64
            ("a" * 63 + "z", "a" * 63 + "z"),  # 64 chars, non-hex, is fine
            ("12345", None),  # pure integer
            ("550e8400-e29b-41d4-a716-446655440000", None),  # raw UUID
            ("0123456789abcdef", None),  # 16-char hex hash
            ("deadbeef", "deadbeef"),  # short hex is a plausible field name
            ("", None),  # empty
            ("institutionAdmin", "institutionAdmin"),
            ("createdAt", "createdAt"),
            ("user_id", "user_id"),
        ],
    )
    def test_field_key_shapes(self, key: str, expected: str | None):
        assert sanitize_field_key(key) == expected

    def test_key_path_with_dynamic_segment_is_discarded_whole(self):
        assert sanitize_key_path("a.b.c") == "a.b.c"
        assert sanitize_key_path("user.550e8400-e29b-41d4-a716-446655440000.name") is None
        assert sanitize_key_path("user.12345.name") is None
        assert sanitize_key_path("victim@example.com.x") is None
        assert sanitize_key_path("a..b") is None
        assert sanitize_key_path("") is None
        assert sanitize_key_path("a." + "z" * 65) is None


@pytest.fixture
def traffic_engine(tmp_path: Path):
    return create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'traffic.db').as_posix()}")


@pytest.fixture
def cartographer_engine(tmp_path: Path):
    return create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'cartographer.db').as_posix()}")


async def _seed_secret_traffic(engine) -> None:
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with factory() as session:
        session.add_all(
            [
                FlowRecord(
                    method="POST",
                    url="https://app.example.com/api/login",
                    request_headers={
                        "Content-Type": "application/json",
                        "Authorization": SECRET_BEARER,
                        "Cookie": SECRET_COOKIE,
                    },
                    request_body=json.dumps(
                        {"user": SECRET_VALUE, "note": SECRET_BEARER}
                    ).encode("utf-8"),
                    status_code=200,
                    response_headers={"Content-Type": "application/json"},
                    response_body=json.dumps({"token": SECRET_VALUE}).encode("utf-8"),
                ),
                FlowRecord(
                    method="GET",
                    url="https://app.example.com/api/login",
                    request_headers={"Content-Type": "application/json"},
                    status_code=200,
                    response_headers={"Content-Type": "application/json"},
                    response_body=json.dumps({"name": "n"}).encode("utf-8"),
                ),
            ]
        )
        await session.commit()


def _blob(obj) -> str:
    return json.dumps(obj, default=str, ensure_ascii=False)


class TestSecretsNeverLeak:
    @pytest.mark.asyncio
    async def test_secrets_absent_from_diff_result(self, traffic_engine):
        await _seed_secret_traffic(traffic_engine)
        catalog = await load_traffic_catalog_from_engine(traffic_engine)
        await traffic_engine.dispose()

        js_endpoints = [
            EndpointEntry(
                kind="shadow",
                method="POST",
                host="app.example.com",
                path_template="/api/never-seen",
                # A PII-shaped key in the JS candidate must be sanitized out too.
                body_keys=["user", "victim@example.com"],
            )
        ]
        routes = build_traffic_routes(catalog, js_endpoints)
        ghosts = compute_ghost_fields(catalog)

        shadow = [row for row in routes.rows if row.kind == "shadow"]
        assert shadow[0].body_keys == ["user"]

        blob = _blob(
            {
                "rows": [asdict(row) for row in routes.rows],
                "ghosts": [asdict(ghost) for ghost in ghosts],
            }
        )
        for secret in (SECRET_VALUE, "eyJhbGciOiJIUzI1NiJ9", "abc123secretvalue"):
            assert secret not in blob
        # Header NAMES are never persisted either (only Content-Type is read).
        assert "Authorization" not in blob
        assert "Cookie" not in blob
        assert "victim@example.com" not in blob

    @pytest.mark.asyncio
    async def test_secrets_absent_from_storage_roundtrip(self, traffic_engine, cartographer_engine):
        await _seed_secret_traffic(traffic_engine)
        catalog = await load_traffic_catalog_from_engine(traffic_engine)
        await traffic_engine.dispose()
        ghosts = compute_ghost_fields(catalog)
        assert ghosts  # sanity: the pairing produced ghost fields

        storage = CartographerStorage(cartographer_engine)
        await storage.create_table()
        await storage.save_run(
            CartographerRunSummary(
                run_id="run-pii",
                session_id="sess-pii",
                status="completed",
            ),
            endpoints=[
                EndpointEntry(
                    kind="shadow",
                    method="POST",
                    host="app.example.com",
                    path_template="/api/login",
                    slice_snippet="fetch('/api/login')",
                )
            ],
            ghost_fields=ghosts,
        )
        envelope = await storage.get_map()
        await cartographer_engine.dispose()

        assert envelope["has_run"] is True
        blob = _blob(envelope)
        for secret in (SECRET_VALUE, "eyJhbGciOiJIUzI1NiJ9", "abc123secretvalue"):
            assert secret not in blob
        assert "Authorization" not in blob
        assert "Cookie" not in blob