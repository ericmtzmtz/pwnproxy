"""Persistence contract tests for :mod:`pwnproxy.services.cartographer.storage`.

Covers: fresh-database creation (8 tables + WAL), the additive migration over
a pre-existing table missing columns, ``save_run`` atomicity observable
through ``get_map`` (sections, risk/host filters, limit/offset, explicit and
unknown ``run_id``), the empty envelope when no run exists, and both caches
(bundle parse cache and LLM slice annotation cache) including miss/corrupt
behaviour.
"""

from __future__ import annotations

import json

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.services.cartographer import storage as storage_module
from pwnproxy.services.cartographer.schemas import (
    CART_RULES_VERSION,
    BoundaryEntry,
    CartographerRunSummary,
    ChunkManifestEntry,
    EndpointEntry,
    GhostFieldEntry,
    WebSocketRouteEntry,
)
from pwnproxy.services.cartographer.storage import (
    CartographerStorage,
    EndpointRewrite,
)

EXPECTED_TABLES = {
    "cartographer_runs",
    "cartographer_endpoints",
    "cartographer_ghost_fields",
    "cartographer_chunks",
    "cartographer_websockets",
    "cartographer_boundaries",
    "cartographer_bundle_cache",
    "cartographer_slice_llm_cache",
}

_ZERO_COUNTS = {
    "in_scope": 0,
    "related": 0,
    "unknown": 0,
    "third_party": 0,
    "static": 0,
    "noise": 0,
    "out_of_scope": 0,
}

EMPTY_ENVELOPE = {
    "has_run": False,
    "run_id": None,
    "summary": None,
    "endpoints": [],
    "ghost_fields": [],
    "chunks": [],
    "websockets": [],
    "boundaries": [],
    "category_counts": _ZERO_COUNTS,
}


def _counts(**overrides: int) -> dict[str, int]:
    return {**_ZERO_COUNTS, **overrides}


def _make_engine(tmp_path):
    return create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'cartographer.db').as_posix()}")


def _sample_summary(run_id: str = "run-1", session_id: str = "sess-a", **overrides) -> CartographerRunSummary:
    data = {
        "run_id": run_id,
        "session_id": session_id,
        "status": "completed",
        "llm_status": "ok",
        "llm_note": "",
        "started_at": "2026-12-22T10:00:00+00:00",
        "finished_at": "2026-12-22T10:05:00+00:00",
        "bundles_scanned": 3,
        "shadow_endpoints_count": 2,
    }
    data.update(overrides)
    return CartographerRunSummary(**data)


def _sample_entries():
    endpoints = [
        EndpointEntry(
            kind="shadow",
            method="POST",
            host="app.example.com",
            path_template="/api/admin/users/{id}",
            operation_key="adminUserWrite",
            risk="high",
            body_keys=["role", "email"],
            observed_statuses=[200, 403],
            hit_count=4,
        ),
        EndpointEntry(
            kind="blocked",
            method="GET",
            host="other.example.com",
            path_template="/public/health",
            risk="low",
            query_keys=["verbose"],
        ),
    ]
    ghost_fields = [
        GhostFieldEntry(
            direction="unsent_entity_field",
            entity_family="user",
            write_method="PUT",
            write_host="app.example.com",
            write_path_template="/api/users/{id}",
            read_host="api.example.com",
            read_path_template="/v2/users/{id}",
            field_key="approval_state",
            classification="high",
            sample_write_flow_id=11,
            sample_read_flow_id=12,
        ),
        GhostFieldEntry(
            direction="blind_write_field",
            entity_family="org",
            write_method="POST",
            write_host="cdn-mirror.example.org",
            write_path_template="/org/settings",
            read_host="app.example.com",
            read_path_template="/org/settings",
            field_key="plan_tier",
            classification="low",
        ),
    ]
    chunks = [
        ChunkManifestEntry(
            chunk_url="https://app.example.com/static/js/RoleEditor.chunk.js",
            from_asset="https://app.example.com/main.js",
            chunk_label="RoleEditor",
            priority_score=10,
        ),
        ChunkManifestEntry(
            chunk_url="https://cdn.example.net/vendor/lib.js",
            from_asset="https://app.example.com/main.js",
            priority_score=0,
        ),
    ]
    websockets = [
        WebSocketRouteEntry(
            scheme="wss",
            url_template="wss://app.example.com/live/{channel}",
            source_asset="https://app.example.com/main.js",
            inband_actions=["subscribe", "presence.ping"],
            auth_mode="cookie",
        )
    ]
    boundaries = [
        BoundaryEntry(
            boundary_type="postmessage",
            source_asset="https://app.example.com/main.js",
            offset=1234,
            callback_name="onMessage",
            risk="high",
            war_exposed=True,
        ),
        BoundaryEntry(
            boundary_type="ipc_bridge",
            source_asset="https://app.example.com/main.js",
            offset=5678,
            risk="low",
        ),
    ]
    return endpoints, ghost_fields, chunks, websockets, boundaries


class TestCreateTable:
    @pytest.mark.asyncio
    async def test_fresh_database_creates_eight_tables_with_wal(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        async with engine.connect() as conn:
            names = {
                row[0]
                for row in (
                    await conn.execute(text("SELECT name FROM sqlite_master WHERE type='table'"))
                ).fetchall()
            }
            journal = (await conn.execute(text("PRAGMA journal_mode"))).scalar()
        assert names == EXPECTED_TABLES
        assert journal == "wal"
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_additive_migration_adds_missing_columns_to_old_table(self, tmp_path):
        """A pre-existing runs table WITHOUT llm_status/llm_note/bundles_truncated
        must be migrated with ALTER TABLE, keeping legacy rows readable."""
        engine = _make_engine(tmp_path)
        async with engine.begin() as conn:
            await conn.execute(
                text(
                    """
                    CREATE TABLE cartographer_runs (
                        run_id VARCHAR(64) NOT NULL,
                        session_id VARCHAR(120) NOT NULL DEFAULT '',
                        status VARCHAR(20) NOT NULL DEFAULT 'running',
                        started_at VARCHAR(40) NOT NULL DEFAULT '',
                        finished_at VARCHAR(40),
                        PRIMARY KEY (run_id)
                    )
                    """
                )
            )
            await conn.execute(
                text(
                    "INSERT INTO cartographer_runs (run_id, status, started_at) "
                    "VALUES ('legacy-run', 'completed', '2026-01-01T00:00:00+00:00')"
                )
            )
        storage = CartographerStorage(engine)
        await storage.create_table()

        async with engine.connect() as conn:
            columns = {
                row[1]
                for row in (
                    await conn.execute(text("PRAGMA table_info(cartographer_runs)"))
                ).fetchall()
            }
        assert {"llm_status", "llm_note", "bundles_truncated", "rules_version"} <= columns

        # Legacy row survived and reads back through the new schema.
        latest = await storage.get_latest_run()
        assert latest is not None
        assert latest.run_id == "legacy-run"
        assert latest.llm_status == "skipped"  # additive default
        assert latest.bundles_truncated == 0
        assert latest.rules_version == ""  # legacy run has no rules version

        # And new runs save fine on the migrated table.
        await storage.save_run(_sample_summary(run_id="run-new"))
        latest = await storage.get_latest_run()
        assert latest.run_id == "run-new"
        await engine.dispose()


class TestGetMapWithoutRuns:
    @pytest.mark.asyncio
    async def test_no_run_returns_the_empty_envelope(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        assert await storage.get_map() == EMPTY_ENVELOPE
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_unknown_explicit_run_id_returns_the_empty_envelope(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        await storage.save_run(_sample_summary())
        assert await storage.get_map(run_id="does-not-exist") == EMPTY_ENVELOPE
        await engine.dispose()


class TestSaveAndGetMap:
    @pytest.mark.asyncio
    async def test_full_map_round_trip(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        summary = _sample_summary()
        endpoints, ghost_fields, chunks, websockets, boundaries = _sample_entries()
        await storage.save_run(
            summary,
            endpoints=endpoints,
            ghost_fields=ghost_fields,
            chunks=chunks,
            websockets=websockets,
            boundaries=boundaries,
        )
        result = await storage.get_map()
        assert result["has_run"] is True
        assert result["run_id"] == "run-1"
        assert result["summary"] == summary.to_dict()
        assert len(result["endpoints"]) == 2
        # D9/D13: every endpoint row carries ``category``/``host_source`` and
        # ``candidate_hosts``, and ``bundle_offset`` is NOT exposed.
        expected_first = endpoints[0].to_dict()
        expected_first.pop("bundle_offset")
        expected_first["candidate_hosts"] = ["app.example.com"]
        expected_first["can_target"] = True
        assert result["endpoints"][0] == expected_first
        assert "bundle_offset" not in result["endpoints"][0]
        assert "excluded_legacy_runs" not in result
        assert result["endpoints"][0]["observed_statuses"] == [200, 403]
        assert len(result["ghost_fields"]) == 2
        assert result["ghost_fields"][0]["sample_write_flow_id"] == 11
        assert len(result["chunks"]) == 2
        assert result["chunks"][0]["chunk_url"].endswith("RoleEditor.chunk.js")
        assert len(result["websockets"]) == 1
        assert result["websockets"][0]["inband_actions"] == ["subscribe", "presence.ping"]
        assert len(result["boundaries"]) == 2
        assert result["boundaries"][0]["war_exposed"] is True
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_section_selects_one_part(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        endpoints, ghost_fields, chunks, websockets, boundaries = _sample_entries()
        await storage.save_run(
            _sample_summary(),
            endpoints=endpoints,
            ghost_fields=ghost_fields,
            chunks=chunks,
            websockets=websockets,
            boundaries=boundaries,
        )
        result = await storage.get_map(section="endpoints")
        assert result == {
            "has_run": True,
            "run_id": "run-1",
            "summary": None,
            "endpoints": result["endpoints"],
            "ghost_fields": [],
            "chunks": [],
            "websockets": [],
            "boundaries": [],
            "category_counts": _counts(unknown=2),
        }
        assert len(result["endpoints"]) == 2
        with pytest.raises(ValueError, match="Unknown cartographer section"):
            await storage.get_map(section="nonsense")
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_risk_filter_applies_to_three_sections(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        endpoints, ghost_fields, chunks, websockets, boundaries = _sample_entries()
        await storage.save_run(
            _sample_summary(),
            endpoints=endpoints,
            ghost_fields=ghost_fields,
            chunks=chunks,
            websockets=websockets,
            boundaries=boundaries,
        )
        result = await storage.get_map(risk="high")
        assert [entry["path_template"] for entry in result["endpoints"]] == ["/api/admin/users/{id}"]
        assert [field["field_key"] for field in result["ghost_fields"]] == ["approval_state"]
        assert [boundary["boundary_type"] for boundary in result["boundaries"]] == ["postmessage"]
        # Sections without a risk dimension stay unfiltered.
        assert len(result["chunks"]) == 2
        assert len(result["websockets"]) == 1
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_host_filter_matches_hosts_and_url_hostnames(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        endpoints, ghost_fields, chunks, websockets, boundaries = _sample_entries()
        await storage.save_run(
            _sample_summary(),
            endpoints=endpoints,
            ghost_fields=ghost_fields,
            chunks=chunks,
            websockets=websockets,
            boundaries=boundaries,
        )
        result = await storage.get_map(host="app.example.com")
        assert [entry["host"] for entry in result["endpoints"]] == ["app.example.com"]
        # Ghost field 0 matches on write_host AND read host differs; field 1
        # matches on read_host only — both must appear.
        assert sorted(field["field_key"] for field in result["ghost_fields"]) == [
            "approval_state",
            "plan_tier",
        ]
        assert [chunk["chunk_url"] for chunk in result["chunks"]] == [
            "https://app.example.com/static/js/RoleEditor.chunk.js"
        ]
        assert [ws["url_template"] for ws in result["websockets"]] == ["wss://app.example.com/live/{channel}"]
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_limit_and_offset_paginate_endpoints(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        endpoints, _, _, _, _ = _sample_entries()
        await storage.save_run(_sample_summary(), endpoints=endpoints)
        first_page = await storage.get_map(limit=1, offset=0)
        assert [entry["path_template"] for entry in first_page["endpoints"]] == ["/api/admin/users/{id}"]
        second_page = await storage.get_map(limit=1, offset=1)
        assert [entry["path_template"] for entry in second_page["endpoints"]] == ["/public/health"]
        beyond = await storage.get_map(limit=10, offset=5)
        assert beyond["endpoints"] == []
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_endpoints_come_back_in_risk_order(self, tmp_path):
        # The map is consumed top-down, so ordering follows the D12 tuple
        # (task F1): risk tier (high < medium < low) -> signal rarity ->
        # category -> observed before mentioned (``blocked`` OR ``hit_count``
        # > 0) -> hit_count DESC -> row id. None of these rows carries an
        # interest word or a sink tag, so rarity ties at infinity; the
        # retired rule put ``blocked`` ahead of any shadow row of the tier
        # regardless of hits, so ``/api/high-blocked`` (1 hit) now sorts
        # after the two observed shadow rows (7 hits) instead of first.
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()

        def ep(kind: str, risk: str, path: str, hits: int) -> EndpointEntry:
            return EndpointEntry(
                kind=kind,
                method="GET",
                host="app.example.com",
                path_template=path,
                risk=risk,
                hit_count=hits,
            )

        endpoints = [
            ep("shadow", "low", "/api/low", 99),  # inserted first, must sort last
            ep("blocked", "high", "/api/high-blocked", 1),  # observed, fewest hits
            ep("shadow", "high", "/api/high-b", 7),  # hit tie with high-a -> id order
            ep("shadow", "medium", "/api/medium", 50),
            ep("shadow", "high", "/api/high-a", 7),
        ]
        await storage.save_run(_sample_summary(), endpoints=endpoints)
        result = await storage.get_map(limit=10)
        # Within the high tier every row is "observed" (blocked or with hits),
        # so hit_count DESC decides and the tie breaks by id (insertion order):
        # high-b was inserted before high-a.
        assert [entry["path_template"] for entry in result["endpoints"]] == [
            "/api/high-b",
            "/api/high-a",
            "/api/high-blocked",
            "/api/medium",
            "/api/low",
        ]
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_boundaries_come_back_in_risk_and_exposure_order(self, tmp_path):
        # The map is consumed top-down: within the risk tier the most exposed
        # boundaries must reach the top — web-exposed first, then
        # origin-unchecked (False before True in ASC), then IPC-forwarding.
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()

        def boundary(offset: int, risk: str, war: bool, origin: bool, ipc: bool = False) -> BoundaryEntry:
            return BoundaryEntry(
                boundary_type="postmessage",
                source_asset="https://app.example.com/main.js",
                offset=offset,
                risk=risk,
                war_exposed=war,
                checks_origin=origin,
                forwards_to_ipc=ipc,
            )

        boundaries = [
            boundary(10, "low", war=False, origin=True),  # inserted first, sorts last
            boundary(20, "high", war=False, origin=True),  # guarded high: second
            boundary(30, "medium", war=True, origin=False),  # medium: after both highs
            boundary(40, "high", war=True, origin=False),  # the worst: first
            boundary(50, "high", war=False, origin=True, ipc=True),  # ipc tie-break before 20
        ]
        await storage.save_run(_sample_summary(), boundaries=boundaries)
        result = await storage.get_map(limit=10)
        assert [entry["offset"] for entry in result["boundaries"]] == [40, 50, 20, 30, 10]
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_explicit_run_id_and_session_filter(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        older = _sample_summary(run_id="run-old", session_id="sess-a", started_at="2026-12-22T09:00:00+00:00")
        newer = _sample_summary(run_id="run-new", session_id="sess-b", started_at="2026-12-22T11:00:00+00:00")
        await storage.save_run(older)
        await storage.save_run(newer)

        assert (await storage.get_latest_run()).run_id == "run-new"
        assert (await storage.get_latest_run(session_id="sess-a")).run_id == "run-old"
        assert (await storage.get_latest_run(session_id="sess-none")) is None

        result = await storage.get_map(run_id="run-old")
        assert result["run_id"] == "run-old"
        assert result["summary"]["session_id"] == "sess-a"

        scoped = await storage.get_map(session_id="sess-b")
        assert scoped["run_id"] == "run-new"
        await engine.dispose()


class TestCaches:
    @pytest.mark.asyncio
    async def test_bundle_cache_roundtrip_miss_and_corruption(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        payload = {"endpoints": [{"method": "GET"}], "version": 1}
        assert await storage.get_cached_bundle("abc123") is None
        await storage.put_cached_bundle("abc123", payload)
        assert await storage.get_cached_bundle("abc123") == payload
        # A different slicer version is a miss (stale parses never leak).
        assert await storage.get_cached_bundle("abc123", slicer_version="0.9") is None
        await storage.put_cached_bundle("abc123", {"replaced": True})
        assert await storage.get_cached_bundle("abc123") == {"replaced": True}
        # Corrupt blobs degrade to a miss instead of raising.
        async with engine.begin() as conn:
            await conn.execute(
                text("UPDATE cartographer_bundle_cache SET parsed_json = 'not-json'")
            )
        assert await storage.get_cached_bundle("abc123") is None
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_slice_annotation_cache_isolated_by_model_and_prompt(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        annotation = {"risk": "high", "notes": ["admin write"]}
        assert await storage.get_cached_slice_annotation("slice-1", "model-a") is None
        await storage.put_cached_slice_annotation("slice-1", "model-a", annotation)
        assert await storage.get_cached_slice_annotation("slice-1", "model-a") == annotation
        assert await storage.get_cached_slice_annotation("slice-1", "model-b") is None
        assert (
            await storage.get_cached_slice_annotation("slice-1", "model-a", prompt_version="0.9")
            is None
        )
        await storage.put_cached_slice_annotation("slice-1", "model-a", {"risk": "low"})
        assert await storage.get_cached_slice_annotation("slice-1", "model-a") == {"risk": "low"}
        await engine.dispose()


class TestSchemaJsonSafety:
    def test_endpoint_entry_round_trip_through_json(self):
        entry = EndpointEntry(
            kind="shadow",
            method="POST",
            host="app.example.com",
            path_template="/api/x/{id}",
            body_keys=["role"],
            observed_statuses=[200],
            hit_count=2,
        )
        encoded = json.loads(json.dumps(entry.to_dict()))
        assert EndpointEntry.from_dict(encoded) == entry

    def test_run_summary_round_trip_defaults(self):
        summary = CartographerRunSummary(run_id="r", session_id="s", status="running")
        encoded = json.loads(json.dumps(summary.to_dict()))
        rebuilt = CartographerRunSummary.from_dict(encoded)
        assert rebuilt == summary
        assert rebuilt.llm_status == "skipped"
        assert rebuilt.finished_at is None
        assert rebuilt.rules_version == ""

    def test_rules_version_round_trip_and_old_payload_default(self):
        summary = _sample_summary(rules_version=CART_RULES_VERSION)
        encoded = json.loads(json.dumps(summary.to_dict()))
        assert encoded["rules_version"] == "2.0"
        assert CartographerRunSummary.from_dict(encoded) == summary
        old_payload = {"run_id": "r", "session_id": "s", "status": "completed"}
        assert CartographerRunSummary.from_dict(old_payload).rules_version == ""


# ── F2: additive migration, endpoint view contract, write-back, grouping ─────


async def _raw_endpoints(engine) -> list[dict]:
    async with engine.connect() as conn:
        result = await conn.execute(
            text(
                "SELECT id, run_id, host, host_source, category, bundle_offset, "
                "slice_snippet FROM cartographer_endpoints ORDER BY id"
            )
        )
        return [dict(row._mapping) for row in result.fetchall()]


class TestAdditiveMigrationNewColumns:
    @pytest.mark.asyncio
    async def test_old_endpoints_table_migrates_and_keeps_rows(self, tmp_path):
        engine = _make_engine(tmp_path)
        async with engine.begin() as conn:
            await conn.execute(
                text(
                    """
                    CREATE TABLE cartographer_endpoints (
                        id INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
                        run_id VARCHAR(64) NOT NULL,
                        kind VARCHAR(20) NOT NULL DEFAULT 'shadow',
                        method VARCHAR(10) NOT NULL DEFAULT 'GET',
                        host VARCHAR(255) NOT NULL DEFAULT '',
                        path_template TEXT NOT NULL DEFAULT '',
                        operation_key VARCHAR(255) NOT NULL DEFAULT '',
                        source_asset TEXT NOT NULL DEFAULT '',
                        risk VARCHAR(10) NOT NULL DEFAULT 'medium',
                        body_keys TEXT NOT NULL DEFAULT '[]',
                        query_keys TEXT NOT NULL DEFAULT '[]',
                        required_gates TEXT NOT NULL DEFAULT '[]',
                        sink_tags TEXT NOT NULL DEFAULT '[]',
                        observed_statuses TEXT NOT NULL DEFAULT '[]',
                        hit_count INTEGER NOT NULL DEFAULT 0,
                        slice_snippet TEXT NOT NULL DEFAULT '',
                        semantic_notes TEXT NOT NULL DEFAULT ''
                    )
                    """
                )
            )
            await conn.execute(
                text(
                    "INSERT INTO cartographer_endpoints "
                    "(run_id, host, path_template, slice_snippet) "
                    "VALUES ('legacy-run', 'app.acme.example', '/api/items', 'legacy snippet')"
                )
            )
        storage = CartographerStorage(engine)
        await storage.create_table()
        await storage.save_run(
            _sample_summary(run_id="legacy-run", session_id="sess-a")
        )

        async with engine.connect() as conn:
            columns = {
                row[1]
                for row in (
                    await conn.execute(text("PRAGMA table_info(cartographer_endpoints)"))
                ).fetchall()
            }
        assert {"category", "host_source", "bundle_offset"} <= columns
        assert await _raw_endpoints(engine) == [
            {
                "id": 1,
                "run_id": "legacy-run",
                "host": "app.acme.example",
                "host_source": "",
                "category": "unknown",
                "bundle_offset": -1,
                "slice_snippet": "legacy snippet",
            }
        ]

        # Light read (write-back input) never loads the snippet; the map read
        # returns the persisted row with its snippet and the additive defaults.
        rows = await storage.read_session_endpoints(session_id="sess-a")
        assert [(r.row_id, r.entry.host, r.entry.category, r.entry.host_source) for r in rows] == [
            (1, "app.acme.example", "unknown", "")
        ]
        assert rows[0].entry.bundle_offset == -1
        assert rows[0].entry.slice_snippet == ""
        merged = await storage.get_map(session_id="sess-a")
        assert [(e["host"], e["category"], e["host_source"], e["slice_snippet"]) for e in merged["endpoints"]] == [
            ("app.acme.example", "unknown", "", "legacy snippet")
        ]
        await engine.dispose()


def _ep(
    *,
    host: str,
    path: str,
    category: str,
    risk: str = "medium",
    kind: str = "shadow",
    method: str = "GET",
    host_source: str = "",
    source_asset: str = "",
    operation_key: str = "",
    slice_snippet: str = "",
    semantic_notes: str = "",
    hit_count: int = 0,
    sink_tags: list[str] | None = None,
    observed_statuses: list[int] | None = None,
) -> EndpointEntry:
    return EndpointEntry(
        kind=kind,  # type: ignore[arg-type]
        method=method,
        host=host,
        path_template=path,
        operation_key=operation_key,
        source_asset=source_asset,
        risk=risk,  # type: ignore[arg-type]
        sink_tags=list(sink_tags or []),
        observed_statuses=list(observed_statuses or []),
        hit_count=hit_count,
        slice_snippet=slice_snippet,
        semantic_notes=semantic_notes,
        category=category,
        host_source=host_source,
    )


class TestEndpointCategoryContract:
    @pytest.mark.asyncio
    async def test_omission_hides_and_counts_and_explicit_category_wins(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        await storage.save_run(
            _sample_summary(run_id="run-1", session_id="sess-a"),
            endpoints=[
                _ep(host="app.acme.example", path="/api/a", category="in_scope", risk="high"),
                _ep(host="app.acme.example", path="/api/b", category="in_scope"),
                _ep(host="app.acme.example", path="/api/c", category="in_scope"),
                _ep(host="app.acme.example", path="/api/d", category="in_scope"),
                _ep(host="cdn.globex.test", path="/vendor/x", category="third_party", risk="high"),
                _ep(host="cdn.globex.test", path="/vendor/y", category="third_party", risk="low"),
                _ep(host="app.acme.example", path="/static/app.css", category="static", risk="high"),
                _ep(host="app.acme.example", path='/x/"bad', category="noise", risk="low"),
            ],
        )

        default = await storage.get_map(session_id="sess-a")
        assert [e["category"] for e in default["endpoints"]] == ["in_scope"] * 4
        assert default["category_counts"] == _counts(
            in_scope=4, third_party=2, static=1, noise=1
        )

        everything = await storage.get_map(session_id="sess-a", include_hidden=True, limit=100)
        assert len(everything["endpoints"]) == 8
        assert everything["category_counts"] == _counts(
            in_scope=4, third_party=2, static=1, noise=1
        )

        explicit = await storage.get_map(session_id="sess-a", category="third_party")
        assert [(e["host"], e["path_template"], e["category"]) for e in explicit["endpoints"]] == [
            ("cdn.globex.test", "/vendor/x", "third_party"),
            ("cdn.globex.test", "/vendor/y", "third_party"),
        ]
        assert explicit["category_counts"] == _counts(
            in_scope=4, third_party=2, static=1, noise=1
        )

        first_page = await storage.get_map(session_id="sess-a", limit=2, offset=0)
        second_page = await storage.get_map(session_id="sess-a", limit=2, offset=2)
        assert [e["path_template"] for e in first_page["endpoints"]] == ["/api/a", "/api/b"]
        assert [e["path_template"] for e in second_page["endpoints"]] == ["/api/c", "/api/d"]
        # limit/offset never alter the counters.
        assert first_page["category_counts"] == _counts(
            in_scope=4, third_party=2, static=1, noise=1
        )

        # risk + explicit category: the rows are only high third_party, while
        # the counters include every high row by category (category/limit do
        # not affect the counts, risk does).
        high_third_party = await storage.get_map(
            session_id="sess-a", risk="high", category="third_party"
        )
        assert [
            (e["host"], e["path_template"], e["risk"], e["category"])
            for e in high_third_party["endpoints"]
        ] == [("cdn.globex.test", "/vendor/x", "high", "third_party")]
        assert high_third_party["category_counts"] == _counts(
            in_scope=1, third_party=1, static=1
        )

        # kind is respected by both the rows and the counters.
        blocked = await storage.get_map(session_id="sess-a", kind="blocked")
        assert blocked["endpoints"] == []
        assert blocked["category_counts"] == _counts()
        shadow = await storage.get_map(session_id="sess-a", kind="shadow")
        assert len(shadow["endpoints"]) == 4
        assert shadow["category_counts"] == _counts(
            in_scope=4, third_party=2, static=1, noise=1
        )
        await engine.dispose()


class TestUnionViewAndLegacySuppression:
    @pytest.mark.asyncio
    async def test_legacy_finding_survives_current_run_without_its_old_notes(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        legacy = _sample_summary(
            run_id="run-old", session_id="sess-a", started_at="2026-12-26T10:00:00+00:00"
        )
        await storage.save_run(
            legacy,
            endpoints=[
                _ep(
                    host="app.acme.example",
                    path="/api/legacy-only",
                    category="in_scope",
                    risk="high",
                    semantic_notes="Nota LLM vieja",
                    slice_snippet="old-snip",
                ),
                _ep(
                    host="app.acme.example",
                    path="/api/blocked-legacy",
                    category="in_scope",
                    kind="blocked",
                    method="POST",
                    risk="high",
                    observed_statuses=[403],
                    semantic_notes="Nota blocked vieja",
                    slice_snippet="blocked-snip",
                ),
            ],
        )
        # With only legacy runs there is nothing to suppress: notes stay.
        legacy_view = await storage.get_map(session_id="sess-a")
        legacy_by_path = {e["path_template"]: e for e in legacy_view["endpoints"]}
        assert legacy_by_path["/api/legacy-only"]["semantic_notes"] == "Nota LLM vieja"
        assert legacy_by_path["/api/legacy-only"]["risk"] == "high"
        assert legacy_view["category_counts"] == _counts(in_scope=2)

        await storage.save_run(
            _sample_summary(
                run_id="run-new",
                session_id="sess-a",
                started_at="2026-12-27T10:00:00+00:00",
                rules_version=CART_RULES_VERSION,
            ),
            endpoints=[
                _ep(
                    host="app.acme.example",
                    path="/api/current",
                    category="in_scope",
                )
            ],
        )
        merged = await storage.get_map(session_id="sess-a")
        assert "excluded_legacy_runs" not in merged
        assert merged["merged_run_ids"] == ["run-old", "run-new"]
        by_path = {e["path_template"]: e for e in merged["endpoints"]}
        assert set(by_path) == {
            "/api/legacy-only",
            "/api/blocked-legacy",
            "/api/current",
        }
        assert by_path["/api/legacy-only"]["semantic_notes"] == ""
        assert by_path["/api/legacy-only"]["risk"] == "medium"
        assert by_path["/api/legacy-only"]["slice_snippet"] == "old-snip"
        assert by_path["/api/blocked-legacy"]["semantic_notes"] == ""
        assert by_path["/api/blocked-legacy"]["risk"] == "high"  # 403 keeps base high
        assert merged["category_counts"] == _counts(in_scope=3)

        # Explicit legacy run id: raw history, notes and risk as stored.
        old_view = await storage.get_map(run_id="run-old")
        old_by_path = {e["path_template"]: e for e in old_view["endpoints"]}
        assert old_by_path["/api/legacy-only"]["semantic_notes"] == "Nota LLM vieja"
        assert old_by_path["/api/legacy-only"]["risk"] == "high"
        assert old_view["category_counts"] == _counts(in_scope=2)
        assert "excluded_legacy_runs" not in old_view
        await engine.dispose()


class TestWriteBack:
    @pytest.mark.asyncio
    async def test_write_back_fills_empty_host_only_and_keeps_hosted_rows(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        await storage.save_run(
            _sample_summary(run_id="run-old", session_id="sess-a"),
            endpoints=[
                _ep(
                    host="",
                    path="/api/items",
                    category="unknown",
                    source_asset="https://app.acme.example/app.js",
                    slice_snippet="snippet-1",
                ),
                _ep(
                    host="app.acme.example",
                    path="/api/profile",
                    category="unknown",
                    method="POST",
                    host_source="literal",
                    slice_snippet="snippet-2",
                ),
            ],
        )
        rows = await storage.read_session_endpoints(session_id="sess-a")
        assert [
            (r.row_id, r.run_id, r.entry.host, r.entry.category, r.entry.host_source)
            for r in rows
        ] == [
            (1, "run-old", "", "unknown", ""),
            (2, "run-old", "app.acme.example", "unknown", "literal"),
        ]

        await storage.save_run(
            _sample_summary(
                run_id="run-new",
                session_id="sess-a",
                started_at="2026-12-27T10:00:00+00:00",
                rules_version=CART_RULES_VERSION,
            ),
            endpoints=[
                _ep(
                    host="app.acme.example",
                    path="/api/items",
                    category="in_scope",
                    host_source="page",
                    slice_snippet="snippet-new",
                )
            ],
            endpoint_rewrites=[
                EndpointRewrite(
                    row_id=rows[0].row_id,
                    category="in_scope",
                    host="app.acme.example",
                    host_source="page",
                ),
                # The service computed a different host for a hosted row: the
                # write-back MUST keep both its host and its host_source.
                EndpointRewrite(
                    row_id=rows[1].row_id,
                    category="related",
                    host="other.saashost.test",
                    host_source="asset",
                ),
            ],
        )

        assert await _raw_endpoints(engine) == [
            {
                "id": 1,
                "run_id": "run-old",
                "host": "app.acme.example",
                "host_source": "page",
                "category": "in_scope",
                "bundle_offset": -1,
                "slice_snippet": "snippet-1",
            },
            {
                "id": 2,
                "run_id": "run-old",
                "host": "app.acme.example",
                "host_source": "literal",
                "category": "related",
                "bundle_offset": -1,
                "slice_snippet": "snippet-2",
            },
            {
                "id": 3,
                "run_id": "run-new",
                "host": "app.acme.example",
                "host_source": "page",
                "category": "in_scope",
                "bundle_offset": -1,
                "slice_snippet": "snippet-new",
            },
        ]
        # Nothing was deleted and the rewritten old row folds with the new one.
        merged = await storage.get_map(session_id="sess-a")
        items = [e for e in merged["endpoints"] if e["path_template"] == "/api/items"]
        assert len(items) == 1
        assert (
            items[0]["host"],
            items[0]["host_source"],
            items[0]["category"],
            items[0]["slice_snippet"],
        ) == ("app.acme.example", "page", "in_scope", "snippet-new")
        assert merged["category_counts"] == _counts(in_scope=1, related=1)
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_failed_transaction_leaves_no_partial_write_back(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        await storage.save_run(
            _sample_summary(run_id="run-old", session_id="sess-a"),
            endpoints=[
                _ep(host="", path="/api/one", category="unknown", slice_snippet="s1"),
                _ep(host="", path="/api/two", category="unknown", slice_snippet="s2"),
            ],
        )
        rows = await storage.read_session_endpoints(session_id="sess-a")
        assert [r.row_id for r in rows] == [1, 2]
        async with engine.begin() as conn:
            await conn.execute(
                text(
                    "CREATE TRIGGER fail_second BEFORE UPDATE ON cartographer_endpoints "
                    "WHEN OLD.id = 2 BEGIN SELECT RAISE(ABORT, 'boom'); END"
                )
            )
        with pytest.raises(IntegrityError, match="boom"):
            await storage.save_run(
                _sample_summary(
                    run_id="run-fail",
                    session_id="sess-a",
                    started_at="2026-12-27T10:00:00+00:00",
                ),
                endpoint_rewrites=[
                    EndpointRewrite(
                        row_id=1,
                        category="in_scope",
                        host="app.acme.example",
                        host_source="page",
                    ),
                    EndpointRewrite(
                        row_id=2,
                        category="in_scope",
                        host="app.acme.example",
                        host_source="page",
                    ),
                ],
            )
        assert await _raw_endpoints(engine) == [
            {
                "id": 1,
                "run_id": "run-old",
                "host": "",
                "host_source": "",
                "category": "unknown",
                "bundle_offset": -1,
                "slice_snippet": "s1",
            },
            {
                "id": 2,
                "run_id": "run-old",
                "host": "",
                "host_source": "",
                "category": "unknown",
                "bundle_offset": -1,
                "slice_snippet": "s2",
            },
        ]
        assert (await storage.get_map(run_id="run-fail"))["has_run"] is False
        await engine.dispose()


class TestInferredHostGroupingInView:
    @pytest.mark.asyncio
    async def test_three_inferred_rows_group_into_one_with_candidate_hosts(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        await storage.save_run(
            _sample_summary(run_id="run-old", session_id="sess-a"),
            endpoints=[
                _ep(
                    host="app.acme.example",
                    path="/api/items",
                    category="in_scope",
                    host_source="page",
                    source_asset="https://app.acme.example/app.js",
                    sink_tags=["items"],
                ),
                _ep(
                    host="acme.saashost.test",
                    path="/api/items",
                    category="related",
                    host_source="asset",
                    source_asset="https://acme.saashost.test/app.js",
                    risk="high",
                    sink_tags=["export"],
                ),
                _ep(host="", path="/api/items", category="unknown"),
                # Negatives: a literal row never groups, and a hidden inferred
                # row belongs to the hidden bucket (never a visible candidate).
                _ep(
                    host="cdn.globex.test",
                    path="/api/items",
                    category="third_party",
                    host_source="literal",
                ),
                _ep(
                    host="other.saashost.test",
                    path="/api/items",
                    category="third_party",
                    host_source="asset",
                    source_asset="https://other.saashost.test/app.js",
                ),
            ],
        )

        merged = await storage.get_map(session_id="sess-a")
        assert merged["endpoints"] == [
            {
                "kind": "shadow",
                "method": "GET",
                "host": "app.acme.example",
                "path_template": "/api/items",
                "operation_key": "",
                "source_asset": "https://app.acme.example/app.js",
                "risk": "high",
                "body_keys": [],
                "query_keys": [],
                "required_gates": [],
                "sink_tags": ["items", "export"],
                "observed_statuses": [],
                "hit_count": 0,
                "slice_snippet": "",
                "semantic_notes": "",
                "category": "in_scope",
                "host_source": "page",
                "candidate_hosts": ["app.acme.example", "acme.saashost.test"],
                "can_target": True,
            }
        ]
        assert merged["category_counts"] == _counts(in_scope=1, third_party=2)

        # Filter by a CANDIDATE host finds the grouped row and counts it once.
        by_candidate = await storage.get_map(session_id="sess-a", host="acme.saashost.test")
        assert [e["host"] for e in by_candidate["endpoints"]] == ["app.acme.example"]
        assert by_candidate["category_counts"] == _counts(in_scope=1)

        everything = await storage.get_map(session_id="sess-a", include_hidden=True, limit=100)
        assert [
            (e["host"], e["host_source"], e["category"], e["candidate_hosts"])
            for e in everything["endpoints"]
        ] == [
            ("app.acme.example", "page", "in_scope", ["app.acme.example", "acme.saashost.test"]),
            ("cdn.globex.test", "literal", "third_party", ["cdn.globex.test"]),
            ("other.saashost.test", "asset", "third_party", ["other.saashost.test"]),
        ]
        assert everything["category_counts"] == _counts(in_scope=1, third_party=2)

        explicit_hidden = await storage.get_map(session_id="sess-a", category="third_party")
        assert [e["host"] for e in explicit_hidden["endpoints"]] == [
            "cdn.globex.test",
            "other.saashost.test",
        ]
        assert explicit_hidden["category_counts"] == _counts(in_scope=1, third_party=2)

        # An explicit run_id is raw history: never grouped (and still hides
        # the hidden categories unless asked for them).
        raw_run = await storage.get_map(run_id="run-old")
        assert [
            (e["host"], e["host_source"], e["category"], e["candidate_hosts"])
            for e in raw_run["endpoints"]
        ] == [
            ("acme.saashost.test", "asset", "related", ["acme.saashost.test"]),
            ("app.acme.example", "page", "in_scope", ["app.acme.example"]),
            ("", "", "unknown", []),
        ]
        assert raw_run["category_counts"] == _counts(
            in_scope=1, related=1, unknown=1, third_party=2
        )
        assert "excluded_legacy_runs" not in raw_run
        raw_everything = await storage.get_map(run_id="run-old", include_hidden=True, limit=100)
        assert [
            (e["host"], e["host_source"], e["category"], e["candidate_hosts"])
            for e in raw_everything["endpoints"]
        ] == [
            ("acme.saashost.test", "asset", "related", ["acme.saashost.test"]),
            ("app.acme.example", "page", "in_scope", ["app.acme.example"]),
            ("", "", "unknown", []),
            ("cdn.globex.test", "literal", "third_party", ["cdn.globex.test"]),
            ("other.saashost.test", "asset", "third_party", ["other.saashost.test"]),
        ]
        assert raw_everything["category_counts"] == _counts(
            in_scope=1, related=1, unknown=1, third_party=2
        )
        await engine.dispose()


class TestCategoryCountsEnvelope:
    @pytest.mark.asyncio
    async def test_category_counts_null_without_endpoints_and_zero_without_run(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()

        # No run at all: seven zeros in every section (D13).
        no_run_summary = await storage.get_map(section="summary")
        assert no_run_summary == EMPTY_ENVELOPE
        no_run_endpoints = await storage.get_map(section="endpoints")
        assert no_run_endpoints == EMPTY_ENVELOPE
        assert no_run_endpoints["category_counts"] == _counts()

        await storage.save_run(
            _sample_summary(),
            endpoints=[
                _ep(host="app.acme.example", path="/api/a", category="in_scope"),
                _ep(host="cdn.globex.test", path="/vendor/x", category="third_party"),
            ],
        )

        # Existing run without the endpoints section: null, not a false zero.
        summary_only = await storage.get_map(section="summary")
        assert summary_only == {
            "has_run": True,
            "run_id": "run-1",
            "summary": summary_only["summary"],
            "endpoints": [],
            "ghost_fields": [],
            "chunks": [],
            "websockets": [],
            "boundaries": [],
            "category_counts": None,
        }
        assert summary_only["summary"] is not None
        assert (await storage.get_map(section="chunks"))["category_counts"] is None
        assert (await storage.get_map(section="boundaries"))["category_counts"] is None

        # Sections that include the endpoints section carry the seven counts.
        assert (await storage.get_map(section="endpoints"))["category_counts"] == _counts(
            in_scope=1, third_party=1
        )
        assert (await storage.get_map())["category_counts"] == _counts(
            in_scope=1, third_party=1
        )
        assert (await storage.get_map(section="all"))["category_counts"] == _counts(
            in_scope=1, third_party=1
        )

        # Unknown run id is the "no run" envelope: zeros, even without endpoints.
        unknown = await storage.get_map(section="summary", run_id="nope")
        assert unknown == EMPTY_ENVELOPE
        await engine.dispose()


class TestDeferredSnippetLookup:
    @pytest.mark.asyncio
    async def test_page_gets_latest_nonempty_snippet_per_endpoint(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        await storage.save_run(
            _sample_summary(run_id="run-1", session_id="sess-a"),
            endpoints=[
                _ep(host="app.acme.example", path="/api/a", category="in_scope", slice_snippet="v1"),
                _ep(host="app.acme.example", path="/api/b", category="in_scope", slice_snippet="b1"),
            ],
        )
        await storage.save_run(
            _sample_summary(
                run_id="run-2",
                session_id="sess-a",
                started_at="2026-12-23T10:00:00+00:00",
            ),
            endpoints=[
                _ep(host="app.acme.example", path="/api/a", category="in_scope", slice_snippet="v2")
            ],
        )
        await storage.save_run(
            _sample_summary(
                run_id="run-3",
                session_id="sess-a",
                started_at="2026-12-24T10:00:00+00:00",
            ),
            endpoints=[
                # Empty snippet in a newer run never erases the stored one.
                _ep(host="app.acme.example", path="/api/a", category="in_scope", slice_snippet="")
            ],
        )

        merged = await storage.get_map(session_id="sess-a", limit=10)
        assert [(e["path_template"], e["slice_snippet"]) for e in merged["endpoints"]] == [
            ("/api/a", "v2"),
            ("/api/b", "b1"),
        ]
        page = await storage.get_map(session_id="sess-a", limit=1)
        assert [(e["path_template"], e["slice_snippet"]) for e in page["endpoints"]] == [
            ("/api/a", "v2")
        ]
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_snippet_lookup_by_primary_key_is_same_for_any_page_size(
        self, tmp_path, monkeypatch
    ):
        # Force many primary-key batches so the chunked lookup and the
        # newest-first fallback are exercised with a small fixture.
        monkeypatch.setattr(storage_module, "_SNIPPET_ID_CHUNK", 2)
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        await storage.save_run(
            _sample_summary(run_id="run-1", session_id="sess-a"),
            endpoints=[
                _ep(host="app.acme.example", path="/api/e0", category="in_scope", slice_snippet="s0"),
                _ep(host="app.acme.example", path="/api/e1", category="in_scope", slice_snippet="s1"),
                _ep(host="app.acme.example", path="/api/e2", category="in_scope", slice_snippet="s2"),
                _ep(host="app.acme.example", path="/api/e3", category="in_scope", slice_snippet="s3"),
                _ep(host="app.acme.example", path="/api/e4", category="in_scope", slice_snippet="s4"),
            ],
        )
        await storage.save_run(
            _sample_summary(
                run_id="run-2",
                session_id="sess-a",
                started_at="2026-12-23T10:00:00+00:00",
            ),
            endpoints=[
                # Newest non-empty wins for e0/e3/e4; e1's newest is empty so
                # the older non-empty one wins; e2 only has the older snippet.
                _ep(host="app.acme.example", path="/api/e0", category="in_scope", slice_snippet="t0"),
                _ep(host="app.acme.example", path="/api/e1", category="in_scope", slice_snippet=""),
                _ep(host="app.acme.example", path="/api/e3", category="in_scope", slice_snippet=""),
                _ep(host="app.acme.example", path="/api/e4", category="in_scope", slice_snippet="t4"),
            ],
        )
        await storage.save_run(
            _sample_summary(
                run_id="run-3",
                session_id="sess-a",
                started_at="2026-12-24T10:00:00+00:00",
            ),
            endpoints=[
                _ep(host="app.acme.example", path="/api/e0", category="in_scope", slice_snippet=""),
                _ep(host="app.acme.example", path="/api/e3", category="in_scope", slice_snippet=""),
            ],
        )

        expected_snippets = {
            "/api/e0": "t0",  # newest run empty -> run-2 non-empty wins
            "/api/e1": "s1",  # newest is empty -> older non-empty wins
            "/api/e2": "s2",  # only the older run has a snippet
            "/api/e3": "s3",  # newest two runs empty -> oldest non-empty wins
            "/api/e4": "t4",  # newest run has it
        }
        full = await storage.get_map(session_id="sess-a", limit=100)
        all_rows = full["endpoints"]
        assert {e["path_template"]: e["slice_snippet"] for e in all_rows} == expected_snippets
        # Same result (rows and snippets) for every page size: the deferred
        # lookup never depends on how many keys the page holds.
        for size in (1, 2, 3):
            page = await storage.get_map(session_id="sess-a", limit=size)
            assert page["endpoints"] == all_rows[:size]
        last = await storage.get_map(session_id="sess-a", limit=2, offset=3)
        assert last["endpoints"] == all_rows[3:]
        await engine.dispose()

class TestEncodedUrlReadCollapse:
    @pytest.mark.asyncio
    async def test_encoded_url_rows_collapse_on_read_without_rewriting_history(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        await storage.save_run(
            _sample_summary(run_id="run-1", session_id="sess-a"),
            endpoints=[
                _ep(
                    host="media.acme.example",
                    path="/img/fetch/http%3A%2F%2Fa.example%2F",
                    category="in_scope",
                    host_source="literal",
                    operation_key="a.example%2F",
                    risk="low",
                    hit_count=2,
                    observed_statuses=[200],
                    slice_snippet="older",
                ),
                _ep(
                    host="media.acme.example",
                    path="/img/fetch/http%253A%252F%252Fb.example%252F",
                    category="in_scope",
                    host_source="literal",
                    operation_key="",
                    risk="high",
                    hit_count=3,
                    observed_statuses=[403],
                    slice_snippet="newer",
                ),
                _ep(
                    host="media.acme.example",
                    path="/img/fetch/https://example.com/",
                    category="in_scope",
                    host_source="literal",
                    risk="low",
                    hit_count=1,
                    observed_statuses=[200],
                    slice_snippet="plain-path",
                ),
                _ep(
                    host="app.acme.example",
                    path="/api/users/123",
                    category="unknown",
                    host_source="literal",
                    risk="low",
                    hit_count=1,
                    observed_statuses=[200],
                    slice_snippet="num-path",
                ),
            ],
        )

        result = await storage.get_map(session_id="sess-a", limit=100)
        rows = [
            {
                "method": e["method"],
                "host": e["host"],
                "path_template": e["path_template"],
                "operation_key": e["operation_key"],
                "risk": e["risk"],
                "hit_count": e["hit_count"],
                "observed_statuses": e["observed_statuses"],
                "slice_snippet": e["slice_snippet"],
                "category": e["category"],
            }
            for e in result["endpoints"]
        ]
        session_rows = await storage.read_session_endpoints(session_id="sess-a")
        async with engine.connect() as conn:
            stored = (
                await conn.execute(
                    text("SELECT path_template, operation_key FROM cartographer_endpoints ORDER BY id")
                )
            ).all()
        assert {
            "rows": rows,
            "category_counts": result["category_counts"],
            "session_rows": [
                (r.row_id, r.entry.path_template, r.entry.operation_key) for r in session_rows
            ],
            "stored": [(row[0], row[1]) for row in stored],
        } == {
            "rows": [
                {
                    "method": "GET",
                    "host": "media.acme.example",
                    "path_template": "/img/fetch/{url}",
                    "operation_key": "",
                    "risk": "high",
                    "hit_count": 3,
                    "observed_statuses": [200, 403],
                    "slice_snippet": "newer",
                    "category": "in_scope",
                },
                {
                    "method": "GET",
                    "host": "media.acme.example",
                    "path_template": "/img/fetch/https://example.com/",
                    "operation_key": "",
                    "risk": "low",
                    "hit_count": 1,
                    "observed_statuses": [200],
                    "slice_snippet": "plain-path",
                    "category": "in_scope",
                },
                {
                    "method": "GET",
                    "host": "app.acme.example",
                    "path_template": "/api/users/123",
                    "operation_key": "",
                    "risk": "low",
                    "hit_count": 1,
                    "observed_statuses": [200],
                    "slice_snippet": "num-path",
                    "category": "unknown",
                },
            ],
            "category_counts": _counts(in_scope=2, unknown=1),
            "session_rows": [
                (1, "/img/fetch/{url}", ""),
                (2, "/img/fetch/{url}", ""),
                (3, "/img/fetch/https://example.com/", ""),
                (4, "/api/users/123", ""),
            ],
            "stored": [
                ("/img/fetch/http%3A%2F%2Fa.example%2F", "a.example%2F"),
                ("/img/fetch/http%253A%252F%252Fb.example%252F", ""),
                ("/img/fetch/https://example.com/", ""),
                ("/api/users/123", ""),
            ],
        }
        await engine.dispose()


class TestCanTargetFlag:
    @pytest.mark.asyncio
    async def test_can_target_is_computed_on_read_and_never_persisted(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        await storage.save_run(
            _sample_summary(run_id="run-1", session_id="sess-a"),
            endpoints=[
                _ep(host="app.acme.example", path="/api/a", category="in_scope"),
                _ep(host="api.acme.example:8443", path="/api/b", category="in_scope"),
                _ep(host="www.{param}", path="/api/c", category="unknown"),
                _ep(host="api{param}.acme.example", path="/api/d", category="unknown"),
                _ep(host="{param}.app.acme.example", path="/api/e", category="in_scope"),
                _ep(host="", path="/api/f", category="unknown"),
                _ep(host="localhost", path="/api/g", category="noise"),
            ],
        )

        merged = await storage.get_map(session_id="sess-a", include_hidden=True, limit=100)
        explicit = await storage.get_map(run_id="run-1", include_hidden=True, limit=100)
        async with engine.connect() as conn:
            columns = {
                row[1]
                for row in (
                    await conn.execute(text("PRAGMA table_info(cartographer_endpoints)"))
                ).all()
            }
        assert {
            "merged": {row["host"]: row["can_target"] for row in merged["endpoints"]},
            "explicit": {row["host"]: row["can_target"] for row in explicit["endpoints"]},
            "persisted_column": "can_target" in columns,
        } == {
            "merged": {
                "app.acme.example": True,
                "api.acme.example:8443": True,
                "www.{param}": False,
                "api{param}.acme.example": False,
                "{param}.app.acme.example": False,
                "": False,
                "localhost": False,
            },
            "explicit": {
                "app.acme.example": True,
                "api.acme.example:8443": True,
                "www.{param}": False,
                "api{param}.acme.example": False,
                "{param}.app.acme.example": False,
                "": False,
                "localhost": False,
            },
            "persisted_column": False,
        }
        await engine.dispose()
