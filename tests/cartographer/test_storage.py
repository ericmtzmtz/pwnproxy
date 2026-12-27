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
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.services.cartographer.schemas import (
    BoundaryEntry,
    CartographerRunSummary,
    ChunkManifestEntry,
    EndpointEntry,
    GhostFieldEntry,
    WebSocketRouteEntry,
)
from pwnproxy.services.cartographer.storage import CartographerStorage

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

EMPTY_ENVELOPE = {
    "has_run": False,
    "run_id": None,
    "summary": None,
    "endpoints": [],
    "ghost_fields": [],
    "chunks": [],
    "websockets": [],
    "boundaries": [],
}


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
        assert {"llm_status", "llm_note", "bundles_truncated"} <= columns

        # Legacy row survived and reads back through the new schema.
        latest = await storage.get_latest_run()
        assert latest is not None
        assert latest.run_id == "legacy-run"
        assert latest.llm_status == "skipped"  # additive default
        assert latest.bundles_truncated == 0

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
        assert result["endpoints"][0] == endpoints[0].to_dict()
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