"""Persistence contract tests for :mod:`pwnproxy.services.cartographer.storage`.

Covers: fresh-database creation (10 tables + WAL), the additive migration over
a pre-existing table missing columns, ``save_run`` atomicity observable
through ``get_map`` (sections, risk/host filters, limit/offset, explicit and
unknown ``run_id``), the empty envelope when no run exists, the D19 discard
table/placement/counters, and both caches (bundle parse cache and LLM slice
annotation cache) including miss/corrupt behaviour.
"""

from __future__ import annotations

import asyncio
import json
import threading
import time

import pytest
from sqlalchemy import event, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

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
    DiscardORM,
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
    "cartographer_discards",
    "cartographer_node_labels",
}

_ZERO_COUNTS = {
    "in_scope": 0,
    "related": 0,
    "unknown": 0,
    "third_party": 0,
    "static": 0,
    "noise": 0,
    "out_of_scope": 0,
    "unconfirmed": 0,
}

_ZERO_KIND_COUNTS = {"shadow": 0, "blocked": 0, "observed": 0}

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
    "kind_counts": _ZERO_KIND_COUNTS,
    "discarded_count": 0,
    "discarded_new_count": 0,
    "discarded_ghost_fields_count": 0,
    # No run -> nothing was ever read: the tested trio is null.
    "tested_count": None,
    "tested_since": None,
    "tested_truncated": None,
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
    async def test_fresh_database_creates_ten_tables_with_wal(self, tmp_path):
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
        assert {
            "llm_status",
            "llm_note",
            "bundles_truncated",
            "rules_version",
            "slices_per_asset_capped",
            "link_table_slices_demoted",
        } <= columns

        # Legacy row survived and reads back through the new schema.
        latest = await storage.get_latest_run()
        assert latest is not None
        assert latest.run_id == "legacy-run"
        assert latest.llm_status == "skipped"  # additive default
        assert latest.bundles_truncated == 0
        assert latest.rules_version == ""  # legacy run has no rules version
        assert latest.slices_per_asset_capped == 0  # additive default
        assert latest.link_table_slices_demoted == 0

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
        # D20: the second row is ``blocked`` with no observed status and no
        # script mention -> evidence ``none``, hidden as ``unconfirmed``. Only
        # the confirmed shadow row stays visible by default.
        assert len(result["endpoints"]) == 1
        # D9/D13/D20: every endpoint row carries ``category``/``host_source``,
        # ``evidence``, ``in_js`` and ``candidate_hosts``, and ``bundle_offset``
        # is NOT exposed.
        expected_first = endpoints[0].to_dict()
        expected_first.pop("bundle_offset")
        expected_first["candidate_hosts"] = ["app.example.com"]
        expected_first["evidence"] = "confirmed"
        expected_first["in_js"] = True
        expected_first["can_target"] = True
        expected_first["access_varies"] = False
        expected_first["discarded"] = False
        expected_first["tested"] = None
        assert result["endpoints"][0] == expected_first
        assert result["category_counts"] == _counts(unknown=1, unconfirmed=1)
        # kind_counts is the same request without kind: the hidden row is not
        # returned by default, so ``blocked`` is 0; with include_hidden it is 1.
        assert result["kind_counts"] == {"shadow": 1, "blocked": 0, "observed": 0}
        every = await storage.get_map(include_hidden=True)
        assert every["kind_counts"] == {"shadow": 1, "blocked": 1, "observed": 0}
        assert len(every["endpoints"]) == 2
        assert result["discarded_count"] == 0
        assert result["discarded_new_count"] == 0
        assert result["discarded_ghost_fields_count"] == 0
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
    async def test_semantic_slice_counters_round_trip_through_run_summary(self, tmp_path):
        # The semantic pass counters live on the run summary (model + ORM +
        # row mapping): what service.run writes is what get_latest_run and
        # the map summary (the REST payload) read back.
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        summary = _sample_summary(
            slices_per_asset_capped=3,
            link_table_slices_demoted=2,
        )
        await storage.save_run(summary)

        latest = await storage.get_latest_run()
        assert latest is not None
        assert (latest.slices_per_asset_capped, latest.link_table_slices_demoted) == (3, 2)
        result = await storage.get_map()
        assert result["summary"] == summary.to_dict()
        assert {
            "slices_per_asset_capped": result["summary"]["slices_per_asset_capped"],
            "link_table_slices_demoted": result["summary"]["link_table_slices_demoted"],
        } == {"slices_per_asset_capped": 3, "link_table_slices_demoted": 2}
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
            # D20: the blocked row with no traffic evidence is ``unconfirmed``.
            "category_counts": _counts(unknown=1, unconfirmed=1),
            "kind_counts": {"shadow": 1, "blocked": 0, "observed": 0},
            "discarded_count": 0,
            "discarded_new_count": 0,
            "discarded_ghost_fields_count": None,
            # Old session database without the route-test tables: honest zeros/nulls.
            "tested_count": 0,
            "tested_since": None,
            "tested_truncated": False,
        }
        assert len(result["endpoints"]) == 1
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
        # D20: the blocked row with no traffic evidence is ``unconfirmed``
        # (hidden by default), so pagination runs with ``include_hidden``.
        first_page = await storage.get_map(limit=1, offset=0, include_hidden=True)
        assert [entry["path_template"] for entry in first_page["endpoints"]] == ["/api/admin/users/{id}"]
        second_page = await storage.get_map(limit=1, offset=1, include_hidden=True)
        assert [entry["path_template"] for entry in second_page["endpoints"]] == ["/public/health"]
        beyond = await storage.get_map(limit=10, offset=5, include_hidden=True)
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

        def ep(
            kind: str, risk: str, path: str, hits: int, statuses: list[int] | None = None
        ) -> EndpointEntry:
            return EndpointEntry(
                kind=kind,
                method="GET",
                host="app.example.com",
                path_template=path,
                risk=risk,
                hit_count=hits,
                observed_statuses=list(statuses or []),
            )

        endpoints = [
            ep("shadow", "low", "/api/low", 99),  # inserted first, must sort last
            # D20: a blocked row needs a confirming status to stay visible
            # (403 confirms the route exists; without it the row is hidden as
            # ``unconfirmed`` with risk ``low`` and the order test is moot).
            ep("blocked", "high", "/api/high-blocked", 1, statuses=[403]),  # observed, fewest hits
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
    async def test_runs_are_read_whatever_name_they_carry(self, tmp_path):
        # Each session has its OWN cartographer.db: every run inside it belongs
        # to that session whatever name the row carries (a rename leaves the
        # old name in the rows, and the reads must not filter by it — that
        # would empty the map of a renamed session). The ``session_id`` params
        # stay informational; an explicit ``run_id`` still anchors one run.
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        older = _sample_summary(run_id="run-old", session_id="old-name", started_at="2026-12-22T09:00:00+00:00")
        newer = _sample_summary(run_id="run-new", session_id="old-name", started_at="2026-12-22T11:00:00+00:00")
        await storage.save_run(older)
        await storage.save_run(newer)

        assert (await storage.get_latest_run()).run_id == "run-new"
        # A name that matches nothing does NOT empty the read any more.
        assert (await storage.get_latest_run(session_id="new-name")).run_id == "run-new"

        result = await storage.get_map(run_id="run-old")
        assert result["run_id"] == "run-old"
        assert result["summary"]["session_id"] == "old-name"

        scoped = await storage.get_map(session_id="new-name")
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


async def _add_discard(
    engine,
    *,
    host: str,
    path_prefix: str = "",
    status: str = "active",
    reason: str = "static_content",
    detail: str = "",
    decided_run_id: str | None = None,
) -> int:
    """Insert one discard through the ORM (J2a has no creation API yet)."""
    factory = async_sessionmaker(engine, expire_on_commit=False)
    decided = status in ("active", "rejected", "revoked")
    async with factory() as session:
        async with session.begin():
            row = DiscardORM(
                host=host,
                path_prefix=path_prefix,
                reason=reason,
                detail=detail,
                status=status,
                created_by="user" if decided else "agent",
                decided_by="user" if decided else None,
                created_at="2026-12-27T00:00:00+00:00",
                decided_at="2026-12-27T00:00:00+00:00" if decided else None,
                decided_run_id=decided_run_id if decided else None,
                rows_at_decision=None,
            )
            session.add(row)
            await session.flush()
            return row.id


class TestDiscardsTable:
    @pytest.mark.asyncio
    async def test_partial_unique_index_blocks_two_live_discards_of_one_key(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()

        active_id = await _add_discard(
            engine, host="app.acme.example", path_prefix="/api", status="active"
        )
        with pytest.raises(IntegrityError):
            await _add_discard(
                engine, host="app.acme.example", path_prefix="/api", status="proposed"
            )
        # Closed statuses are history: the same key may repeat there.
        rejected_id = await _add_discard(
            engine, host="app.acme.example", path_prefix="/api", status="rejected"
        )
        assert (active_id, rejected_id) == (1, 2)
        # Another key (different prefix or host) is free.
        await _add_discard(
            engine, host="app.acme.example", path_prefix="/apiary", status="proposed"
        )
        await _add_discard(engine, host="", path_prefix="/api", status="proposed")
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_additive_migration_creates_the_table_with_its_index(self, tmp_path):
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
            names = {
                row[0]
                for row in (
                    await conn.execute(text("SELECT name FROM sqlite_master WHERE type='table'"))
                ).fetchall()
            }
            index_sql = (
                await conn.execute(
                    text(
                        "SELECT sql FROM sqlite_master WHERE type='index' "
                        "AND tbl_name='cartographer_discards'"
                    )
                )
            ).scalar()
        assert "cartographer_discards" in names
        assert "UNIQUE INDEX" in index_sql
        assert "WHERE status IN ('proposed', 'active')" in index_sql

        # The old run survived and the new table enforces its live-key rule.
        latest = await storage.get_latest_run()
        assert latest is not None
        assert latest.run_id == "legacy-run"
        await _add_discard(engine, host="app.acme.example", status="active")
        with pytest.raises(IntegrityError):
            await _add_discard(engine, host="app.acme.example", status="proposed")
        await engine.dispose()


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
                "evidence": "none",
                "in_js": True,
                "candidate_hosts": ["app.acme.example", "acme.saashost.test"],
                "can_target": True,
                "access_varies": False,
                "discarded": False,
                "tested": None,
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
            "kind_counts": None,
            "discarded_count": None,
            "discarded_new_count": None,
            "discarded_ghost_fields_count": None,
            "tested_count": None,
            "tested_since": None,
            "tested_truncated": None,
        }
        assert summary_only["summary"] is not None
        assert (await storage.get_map(section="chunks"))["category_counts"] is None
        assert (await storage.get_map(section="chunks"))["kind_counts"] is None
        assert (await storage.get_map(section="boundaries"))["category_counts"] is None
        assert (await storage.get_map(section="boundaries"))["kind_counts"] is None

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

# ── D17 (J1): the read-side tree over the same view ─────────────────────────


def _tree_ep(
    *,
    host: str,
    path: str,
    category: str = "in_scope",
    risk: str = "medium",
    kind: str = "shadow",
    method: str = "GET",
    host_source: str = "literal",
    source_asset: str = "",
    operation_key: str = "",
    observed_statuses: list[int] | None = None,
    hit_count: int = 0,
    body_keys: list[str] | None = None,
    query_keys: list[str] | None = None,
) -> EndpointEntry:
    return EndpointEntry(
        kind=kind,  # type: ignore[arg-type]
        method=method,
        host=host,
        path_template=path,
        operation_key=operation_key,
        source_asset=source_asset,
        risk=risk,  # type: ignore[arg-type]
        body_keys=list(body_keys or []),
        query_keys=list(query_keys or []),
        observed_statuses=list(observed_statuses or []),
        hit_count=hit_count,
        category=category,
        host_source=host_source,
    )


def _tree_scenario_entries() -> list[EndpointEntry]:
    return [
        _tree_ep(
            host="app.acme.example",
            path="/api/v1/users",
            risk="high",
            source_asset="https://app.acme.example/main.js",
            query_keys=["user_id"],
            body_keys=["email"],
            hit_count=3,
            observed_statuses=[200],
            method="POST",
            operation_key="createUser",
        ),
        _tree_ep(
            host="app.acme.example",
            path="/api/v1/users/{id}",
            risk="medium",
            source_asset="https://app.acme.example/main.js",
            query_keys=["user_id"],
        ),
        _tree_ep(
            host="app.acme.example",
            path="/api/v1/orders/crt_aaaaaaaaaaaa",
            risk="low",
            source_asset="https://app.acme.example/lazy.js",
        ),
        _tree_ep(
            host="app.acme.example",
            path="/api/v1/orders/crt_bbbbbbbbbbbb",
            risk="low",
            source_asset="https://app.acme.example/lazy.js",
        ),
        _tree_ep(
            host="app.acme.example",
            path="/api/secret",
            # D20: a ``shadow`` 404-only row is mentioned by a script, so it
            # stays visible (``in_js``) and counts in ``not_found_only_count``;
            # a 404-only row with no script mention is hidden as ``unconfirmed``.
            kind="shadow",
            risk="high",
            observed_statuses=[404],
        ),
        _tree_ep(
            host="app.acme.example",
            path="/api/me",
            risk="medium",
            query_keys=["user_id"],
        ),
        _tree_ep(
            host="www.{param}.acme.example",
            path="/embed",
            category="related",
            risk="medium",
        ),
        _tree_ep(
            host="",
            path="/bare",
            category="unknown",
            risk="low",
        ),
        _tree_ep(
            host="cdn.globex.test",
            path="/vendor/lib.js",
            category="third_party",
            risk="low",
        ),
        _tree_ep(
            host="app.acme.example",
            path="/static/app.css",
            category="static",
            risk="low",
        ),
    ]


async def _seed_tree_scenario(storage: CartographerStorage, *, run_id: str = "run-1") -> None:
    await storage.save_run(
        _sample_summary(run_id=run_id, session_id="sess-a"),
        endpoints=_tree_scenario_entries(),
        ghost_fields=[
            GhostFieldEntry(
                direction="unsent_entity_field",
                entity_family="user",
                write_method="PUT",
                write_host="app.acme.example",
                write_path_template="/api/v1/users/{id}",
                read_host="other.acme.example",
                read_path_template="/me",
                field_key="approval_state",
                classification="high",
            )
        ],
        chunks=[
            ChunkManifestEntry(
                chunk_url="https://app.acme.example/lazy.js",
                from_asset="https://app.acme.example/main.js",
            )
        ],
    )


class TestGetTree:
    @pytest.mark.asyncio
    async def test_no_run_returns_the_empty_tree_envelope(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        assert await storage.get_tree() == {
            "has_run": False,
            "run_id": None,
            "category_counts": _counts(),
            "kind_counts": _ZERO_KIND_COUNTS,
            "node": None,
            "children": [],
            "total_children": 0,
            "endpoints": [],
            "total_endpoints": 0,
            "connections": {
                "source_assets": [],
                "entities": [],
                "shared_id_keys": [],
                "totals": {"source_assets": 0, "entities": 0, "shared_id_keys": 0},
            },
            "trail": [],
            "discarded_count": 0,
            "discarded_new_count": 0,
            "tested_count": None,
            "tested_since": None,
            "tested_truncated": None,
        }
        await engine.dispose()

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("map_filters", "tree_filters"),
        [
            ({}, {}),
            ({"risk": "high"}, {"risk": "high"}),
            ({"host": "app.acme.example"}, {"host": "app.acme.example"}),
            ({"include_hidden": True}, {"include_hidden": True}),
            ({"category": "third_party"}, {"category": "third_party"}),
            (
                {"include_hidden": True, "risk": "low", "host": "app.acme.example"},
                {"include_hidden": True, "risk": "low", "host": "app.acme.example"},
            ),
        ],
    )
    async def test_root_count_sum_equals_the_map_endpoint_rows(
        self, tmp_path, map_filters, tree_filters
    ):
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        await _seed_tree_scenario(storage)

        mapped = await storage.get_map(section="endpoints", limit=1000, **map_filters)
        tree = await storage.get_tree(limit=1000, **tree_filters)

        assert tree["has_run"] is True
        assert tree["run_id"] == mapped["run_id"] == "run-1"
        # D17 invariant: sum of the root's children counts == map total rows.
        assert sum(child["endpoint_count"] for child in tree["children"]) == len(
            mapped["endpoints"]
        )
        assert tree["total_children"] == len(tree["children"])
        assert tree["node"] is None
        assert tree["category_counts"] == mapped["category_counts"]
        assert tree["endpoints"] == []
        assert tree["total_endpoints"] == 0
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_walks_root_category_host_path_using_returned_ids(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        await _seed_tree_scenario(storage)

        root = await storage.get_tree()
        assert root["trail"] == []
        assert [child["id"] for child in root["children"]] == [
            "in_scope",
            "related",
            "unknown",
        ]
        assert root["children"][0] == {
            "id": "in_scope",
            "level": "category",
            "label": "in_scope",
            "llm_label": None,
            "category": "in_scope",
            "host": "",
            "path_prefix": "",
            "endpoint_count": 6,
            "tested_count": 0,
            "not_found_only_count": 1,
            "kind_counts": {"shadow": 6, "blocked": 0, "observed": 0},
            "risk_counts": {"high": 2, "medium": 2, "low": 2},
            "expandable": True,
            "discard": None,
        }

        category = await storage.get_tree(node=root["children"][0]["id"])
        assert category["node"]["id"] == "in_scope"
        assert category["trail"] == ["in_scope"]
        assert [child["label"] for child in category["children"]] == ["app.acme.example"]
        assert category["connections"] == {
            "source_assets": [],
            "entities": [],
            "shared_id_keys": [],
            "totals": {"source_assets": 0, "entities": 0, "shared_id_keys": 0},
        }

        app = await storage.get_tree(node=category["children"][0]["id"])
        assert app["trail"] == ["in_scope", "in_scope|app.acme.example"]
        # /api branches into /api/v1 (4 rows) plus two single-row branches
        # (/api/me, /api/secret) exposed in /api's endpoints, so the host's
        # only child node is /api.
        assert [child["label"] for child in app["children"]] == ["/api"]
        assert app["endpoints"] == []
        assert app["total_endpoints"] == 0
        assert app["connections"]["totals"] == {
            "source_assets": 2,
            "entities": 1,
            "shared_id_keys": 0,
        }
        assert app["connections"]["source_assets"] == [
            {
                "asset": "https://app.acme.example/lazy.js",
                "loaded_from": "https://app.acme.example/main.js",
                "endpoint_count": 2,
            },
            {
                "asset": "https://app.acme.example/main.js",
                "loaded_from": None,
                "endpoint_count": 2,
            },
        ]
        expected_entity = {
            "entity_family": "user",
            "field_key": "approval_state",
            "direction": "unsent_entity_field",
            "write": {
                "method": "PUT",
                "host": "app.acme.example",
                "path_template": "/api/v1/users/{id}",
                # The write route materializes /api -> /api/v1 -> /api/v1/users
                # and ends at the row-level node of the route itself.
                "trail": [
                    "in_scope",
                    "in_scope|app.acme.example",
                    "in_scope|app.acme.example|/api",
                    "in_scope|app.acme.example|/api/v1",
                    "in_scope|app.acme.example|/api/v1/users",
                    "in_scope|app.acme.example|/api/v1/users/%7Bid%7D",
                ],
            },
            # The read route has no row: not in the view.
            "read": {"host": "other.acme.example", "path_template": "/me", "trail": None},
        }
        assert app["connections"]["entities"] == [expected_entity]

        api = await storage.get_tree(node=app["children"][0]["id"])
        assert api["trail"] == [
            "in_scope",
            "in_scope|app.acme.example",
            "in_scope|app.acme.example|/api",
        ]
        assert [child["label"] for child in api["children"]] == ["/api/v1"]
        # 404-only row (/api/secret) last, then D12.
        assert [ep["path_template"] for ep in api["endpoints"]] == [
            "/api/me",
            "/api/secret",
        ]
        assert api["connections"]["entities"] == [expected_entity]
        assert api["connections"]["shared_id_keys"] == []

        v1 = await storage.get_tree(node=api["children"][0]["id"])
        assert v1["node"]["label"] == "/api/v1"
        assert v1["trail"] == [
            "in_scope",
            "in_scope|app.acme.example",
            "in_scope|app.acme.example|/api",
            "in_scope|app.acme.example|/api/v1",
        ]
        assert [child["label"] for child in v1["children"]] == [
            "/api/v1/users",
            "/api/v1/orders/{id}",
        ]
        assert v1["endpoints"] == []
        # user_id is in two routes inside /api/v1 and one route outside it.
        # /api/me is a single-row branch: its trail ends at the row-level node.
        assert v1["connections"]["shared_id_keys"] == [
            {
                "key": "user_id",
                "inside_count": 2,
                "outside": [
                    {
                        "host": "app.acme.example",
                        "path_template": "/api/me",
                        "trail": [
                            "in_scope",
                            "in_scope|app.acme.example",
                            "in_scope|app.acme.example|/api",
                            "in_scope|app.acme.example|/api/me",
                        ],
                    }
                ],
            }
        ]
        children = {child["label"]: child for child in v1["children"]}

        users = await storage.get_tree(node=children["/api/v1/users"]["id"])
        assert [ep["path_template"] for ep in users["endpoints"]] == [
            "/api/v1/users",
            "/api/v1/users/{id}",
        ]
        assert users["endpoints"][0]["operation_key"] == "createUser"
        assert users["endpoints"][0]["observed_statuses"] == [200]

        orders = await storage.get_tree(node=children["/api/v1/orders/{id}"]["id"])
        assert orders["node"]["endpoint_count"] == 2
        assert [ep["path_template"] for ep in orders["endpoints"]] == [
            "/api/v1/orders/crt_aaaaaaaaaaaa",
            "/api/v1/orders/crt_bbbbbbbbbbbb",
        ]
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_empty_host_and_parameter_host_nodes_open(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        await _seed_tree_scenario(storage)

        category = await storage.get_tree(node="unknown")
        assert category["children"][0]["label"] == "(no host)"
        empty_host = await storage.get_tree(node=category["children"][0]["id"])
        assert empty_host["node"]["host"] == ""
        assert empty_host["node"]["label"] == "(no host)"
        assert [ep["path_template"] for ep in empty_host["endpoints"]] == ["/bare"]

        related = await storage.get_tree(node="related")
        param_child = related["children"][0]
        assert param_child["host"] == "www.{param}.acme.example"
        opened = await storage.get_tree(node=param_child["id"])
        assert opened["node"]["host"] == "www.{param}.acme.example"
        assert [ep["can_target"] for ep in opened["endpoints"]] == [False]
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_invalid_and_unknown_nodes(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        await _seed_tree_scenario(storage)

        with pytest.raises(ValueError):
            await storage.get_tree(node="banana")
        with pytest.raises(ValueError):
            await storage.get_tree(node="in_scope|app.acme.example|/api|extra")
        from pwnproxy.services.cartographer.tree import NodeNotFound

        with pytest.raises(NodeNotFound):
            await storage.get_tree(node="in_scope|nowhere.acme.example")
        with pytest.raises(NodeNotFound):
            await storage.get_tree(node="in_scope|app.acme.example|/nope")
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_explicit_run_id_tree_and_unknown_run_id(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        await storage.save_run(
            _sample_summary(run_id="run-1", session_id="sess-a"),
            endpoints=[_tree_ep(host="a.acme.example", path="/one", category="in_scope")],
        )
        await storage.save_run(
            _sample_summary(run_id="run-2", session_id="sess-a"),
            endpoints=[_tree_ep(host="b.acme.example", path="/two", category="in_scope")],
        )

        merged_root = await storage.get_tree()
        assert [child["endpoint_count"] for child in merged_root["children"]] == [2]

        first = await storage.get_tree(run_id="run-1")
        assert first["has_run"] is True
        assert first["run_id"] == "run-1"
        assert [child["endpoint_count"] for child in first["children"]] == [1]
        host = await storage.get_tree(run_id="run-1", node="in_scope")
        assert [child["host"] for child in host["children"]] == ["a.acme.example"]

        unknown = await storage.get_tree(run_id="no-such-run")
        assert unknown["has_run"] is False
        assert unknown["run_id"] is None
        assert unknown["children"] == []
        await engine.dispose()


class TestSharedViewCache:
    @pytest.mark.asyncio
    async def test_map_and_tree_share_one_view_build(self, tmp_path, monkeypatch):
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        await _seed_tree_scenario(storage)

        calls = {"count": 0}
        original = storage_module._build_endpoint_view

        def _counting(*args, **kwargs):
            calls["count"] += 1
            return original(*args, **kwargs)

        monkeypatch.setattr(storage_module, "_build_endpoint_view", _counting)

        root = await storage.get_tree()
        await storage.get_map(section="endpoints")
        await storage.get_tree(node=root["children"][0]["id"])
        assert calls["count"] == 1
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_returned_response_cannot_pollute_the_cache(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        await _seed_tree_scenario(storage)

        node_id = "in_scope|app.acme.example|/api"
        first = await storage.get_tree(node=node_id)
        assert first["endpoints"] and first["children"] and first["connections"]["source_assets"]
        snapshot = json.loads(json.dumps(first))

        # A caller mutating every nested container it received...
        first["endpoints"][0]["candidate_hosts"].append("evil.test")
        first["endpoints"][0]["method"] = "DELETE"
        first["children"].append({"id": "bogus"})
        first["connections"]["source_assets"].append({"asset": "x"})
        first["node"]["risk_counts"]["high"] = 999
        map_rows = await storage.get_map(section="endpoints", limit=1000)
        map_rows["endpoints"][0]["candidate_hosts"].append("mutation.test")

        again = await storage.get_tree(node=node_id)
        assert again == snapshot

        map_again = await storage.get_map(section="endpoints", limit=1000)
        assert "mutation.test" not in json.dumps(map_again["endpoints"])
        assert "evil.test" not in json.dumps(map_again["endpoints"])
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_two_engines_do_not_share_data(self, tmp_path):
        engine_a = create_async_engine(
            f"sqlite+aiosqlite:///{(tmp_path / 'a.db').as_posix()}"
        )
        engine_b = create_async_engine(
            f"sqlite+aiosqlite:///{(tmp_path / 'b.db').as_posix()}"
        )
        storage_a = CartographerStorage(engine_a)
        storage_b = CartographerStorage(engine_b)
        await storage_a.create_table()
        await storage_b.create_table()
        await storage_a.save_run(
            _sample_summary(run_id="run-a", session_id="sess-a"),
            endpoints=[_tree_ep(host="a.acme.example", path="/one")],
        )
        await storage_b.save_run(
            _sample_summary(run_id="run-b", session_id="sess-b"),
            endpoints=[_tree_ep(host="b.acme.example", path="/two")],
        )

        tree_a = await storage_a.get_tree()
        tree_b = await storage_b.get_tree()
        assert tree_a["run_id"] == "run-a"
        assert tree_b["run_id"] == "run-b"
        host_a = await storage_a.get_tree(node="in_scope")
        host_b = await storage_b.get_tree(node="in_scope")
        assert [child["host"] for child in host_a["children"]] == ["a.acme.example"]
        assert [child["host"] for child in host_b["children"]] == ["b.acme.example"]
        await engine_a.dispose()
        await engine_b.dispose()

    @pytest.mark.asyncio
    async def test_same_process_save_run_invalidates_the_cache(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        await storage.save_run(
            _sample_summary(run_id="run-1", session_id="sess-a"),
            endpoints=[
                _tree_ep(
                    host="",
                    path="/api/legacy",
                    category="unknown",
                    body_keys=["user_id"],
                )
            ],
        )

        before = await storage.get_tree()
        assert before["category_counts"] == _counts(unknown=1)

        rows = await storage.read_session_endpoints()
        assert len(rows) == 1
        await storage.save_run(
            _sample_summary(run_id="run-2", session_id="sess-a"),
            endpoints=[_tree_ep(host="app.acme.example", path="/api/v1/users")],
            endpoint_rewrites=[
                EndpointRewrite(
                    row_id=rows[0].row_id,
                    category="in_scope",
                    host="app.acme.example",
                    host_source="page",
                )
            ],
        )

        after = await storage.get_tree()
        assert after["category_counts"] == _counts(in_scope=2)
        explicit = await storage.get_tree(run_id="run-1")
        assert explicit["category_counts"] == _counts(in_scope=1)
        # The write-back filled the old row's host: the tree groups it there.
        category = await storage.get_tree(run_id="run-1", node="in_scope")
        assert [child["host"] for child in category["children"]] == ["app.acme.example"]
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_write_from_another_engine_over_the_same_file_is_seen(
        self, tmp_path
    ):
        """Simulates the worker process: its save_run cannot bump our engine's
        generation, so the run set / run count in the key must do it."""
        db_path = (tmp_path / "shared.db").as_posix()
        reader_engine = create_async_engine(f"sqlite+aiosqlite:///{db_path}")
        writer_engine = create_async_engine(f"sqlite+aiosqlite:///{db_path}")
        reader = CartographerStorage(reader_engine)
        writer = CartographerStorage(writer_engine)
        await reader.create_table()
        await writer.create_table()
        await writer.save_run(
            _sample_summary(run_id="run-1", session_id="sess-a"),
            endpoints=[_tree_ep(host="app.acme.example", path="/api/a", category="unknown")],
        )

        # Prime the explicit-run and coalesced caches of the reader engine.
        assert (await reader.get_tree(run_id="run-1"))["category_counts"] == _counts(
            unknown=1
        )
        assert (await reader.get_tree())["category_counts"] == _counts(unknown=1)
        assert (await reader.get_map(section="endpoints", run_id="run-1"))[
            "category_counts"
        ] == _counts(unknown=1)
        rows = await writer.read_session_endpoints()
        assert [row.row_id for row in rows] == [1]

        await writer.save_run(
            _sample_summary(run_id="run-2", session_id="sess-a"),
            endpoints=[_tree_ep(host="app.acme.example", path="/api/b", category="in_scope")],
            endpoint_rewrites=[
                EndpointRewrite(
                    row_id=1, category="in_scope", host="", host_source=""
                )
            ],
        )

        # Explicit run_id read of the OLD run must see the rewritten category;
        # the coalesced read must see the new run too.
        explicit_tree = await reader.get_tree(run_id="run-1")
        explicit_map = await reader.get_map(section="endpoints", run_id="run-1")
        coalesced = await reader.get_tree()
        assert explicit_tree["category_counts"] == _counts(in_scope=1)
        assert explicit_map["category_counts"] == _counts(in_scope=1)
        assert coalesced["run_id"] == "run-2"
        assert coalesced["category_counts"] == _counts(in_scope=2)
        assert [ep["category"] for ep in explicit_map["endpoints"]] == ["in_scope"]
        await reader_engine.dispose()
        await writer_engine.dispose()

    @pytest.mark.asyncio
    async def test_closed_engine_is_not_retained_by_the_cache(self, tmp_path):
        import gc
        import weakref

        from pwnproxy.services.cartographer import view_cache

        baseline = view_cache.cached_engine_count()
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        await storage.save_run(
            _sample_summary(),
            endpoints=[_tree_ep(host="app.acme.example", path="/api/v1/users")],
        )
        await storage.get_tree()
        await storage.get_map(section="endpoints")
        ref = weakref.ref(engine)

        await engine.dispose()
        del storage
        del engine
        gc.collect()

        assert ref() is None
        assert view_cache.cached_engine_count() <= baseline

    @pytest.mark.asyncio
    async def test_additive_migration_bumps_the_generation_once(self, tmp_path):
        """A migration that adds columns invalidates views; a no-op one does not."""
        from pwnproxy.services.cartographer import view_cache

        db_path = (tmp_path / "legacy.db").as_posix()
        engine = create_async_engine(f"sqlite+aiosqlite:///{db_path}")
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
        storage = CartographerStorage(engine)
        baseline = view_cache.cache_generation(engine)

        await storage.create_table()
        migrated = view_cache.cache_generation(engine)
        await storage.create_table()

        assert (migrated, view_cache.cache_generation(engine)) == (
            baseline + 1,
            migrated,
        )
        await engine.dispose()


class TestViewCacheModule:
    def test_key_separates_generation_run_total_explicit_run_and_versions(self):
        from pwnproxy.services.cartographer import view_cache

        def _key(
            *,
            generation: int = 0,
            run_total: int = 1,
            explicit_run_id: str | None = None,
            run_versions: list[tuple[str, str]] | None = None,
        ) -> tuple:
            return view_cache.make_view_key(
                generation=generation,
                run_total=run_total,
                explicit_run_id=explicit_run_id,
                run_versions=run_versions or [("run-1", "1")],
            )

        base = _key()
        assert base == _key()
        assert len(
            {
                base,
                _key(generation=1),
                _key(run_total=2),
                _key(explicit_run_id="run-1"),
                _key(explicit_run_id="run-2"),
                _key(run_versions=[("run-1", "2")]),
                _key(run_versions=[("run-1", "1"), ("run-2", "1")]),
            }
        ) == 7

    def test_cache_is_bounded_and_a_bump_drops_stale_views(self):
        from pwnproxy.services.cartographer import view_cache

        class _Engine:
            pass

        engine = _Engine()
        view = view_cache.EndpointView(
            rows=(),
            key_rows={},
            frequencies={},
            sort_keys={},
            segments={},
            ghost_fields=(),
            chunk_loaded_from={},
        )

        def _key(run_total: int, generation: int = 0) -> tuple:
            return view_cache.make_view_key(
                generation=generation,
                run_total=run_total,
                explicit_run_id=None,
                run_versions=[],
            )

        keys = [_key(n) for n in range(view_cache.MAX_ENTRIES_PER_ENGINE + 2)]
        for key in keys:
            view_cache.put_cached_view(engine, key, view)
        # Oldest two evicted; touching the oldest survivor refreshes its place.
        assert view_cache.get_cached_view(engine, keys[0]) is None
        assert view_cache.get_cached_view(engine, keys[1]) is None
        assert view_cache.get_cached_view(engine, keys[2]) is view
        extra = _key(100)
        view_cache.put_cached_view(engine, extra, view)
        assert view_cache.get_cached_view(engine, keys[3]) is None
        assert view_cache.get_cached_view(engine, keys[2]) is view
        assert view_cache.get_cached_view(engine, extra) is view

        view_cache.bump_generation(engine)
        assert view_cache.get_cached_view(engine, extra) is None
        # A view built before the bump can never be stored after it.
        stale = _key(200, generation=view_cache.cache_generation(engine) - 1)
        view_cache.put_cached_view(engine, stale, view)
        assert view_cache.get_cached_view(engine, stale) is None
        fresh = _key(200, generation=view_cache.cache_generation(engine))
        view_cache.put_cached_view(engine, fresh, view)
        assert view_cache.get_cached_view(engine, fresh) is view
        view_cache.clear_engine_cache(engine)
        assert view_cache.get_cached_view(engine, fresh) is None


# ── D17.2: opening a hidden-category node is the explicit request ────────────


class TestHiddenCategoryNodes:
    @pytest.mark.asyncio
    async def test_root_without_node_still_hides_hidden_categories(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        await _seed_tree_scenario(storage)

        root = await storage.get_tree()

        assert [child["id"] for child in root["children"]] == [
            "in_scope",
            "related",
            "unknown",
        ]
        assert root["category_counts"]["third_party"] == 1
        assert root["category_counts"]["static"] == 1
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_hidden_category_and_host_nodes_open_with_only_returned_ids(
        self, tmp_path
    ):
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        await _seed_tree_scenario(storage)

        opened = await storage.get_tree(node="third_party")
        explicit = await storage.get_tree(node="third_party", include_hidden=True)

        assert opened == explicit
        assert (opened["node"]["id"], opened["node"]["level"]) == (
            "third_party",
            "category",
        )
        assert [child["host"] for child in opened["children"]] == ["cdn.globex.test"]

        host = await storage.get_tree(node=opened["children"][0]["id"])
        assert host["node"]["id"] == "third_party|cdn.globex.test"
        assert [ep["path_template"] for ep in host["endpoints"]] == ["/vendor/lib.js"]

        static_node = await storage.get_tree(node="static")
        static_host = await storage.get_tree(node=static_node["children"][0]["id"])
        assert [ep["path_template"] for ep in static_host["endpoints"]] == [
            "/static/app.css"
        ]
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_hidden_node_keeps_filters_and_conflicting_category_is_not_found(
        self, tmp_path
    ):
        from pwnproxy.services.cartographer.tree import NodeNotFound

        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        await _seed_tree_scenario(storage)

        with pytest.raises(NodeNotFound):
            await storage.get_tree(node="third_party", category="in_scope")
        own = await storage.get_tree(node="third_party", category="third_party")
        assert own["node"]["id"] == "third_party"
        low = await storage.get_tree(node="third_party", risk="low")
        assert [child["host"] for child in low["children"]] == ["cdn.globex.test"]
        with pytest.raises(NodeNotFound):
            await storage.get_tree(node="third_party", risk="high")
        with pytest.raises(NodeNotFound):
            await storage.get_tree(node="third_party", host="app.acme.example")
        await engine.dispose()


# ── D17.4: one build at a time per engine ────────────────────────────────────


class TestConcurrentViewBuild:
    @pytest.mark.asyncio
    async def test_five_simultaneous_cold_reads_build_the_view_once(
        self, tmp_path, monkeypatch
    ):
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        await _seed_tree_scenario(storage)

        calls = {"count": 0}
        original = storage_module._build_endpoint_view

        def _slow_counting(*args, **kwargs):
            calls["count"] += 1
            time.sleep(0.05)
            return original(*args, **kwargs)

        monkeypatch.setattr(storage_module, "_build_endpoint_view", _slow_counting)

        responses = await asyncio.gather(
            *[
                storage.get_tree(node="in_scope|app.acme.example")
                for _ in range(5)
            ]
        )

        assert calls["count"] == 1
        assert all(response == responses[0] for response in responses)
        assert responses[0]["node"]["host"] == "app.acme.example"
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_a_failed_build_releases_the_lock_for_the_next_read(
        self, tmp_path, monkeypatch
    ):
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        await _seed_tree_scenario(storage)

        calls = {"count": 0}
        original = storage_module._build_endpoint_view

        def _flaky(*args, **kwargs):
            calls["count"] += 1
            if calls["count"] == 1:
                raise RuntimeError("build failed")
            return original(*args, **kwargs)

        monkeypatch.setattr(storage_module, "_build_endpoint_view", _flaky)

        with pytest.raises(RuntimeError, match="build failed"):
            await storage.get_tree(node="in_scope|app.acme.example")
        retry = await storage.get_tree(node="in_scope|app.acme.example")

        assert calls["count"] == 2
        assert retry["node"]["id"] == "in_scope|app.acme.example"
        await engine.dispose()


# ── D17.5: connection evidence travels in the cached view ────────────────────


class TestCachedConnectionEvidence:
    @pytest.mark.asyncio
    async def test_cached_host_and_path_nodes_do_not_query_ghost_or_chunk_tables(
        self, tmp_path
    ):
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        await _seed_tree_scenario(storage)

        host = await storage.get_tree(node="in_scope|app.acme.example")
        assert [entity["field_key"] for entity in host["connections"]["entities"]] == [
            "approval_state"
        ]
        assert host["connections"]["source_assets"] == [
            {
                "asset": "https://app.acme.example/lazy.js",
                "loaded_from": "https://app.acme.example/main.js",
                "endpoint_count": 2,
            },
            {
                "asset": "https://app.acme.example/main.js",
                "loaded_from": None,
                "endpoint_count": 2,
            },
        ]

        statements: list[str] = []

        def _record(conn, cursor, statement, parameters, context, executemany):
            statements.append(statement)

        event.listen(engine.sync_engine, "before_cursor_execute", _record)
        try:
            warm_host = await storage.get_tree(node="in_scope|app.acme.example")
            warm_path = await storage.get_tree(
                node="in_scope|app.acme.example|/api/v1"
            )
        finally:
            event.remove(engine.sync_engine, "before_cursor_execute", _record)

        assert not [
            statement
            for statement in statements
            if "cartographer_ghost_fields" in statement
            or "cartographer_chunks" in statement
        ]
        assert warm_host["connections"] == host["connections"]
        assert [
            entity["field_key"] for entity in warm_path["connections"]["entities"]
        ] == ["approval_state"]
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_ghost_field_from_another_engine_run_appears(self, tmp_path):
        db_path = (tmp_path / "shared.db").as_posix()
        reader_engine = create_async_engine(f"sqlite+aiosqlite:///{db_path}")
        writer_engine = create_async_engine(f"sqlite+aiosqlite:///{db_path}")
        reader = CartographerStorage(reader_engine)
        writer = CartographerStorage(writer_engine)
        await reader.create_table()
        await writer.create_table()

        def _ghost(field_key: str) -> GhostFieldEntry:
            return GhostFieldEntry(
                direction="unsent_entity_field",
                entity_family="user",
                write_method="PUT",
                write_host="app.acme.example",
                write_path_template="/api/v1/users/{id}",
                read_host="other.acme.example",
                read_path_template="/me",
                field_key=field_key,
                classification="high",
            )

        await writer.save_run(
            _sample_summary(run_id="run-1", session_id="sess-a"),
            endpoints=[_tree_ep(host="app.acme.example", path="/api/v1/users/{id}")],
            ghost_fields=[_ghost("old_field")],
        )
        first = await reader.get_tree(node="in_scope|app.acme.example")
        assert [e["field_key"] for e in first["connections"]["entities"]] == [
            "old_field"
        ]

        await writer.save_run(
            _sample_summary(run_id="run-2", session_id="sess-a"),
            endpoints=[_tree_ep(host="app.acme.example", path="/api/v1/users/{id}")],
            ghost_fields=[_ghost("new_field")],
        )
        second = await reader.get_tree(node="in_scope|app.acme.example")

        assert sorted(e["field_key"] for e in second["connections"]["entities"]) == [
            "new_field",
            "old_field",
        ]
        await reader_engine.dispose()
        await writer_engine.dispose()

    @pytest.mark.asyncio
    async def test_explicit_run_id_carries_only_its_own_ghost_and_chunk_evidence(
        self, tmp_path
    ):
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()

        def _ghost(field_key: str) -> GhostFieldEntry:
            return GhostFieldEntry(
                direction="unsent_entity_field",
                entity_family="user",
                write_method="PUT",
                write_host="app.acme.example",
                write_path_template="/api/v1/users",
                read_host="other.acme.example",
                read_path_template="/me",
                field_key=field_key,
                classification="high",
            )

        lazy_asset = "https://app.acme.example/lazy.js"
        endpoints = [
            _tree_ep(
                host="app.acme.example",
                path="/api/v1/users",
                source_asset=lazy_asset,
            )
        ]
        await storage.save_run(
            _sample_summary(run_id="run-1", session_id="sess-a"),
            endpoints=endpoints,
            ghost_fields=[_ghost("old_field")],
            chunks=[
                ChunkManifestEntry(
                    chunk_url=lazy_asset,
                    from_asset="https://app.acme.example/old-main.js",
                )
            ],
        )
        await storage.save_run(
            _sample_summary(run_id="run-2", session_id="sess-a"),
            endpoints=endpoints,
            ghost_fields=[_ghost("new_field")],
        )

        def _entity(field_key: str) -> dict:
            return {
                "entity_family": "user",
                "field_key": field_key,
                "direction": "unsent_entity_field",
                "write": {
                    "method": "PUT",
                    "host": "app.acme.example",
                    "path_template": "/api/v1/users",
                    "trail": [
                        "in_scope",
                        "in_scope|app.acme.example",
                        "in_scope|app.acme.example|/api/v1/users",
                    ],
                },
                # The read route has no row: not in the view.
                "read": {
                    "host": "other.acme.example",
                    "path_template": "/me",
                    "trail": None,
                },
            }

        def _connections(field_keys: list[str], loaded_from: str | None) -> dict:
            return {
                "source_assets": [
                    {
                        "asset": lazy_asset,
                        "loaded_from": loaded_from,
                        "endpoint_count": 1,
                    }
                ],
                "entities": [_entity(key) for key in field_keys],
                "shared_id_keys": [],
                "totals": {
                    "source_assets": 1,
                    "entities": len(field_keys),
                    "shared_id_keys": 0,
                },
            }

        host_node = "in_scope|app.acme.example"
        assert (await storage.get_tree(node=host_node, run_id="run-2"))[
            "connections"
        ] == _connections(["new_field"], None)
        assert (await storage.get_tree(node=host_node, run_id="run-1"))[
            "connections"
        ] == _connections(["old_field"], "https://app.acme.example/old-main.js")
        assert (await storage.get_tree(node=host_node))["connections"] == _connections(
            ["new_field", "old_field"], "https://app.acme.example/old-main.js"
        )
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_caller_mutation_cannot_pollute_cached_connection_evidence(
        self, tmp_path
    ):
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        await _seed_tree_scenario(storage)

        first = await storage.get_tree(node="in_scope|app.acme.example")
        assert first["connections"]["entities"]
        assert first["connections"]["source_assets"]
        snapshot = json.loads(json.dumps(first))

        first["connections"]["entities"][0]["write"]["path_template"] = "/pwned"
        first["connections"]["entities"].append({"entity_family": "evil"})
        first["connections"]["source_assets"][0]["loaded_from"] = "https://evil.test/x"
        first["connections"]["totals"]["entities"] = 99
        first["node"]["host"] = "evil.test"

        again = await storage.get_tree(node="in_scope|app.acme.example")
        assert again == snapshot
        await engine.dispose()


# ── D17.6: one run-selection helper for get_map and get_tree ─────────────────


class TestSharedRunSelection:
    @pytest.mark.asyncio
    async def test_map_and_tree_select_runs_through_the_same_function(
        self, tmp_path, monkeypatch
    ):
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        await _seed_tree_scenario(storage)

        calls: list[tuple[str | None, str | None]] = []
        original = storage_module._select_runs

        async def _spy(session, *, run_id, session_id):
            calls.append((run_id, session_id))
            return await original(session, run_id=run_id, session_id=session_id)

        monkeypatch.setattr(storage_module, "_select_runs", _spy)

        await storage.get_tree(run_id="run-1", session_id="sess-a")
        await storage.get_map(section="endpoints", run_id="run-1", session_id="sess-a")
        await storage.get_tree()
        await storage.get_map(section="endpoints")

        assert calls == [
            ("run-1", "sess-a"),
            ("run-1", "sess-a"),
            (None, None),
            (None, None),
        ]
        await engine.dispose()


# ── D19: discard effect on get_map / get_tree ────────────────────────────────


def _discard_map_entries() -> list[EndpointEntry]:
    return [
        _ep(
            host="app.acme.example",
            path="/api/items",
            category="in_scope",
            host_source="page",
            source_asset="https://app.acme.example/app.js",
            operation_key="listItems",
            slice_snippet="snippet-app",
            sink_tags=["export"],
        ),
        _ep(
            host="acme.saashost.test",
            path="/api/items",
            category="related",
            host_source="asset",
            source_asset="https://acme.saashost.test/app.js",
            operation_key="listItems",
            slice_snippet="snippet-saas",
            sink_tags=["export"],
        ),
        _ep(
            host="app.acme.example",
            path="/api/users",
            category="in_scope",
            host_source="literal",
            source_asset="https://app.acme.example/app.js",
            slice_snippet="snippet-users",
        ),
        _ep(
            host="static.acme.example",
            path="/assets/app.css",
            category="static",
            host_source="literal",
        ),
    ]


async def _seed_discard_map(engine) -> CartographerStorage:
    storage = CartographerStorage(engine)
    await storage.create_table()
    await storage.save_run(
        _sample_summary(run_id="run-1", session_id="sess-a"),
        endpoints=_discard_map_entries(),
        ghost_fields=_sample_entries()[1],
    )
    return storage


def _items_row(**overrides) -> dict:
    row = {
        "kind": "shadow",
        "method": "GET",
        "host": "app.acme.example",
        "path_template": "/api/items",
        "operation_key": "listItems",
        "source_asset": "https://app.acme.example/app.js",
        "risk": "medium",
        "body_keys": [],
        "query_keys": [],
        "required_gates": [],
        "sink_tags": ["export"],
        "observed_statuses": [],
        "hit_count": 0,
        "slice_snippet": "snippet-app",
        "semantic_notes": "",
        "category": "in_scope",
        "host_source": "page",
        "evidence": "none",
        "in_js": True,
        "candidate_hosts": ["app.acme.example", "acme.saashost.test"],
        "can_target": True,
        "access_varies": False,
        "discarded": False,
        "tested": None,
    }
    row.update(overrides)
    return row


def _users_row(**overrides) -> dict:
    row = {
        "kind": "shadow",
        "method": "GET",
        "host": "app.acme.example",
        "path_template": "/api/users",
        "operation_key": "",
        "source_asset": "https://app.acme.example/app.js",
        "risk": "medium",
        "body_keys": [],
        "query_keys": [],
        "required_gates": [],
        "sink_tags": [],
        "observed_statuses": [],
        "hit_count": 0,
        "slice_snippet": "snippet-users",
        "semantic_notes": "",
        "category": "in_scope",
        "host_source": "literal",
        "evidence": "none",
        "in_js": True,
        "candidate_hosts": ["app.acme.example"],
        "can_target": True,
        "access_varies": False,
        "discarded": False,
        "tested": None,
    }
    row.update(overrides)
    return row


class TestDiscardMapEffect:
    @pytest.mark.asyncio
    async def test_active_discard_hides_rows_and_ghost_fields_by_write_side(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = await _seed_discard_map(engine)
        await _add_discard(
            engine,
            host="app.acme.example",
            path_prefix="/api/users",
            status="active",
            reason="static_content",
            decided_run_id="run-1",
        )
        # The ghost fixture writes to app.example.com/api/users/{id}.
        await _add_discard(
            engine,
            host="app.example.com",
            path_prefix="/api/users",
            status="active",
            reason="static_content",
            decided_run_id="run-1",
        )

        default = await storage.get_map(session_id="sess-a")
        assert default["endpoints"] == [_items_row()]
        assert default["category_counts"] == _counts(in_scope=2, static=1)
        assert default["discarded_count"] == 1
        assert default["discarded_new_count"] == 0
        assert default["discarded_ghost_fields_count"] == 1
        ghost_entries = _sample_entries()[1]
        assert default["ghost_fields"] == [
            {**ghost_entries[1].to_dict(), "discarded": False}
        ]

        shown = await storage.get_map(session_id="sess-a", include_discarded=True)
        assert shown["endpoints"] == [_items_row(), _users_row(discarded=True)]
        assert shown["category_counts"] == default["category_counts"]
        assert shown["discarded_count"] == 1
        assert shown["discarded_new_count"] == 0
        assert shown["discarded_ghost_fields_count"] == 1
        assert shown["ghost_fields"] == [
            {**ghost_entries[0].to_dict(), "discarded": True},
            {**ghost_entries[1].to_dict(), "discarded": False},
        ]

        # A section without endpoints/ghost fields: the counters are null.
        summary = await storage.get_map(section="summary", session_id="sess-a")
        assert (
            summary["discarded_count"],
            summary["discarded_new_count"],
            summary["discarded_ghost_fields_count"],
        ) == (None, None, None)
        endpoints_only = await storage.get_map(section="endpoints", session_id="sess-a")
        assert (
            endpoints_only["discarded_count"],
            endpoints_only["discarded_new_count"],
            endpoints_only["discarded_ghost_fields_count"],
        ) == (1, 0, None)
        ghosts_only = await storage.get_map(section="ghost_fields", session_id="sess-a")
        assert (
            ghosts_only["discarded_count"],
            ghosts_only["discarded_new_count"],
            ghosts_only["discarded_ghost_fields_count"],
        ) == (None, None, 1)
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_proposed_discard_hides_nothing(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = await _seed_discard_map(engine)
        await _add_discard(
            engine,
            host="app.acme.example",
            path_prefix="/api/users",
            status="proposed",
            reason="dead_route",
        )

        default = await storage.get_map(session_id="sess-a")
        assert default["endpoints"] == [_items_row(), _users_row()]
        assert default["discarded_count"] == 0
        assert default["discarded_new_count"] == 0
        assert default["discarded_ghost_fields_count"] == 0
        ghost_entries = _sample_entries()[1]
        assert default["ghost_fields"] == [
            {**ghost_entries[0].to_dict(), "discarded": False},
            {**ghost_entries[1].to_dict(), "discarded": False},
        ]
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_partially_covered_grouped_row_moves_to_remaining_candidate(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = await _seed_discard_map(engine)
        await _add_discard(
            engine,
            host="app.acme.example",
            path_prefix="/api/items",
            status="active",
            decided_run_id="run-1",
        )

        moved = _items_row(
            host="acme.saashost.test",
            host_source="asset",
            category="related",
            source_asset="https://acme.saashost.test/app.js",
            candidate_hosts=["acme.saashost.test"],
            slice_snippet="snippet-saas",
        )
        default = await storage.get_map(session_id="sess-a")
        assert len(default["endpoints"]) == 2
        assert {row["path_template"]: row for row in default["endpoints"]} == {
            "/api/items": moved,
            "/api/users": _users_row(),
        }
        assert default["category_counts"] == _counts(in_scope=1, related=1, static=1)
        assert default["discarded_count"] == 0
        assert default["discarded_new_count"] == 0

        # The filters run on the placement: the row is no longer on its old host.
        old_host = await storage.get_map(session_id="sess-a", host="app.acme.example")
        assert old_host["endpoints"] == [_users_row()]
        assert old_host["category_counts"] == _counts(in_scope=1)
        new_host = await storage.get_map(session_id="sess-a", host="acme.saashost.test")
        assert new_host["endpoints"] == [moved]
        assert new_host["category_counts"] == _counts(related=1)
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_fully_covered_grouped_row_stays_on_its_host_marked(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = await _seed_discard_map(engine)
        await _add_discard(
            engine,
            host="app.acme.example",
            path_prefix="/api/items",
            status="active",
            decided_run_id="run-1",
        )
        await _add_discard(
            engine,
            host="acme.saashost.test",
            path_prefix="/api/items",
            status="active",
            decided_run_id="run-1",
        )

        default = await storage.get_map(session_id="sess-a")
        assert default["endpoints"] == [_users_row()]
        assert default["discarded_count"] == 1
        assert default["discarded_new_count"] == 0
        assert default["category_counts"] == _counts(in_scope=2, static=1)

        shown = await storage.get_map(session_id="sess-a", include_discarded=True)
        assert len(shown["endpoints"]) == len(default["endpoints"]) + default["discarded_count"]
        assert {row["path_template"]: row for row in shown["endpoints"]} == {
            "/api/items": _items_row(discarded=True),
            "/api/users": _users_row(),
        }
        # The hidden row kept its original host and full candidate list.
        assert shown["endpoints"][0]["candidate_hosts"] == [
            "app.acme.example",
            "acme.saashost.test",
        ]
        assert shown["discarded_count"] == default["discarded_count"]
        assert shown["discarded_new_count"] == default["discarded_new_count"]
        assert shown["category_counts"] == default["category_counts"]
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_read_side_of_ghost_field_never_hides_it(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = await _seed_discard_map(engine)
        # /v2/users is the READ side of approval_state, never its write side.
        await _add_discard(
            engine,
            host="api.example.com",
            path_prefix="/v2/users",
            status="active",
            reason="static_content",
        )
        default = await storage.get_map(session_id="sess-a")
        ghost_entries = _sample_entries()[1]
        assert default["ghost_fields"] == [
            {**ghost_entries[0].to_dict(), "discarded": False},
            {**ghost_entries[1].to_dict(), "discarded": False},
        ]
        assert default["discarded_ghost_fields_count"] == 0
        assert default["discarded_count"] == 0
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_ghost_field_count_uses_the_request_filters(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = await _seed_discard_map(engine)
        # The ghost fixture writes to app.example.com/api/users/{id}.
        await _add_discard(
            engine,
            host="app.example.com",
            path_prefix="/api/users",
            status="active",
            decided_run_id="run-1",
        )
        ghost_entries = _sample_entries()[1]

        # Hidden ghost is high-risk: asking risk=high still counts it as hidden.
        high = await storage.get_map(session_id="sess-a", section="ghost_fields", risk="high")
        assert high["ghost_fields"] == []
        assert high["discarded_ghost_fields_count"] == 1

        low = await storage.get_map(session_id="sess-a", section="ghost_fields", risk="low")
        assert low["ghost_fields"] == [{**ghost_entries[1].to_dict(), "discarded": False}]
        assert low["discarded_ghost_fields_count"] == 0

        # host filter matches write OR read host; the hidden one only matches app.
        by_app = await storage.get_map(session_id="sess-a", section="ghost_fields", host="app.example.com")
        assert by_app["ghost_fields"] == [{**ghost_entries[1].to_dict(), "discarded": False}]
        assert by_app["discarded_ghost_fields_count"] == 1
        by_other = await storage.get_map(
            session_id="sess-a", section="ghost_fields", host="cdn-mirror.example.org"
        )
        assert by_other["ghost_fields"] == [{**ghost_entries[1].to_dict(), "discarded": False}]
        assert by_other["discarded_ghost_fields_count"] == 0
        await engine.dispose()


class TestDiscardNewCount:
    @pytest.mark.asyncio
    async def test_first_run_ordinal_decides_new_discarded_rows(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        await storage.save_run(
            _sample_summary(
                run_id="run-1",
                session_id="sess-a",
                started_at="2026-12-22T10:00:00+00:00",
            ),
            endpoints=[
                _ep(host="app.acme.example", path="/api/old", category="in_scope", host_source="literal"),
                _ep(host="app.acme.example", path="/api/shared", category="in_scope", host_source="literal"),
            ],
        )
        await storage.save_run(
            _sample_summary(
                run_id="run-2",
                session_id="sess-a",
                started_at="2026-12-23T10:00:00+00:00",
            ),
            endpoints=[
                _ep(host="app.acme.example", path="/api/shared", category="in_scope", host_source="literal"),
                _ep(host="app.acme.example", path="/api/new", category="in_scope", host_source="literal"),
            ],
        )
        await _add_discard(
            engine,
            host="app.acme.example",
            path_prefix="/api",
            status="active",
            decided_run_id="run-1",
        )

        merged = await storage.get_map(session_id="sess-a")
        assert merged["endpoints"] == []
        assert (merged["discarded_count"], merged["discarded_new_count"]) == (3, 1)
        explicit = await storage.get_map(session_id="sess-a", run_id="run-1")
        assert explicit["endpoints"] == []
        # An explicit run_id cannot know what is new: null, never a false 0.
        assert (explicit["discarded_count"], explicit["discarded_new_count"]) == (2, None)
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_unknown_decided_run_id_is_null(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        await storage.save_run(
            _sample_summary(),
            endpoints=[_ep(host="app.acme.example", path="/api/a", category="in_scope", host_source="literal")],
        )
        await _add_discard(
            engine,
            host="app.acme.example",
            path_prefix="/api",
            status="active",
            decided_run_id="gone-run",
        )
        merged = await storage.get_map(session_id="sess-a")
        assert (merged["discarded_count"], merged["discarded_new_count"]) == (1, None)
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_no_discarded_rows_is_zero_even_for_an_explicit_run(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        await storage.save_run(
            _sample_summary(),
            endpoints=[_ep(host="app.acme.example", path="/api/a", category="in_scope", host_source="literal")],
        )
        await _add_discard(
            engine,
            host="other.host",
            path_prefix="",
            status="active",
            decided_run_id="gone-run",
        )
        merged = await storage.get_map(session_id="sess-a")
        assert (merged["discarded_count"], merged["discarded_new_count"]) == (0, 0)
        explicit = await storage.get_map(session_id="sess-a", run_id="run-1")
        assert (explicit["discarded_count"], explicit["discarded_new_count"]) == (0, 0)
        await engine.dispose()


class TestDiscardCacheAndCost:
    @pytest.mark.asyncio
    async def test_discards_apply_after_the_cache_without_rebuilding_the_view(
        self, tmp_path, monkeypatch
    ):
        engine = _make_engine(tmp_path)
        storage = await _seed_discard_map(engine)
        calls = {"count": 0}
        original = storage_module._build_endpoint_view

        def _counting(*args, **kwargs):
            calls["count"] += 1
            return original(*args, **kwargs)

        monkeypatch.setattr(storage_module, "_build_endpoint_view", _counting)

        before = await storage.get_map(session_id="sess-a")
        assert before["discarded_count"] == 0
        assert len(before["endpoints"]) == 2
        await storage.get_tree()
        assert calls["count"] == 1

        await _add_discard(
            engine,
            host="app.acme.example",
            path_prefix="/api/users",
            status="active",
            decided_run_id="run-1",
        )

        after = await storage.get_map(session_id="sess-a")
        assert [row["path_template"] for row in after["endpoints"]] == ["/api/items"]
        assert after["discarded_count"] == 1
        tree_after = await storage.get_tree()
        assert tree_after["discarded_count"] == 1
        # Discards are not part of the cache key: the cached view is reused.
        assert calls["count"] == 1
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_no_live_discards_never_calls_the_row_placement(self, tmp_path, monkeypatch):
        engine = _make_engine(tmp_path)
        storage = await _seed_discard_map(engine)

        def _boom(*args, **kwargs):
            raise AssertionError("place_rows must not run without live discards")

        monkeypatch.setattr(storage_module, "place_rows", _boom)
        # A closed discard is not alive either.
        await _add_discard(
            engine,
            host="app.acme.example",
            path_prefix="/api/users",
            status="rejected",
        )
        mapped = await storage.get_map(session_id="sess-a")
        tree = await storage.get_tree()
        assert (mapped["discarded_count"], mapped["discarded_new_count"]) == (0, 0)
        assert tree["discarded_count"] == 0
        await engine.dispose()


class TestDiscardTreeEffect:
    @pytest.mark.asyncio
    async def test_covered_node_opens_by_itself_and_root_counts_stay_complete(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        await _seed_tree_scenario(storage)
        discard_id = await _add_discard(
            engine,
            host="app.acme.example",
            path_prefix="/api/v1/users",
            status="active",
            reason="framework_internal",
            decided_run_id="run-1",
        )
        annotation = {
            "id": discard_id,
            "status": "active",
            "reason": "framework_internal",
            "node": "in_scope|app.acme.example|/api/v1/users",
        }

        root = await storage.get_tree()
        assert root["category_counts"] == _counts(
            in_scope=6, related=1, unknown=1, third_party=1, static=1
        )
        assert (root["discarded_count"], root["discarded_new_count"]) == (2, 0)
        in_scope_child = root["children"][0]
        assert (in_scope_child["id"], in_scope_child["endpoint_count"]) == ("in_scope", 4)
        assert in_scope_child["discard"] is None
        mapped = await storage.get_map(section="endpoints")
        assert sum(child["endpoint_count"] for child in root["children"]) == len(
            mapped["endpoints"]
        )
        assert root["category_counts"] == mapped["category_counts"]

        shown_root = await storage.get_tree(include_discarded=True)
        assert shown_root["children"][0]["endpoint_count"] == 6
        shown_map = await storage.get_map(section="endpoints", include_discarded=True)
        assert len(shown_map["endpoints"]) == 8
        assert sum(child["endpoint_count"] for child in shown_root["children"]) == len(
            shown_map["endpoints"]
        )

        category = await storage.get_tree(node="in_scope")
        assert category["node"]["discard"] is None
        host_child = category["children"][0]
        assert host_child["discard"] is None
        assert host_child["endpoint_count"] == 4

        # The node is wholly covered: it opens without include_discarded.
        users = await storage.get_tree(node="in_scope|app.acme.example|/api/v1/users")
        assert users["node"] == {
            "id": "in_scope|app.acme.example|/api/v1/users",
            "level": "path",
            "label": "/api/v1/users",
            "llm_label": None,
            "category": "in_scope",
            "host": "app.acme.example",
            "path_prefix": "/api/v1/users",
            "endpoint_count": 2,
            "tested_count": 0,
            "not_found_only_count": 0,
            "kind_counts": {"shadow": 2, "blocked": 0, "observed": 0},
            "risk_counts": {"high": 1, "medium": 1, "low": 0},
            "expandable": False,
            "discard": annotation,
        }
        assert (users["discarded_count"], users["discarded_new_count"]) == (2, 0)
        assert users["total_endpoints"] == 2
        assert users["endpoints"] == [
            {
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
                "discarded": True,
                "discard": annotation,
                "node": None,
                "tested": None,
            },
            {
                "kind": "shadow",
                "risk": "medium",
                "category": "in_scope",
                "evidence": "none",
                "in_js": True,
                "method": "GET",
                "host": "app.acme.example",
                "path_template": "/api/v1/users/{id}",
                "operation_key": "",
                "observed_statuses": [],
                "hit_count": 0,
                "can_target": True,
                "access_varies": False,
                "source_asset": "https://app.acme.example/main.js",
                "candidate_hosts": ["app.acme.example"],
                "discarded": True,
                "discard": annotation,
                "node": "in_scope|app.acme.example|/api/v1/users/%7Bid%7D",
                "tested": None,
            },
        ]

        # An ancestor node is not covered (only part of it is): its counters
        # include the discarded rows that fall inside it.
        v1 = await storage.get_tree(node="in_scope|app.acme.example|/api/v1")
        assert v1["node"]["discard"] is None
        assert [child["label"] for child in v1["children"]] == ["/api/v1/orders/{id}"]
        assert v1["node"]["endpoint_count"] == 2
        assert (v1["discarded_count"], v1["discarded_new_count"]) == (2, 0)
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_node_emptied_by_a_deeper_discard_answers_200_not_404(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        await _seed_tree_scenario(storage)
        await _add_discard(
            engine,
            host="app.acme.example",
            path_prefix="/api/v1/orders/{id}",
            status="active",
            reason="static_content",
            decided_run_id="run-1",
        )

        empty = await storage.get_tree(node="in_scope|app.acme.example|/api/v1/orders")
        assert empty["node"] == {
            "id": "in_scope|app.acme.example|/api/v1/orders",
            "level": "path",
            "label": "/api/v1/orders",
            "llm_label": None,
            "category": "in_scope",
            "host": "app.acme.example",
            "path_prefix": "/api/v1/orders",
            "endpoint_count": 0,
            "tested_count": 0,
            "not_found_only_count": 0,
            "kind_counts": {"shadow": 0, "blocked": 0, "observed": 0},
            "risk_counts": {"high": 0, "medium": 0, "low": 0},
            "expandable": False,
            "discard": None,
        }
        assert (
            empty["children"],
            empty["total_children"],
            empty["endpoints"],
            empty["total_endpoints"],
        ) == ([], 0, [], 0)
        assert empty["connections"] == {
            "source_assets": [],
            "entities": [],
            "shared_id_keys": [],
            "totals": {"source_assets": 0, "entities": 0, "shared_id_keys": 0},
        }
        assert (empty["discarded_count"], empty["discarded_new_count"]) == (2, 0)

        from pwnproxy.services.cartographer.tree import NodeNotFound

        with pytest.raises(NodeNotFound):
            await storage.get_tree(node="in_scope|app.acme.example|/api/v1/nothing")
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_proposed_discard_is_only_an_annotation(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        await _seed_tree_scenario(storage)
        discard_id = await _add_discard(
            engine,
            host="app.acme.example",
            path_prefix="",
            status="proposed",
            reason="dead_route",
        )
        annotation = {
            "id": discard_id,
            "status": "proposed",
            "reason": "dead_route",
            "node": "in_scope|app.acme.example",
        }

        root = await storage.get_tree()
        assert root["discarded_count"] == 0
        assert root["discarded_new_count"] == 0
        category = await storage.get_tree(node="in_scope")
        assert category["node"]["discard"] is None
        host_child = category["children"][0]
        assert host_child["discard"] == annotation
        assert host_child["endpoint_count"] == 6

        api = await storage.get_tree(node="in_scope|app.acme.example|/api")
        assert api["node"]["discard"] == annotation
        assert api["discarded_count"] == 0
        assert [ep["discarded"] for ep in api["endpoints"]] == [False, False]
        assert [ep["discard"] for ep in api["endpoints"]] == [annotation, annotation]
        assert [ep["node"] for ep in api["endpoints"]] == [
            "in_scope|app.acme.example|/api/me",
            "in_scope|app.acme.example|/api/secret",
        ]
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_opening_a_covered_candidate_host_places_the_shared_row_there(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        await storage.save_run(
            _sample_summary(run_id="run-1", session_id="sess-a"),
            endpoints=[
                _ep(
                    host="app.acme.example",
                    path="/api/items",
                    category="in_scope",
                    host_source="page",
                    source_asset="https://app.acme.example/app.js",
                    operation_key="listItems",
                ),
                _ep(
                    host="acme.saashost.test",
                    path="/api/items",
                    category="related",
                    host_source="asset",
                    source_asset="https://acme.saashost.test/app.js",
                    operation_key="listItems",
                ),
            ],
        )
        await _add_discard(
            engine, host="app.acme.example", status="active", decided_run_id="run-1"
        )
        acme_id = await _add_discard(
            engine, host="acme.saashost.test", status="active", decided_run_id="run-1"
        )
        assert (await storage.get_map(section="endpoints"))["endpoints"] == []
        mapped_shown = await storage.get_map(section="endpoints", include_discarded=True)
        assert mapped_shown["endpoints"][0]["host"] == "app.acme.example"
        assert mapped_shown["endpoints"][0]["category"] == "in_scope"
        assert (mapped_shown["discarded_count"], mapped_shown["discarded_new_count"]) == (1, 0)

        related = await storage.get_tree(node="related|acme.saashost.test")
        annotation = {
            "id": acme_id,
            "status": "active",
            "reason": "static_content",
            "node": "related|acme.saashost.test",
        }
        assert related["node"]["discard"] == annotation
        assert related["node"]["endpoint_count"] == 1
        assert related["endpoints"] == [
            {
                "kind": "shadow",
                "risk": "medium",
                "category": "related",
                "evidence": "none",
                "in_js": True,
                "method": "GET",
                "host": "acme.saashost.test",
                "path_template": "/api/items",
                "operation_key": "listItems",
                "observed_statuses": [],
                "hit_count": 0,
                "can_target": True,
                "access_varies": False,
                "source_asset": "https://acme.saashost.test/app.js",
                "candidate_hosts": ["app.acme.example", "acme.saashost.test"],
                "discarded": True,
                "discard": annotation,
                "node": "related|acme.saashost.test|/api/items",
                "tested": None,
            }
        ]
        assert (related["discarded_count"], related["discarded_new_count"]) == (1, 0)
        await engine.dispose()


class TestDiscardEmptiedNodeStillExists:
    """D19: 404 only when the node has no rows in this placement NOR in the
    discard-free view; a node emptied by discards still answers 200 at zero."""

    @staticmethod
    async def _seed_split_host(engine) -> CartographerStorage:
        storage = CartographerStorage(engine)
        await storage.create_table()
        await storage.save_run(
            _sample_summary(run_id="r1", session_id="sess-a"),
            endpoints=[
                _ep(
                    host="g.acme.example",
                    path="/api/v1/x",
                    category="in_scope",
                    host_source="page",
                ),
                _ep(
                    host="h.acme.test",
                    path="/api/v1/x",
                    category="related",
                    host_source="page",
                ),
            ],
        )
        await _add_discard(
            engine,
            host="g.acme.example",
            path_prefix="",
            status="active",
            decided_run_id="r1",
        )
        await _add_discard(
            engine,
            host="h.acme.test",
            path_prefix="/api/v1",
            status="active",
            decided_run_id="r1",
        )
        return storage

    @pytest.mark.asyncio
    async def test_node_emptied_by_discards_answers_200_with_zeroed_lists(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = await self._seed_split_host(engine)
        from pwnproxy.services.cartographer.tree import encode_node_id

        level = await storage.get_tree(node=encode_node_id("related", "h.acme.test"))
        assert level["node"] == {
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
        assert (level["children"], level["total_children"]) == ([], 0)
        assert (level["endpoints"], level["total_endpoints"]) == ([], 0)
        assert level["connections"] == {
            "source_assets": [],
            "entities": [],
            "shared_id_keys": [],
            "totals": {"source_assets": 0, "entities": 0, "shared_id_keys": 0},
        }
        # The trail is the structural chain in the discard-free view: the
        # placement has no rows here, but the node still opens through its
        # category and host ids.
        assert level["trail"] == ["related", "related|h.acme.test"]
        assert level["category_counts"] == _counts(related=1)
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_emptied_node_reports_its_discarded_counters(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = await self._seed_split_host(engine)
        from pwnproxy.services.cartographer.tree import encode_node_id

        level = await storage.get_tree(node=encode_node_id("related", "h.acme.test"))
        assert (level["discarded_count"], level["discarded_new_count"]) == (1, 0)
        explicit = await storage.get_tree(
            node=encode_node_id("related", "h.acme.test"), run_id="r1"
        )
        assert explicit["discarded_count"] == 1
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_opening_the_emptied_node_with_include_discarded_returns_the_row(
        self, tmp_path
    ):
        engine = _make_engine(tmp_path)
        storage = await self._seed_split_host(engine)
        from pwnproxy.services.cartographer.tree import encode_node_id

        level = await storage.get_tree(
            node=encode_node_id("related", "h.acme.test"), include_discarded=True
        )
        annotation = {
            "id": 2,
            "status": "active",
            "reason": "static_content",
            "node": "related|h.acme.test|/api/v1",
        }
        assert level["node"]["endpoint_count"] == 1
        assert level["total_endpoints"] == 1
        assert level["endpoints"] == [
            {
                "kind": "shadow",
                "risk": "medium",
                "category": "related",
                "evidence": "none",
                "in_js": True,
                "method": "GET",
                "host": "h.acme.test",
                "path_template": "/api/v1/x",
                "operation_key": "",
                "observed_statuses": [],
                "hit_count": 0,
                "can_target": True,
                "access_varies": False,
                "source_asset": "",
                "candidate_hosts": ["g.acme.example", "h.acme.test"],
                "discarded": True,
                "discard": annotation,
                "node": "related|h.acme.test|/api/v1/x",
                "tested": None,
            }
        ]
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_related_category_node_of_the_emptied_host_is_still_404(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = await self._seed_split_host(engine)
        from pwnproxy.services.cartographer.tree import NodeNotFound, encode_node_id

        with pytest.raises(NodeNotFound):
            await storage.get_tree(node=encode_node_id("related"))
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_other_host_node_in_the_row_category_is_still_404(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = await self._seed_split_host(engine)
        from pwnproxy.services.cartographer.tree import NodeNotFound, encode_node_id

        with pytest.raises(NodeNotFound):
            await storage.get_tree(node=encode_node_id("in_scope", "h.acme.test"))
        await engine.dispose()


class TestDiscardThreadOffload:
    @pytest.mark.asyncio
    async def test_discard_row_work_never_runs_on_the_event_loop_thread(
        self, tmp_path, monkeypatch
    ):
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        await storage.save_run(
            _sample_summary(run_id="run-1", session_id="sess-a"),
            endpoints=[
                _ep(
                    host="g.acme.example",
                    path="/api/v1/x",
                    category="in_scope",
                    host_source="page",
                ),
                _ep(
                    host="h.acme.test",
                    path="/api/v1/x",
                    category="related",
                    host_source="page",
                ),
            ],
        )
        # Whole host discarded: the grouped row moves to its remaining host.
        await _add_discard(
            engine,
            host="g.acme.example",
            path_prefix="",
            status="active",
            decided_run_id="run-1",
        )
        loop_thread = threading.get_ident()
        calls: list[tuple[str, int]] = []
        for name in (
            "place_rows",
            "_filter_endpoint_rows",
            "count_new_discarded",
            "filter_rows_for_node",
        ):
            original = getattr(storage_module, name)

            def _spy(*args, _name=name, _original=original, **kwargs):
                calls.append((_name, threading.get_ident()))
                return _original(*args, **kwargs)

            monkeypatch.setattr(storage_module, name, _spy)

        mapped = await storage.get_map(section="endpoints")
        assert [row["host"] for row in mapped["endpoints"]] == ["h.acme.test"]
        assert {name for name, _ in calls} == {
            "place_rows",
            "_filter_endpoint_rows",
            "count_new_discarded",
        }
        assert all(thread != loop_thread for _, thread in calls), calls

        calls.clear()
        root = await storage.get_tree()
        assert [child["id"] for child in root["children"]] == ["related"]
        assert {name for name, _ in calls} == {
            "place_rows",
            "_filter_endpoint_rows",
            "count_new_discarded",
        }
        assert all(thread != loop_thread for _, thread in calls), calls

        # A node emptied because its row moved to another host: the discard-free
        # re-filter that decides 200 vs 404 also runs off the event loop.
        calls.clear()
        emptied = await storage.get_tree(node="in_scope|g.acme.example")
        assert emptied["node"]["endpoint_count"] == 0
        assert (emptied["children"], emptied["endpoints"]) == ([], [])
        names_called = [name for name, _ in calls]
        assert names_called.count("place_rows") == 1
        assert names_called.count("_filter_endpoint_rows") == 2
        assert names_called.count("count_new_discarded") == 1
        assert "filter_rows_for_node" in names_called
        assert all(thread != loop_thread for _, thread in calls), calls
        await engine.dispose()


# ── D20 (J3a): view-only ``unconfirmed`` category and public ``kind`` ────────


def _view_tuple(row: dict) -> tuple:
    return (
        row["path_template"],
        row["category"],
        row["risk"],
        row["evidence"],
        row["in_js"],
        row["kind"],
        row["observed_statuses"],
    )


class TestUnconfirmedViewRule:
    @pytest.mark.asyncio
    async def test_node_emptied_by_kind_is_not_found_like_risk_or_category(self, tmp_path):
        """D20 clarification: ``kind`` filtering empties a node -> NodeNotFound
        (the API answers 404), like an over-narrow ``risk``/``category``; the
        200-with-zeros belongs only to nodes whose rows moved of category."""
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        await storage.save_run(
            _sample_summary(run_id="run-1", session_id="sess-a"),
            endpoints=[
                _ep(
                    host="app.acme.example",
                    path="/api/ok",
                    category="in_scope",
                    observed_statuses=[200],
                ),
            ],
        )
        from pwnproxy.services.cartographer.tree import NodeNotFound

        # The row is a visible shadow: opening its host with kind="blocked"
        # leaves no rows -> 404, never a zeroed level.
        with pytest.raises(NodeNotFound):
            await storage.get_tree(
                session_id="sess-a", node="in_scope|app.acme.example", kind="blocked"
            )
        # The same node with a matching kind opens fine.
        level = await storage.get_tree(
            session_id="sess-a", node="in_scope|app.acme.example", kind="shadow"
        )
        assert [row["path_template"] for row in level["endpoints"]] == ["/api/ok"]
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_404_only_row_without_js_is_hidden_low_and_counted(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        await storage.save_run(
            _sample_summary(run_id="run-1", session_id="sess-a"),
            endpoints=[
                _ep(
                    host="app.acme.example",
                    path="/api/ok",
                    category="in_scope",
                    risk="high",
                    observed_statuses=[200],
                ),
                _ep(
                    host="app.acme.example",
                    path="/api/gone",
                    category="in_scope",
                    kind="blocked",
                    risk="high",
                    observed_statuses=[404],
                ),
            ],
        )

        default = await storage.get_map(session_id="sess-a")
        assert [row["path_template"] for row in default["endpoints"]] == ["/api/ok"]
        assert default["category_counts"] == _counts(in_scope=1, unconfirmed=1)
        # kind_counts is the same request without kind: only the visible row.
        assert default["kind_counts"] == {"shadow": 1, "blocked": 0, "observed": 0}

        # The hidden row is reachable through an explicit category.
        by_category = await storage.get_map(session_id="sess-a", category="unconfirmed")
        assert [_view_tuple(row) for row in by_category["endpoints"]] == [
            ("/api/gone", "unconfirmed", "low", "not_found", False, "blocked", [404])
        ]
        assert by_category["category_counts"] == _counts(in_scope=1, unconfirmed=1)
        assert by_category["kind_counts"] == {"shadow": 0, "blocked": 1, "observed": 0}

        # ... and through include_hidden: visible high-risk row first, the
        # unconfirmed one (risk low) after it.
        every = await storage.get_map(session_id="sess-a", include_hidden=True)
        assert [_view_tuple(row) for row in every["endpoints"]] == [
            ("/api/ok", "in_scope", "high", "confirmed", True, "shadow", [200]),
            ("/api/gone", "unconfirmed", "low", "not_found", False, "blocked", [404]),
        ]
        assert every["kind_counts"] == {"shadow": 1, "blocked": 1, "observed": 0}

        # kind filters rows and never moves kind_counts (invariant to kind).
        blocked = await storage.get_map(
            session_id="sess-a", include_hidden=True, kind="blocked"
        )
        assert [_view_tuple(row) for row in blocked["endpoints"]] == [
            ("/api/gone", "unconfirmed", "low", "not_found", False, "blocked", [404])
        ]
        assert blocked["kind_counts"] == every["kind_counts"]
        hidden_blocked = await storage.get_map(session_id="sess-a", kind="blocked")
        assert hidden_blocked["endpoints"] == []
        assert hidden_blocked["kind_counts"] == default["kind_counts"]

        # Stored data is untouched: the rule is view-only.
        stored = {
            row.entry.path_template: row.entry
            for row in await storage.read_session_endpoints(session_id="sess-a")
        }
        assert (stored["/api/gone"].category, stored["/api/gone"].risk) == (
            "in_scope",
            "high",
        )

        # The tree hides it too, counts it, and opens its node by its id.
        root = await storage.get_tree(session_id="sess-a")
        assert root["category_counts"] == _counts(in_scope=1, unconfirmed=1)
        assert root["kind_counts"] == {"shadow": 1, "blocked": 0, "observed": 0}
        assert [child["id"] for child in root["children"]] == ["in_scope"]
        category_node = await storage.get_tree(session_id="sess-a", node="unconfirmed")
        assert category_node["node"]["category"] == "unconfirmed"
        assert [child["host"] for child in category_node["children"]] == [
            "app.acme.example"
        ]
        opened = await storage.get_tree(
            session_id="sess-a", node="unconfirmed|app.acme.example|/api"
        )
        assert [
            (
                row["path_template"],
                row["category"],
                row["risk"],
                row["evidence"],
                row["in_js"],
            )
            for row in opened["endpoints"]
        ] == [("/api/gone", "unconfirmed", "low", "not_found", False)]
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_403_and_mixed_statuses_stay_visible_and_hidden_categories_keep_risk(
        self, tmp_path
    ):
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        await storage.save_run(
            _sample_summary(run_id="run-1", session_id="sess-a"),
            endpoints=[
                _ep(
                    host="app.acme.example",
                    path="/api/forbidden",
                    category="in_scope",
                    kind="blocked",
                    risk="high",
                    observed_statuses=[403],
                ),
                _ep(
                    host="app.acme.example",
                    path="/api/mix",
                    category="in_scope",
                    kind="blocked",
                    risk="medium",
                    observed_statuses=[404, 403],
                ),
                _ep(
                    host="cdn.globex.test",
                    path="/api/track",
                    category="third_party",
                    kind="blocked",
                    risk="medium",
                    observed_statuses=[404],
                ),
            ],
        )

        default = await storage.get_map(session_id="sess-a")
        assert [_view_tuple(row) for row in default["endpoints"]] == [
            (
                "/api/forbidden",
                "in_scope",
                "high",
                "confirmed",
                False,
                "blocked",
                [403],
            ),
            ("/api/mix", "in_scope", "medium", "confirmed", False, "blocked", [404, 403]),
        ]
        assert default["category_counts"] == _counts(in_scope=2, third_party=1)
        hidden = await storage.get_map(session_id="sess-a", include_hidden=True)
        assert [_view_tuple(row) for row in hidden["endpoints"]] == [
            (
                "/api/forbidden",
                "in_scope",
                "high",
                "confirmed",
                False,
                "blocked",
                [403],
            ),
            ("/api/mix", "in_scope", "medium", "confirmed", False, "blocked", [404, 403]),
            # Negatives: a hidden category with only 404 keeps category and
            # risk; there is no ``unconfirmed`` row in the counts.
            (
                "/api/track",
                "third_party",
                "medium",
                "not_found",
                False,
                "blocked",
                [404],
            ),
        ]
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_explicit_run_id_applies_the_same_view_rule(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        await storage.save_run(
            _sample_summary(run_id="run-1", session_id="sess-a"),
            endpoints=[
                _ep(
                    host="app.acme.example",
                    path="/api/ok",
                    category="in_scope",
                    observed_statuses=[200],
                ),
                _ep(
                    host="app.acme.example",
                    path="/api/gone",
                    category="in_scope",
                    kind="blocked",
                    risk="high",
                    observed_statuses=[404],
                ),
            ],
        )

        raw = await storage.get_map(session_id="sess-a", run_id="run-1")
        assert [_view_tuple(row) for row in raw["endpoints"]] == [
            ("/api/ok", "in_scope", "medium", "confirmed", True, "shadow", [200])
        ]
        assert raw["category_counts"] == _counts(in_scope=1, unconfirmed=1)
        tree = await storage.get_tree(session_id="sess-a", run_id="run-1")
        assert tree["category_counts"] == _counts(in_scope=1, unconfirmed=1)
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_d12_rarity_does_not_count_unconfirmed_rows(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        await storage.save_run(
            _sample_summary(run_id="run-1", session_id="sess-a"),
            endpoints=[
                _ep(
                    host="app.acme.example",
                    path="/api/a",
                    category="in_scope",
                    risk="low",
                    sink_tags=["common"],
                    observed_statuses=[200],
                ),
                _ep(
                    host="app.acme.example",
                    path="/api/b",
                    category="in_scope",
                    risk="low",
                    sink_tags=["common"],
                    observed_statuses=[200],
                ),
                _ep(
                    host="app.acme.example",
                    path="/api/c",
                    category="in_scope",
                    risk="low",
                    sink_tags=["rare"],
                    observed_statuses=[200],
                ),
                _ep(
                    host="app.acme.example",
                    path="/api/u",
                    category="in_scope",
                    kind="blocked",
                    risk="low",
                    sink_tags=["rare"],
                    observed_statuses=[404],
                ),
            ],
        )

        default = await storage.get_map(session_id="sess-a")
        # ``/api/c`` is the only visible row with the ``rare`` tag: if the
        # hidden unconfirmed row still counted in the frequencies, ``rare``
        # would tie with ``common`` (2) and the tie-break would put /api/a and
        # /api/b first by id.
        assert [row["path_template"] for row in default["endpoints"]] == [
            "/api/c",
            "/api/a",
            "/api/b",
        ]
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_discarded_unconfirmed_branch_opens_from_the_tree(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        await storage.save_run(
            _sample_summary(run_id="run-1", session_id="sess-a"),
            endpoints=[
                _ep(
                    host="app.acme.example",
                    path="/api/gone",
                    category="in_scope",
                    kind="blocked",
                    risk="high",
                    observed_statuses=[404],
                ),
            ],
        )
        await _add_discard(
            engine,
            host="app.acme.example",
            path_prefix="/api",
            status="active",
            reason="dead_route",
            decided_run_id="run-1",
        )

        # D19 trap: the branch node takes the category from
        # ``MergeRecord.alternatives``; if the rule only rewrote
        # ``data["category"]`` this node would be placed under ``in_scope``
        # and opening ``unconfirmed|...`` would answer 404 or empty.
        opened = await storage.get_tree(
            session_id="sess-a", node="unconfirmed|app.acme.example|/api"
        )
        assert opened["node"]["category"] == "unconfirmed"
        assert opened["node"]["discard"]["node"] == "unconfirmed|app.acme.example|/api"
        assert opened["endpoints"] == [
            {
                "kind": "blocked",
                "risk": "low",
                "category": "unconfirmed",
                "evidence": "not_found",
                "in_js": False,
                "method": "GET",
                "host": "app.acme.example",
                "path_template": "/api/gone",
                "operation_key": "",
                "observed_statuses": [404],
                "hit_count": 0,
                "can_target": True,
                "access_varies": False,
                "source_asset": "",
                "candidate_hosts": ["app.acme.example"],
                "discarded": True,
                "discard": {
                    "id": 1,
                    "status": "active",
                    "reason": "dead_route",
                    "node": "unconfirmed|app.acme.example|/api",
                },
                "node": "unconfirmed|app.acme.example|/api/gone",
                "tested": None,
            }
        ]
        assert opened["discarded_count"] == 1

        # Same request without kind: the discarded row is excluded unless the
        # request asks for it (kind_counts never moves when kind is set).
        root = await storage.get_tree(session_id="sess-a", include_hidden=True)
        assert root["category_counts"] == _counts(unconfirmed=1)
        assert root["kind_counts"] == {"shadow": 0, "blocked": 0, "observed": 0}
        assert root["discarded_count"] == 1
        root_shown = await storage.get_tree(
            session_id="sess-a", include_hidden=True, include_discarded=True
        )
        assert root_shown["kind_counts"] == {"shadow": 0, "blocked": 1, "observed": 0}
        assert root_shown["discarded_count"] == 1

        shown = await storage.get_map(
            session_id="sess-a", include_hidden=True, include_discarded=True
        )
        assert [_view_tuple(row) for row in shown["endpoints"]] == [
            ("/api/gone", "unconfirmed", "low", "not_found", False, "blocked", [404])
        ]
        assert shown["endpoints"][0]["discarded"] is True
        assert shown["kind_counts"] == {"shadow": 0, "blocked": 1, "observed": 0}
        await engine.dispose()


# ── Run-format columns, ``first_run_id`` origin and the fused view paths ────


def _make_endpoint_entry(
    *,
    host: str = "app.acme.example",
    path: str = "/api/v1/users",
    method: str = "GET",
    kind: str = "observed",
    category: str = "unknown",
    risk: str = "medium",
    observed_statuses: list[int] | None = None,
    source_asset: str = "",
    evidence: str = "none",
    in_js: bool = False,
    hit_count: int = 1,
    slice_snippet: str = "",
) -> EndpointEntry:
    return EndpointEntry(
        kind=kind,  # type: ignore[arg-type]
        method=method,
        host=host,
        path_template=path,
        operation_key="",
        source_asset=source_asset,
        risk=risk,  # type: ignore[arg-type]
        observed_statuses=list(observed_statuses or []),
        hit_count=hit_count,
        slice_snippet=slice_snippet,
        category=category,
        evidence=evidence,  # type: ignore[arg-type]
        in_js=in_js,
    )


#: Duplicates one endpoint row with a forced ``first_run_id`` (test-only SQL:
#: builds P rows whose same-key twins carry different inherited origins).
_TWIN_ROW_SQL = """
INSERT INTO cartographer_endpoints
    (run_id, kind, method, host, path_template, operation_key, source_asset,
     risk, body_keys, query_keys, required_gates, sink_tags, observed_statuses,
     hit_count, slice_snippet, semantic_notes, category, host_source,
     bundle_offset, evidence, in_js, first_run_id)
SELECT run_id, kind, method, host, path_template, operation_key, source_asset,
       risk, body_keys, query_keys, required_gates, sink_tags, observed_statuses,
       hit_count, slice_snippet, semantic_notes, category, host_source,
       bundle_offset, evidence, in_js, :fid
FROM cartographer_endpoints
WHERE id = :rid
"""


#: Today's tables MINUS the run-format columns: the additive migration must
#: bring them back over pre-existing rows without touching a single value.
_LEGACY_RUNS_DDL = """
CREATE TABLE cartographer_runs (
    run_id VARCHAR(64) NOT NULL PRIMARY KEY,
    session_id VARCHAR(120) NOT NULL DEFAULT '',
    status VARCHAR(20) NOT NULL DEFAULT 'running',
    llm_status VARCHAR(20) NOT NULL DEFAULT 'skipped',
    llm_note TEXT NOT NULL DEFAULT '',
    started_at VARCHAR(40) NOT NULL DEFAULT '',
    finished_at VARCHAR(40),
    bundles_scanned INTEGER NOT NULL DEFAULT 0,
    bundles_from_cache INTEGER NOT NULL DEFAULT 0,
    bundles_truncated INTEGER NOT NULL DEFAULT 0,
    static_assets_fetched INTEGER NOT NULL DEFAULT 0,
    slices_total INTEGER NOT NULL DEFAULT 0,
    shadow_endpoints_count INTEGER NOT NULL DEFAULT 0,
    blocked_endpoints_count INTEGER NOT NULL DEFAULT 0,
    unsent_ghost_fields_count INTEGER NOT NULL DEFAULT 0,
    blind_write_fields_count INTEGER NOT NULL DEFAULT 0,
    lazy_chunks_hidden_count INTEGER NOT NULL DEFAULT 0,
    websockets_count INTEGER NOT NULL DEFAULT 0,
    high_risk_boundaries_count INTEGER NOT NULL DEFAULT 0,
    rules_version TEXT NOT NULL DEFAULT ''
)
"""

_LEGACY_ENDPOINTS_DDL = """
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
    semantic_notes TEXT NOT NULL DEFAULT '',
    category VARCHAR(20) NOT NULL DEFAULT 'unknown',
    host_source VARCHAR(20) NOT NULL DEFAULT '',
    bundle_offset INTEGER NOT NULL DEFAULT -1
)
"""


class TestD20ColumnsAndFirstRunId:
    @staticmethod
    async def _stored_columns(engine, path: str) -> list[tuple]:
        """Raw stored D20 columns of every row with one path (the entry never
        carries them): ``[(evidence, in_js, first_run_id), ...]`` oldest first."""
        async with engine.connect() as conn:
            result = await conn.execute(
                text(
                    "SELECT evidence, in_js, first_run_id FROM cartographer_endpoints"
                    " WHERE path_template = :path ORDER BY id"
                ),
                {"path": path},
            )
            return list(result)

    @pytest.mark.asyncio
    async def test_new_format_sums_and_origin_round_trip(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        await storage.save_run(
            _sample_summary(
                run_id="run-1",
                session_id="sess-a",
                observed_endpoints_count=1,
                unconfirmed_endpoints_count=1,
                traffic_rows_dropped=7,
            ),
            endpoints=[
                _make_endpoint_entry(
                    path="/api/ok",
                    kind="observed",
                    observed_statuses=[200],
                    evidence="confirmed",
                ),
                _make_endpoint_entry(
                    path="/api/gone",
                    kind="blocked",
                    observed_statuses=[404],
                    category="unconfirmed",
                    risk="low",
                    evidence="not_found",
                ),
            ],
        )
        summary = await storage.get_latest_run(session_id="sess-a")
        assert summary is not None
        assert (
            summary.observed_endpoints_count,
            summary.unconfirmed_endpoints_count,
            summary.traffic_rows_dropped,
        ) == (1, 1, 7)

        # Confirmed row: origin is this run; 404-only row: no origin at all.
        assert await self._stored_columns(engine, "/api/ok") == [("confirmed", 0, "run-1")]
        assert await self._stored_columns(engine, "/api/gone") == [("not_found", 0, None)]

        merged = await storage.get_map(session_id="sess-a")
        first = merged["endpoints"][0]
        assert first["access_varies"] is False
        assert "first_run_id" not in first
        # The tree publishes access_varies on every leaf it returns: walk down
        # to the deepest level that carries rows.
        tree = await storage.get_tree(session_id="sess-a")
        level = tree
        while level.get("children"):
            level = await storage.get_tree(
                session_id="sess-a", node=level["children"][0]["id"]
            )
        assert level["endpoints"], "the walk found no endpoint rows"
        assert all("access_varies" in row for row in level["endpoints"])
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_old_format_run_stores_nulls_despite_entry_defaults(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        await storage.save_run(
            _sample_summary(run_id="run-old", session_id="sess-a"),
            endpoints=[
                _make_endpoint_entry(
                    path="/api/ok",
                    kind="observed",
                    observed_statuses=[200],
                    evidence="confirmed",
                    in_js=True,
                ),
            ],
        )
        # The Entry defaults (``confirmed``/True) NEVER reach the table: an
        # old-format run stores NULL in the three columns.
        assert await self._stored_columns(engine, "/api/ok") == [(None, None, None)]
        summary = await storage.get_latest_run(session_id="sess-a")
        assert summary is not None
        assert summary.observed_endpoints_count is None
        assert summary.unconfirmed_endpoints_count is None
        assert summary.traffic_rows_dropped is None
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_first_run_id_inherited_from_new_previous_run(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        # run-1 (new format) carries the key: its own origin is run-1.
        await storage.save_run(
            _sample_summary(
                run_id="run-1",
                session_id="sess-a",
                observed_endpoints_count=1,
                started_at="2026-12-22T10:00:00+00:00",
                finished_at="2026-12-22T10:05:00+00:00",
            ),
            endpoints=[
                _make_endpoint_entry(path="/api/users", observed_statuses=[200], evidence="confirmed"),
            ],
        )
        # run-2 re-saves the same key plus a JS mention and a 404-only row.
        await storage.save_run(
            _sample_summary(
                run_id="run-2",
                session_id="sess-a",
                observed_endpoints_count=3,
                started_at="2026-12-23T10:00:00+00:00",
                finished_at="2026-12-23T10:05:00+00:00",
            ),
            endpoints=[
                _make_endpoint_entry(path="/api/users", observed_statuses=[200], evidence="confirmed"),
                _make_endpoint_entry(
                    path="/api/track",
                    kind="shadow",
                    host="cdn.globex.test",
                    source_asset="https://cdn.globex.test/app.js",
                    observed_statuses=[],
                    # What nobody asked for a script never carries traffic
                    # evidence: a mention settles to ``none`` WITH the mark.
                    evidence="none",
                    in_js=True,
                ),
                _make_endpoint_entry(
                    path="/api/gone",
                    kind="blocked",
                    observed_statuses=[404],
                    evidence="not_found",
                ),
            ],
        )
        # /api/users inherits P's own first_run_id (run-1) on BOTH rows; the
        # JS-mentioned key P did not carry takes THIS run; the 404-only row
        # has no origin.
        assert await self._stored_columns(engine, "/api/users") == [
            ("confirmed", 0, "run-1"),
            ("confirmed", 0, "run-1"),
        ]
        assert await self._stored_columns(engine, "/api/track") == [("none", 1, "run-2")]
        assert await self._stored_columns(engine, "/api/gone") == [("not_found", 0, None)]
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_first_run_id_walks_old_previous_runs_deriving_evidence(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        # P is old-format: its stored evidence stays NULL, but the walk must
        # derive ``confirmed`` from the statuses J3a already knows.
        await storage.save_run(
            _sample_summary(
                run_id="run-1",
                session_id="sess-a",
                started_at="2026-12-22T10:00:00+00:00",
                finished_at="2026-12-22T10:05:00+00:00",
            ),
            endpoints=[
                _make_endpoint_entry(path="/api/users", observed_statuses=[200]),
            ],
        )
        await storage.save_run(
            _sample_summary(
                run_id="run-2",
                session_id="sess-a",
                observed_endpoints_count=1,
                started_at="2026-12-23T10:00:00+00:00",
                finished_at="2026-12-23T10:05:00+00:00",
            ),
            endpoints=[
                _make_endpoint_entry(path="/api/users", observed_statuses=[200], evidence="confirmed"),
            ],
        )
        # The newest run-2 row points at the OLDEST signal run (run-1), even
        # though run-1 stored nothing (old format): the derivation is J3a's.
        assert await self._stored_columns(engine, "/api/users") == [
            (None, None, None),
            ("confirmed", 0, "run-1"),
        ]
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_fusion_path_reads_only_js_or_null_in_js_old_rows(self, tmp_path):
        """Newest run decides the fused path; old runs only come back when
        ``in_js`` is NULL or true (never the ``= 0`` dead rows)."""
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        # Old-format run with one shadow carrying the asset mark (in_js
        # derived at save time would be False... old format stores NULL, so
        # BOTH old rows below come through the NULL branch).
        await storage.save_run(
            _sample_summary(
                run_id="run-1",
                session_id="sess-a",
                started_at="2026-12-22T10:00:00+00:00",
                finished_at="2026-12-22T10:05:00+00:00",
            ),
            endpoints=[
                _make_endpoint_entry(
                    path="/legacy",
                    kind="shadow",
                    host="acme.saashost.test",
                    source_asset="https://acme.saashost.test/app.js",
                    observed_statuses=[],
                ),
            ],
        )
        # New-format run: the fused view takes everything of run-2.
        await storage.save_run(
            _sample_summary(
                run_id="run-2",
                session_id="sess-a",
                observed_endpoints_count=1,
                started_at="2026-12-23T10:00:00+00:00",
                finished_at="2026-12-23T10:05:00+00:00",
            ),
            endpoints=[
                _make_endpoint_entry(path="/fresh", observed_statuses=[200], evidence="confirmed"),
            ],
        )
        merged = await storage.get_map(session_id="sess-a")
        paths = [row["path_template"] for row in merged["endpoints"]]
        # The old shadow row (NULL in_js) still enters the fusion.
        assert sorted(paths) == ["/fresh", "/legacy"]
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_sql_filter_stops_withdrawn_rows_before_the_view_builder(
        self, tmp_path, monkeypatch
    ):
        """With N new-format and no explicit run_id the fused selection lives in
        SQL: non-JS traffic rows of older new-format runs never even reach
        ``_build_endpoint_view`` (the fusion withdraws them anyway)."""
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        # Older new-format run: one plain traffic row, one JS-mentioned row,
        # one 404-only row. Only the JS mark may survive the SQL filter.
        await storage.save_run(
            _sample_summary(
                run_id="run-1",
                session_id="sess-a",
                observed_endpoints_count=3,
                started_at="2026-12-22T10:00:00+00:00",
                finished_at="2026-12-22T10:05:00+00:00",
            ),
            endpoints=[
                _make_endpoint_entry(
                    path="/old/api",
                    kind="observed",
                    observed_statuses=[200],
                    evidence="confirmed",
                ),
                _make_endpoint_entry(
                    path="/old/js",
                    kind="shadow",
                    host="cdn.globex.test",
                    source_asset="https://cdn.globex.test/app.js",
                    observed_statuses=[],
                    evidence="none",
                    in_js=True,
                ),
                _make_endpoint_entry(
                    path="/old/dead",
                    kind="blocked",
                    observed_statuses=[404],
                    evidence="not_found",
                ),
            ],
        )
        # Newest run decides the fused path.
        await storage.save_run(
            _sample_summary(
                run_id="run-2",
                session_id="sess-a",
                observed_endpoints_count=1,
                started_at="2026-12-23T10:00:00+00:00",
                finished_at="2026-12-23T10:05:00+00:00",
            ),
            endpoints=[
                _make_endpoint_entry(path="/fresh", observed_statuses=[200], evidence="confirmed"),
            ],
        )

        seen_paths: list[str] = []
        import pwnproxy.services.cartographer.storage as mod

        original_builder = mod._build_endpoint_view

        def spy(raw_rows, *args, **kwargs):
            seen_paths.extend(row[5] for row in raw_rows)  # path_template index
            return original_builder(raw_rows, *args, **kwargs)

        monkeypatch.setattr(mod, "_build_endpoint_view", spy)

        merged = await storage.get_map(session_id="sess-a")
        # The withdrawn traffic rows of run-1 NEVER reach the builder.
        assert "/old/api" not in seen_paths
        assert "/old/dead" not in seen_paths
        # Everything of N and the JS-marked old row still do.
        assert "/fresh" in seen_paths
        assert "/old/js" in seen_paths
        # The published map is exactly what the full read + merge produced.
        paths = sorted(row["path_template"] for row in merged["endpoints"])
        assert paths == ["/fresh", "/old/js"]
        await engine.dispose()

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("first_fid", "second_fid"),
        [
            (None, "run-z"),  # a null never masks a value ...
            ("run-z", None),  # ... in EITHER insertion order
            ("run-a", "run-z"),  # two placed values: the OLDEST RUN wins,
            ("run-z", "run-a"),  # not the row order, not alphabetical
            ("run-z", "ghost-9"),  # a vanished id loses to any placed run ...
            ("ghost-9", "run-z"),  # ... in either position
        ],
    )
    async def test_first_run_id_inheritance_follows_view_order_not_row_order(
        self, tmp_path, first_fid, second_fid
    ):
        """Two rows of P sharing ONE view key carry different first_run_ids:
        the inheritance keeps the OLDEST RUN among them in the view's order
        (``started_at``, ``run_id``), never the smallest row id."""
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        # Two placed ancestors whose ALPHABETICAL order reverses the chronological
        # one: ``run-z`` started first, yet sorts after ``run-a``.
        for run_id, day in (("run-z", "20"), ("run-a", "21")):
            await storage.save_run(
                _sample_summary(
                    run_id=run_id,
                    session_id="sess-a",
                    observed_endpoints_count=1,
                    started_at=f"2026-12-{day}T10:00:00+00:00",
                    finished_at=f"2026-12-{day}T10:05:00+00:00",
                ),
                endpoints=[
                    _make_endpoint_entry(
                        path="/api/users", observed_statuses=[200], evidence="confirmed"
                    ),
                ],
            )
        # P re-saves the key; its single row would inherit run-z.
        await storage.save_run(
            _sample_summary(
                run_id="run-p",
                session_id="sess-a",
                observed_endpoints_count=1,
                started_at="2026-12-22T10:00:00+00:00",
                finished_at="2026-12-22T10:05:00+00:00",
            ),
            endpoints=[
                _make_endpoint_entry(
                    path="/api/users", observed_statuses=[200], evidence="confirmed"
                ),
            ],
        )
        # Raw SQL: give P's two same-key rows the test's fid pair.
        async with engine.connect() as conn:
            row_id = (
                await conn.execute(
                    text(
                        "SELECT id FROM cartographer_endpoints"
                        " WHERE run_id = 'run-p' AND path_template = '/api/users'"
                    )
                )
            ).scalar_one()
            await conn.execute(
                text(_TWIN_ROW_SQL),
                {"fid": second_fid, "rid": row_id},
            )
            await conn.execute(
                text(
                    "UPDATE cartographer_endpoints SET first_run_id = :fid"
                    " WHERE id = :rid"
                ),
                {"fid": first_fid, "rid": row_id},
            )
            await conn.commit()
        # A newer run inheriting through P must land on the OLDEST placed run.
        await storage.save_run(
            _sample_summary(
                run_id="run-new",
                session_id="sess-a",
                observed_endpoints_count=1,
                started_at="2026-12-23T10:00:00+00:00",
                finished_at="2026-12-23T10:05:00+00:00",
            ),
            endpoints=[
                _make_endpoint_entry(
                    path="/api/users", observed_statuses=[200], evidence="confirmed"
                ),
            ],
        )
        async with engine.connect() as conn:
            fid = (
                await conn.execute(
                    text(
                        "SELECT first_run_id FROM cartographer_endpoints"
                        " WHERE run_id = 'run-new' AND path_template = '/api/users'"
                    )
                )
            ).scalar_one()
        assert fid == "run-z"
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_event_loop_keeps_beating_while_15k_rows_are_saved(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        # 40,000 old-format rows for the D9 rewrite budget.
        old_rows = [
            _make_endpoint_entry(
                path=f"/old/{i}",
                host=f"h{i % 7}.acme.example",
                kind="observed",
                observed_statuses=[200],
            )
            for i in range(40_000)
        ]
        await storage.save_run(_sample_summary(run_id="run-old", session_id="sess-a"), endpoints=old_rows)

        # Built BEFORE the beats start: the stall budget covers ``save_run``,
        # not building the fixture entries in the loop.
        new_rows = [
            _make_endpoint_entry(
                path=f"/new/{i}",
                host=f"h{i % 7}.acme.example",
                kind="observed",
                observed_statuses=[200],
                evidence="confirmed",
            )
            for i in range(15_000)
        ]

        beats: list[float] = []

        async def _beat():
            while True:
                beats.append(time.monotonic())
                await asyncio.sleep(0.005)

        beat_task = asyncio.create_task(_beat())
        try:
            await storage.save_run(
                _sample_summary(
                    run_id="run-new",
                    session_id="sess-a",
                    observed_endpoints_count=15_000,
                    started_at="2026-12-24T10:00:00+00:00",
                    finished_at="2026-12-24T10:05:00+00:00",
                ),
                endpoints=new_rows,
            )
        finally:
            beat_task.cancel()

        # The loop keeps beating while a big run is saved: the heavy reads
        # cross back in batches, so no single task holds it for long. The bar
        # is generous on purpose — this must not fail on a loaded machine;
        # the tight stall budget belongs to the dedicated measurements.
        gaps = [b - a for a, b in zip(beats, beats[1:], strict=False)]
        assert len(beats) > 20, f"only {len(beats)} beats during the write"
        worst = max(gaps)
        assert worst < 0.5, f"event loop stalled {worst:.3f}s during save_run"
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_read_session_endpoints_returns_stored_verdicts_and_filters_dead_marks(
        self, tmp_path
    ):
        """The light read brings the STORED trio back — null ``evidence`` is
        ``"none"``, null ``in_js`` is ``False`` — and only rows whose ``in_js``
        is NULL or true come back: the explicit ``= 0`` dead mark never
        re-enters the fusion."""
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        # Old-format run: the trio stays NULL in the table; the entry reports
        # the schema defaults ("none"/False), never invented verdicts.
        await storage.save_run(
            _sample_summary(run_id="run-old", session_id="sess-a"),
            endpoints=[
                _make_endpoint_entry(
                    path="/legacy", observed_statuses=[200], evidence="confirmed"
                ),
            ],
        )
        # New-format run: one confirmed row carrying the JS mark, one mention
        # nobody asked for (settles to ``none`` WITH the mark) and one dead
        # row explicitly marked not-in-JS.
        await storage.save_run(
            _sample_summary(
                run_id="run-new",
                session_id="sess-a",
                observed_endpoints_count=3,
            ),
            endpoints=[
                _make_endpoint_entry(
                    path="/marked",
                    observed_statuses=[200],
                    evidence="confirmed",
                    in_js=True,
                ),
                _make_endpoint_entry(
                    path="/js-mention",
                    kind="shadow",
                    host="cdn.globex.test",
                    source_asset="https://cdn.globex.test/app.js",
                    observed_statuses=[],
                    evidence="none",
                    in_js=True,
                ),
                _make_endpoint_entry(
                    path="/dead",
                    kind="blocked",
                    observed_statuses=[404],
                    evidence="not_found",
                    in_js=False,
                ),
            ],
        )
        rows = await storage.read_session_endpoints(session_id="sess-a")
        assert [
            (row.entry.path_template, row.entry.evidence, row.entry.in_js) for row in rows
        ] == [
            ("/legacy", "none", False),
            ("/marked", "confirmed", True),
            ("/js-mention", "none", True),
        ]
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_access_varies_published_on_observed_rows_both_paths(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        await storage.save_run(
            _sample_summary(
                run_id="run-1",
                session_id="sess-a",
                observed_endpoints_count=2,
            ),
            endpoints=[
                _make_endpoint_entry(
                    path="/mixed",
                    kind="observed",
                    observed_statuses=[401, 200],
                    evidence="confirmed",
                ),
                _make_endpoint_entry(
                    path="/plain",
                    kind="observed",
                    observed_statuses=[200],
                    evidence="confirmed",
                ),
            ],
        )
        merged = await storage.get_map(session_id="sess-a")
        flags = {row["path_template"]: row["access_varies"] for row in merged["endpoints"]}
        assert flags == {"/mixed": True, "/plain": False}
        opened = await storage.get_tree(session_id="sess-a", node="unknown|app.acme.example")
        tree_flags = {row["path_template"]: row["access_varies"] for row in opened["endpoints"]}
        assert tree_flags == {"/mixed": True, "/plain": False}
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_base_without_the_new_columns_migrates_and_reads_as_before(self, tmp_path):
        """A database that predates the run-format columns: one old-format run
        with a confirmed route, a script mention and a 404-only row. The
        migration must add the six columns as NULL and the readers must answer
        exactly what an equivalent freshly created base answers."""
        entries = [
            _make_endpoint_entry(
                path="/api/ok", observed_statuses=[200], risk="medium"
            ),
            _make_endpoint_entry(
                path="/js/track",
                kind="shadow",
                host="cdn.globex.test",
                source_asset="https://cdn.globex.test/app.js",
                risk="high",
            ),
            _make_endpoint_entry(
                path="/api/gone",
                kind="blocked",
                observed_statuses=[404],
                risk="low",
                hit_count=0,
            ),
        ]
        legacy_engine = create_async_engine(
            f"sqlite+aiosqlite:///{(tmp_path / 'legacy.db').as_posix()}"
        )
        async with legacy_engine.begin() as conn:
            await conn.execute(text(_LEGACY_RUNS_DDL))
            await conn.execute(text(_LEGACY_ENDPOINTS_DDL))
            await conn.execute(
                text(
                    "INSERT INTO cartographer_runs (run_id, session_id, status,"
                    " llm_status, started_at, finished_at, bundles_scanned,"
                    " shadow_endpoints_count) VALUES ('run-1', 'sess-a',"
                    " 'completed', 'ok', '2026-12-22T10:00:00+00:00',"
                    " '2026-12-22T10:05:00+00:00', 3, 2)"
                )
            )
            for entry in entries:
                data = entry.to_dict()
                await conn.execute(
                    text(
                        "INSERT INTO cartographer_endpoints (run_id, kind, method,"
                        " host, path_template, operation_key, source_asset, risk,"
                        " observed_statuses, hit_count, slice_snippet, category,"
                        " bundle_offset) VALUES ('run-1', :kind, :method, :host,"
                        " :path, '', :asset, :risk, :statuses, :hits, '',"
                        " 'unknown', -1)"
                    ),
                    {
                        "kind": data["kind"],
                        "method": data["method"],
                        "host": data["host"],
                        "path": data["path_template"],
                        "asset": data["source_asset"],
                        "risk": data["risk"],
                        "statuses": json.dumps(data["observed_statuses"]),
                        "hits": data["hit_count"],
                    },
                )
        storage = CartographerStorage(legacy_engine)
        await storage.create_table()

        # The six columns exist and every pre-existing value stays NULL.
        async with legacy_engine.connect() as conn:
            endpoint_cols = {
                row[1]
                for row in (
                    await conn.execute(text("PRAGMA table_info(cartographer_endpoints)"))
                ).fetchall()
            }
            run_cols = {
                row[1]
                for row in (await conn.execute(text("PRAGMA table_info(cartographer_runs)"))).fetchall()
            }
            trio = (
                await conn.execute(
                    text(
                        "SELECT evidence, in_js, first_run_id FROM cartographer_endpoints ORDER BY id"
                    )
                )
            ).all()
            totals = (
                await conn.execute(
                    text(
                        "SELECT observed_endpoints_count, unconfirmed_endpoints_count,"
                        " traffic_rows_dropped FROM cartographer_runs"
                    )
                )
            ).all()
        assert {"evidence", "in_js", "first_run_id"} <= endpoint_cols
        assert {"observed_endpoints_count", "unconfirmed_endpoints_count", "traffic_rows_dropped"} <= run_cols
        assert trio == [(None, None, None)] * 3
        assert totals == [(None, None, None)]
        summary = await storage.get_latest_run(session_id="sess-a")
        assert summary is not None
        assert (
            summary.observed_endpoints_count,
            summary.unconfirmed_endpoints_count,
            summary.traffic_rows_dropped,
        ) == (None, None, None)
        migrated = await storage.get_map(session_id="sess-a")

        # The same run saved through the API on a fresh base answers the same.
        fresh_engine = create_async_engine(
            f"sqlite+aiosqlite:///{(tmp_path / 'fresh.db').as_posix()}"
        )
        fresh_storage = CartographerStorage(fresh_engine)
        await fresh_storage.create_table()
        await fresh_storage.save_run(
            _sample_summary(run_id="run-1", session_id="sess-a"), endpoints=entries
        )
        fresh = await fresh_storage.get_map(session_id="sess-a")

        def _project(map_: dict) -> list:
            return sorted(
                (
                    row["path_template"],
                    row["kind"],
                    row["risk"],
                    row["category"],
                    tuple(row["observed_statuses"]),
                )
                for row in map_["endpoints"]
            )

        assert _project(migrated) == _project(fresh)
        assert len(migrated["endpoints"]) > 0
        assert migrated["category_counts"] == fresh["category_counts"]
        await legacy_engine.dispose()
        await fresh_engine.dispose()

    @pytest.mark.asyncio
    async def test_first_run_search_sees_the_host_the_rewrite_fills(self, tmp_path):
        """The origin search runs AFTER the write-back: a previous row stored
        with an empty host only joins its key once the rewrite fills it."""
        from pwnproxy.services.cartographer.storage import EndpointRewrite

        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        await storage.save_run(
            _sample_summary(
                run_id="run-1",
                session_id="sess-a",
                observed_endpoints_count=1,
                started_at="2026-12-22T10:00:00+00:00",
                finished_at="2026-12-22T10:05:00+00:00",
            ),
            endpoints=[
                _make_endpoint_entry(
                    path="/api/orders",
                    host="",
                    observed_statuses=[200],
                    evidence="confirmed",
                ),
            ],
        )
        async with engine.connect() as conn:
            row_id = (
                await conn.execute(
                    text(
                        "SELECT id FROM cartographer_endpoints WHERE run_id = 'run-1'"
                    )
                )
            ).scalar_one()
        await storage.save_run(
            _sample_summary(
                run_id="run-2",
                session_id="sess-a",
                observed_endpoints_count=1,
                started_at="2026-12-23T10:00:00+00:00",
                finished_at="2026-12-23T10:05:00+00:00",
            ),
            endpoints=[
                _make_endpoint_entry(
                    path="/api/orders",
                    host="app.acme.example",
                    observed_statuses=[200],
                    evidence="confirmed",
                ),
            ],
            endpoint_rewrites=[
                EndpointRewrite(
                    row_id=row_id,
                    category="in_scope",
                    host="app.acme.example",
                    host_source="page",
                )
            ],
        )
        async with engine.connect() as conn:
            fid = (
                await conn.execute(
                    text(
                        "SELECT first_run_id FROM cartographer_endpoints"
                        " WHERE run_id = 'run-2' AND path_template = '/api/orders'"
                    )
                )
            ).scalar_one()
        assert fid == "run-1"
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_old_p_walk_judges_by_derivation_not_by_stored_values(self, tmp_path):
        """P is old-format but a newer-format run sits BEFORE it: the walk
        still judges EVERY historic row as in J3a. Run-1 stored a blocked
        label with no JS mark; the statuses say ``confirmed``, so the map the
        session taught is the one that decides the origin."""
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        await storage.save_run(
            _sample_summary(
                run_id="run-1",
                session_id="sess-a",
                observed_endpoints_count=1,
                started_at="2026-12-22T10:00:00+00:00",
                finished_at="2026-12-22T10:05:00+00:00",
            ),
            endpoints=[
                _make_endpoint_entry(
                    path="/api/hidden",
                    observed_statuses=[403],
                    evidence="generic_block",
                    in_js=False,
                ),
            ],
        )
        await storage.save_run(
            _sample_summary(
                run_id="run-2",
                session_id="sess-a",
                started_at="2026-12-23T10:00:00+00:00",
                finished_at="2026-12-23T10:05:00+00:00",
            ),
        )
        await storage.save_run(
            _sample_summary(
                run_id="run-3",
                session_id="sess-a",
                observed_endpoints_count=1,
                started_at="2026-12-24T10:00:00+00:00",
                finished_at="2026-12-24T10:05:00+00:00",
            ),
            endpoints=[
                _make_endpoint_entry(
                    path="/api/hidden", observed_statuses=[200], evidence="confirmed"
                ),
            ],
        )
        # The origin is run-1 (statuses derive ``confirmed``), never run-3 —
        # the stored ``generic_block`` without the mark would have said so.
        columns = await self._stored_columns(engine, "/api/hidden")
        assert columns[-1] == ("confirmed", 0, "run-1")
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_discard_novelty_with_the_real_store(self, tmp_path):
        """Both novelty counters — ``discarded_new_count`` of the map and
        ``new_since_count`` of the discards listing — come from the same rule
        over the real store: a route already there at the decision is not new,
        a hidden image that only ever answered 404 is not new, a route that
        turned from 404-only into 200 after the decision IS new."""
        from pwnproxy.services.cartographer.discard_store import DiscardStore

        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        await storage.save_run(
            _sample_summary(
                run_id="run-1",
                session_id="sess-a",
                observed_endpoints_count=3,
                started_at="2026-12-22T10:00:00+00:00",
                finished_at="2026-12-22T10:05:00+00:00",
            ),
            endpoints=[
                _make_endpoint_entry(path="/api/users", observed_statuses=[200], evidence="confirmed"),
                _make_endpoint_entry(
                    path="/api/img",
                    category="static",
                    observed_statuses=[404],
                    risk="low",
                    evidence="not_found",
                ),
                _make_endpoint_entry(
                    path="/api/flip",
                    observed_statuses=[404],
                    risk="low",
                    hit_count=0,
                    evidence="not_found",
                ),
            ],
        )
        store = DiscardStore(storage, session_id="sess-a")
        await store.create(
            host="app.acme.example",
            path_prefix="/api",
            reason="static_content",
            detail="",
            scope="full",
        )
        await storage.save_run(
            _sample_summary(
                run_id="run-2",
                session_id="sess-a",
                observed_endpoints_count=3,
                started_at="2026-12-23T10:00:00+00:00",
                finished_at="2026-12-23T10:05:00+00:00",
            ),
            endpoints=[
                _make_endpoint_entry(path="/api/users", observed_statuses=[200], evidence="confirmed"),
                _make_endpoint_entry(
                    path="/api/img",
                    category="static",
                    observed_statuses=[404],
                    risk="low",
                    evidence="not_found",
                ),
                _make_endpoint_entry(
                    path="/api/flip", observed_statuses=[200], evidence="confirmed"
                ),
            ],
        )
        merged = await storage.get_map(session_id="sess-a")
        listed = await store.list(status=None, limit=10, offset=0, scope="full")
        # 0 (already there at the decision) + 0 (404-only twice — no signal)
        # + 1 (turned confirmed after the decision). The hidden image never
        # enters the visible discard set; either way both counters agree.
        assert merged["discarded_new_count"] == 1
        assert listed["items"][0]["new_since_count"] == 1
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_joined_mention_brings_its_snippet_to_the_traffic_row(self, tmp_path):
        """An old mention folded onto a newer traffic row carries its snippet
        and JS mark over; no loose shadow row leaks out beside it."""
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        await storage.save_run(
            _sample_summary(
                run_id="run-1",
                session_id="sess-a",
                started_at="2026-12-22T10:00:00+00:00",
                finished_at="2026-12-22T10:05:00+00:00",
            ),
            endpoints=[
                _make_endpoint_entry(
                    path="/api/users/{param}",
                    kind="shadow",
                    source_asset="https://app.acme.example/app.js",
                    slice_snippet="window.fetch('/api/users/'+id)",
                ),
            ],
        )
        await storage.save_run(
            _sample_summary(
                run_id="run-2",
                session_id="sess-a",
                observed_endpoints_count=1,
                started_at="2026-12-23T10:00:00+00:00",
                finished_at="2026-12-23T10:05:00+00:00",
            ),
            endpoints=[
                _make_endpoint_entry(
                    path="/api/users/{id}",
                    observed_statuses=[200],
                    evidence="confirmed",
                ),
            ],
        )
        merged = await storage.get_map(session_id="sess-a")
        assert len(merged["endpoints"]) == 1
        row = merged["endpoints"][0]
        assert row["slice_snippet"] == "window.fetch('/api/users/'+id)"
        assert row["in_js"] is True
        assert row["source_asset"] == "https://app.acme.example/app.js"
        assert row["kind"] != "shadow"
        await engine.dispose()


# ── Full endpoint rows (tree ``full=true``) ───────────────────────────────────


class TestFullTreeRows:
    """``full=True``: complete endpoint rows, resolved for the page only."""

    @staticmethod
    async def _seed_two_rows(engine) -> CartographerStorage:
        storage = CartographerStorage(engine)
        await storage.create_table()
        await storage.save_run(
            _sample_summary(run_id="run-1", session_id="sess-a"),
            endpoints=[
                _ep(
                    host="app.acme.example",
                    path="/api/v1/users",
                    category="in_scope",
                    slice_snippet="users snippet",
                ),
                _ep(
                    host="app.acme.example",
                    path="/api/v1/users/{id}",
                    category="in_scope",
                    slice_snippet="",
                ),
            ],
        )
        return storage

    @pytest.mark.asyncio
    async def test_full_row_equals_the_map_row_plus_the_tree_fields(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = await self._seed_two_rows(engine)

        # The node whose branches expose both rows (the host node itself
        # exposes none: both live under /api/v1/users).
        node = "in_scope|app.acme.example|/api/v1/users"
        tree = await storage.get_tree(node=node, full=True)
        mapped = await storage.get_map(section="endpoints", limit=100)

        assert tree["total_endpoints"] == 2
        assert [row["path_template"] for row in tree["endpoints"]] == [
            "/api/v1/users",
            "/api/v1/users/{id}",
        ]
        # The winning snippet is resolved for the page rows (by primary key).
        by_path = {row["path_template"]: row for row in tree["endpoints"]}
        assert by_path["/api/v1/users"]["slice_snippet"] == "users snippet"
        assert by_path["/api/v1/users/{id}"]["slice_snippet"] == ""
        expected_nodes = {
            # The own row of the opened node publishes no row-level id.
            "/api/v1/users": None,
            "/api/v1/users/{id}": "in_scope|app.acme.example|/api/v1/users/%7Bid%7D",
        }
        for map_row in mapped["endpoints"]:
            full = dict(by_path[map_row["path_template"]])
            discard = full.pop("discard")
            row_node = full.pop("node")
            # Everything else is exactly the /map row for the same endpoint.
            assert full == map_row
            assert discard is None
            assert row_node == expected_nodes[map_row["path_template"]]

        # The default (compact) shape is unchanged: full-only fields absent.
        compact = await storage.get_tree(node=node)
        assert "semantic_notes" not in compact["endpoints"][0]
        assert "slice_snippet" not in compact["endpoints"][0]
        assert "semantic_notes" in tree["endpoints"][0]
        assert "slice_snippet" in tree["endpoints"][0]
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_full_respects_pagination_and_never_pollutes_the_cache(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = await self._seed_two_rows(engine)
        node = "in_scope|app.acme.example|/api/v1/users"

        first_page = await storage.get_tree(node=node, full=True, limit=1, offset=0)
        second_page = await storage.get_tree(node=node, full=True, limit=1, offset=1)
        assert [row["path_template"] for row in first_page["endpoints"]] == [
            "/api/v1/users"
        ]
        assert [row["path_template"] for row in second_page["endpoints"]] == [
            "/api/v1/users/{id}"
        ]
        assert first_page["total_endpoints"] == second_page["total_endpoints"] == 2
        # Each page resolves its own snippets (no whole-view read).
        assert first_page["endpoints"][0]["slice_snippet"] == "users snippet"
        assert second_page["endpoints"][0]["slice_snippet"] == ""

        original = await storage.get_tree(node=node, full=True)
        tampered = await storage.get_tree(node=node, full=True)
        tampered["endpoints"][0]["path_template"] = "tampered"
        tampered["endpoints"][0]["observed_statuses"].append(418)
        tampered["trail"].append("tampered")
        tampered["connections"]["entities"].clear()
        again = await storage.get_tree(node=node, full=True)
        assert again == original
        # The compact shape stays compact too (no pollution between reads).
        compact = await storage.get_tree(node=node)
        assert "slice_snippet" not in compact["endpoints"][0]
        await engine.dispose()
