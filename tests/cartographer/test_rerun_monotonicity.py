"""Monotonicity of cartographer re-runs — Bug A (Eric field report, synthetic example session).

Re-running any phase must NEVER destroy previously stored information: every
read coalesces the runs of a session by stable entity keys and field-level
"latest non-empty wins" rules, while the summary keeps describing the latest
run honestly. Covers: a degraded re-run keeping run-1 annotations, fresh
non-empty values still replacing (selective fusion, not freezing), collection
fields accumulating, child tables carrying forward by their natural keys,
explicit ``run_id`` views staying single-run, and pagination surviving the
merge.

Order note (task F1, D12): the retired risk -> blocked -> hits tuple became
risk -> signal rarity -> category -> observed -> hits. Risk still leads, so
the expectations here did not change; the D12 tuple itself is covered by
``test_merge_signal_order.py``. The legacy-run suppression of D9 (notes and
LLM risk upgrades dropped from legacy rows only when a current run exists)
lives there too: with every row legacy (``run_rules_version=""``) the merged
view keeps notes and risk as stored, which is what these tests pin.
"""

from __future__ import annotations

import pytest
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


def _make_engine(tmp_path):
    return create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'cartographer.db').as_posix()}")


def _summary(run_id: str, started_at: str, **overrides) -> CartographerRunSummary:
    data = {
        "run_id": run_id,
        "session_id": "sess-a",
        "status": "completed",
        "llm_status": "ok",
        "llm_note": "",
        "started_at": started_at,
        "finished_at": started_at,
        "bundles_scanned": 1,
    }
    data.update(overrides)
    return CartographerRunSummary(**data)


def _endpoint(**overrides) -> EndpointEntry:
    data = {
        "kind": "shadow",
        "method": "POST",
        "host": "app.example.com",
        "path_template": "/api/admin/users/{id}",
        "risk": "high",
        "body_keys": ["role"],
        "required_gates": ["admin"],
        "observed_statuses": [403],
        "hit_count": 4,
        "slice_snippet": "snippet-v1",
        "semantic_notes": "Nota del run uno",
    }
    data.update(overrides)
    return EndpointEntry(**data)


RUN_1_AT = "2026-12-23T10:00:00+00:00"
RUN_2_AT = "2026-12-23T11:00:00+00:00"


class TestDegradedRerunKeepsHistory:
    @pytest.mark.asyncio
    async def test_degraded_rerun_keeps_previous_data_and_reports_own_summary(self, tmp_path):
        """Eric's exact scenario: run 1 stored good annotations; run 2 came out
        degraded/empty. The default map view must STILL show run-1 data while
        the summary honestly describes run 2."""
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        await storage.save_run(_summary("run-1", RUN_1_AT), endpoints=[_endpoint()])
        await storage.save_run(
            _summary("run-2", RUN_2_AT, llm_status="degraded", llm_note="token cap"),
            endpoints=[
                _endpoint(
                    semantic_notes="",
                    required_gates=[],
                    body_keys=[],
                    observed_statuses=[],
                    hit_count=0,
                    risk="medium",
                    slice_snippet="",
                )
            ],
        )

        result = await storage.get_map(session_id="sess-a")

        # Honest state of the LATEST run ...
        assert result["run_id"] == "run-2"
        assert result["summary"]["run_id"] == "run-2"
        assert result["summary"]["llm_status"] == "degraded"
        assert result["summary"]["llm_note"] == "token cap"
        # ... but nothing previously stored was lost.
        endpoint = result["endpoints"][0]
        assert endpoint["semantic_notes"] == "Nota del run uno"
        assert endpoint["required_gates"] == ["admin"]
        assert endpoint["body_keys"] == ["role"]
        assert endpoint["observed_statuses"] == [403]
        assert endpoint["hit_count"] == 4
        assert endpoint["risk"] == "high"
        assert endpoint["slice_snippet"] == "snippet-v1"
        # Provenance of the coalesced view: which runs contributed, oldest first.
        assert result.get("merged_run_ids") == ["run-1", "run-2"]
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_fresh_nonempty_values_replace_and_collections_union(self, tmp_path):
        """Selective fusion: a fresh NON-empty observation replaces the old
        one (not everything freezes), while set-like collections accumulate."""
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        await storage.save_run(
            _summary("run-1", RUN_1_AT),
            endpoints=[
                _endpoint(
                    slice_snippet="v1",
                    required_gates=["admin"],
                    observed_statuses=[403],
                    hit_count=2,
                    semantic_notes="n1",
                    body_keys=["role"],
                )
            ],
        )
        await storage.save_run(
            _summary("run-2", RUN_2_AT),
            endpoints=[
                _endpoint(
                    slice_snippet="v2",
                    required_gates=["staff"],
                    observed_statuses=[200],
                    hit_count=7,
                    semantic_notes="n2",
                    body_keys=["email"],
                )
            ],
        )

        result = await storage.get_map(session_id="sess-a")
        endpoint = result["endpoints"][0]
        assert endpoint["slice_snippet"] == "v2"  # fresh non-empty replaces
        assert endpoint["hit_count"] == 7
        assert endpoint["semantic_notes"] == "n1\nn2"  # notes accumulate
        assert endpoint["required_gates"] == ["admin", "staff"]
        assert endpoint["observed_statuses"] == [403, 200]
        assert endpoint["body_keys"] == ["role", "email"]
        await engine.dispose()


class TestChildTablesCarryForward:
    @pytest.mark.asyncio
    async def test_every_section_accumulates_by_its_natural_key(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()

        ghost_run1 = GhostFieldEntry(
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
        )
        ghost_run2 = GhostFieldEntry(
            direction="unsent_entity_field",
            entity_family="user",
            write_method="PUT",
            write_host="app.example.com",
            write_path_template="/api/users/{id}",
            read_host="api.example.com",
            read_path_template="/v2/users/{id}",
            field_key="approval_state",
            classification="medium",
            sample_write_flow_id=None,
            sample_read_flow_id=None,
        )
        chunk_main_run1 = ChunkManifestEntry(
            chunk_url="https://app.example.com/static/js/RoleEditor.chunk.js",
            from_asset="https://app.example.com/main.js",
            chunk_label="RoleEditor",
            priority_score=10,
            fetched=True,
        )
        chunk_map_run1 = ChunkManifestEntry(
            chunk_url="https://app.example.com/static/js/main.js.map",
            from_asset="https://app.example.com/main.js",
            sourcemap_status="fetched",
        )
        chunk_main_run2 = ChunkManifestEntry(
            chunk_url="https://app.example.com/static/js/RoleEditor.chunk.js",
            from_asset="",
            chunk_label="",
            priority_score=0,
            fetched=False,
        )
        chunk_map_run2 = ChunkManifestEntry(
            chunk_url="https://app.example.com/static/js/main.js.map",
            from_asset="https://app.example.com/main.js",
            sourcemap_status="none",
        )
        ws_run1 = WebSocketRouteEntry(
            scheme="wss",
            url_template="wss://app.example.com/live/{channel}",
            source_asset="https://app.example.com/main.js",
            inband_actions=["subscribe", "presence.ping"],
            auth_mode="cookie",
        )
        ws_run2 = WebSocketRouteEntry(
            scheme="wss",
            url_template="wss://app.example.com/live/{channel}",
            source_asset="",
            inband_actions=[],
            auth_mode="",
        )
        boundary_run1 = BoundaryEntry(
            boundary_type="postmessage",
            source_asset="https://app.example.com/main.js",
            offset=100,
            callback_name="onMessage",
            war_exposed=True,
            checks_origin=False,
            risk="high",
            semantic_notes="boundary note",
        )
        boundary_run2 = BoundaryEntry(
            boundary_type="postmessage",
            source_asset="https://app.example.com/main.js",
            offset=100,
            callback_name="",
            war_exposed=False,
            checks_origin=False,
            risk="medium",
            semantic_notes="",
        )

        await storage.save_run(
            _summary("run-1", RUN_1_AT),
            ghost_fields=[ghost_run1],
            chunks=[chunk_main_run1, chunk_map_run1],
            websockets=[ws_run1],
            boundaries=[boundary_run1],
        )
        await storage.save_run(
            _summary("run-2", RUN_2_AT),
            ghost_fields=[ghost_run2],
            chunks=[chunk_main_run2, chunk_map_run2],
            websockets=[ws_run2],
            boundaries=[boundary_run2],
        )

        result = await storage.get_map(session_id="sess-a")

        ghost = result["ghost_fields"][0]
        assert ghost["field_key"] == "approval_state"
        assert ghost["sample_write_flow_id"] == 11  # None never erases history
        assert ghost["sample_read_flow_id"] == 12
        assert ghost["classification"] == "high"  # risk only moves up

        chunks = {c["chunk_url"]: c for c in result["chunks"]}
        main = chunks["https://app.example.com/static/js/RoleEditor.chunk.js"]
        assert main["fetched"] is True  # harvest history is sticky
        assert main["priority_score"] == 10
        assert main["chunk_label"] == "RoleEditor"
        sourcemapped = chunks["https://app.example.com/static/js/main.js.map"]
        assert sourcemapped["sourcemap_status"] == "fetched"  # "none" is absence

        websocket = result["websockets"][0]
        assert websocket["auth_mode"] == "cookie"
        assert websocket["inband_actions"] == ["subscribe", "presence.ping"]

        boundary = result["boundaries"][0]
        assert boundary["callback_name"] == "onMessage"
        assert boundary["risk"] == "high"
        assert boundary["semantic_notes"] == "boundary note"
        assert boundary["war_exposed"] is True  # exposure history is sticky
        await engine.dispose()


class TestReadViewContract:
    @pytest.mark.asyncio
    async def test_explicit_run_id_still_anchors_a_single_run(self, tmp_path):
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        await storage.save_run(
            _summary("run-1", RUN_1_AT), endpoints=[_endpoint(slice_snippet="v1", hit_count=2)]
        )
        await storage.save_run(
            _summary("run-2", RUN_2_AT), endpoints=[_endpoint(slice_snippet="v2", hit_count=7)]
        )

        historical = await storage.get_map(run_id="run-1")
        assert historical["run_id"] == "run-1"
        assert historical["endpoints"][0]["slice_snippet"] == "v1"
        assert historical["endpoints"][0]["hit_count"] == 2
        assert "merged_run_ids" not in historical  # single-run shape unchanged

        # A session with a single run also keeps the classic envelope shape.
        # One database per session: the single-run case is its own database
        # (the reads never filter by the stored session name any more).
        solo_engine = create_async_engine(
            f"sqlite+aiosqlite:///{(tmp_path / 'solo.db').as_posix()}"
        )
        solo_storage = CartographerStorage(solo_engine)
        await solo_storage.create_table()
        await solo_storage.save_run(
            CartographerRunSummary(
                run_id="run-3", session_id="sess-b", status="completed", started_at=RUN_2_AT
            ),
            endpoints=[_endpoint()],
        )
        solo = await solo_storage.get_map(session_id="sess-b")
        assert "merged_run_ids" not in solo
        await engine.dispose()
        await solo_engine.dispose()

    @pytest.mark.asyncio
    async def test_merged_view_keeps_risk_order_and_pagination(self, tmp_path):
        # Risk still leads the D12 tuple (F1): high before low, then pagination.
        engine = _make_engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        await storage.save_run(
            _summary("run-1", RUN_1_AT),
            endpoints=[
                _endpoint(
                    method="GET",
                    host="app.example.com",
                    path_template="/api/low",
                    risk="low",
                    hit_count=9,
                )
            ],
        )
        await storage.save_run(
            _summary("run-2", RUN_2_AT),
            endpoints=[
                _endpoint(
                    method="GET",
                    host="app.example.com",
                    path_template="/api/high",
                    risk="high",
                    hit_count=1,
                )
            ],
        )

        first_page = await storage.get_map(session_id="sess-a", limit=1, offset=0)
        assert [e["path_template"] for e in first_page["endpoints"]] == ["/api/high"]
        second_page = await storage.get_map(session_id="sess-a", limit=1, offset=1)
        assert [e["path_template"] for e in second_page["endpoints"]] == ["/api/low"]
        beyond = await storage.get_map(session_id="sess-a", limit=10, offset=5)
        assert beyond["endpoints"] == []
        await engine.dispose()
