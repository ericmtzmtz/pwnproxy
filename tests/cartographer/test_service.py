"""End-to-end and wiring tests for :mod:`pwnproxy.services.cartographer.service`.

Covers: the full run over a temporary ``traffic.db`` + ``cartographer.db``
(shadow route + 403 blocked endpoint + POST/GET ghost-field pair + hidden lazy
chunk), persistence through ``get_map()``, the ``cartographer.completed``
HookBus publish, the incremental bundle-cache re-run (zero re-slicing), the
event loop staying responsive while bundles slice off-thread plus cooperative
cancellation, per-session ``cartographer.db`` isolation in ``SessionManager``,
and the ``cartographer`` task type through ``_launch_task_runner``.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import sessionmaker

from pwnproxy.services.cartographer.schemas import (
    CartographerRunSummary,
    ChunkManifestEntry,
    EndpointEntry,
)
from pwnproxy.services.cartographer.service import (
    CartographerRunConfig,
    CartographerService,
)
from pwnproxy.services.cartographer.storage import CartographerStorage
from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.shared.bus.topics import CARTOGRAPHER_COMPLETED
from pwnproxy.shared.db import Base, FlowRecord
from pwnproxy.shared.hooks import HookBus

# A clean bundle (no host constant) so the slicer yields exactly one shadow
# endpoint: /api/admin/panel. Verified against the lote-1 slicers.
JS_BUNDLE = """\
async function loadAdminPanel() {
  const res = await fetch("/api/admin/panel", {method: "GET", headers: {"X-Role": "admin"}});
  return res.json();
}
const chunkMap = {123:"abcd1234ef56",456:"7890ab12cd34"};
const socket = new WebSocket("wss://app.example.com/live");
window.addEventListener("message", (event) => {
  if (event.data && event.data.token) {
    window.postMessage({type: "token", token: event.data.token}, "*");
  }
});
"""


def _make_engine(db_path: Path):
    return create_async_engine(f"sqlite+aiosqlite:///{db_path.as_posix()}")


async def _init_db(engine) -> None:
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)


def _js_flow(url: str, js_text: str, truncated: bool = False) -> dict:
    return {
        "method": "GET",
        "url": url,
        "request_headers": {},
        "status_code": 200,
        "response_headers": {"Content-Type": "application/javascript"},
        "response_body": js_text.encode(),
        "response_body_truncated": truncated,
    }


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


async def _seed_cartographer_scenario(engine) -> None:
    """JS bundle + 403 blocked route + POST/GET ghost-field pair."""
    await _seed_traffic(
        engine,
        [
            _js_flow("https://app.example.com/static/app.js", JS_BUNDLE),
            {
                "method": "GET",
                "url": "https://app.example.com/api/secret",
                "request_headers": {},
                "status_code": 403,
                "response_headers": {},
                "response_body": b"",
            },
            {
                "method": "POST",
                "url": "https://app.example.com/api/user",
                "request_headers": {"Content-Type": "application/json"},
                "request_body": json.dumps({"name": "x"}).encode(),
                "status_code": 200,
                "response_headers": {"Content-Type": "application/json"},
                "response_body": json.dumps({"ok": True}).encode(),
            },
            {
                "method": "GET",
                "url": "https://app.example.com/api/user",
                "request_headers": {},
                "status_code": 200,
                "response_headers": {"Content-Type": "application/json"},
                "response_body": json.dumps({"name": "x", "institutionAdmin": True}).encode(),
            },
        ],
    )


def _spaced_bundle(marker: str, routes: int) -> str:
    """Routes padded so consecutive anchors stay >merge_gap apart (no giant
    group): each route becomes its own slice, giving predictable CPU work."""
    return "".join(
        f'fetch("/api/{marker}/r{i}", {{method: "GET"}}); '
        f'const pad{marker}{i} = "' + "a" * 90 + '";\n'
        for i in range(routes)
    )


def _small_bundle(tag: str) -> str:
    return (
        f'fetch("/api/{tag}/panel", {{method: "GET"}});\n'
        f'new WebSocket("wss://app.example.com/{tag}");\n'
    )


def _map_signature(m: dict) -> dict:
    """Run-independent fingerprint of a persisted map (for the cache re-run)."""
    return {
        "endpoints": sorted(json.dumps(e, sort_keys=True) for e in m["endpoints"]),
        "ghost_fields": sorted(json.dumps(g, sort_keys=True) for g in m["ghost_fields"]),
        "websockets": sorted(json.dumps(w, sort_keys=True) for w in m["websockets"]),
        "chunks": sorted(json.dumps(c, sort_keys=True) for c in m["chunks"]),
        "boundaries": sorted(json.dumps(b, sort_keys=True) for b in m["boundaries"]),
    }


class TestEndToEnd:
    @pytest.mark.asyncio
    async def test_run_persists_map_and_publishes_completed(self, tmp_path):
        traffic_engine = _make_engine(tmp_path / "traffic.db")
        await _init_db(traffic_engine)
        await _seed_cartographer_scenario(traffic_engine)
        cartographer_engine = _make_engine(tmp_path / "cartographer.db")
        storage = CartographerStorage(cartographer_engine)
        hook_bus = HookBus()
        completed_queue = hook_bus.register(CARTOGRAPHER_COMPLETED)
        service = CartographerService(
            traffic_engine,
            storage,
            "demo-session",
            session_path=tmp_path,
            hook_bus=hook_bus,
        )

        summary = await service.run(CartographerRunConfig(), task_id="task-xyz")

        # Real counters from the deterministic pipeline.
        assert summary.status == "completed"
        assert summary.llm_status == "skipped"
        assert summary.bundles_scanned == 1
        assert summary.bundles_from_cache == 0
        assert summary.bundles_truncated == 0
        assert summary.static_assets_fetched == 0
        assert summary.slices_total == 2
        assert summary.shadow_endpoints_count == 1
        assert summary.blocked_endpoints_count == 1
        assert summary.unsent_ghost_fields_count == 1
        assert summary.blind_write_fields_count == 0
        assert summary.lazy_chunks_hidden_count == 2
        assert summary.websockets_count == 1
        assert summary.high_risk_boundaries_count == 0

        # Persistence observable through get_map().
        m = await storage.get_map()
        assert m["has_run"] is True
        assert m["run_id"] == summary.run_id
        by_path = {ep["path_template"]: ep for ep in m["endpoints"]}
        assert by_path["/api/admin/panel"]["kind"] == "shadow"
        assert by_path["/api/secret"]["kind"] == "blocked"
        assert by_path["/api/secret"]["risk"] == "high"
        assert len(m["ghost_fields"]) == 1
        ghost = m["ghost_fields"][0]
        assert ghost["field_key"] == "institutionAdmin"
        assert ghost["direction"] == "unsent_entity_field"
        assert ghost["inferred_value_type"] == "boolean"
        assert ghost["classification"] == "high"
        assert len(m["websockets"]) == 1
        assert m["websockets"][0]["url_template"] == "wss://app.example.com/live"
        assert len(m["chunks"]) == 2
        assert len(m["boundaries"]) == 1

        # cartographer.completed on the HookBus.
        payload = await asyncio.wait_for(completed_queue.get(), timeout=2.0)
        assert payload["task_id"] == "task-xyz"
        assert payload["session_id"] == "demo-session"
        assert payload["run_id"] == summary.run_id
        assert payload["summary"]["status"] == "completed"
        assert payload["timestamp"] == summary.finished_at

        await traffic_engine.dispose()
        await cartographer_engine.dispose()


class TestBundleCache:
    @pytest.mark.asyncio
    async def test_rerun_serves_from_cache_without_reslicing(self, tmp_path, monkeypatch):
        traffic_engine = _make_engine(tmp_path / "traffic.db")
        await _init_db(traffic_engine)
        await _seed_cartographer_scenario(traffic_engine)
        cartographer_engine = _make_engine(tmp_path / "cartographer.db")
        storage = CartographerStorage(cartographer_engine)

        import pwnproxy.services.cartographer.service as service_module

        calls = {"slice": 0}
        real_slice = service_module.slice_js_bundle

        def spy_slice(*args, **kwargs):
            calls["slice"] += 1
            return real_slice(*args, **kwargs)

        monkeypatch.setattr(service_module, "slice_js_bundle", spy_slice)

        service = CartographerService(
            traffic_engine, storage, "demo-session", session_path=tmp_path
        )

        first = await service.run(CartographerRunConfig())
        assert first.bundles_scanned == 1
        assert first.bundles_from_cache == 0
        assert calls["slice"] == 1
        map_first = await storage.get_map(run_id=first.run_id)

        second = await service.run(CartographerRunConfig())
        assert second.bundles_scanned == 1
        assert second.bundles_from_cache == 1
        assert second.bundles_from_cache == second.bundles_scanned
        assert calls["slice"] == 1  # slicer NOT re-invoked on the cached bundle
        map_second = await storage.get_map(run_id=second.run_id)

        # Same map content, different run id.
        assert _map_signature(map_first) == _map_signature(map_second)
        assert map_first["run_id"] != map_second["run_id"]

        await traffic_engine.dispose()
        await cartographer_engine.dispose()


class TestEventLoopAndCancellation:
    @pytest.mark.asyncio
    async def test_event_loop_stays_responsive_during_slicing(self, tmp_path):
        traffic_engine = _make_engine(tmp_path / "traffic.db")
        await _init_db(traffic_engine)
        await _seed_traffic(
            traffic_engine,
            [
                _js_flow(f"https://app.example.com/static/b{i}.js", _spaced_bundle(f"b{i}", 60))
                for i in range(3)
            ],
        )
        cartographer_engine = _make_engine(tmp_path / "cartographer.db")
        storage = CartographerStorage(cartographer_engine)
        service = CartographerService(
            traffic_engine, storage, "demo-session", session_path=tmp_path
        )

        ticks = {"n": 0}

        async def heartbeat():
            while True:
                await asyncio.sleep(0.005)
                ticks["n"] += 1

        hb = asyncio.create_task(heartbeat())
        try:
            await asyncio.sleep(0.02)  # let the heartbeat get going
            start = ticks["n"]
            summary = await service.run(CartographerRunConfig())
            end = ticks["n"]
        finally:
            hb.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await hb

        assert summary.bundles_scanned == 3
        # The heartbeat advanced while run() was slicing off-thread: the event
        # loop was never frozen. A synchronous (non-to_thread) run would leave
        # end == start.
        assert end - start >= 3

        await traffic_engine.dispose()
        await cartographer_engine.dispose()

    @pytest.mark.asyncio
    async def test_cooperative_cancellation_stops_run_before_persisting(
        self, tmp_path, monkeypatch
    ):
        traffic_engine = _make_engine(tmp_path / "traffic.db")
        await _init_db(traffic_engine)
        await _seed_traffic(
            traffic_engine,
            [
                _js_flow(f"https://app.example.com/static/s{i}.js", _small_bundle(f"s{i}"))
                for i in range(3)
            ],
        )
        cartographer_engine = _make_engine(tmp_path / "cartographer.db")
        storage = CartographerStorage(cartographer_engine)

        real_cpu = CartographerService._slice_bundle_cpu
        cpu_calls = {"n": 0}

        def spy_cpu(self, source, asset):
            cpu_calls["n"] += 1
            return real_cpu(self, source, asset)

        monkeypatch.setattr(CartographerService, "_slice_bundle_cpu", spy_cpu)

        service = CartographerService(
            traffic_engine, storage, "demo-session", session_path=tmp_path
        )

        # Cancel once the first bundle has been sliced: the second bundle's
        # checkpoint raises before anything is persisted.
        with pytest.raises(asyncio.CancelledError):
            await service.run(
                CartographerRunConfig(), is_cancelled=lambda: cpu_calls["n"] >= 1
            )

        assert cpu_calls["n"] == 1
        assert await storage.get_latest_run() is None  # no incomplete run saved

        await traffic_engine.dispose()
        await cartographer_engine.dispose()


class TestSessionIsolation:
    @pytest.mark.asyncio
    async def test_two_sessions_get_separate_cartographer_dbs(self, tmp_path):
        from pwnproxy.services.session.manager import SessionManager
        from pwnproxy.services.session.storage import TokenStorage

        traffic_engine = _make_engine(tmp_path / "traffic_root.db")
        scanner_engine = _make_engine(tmp_path / "scanner_root.db")
        token_storage = TokenStorage(str(tmp_path / "tokens_root.db"))
        mgr = SessionManager(traffic_engine, scanner_engine, token_storage)

        s1_dir = tmp_path / "s1"
        s2_dir = tmp_path / "s2"

        await mgr._point_engines(s1_dir)
        eng_s1 = mgr.get_cartographer_engine()
        assert eng_s1 is not None
        assert (s1_dir / "cartographer.db").exists()
        storage_s1 = CartographerStorage(eng_s1)
        await storage_s1.save_run(
            CartographerRunSummary(run_id="run-s1", session_id="s1", status="completed"),
            endpoints=[
                EndpointEntry(kind="shadow", method="GET", host="", path_template="/api/s1-only")
            ],
        )
        map_s1 = await storage_s1.get_map()
        assert map_s1["has_run"] is True
        assert map_s1["run_id"] == "run-s1"

        # Switching sessions disposes s1's engine and points at s2's own db.
        await mgr._point_engines(s2_dir)
        eng_s2 = mgr.get_cartographer_engine()
        assert eng_s2 is not None
        assert eng_s2 is not eng_s1
        assert (s2_dir / "cartographer.db").exists()
        storage_s2 = CartographerStorage(eng_s2)
        map_s2 = await storage_s2.get_map()
        assert map_s2["has_run"] is False  # s2 does not see s1's run

        # s1's data is intact in its own database (fresh engine to s1's path).
        fresh_s1 = _make_engine(s1_dir / "cartographer.db")
        try:
            map_s1_again = await CartographerStorage(fresh_s1).get_map()
            assert map_s1_again["has_run"] is True
            assert map_s1_again["run_id"] == "run-s1"
        finally:
            await fresh_s1.dispose()

        await mgr._traffic_engine.dispose()
        await mgr._scanner_engine.dispose()
        await eng_s2.dispose()
        await token_storage.engine.dispose()


class TestTaskRunner:
    @pytest.mark.asyncio
    async def test_launch_task_runner_completes_cartographer_task(self, tmp_path):
        from pwnproxy.services.session.manager import SessionManager
        from pwnproxy.services.session.storage import TokenStorage
        from pwnproxy.transport.rest.tasks import _launch_task_runner

        session_path = tmp_path / "session"
        traffic_engine = _make_engine(tmp_path / "traffic_root.db")
        scanner_engine = _make_engine(tmp_path / "scanner_root.db")
        token_storage = TokenStorage(str(tmp_path / "tokens_root.db"))
        mgr = SessionManager(traffic_engine, scanner_engine, token_storage)
        mgr._active_name = "demo"
        mgr._active_path = session_path
        await mgr._point_engines(session_path)
        await _seed_traffic(
            mgr.get_traffic_engine(),
            [_js_flow("https://app.example.com/static/app.js", JS_BUNDLE)],
        )

        state = SimpleNamespace(
            session_manager=mgr,
            hook_bus=HookBus(),
            llm_client=None,
        )
        request = SimpleNamespace(app=SimpleNamespace(state=state))

        store = mgr.task_store
        task_id = await store.create("cartographer", {}, session_name="demo")
        await _launch_task_runner("cartographer", {}, task_id, store, request)

        task = await store.get(task_id)
        assert task["status"] == "completed", task.get("error")
        assert task["result"]["run_id"]

        await mgr._traffic_engine.dispose()
        await mgr._scanner_engine.dispose()
        await mgr.get_cartographer_engine().dispose()
        await token_storage.engine.dispose()


class TestStaticAssetFetchFiltering:
    """Manifest rows the fetcher policy would refuse must never be sent.

    Real arc-bbp cases: ``.css`` chunks from the manifest and truncated
    ``/api/...`` JSON responses (no JS extension) used to reach
    ``fetcher.get()``, where ``validate_asset_url`` raised and the service
    logged a pointless "static asset refused" warning.
    """

    @pytest.mark.asyncio
    async def test_css_and_extensionless_api_rows_never_reach_the_fetcher(self, caplog):
        calls: list[httpx.Request] = []

        def handler(request: httpx.Request) -> httpx.Response:
            calls.append(request)
            return httpx.Response(
                200,
                content=b"var x=1;",
                headers={"content-type": "application/javascript"},
            )

        manifest = [
            ChunkManifestEntry(
                chunk_url="https://app.example.com/assets/theme-abc123.css",
                from_asset="https://app.example.com/app.js",
            ),
            ChunkManifestEntry(
                chunk_url="https://app.example.com/api/sandbox-file-batch-read",
                from_asset="https://app.example.com/app.js",
                truncated_in_traffic=True,
            ),
            ChunkManifestEntry(
                chunk_url="https://app.example.com/_next/static/chunks/app-0f1e2d3.js",
                from_asset="https://app.example.com/app.js",
            ),
        ]
        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        service = CartographerService(
            None,
            None,
            "test-session",
            scope=ScopeConfig(
                {
                    "enabled": True,
                    "in_scope": ["https://app.example.com/*"],
                    "out_of_scope": [],
                }
            ),
            http_client=client,
        )
        with caplog.at_level(logging.WARNING):
            fetched, _bundle_sources = await service._fetch_static_assets(
                manifest, [], CartographerRunConfig(), flows=[]
            )
        await client.aclose()

        # Only the real JS bundle goes out; .css and /api/... never do.
        assert [request.url.path for request in calls] == [
            "/_next/static/chunks/app-0f1e2d3.js"
        ]
        assert fetched == 1
        # Regression (replaced_urls bug): the whole fetched body must reach
        # the slicer — the final filter used to drop it along with the
        # partial body it was supposed to replace.
        assert _bundle_sources == [
            ("var x=1;", "https://app.example.com/_next/static/chunks/app-0f1e2d3.js")
        ]
        refused = [
            record for record in caplog.records if "static asset refused" in record.getMessage()
        ]
        assert refused == []


class TestStaticAssetHarvestRegression:
    """Regression for the ``replaced_urls`` bug in ``_fetch_static_assets``.

    The freshly fetched whole bodies were appended to ``bundle_sources``
    inside the ``try`` block, and the final ``replaced_urls`` filter — meant
    to drop the PARTIAL bodies a whole download replaces — dropped them too
    (same asset URL). Result: with ``fetch_static_assets=True`` the fetcher
    spent its request budget but no fetched bundle ever reached the slicer,
    so hidden lazy chunks and whole re-downloads mapped nothing.
    """

    @pytest.mark.asyncio
    async def test_hidden_lazy_chunk_is_fetched_and_sliced(self, tmp_path):
        """HTML references a chunk absent from traffic: the fetched JS must
        reach the slicer and map its endpoint as a shadow route."""
        traffic_engine = _make_engine(tmp_path / "traffic.db")
        await _init_db(traffic_engine)
        await _seed_traffic(
            traffic_engine,
            [
                {
                    "method": "GET",
                    "url": "https://app.example.com/",
                    "request_headers": {},
                    "status_code": 200,
                    "response_headers": {"Content-Type": "text/html"},
                    "response_body": (
                        b'<!doctype html><html><body>'
                        b'<script src="/_next/static/chunks/admin-panel.js"></script>'
                        b"</body></html>"
                    ),
                }
            ],
        )
        cartographer_engine = _make_engine(tmp_path / "cartographer.db")
        storage = CartographerStorage(cartographer_engine)

        calls: list[httpx.Request] = []

        def handler(request: httpx.Request) -> httpx.Response:
            calls.append(request)
            return httpx.Response(
                200,
                content=b'fetch("/api/internal/mint-token", {method: "POST"});\n',
                headers={"content-type": "application/javascript"},
            )

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        service = CartographerService(
            traffic_engine,
            storage,
            "demo-session",
            session_path=tmp_path,
            scope=ScopeConfig(
                {
                    "enabled": True,
                    "in_scope": ["https://app.example.com/*"],
                    "out_of_scope": [],
                }
            ),
            http_client=client,
        )

        summary = await service.run(CartographerRunConfig(fetch_static_assets=True))
        await client.aclose()

        assert summary.status == "completed"
        assert summary.static_assets_fetched == 1
        assert [request.url.path for request in calls] == [
            "/_next/static/chunks/admin-panel.js"
        ]
        # The fetched chunk was sliced: exactly one bundle scanned and its
        # endpoint reached the map as a shadow route.
        assert summary.bundles_scanned == 1
        m = await storage.get_map(section="endpoints")
        by_path = {ep["path_template"]: ep for ep in m["endpoints"]}
        assert set(by_path) == {"/api/internal/mint-token"}
        assert by_path["/api/internal/mint-token"]["kind"] == "shadow"

        await traffic_engine.dispose()
        await cartographer_engine.dispose()

    @pytest.mark.asyncio
    async def test_truncated_bundle_is_replaced_not_duplicated(self, tmp_path):
        """A truncated capture re-downloaded whole REPLACES its partial body
        in the queue: the partial's endpoint disappears, the whole body's
        appears, and the bundle is sliced exactly once."""
        traffic_engine = _make_engine(tmp_path / "traffic.db")
        await _init_db(traffic_engine)
        await _seed_traffic(
            traffic_engine,
            [
                _js_flow(
                    "https://app.example.com/static/app.js",
                    'fetch("/api/partial-only", {method: "GET"});\nconst cut = "trunca',
                    truncated=True,
                )
            ],
        )
        cartographer_engine = _make_engine(tmp_path / "cartographer.db")
        storage = CartographerStorage(cartographer_engine)

        calls: list[httpx.Request] = []

        def handler(request: httpx.Request) -> httpx.Response:
            calls.append(request)
            return httpx.Response(
                200,
                content=b'fetch("/api/full-only", {method: "GET"});\nconst cut = "truncated";\n',
                headers={"content-type": "application/javascript"},
            )

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        service = CartographerService(
            traffic_engine,
            storage,
            "demo-session",
            session_path=tmp_path,
            scope=ScopeConfig(
                {
                    "enabled": True,
                    "in_scope": ["https://app.example.com/*"],
                    "out_of_scope": [],
                }
            ),
            http_client=client,
        )

        summary = await service.run(CartographerRunConfig(fetch_static_assets=True))
        await client.aclose()

        assert summary.status == "completed"
        assert summary.static_assets_fetched == 1
        assert [request.url.path for request in calls] == ["/static/app.js"]
        # Whole body replaced the partial: one slice, only its endpoint.
        assert summary.bundles_scanned == 1
        m = await storage.get_map(section="endpoints")
        by_path = {ep["path_template"]: ep for ep in m["endpoints"]}
        assert set(by_path) == {"/api/full-only"}

        await traffic_engine.dispose()
        await cartographer_engine.dispose()