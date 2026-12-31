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
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import sessionmaker

from pwnproxy.ai.llm.errors import LLMUnavailable
from pwnproxy.ai.llm.models import LLMResponse
from pwnproxy.services.cartographer.node_labels import (
    MAX_CONSECUTIVE_CLIENT_ERRORS,
    NodeLabelBatch,
    NodeLabelItem,
)
from pwnproxy.services.cartographer.schemas import (
    CART_RULES_VERSION,
    CartographerRunSummary,
    ChunkManifestEntry,
    EndpointEntry,
)
from pwnproxy.services.cartographer.semantic import SliceSemanticAnnotation
from pwnproxy.services.cartographer.service import (
    CartographerRunConfig,
    CartographerService,
)
from pwnproxy.services.cartographer.storage import (
    CartographerStorage,
    DiscardORM,
    RunORM,
)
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

    Real-world cases: ``.css`` chunks from the manifest and truncated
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


class TestStrictHarvestInService:
    """Strict static-asset harvest (task 0.6) through the service.

    ``CartographerRunConfig(enforce_scope=True)`` makes the harvest download
    only URLs the LIVE scope (``scope_provider``, read per asset) admits: a
    referenced CDN is refused and counted, a missing scope fails closed, and
    the run completes either way. Without the mark the harvest is unchanged
    and no count appears.
    """

    @staticmethod
    def _page(body: str) -> dict:
        return {
            "method": "GET",
            "url": "https://app.example.com/",
            "request_headers": {},
            "status_code": 200,
            "response_headers": {"Content-Type": "text/html"},
            "response_body": body.encode(),
        }

    async def _run_service(self, tmp_path, html, *, enforce, provider, responder_paths):
        traffic_engine = _make_engine(tmp_path / "traffic.db")
        await _init_db(traffic_engine)
        await _seed_traffic(traffic_engine, [self._page(html)])
        cartographer_engine = _make_engine(tmp_path / "cartographer.db")
        storage = CartographerStorage(cartographer_engine)
        calls: list[httpx.Request] = []

        def handler(request: httpx.Request) -> httpx.Response:
            calls.append(request)
            responder_paths.append(request.url.path)
            return httpx.Response(
                200,
                content=b'fetch("/api/from-asset", {method: "GET"});\n',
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
            scope_provider=provider,
            http_client=client,
        )
        summary = await service.run(
            CartographerRunConfig(fetch_static_assets=True, enforce_scope=enforce)
        )
        await client.aclose()
        await traffic_engine.dispose()
        await cartographer_engine.dispose()
        return summary, calls

    @pytest.mark.asyncio
    async def test_agent_strict_run_refuses_the_referenced_cdn_and_counts_it(self, tmp_path):
        # The page references a CDN asset through a dynamic import — the
        # manifest's lazy-chunk path, which is where a third-party CDN shows
        # up as a hidden chunk. In strict mode the reference cannot rescue a
        # host the scope does not include: the CDN gets zero requests and the
        # omission is counted by reason.
        paths: list[str] = []
        scope = ScopeConfig(
            {"enabled": True, "in_scope": ["https://app.example.com/*"], "out_of_scope": []}
        )
        summary, calls = await self._run_service(
            tmp_path,
            'import("https://cdn.example.net/vendor/lib.js");',
            enforce=True,
            provider=lambda: scope,
            responder_paths=paths,
        )
        assert (summary.status, summary.static_assets_fetched) == ("completed", 0)
        assert calls == []  # the CDN was not downloaded
        assert summary.static_assets_skipped == {"out_of_scope": 1}
        assert summary.to_dict()["static_assets_skipped"] == {"out_of_scope": 1}

    @pytest.mark.asyncio
    async def test_full_non_strict_run_downloads_the_same_cdn_as_before(self, tmp_path):
        paths: list[str] = []
        scope = ScopeConfig(
            {"enabled": True, "in_scope": ["https://app.example.com/*"], "out_of_scope": []}
        )
        summary, calls = await self._run_service(
            tmp_path,
            'import("https://cdn.example.net/vendor/lib.js");',
            enforce=False,
            provider=lambda: scope,
            responder_paths=paths,
        )
        assert (summary.status, summary.static_assets_fetched) == ("completed", 1), paths
        assert paths == ["/vendor/lib.js"]
        # Without the mark the count is None AND absent from the serialized
        # summary (keeps every existing result shape intact).
        assert summary.static_assets_skipped is None
        assert "static_assets_skipped" not in summary.to_dict()

    @pytest.mark.asyncio
    async def test_strict_run_downloads_an_in_scope_asset(self, tmp_path):
        paths: list[str] = []
        scope = ScopeConfig(
            {"enabled": True, "in_scope": ["https://app.example.com/*"], "out_of_scope": []}
        )
        summary, calls = await self._run_service(
            tmp_path,
            'import("/assets/app.js");',
            enforce=True,
            provider=lambda: scope,
            responder_paths=paths,
        )
        assert (summary.status, summary.static_assets_fetched) == ("completed", 1)
        assert paths == ["/assets/app.js"]
        assert summary.static_assets_skipped == {}

    @pytest.mark.asyncio
    async def test_strict_run_with_scope_off_mid_run_completes_and_counts(self, tmp_path):
        # Two hidden chunks; the provider turns the scope off after the first
        # asset is fetched. The run still completes, the second asset is not
        # sent, and the omission is counted.
        paths: list[str] = []
        state = {
            "scope": ScopeConfig(
                {"enabled": True, "in_scope": ["https://app.example.com/*"], "out_of_scope": []}
            )
        }

        def provider():
            scope = state["scope"]
            if paths:  # one asset already went out -> scope goes off
                scope = ScopeConfig({"enabled": False, "in_scope": []})
                state["scope"] = scope
            return scope

        html = 'import("/assets/one.js");import("/assets/two.js");'
        summary, calls = await self._run_service(
            tmp_path, html, enforce=True, provider=provider, responder_paths=paths
        )
        assert (summary.status, summary.static_assets_fetched) == ("completed", 1)
        assert paths == ["/assets/one.js"]
        assert summary.static_assets_skipped == {"scope_off": 1}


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
        # endpoint reached the map as a shadow route. The HTML page request
        # itself is traffic too, so D20 stores it as its own (observed) row.
        assert summary.bundles_scanned == 1
        m = await storage.get_map(section="endpoints")
        by_path = {ep["path_template"]: ep for ep in m["endpoints"]}
        assert set(by_path) == {"/", "/api/internal/mint-token"}
        assert by_path["/api/internal/mint-token"]["kind"] == "shadow"
        assert by_path["/"]["kind"] == "observed"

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


# Synthetic bundle producing one endpoint, one websocket, one boundary and
# its slices (same shape as the existing fixture bundle, synthetic host).
SIGNAL_BUNDLE = """\
async function loadAdminPanel() {
  const res = await fetch("/api/admin/panel", {method: "GET"});
  return res.json();
}
const socket = new WebSocket("wss://app.acme.example/live");
window.addEventListener("message", (event) => {
  if (event.data && event.data.token) {
    window.postMessage({type: "token", token: event.data.token}, "*");
  }
});
"""


def _acme_scope() -> ScopeConfig:
    return ScopeConfig(
        {
            "enabled": True,
            "in_scope": ["*.acme.example"],
            "out_of_scope": [],
        }
    )


class TestCacheRelinking:
    @pytest.mark.asyncio
    async def test_cached_payload_relinks_source_asset_in_all_four_sections(self, tmp_path):
        cartographer_engine = _make_engine(tmp_path / "cartographer.db")
        storage = CartographerStorage(cartographer_engine)
        await storage.create_table()
        service = CartographerService(None, storage, "demo-session", session_path=tmp_path)
        asset_a = "https://cdn.globex.test/assets/app-a.js"
        asset_b = "https://app.acme.example/assets/app-b.js"

        endpoints_a, websockets_a, boundaries_a, slices_a, scanned_a, cached_a = (
            await service._slice_bundles([(SIGNAL_BUNDLE, asset_a)], None)
        )
        assert (scanned_a, cached_a) == (1, 0)
        assert all(
            section for section in (endpoints_a, websockets_a, boundaries_a, slices_a)
        )
        assert (
            {e.source_asset for e in endpoints_a},
            {w.source_asset for w in websockets_a},
            {b.source_asset for b in boundaries_a},
            {s.source_asset for s in slices_a},
        ) == ({asset_a}, {asset_a}, {asset_a}, {asset_a})

        # Cache hit: the same content under another URL must not inherit the
        # first occurrence's source_asset in ANY of the four sections.
        endpoints_b, websockets_b, boundaries_b, slices_b, scanned_b, cached_b = (
            await service._slice_bundles([(SIGNAL_BUNDLE, asset_b)], None)
        )
        assert (scanned_b, cached_b) == (1, 1)
        assert (
            {e.source_asset for e in endpoints_b},
            {w.source_asset for w in websockets_b},
            {b.source_asset for b in boundaries_b},
            {s.source_asset for s in slices_b},
        ) == ({asset_b}, {asset_b}, {asset_b}, {asset_b})
        assert (
            len(endpoints_b),
            len(websockets_b),
            len(boundaries_b),
            len(slices_b),
        ) == (len(endpoints_a), len(websockets_a), len(boundaries_a), len(slices_a))

        # Same call, two occurrences of one sha: both get their own asset.
        endpoints_c, websockets_c, boundaries_c, slices_c, scanned_c, cached_c = (
            await service._slice_bundles(
                [(SIGNAL_BUNDLE, asset_a), (SIGNAL_BUNDLE, asset_b)], None
            )
        )
        assert (scanned_c, cached_c) == (2, 2)
        assert {e.source_asset for e in endpoints_c} == {asset_a, asset_b}
        assert {w.source_asset for w in websockets_c} == {asset_a, asset_b}
        assert {b.source_asset for b in boundaries_c} == {asset_a, asset_b}
        assert {s.source_asset for s in slices_c} == {asset_a, asset_b}
        assert len(endpoints_c) == 2 * len(endpoints_a)
        assert len(websockets_c) == 2 * len(websockets_a)
        assert len(boundaries_c) == 2 * len(boundaries_a)
        assert len(slices_c) == 2 * len(slices_a)

        await cartographer_engine.dispose()


class TestResolvedSignalPipeline:
    @pytest.mark.asyncio
    async def test_endpoint_classified_after_diff_with_rules_version(self, tmp_path):
        traffic_engine = _make_engine(tmp_path / "traffic.db")
        await _init_db(traffic_engine)
        await _seed_traffic(
            traffic_engine,
            [
                {
                    "method": "GET",
                    "url": "https://cdn.globex.test/assets/app.js",
                    "request_headers": {"Origin": "https://app.acme.example"},
                    "status_code": 200,
                    "response_headers": {"Content-Type": "application/javascript"},
                    "response_body": SIGNAL_BUNDLE.encode(),
                },
                {
                    "method": "GET",
                    "url": "https://cdn.globex.test/api/missing",
                    "request_headers": {},
                    "status_code": 404,
                    "response_headers": {},
                    "response_body": b"",
                },
            ],
        )
        cartographer_engine = _make_engine(tmp_path / "cartographer.db")
        storage = CartographerStorage(cartographer_engine)
        service = CartographerService(
            traffic_engine,
            storage,
            "demo-session",
            session_path=tmp_path,
            scope=_acme_scope(),
        )

        summary = await service.run(CartographerRunConfig())
        assert summary.rules_version == CART_RULES_VERSION
        async with cartographer_engine.connect() as connection:
            stored_rules = (
                await connection.execute(
                    select(RunORM.rules_version).where(RunORM.run_id == summary.run_id)
                )
            ).scalar_one()
        assert stored_rules == CART_RULES_VERSION == "2.1"

        # Mandatory negative: a 404 of a third party is third_party (not
        # unknown visible); the default view hides it. D20 stores EVERY
        # traffic group, so the bundle's own row is stored too, and a 404-only
        # route is ``observed`` (blocked needs a 401/403 with nothing below
        # 400) instead of the old diff's blocked.
        full = await storage.get_map(
            run_id=summary.run_id, include_hidden=True, limit=100
        )
        by_path = {row["path_template"]: row for row in full["endpoints"]}
        assert set(by_path) == {"/api/admin/panel", "/api/missing", "/assets/app.js"}
        shadow_row = by_path["/api/admin/panel"]
        assert (
            shadow_row["kind"],
            shadow_row["host"],
            shadow_row["host_source"],
            shadow_row["category"],
        ) == ("shadow", "app.acme.example", "page", "in_scope")
        assert "bundle_offset" not in shadow_row  # D13: never exposed
        persisted = {
            row.entry.path_template: row.entry
            for row in await storage.read_session_endpoints(session_id="demo-session")
            if row.run_id == summary.run_id
        }
        assert persisted["/api/admin/panel"].bundle_offset >= 0
        missing_row = by_path["/api/missing"]
        assert (
            missing_row["kind"],
            missing_row["host"],
            missing_row["category"],
            missing_row["observed_statuses"],
        ) == ("observed", "cdn.globex.test", "third_party", [404])
        bundle_row = by_path["/assets/app.js"]
        assert (bundle_row["kind"], bundle_row["host"]) == ("observed", "cdn.globex.test")

        visible = await storage.get_map(run_id=summary.run_id, limit=100)
        assert [row["path_template"] for row in visible["endpoints"]] == [
            "/api/admin/panel"
        ]

        await traffic_engine.dispose()
        await cartographer_engine.dispose()

    @pytest.mark.asyncio
    async def test_cold_and_hot_cache_runs_yield_the_same_relinked_map(self, tmp_path):
        traffic_engine = _make_engine(tmp_path / "traffic.db")
        await _init_db(traffic_engine)
        asset_a = "https://cdn.globex.test/assets/app-a.js"
        asset_b = "https://app.acme.example/assets/app-b.js"
        await _seed_traffic(
            traffic_engine,
            [
                {
                    "method": "GET",
                    "url": asset_a,
                    "request_headers": {"Origin": "https://app.acme.example"},
                    "status_code": 200,
                    "response_headers": {"Content-Type": "application/javascript"},
                    "response_body": SIGNAL_BUNDLE.encode(),
                },
                {
                    "method": "GET",
                    "url": asset_b,
                    "request_headers": {},
                    "status_code": 200,
                    "response_headers": {"Content-Type": "application/javascript"},
                    "response_body": SIGNAL_BUNDLE.encode(),
                },
            ],
        )
        cartographer_engine = _make_engine(tmp_path / "cartographer.db")
        storage = CartographerStorage(cartographer_engine)
        service = CartographerService(
            traffic_engine,
            storage,
            "demo-session",
            session_path=tmp_path,
            scope=_acme_scope(),
        )

        first = await service.run(CartographerRunConfig())
        second = await service.run(CartographerRunConfig())
        # First run slices once + one local-cache hit for the duplicate sha;
        # second run serves both occurrences from the persistent cache.
        assert (first.bundles_from_cache, second.bundles_from_cache) == (1, 2)

        map_first = await storage.get_map(run_id=first.run_id, limit=100)
        map_second = await storage.get_map(run_id=second.run_id, limit=100)
        assert _map_signature(map_first) == _map_signature(map_second)

        persisted = {
            row.entry.source_asset: row.entry
            for row in await storage.read_session_endpoints(session_id="demo-session")
            if row.run_id == second.run_id
        }
        assert (
            persisted[asset_a].host_source,
            persisted[asset_a].host,
            persisted[asset_a].category,
        ) == ("page", "app.acme.example", "in_scope")
        assert (
            persisted[asset_b].host_source,
            persisted[asset_b].host,
            persisted[asset_b].category,
        ) == ("asset", "app.acme.example", "in_scope")
        assert persisted[asset_a].source_asset != persisted[asset_b].source_asset

        await traffic_engine.dispose()
        await cartographer_engine.dispose()

    @pytest.mark.asyncio
    async def test_write_back_fills_empty_host_and_fuses_into_one_row(self, tmp_path):
        traffic_engine = _make_engine(tmp_path / "traffic.db")
        await _init_db(traffic_engine)
        asset = "https://cdn.globex.test/assets/app.js"
        await _seed_traffic(
            traffic_engine,
            [
                {
                    "method": "GET",
                    "url": asset,
                    "request_headers": {"Origin": "https://app.acme.example"},
                    "status_code": 200,
                    "response_headers": {"Content-Type": "application/javascript"},
                    "response_body": SIGNAL_BUNDLE.encode(),
                },
            ],
        )
        cartographer_engine = _make_engine(tmp_path / "cartographer.db")
        storage = CartographerStorage(cartographer_engine)
        await storage.create_table()
        await storage.save_run(
            CartographerRunSummary(
                run_id="legacy-run",
                session_id="demo-session",
                status="completed",
                started_at="2026-12-26T10:00:00+00:00",
            ),
            endpoints=[
                EndpointEntry(
                    kind="shadow",
                    method="GET",
                    host="",
                    path_template="/api/admin/panel",
                    source_asset=asset,
                    risk="medium",
                ),
                EndpointEntry(
                    kind="shadow",
                    method="GET",
                    host="kept.acme.example",
                    path_template="/api/kept",
                    source_asset=asset,
                    host_source="config",
                    risk="medium",
                ),
            ],
        )
        service = CartographerService(
            traffic_engine,
            storage,
            "demo-session",
            session_path=tmp_path,
            scope=_acme_scope(),
        )

        summary = await service.run(CartographerRunConfig())

        rows = await storage.read_session_endpoints(session_id="demo-session")
        legacy = {
            row.entry.path_template: row.entry
            for row in rows
            if row.run_id == "legacy-run"
        }
        assert (
            legacy["/api/admin/panel"].host,
            legacy["/api/admin/panel"].host_source,
            legacy["/api/admin/panel"].category,
        ) == ("app.acme.example", "page", "in_scope")
        # Existing host AND host_source are kept; only category is rewritten.
        assert (
            legacy["/api/kept"].host,
            legacy["/api/kept"].host_source,
            legacy["/api/kept"].category,
        ) == ("kept.acme.example", "config", "in_scope")

        merged = await storage.get_map(section="endpoints", limit=100)
        panel_rows = [
            row
            for row in merged["endpoints"]
            if row["path_template"] == "/api/admin/panel"
        ]
        assert len(panel_rows) == 1
        assert (
            panel_rows[0]["host"],
            panel_rows[0]["host_source"],
            panel_rows[0]["category"],
            panel_rows[0]["candidate_hosts"],
        ) == ("app.acme.example", "page", "in_scope", ["app.acme.example"])
        assert summary.run_id != "legacy-run"

        await traffic_engine.dispose()
        await cartographer_engine.dispose()

    @pytest.mark.asyncio
    async def test_scope_off_never_emits_hidden_categories(self, tmp_path):
        traffic_engine = _make_engine(tmp_path / "traffic.db")
        await _init_db(traffic_engine)
        asset = "https://cdn.globex.test/assets/app.js"
        await _seed_traffic(
            traffic_engine,
            [
                {
                    "method": "GET",
                    "url": asset,
                    "request_headers": {"Origin": "https://app.acme.example"},
                    "status_code": 200,
                    "response_headers": {"Content-Type": "application/javascript"},
                    "response_body": SIGNAL_BUNDLE.encode(),
                },
                {
                    "method": "GET",
                    "url": "https://cdn.globex.test/api/missing",
                    "request_headers": {},
                    "status_code": 404,
                    "response_headers": {},
                    "response_body": b"",
                },
            ],
        )
        cartographer_engine = _make_engine(tmp_path / "cartographer.db")
        storage = CartographerStorage(cartographer_engine)
        service = CartographerService(
            traffic_engine,
            storage,
            "demo-session",
            session_path=tmp_path,
        )

        summary = await service.run(CartographerRunConfig())

        full = await storage.get_map(
            run_id=summary.run_id, include_hidden=True, limit=100
        )
        categories = {row["category"] for row in full["endpoints"]}
        # D20: every traffic group is stored, so the bundle's own row comes
        # out ``static`` (hidden by extension). The JS-mentioned route stays
        # ``unknown`` (visible); the 404-only route no script mentions is
        # hidden by the view as ``unconfirmed`` (stored category ``unknown``).
        assert categories == {"unknown", "unconfirmed", "static"}
        assert categories & {"third_party", "related", "out_of_scope"} == set()

        await traffic_engine.dispose()
        await cartographer_engine.dispose()

# ── D19 (J2c): service reads discards once for the LLM slice selection ──────


class _RecordingSemanticClient:
    """Semantic client that records the slice text of every provider call.

    A second structured call runs after ``save_run`` (the per-host node-label
    batch): ``schemas`` records the schema of EVERY call so tests can tell
    semantic calls from label calls, and a label batch simply answers with no
    labels (the pass stores nothing and moves on).
    """

    model = "record-model"

    def __init__(self) -> None:
        self.contents: list[str] = []
        self.schemas: list[type] = []

    async def generate_structured(self, request, schema):  # noqa: ANN001, ANN201
        self.contents.append(request.messages[-1].content)
        self.schemas.append(schema)
        if schema is NodeLabelBatch:
            return NodeLabelBatch(labels=[]), LLMResponse(
                text="{}", provider="fake", model=self.model
            )
        annotation = SliceSemanticAnnotation(
            inferred_gates=[],
            sink_tags=[],
            contract_note="annotation from the recording client",
            risk_upgrade="none",
        )
        return annotation, LLMResponse(text="{}", provider="fake", model=self.model)


#: Two bundles so each slice owns its asset: the static one has three fetch
#: anchors (score 6) and the admin one a single anchor (score 2), so with a
#: budget of 1 the static slice is the one that runs unless it is demoted.
DISCARD_DEMOTION_STATIC_JS = (
    'fetch("/api/static/a", {method: "GET"}); '
    'fetch("/api/static/b", {method: "GET"}); '
    'fetch("/api/static/c", {method: "GET"});\n'
)
DISCARD_DEMOTION_ADMIN_JS = 'fetch("/api/admin/panel", {method: "GET"});\n'


async def _seed_discard_demotion_traffic(engine) -> None:
    await _seed_traffic(
        engine,
        [
            _js_flow("https://app.acme.example/static/app.js", DISCARD_DEMOTION_STATIC_JS),
            _js_flow("https://app.acme.example/admin/panel.js", DISCARD_DEMOTION_ADMIN_JS),
        ],
    )


async def _seed_discard(engine, *, status: str) -> None:
    factory = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with factory() as session:
        session.add(
            DiscardORM(
                host="app.acme.example",
                path_prefix="/api/static",
                reason="static_content",
                status=status,
                created_by="user" if status == "active" else "agent",
                created_at="2026-12-27T00:00:00+00:00",
            )
        )
        await session.commit()


class TestDiscardedSliceSelection:
    """service.run reads the discards only with use_llm and demotes their slices."""

    @pytest.mark.asyncio
    async def test_active_discard_demotes_its_slice_and_load_discards_runs_once(
        self, tmp_path, monkeypatch
    ):
        traffic_engine = _make_engine(tmp_path / "traffic.db")
        await _init_db(traffic_engine)
        await _seed_discard_demotion_traffic(traffic_engine)
        cartographer_engine = _make_engine(tmp_path / "cartographer.db")
        storage = CartographerStorage(cartographer_engine)
        await storage.create_table()
        await _seed_discard(cartographer_engine, status="active")

        loads = {"count": 0}
        real_load = CartographerStorage.load_discards

        async def spy_load(self):
            loads["count"] += 1
            return await real_load(self)

        monkeypatch.setattr(CartographerStorage, "load_discards", spy_load)
        client = _RecordingSemanticClient()
        service = CartographerService(
            traffic_engine,
            storage,
            "demo-session",
            session_path=tmp_path,
            llm_client=client,
            scope=_acme_scope(),
        )

        summary = await service.run(CartographerRunConfig(use_llm=True, max_llm_slices=1))

        assert summary.llm_status == "ok"
        assert loads["count"] == 1
        # Exactly one SEMANTIC slice call (the post-save label batch call is
        # recorded in ``schemas`` alongside).
        assert [s.__name__ for s in client.schemas].count("SliceSemanticAnnotation") == 1
        assert "/api/admin/panel" in client.contents[0]
        assert "/api/static/a" not in client.contents[0]
        m = await storage.get_map(include_discarded=True, limit=100)
        by_path = {e["path_template"]: e for e in m["endpoints"]}
        assert by_path["/api/admin/panel"]["semantic_notes"] == (
            "annotation from the recording client"
        )
        assert by_path["/api/static/a"]["discarded"] is True
        assert by_path["/api/static/a"]["semantic_notes"] == ""
        await traffic_engine.dispose()
        await cartographer_engine.dispose()

    @pytest.mark.asyncio
    async def test_proposed_discard_does_not_demote_its_slice(self, tmp_path):
        traffic_engine = _make_engine(tmp_path / "traffic.db")
        await _init_db(traffic_engine)
        await _seed_discard_demotion_traffic(traffic_engine)
        cartographer_engine = _make_engine(tmp_path / "cartographer.db")
        storage = CartographerStorage(cartographer_engine)
        await storage.create_table()
        await _seed_discard(cartographer_engine, status="proposed")
        client = _RecordingSemanticClient()
        service = CartographerService(
            traffic_engine,
            storage,
            "demo-session",
            session_path=tmp_path,
            llm_client=client,
            scope=_acme_scope(),
        )

        summary = await service.run(CartographerRunConfig(use_llm=True, max_llm_slices=1))

        assert summary.llm_status == "ok"
        # Only ACTIVE discards demote: the higher-scored static slice wins.
        # Exactly one SEMANTIC slice call (the post-save label batch call is
        # recorded in ``schemas`` alongside).
        assert [s.__name__ for s in client.schemas].count("SliceSemanticAnnotation") == 1
        assert "/api/static/a" in client.contents[0]
        assert "/api/admin/panel" not in client.contents[0]
        await traffic_engine.dispose()
        await cartographer_engine.dispose()

    @pytest.mark.asyncio
    async def test_use_llm_false_never_reads_discards(self, tmp_path, monkeypatch):
        traffic_engine = _make_engine(tmp_path / "traffic.db")
        await _init_db(traffic_engine)
        await _seed_discard_demotion_traffic(traffic_engine)
        cartographer_engine = _make_engine(tmp_path / "cartographer.db")
        storage = CartographerStorage(cartographer_engine)

        async def forbidden_load(self):
            raise AssertionError("load_discards must not run when use_llm is off")

        monkeypatch.setattr(CartographerStorage, "load_discards", forbidden_load)
        service = CartographerService(
            traffic_engine,
            storage,
            "demo-session",
            session_path=tmp_path,
        )

        summary = await service.run(CartographerRunConfig(use_llm=False))

        assert summary.llm_status == "skipped"
        await traffic_engine.dispose()
        await cartographer_engine.dispose()


class TestSemanticCountersInRunSummary:
    """The semantic-pass slice counters reach the persisted run summary."""

    @pytest.mark.asyncio
    async def test_run_forcing_the_per_asset_cap_exposes_both_counters(self, tmp_path):
        # Six fetch slices on ONE asset, spaced past the slicer's merge gap:
        # MAX_SLICES_PER_ASSET (4) are spent and the other two are capped, so
        # the run summary must report slices_per_asset_capped == 2 (no slice
        # here is a link table).
        bundle = "".join(
            'fetch("/api/cap/item{}", {{method: "GET"}});\nvar pad{} = "{}{}";\n'.format(
                index, index, "x" * 200, index
            )
            for index in range(6)
        )
        traffic_engine = _make_engine(tmp_path / "traffic.db")
        await _init_db(traffic_engine)
        await _seed_traffic(
            traffic_engine,
            [_js_flow("https://app.acme.example/static/app.js", bundle)],
        )
        cartographer_engine = _make_engine(tmp_path / "cartographer.db")
        storage = CartographerStorage(cartographer_engine)
        await storage.create_table()
        service = CartographerService(
            traffic_engine,
            storage,
            "demo-session",
            session_path=tmp_path,
            llm_client=_RecordingSemanticClient(),
            scope=_acme_scope(),
        )

        summary = await service.run(CartographerRunConfig(use_llm=True))

        assert summary.llm_status == "ok"
        assert (summary.slices_per_asset_capped, summary.link_table_slices_demoted) == (2, 0)
        # Persisted and read back (the same summary shape REST serializes).
        persisted = await storage.get_latest_run()
        assert persisted is not None
        assert (persisted.slices_per_asset_capped, persisted.link_table_slices_demoted) == (2, 0)
        payload = summary.to_dict()
        assert {
            "slices_per_asset_capped": payload["slices_per_asset_capped"],
            "link_table_slices_demoted": payload["link_table_slices_demoted"],
        } == {"slices_per_asset_capped": 2, "link_table_slices_demoted": 0}
        await traffic_engine.dispose()
        await cartographer_engine.dispose()


#: One bundle touching four in-scope hosts so the label pass has several hosts.
MULTI_HOST_BUNDLE = """\
fetch("https://a.acme.example/api/x");
fetch("https://b.acme.example/api/x");
fetch("https://c.acme.example/api/x");
fetch("https://d.acme.example/api/x");
"""


class _LabelOutageClient:
    """Answers the slice pass, fails every node-label call like a down provider."""

    model = "outage-model"

    def __init__(self) -> None:
        self.label_calls = 0
        self.semantic_calls = 0

    async def generate_structured(self, request, schema):  # noqa: ANN001, ANN201
        if schema is NodeLabelBatch:
            self.label_calls += 1
            raise LLMUnavailable("provider down")
        self.semantic_calls += 1
        annotation = SliceSemanticAnnotation(
            inferred_gates=[],
            sink_tags=[],
            contract_note="annotation from the outage client",
            risk_upgrade="none",
        )
        return annotation, LLMResponse(text="{}", provider="fake", model=self.model)


class _LabelEchoClient:
    """Answers the slice pass and echoes a label for every requested prefix."""

    model = "echo-model"

    def __init__(self) -> None:
        self.label_contents: list[str] = []

    async def generate_structured(self, request, schema):  # noqa: ANN001, ANN201
        if schema is NodeLabelBatch:
            content = request.messages[-1].content
            self.label_contents.append(content)
            manifest = json.loads(content.split("Path prefixes:\n", 1)[1])
            return NodeLabelBatch(
                labels=[
                    NodeLabelItem(path_prefix=entry["path_prefix"], label="echo label")
                    for entry in manifest
                ]
            ), LLMResponse(text="{}", provider="fake", model=self.model)
        annotation = SliceSemanticAnnotation(
            inferred_gates=[],
            sink_tags=[],
            contract_note="annotation from the echo client",
            risk_upgrade="none",
        )
        return annotation, LLMResponse(text="{}", provider="fake", model=self.model)


class TestNodeLabelPassAfterSave:
    @pytest.mark.asyncio
    async def test_service_never_sends_a_confirmed_discard_to_the_label_provider(self, tmp_path):
        traffic_engine = _make_engine(tmp_path / "traffic.db")
        await _init_db(traffic_engine)
        await _seed_discard_demotion_traffic(traffic_engine)
        cartographer_engine = _make_engine(tmp_path / "cartographer.db")
        storage = CartographerStorage(cartographer_engine)
        await storage.create_table()
        await _seed_discard(cartographer_engine, status="active")
        client = _LabelEchoClient()
        service = CartographerService(
            traffic_engine,
            storage,
            "demo-session",
            session_path=tmp_path,
            llm_client=client,
            scope=_acme_scope(),
        )

        await service.run(CartographerRunConfig(use_llm=True, max_llm_slices=1))

        sent = client.label_contents[0]
        cached = await storage.get_cached_node_labels("app.acme.example", "echo-model")
        assert {
            "label_calls": len(client.label_contents),
            "discarded_branch_sent": "/api/static" in sent,
            "other_branch_sent": "/api/admin/panel" in sent,
            "discarded_prefixes_stored": [
                prefix for prefix in cached if prefix.startswith("/api/static")
            ],
            "admin_prefix_stored": "/api/admin/panel" in cached,
            "every_label_echoed": all(item.label == "echo label" for item in cached.values()),
        } == {
            "label_calls": 1,
            "discarded_branch_sent": False,
            "other_branch_sent": True,
            "discarded_prefixes_stored": [],
            "admin_prefix_stored": True,
            "every_label_echoed": True,
        }
        await traffic_engine.dispose()
        await cartographer_engine.dispose()

    @pytest.mark.asyncio
    async def test_provider_outage_stops_the_label_pass_and_the_saved_run_survives(self, tmp_path):
        traffic_engine = _make_engine(tmp_path / "traffic.db")
        await _init_db(traffic_engine)
        await _seed_traffic(
            traffic_engine,
            [_js_flow("https://app.acme.example/static/app.js", MULTI_HOST_BUNDLE)],
        )
        cartographer_engine = _make_engine(tmp_path / "cartographer.db")
        storage = CartographerStorage(cartographer_engine)
        await storage.create_table()
        client = _LabelOutageClient()
        service = CartographerService(
            traffic_engine,
            storage,
            "demo-session",
            session_path=tmp_path,
            llm_client=client,
            scope=_acme_scope(),
        )

        summary = await service.run(CartographerRunConfig(use_llm=True, max_llm_slices=1))

        saved = await storage.get_map(limit=100)
        tree = await storage.get_tree(node="in_scope")
        assert {
            "run_status": summary.status,
            "semantic_calls": client.semantic_calls,
            "label_calls": client.label_calls,
            "constants": MAX_CONSECUTIVE_CLIENT_ERRORS,
            "has_run": saved["has_run"],
            "saved_hosts": sorted({row["host"] for row in saved["endpoints"]}),
            "tree_host_labels": [child["llm_label"] for child in tree["children"]],
        } == {
            "run_status": "completed",
            "semantic_calls": 1,
            "label_calls": 3,
            "constants": 3,
            "has_run": True,
            "saved_hosts": [
                "a.acme.example",
                "b.acme.example",
                "c.acme.example",
                "d.acme.example",
            ],
            "tree_host_labels": [None, None, None, None],
        }
        await traffic_engine.dispose()
        await cartographer_engine.dispose()
