"""Run-level contract tests for the D20 rows: EVERY run stores ALL traffic.

What a real :meth:`CartographerService.run` must do (design D20 / J3c3),
checked through what is STORED and PUBLISHED (``get_map``, the summary and
the ``cartographer.completed`` event), never through internals:

- normal routes, repeated block pages and JS mentions all come out as rows,
  and the four summary counts (``shadow``/``blocked``/``observed``/
  ``unconfirmed``) do not overlap and sum the stored rows;
- the LLM pass receives ONLY the ``shadow`` + ``blocked`` rows — the SAME
  objects that get saved — so its note and risk upgrade land on the store;
- deleting the traffic by hand and re-running withdraws the routes that came
  only from it; what the JS mentions stays;
- an old-format hand-saved run plus a new run merge correctly in the view;
- a URL ``urlsplit`` cannot split (``https://[zz]/q``) never takes the run
  down: the request stays out (ONE guard in ``_build_flows_cpu``) and the
  reference that brings it stays out of the manifest — in all five shapes
  (dynamic import, source map, webpack map, ``_next/…``, ``new URL``) and in
  every context at once (request URL, ``Referer``/``Origin``, ``<script
  src>``, ``fetch``, ``WebSocket``, ``postMessage``).

Fixtures are synthetic (``*.acme.example`` scope, ``cdn.globex.test`` third
party); no ``example.com``/``example.net`` scope data anywhere.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import sessionmaker

from pwnproxy.ai.llm.models import LLMResponse
from pwnproxy.services.cartographer.chunk_manifest import (
    extract_manifest_entries,
    extract_source_map_refs,
    normalize_url_set,
)
from pwnproxy.services.cartographer.schemas import (
    CartographerRunSummary,
    EndpointEntry,
)
from pwnproxy.services.cartographer.semantic import SliceSemanticAnnotation
from pwnproxy.services.cartographer.service import (
    CartographerRunConfig,
    CartographerService,
)
from pwnproxy.services.cartographer.storage import CartographerStorage
from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.shared.bus.topics import CARTOGRAPHER_COMPLETED
from pwnproxy.shared.db import Base, FlowRecord
from pwnproxy.shared.hooks import HookBus

BAD_URL = "https://[zz]/q"

#: One bundle, three mentions: two join traffic, one stays a shadow.
RUN_BUNDLE = (
    'async function loadPanel() {\n'
    '  const res = await fetch("/api/users/me", {method: "GET"});\n'
    '  return res.json();\n'
    '}\n'
    'fetch("/api/admin/panel", {method: "GET"});\n'
    'fetch("/api/blocked3", {method: "GET"});\n'
)

#: The repeated block-page body: identical on all ten routes, so the
#: fingerprint repeats and the rows carry ``generic_block`` evidence.
BLOCK_PAGE_HTML = b"<html><body><h1>Access denied</h1></body></html>"


def _make_engine(db_path: Path):
    return create_async_engine(f"sqlite+aiosqlite:///{db_path.as_posix()}")


async def _init_db(engine) -> None:
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)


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


def _js_flow(url: str, js_text: str) -> dict:
    return {
        "method": "GET",
        "url": url,
        "request_headers": {},
        "status_code": 200,
        "response_headers": {"Content-Type": "application/javascript"},
        "response_body": js_text.encode(),
        "response_body_truncated": False,
    }


def _acme_scope() -> ScopeConfig:
    return ScopeConfig(
        {
            "enabled": True,
            "in_scope": ["*.acme.example"],
            "out_of_scope": [],
        }
    )


def _full_scenario_flows() -> list[dict]:
    """Bundle + one observed route + one plain 403 + one 404-only route +
    TEN routes sharing the same 403 HTML block page (the repeated-block-page
    fingerprint needs >= 10 distinct normalized paths)."""
    flows = [
        _js_flow("https://app.acme.example/static/app.js", RUN_BUNDLE),
        {
            "method": "GET",
            "url": "https://app.acme.example/api/users/me",
            "request_headers": {},
            "status_code": 200,
            "response_headers": {"Content-Type": "application/json"},
            "response_body": b'{"name": "x"}',
            "response_body_truncated": False,
        },
        {
            "method": "GET",
            "url": "https://app.acme.example/api/reports",
            "request_headers": {},
            "status_code": 403,
            "response_headers": {},
            "response_body": b"",
            "response_body_truncated": False,
        },
        {
            "method": "GET",
            "url": "https://app.acme.example/api/gone",
            "request_headers": {},
            "status_code": 404,
            "response_headers": {},
            "response_body": b"",
            "response_body_truncated": False,
        },
    ]
    for index in range(10):
        flows.append(
            {
                "method": "GET",
                "url": f"https://app.acme.example/api/blocked{index}",
                "request_headers": {},
                "status_code": 403,
                "response_headers": {"Content-Type": "text/html"},
                "response_body": BLOCK_PAGE_HTML,
                "response_body_truncated": False,
            }
        )
    return flows


async def _run_service(
    tmp_path: Path,
    *,
    scope: ScopeConfig | None = None,
    llm_client: object | None = None,
    config: CartographerRunConfig | None = None,
    hook_bus: HookBus | None = None,
    task_id: str | None = None,
):
    """Seed the full scenario, run the REAL service, return (summary, engines, map)."""
    traffic_engine = _make_engine(tmp_path / "traffic.db")
    await _init_db(traffic_engine)
    await _seed_traffic(traffic_engine, _full_scenario_flows())
    cartographer_engine = _make_engine(tmp_path / "cartographer.db")
    storage = CartographerStorage(cartographer_engine)
    service = CartographerService(
        traffic_engine,
        storage,
        "demo-session",
        session_path=tmp_path,
        scope=scope if scope is not None else _acme_scope(),
        llm_client=llm_client,  # type: ignore[arg-type]
        hook_bus=hook_bus,
    )
    summary = await service.run(config or CartographerRunConfig(), task_id=task_id)
    return summary, traffic_engine, cartographer_engine, storage


class _NotingSemanticClient:
    """Fake provider: every structured call answers with ONE annotation."""

    model = "fake-noting-model"

    def __init__(self) -> None:
        self.calls = 0

    async def generate_structured(self, request, schema):  # noqa: ANN001, ANN201
        self.calls += 1
        annotation = SliceSemanticAnnotation(
            inferred_gates=[],
            sink_tags=[],
            contract_note="noted by the fake provider",
            risk_upgrade="high",
        )
        return annotation, LLMResponse(text="{}", provider="fake", model=self.model)


class TestRunStoresEveryRow:
    @pytest.mark.asyncio
    async def test_full_run_stores_all_rows_counts_sum_and_event_publishes(
        self, tmp_path
    ):
        """Normal routes, block pages and mentions all stored; the four counts
        are non-overlapping and sum the rows; the event carries the summary."""
        hook_bus = HookBus()
        completed_queue = hook_bus.register(CARTOGRAPHER_COMPLETED)
        summary, traffic_engine, cartographer_engine, storage = await _run_service(
            tmp_path, hook_bus=hook_bus, task_id="task-j3c3"
        )

        assert summary.status == "completed"
        # Every catalog group is a row now: bundle + users/me + reports + gone
        # + ten block pages + the never-observed mention. The four buckets:
        # - shadow: the never-observed mention (in_js exempts it);
        # - blocked: the plain 403 AND the mentioned block page (its JS
        #   mention exempts the repeated-block fingerprint -> confirmed);
        # - observed: the bundle (hidden ``static`` category counts by kind)
        #   and the observed+mentioned route;
        # - unconfirmed: the 404-only route (evidence ``not_found``, visible
        #   category, outside the JS) AND the nine UNMENTIONED block pages:
        #   a repeated block page nobody mentioned carries ``generic_block``
        #   evidence — not ``confirmed``, visible, outside the JS — so the
        #   counting rule parks them here even though their stored kind is
        #   ``blocked`` (design D20 lines: ``unconfirmed`` = visible category,
        #   evidence != confirmed, outside the JS).
        assert (
            summary.shadow_endpoints_count,
            summary.blocked_endpoints_count,
            summary.observed_endpoints_count,
            summary.unconfirmed_endpoints_count,
        ) == (1, 2, 2, 10)
        # The four buckets do not overlap and sum the stored rows.
        m = await storage.get_map(run_id=summary.run_id, include_hidden=True, limit=100)
        assert len(m["endpoints"]) == 15
        assert (
            summary.shadow_endpoints_count
            + summary.blocked_endpoints_count
            + summary.observed_endpoints_count
            + summary.unconfirmed_endpoints_count
            == len(m["endpoints"])
        )
        assert summary.traffic_rows_dropped == 0

        by_path = {row["path_template"]: row for row in m["endpoints"]}
        assert set(by_path) == {
            "/static/app.js",
            "/api/users/me",
            "/api/reports",
            "/api/gone",
            *(f"/api/blocked{i}" for i in range(10)),
            "/api/admin/panel",
        }
        # The mention that joined traffic is observed WITH the JS mark; the
        # never-observed mention is a shadow with no evidence.
        assert by_path["/api/users/me"]["kind"] == "observed"
        assert by_path["/api/users/me"]["in_js"] is True
        assert by_path["/api/admin/panel"]["kind"] == "shadow"
        assert by_path["/api/admin/panel"]["evidence"] == "none"
        # The plain 403 is blocked/high; the mentioned block page keeps its
        # blocked kind (a 403 with nothing below 400) but carries the mark.
        assert by_path["/api/reports"]["kind"] == "blocked"
        assert by_path["/api/reports"]["risk"] == "high"
        assert by_path["/api/blocked3"]["kind"] == "blocked"
        assert by_path["/api/blocked3"]["in_js"] is True
        # An UNMENTIONED repeated block page keeps its stored ``blocked``
        # kind, but the view parks it: ``generic_block`` != confirmed,
        # visible category, outside the JS -> hidden ``unconfirmed``, low.
        assert by_path["/api/blocked0"]["kind"] == "blocked"
        assert by_path["/api/blocked0"]["category"] == "unconfirmed"
        assert by_path["/api/blocked0"]["risk"] == "low"
        # A 404-only group no script mentions: observed kind, hidden by the
        # view rule (evidence != confirmed, outside the JS).
        assert by_path["/api/gone"]["kind"] == "observed"
        assert by_path["/api/gone"]["evidence"] == "not_found"

        # EVERY traffic row is stored (the D9 write-back reader only exposes
        # the ``in_js`` NULL/true ones, so the table is checked directly):
        # all 15 rows carry the new-format trio.
        async with cartographer_engine.connect() as connection:
            stored = (
                await connection.execute(
                    text(
                        "SELECT path_template, kind, evidence, in_js"
                        " FROM cartographer_endpoints WHERE run_id = :run_id"
                    ),
                    {"run_id": summary.run_id},
                )
            ).all()
        assert len(stored) == 15
        by_stored = {row[0]: row for row in stored}
        assert by_stored["/api/gone"][1:] == ("observed", "not_found", 0)
        assert by_stored["/api/admin/panel"][1:] == ("shadow", "none", 1)
        # The JS-mention exemption settles the mentioned block page to
        # ``confirmed``; the unmentioned nine keep the fingerprint.
        assert by_stored["/api/blocked3"][1:] == ("blocked", "confirmed", 1)
        assert by_stored["/api/blocked0"][1:] == ("blocked", "generic_block", 0)
        assert by_stored["/static/app.js"][1:] == ("observed", "confirmed", 0)

        # The completed event publishes the WHOLE summary, counts included.
        payload = await asyncio.wait_for(completed_queue.get(), timeout=2.0)
        assert payload["task_id"] == "task-j3c3"
        assert payload["run_id"] == summary.run_id
        published = payload["summary"]
        assert (
            published["shadow_endpoints_count"],
            published["blocked_endpoints_count"],
            published["observed_endpoints_count"],
            published["unconfirmed_endpoints_count"],
            published["traffic_rows_dropped"],
        ) == (1, 2, 2, 10, 0)

        await traffic_engine.dispose()
        await cartographer_engine.dispose()

    @pytest.mark.asyncio
    async def test_llm_receives_only_signal_rows_and_annotations_persist(
        self, tmp_path
    ):
        """The LLM pass sees ONLY shadow+blocked (the SAME objects saved):
        its note and risk upgrade land on the shadow row, and NO observed row
        ever gets touched."""
        client = _NotingSemanticClient()
        summary, traffic_engine, cartographer_engine, storage = await _run_service(
            tmp_path, llm_client=client, config=CartographerRunConfig(use_llm=True)
        )

        assert summary.llm_status == "ok"
        assert client.calls >= 1

        m = await storage.get_map(run_id=summary.run_id, include_hidden=True, limit=100)
        by_path = {row["path_template"]: row for row in m["endpoints"]}
        # The shadow row (signal) got the annotation in place.
        assert by_path["/api/admin/panel"]["semantic_notes"] == "noted by the fake provider"
        assert by_path["/api/admin/panel"]["risk"] == "high"
        # The observed rows are NOT signal: untouched notes, base risk.
        assert by_path["/api/users/me"]["semantic_notes"] == ""
        assert by_path["/api/users/me"]["risk"] == "low"
        assert by_path["/static/app.js"]["semantic_notes"] == ""
        # The traffic-only blocked row has no bundle position, so the D8 gate
        # never places an annotation on it — and it was in the LLM list.
        assert by_path["/api/reports"]["semantic_notes"] == ""

        await traffic_engine.dispose()
        await cartographer_engine.dispose()

    @pytest.mark.asyncio
    async def test_deleting_traffic_and_rerunning_drops_traffic_only_rows(
        self, tmp_path
    ):
        """Delete the captured traffic by hand and re-run: the routes that
        came ONLY from it are withdrawn; the JS mention stays (as shadow)."""
        traffic_engine = _make_engine(tmp_path / "traffic.db")
        await _init_db(traffic_engine)
        await _seed_traffic(
            traffic_engine,
            [
                _js_flow(
                    "https://app.acme.example/static/app.js",
                    'fetch("/api/admin/panel", {method: "GET"});\n',
                ),
                {
                    "method": "GET",
                    "url": "https://app.acme.example/api/reports",
                    "request_headers": {},
                    "status_code": 403,
                    "response_headers": {},
                    "response_body": b"",
                    "response_body_truncated": False,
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
        first_map = await storage.get_map(run_id=first.run_id, include_hidden=True, limit=100)
        assert {row["path_template"] for row in first_map["endpoints"]} == {
            "/static/app.js",
            "/api/reports",
            "/api/admin/panel",
        }

        # Delete the traffic by hand (the user empties the capture).
        async with traffic_engine.begin() as connection:
            await connection.execute(text("DELETE FROM flows"))

        second = await service.run(CartographerRunConfig())
        # N itself produced NOTHING: the capture is empty, so there are no
        # bundles to slice and no mentions left to store. A run-scoped read
        # shows only that run's rows (design J3c2), hence empty here.
        assert (
            second.shadow_endpoints_count,
            second.blocked_endpoints_count,
            second.observed_endpoints_count,
            second.unconfirmed_endpoints_count,
        ) == (0, 0, 0, 0)
        scoped_second = await storage.get_map(
            run_id=second.run_id, include_hidden=True, limit=100
        )
        assert scoped_second["endpoints"] == []

        # «Lo que menciona el JS se queda» lives in the SESSION view: the
        # fusion keeps the older run's MENTION row and retires everything
        # else (its traffic-only routes had in_js false and are not mentions).
        fused = await storage.get_map(include_hidden=True, limit=100)
        assert {row["path_template"] for row in fused["endpoints"]} == {
            "/api/admin/panel"
        }
        assert fused["endpoints"][0]["kind"] == "shadow"

        await traffic_engine.dispose()
        await cartographer_engine.dispose()

    @pytest.mark.asyncio
    async def test_old_format_hand_saved_run_then_new_run_merged_view(self, tmp_path):
        """A run hand-saved in the OLD format (null counts) plus a real new
        run: the readers decide the view by the counts; the old MENTION
        survives the fusion, the old traffic-only row is retired."""
        cartographer_engine = _make_engine(tmp_path / "cartographer.db")
        storage = CartographerStorage(cartographer_engine)
        await storage.create_table()
        old_summary = CartographerRunSummary(
            run_id="old-run",
            session_id="demo-session",
            status="completed",
        )
        assert old_summary.observed_endpoints_count is None  # old-format marker
        await storage.save_run(
            old_summary,
            endpoints=[
                EndpointEntry(
                    kind="shadow",
                    method="GET",
                    host="app.acme.example",
                    path_template="/api/ghost-old",
                ),
                EndpointEntry(
                    kind="blocked",
                    method="GET",
                    host="app.acme.example",
                    path_template="/api/old-traffic",
                    hit_count=5,
                ),
            ],
        )

        traffic_engine = _make_engine(tmp_path / "traffic.db")
        await _init_db(traffic_engine)
        await _seed_traffic(
            traffic_engine,
            [
                _js_flow(
                    "https://app.acme.example/static/app.js",
                    'fetch("/api/now", {method: "GET"});\n',
                ),
                {
                    "method": "GET",
                    "url": "https://app.acme.example/api/now",
                    "request_headers": {},
                    "status_code": 200,
                    "response_headers": {"Content-Type": "application/json"},
                    "response_body": b'{"ok": true}',
                    "response_body_truncated": False,
                },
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
        assert summary.observed_endpoints_count is not None  # NEW format now

        scoped = await storage.get_map(run_id=summary.run_id, include_hidden=True, limit=100)
        assert {row["path_template"] for row in scoped["endpoints"]} == {
            "/static/app.js",
            "/api/now",
        }

        fused = await storage.get_map(include_hidden=True, limit=100)
        assert {row["path_template"] for row in fused["endpoints"]} == {
            "/static/app.js",
            "/api/now",
            "/api/ghost-old",  # the old mention survives the fusion
        }
        # The old traffic-only row is retired: what the traffic says is N's.

        await traffic_engine.dispose()
        await cartographer_engine.dispose()


class TestUnparsableUrlNeverTakesTheRunDown:
    @pytest.mark.asyncio
    async def test_request_with_impossible_url_is_dropped(self, tmp_path):
        """ONE guard in ``_build_flows_cpu``: the weird REQUEST stays out,
        the rest of the session maps normally."""
        traffic_engine = _make_engine(tmp_path / "traffic.db")
        await _init_db(traffic_engine)
        await _seed_traffic(
            traffic_engine,
            [
                _js_flow(
                    "https://app.acme.example/static/app.js",
                    'fetch("/api/local", {method: "GET"});\n',
                ),
                {
                    "method": "GET",
                    "url": BAD_URL,
                    "request_headers": {},
                    "status_code": 404,
                    "response_headers": {},
                    "response_body": b"",
                    "response_body_truncated": False,
                },
                {
                    "method": "GET",
                    "url": "https://app.acme.example/api/ok",
                    "request_headers": {},
                    "status_code": 200,
                    "response_headers": {},
                    "response_body": b"",
                    "response_body_truncated": False,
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

        assert summary.status == "completed"
        m = await storage.get_map(run_id=summary.run_id, include_hidden=True, limit=100)
        hosts = {row["host"] for row in m["endpoints"]}
        paths = {row["path_template"] for row in m["endpoints"]}
        assert hosts == {"app.acme.example"}  # no row from the weird request
        assert "/q" not in paths
        assert "/api/ok" in paths
        assert "/api/local" in paths  # the mention survived

        await traffic_engine.dispose()
        await cartographer_engine.dispose()

    def test_dynamic_import_reference_ignored(self):
        """Shape 1: ``import("https://[zz]/chunks/a-1234abcd.js")`` — the
        reference is ignored; the good sibling of the same bundle stays."""
        flows = [
            {
                "url": "https://app.acme.example/static/main.js",
                "response_body": (
                    b'import("https://[zz]/chunks/a-1234abcd.js");\n'
                    b'import("/chunks/good-1234abcd.js");\n'
                ),
                "response_headers": {"Content-Type": "application/javascript"},
                "response_body_truncated": False,
            }
        ]
        entries = extract_manifest_entries(flows)
        chunk_urls = {entry.chunk_url for entry in entries if entry.chunk_url}
        assert "https://app.acme.example/chunks/good-1234abcd.js" in chunk_urls
        assert not any("[zz]" in url for url in chunk_urls)

    def test_source_map_reference_ignored(self):
        """Shape 2: ``//# sourceMappingURL=https://[zz]/a.js.map`` — ignored;
        the good source-map reference of the same bundle still resolves."""
        refs = extract_source_map_refs(
            "//# sourceMappingURL=https://[zz]/a.js.map\n"
            "//# sourceMappingURL=/b.js.map\n",
            "https://app.acme.example/static/app.js",
        )
        assert refs == [("https://app.acme.example/b.js.map", "remote")]

    def test_webpack_map_with_impossible_prefix_skipped(self):
        """Shape 3: a webpack chunk map whose prefix literal is the weird
        URL — that whole map's chunks go; another map of the same bundle
        with a good prefix still surfaces."""
        flows = [
            {
                "url": "https://app.acme.example/static/main.js",
                "response_body": (
                    b'var bad="https://[zz]/static/js/";\n'
                    b'webpackChunk.push([[0],{1:"abcd12",2:"ef0123"}],function(e){return bad+e});\n'
                    b'var ok="/static/js/";\n'
                    b'webpackChunk.push([[0],{3:"aabbcc",4:"ddeeff"}],function(e){return ok+e+".js"});\n'
                ),
                "response_headers": {"Content-Type": "application/javascript"},
                "response_body_truncated": False,
            }
        ]
        entries = extract_manifest_entries(flows)
        chunk_urls = {entry.chunk_url for entry in entries if entry.chunk_url}
        assert "https://app.acme.example/static/js/3.aabbcc.js" in chunk_urls
        assert "https://app.acme.example/static/js/4.ddeeff.js" in chunk_urls
        assert not any("[zz]" in url for url in chunk_urls)

    def test_next_chunk_reference_against_impossible_base_ignored(self):
        """Shape 4: ``_next/…`` references — resolved against a base the
        parser cannot split they are ignored (no raise); against a good base
        the very same reference still surfaces."""
        text_body = b'<script src="/_next/static/chunks/app-1234abcd.js"></script>\n'
        bad_base = [
            {
                "url": "https://[zz]/main.js",
                "response_body": text_body,
                "response_headers": {"Content-Type": "text/html"},
                "response_body_truncated": False,
            }
        ]
        assert extract_manifest_entries(bad_base) == []  # no raise

        good_base = [
            {
                "url": "https://app.acme.example/main.html",
                "response_body": text_body,
                "response_headers": {"Content-Type": "text/html"},
                "response_body_truncated": False,
            }
        ]
        chunk_urls = {
            entry.chunk_url for entry in extract_manifest_entries(good_base) if entry.chunk_url
        }
        assert "https://app.acme.example/_next/static/chunks/app-1234abcd.js" in chunk_urls

    def test_new_url_meta_reference_ignored(self):
        """Shape 5: ``new URL("https://[zz]/y.js", import.meta.url)`` —
        ignored; the good ``new URL`` sibling still surfaces."""
        flows = [
            {
                "url": "https://app.acme.example/static/main.js",
                "response_body": (
                    b'const a = new URL("https://[zz]/y.js", import.meta.url);\n'
                    b'const b = new URL("/z-1234abcd.js", import.meta.url);\n'
                ),
                "response_headers": {"Content-Type": "application/javascript"},
                "response_body_truncated": False,
            }
        ]
        entries = extract_manifest_entries(flows)
        chunk_urls = {entry.chunk_url for entry in entries if entry.chunk_url}
        assert "https://app.acme.example/z-1234abcd.js" in chunk_urls
        assert not any("[zz]" in url for url in chunk_urls)

    def test_normalize_url_set_skips_impossible_url(self):
        """The membership set refuses an unparsable URL instead of raising
        (defensive: after the flow guard it only ever sees good URLs)."""
        assert normalize_url_set([BAD_URL, "https://app.acme.example/a"]) == {
            "https://app.acme.example/a"
        }

    @pytest.mark.asyncio
    async def test_impossible_url_in_every_context_keeps_the_run_alive(self, tmp_path):
        """ONE test with the weird URL everywhere at once: the request URL,
        ``Referer``/``Origin`` headers, ``<script src>``, ``fetch``,
        ``WebSocket`` and ``postMessage``. The run finishes and every GOOD
        piece still maps."""
        traffic_engine = _make_engine(tmp_path / "traffic.db")
        await _init_db(traffic_engine)
        await _seed_traffic(
            traffic_engine,
            [
                # The weird request itself.
                {
                    "method": "GET",
                    "url": BAD_URL,
                    "request_headers": {},
                    "status_code": 404,
                    "response_headers": {},
                    "response_body": b"",
                    "response_body_truncated": False,
                },
                # An HTML page referencing the weird URL in <script src>.
                {
                    "method": "GET",
                    "url": "https://app.acme.example/",
                    "request_headers": {},
                    "status_code": 200,
                    "response_headers": {"Content-Type": "text/html"},
                    "response_body": (
                        b"<html><head>"
                        b'<script src="https://[zz]/s.js"></script>'
                        b"</head><body></body></html>"
                    ),
                    "response_body_truncated": False,
                },
                # A good flow carrying the weird URL in Referer AND Origin.
                {
                    "method": "GET",
                    "url": "https://app.acme.example/api/refer",
                    "request_headers": {
                        "Referer": "https://[zz]/page",
                        "Origin": "https://[zz]",
                    },
                    "status_code": 200,
                    "response_headers": {},
                    "response_body": b"",
                    "response_body_truncated": False,
                },
                # A bundle mentioning the weird URL in fetch/WebSocket/postMessage.
                _js_flow(
                    "https://app.acme.example/static/app.js",
                    'fetch("https://[zz]/remote", {method: "GET"});\n'
                    'const socket = new WebSocket("wss://[zz]/live");\n'
                    'window.postMessage({type: "ping", target: "https://[zz]/sink"}, "*");\n'
                    'fetch("/api/local", {method: "GET"});\n',
                ),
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

        assert summary.status == "completed"
        m = await storage.get_map(run_id=summary.run_id, include_hidden=True, limit=100)
        paths = {row["path_template"]: row for row in m["endpoints"]}
        # The weird REQUEST itself stays out (ONE guard in _build_flows_cpu).
        assert "/q" not in paths
        # Every GOOD piece still maps: the page, its asset, the flow whose
        # Referer/Origin were the weird URL, and the good mention.
        assert {"/", "/static/app.js", "/api/refer", "/api/local"} <= set(paths)
        # The weird LITERALS inside the already-loaded bundle are not
        # manifest references — they surface only as shadow MENTION rows
        # (the slicer's pre-J3c3 behaviour), never as traffic rows.
        assert {p for p, row in paths.items() if row["kind"] == "shadow"} == {
            "/remote",
            "/sink",
            "/api/local",
        }
        assert all(paths[p]["evidence"] == "none" for p in ("/remote", "/sink"))

        await traffic_engine.dispose()
        await cartographer_engine.dispose()