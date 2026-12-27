"""Contract tests for :mod:`pwnproxy.services.cartographer.host_resolver` (task D1).

Synthetic fixtures only (``*.acme.example`` scope, ``status.acme.example``
excluded, third parties ``cdn.globex.test`` / ``other.saashost.test`` /
``qa.othercorp.test``, related ``acme.saashost.test``, port
``api.acme.example:8443``, malformed ``api$(x).acme.example``).
"""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import sessionmaker

from pwnproxy.services.cartographer.classification import (
    build_classification_context,
    classify_endpoint,
)
from pwnproxy.services.cartographer.host_resolver import (
    resolve_asset_hosts,
    resolve_hosts,
    resolve_page_hosts,
)
from pwnproxy.services.cartographer.schemas import ChunkManifestEntry, EndpointEntry
from pwnproxy.services.cartographer.traffic_diff import (
    CatalogFlow,
    TrafficCatalog,
    load_traffic_catalog_from_engine,
)
from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.shared.db import Base, FlowRecord


def _scope(
    in_scope: tuple[str, ...] = ("*.acme.example",),
    out_of_scope: tuple[str, ...] = ("status.acme.example",),
    enabled: bool = True,
) -> ScopeConfig:
    return ScopeConfig(
        {
            "enabled": enabled,
            "in_scope": list(in_scope),
            "out_of_scope": list(out_of_scope),
        }
    )


def _flow(
    flow_id: int,
    host: str,
    path: str,
    *,
    origin: str = "",
    referer: str = "",
    method: str = "GET",
) -> CatalogFlow:
    return CatalogFlow(
        flow_id=flow_id,
        method=method,
        host=host,
        path=path,
        status_code=200,
        operation_key="",
        origin_host=origin,
        referer_host=referer,
    )


def _endpoint(
    source_asset: str,
    path: str = "/api/items",
    *,
    host: str = "",
    host_source: str = "",
    method: str = "GET",
    operation_key: str = "",
) -> EndpointEntry:
    return EndpointEntry(
        kind="shadow",
        method=method,
        host=host,
        path_template=path,
        operation_key=operation_key,
        source_asset=source_asset,
        host_source=host_source,
    )


def _context(flows: list[CatalogFlow] | tuple[CatalogFlow, ...] = ()):
    return build_classification_context(_scope(), TrafficCatalog(flows=list(flows)), [])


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


class TestPageResolution:
    def test_cdn_asset_resolves_to_origin_page_host(self):
        catalog = TrafficCatalog(
            flows=[_flow(7, "cdn.globex.test", "/app.js", origin="app.acme.example")]
        )
        endpoint = _endpoint("https://cdn.globex.test/app.js")
        result = resolve_hosts([endpoint], traffic_catalog=catalog, scope_config=_scope())
        assert result == [replace(endpoint, host="app.acme.example", host_source="page")]
        assert endpoint.host == "" and endpoint.host_source == ""  # pure: input untouched

    def test_in_scope_page_beats_newer_third_party_page(self):
        catalog = TrafficCatalog(
            flows=[
                _flow(1, "cdn.globex.test", "/app.js", origin="app.acme.example"),
                _flow(2, "cdn.globex.test", "/app.js", origin="other.saashost.test"),
            ]
        )
        endpoint = _endpoint("https://cdn.globex.test/app.js")
        result = resolve_hosts([endpoint], traffic_catalog=catalog, scope_config=_scope())
        assert result == [replace(endpoint, host="app.acme.example", host_source="page")]

    def test_newest_valid_evidence_wins_when_no_page_is_in_scope(self):
        catalog = TrafficCatalog(
            flows=[
                _flow(1, "cdn.globex.test", "/app.js", origin="qa.othercorp.test"),
                _flow(2, "cdn.globex.test", "/app.js", origin="other.saashost.test"),
                _flow(3, "cdn.globex.test", "/app.js", origin="cdn.globex.test"),
            ]
        )
        endpoint = _endpoint("https://cdn.globex.test/app.js")
        result = resolve_hosts([endpoint], traffic_catalog=catalog, scope_config=_scope())
        assert result == [replace(endpoint, host="other.saashost.test", host_source="page")]

    def test_origin_beats_referer_and_referer_is_fallback(self):
        catalog = TrafficCatalog(
            flows=[
                _flow(
                    1,
                    "cdn.globex.test",
                    "/app.js",
                    origin="app.acme.example",
                    referer="other.saashost.test",
                ),
                _flow(
                    2,
                    "cdn.globex.test",
                    "/vendor.js",
                    referer="app.acme.example",
                ),
            ]
        )
        app_endpoint = _endpoint("https://cdn.globex.test/app.js")
        vendor_endpoint = _endpoint("https://cdn.globex.test/vendor.js")
        result = resolve_hosts(
            [app_endpoint, vendor_endpoint], traffic_catalog=catalog, scope_config=_scope()
        )
        assert result == [
            replace(app_endpoint, host="app.acme.example", host_source="page"),
            replace(vendor_endpoint, host="app.acme.example", host_source="page"),
        ]

    def test_origin_equal_to_asset_host_is_ignored_unless_in_scope_or_related(self):
        catalog = TrafficCatalog(
            flows=[
                # CDN chunk loaded by its own host: rejected, chain goes to parent.
                _flow(1, "cdn.globex.test", "/chunk.js", origin="cdn.globex.test"),
                _flow(2, "cdn.globex.test", "/app.js", origin="app.acme.example"),
                # In-scope asset loaded from its own page: the Origin counts.
                _flow(3, "app.acme.example", "/static/app.js", origin="app.acme.example"),
                # Alone, the self-Origin CDN flow leaves the host unknown.
                _flow(4, "cdn.globex.test", "/solo.js", origin="cdn.globex.test"),
            ]
        )
        manifest = [
            ChunkManifestEntry(
                chunk_url="https://cdn.globex.test/chunk.js",
                from_asset="https://cdn.globex.test/app.js",
            )
        ]
        chunk = _endpoint("https://cdn.globex.test/chunk.js")
        scoped_asset = _endpoint("https://app.acme.example/static/app.js")
        solo = _endpoint("https://cdn.globex.test/solo.js")
        result = resolve_hosts(
            [chunk, scoped_asset, solo],
            traffic_catalog=catalog,
            chunk_manifest=manifest,
            scope_config=_scope(),
        )
        assert result == [
            replace(chunk, host="app.acme.example", host_source="page"),
            replace(scoped_asset, host="app.acme.example", host_source="page"),
            solo,
        ]

    def test_origin_port_is_kept_and_default_port_dropped(self):
        catalog = TrafficCatalog(
            flows=[
                _flow(1, "cdn.globex.test", "/a.js", origin="https://app.acme.example:8443"),
                _flow(2, "cdn.globex.test", "/b.js", origin="https://app.acme.example:443"),
                _flow(3, "cdn.globex.test", "/c.js", origin="api.acme.example:8443"),
            ]
        )
        a = _endpoint("https://cdn.globex.test/a.js")
        b = _endpoint("https://cdn.globex.test/b.js")
        c = _endpoint("https://cdn.globex.test/c.js")
        result = resolve_hosts([a, b, c], traffic_catalog=catalog, scope_config=_scope())
        assert result == [
            replace(a, host="app.acme.example:8443", host_source="page"),
            replace(b, host="app.acme.example", host_source="page"),
            replace(c, host="api.acme.example:8443", host_source="page"),
        ]

    def test_non_web_and_malformed_origin_evidence_is_ignored(self):
        catalog = TrafficCatalog(
            flows=[
                _flow(
                    1,
                    "cdn.globex.test",
                    "/ext.js",
                    origin="chrome-extension://abcdefghijklmnopqrstuvwxyzabcdef",
                ),
                _flow(2, "cdn.globex.test", "/null.js", origin="null"),
                _flow(3, "cdn.globex.test", "/bad.js", origin="api$(x).acme.example"),
            ]
        )
        endpoints = [
            _endpoint("https://cdn.globex.test/ext.js"),
            _endpoint("https://cdn.globex.test/null.js"),
            _endpoint("https://cdn.globex.test/bad.js"),
        ]
        result = resolve_hosts(endpoints, traffic_catalog=catalog, scope_config=_scope())
        assert result == endpoints

    def test_non_get_flow_is_not_page_evidence(self):
        catalog = TrafficCatalog(
            flows=[_flow(1, "cdn.globex.test", "/app.js", origin="app.acme.example", method="POST")]
        )
        endpoint = _endpoint("https://cdn.globex.test/app.js")
        result = resolve_hosts([endpoint], traffic_catalog=catalog, scope_config=_scope())
        assert result == [endpoint]

    def test_lazy_chunk_without_direct_flow_inherits_ancestor(self):
        catalog = TrafficCatalog(
            flows=[_flow(1, "cdn.globex.test", "/app.js", origin="app.acme.example")]
        )
        manifest = [
            ChunkManifestEntry(
                chunk_url="https://cdn.globex.test/chunk.js",
                from_asset="https://cdn.globex.test/app.js",
            )
        ]
        endpoint = _endpoint("https://cdn.globex.test/chunk.js")
        result = resolve_hosts(
            [endpoint],
            traffic_catalog=catalog,
            chunk_manifest=manifest,
            scope_config=_scope(),
        )
        assert result == [replace(endpoint, host="app.acme.example", host_source="page")]

    def test_from_asset_cycle_does_not_loop(self):
        manifest = [
            ChunkManifestEntry(
                chunk_url="https://cdn.globex.test/a.js",
                from_asset="https://cdn.globex.test/b.js",
            ),
            ChunkManifestEntry(
                chunk_url="https://cdn.globex.test/b.js",
                from_asset="https://cdn.globex.test/a.js",
            ),
        ]
        endpoint = _endpoint("https://cdn.globex.test/a.js")
        result = resolve_hosts(
            [endpoint], traffic_catalog=TrafficCatalog(), chunk_manifest=manifest, scope_config=_scope()
        )
        assert result == [endpoint]

    def test_cycle_still_finds_ancestor_evidence(self):
        manifest = [
            ChunkManifestEntry(
                chunk_url="https://cdn.globex.test/a.js",
                from_asset="https://cdn.globex.test/b.js",
            ),
            ChunkManifestEntry(
                chunk_url="https://cdn.globex.test/b.js",
                from_asset="https://cdn.globex.test/c.js",
            ),
            ChunkManifestEntry(
                chunk_url="https://cdn.globex.test/c.js",
                from_asset="https://cdn.globex.test/b.js",
            ),
        ]
        catalog = TrafficCatalog(
            flows=[_flow(1, "cdn.globex.test", "/c.js", origin="app.acme.example")]
        )
        endpoint = _endpoint("https://cdn.globex.test/a.js")
        result = resolve_hosts(
            [endpoint], traffic_catalog=catalog, chunk_manifest=manifest, scope_config=_scope()
        )
        assert result == [replace(endpoint, host="app.acme.example", host_source="page")]


class TestAssetResolution:
    def test_in_scope_asset_host_published_without_traffic(self):
        endpoint = _endpoint("https://app.acme.example/static/x.js")
        context = _context()
        result = resolve_hosts([endpoint], traffic_catalog=TrafficCatalog(), scope_config=_scope())
        assert result == [replace(endpoint, host="app.acme.example", host_source="asset")]
        assert classify_endpoint("app.acme.example", "/api/items", "", context) == "in_scope"

    def test_third_party_cdn_asset_leaves_host_empty(self):
        endpoint = _endpoint("https://cdn.globex.test/y.js")
        context = _context()
        result = resolve_hosts([endpoint], traffic_catalog=TrafficCatalog(), scope_config=_scope())
        assert result == [endpoint]
        assert classify_endpoint(result[0].host, "/api/items", "", context) == "unknown"

    def test_out_of_scope_asset_host_published_and_hidden(self):
        endpoint = _endpoint("https://status.acme.example/z.js")
        context = _context()
        result = resolve_hosts([endpoint], traffic_catalog=TrafficCatalog(), scope_config=_scope())
        assert result == [replace(endpoint, host="status.acme.example", host_source="asset")]
        assert (
            classify_endpoint(result[0].host, result[0].path_template, "", context)
            == "out_of_scope"
        )

    def test_related_asset_host_published(self):
        endpoint = _endpoint("https://acme.saashost.test/y.js")
        context = _context()
        result = resolve_hosts([endpoint], traffic_catalog=TrafficCatalog(), scope_config=_scope())
        assert result == [replace(endpoint, host="acme.saashost.test", host_source="asset")]
        assert (
            classify_endpoint(result[0].host, result[0].path_template, "", context) == "related"
        )

    def test_asset_port_is_preserved(self):
        endpoint = _endpoint("https://api.acme.example:8443/x.js")
        result = resolve_hosts([endpoint], traffic_catalog=TrafficCatalog(), scope_config=_scope())
        assert result == [replace(endpoint, host="api.acme.example:8443", host_source="asset")]

    def test_no_scope_defined_leaves_asset_host_empty(self):
        endpoint = _endpoint("https://app.acme.example/static/x.js")
        result = resolve_hosts(
            [endpoint], traffic_catalog=TrafficCatalog(), scope_config=_scope(enabled=False)
        )
        assert result == [endpoint]

    def test_relative_and_non_web_source_assets_are_not_resolved(self):
        endpoints = [
            _endpoint("src/js/app.js"),
            _endpoint("chrome-extension://abcdefghijklmnopqrstuvwxyzabcdef/src/app.js"),
        ]
        result = resolve_hosts(endpoints, traffic_catalog=TrafficCatalog(), scope_config=_scope())
        assert result == endpoints

    def test_literal_and_config_hosts_win_and_are_normalized(self):
        catalog = TrafficCatalog(
            flows=[_flow(1, "cdn.globex.test", "/app.js", origin="app.acme.example")]
        )
        literal = _endpoint(
            "https://cdn.globex.test/app.js",
            host="LIT.ACME.EXAMPLE",
            host_source="literal",
        )
        config = _endpoint(
            "https://cdn.globex.test/app.js",
            host="cfg.acme.example",
            host_source="config",
        )
        credential = _endpoint(
            "https://cdn.globex.test/app.js",
            host="user@app.acme.example",
            host_source="literal",
        )
        result = resolve_hosts(
            [literal, config, credential], traffic_catalog=catalog, scope_config=_scope()
        )
        assert result == [
            replace(literal, host="lit.acme.example"),
            config,
            replace(credential, host="app.acme.example"),
        ]


class TestStagedAndFullChain:
    def test_staged_page_then_asset_resolution(self):
        catalog = TrafficCatalog(
            flows=[_flow(1, "cdn.globex.test", "/app.js", origin="app.acme.example")]
        )
        endpoints = [
            _endpoint("https://cdn.globex.test/app.js"),
            _endpoint("https://app.acme.example/static/x.js"),
        ]
        page_resolved = resolve_page_hosts(
            endpoints, traffic_catalog=catalog, scope_config=_scope()
        )
        assert [(entry.host, entry.host_source) for entry in page_resolved] == [
            ("app.acme.example", "page"),
            ("", ""),
        ]
        final_context = build_classification_context(_scope(), catalog, page_resolved)
        final = resolve_asset_hosts(page_resolved, context=final_context)
        assert [(entry.host, entry.host_source) for entry in final] == [
            ("app.acme.example", "page"),
            ("app.acme.example", "asset"),
        ]

    def test_full_chain_assigns_expected_hosts_and_categories(self):
        catalog = TrafficCatalog(
            flows=[_flow(1, "cdn.globex.test", "/app.js", origin="app.acme.example")]
        )
        endpoints = [
            _endpoint("https://cdn.globex.test/app.js"),
            _endpoint("https://app.acme.example/static/x.js"),
            _endpoint("https://cdn.globex.test/y.js"),
            _endpoint("https://status.acme.example/z.js"),
        ]
        resolved = resolve_hosts(endpoints, traffic_catalog=catalog, scope_config=_scope())
        context = build_classification_context(_scope(), catalog, resolved)
        assert [
            (
                entry.host,
                entry.host_source,
                classify_endpoint(entry.host, entry.path_template, entry.operation_key, context),
            )
            for entry in resolved
        ] == [
            ("app.acme.example", "page", "in_scope"),
            ("app.acme.example", "asset", "in_scope"),
            ("", "", "unknown"),
            ("status.acme.example", "asset", "out_of_scope"),
        ]

    @pytest.mark.asyncio
    async def test_cookie_and_authorization_never_reach_output(self, tmp_path):
        engine = _make_engine(tmp_path)
        await _init_db(engine)
        await _seed(
            engine,
            [
                {
                    "method": "GET",
                    "url": "https://cdn.globex.test/app.js",
                    "request_headers": {
                        "Cookie": "session=supersecretcookie",
                        "Authorization": "Bearer sk-live-supersecret",
                        "Referer": "https://app.acme.example/loader?token=supersecrettoken",
                    },
                    "status_code": 200,
                }
            ],
        )
        catalog = await load_traffic_catalog_from_engine(engine)
        await engine.dispose()

        endpoint = _endpoint("https://cdn.globex.test/app.js")
        resolved = resolve_hosts([endpoint], traffic_catalog=catalog, scope_config=_scope())
        assert resolved == [replace(endpoint, host="app.acme.example", host_source="page")]
        blob = json.dumps([entry.to_dict() for entry in resolved])
        assert [
            forbidden
            for forbidden in (
                "supersecretcookie",
                "sk-live-supersecret",
                "supersecrettoken",
                "Cookie",
                "Authorization",
            )
            if forbidden in blob
        ] == []
