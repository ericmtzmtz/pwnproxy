"""Contract tests for :func:`traffic_routes.build_traffic_routes` (D20, J3b).

Covers the mandatory scenarios of the lot plus each rule's negative case:
grouping WITH the method (404+200 same method; GET 200 + POST 404 as two
rows), OPTIONS absorption and the lone-OPTIONS ``inconclusive`` row, the
repeated block page threshold (9 vs 10 paths, page-requested and JS-mentioned
escapes), the same 403 in JSON (no fingerprint), mention+404-only staying
``shadow``, ``/v1/user/{param}`` against ``/v1/user/me`` and the normalized
numeric route, ports staying separate, a JS POST with GET-only traffic, the
name union (order, sanitizing, the 100 cap), gates/tags unions, the FIRST
mention by ``(source_asset, bundle_offset)`` feeding asset/offset/snippet,
output ordering and determinism, and the cap (ranking, protected rows, ranks
travelling WITH their rows, ``dropped``).

Synthetic hosts only: ``*.acme.example`` scope, ``cdn.globex.test`` third
party.
"""

from __future__ import annotations

import gzip

from pwnproxy.services.cartographer.schemas import EndpointEntry
from pwnproxy.services.cartographer.traffic_diff import (
    CatalogFlow,
    TrafficCatalog,
    _build_catalog_flow,
)
from pwnproxy.services.cartographer.traffic_routes import (
    MAX_NAMES_PER_ROW,
    build_traffic_routes,
)

SCOPE = "app.acme.example"
OTHER = "cdn.globex.test"
BLOCK_FP = "c" * 64


def flow(
    fid: int = 1,
    path: str = "/x",
    method: str = "GET",
    status: int | None = 200,
    *,
    authority: str = SCOPE,
    block_page: str = "",
    page_requested: bool = False,
    request_schema: dict[str, object] | None = None,
    query_keys: list[str] | None = None,
    operation_key: str = "",
) -> CatalogFlow:
    return CatalogFlow(
        flow_id=fid,
        method=method,
        host=authority.split(":")[0],
        path=path,
        status_code=status,
        operation_key=operation_key,
        request_schema=request_schema or {},  # type: ignore[arg-type]
        query_keys=query_keys or [],
        authority=authority,
        page_requested=page_requested,
        block_page=block_page,
    )


def mention(
    path: str = "/x",
    method: str = "GET",
    *,
    host: str = SCOPE,
    host_source: str = "literal",
    operation_key: str = "",
    source_asset: str = "",
    bundle_offset: int = -1,
    body_keys: list[str] | None = None,
    query_keys: list[str] | None = None,
    required_gates: list[str] | None = None,
    sink_tags: list[str] | None = None,
    risk: str = "medium",
    observed_statuses: list[int] | None = None,
    hit_count: int = 0,
    slice_snippet: str = "",
    semantic_notes: str = "",
    kind: str = "shadow",
) -> EndpointEntry:
    return EndpointEntry(
        kind=kind,  # type: ignore[arg-type]
        method=method,
        host=host,
        path_template=path,
        operation_key=operation_key,
        source_asset=source_asset,
        risk=risk,  # type: ignore[arg-type]
        body_keys=body_keys or [],
        query_keys=query_keys or [],
        required_gates=required_gates or [],
        sink_tags=sink_tags or [],
        observed_statuses=observed_statuses or [],
        hit_count=hit_count,
        slice_snippet=slice_snippet,
        semantic_notes=semantic_notes,
        host_source=host_source,
        bundle_offset=bundle_offset,
    )


def repeated_block_flow(fid: int, path: str, *, fp: str = BLOCK_FP, **kwargs: object) -> CatalogFlow:
    """One 403 HTML response carrying the shared block-page fingerprint."""
    return flow(fid=fid, path=path, status=403, block_page=fp, **kwargs)  # type: ignore[arg-type]


class TestGroupingAndMethods:
    def test_404_plus_200_same_method_is_one_confirmed_row(self):
        catalog = TrafficCatalog(
            flows=[
                flow(1, "/api/x", status=404),
                flow(2, "/api/x", status=200),
            ]
        )
        result = build_traffic_routes(catalog, [])
        assert result.rows == [
            EndpointEntry(
                kind="observed",
                method="GET",
                host=SCOPE,
                path_template="/api/x",
                operation_key="",
                source_asset="",
                risk="low",
                body_keys=[],
                query_keys=[],
                required_gates=[],
                sink_tags=[],
                observed_statuses=[200, 404],
                hit_count=2,
                slice_snippet="",
                semantic_notes="",
                host_source="",
                bundle_offset=-1,
                evidence="confirmed",
                in_js=False,
            )
        ]
        assert result.dropped == 0

    def test_get_200_and_post_404_are_two_rows(self):
        catalog = TrafficCatalog(
            flows=[flow(1, "/api/x", method="GET", status=200), flow(2, "/api/x", method="POST", status=404)]
        )
        rows = build_traffic_routes(catalog, []).rows
        assert [(row.method, row.evidence, row.kind) for row in rows] == [
            ("GET", "confirmed", "observed"),
            ("POST", "not_found", "observed"),
        ]

    def test_options_only_row_is_inconclusive(self):
        catalog = TrafficCatalog(flows=[flow(1, "/api/x", method="OPTIONS", status=200)])
        rows = build_traffic_routes(catalog, []).rows
        assert len(rows) == 1
        assert rows[0].evidence == "inconclusive"
        assert rows[0].hit_count == 1
        assert rows[0].observed_statuses == [200]

    def test_lone_options_403_is_blocked_but_inconclusive(self):
        # The kind table reads ALL statuses; the evidence stays inconclusive.
        catalog = TrafficCatalog(flows=[flow(1, "/api/x", method="OPTIONS", status=403)])
        rows = build_traffic_routes(catalog, []).rows
        assert len(rows) == 1
        assert rows[0].kind == "blocked"
        assert rows[0].risk == "high"
        assert rows[0].evidence == "inconclusive"

    def test_options_absorbed_by_sibling_method(self):
        # Same (authority, path) with a GET: the OPTIONS group produces no row
        # and its flows are counted nowhere.
        catalog = TrafficCatalog(
            flows=[
                flow(1, "/graphql", method="OPTIONS", status=200),
                flow(2, "/graphql", method="OPTIONS", status=200),
                flow(3, "/graphql", method="POST", status=200, operation_key="GetViewer"),
            ]
        )
        rows = build_traffic_routes(catalog, []).rows
        assert len(rows) == 1
        assert rows[0].method == "POST"
        assert rows[0].hit_count == 1

    def test_access_varies_raises_observed_to_medium(self):
        catalog = TrafficCatalog(flows=[flow(1, "/api/x", status=401), flow(2, "/api/x", status=200)])
        rows = build_traffic_routes(catalog, []).rows
        assert len(rows) == 1
        assert rows[0].kind == "observed"
        assert rows[0].risk == "medium"
        assert rows[0].observed_statuses == [200, 401]

    def test_empty_method_groups_and_rows_as_unknown(self):
        # An empty method is UNKNOWN EVERYWHERE: group key and row carry it,
        # so an UNKNOWN mention matches whatever exists (same method).
        catalog = TrafficCatalog(flows=[flow(1, "/api/x", method="", status=200)])
        rows = build_traffic_routes(catalog, []).rows
        assert len(rows) == 1
        assert rows[0].method == "UNKNOWN"
        joined = build_traffic_routes(catalog, [mention("/api/x", method="")])
        assert len(joined.rows) == 1
        assert joined.rows[0].in_js is True
        # A concrete POST mention does NOT join: POST only matches POST
        # traffic (no fallback), and nobody asked with POST here.
        strict = build_traffic_routes(catalog, [mention("/api/x", method="POST")])
        assert [(row.method, row.in_js) for row in strict.rows] == [("UNKNOWN", False), ("POST", True)]

    def test_get_pattern_falls_back_to_any_route_method(self):
        # D20 rule 2: GET patterns match whatever methods exist.
        catalog = TrafficCatalog(flows=[flow(1, "/api/x", method="POST", status=200)])
        result = build_traffic_routes(catalog, [mention("/api/x", method="GET")])
        assert len(result.rows) == 1
        assert result.rows[0].in_js is True
        assert result.rows[0].method == "POST"


class TestBlockPages:
    def test_nine_paths_below_threshold_confirm_each_route(self):
        # 9 distinct paths sharing the fingerprint: below MIN_BLOCK_PAGE_ROUTES
        # nothing is set aside, so each lone 403 CONFIRMS its own route.
        paths = [f"/p{i}" for i in range(9)]
        catalog = TrafficCatalog(flows=[repeated_block_flow(i + 1, p) for i, p in enumerate(paths)])
        rows = build_traffic_routes(catalog, []).rows
        assert len(rows) == 9
        assert {(row.path_template, row.evidence, row.kind) for row in rows} == {
            (p, "confirmed", "blocked") for p in paths
        }

    def test_ten_paths_cross_threshold_with_escapes(self):
        paths = [f"/p{i}" for i in range(10)]
        flows = [repeated_block_flow(i + 1, p) for i, p in enumerate(paths)]
        # /p0 was requested by a page; /p1 is mentioned by the JS. Those escape
        # the label; the rest keep generic_block.
        flows[0] = repeated_block_flow(1, paths[0], page_requested=True)  # type: ignore[arg-type]
        mention_p1 = mention(paths[1])
        catalog = TrafficCatalog(flows=flows)
        rows = build_traffic_routes(catalog, [mention_p1]).rows
        by_path = {row.path_template: row for row in rows}
        assert len(rows) == 10
        assert by_path[paths[0]].evidence == "confirmed"  # page-requested: own evidence
        assert by_path[paths[0]].kind == "blocked"
        assert by_path[paths[1]].evidence == "confirmed"  # in the JS: own evidence
        assert by_path[paths[1]].kind == "blocked"
        assert by_path[paths[1]].in_js is True
        assert by_path[paths[2]].evidence == "generic_block"
        assert by_path[paths[2]].kind == "blocked"
        assert by_path[paths[2]].risk == "high"

    def test_json_403_without_fingerprint_is_not_a_block_page(self):
        # At this level the fingerprint gate lives in traffic_diff; a flow
        # WITHOUT a fingerprint never gets responses set aside.
        catalog = TrafficCatalog(flows=[flow(1, "/api/x", status=403, block_page="")])
        rows = build_traffic_routes(catalog, []).rows
        assert len(rows) == 1
        assert rows[0].evidence == "confirmed"
        assert rows[0].kind == "blocked"

    def test_repeated_fingerprint_needs_same_authority_status_and_body(self):
        # Same 10 paths but TWO different fingerprints: neither reaches 10.
        paths = [f"/p{i}" for i in range(10)]
        flows = [repeated_block_flow(i + 1, p, fp=("a" if i < 5 else "b") * 64) for i, p in enumerate(paths)]
        rows = build_traffic_routes(TrafficCatalog(flows=flows), []).rows
        assert len(rows) == 10
        assert {row.evidence for row in rows} == {"confirmed"}

    def test_page_requested_block_group_is_confirmed_for_matching(self):
        # A group whose responses are ALL repeated block pages AND that a
        # browser page asked is `confirmed` for MATCHING (the page exemption
        # counts before the JS does): a foreign page pattern may join it —
        # foreign hosts only ever via confirmed routes.
        paths = [f"/p{i}" for i in range(10)]
        flows = [repeated_block_flow(i + 1, p, authority=OTHER) for i, p in enumerate(paths)]
        flows[3] = repeated_block_flow(4, paths[3], authority=OTHER, page_requested=True)  # type: ignore[arg-type]
        catalog = TrafficCatalog(flows=flows)
        entry = mention(paths[3], host=SCOPE, host_source="page", source_asset="main.js", bundle_offset=2)
        result = build_traffic_routes(catalog, [entry])
        # The mention JOINED the foreign group: no mention-only row.
        assert len(result.rows) == 10
        row = next(row for row in result.rows if row.path_template == paths[3])
        assert (row.evidence, row.kind, row.in_js) == ("confirmed", "blocked", True)
        assert (row.source_asset, row.bundle_offset) == ("main.js", 2)
        # The other nine keep the label.
        others = [row for row in result.rows if row.path_template != paths[3]]
        assert {row.evidence for row in others} == {"generic_block"}


class TestMentions:
    def test_mention_plus_404_only_is_shadow(self):
        catalog = TrafficCatalog(flows=[flow(1, "/api/x", status=404)])
        rows = build_traffic_routes(catalog, [mention("/api/x")]).rows
        assert len(rows) == 1
        assert rows[0].kind == "shadow"
        assert rows[0].evidence == "not_found"
        assert rows[0].in_js is True
        assert rows[0].risk == "medium"

    def test_param_mention_joins_the_normalized_numeric_route_only(self):
        # /v1/user/123 normalizes to /v1/user/{id}: the marker mention joins
        # it. /v1/user/me keeps its literal segment and stays unmatched.
        catalog = TrafficCatalog(flows=[flow(1, "/v1/user/123", status=200), flow(2, "/v1/user/me", status=200)])
        rows = build_traffic_routes(catalog, [mention("/v1/user/{param}")]).rows
        by_path = {row.path_template: row for row in rows}
        assert set(by_path) == {"/v1/user/{id}", "/v1/user/me"}
        assert by_path["/v1/user/{id}"].in_js is True
        assert by_path["/v1/user/me"].in_js is False

    def test_ports_stay_separate(self):
        catalog = TrafficCatalog(
            flows=[
                flow(1, "/api/x", authority="app.acme.example:8443", status=200),
                flow(2, "/api/x", authority="app.acme.example", status=200),
            ]
        )
        rows = build_traffic_routes(catalog, [mention("/api/x", host="app.acme.example:8443")]).rows
        by_host = {row.host: row for row in rows}
        assert set(by_host) == {"app.acme.example:8443", "app.acme.example"}
        assert by_host["app.acme.example:8443"].in_js is True
        assert by_host["app.acme.example"].in_js is False

    def test_js_post_with_get_only_traffic_stays_shadow(self):
        catalog = TrafficCatalog(flows=[flow(1, "/api/x", method="GET", status=200)])
        rows = build_traffic_routes(catalog, [mention("/api/x", method="POST")]).rows
        assert len(rows) == 2
        # Traffic first (sorted), then the unmatched mention in input order.
        assert rows[0] == EndpointEntry(
            kind="observed",
            method="GET",
            host=SCOPE,
            path_template="/api/x",
            operation_key="",
            source_asset="",
            risk="low",
            body_keys=[],
            query_keys=[],
            required_gates=[],
            sink_tags=[],
            observed_statuses=[200],
            hit_count=1,
            slice_snippet="",
            semantic_notes="",
            host_source="",
            bundle_offset=-1,
            evidence="confirmed",
            in_js=False,
        )
        assert rows[1].kind == "shadow"
        assert rows[1].method == "POST"
        assert rows[1].evidence == "none"
        assert rows[1].in_js is True

    def test_unmatched_duplicate_mentions_emit_one_row_each(self):
        catalog = TrafficCatalog(flows=[])
        entries = [mention("/api/a"), mention("/api/a")]
        rows = build_traffic_routes(catalog, entries).rows
        assert len(rows) == 2
        assert all(row.kind == "shadow" and row.evidence == "none" and row.in_js for row in rows)

    def test_first_mention_by_asset_then_offset_feeds_asset_fields(self):
        # D20 line 1142: source_asset/bundle_offset/slice_snippet come from
        # the FIRST joined mention BY (source_asset, bundle_offset) — NOT by
        # input order. The alphabetically smallest asset wins even when its
        # mention came second.
        catalog = TrafficCatalog(flows=[flow(1, "/api/x", status=200)])
        entries = [
            mention("/api/x", source_asset="b.js", bundle_offset=5, slice_snippet="snip-b"),
            mention("/api/x", source_asset="a.js", bundle_offset=9, slice_snippet="snip-a"),
        ]
        rows = build_traffic_routes(catalog, entries).rows
        assert len(rows) == 1
        assert rows[0].source_asset == "a.js"
        assert rows[0].bundle_offset == 9
        assert rows[0].slice_snippet == "snip-a"
        # Tie on the asset: the smaller bundle_offset breaks it.
        tied = TrafficCatalog(flows=[flow(1, "/api/x", status=200)])
        tied_rows = build_traffic_routes(
            tied,
            [
                mention("/api/x", source_asset="b.js", bundle_offset=7, slice_snippet="s-7"),
                mention("/api/x", source_asset="b.js", bundle_offset=3, slice_snippet="s-3"),
            ],
        ).rows
        assert tied_rows[0].bundle_offset == 3
        assert tied_rows[0].slice_snippet == "s-3"

    def test_unmatched_mention_row_keeps_the_shadow_shape(self):
        entry = mention(
            "/api/x",
            method="POST",
            host_source="asset",
            risk="high",
            observed_statuses=[403],
            hit_count=7,
            slice_snippet="s",
            semantic_notes="n",
            kind="blocked",
            body_keys=["token"],
            query_keys=["q"],
        )
        rows = build_traffic_routes(TrafficCatalog(flows=[]), [entry]).rows
        assert rows == [
            EndpointEntry(
                kind="shadow",
                method="POST",
                host=SCOPE,
                path_template="/api/x",
                operation_key="",
                source_asset="",
                risk="high",
                body_keys=["token"],
                query_keys=["q"],
                required_gates=[],
                sink_tags=[],
                observed_statuses=[403],
                hit_count=7,
                slice_snippet="s",
                semantic_notes="n",
                host_source="asset",
                bundle_offset=-1,
                evidence="none",
                in_js=True,
            )
        ]

    def test_groupless_row_normalizes_method_like_groups_do(self):
        # The groupless mention row carried the RAW entry method; groups and
        # patterns normalize it (strip + upper, UNKNOWN when empty — D20).
        # Never the raw spelling.
        rows = build_traffic_routes(
            TrafficCatalog(flows=[]),
            [mention("/blank", method=""), mention("/spaced", method=" get ")],
        ).rows
        assert [(row.kind, row.method, row.evidence, row.in_js) for row in rows] == [
            ("shadow", "UNKNOWN", "none", True),
            ("shadow", "GET", "none", True),
        ]


class TestRowFields:
    def test_names_union_ordered_sanitized_and_capped(self):
        catalog = TrafficCatalog(
            flows=[
                flow(
                    1,
                    "/api/x",
                    request_schema={"zeta": "string", "alpha.beta": "string"},
                    query_keys=["page"],
                )
            ]
        )
        entry = mention("/api/x", body_keys=["mid", "alpha.beta"], query_keys=["q"])
        rows = build_traffic_routes(catalog, [entry]).rows
        assert rows[0].body_keys == ["mid", "zeta", "alpha.beta"]
        assert rows[0].query_keys == ["page", "q"]

    def test_names_drop_unsafe_keys(self):
        catalog = TrafficCatalog(flows=[flow(1, "/api/x")])
        entry = mention("/api/x", body_keys=["12345", "has space", "ok"])
        rows = build_traffic_routes(catalog, [entry]).rows
        assert rows[0].body_keys == ["ok"]

    def test_names_cap_at_max_per_row(self):
        catalog = TrafficCatalog(flows=[flow(1, "/api/x")])
        many = [f"k{i:03d}" for i in range(150)]
        entry = mention("/api/x", body_keys=many)
        rows = build_traffic_routes(catalog, [entry]).rows
        assert rows[0].body_keys == sorted(many)[:MAX_NAMES_PER_ROW]
        assert len(rows[0].body_keys) == MAX_NAMES_PER_ROW

    def test_gates_and_tags_are_sorted_unions(self):
        catalog = TrafficCatalog(flows=[flow(1, "/api/x", status=200)])
        entries = [
            mention("/api/x", required_gates=["session", "auth"], sink_tags=["xss"]),
            mention("/api/x", required_gates=["api"], sink_tags=["dom", "xss"]),
        ]
        rows = build_traffic_routes(catalog, entries).rows
        assert len(rows) == 1
        assert rows[0].required_gates == ["api", "auth", "session"]
        assert rows[0].sink_tags == ["dom", "xss"]


class TestOrderCapDeterminism:
    def _cap_catalog(self) -> TrafficCatalog:
        return TrafficCatalog(
            flows=[
                flow(1, "/g1", status=200),  # confirmed, trimmable
                flow(2, "/g2", status=404),  # not_found, trimmable, more hits
                flow(3, "/g2b", status=404),
                flow(4, "/g2c", status=404),
                flow(5, "/g2d", status=404),
                flow(6, "/g3", status=200, page_requested=True),  # confirmed + page
                flow(7, "/g4", status=404),  # in the JS: protected
            ]
        )

    def test_cap_ranks_and_protects(self):
        catalog = self._cap_catalog()
        result = build_traffic_routes(catalog, [mention("/g4")], max_rows=2)
        kept_paths = {row.path_template for row in result.rows}
        # Protected /g4 survives; among trimmable the ranking is
        # confirmed+page (/g3) > confirmed (/g1) > not_found (/g2*).
        assert kept_paths == {"/g1", "/g3", "/g4"}
        assert result.dropped == 4

    def test_max_rows_zero_keeps_only_protected_and_mentions(self):
        catalog = self._cap_catalog()
        result = build_traffic_routes(catalog, [mention("/g4"), mention("/lonely")], max_rows=0)
        kept = {(row.path_template, row.in_js) for row in result.rows if row.host_source == ""}
        assert kept == {("/g4", True)}
        # Mention-only rows are NOT traffic rows: the cap never touches them.
        assert ("/lonely", True) in {(row.path_template, row.in_js) for row in result.rows}
        assert result.dropped == 6

    def test_cap_rank_travels_with_its_row_when_rows_are_sorted(self):
        # Regression: trim ranks used to be stored in GROUP order and applied
        # AFTER sorting rows by (host, path, ...), which crossed indices —
        # the cap trimmed rows whose rank described ANOTHER row. Here /z
        # (three confirmed hits) outranks /a (one 404) but sorts LAST.
        catalog = TrafficCatalog(
            flows=[
                flow(1, "/z", status=200),
                flow(2, "/z", status=200),
                flow(3, "/z", status=200),
                flow(4, "/a", status=404),
            ]
        )
        result = build_traffic_routes(catalog, [], max_rows=1)
        assert [(row.path_template, row.evidence, row.hit_count) for row in result.rows] == [("/z", "confirmed", 3)]
        assert result.dropped == 1

    def test_order_and_determinism(self):
        catalog = TrafficCatalog(
            flows=[
                flow(1, "/z", authority="b.acme.example", status=200),
                flow(2, "/y", authority="a.acme.example", status=200),
                flow(3, "/y", authority="a.acme.example", method="POST", status=200),
            ]
        )
        entries = [mention("/m1", host="b.acme.example"), mention("/m2", host="a.acme.example")]
        first = build_traffic_routes(catalog, entries)
        second = build_traffic_routes(catalog, entries)
        assert first.rows == second.rows
        assert first.dropped == second.dropped == 0
        # Traffic rows sorted by (host, path, op, method); mentions after.
        assert [(row.host, row.path_template) for row in first.rows] == [
            ("a.acme.example", "/y"),
            ("a.acme.example", "/y"),
            ("b.acme.example", "/z"),
            ("b.acme.example", "/m1"),
            ("a.acme.example", "/m2"),
        ]


class TestGzipBodyGate:
    def test_compressed_html_still_fingerprints(self):
        # The fingerprint itself is computed in traffic_diff; here we only pin
        # that a compressed body yields the SAME fingerprint as the plain one
        # end to end through the catalog builder.
        html = b"<html><body>denied</body></html>"
        headers = {"Content-Type": "text/html"}
        plain = _build_catalog_flow(1, "get", f"https://{SCOPE}/api/x", {}, None, 403, headers, html)
        packed = _build_catalog_flow(2, "get", f"https://{SCOPE}/api/x", {}, None, 403, headers, gzip.compress(html))
        assert plain.block_page == packed.block_page
        assert len(plain.block_page) == 64
