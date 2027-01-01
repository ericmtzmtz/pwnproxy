"""Slicer contract tests for :mod:`pwnproxy.services.cartographer.js_slicer`.

Each test pins one contract rule of the deterministic slicing pipeline:
template-literal normalization with host-map resolution, GraphQL operation
segmentation, RPC suffixes, deterministic sink tags, WebSocket in-band
actions, the noise filter (SVG/CSS/i18n/MIME/dates/MessageChannel), SHA-1
dedup, the merge gap and the score-ranked cap.

Expectations come from the spec (design D3), never from observed output.
"""

from __future__ import annotations

import time

from pwnproxy.services.cartographer.js_lexer import index_bundle
from pwnproxy.services.cartographer.js_slicer import slice_js_bundle
from pwnproxy.services.cartographer.schemas import SLICER_VERSION, EndpointEntry

# Periodic, region-free padding: keeps sections outside each other's windows
# without introducing strings/comments that the window snapper would chase.
PAD = "(function(){});"


def _pad(units: int) -> str:
    return PAD * units


class TestTemplateAndHostResolution:
    def test_template_literal_normalizes_and_resolves_host_map(self):
        source = (
            'var base = "https://api.example.com";\n'
            'var a = fetch(`${base}/org/${orgId}/members`, {method: "POST"});'
        )
        result = slice_js_bundle(source, "app.js")
        paths = [e.path_template for e in result.endpoints]
        assert "/org/{param}/members" in paths
        entry = next(e for e in result.endpoints if e.path_template == "/org/{param}/members")
        assert entry.host == "api.example.com"
        assert entry.method == "POST"
        assert entry.kind == "shadow"
        assert entry.source_asset == "app.js"

    def test_relative_path_falls_back_to_default_host(self):
        source = 'var a = fetch("/org/12345/members?tab=users&role=admin", {method: "GET"});'
        result = slice_js_bundle(source, "app.js", "https://app.example.com/assets/app.js")
        entry = next(e for e in result.endpoints if e.path_template == "/org/{param}/members")
        assert entry.host == "app.example.com"
        assert entry.method == "GET"
        assert entry.query_keys == ["tab", "role"]

    def test_quoted_absolute_url_keeps_its_own_host(self):
        source = 'var a = fetch("https://cdn.example.net/v1/assets/list", {method: "GET"});'
        result = slice_js_bundle(source, "app.js", "https://other.example.com/x.js")
        entry = next(e for e in result.endpoints if e.path_template == "/v1/assets/list")
        assert entry.host == "cdn.example.net"

    def test_dynamic_segments_collapse_to_param(self):
        source = (
            'var a = fetch("/org/:orgId/members/:memberId", {method: "GET"});\n'
            'var b = fetch("/org/[orgId]/members", {method: "GET"});'
        )
        result = slice_js_bundle(source, "app.js")
        templates = {e.path_template for e in result.endpoints}
        assert "/org/{param}/members/{param}" in templates
        assert "/org/{param}/members" in templates


class TestOperationKeys:
    def test_graphql_operation_names_do_not_collapse(self):
        block_a = (
            'fetch("/graphql", {method: "POST", body: JSON.stringify('
            '{operationName: "UpdateRole", variables: {role: "admin"}})});'
        )
        block_b = (
            'fetch("/graphql", {method: "POST", body: JSON.stringify('
            '{operationName: "GetViewer", variables: {id: 1}})});'
        )
        # Blocks far apart so each window carries only its own operationName.
        source = block_a + _pad(60) + block_b + _pad(60)
        result = slice_js_bundle(source, "app.js")
        graphql = [e for e in result.endpoints if e.path_template == "/graphql"]
        keys = {e.operation_key for e in graphql}
        assert keys == {"UpdateRole", "GetViewer"}
        assert len(graphql) == 2

    def test_inline_graphql_mutation_name(self):
        source = (
            'var q = `mutation CreateToken { createToken(name: "x") }`;\n'
            'fetch("/graphql", {method: "POST", body: q});'
        )
        result = slice_js_bundle(source, "app.js")
        graphql = [e for e in result.endpoints if e.path_template == "/graphql"]
        assert graphql and graphql[0].operation_key == "CreateToken"

    def test_rpc_suffix_becomes_operation_key(self):
        source = 'fetch("/v3/sessions.signInWithAuthCode", {method: "POST"});'
        result = slice_js_bundle(source, "app.js")
        entry = next(e for e in result.endpoints if "signInWithAuthCode" in e.path_template)
        assert entry.operation_key == "sessions.signInWithAuthCode"

    def test_file_extension_is_not_an_rpc_operation(self):
        source = 'fetch("/v1/users.json", {method: "GET"});'
        result = slice_js_bundle(source, "app.js")
        entry = next(e for e in result.endpoints if e.path_template == "/v1/users.json")
        assert entry.operation_key == ""

    def test_file_suffix_list_is_the_single_shared_schemas_definition(self):
        from pwnproxy.services.cartographer import js_slicer
        from pwnproxy.services.cartographer.schemas import NON_RPC_SUFFIXES

        # No private duplicate list: the slicer reads schemas.NON_RPC_SUFFIXES.
        assert not hasattr(js_slicer, "_FILE_EXTENSIONS")
        assert {"cjs", "tsx", "ts", "scss", "txt", "json"} <= NON_RPC_SUFFIXES

        source = (
            'fetch("/v1/users.cjs", {method: "GET"});\n'
            + _pad(60)
            + 'fetch("/src/app/app.tsx", {method: "GET"});\n'
            + _pad(60)
            + 'fetch("/api/notes.txt", {method: "GET"});\n'
            + _pad(60)
            + 'fetch("/docs/agent.md", {method: "GET"});\n'
            + _pad(60)
            + 'fetch("/download/setup.exe", {method: "GET"});\n'
            + _pad(60)
            + 'fetch("/download/bundle.zip", {method: "GET"});\n'
            + _pad(60)
            + 'fetch("/docs/guide.pdf", {method: "GET"});\n'
            + _pad(60)
            + 'fetch("/v3/sessions.signIn", {method: "POST"});'
        )
        result = slice_js_bundle(source, "app.js")

        assert {e.path_template: e.operation_key for e in result.endpoints} == {
            "/v1/users.cjs": "",
            "/src/app/app.tsx": "",
            "/api/notes.txt": "",
            # Documents / installers / archives: no RPC key either.
            "/docs/agent.md": "",
            "/download/setup.exe": "",
            "/download/bundle.zip": "",
            "/docs/guide.pdf": "",
            "/v3/sessions.signIn": "sessions.signIn",
        }

    def test_graphql_operation_name_requires_a_real_graphql_continuation(self):
        """Prose like ``query string has ...`` is NOT a GraphQL operation name.

        After the name only ``(``, ``{`` or a directive ``@`` may follow;
        ``operationName: "X"`` keeps working.
        """
        prose = 'fetch("/graphql", {method: "POST", body: "query string has no name"});'
        paren = 'fetch("/graphql", {method: "POST", body: "query Viewer($id: ID!) { viewer }"});'
        brace = 'fetch("/graphql", {method: "POST", body: "mutation Save { save { id } }"});'
        directive = 'fetch("/graphql", {method: "POST", body: "query Node @dir { node { id } }"});'
        named = (
            'fetch("/graphql", {method: "POST", body: JSON.stringify('
            '{operationName: "Named", query: "x"})});'
        )
        subscription = 'fetch("/graphql", {method: "POST", body: "subscription Live { live }"});'
        source = _pad(60).join([prose, paren, brace, directive, named, subscription])

        result = slice_js_bundle(source, "app.js")

        graphql = [e for e in result.endpoints if e.path_template == "/graphql"]
        assert sorted(e.operation_key for e in graphql) == [
            "",
            "Live",
            "Named",
            "Node",
            "Save",
            "Viewer",
        ]


class TestSinkTagsAndGates:
    def test_ssrf_webhook_candidate_tag(self):
        source = (
            'fetch("/webhooks/register", {method: "POST", body: JSON.stringify('
            "{webhookUrl: url, headers: hdrs}})});"
        )
        result = slice_js_bundle(source, "app.js")
        entry = next(e for e in result.endpoints if e.path_template == "/webhooks/register")
        assert "ssrf_webhook_candidate" in entry.sink_tags

    def test_token_mint_tag(self):
        source = (
            'fetch("/api/v1/tokens", {method: "POST", body: JSON.stringify(generateToken())});'
        )
        result = slice_js_bundle(source, "app.js")
        entry = next(e for e in result.endpoints if e.path_template == "/api/v1/tokens")
        assert "token_mint" in entry.sink_tags

    def test_admin_mutation_tag_from_scope(self):
        # Per-call context: the scope gate is read from the route's own call.
        source = (
            'fetch("/org/members", {method: "POST", '
            'headers: {"x-scope": hasScope("organization:audit:write") ? 1 : 0}});'
        )
        result = slice_js_bundle(source, "app.js")
        entry = next(e for e in result.endpoints if e.path_template == "/org/members")
        assert (entry.required_gates, entry.sink_tags) == (
            ["organization:audit:write"],
            ["admin_mutation"],
        )

    def test_gate_in_a_neighbouring_statement_is_not_attributed(self):
        # A guard next to the route (the old group window attributed it to
        # every route of the window) is not this route's gate.
        source = (
            'fetch("/org/members", {method: "POST"});\n'
            'if (!hasScope("organization:audit:write")) { deny(); }\n'
            "var ok = isAdmin && hasPermission;"
        )
        result = slice_js_bundle(source, "app.js")
        entry = next(e for e in result.endpoints if e.path_template == "/org/members")
        assert (entry.required_gates, entry.sink_tags) == ([], [])

    def test_admin_path_and_file_export_tags(self):
        source = (
            'fetch("/admin/users/revoke", {method: "POST"});\n'
            'fetch("/api/v1/reports/export", {method: "GET"});'
        )
        result = slice_js_bundle(source, "app.js")
        by_path = {e.path_template: e for e in result.endpoints}
        assert "admin_mutation" in by_path["/admin/users/revoke"].sink_tags
        assert "file_export" in by_path["/api/v1/reports/export"].sink_tags

    def test_is_admin_guard_is_extracted(self):
        # Per-call context: guard identifiers inside the call's own arguments.
        source = 'fetch("/panel", {method: "GET", guard: isAdmin && hasPermission});'
        result = slice_js_bundle(source, "app.js")
        entry = next(e for e in result.endpoints if e.path_template == "/panel")
        assert entry.required_gates == ["isAdmin", "hasPermission"]


class TestWebSockets:
    def test_websocket_url_and_inband_actions(self):
        source = (
            'const socket = new WebSocket("wss://gateway.example.com/live");\n'
            'socket.send(JSON.stringify({action: "subscribe", channel: "updates"}));\n'
            'socket.send(JSON.stringify({op: "ping", ts: Date.now()}));\n'
            "socket.onmessage = function (ev) { const m = JSON.parse(ev.data); "
            'switch (m.action) { case "join": break; case "leave": break; } };'
        )
        result = slice_js_bundle(source, "app.js")
        assert len(result.websockets) == 1
        ws = result.websockets[0]
        assert ws.scheme == "wss"
        assert ws.url_template == "wss://gateway.example.com/live"
        assert {"subscribe", "ping", "join", "leave"} <= set(ws.inband_actions)
        assert ws.source_asset == "app.js"

    def test_ws_template_interpolation_becomes_param(self):
        source = "var url = `ws://relay.internal.example/socket/${zoneId}`;\nconnect(url);"
        result = slice_js_bundle(source, "app.js")
        assert len(result.websockets) == 1
        assert result.websockets[0].url_template == "ws://relay.internal.example/socket/{param}"
        assert result.websockets[0].scheme == "ws"

    def test_token_query_marks_auth_mode(self):
        source = 'var s = new WebSocket("wss://gw.example.com/live?token=" + accessToken);'
        result = slice_js_bundle(source, "app.js")
        assert len(result.websockets) == 1
        assert result.websockets[0].auth_mode == "token"

    def test_plain_http_url_is_not_a_websocket(self):
        source = 'fetch("https://api.example.com/v1/data");'
        result = slice_js_bundle(source, "app.js")
        assert result.websockets == []


class TestNoiseFilter:
    def test_noise_sections_produce_no_endpoints_or_noisy_slices(self):
        real_line = 'fetch("/api/v1/realEndpoint", {method: "POST"});'
        css_block = (
            'var s = {color: "red", background: "url(/css/bg.png)", margin: 0, '
            'padding: 0, display: "flex", font: "12px"};'
        )
        prose = (
            "/docs/intro is the place where you can read more about your account settings "
            "and billing options for your organization today and also the documentation "
            "portal explains the member invitation flow in great detail for everyone "
        ) * 6
        i18n_block = f'var t = "{prose}";'
        polyfill_block = (
            "var ch = new MessageChannel();\n"
            "ch.port1.onmessage = function (e) { use(e.data); };\n"
            'ch.port2.postMessage("go");'
        )
        mime_block = 'var m = "/application/json";\nvar dt = "/2026/12";'
        svg_block = 'if (canView) go();\nvar d1 = "M10 20L30 40Z M15 25L35 45Z M20 30L40 50Z";'
        source = (
            real_line
            + _pad(60)
            + css_block
            + _pad(60)
            + i18n_block
            + _pad(60)
            + polyfill_block
            + _pad(60)
            + mime_block
            + _pad(60)
            + svg_block  # last: its window cannot be diluted by trailing padding
        )
        result = slice_js_bundle(source, "app.js")

        # The real endpoint survives.
        paths = [e.path_template for e in result.endpoints]
        assert "/api/v1/realEndpoint" in paths
        # Noise candidates never become endpoints.
        assert not any("bg.png" in p for p in paths)
        assert not any("docs/intro" in p for p in paths)
        assert not any(p.startswith("/application") for p in paths)
        assert not any(p.startswith("/2026") for p in paths)
        # Noisy windows never become slices.
        for record in result.slices:
            assert "MessageChannel" not in record.text
            assert "bg.png" not in record.text
            assert "M10 20L" not in record.text
            assert "billing options" not in record.text

    def test_mime_and_date_literals_are_rejected_at_candidate_level(self):
        source = 'var a = "/application/json";\nvar b = "/text/html";\nvar c = "/2026/12";'
        result = slice_js_bundle(source, "app.js")
        assert result.endpoints == []


class TestDedupMergeAndCap:
    def test_identical_sections_deduplicate_by_sha1(self):
        section = _pad(17) + 'fetch("/api/v1/dup", {method: "POST"});' + _pad(45)
        result = slice_js_bundle(section + section, "app.js")
        assert len(result.slices) == 1
        assert len(result.endpoints) == 1
        assert result.slices[0].slice_sha1  # canonical-text hash present

    def test_merge_gap_collapses_nearby_anchors(self):
        a = 'fetch("/a/one", {method: "POST"});'
        b = 'fetch("/b/two", {method: "POST"});'
        # ~1100 chars of anchor-free filler: the anchors are farther apart
        # than any window, so slice count reflects the merge decision only.
        filler = "".join(f"var pad{i} = pad + {i};\n" for i in range(60))
        source = a + filler + b
        merged = slice_js_bundle(source, "app.js", merge_gap=2000)
        split = slice_js_bundle(source, "app.js", merge_gap=0)
        assert len(merged.slices) == 1
        assert len(split.slices) == 2
        # Both routes survive in both modes (merge affects slices, not facts).
        assert {e.path_template for e in merged.endpoints} == {"/a/one", "/b/two"}
        assert {e.path_template for e in split.endpoints} == {"/a/one", "/b/two"}

    def test_max_slices_cap_keeps_highest_scores(self):
        blocks = []
        for i in range(30):
            blocks.append(f'fetch("/api/v1/r{i:02d}", {{method: "POST"}});' + _pad(60))
        result = slice_js_bundle("".join(blocks), "app.js", max_slices=5)
        assert len(result.slices) == 5
        assert len({record.slice_sha1 for record in result.slices}) == 5
        scores = [record.score for record in result.slices]
        assert scores == sorted(scores, reverse=True)

    def test_score_ranks_route_heavier_groups_first(self):
        plain = 'var p = "/api/v1/plainRoute";'
        heavy = 'fetch("/api/v1/heavyRoute", {method: "POST"});'
        result = slice_js_bundle(plain + _pad(60) + heavy, "app.js")
        # heavy group (fetch+route = 5) outranks the plain route group (3).
        assert result.slices[0].score > result.slices[1].score


class TestBundleIndexAndMethod:
    def test_bundle_index_is_returned_and_reusable(self):
        source = 'fetch("/api/v1/x", {method: "GET"});'
        result = slice_js_bundle(source, "app.js")
        assert result.bundle_index is not None
        assert "x" not in result.bundle_index.bindings  # no function declarations here
        shared = index_bundle(source)
        reused = slice_js_bundle(source, "app.js", bundle_index=shared)
        assert reused.bundle_index is shared

    def test_method_detection_verbs_and_unknown(self):
        source = (
            'client.get("/api/v1/things");\n'
            + _pad(40)
            + 'var q = "/api/v1/quiet";'
        )
        result = slice_js_bundle(source, "app.js")
        by_path = {e.path_template: e for e in result.endpoints}
        assert by_path["/api/v1/things"].method == "GET"
        assert by_path["/api/v1/quiet"].method == "UNKNOWN"

    def test_empty_bundle_returns_empty_result(self):
        result = slice_js_bundle("", "app.js")
        assert result.endpoints == []
        assert result.websockets == []
        assert result.slices == []
        assert result.bundle_index is not None


class TestExtractionRejectionsAndHostSignal:
    """Task B1: only what is clearly not a route is rejected at extraction.

    Synthetic fixtures only (``*.acme.example`` scope, ``cdn.globex.test``
    third party, ``ns.example.org``/``schemas.example.org`` namespace hosts).
    The extraction guard rejects XML namespace values and source-map comment
    fragments; it also records the anchor offset (``bundle_offset``) and the
    cache-safe host source (``literal``/``config``/``""``).
    """

    def test_slicer_version_matches_the_extraction_contract(self):
        assert SLICER_VERSION == "2.1"

    def test_namespace_and_source_comment_do_not_produce_endpoints(self):
        route_line = 'fetch(`/users/${userId}/export`, {method: "POST"});'
        absolute_line = 'fetch("https://api.app.acme.example/v1/items", {method: "GET"});'
        source = (
            'var svg = \'<svg xmlns="http://ns.example.org/svg"></svg>\';\n'
            + _pad(60)
            + "//# sourceMappingURL=app.js.map\n"
            + _pad(60)
            + route_line
            + _pad(60)
            + absolute_line
        )
        result = slice_js_bundle(source, "app.js")

        assert {
            (e.method, e.host, e.path_template, e.host_source, e.bundle_offset)
            for e in result.endpoints
        } == {
            ("POST", "", "/users/{param}/export", "", source.index("`/users/")),
            (
                "GET",
                "api.app.acme.example",
                "/v1/items",
                "literal",
                source.index('"https://api.app.acme.example'),
            ),
        }

    def test_upper_case_namespace_schema_uri_and_quoted_comments_are_rejected(self):
        """Would-be entries the old extraction produced; all clearly non-routes."""
        namespace = (
            '<svg xmlns="http://ns.example.org/schema/v1" '
            'xmlns:xlink="http://ns.example.org/xlink/ns"></svg>'
        )
        schema_markup = '<xsd:import schemaLocation="http://schemas.example.org/xsd/v1"/>'
        source_map_comment = '"//# sourceMappingURL=https://cdn.globex.test/maps/app.js.map";'
        source_url_comment = '"//# sourceURL=https://cdn.globex.test/app.js";'
        good = 'fetch("/users/export", {method: "POST"});'
        source = (
            f"var svg = '{namespace}';\n"
            + _pad(60)
            + f"var xsd = '{schema_markup}';\n"
            + _pad(60)
            + f"var c1 = {source_map_comment}\n"
            + _pad(60)
            + f"var c2 = {source_url_comment}\n"
            + _pad(60)
            + good
        )
        result = slice_js_bundle(source, "app.js")

        assert [(e.method, e.host, e.path_template) for e in result.endpoints] == [
            ("POST", "", "/users/export")
        ]

    def test_host_source_distinguishes_config_literal_and_default(self):
        source = (
            'var windowConfig = "https://cfg.acme.example";\n'
            'var cfg = fetch(`${windowConfig}/api/v1/orders`, {method: "GET"});\n'
            + _pad(60)
            + 'var rel = fetch("/api/v1/relative", {method: "GET"});\n'
            + _pad(60)
            + 'var abs = fetch("https://api.app.acme.example/v1/items", {method: "POST"});'
        )
        result = slice_js_bundle(source, "app.js", "https://static.acme.example/static/app.js")

        assert {(e.path_template, e.host, e.host_source) for e in result.endpoints} == {
            # The bare config-map URL is itself a host-only endpoint (abs host literal).
            ("", "cfg.acme.example", "literal"),
            ("/api/v1/orders", "cfg.acme.example", "config"),
            ("/api/v1/relative", "static.acme.example", ""),
            ("/v1/items", "api.app.acme.example", "literal"),
        }

    def test_literal_host_drops_credentials_and_only_default_ports(self):
        source = (
            'fetch("https://token@cdn.globex.test/a.js", {method: "GET"});\n'
            + _pad(60)
            + 'fetch("https://api.acme.example:8443/x.js", {method: "GET"});\n'
            + _pad(60)
            + 'fetch("https://api.acme.example:443/y.js", {method: "GET"});\n'
            + _pad(60)
            + 'fetch("http://api.acme.example:80/z.js", {method: "GET"});'
        )
        result = slice_js_bundle(source, "app.js")

        assert {(e.path_template, e.host, e.host_source) for e in result.endpoints} == {
            ("/a.js", "cdn.globex.test", "literal"),
            ("/x.js", "api.acme.example:8443", "literal"),
            ("/y.js", "api.acme.example", "literal"),
            ("/z.js", "api.acme.example", "literal"),
        }

    def test_entries_without_an_anchor_keep_the_unknown_offset(self):
        from pwnproxy.services.cartographer.traffic_diff import (
            CatalogFlow,
            TrafficCatalog,
        )
        from pwnproxy.services.cartographer.traffic_routes import build_traffic_routes

        catalog = TrafficCatalog(
            flows=[
                CatalogFlow(
                    flow_id=1,
                    method="GET",
                    host="app.acme.example",
                    authority="app.acme.example",
                    path="/api/secret",
                    status_code=403,
                    operation_key="",
                )
            ]
        )
        routes = build_traffic_routes(catalog, [])

        assert [
            (e.kind, e.host, e.path_template, e.bundle_offset, e.host_source)
            for e in routes.rows
            if e.kind == "blocked"
        ] == [("blocked", "app.acme.example", "/api/secret", -1, "")]
        # An entry constructed outside the slicer also defaults to -1.
        assert (
            EndpointEntry(
                kind="shadow",
                method="GET",
                host="app.acme.example",
                path_template="/api/items",
            ).bundle_offset
            == -1
        )


class TestDenseBundlePerformance:
    def test_dense_routes_stay_fast_and_keep_every_endpoint(self):
        """Dense routes must stay linear in the route count and lose no endpoint.

        With anchors only ~25 chars apart (below ``merge_gap``) the pre-fix
        code merged them into ONE ~150 KB group and ran every endpoint
        extraction over that group once per anchor (81 s measured); the slice
        cap also truncated deterministic routes whenever more than
        ``max_slices`` groups existed. With ``MAX_GROUP_SPAN`` the groups stay
        bounded and endpoints are extracted from every ranked group.

        The cost bound is RELATIVE: a 3x larger bundle is timed against the
        small one, alternating the two sizes and comparing the minimum of each
        so a one-off stall or a busy machine cannot fail the test. Linear
        slicing measures ~3x; without the span bound every anchor re-scans the
        whole bundle and the ratio grows quadratically (~9x for 1:3).

        Up to 7 alternating pairs are sampled, stopping early as soon as
        ``min(large) <= 5 * min(small)`` after at least 2 pairs: the minimum
        of only 2 samples is noisy (a CI run measured 5.15x on linear code),
        while a quadratic regression (~9x) still fails every pair.
        """
        separator = ";const pad = 1;var x = "  # keeps anchors < merge_gap apart

        def _dense_source(route_count: int) -> str:
            return separator.join(f'"/api/v1/item_{i}"' for i in range(route_count))

        small_source = _dense_source(1000)
        large_source = _dense_source(3000)

        small_times: list[float] = []
        large_times: list[float] = []
        large_results = []
        for pair in range(7):
            started = time.perf_counter()
            slice_js_bundle(small_source, "dense.js")
            small_times.append(time.perf_counter() - started)
            started = time.perf_counter()
            large_results.append(slice_js_bundle(large_source, "dense.js"))
            large_times.append(time.perf_counter() - started)
            # Keep the 5x bound; stop early once at least 2 alternating pairs
            # agree. The minimum of 7 pairs still fails a quadratic (~9x).
            if pair >= 1 and min(large_times) <= 5 * min(small_times):
                break

        assert min(large_times) <= 5 * min(small_times)
        result = large_results[-1]
        assert len(result.slices) <= 160
        assert len(result.endpoints) == 3000