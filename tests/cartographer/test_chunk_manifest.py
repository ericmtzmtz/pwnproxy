"""Manifest extraction tests for :mod:`pwnproxy.services.cartographer.chunk_manifest`.

Covers webpack pair-map assembly, Next.js/Vite lazy chunks, dynamic imports
and ``new URL(..., import.meta.url)``, keyword priority scoring (RoleEditor /
AuditLog over numeric chunks), ``loaded_in_traffic`` classification, 1 MiB
truncation detection and ``sourceMappingURL`` resolution (relative vs data:).
"""

from __future__ import annotations

from pwnproxy.services.cartographer.chunk_manifest import (
    TRUNCATED_BODY_BYTES,
    compute_chunk_label,
    compute_priority_score,
    extract_manifest_entries,
    extract_source_map_refs,
)

BUNDLE_URL = "https://app.example.com/static/js/main.a1b2c3.js"

#: Real portal.arc.io shape: Next.js App Router RSC payload with the chunk
#: path embedded in a double-escaped JSON string (``\"...js\"``).
RSC_TEXT = (
    'self.__next_f.push([1,"8:{\\"staticChunks\\":[\\"'
    '/_next/static/chunks/2m796iyaeyb9x.js\\""]}"]);'
)


def _flow(url, body, truncated=False):
    return {
        "url": url,
        "response_body": body,
        "response_body_truncated": truncated,
    }


WEBPACK_TEXT = (
    'var p="/static/js/";'
    'var map={123:"ab12cd",456:"ef34aa",9999:"01abcd"};'
    'var suf=".chunk.js";'
    'import("./panels/RoleEditor-deadbeef.chunk.js");'
    'import("./panels/AuditLog-cafe1234.chunk.js");'
)


class TestLazyChunks:
    def test_webpack_map_pairs_are_assembled_with_prefix_and_suffix(self):
        entries = extract_manifest_entries([_flow(BUNDLE_URL, WEBPACK_TEXT.encode())])
        urls = {entry.chunk_url for entry in entries}
        assert "https://app.example.com/static/js/123.ab12cd.chunk.js" in urls
        assert "https://app.example.com/static/js/456.ef34aa.chunk.js" in urls
        assert "https://app.example.com/static/js/9999.01abcd.chunk.js" in urls

    def test_dynamic_imports_resolve_against_the_bundle(self):
        entries = extract_manifest_entries([_flow(BUNDLE_URL, WEBPACK_TEXT.encode())])
        urls = {entry.chunk_url for entry in entries}
        assert "https://app.example.com/static/js/panels/RoleEditor-deadbeef.chunk.js" in urls
        assert "https://app.example.com/static/js/panels/AuditLog-cafe1234.chunk.js" in urls

    def test_next_static_chunks_and_new_url_meta(self):
        text = (
            'var n="/_next/static/chunks/pages/admin-0f1e2d3.js";'
            'var m=new URL("./assets/agent-tools.mjs", import.meta.url);'
        )
        entries = extract_manifest_entries([_flow(BUNDLE_URL, text.encode())])
        urls = {entry.chunk_url for entry in entries}
        assert "https://app.example.com/_next/static/chunks/pages/admin-0f1e2d3.js" in urls
        assert "https://app.example.com/static/js/assets/agent-tools.mjs" in urls

    def test_duplicate_candidates_collapse_to_one_entry(self):
        text = 'import("./same/chunk.js");import("./same/chunk.js");'
        entries = extract_manifest_entries([_flow(BUNDLE_URL, text.encode())])
        assert len(entries) == 1


class TestPriority:
    def test_keyword_chunks_outrank_numeric_ones(self):
        entries = extract_manifest_entries([_flow(BUNDLE_URL, WEBPACK_TEXT.encode())])
        by_url = {entry.chunk_url: entry for entry in entries}
        role = by_url["https://app.example.com/static/js/panels/RoleEditor-deadbeef.chunk.js"]
        audit = by_url["https://app.example.com/static/js/panels/AuditLog-cafe1234.chunk.js"]
        numeric = by_url["https://app.example.com/static/js/9999.01abcd.chunk.js"]
        assert role.priority_score > numeric.priority_score == 0
        assert audit.priority_score > 0
        assert role.chunk_label == "RoleEditor"
        assert audit.chunk_label == "AuditLog"
        # Entries come back sorted the way storage orders them: score first.
        assert compute_priority_score("https://x/scim/provisioning.js") == 20
        assert compute_priority_score("https://x/123.js") == 0

    def test_label_strips_extension_and_hash_tail(self):
        assert compute_chunk_label("https://x/a/RoleEditor-a1b2c3d4.chunk.js") == "RoleEditor"
        assert compute_chunk_label("https://x/bundle.min.js") == "bundle"


class TestLoadedInTraffic:
    def test_flag_reflects_the_loaded_url_set(self):
        loaded = ["https://app.example.com/static/js/panels/RoleEditor-deadbeef.chunk.js?v=2"]
        entries = extract_manifest_entries([_flow(BUNDLE_URL, WEBPACK_TEXT.encode())], loaded_urls=loaded)
        by_url = {entry.chunk_url: entry for entry in entries}
        role = by_url["https://app.example.com/static/js/panels/RoleEditor-deadbeef.chunk.js"]
        audit = by_url["https://app.example.com/static/js/panels/AuditLog-cafe1234.chunk.js"]
        assert role.loaded_in_traffic is True  # query-string variant still matches
        assert audit.loaded_in_traffic is False


class TestTruncation:
    def test_flagged_and_exact_one_mib_bodies_are_truncated(self):
        flagged = _flow("https://app.example.com/big1.js", b"partial", truncated=True)
        exact = _flow(
            "https://app.example.com/big2.js", b"x" * TRUNCATED_BODY_BYTES
        )
        under_cap = _flow("https://app.example.com/small.js", b"x" * (TRUNCATED_BODY_BYTES - 1))
        entries = extract_manifest_entries([flagged, exact, under_cap])
        truncated_urls = {
            entry.chunk_url for entry in entries if entry.truncated_in_traffic
        }
        assert truncated_urls == {
            "https://app.example.com/big1.js",
            "https://app.example.com/big2.js",
        }
        big1 = next(entry for entry in entries if entry.chunk_url.endswith("big1.js"))
        assert big1.from_asset == "https://app.example.com/big1.js"

    def test_truncated_bundle_text_is_still_scanned_for_chunks(self):
        flow = _flow(
            BUNDLE_URL,
            (WEBPACK_TEXT + "// trailing").encode(),
            truncated=True,
        )
        entries = extract_manifest_entries([flow])
        urls = {entry.chunk_url for entry in entries}
        assert any(url.endswith("RoleEditor-deadbeef.chunk.js") for url in urls)


class TestSourceMaps:
    def test_relative_map_resolves_and_data_uri_is_inline(self):
        text = (
            "console.log(1);"
            "//# sourceMappingURL=maps/main.deadbeef.js.map\n"
            "var inline='//# sourceMappingURL=data:application/json;base64,eyJhIjoxfQ==';"
        )
        refs = extract_source_map_refs(text, BUNDLE_URL)
        assert ("https://app.example.com/static/js/maps/main.deadbeef.js.map", "remote") in refs
        assert ("", "inline") in refs

    def test_manifest_marks_inline_maps_without_download_url(self):
        text = "//# sourceMappingURL=data:application/json;base64,eyJhIjoxfQ=="
        entries = extract_manifest_entries([_flow(BUNDLE_URL, text.encode())])
        assert len(entries) == 1
        entry = entries[0]
        assert entry.sourcemap_status == "inline"
        assert entry.chunk_url == ""
        assert entry.chunk_label == "inline-sourcemap"

    def test_remote_map_entry_carries_remote_status(self):
        text = "//# sourceMappingURL=main.js.map"
        entries = extract_manifest_entries([_flow(BUNDLE_URL, text.encode())])
        assert len(entries) == 1
        assert entries[0].sourcemap_status == "remote"
        assert entries[0].chunk_url == "https://app.example.com/static/js/main.js.map"


class TestEscapedRscPaths:
    """Next.js App Router RSC payloads embed chunk paths as ``\"...js\"``.

    The trailing escape used to stay glued to the URL, so the asset fetcher
    rejected it (``does not end with ('.js', ...)``) and ``was_loaded`` could
    never match the flow already captured for that chunk.
    """

    def test_escaped_next_chunk_url_is_clean_and_matches_traffic(self):
        loaded = ["https://portal.arc.io/_next/static/chunks/2m796iyaeyb9x.js"]
        entries = extract_manifest_entries(
            [_flow("https://portal.arc.io/", RSC_TEXT.encode())],
            loaded_urls=loaded,
        )
        assert len(entries) == 1
        entry = entries[0]
        assert (
            entry.chunk_url
            == "https://portal.arc.io/_next/static/chunks/2m796iyaeyb9x.js"
        )
        assert "\\" not in entry.chunk_url
        # The chunk was already in traffic: the cleaned URL must cross-match.
        assert entry.loaded_in_traffic is True

    def test_same_payload_without_the_flow_in_traffic_is_not_loaded(self):
        entries = extract_manifest_entries(
            [_flow("https://portal.arc.io/", RSC_TEXT.encode())]
        )
        assert entries[0].loaded_in_traffic is False

    def test_junk_routes_without_asset_extension_are_dropped(self):
        text = (
            'var s="/_next/static/immutable";'
            'import("./g");'
            'import("/_next/static/chunks/real-0f1e2d3.js");'
        )
        entries = extract_manifest_entries([_flow(BUNDLE_URL, text.encode())])
        urls = {entry.chunk_url for entry in entries}
        assert urls == {
            "https://app.example.com/_next/static/chunks/real-0f1e2d3.js"
        }


class TestShikiRanking:
    """Vite emits ~300 Shiki/Monaco theme+grammar chunks on studio.arc.io.

    They must not tie at 0 with (and bury) the real application chunks.
    """

    def test_app_chunks_score_positive_and_shiki_chunks_negative(self):
        assert (
            compute_priority_score(
                "https://studio.arc.io/_next/static/chunks/2m796iyaeyb9x.js"
            )
            > 0
        )
        assert compute_priority_score("https://x/Chat.client-DG9eeM_T.js") > 0
        assert (
            compute_priority_score("https://x/catppuccin-mocha-LGGdnPYs.js") < 0
        )
        assert compute_priority_score("https://x/dracula-BzJJZx-M.js") < 0

    def test_ranking_through_the_manifest_entries(self):
        text = (
            'import("/_next/static/chunks/2m796iyaeyb9x.js");'
            'import("./Chat.client-DG9eeM_T.js");'
            'import("./catppuccin-mocha-LGGdnPYs.js");'
            'import("./dracula-BzJJZx-M.js");'
        )
        entries = extract_manifest_entries([_flow(BUNDLE_URL, text.encode())])
        by_url = {entry.chunk_url: entry for entry in entries}
        app = by_url["https://app.example.com/_next/static/chunks/2m796iyaeyb9x.js"]
        client = by_url["https://app.example.com/static/js/Chat.client-DG9eeM_T.js"]
        mocha = by_url["https://app.example.com/static/js/catppuccin-mocha-LGGdnPYs.js"]
        dracula = by_url["https://app.example.com/static/js/dracula-BzJJZx-M.js"]
        assert app.priority_score > 0
        assert client.priority_score > 0
        assert mocha.priority_score < 0
        assert dracula.priority_score < 0
        # Sorting by score desc puts the app chunks above the Shiki ones.
        ranked = sorted(entries, key=lambda entry: -entry.priority_score)
        assert {ranked[0].chunk_url, ranked[1].chunk_url} == {
            app.chunk_url,
            client.chunk_url,
        }