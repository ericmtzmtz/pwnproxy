"""Contract tests for the cartographer signal-map vocabulary in ``schemas.py``.

Covers the frozen vocabulary (endpoint categories, hidden/visible split, host
sources, interest words, static extensions), the versions (``SLICER_VERSION``
is ``"2.0"`` since the extraction change of task B1), the new defaults on
``EndpointEntry`` — including the negative case of reading an old persisted
payload with no new fields — and the invariant that every summary field has a
column in the run ORM (``save_run`` does ``RunORM(**summary.to_dict())``).
"""

from __future__ import annotations

from typing import get_args

from pwnproxy.services.cartographer.schemas import (
    CART_RULES_VERSION,
    HIDDEN_CATEGORIES,
    HOST_SOURCE_PRECEDENCE,
    INTEREST_WORDS,
    LLM_PROMPT_VERSION,
    MAX_ENTRIES_PER_SLICE,
    MAX_SLICES_PER_ASSET,
    NON_RPC_SUFFIXES,
    SLICER_VERSION,
    STATIC_EXTENSIONS,
    VISIBLE_CATEGORIES,
    CartographerRunSummary,
    EndpointCategory,
    EndpointEntry,
    EndpointEvidence,
    HostSource,
)
from pwnproxy.services.cartographer.storage import RunORM

_EXPECTED_STATIC_EXTENSIONS = frozenset(
    {
        "css",
        "scss",
        "sass",
        "less",
        "woff",
        "woff2",
        "ttf",
        "otf",
        "eot",
        "png",
        "jpg",
        "jpeg",
        "gif",
        "svg",
        "webp",
        "avif",
        "ico",
        "bmp",
        "tiff",
        "mp4",
        "webm",
        "mkv",
        "mov",
        "avi",
        "mp3",
        "wav",
        "ogg",
        "m4a",
        "flac",
        "js",
        "mjs",
        "cjs",
        "map",
        "ts",
        "tsx",
        "jsx",
        "vue",
        "svelte",
    }
)


def _endpoint() -> EndpointEntry:
    return EndpointEntry(
        kind="shadow",
        method="POST",
        host="app.acme.example",
        path_template="/api/items/{param}/export",
        operation_key="items.export",
        source_asset="https://cdn.globex.test/app.js",
        risk="high",
        body_keys=["name"],
        query_keys=["page"],
        required_gates=["auth"],
        sink_tags=["file_export"],
        observed_statuses=[403],
        hit_count=2,
        slice_snippet="items.export",
        semantic_notes="note",
        category="in_scope",
        host_source="literal",
        bundle_offset=1234,
    )


def _summary() -> CartographerRunSummary:
    return CartographerRunSummary(
        run_id="run-1",
        session_id="sess-1",
        status="completed",
        bundles_scanned=2,
        shadow_endpoints_count=5,
    )


class TestVersions:
    def test_slicer_version_is_2_0_with_the_extraction_change(self):
        # The bump lands WITH the slicer extraction change (task B1): the
        # bundle cache is keyed by (sha256, SLICER_VERSION), so bumping before
        # the extraction change would cache old output under "2.0" and the new
        # logic would never apply.
        assert SLICER_VERSION == "2.0"

    def test_llm_prompt_version_unchanged(self):
        # The slice text did not change; the LLM cache must survive the slicer bump.
        assert LLM_PROMPT_VERSION == "1.0"

    def test_rules_version_and_caps_frozen(self):
        assert CART_RULES_VERSION == "2.0"
        assert MAX_ENTRIES_PER_SLICE == 3
        assert MAX_SLICES_PER_ASSET == 4


class TestVocabulary:
    def test_endpoint_category_frozen(self):
        categories = get_args(EndpointCategory)
        assert categories == (
            "in_scope",
            "related",
            "unknown",
            "third_party",
            "static",
            "noise",
            "out_of_scope",
            "unconfirmed",
        )
        assert set(categories) == VISIBLE_CATEGORIES | HIDDEN_CATEGORIES
        assert VISIBLE_CATEGORIES.isdisjoint(HIDDEN_CATEGORIES)

    def test_hidden_and_visible_sets(self):
        assert {
            "third_party",
            "static",
            "noise",
            "out_of_scope",
            "unconfirmed",
        } == HIDDEN_CATEGORIES
        assert {"in_scope", "related", "unknown"} == VISIBLE_CATEGORIES

    def test_endpoint_evidence_vocabulary(self):
        assert get_args(EndpointEvidence) == (
            "confirmed",
            "generic_block",
            "not_found",
            "inconclusive",
            "none",
        )

    def test_host_source_vocabulary_and_precedence(self):
        assert get_args(HostSource) == ("literal", "config", "page", "asset", "")
        assert HOST_SOURCE_PRECEDENCE == ("literal", "config", "page", "asset", "")

    def test_interest_words_frozen(self):
        assert INTEREST_WORDS == (
            "admin",
            "internal",
            "oauth",
            "token",
            "mcp",
            "export",
            "debug",
            "sandbox",
            "webhook",
        )


class TestStaticExtensions:
    def test_static_extensions_exact_set(self):
        assert STATIC_EXTENSIONS == _EXPECTED_STATIC_EXTENSIONS

    def test_json_xml_html_are_not_static(self):
        assert {"json", "xml", "html"}.isdisjoint(STATIC_EXTENSIONS)
        # `.md` can be signal (docs/agent endpoints): never static.
        assert {"md", "pdf", "exe", "zip"}.isdisjoint(STATIC_EXTENSIONS)

    def test_scripts_and_maps_are_static(self):
        assert {"js", "mjs", "cjs", "map"} <= STATIC_EXTENSIONS

    def test_source_files_are_static(self):
        # Bundles embed build-machine paths to their own sources
        # (`/__w/repo/…/src/app/app.tsx`): static, hidden, never deleted.
        assert {"ts", "tsx", "jsx", "vue", "svelte", "scss", "sass", "less"} <= STATIC_EXTENSIONS

    def test_non_rpc_suffixes_are_static_plus_non_static_files(self):
        # One single definition shared by the traffic extractor and the slicer.
        assert STATIC_EXTENSIONS <= NON_RPC_SUFFIXES
        extra = NON_RPC_SUFFIXES - STATIC_EXTENSIONS
        assert extra == {
            "json",
            "xml",
            "html",
            "htm",
            "txt",
            "md",
            "pdf",
            "exe",
            "msi",
            "dmg",
            "pkg",
            "deb",
            "rpm",
            "apk",
            "zip",
            "gz",
        }

    def test_non_rpc_only_suffixes_stay_visible_not_static(self):
        # Installers, archives, documents and data files keep their endpoint
        # visible: they are NOT static, only disqualified as RPC methods.
        not_static = {
            "json",
            "xml",
            "html",
            "htm",
            "txt",
            "md",
            "pdf",
            "exe",
            "msi",
            "dmg",
            "pkg",
            "deb",
            "rpm",
            "apk",
            "zip",
            "gz",
        }
        assert not_static.isdisjoint(STATIC_EXTENSIONS)


class TestEndpointEntryDefaultsAndRoundTrip:
    def test_new_fields_have_contract_defaults(self):
        entry = EndpointEntry(
            kind="shadow",
            method="GET",
            host="app.acme.example",
            path_template="/api/items",
        )
        assert entry.category == "unknown"
        assert entry.host_source == ""
        assert entry.bundle_offset == -1
        assert entry.evidence == "none"
        assert entry.in_js is False

    def test_to_dict_and_from_dict_round_trip(self):
        entry = _endpoint()
        payload = entry.to_dict()
        assert payload["category"] == "in_scope"
        assert payload["host_source"] == "literal"
        assert payload["bundle_offset"] == 1234
        assert EndpointEntry.from_dict(payload) == entry

    def test_from_dict_old_payload_uses_defaults(self):
        # Shape persisted before the signal-map change: no category/host_source/bundle_offset;
        # a cached bundle load may also lack evidence/in_js (SLICER_VERSION stays).
        old_payload = {
            "kind": "blocked",
            "method": "GET",
            "host": "app.acme.example",
            "path_template": "/api/admin",
            "operation_key": "",
            "source_asset": "",
            "risk": "high",
            "body_keys": [],
            "query_keys": [],
            "required_gates": [],
            "sink_tags": [],
            "observed_statuses": [403],
            "hit_count": 3,
            "slice_snippet": "",
            "semantic_notes": "",
        }
        entry = EndpointEntry.from_dict(old_payload)
        assert entry == EndpointEntry(
            kind="blocked",
            method="GET",
            host="app.acme.example",
            path_template="/api/admin",
            risk="high",
            observed_statuses=[403],
            hit_count=3,
        )
        assert (entry.category, entry.host_source, entry.bundle_offset) == ("unknown", "", -1)
        assert (entry.evidence, entry.in_js) == ("none", False)


class TestRunSummaryRoundTrip:
    def test_summary_fields_are_all_run_orm_columns(self):
        # ``save_run`` builds ``RunORM(**summary.to_dict())``: a summary field
        # with no column in the ORM (e.g. ``rules_version`` before its additive
        # column lands in task F2) makes every run fail to persist.
        summary = CartographerRunSummary(run_id="run-1", session_id="s", status="running")
        summary_fields = set(summary.to_dict())
        orm_columns = set(RunORM.__table__.columns.keys())
        assert summary_fields <= orm_columns

    def test_round_trip(self):
        summary = _summary()
        payload = summary.to_dict()
        assert CartographerRunSummary.from_dict(payload) == summary

    def test_from_dict_old_payload_uses_defaults(self):
        old_payload = {
            "run_id": "run-1",
            "session_id": "sess-1",
            "status": "completed",
            "llm_status": "skipped",
            "bundles_scanned": 2,
            "shadow_endpoints_count": 5,
        }
        summary = CartographerRunSummary.from_dict(old_payload)
        assert summary == CartographerRunSummary(
            run_id="run-1",
            session_id="sess-1",
            status="completed",
            bundles_scanned=2,
            shadow_endpoints_count=5,
        )
