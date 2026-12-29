"""Contract tests for the optional LLM semantic pass (:mod:`semantic`).

Covers: ``use_llm=False`` skips without touching the provider; the success
path enriches gates/sink tags/notes and raises risk additively; the slice LLM
cache makes the second run pay $0 (zero provider calls, empty queue never
reached); and every provider failure mode (timeout, unavailable, schema
error, unconfigured provider) degrades the run instead of failing it, keeping
Paso A intact. D8 redaction of Bearer/JWT/email literals is verified on the
request that actually reaches the provider.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from sqlalchemy.ext.asyncio import create_async_engine

import pwnproxy.services.cartographer.semantic as semantic_module
from pwnproxy.ai.llm.errors import LLMError, LLMSchemaError, LLMTimeout, LLMUnavailable
from pwnproxy.ai.llm.testing import FakeLLMClient
from pwnproxy.services.cartographer.js_slicer import SliceRecord
from pwnproxy.services.cartographer.schemas import BoundaryEntry, EndpointEntry
from pwnproxy.services.cartographer.semantic import (
    SliceSemanticAnnotation,
    enrich_with_llm,
)
from pwnproxy.services.cartographer.storage import CartographerStorage

SLICE_TEXT = 'fetch("/api/admin/panel", {method: "POST", headers: {"X-Role": "admin"}})'


def _make_storage(tmp_path):
    engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'cartographer.db').as_posix()}")
    return engine, CartographerStorage(engine)


def _slice(
    text: str = SLICE_TEXT,
    sha1: str = "sha1-a",
    score: int = 10,
    *,
    asset: str = "app.js",
    start: int = 0,
    end: int = 1000,
) -> SliceRecord:
    # D8 positional gating: the slice window must cover the fixture entry
    # (``bundle_offset=100`` in ``_endpoint``) or nothing is ever annotated.
    return SliceRecord(
        slice_sha1=sha1,
        score=score,
        text=text,
        source_asset=asset,
        start_offset=start,
        end_offset=end,
    )


def _endpoint(**overrides) -> EndpointEntry:
    data = {
        "kind": "shadow",
        "method": "POST",
        "host": "",
        "path_template": "/api/admin/panel",
        "source_asset": "app.js",
        "risk": "medium",
        "body_keys": ["role"],
        "slice_snippet": SLICE_TEXT,
        # D8: the entry sits inside the fixture slice window [0, 1000).
        "bundle_offset": 100,
    }
    data.update(overrides)
    return EndpointEntry(**data)


def _link_table_text(count: int = 10) -> str:
    """JS array of distinct URL literals (the D10 «tabla de links» shape)."""
    urls = ",".join(f'"/api/v1/resource-{index}/items"' for index in range(count))
    return f"const ROUTES=[{urls}];"


def _boundary(**overrides) -> BoundaryEntry:
    data = {
        "boundary_type": "postmessage",
        "source_asset": "app.js",
        "offset": 0,
        "risk": "medium",
        "slice_snippet": SLICE_TEXT,
    }
    data.update(overrides)
    return BoundaryEntry(**data)


def _annotation() -> SliceSemanticAnnotation:
    return SliceSemanticAnnotation(
        inferred_gates=["admin", "admin"],
        sink_tags=["admin_mutation", "not_a_valid_tag"],
        contract_note="Hidden admin mutation contract",
        risk_upgrade="high",
    )


class TestSkipped:
    @pytest.mark.asyncio
    async def test_use_llm_false_never_touches_the_provider(self, tmp_path):
        engine, storage = _make_storage(tmp_path)
        await storage.create_table()
        # An empty queue raises if anything is ever asked of the client.
        client = FakeLLMClient()
        result = await enrich_with_llm(
            [_slice()],
            endpoints=[_endpoint()],
            boundaries=[_boundary()],
            storage=storage,
            use_llm=False,
            llm_client=client,
        )
        assert result.llm_status == "skipped"
        assert result.slices_considered == 0
        assert client.calls == []
        assert client.structured_calls == []
        await engine.dispose()


class TestModelIdResolution:
    """The cache key / request model must come from the FIRST-CHAIN provider.

    The provider registry dict is ordered by class definition (ollama first),
    but the fallback chain is what answers. Pinning the request to the wrong
    provider's model leaked ``model=llama3.2`` to OpenRouter, which answered
    HTTP 400 — the whole semantic pass degraded on a correctly configured
    OpenRouter setup.
    """

    def test_chain_first_provider_wins_over_registry_order(self):
        client = SimpleNamespace(
            _providers={
                "ollama": SimpleNamespace(model="llama3.2"),  # registry order: first
                "openai": SimpleNamespace(model="gpt-4o-mini"),
            },
            _chain=["openai", "ollama"],  # chain order: openai answers first
        )
        assert semantic_module._resolve_model_id(client, "") == "gpt-4o-mini"

    def test_registry_order_fallback_without_chain(self):
        client = SimpleNamespace(
            _providers={"ollama": SimpleNamespace(model="llama3.2")},
            _chain=[],
        )
        assert semantic_module._resolve_model_id(client, "") == "llama3.2"

    def test_reasoning_effort_becomes_part_of_cache_key(self):
        # Same base model, different effort → different key (semantic cache
        # must invalidate when the user switches effort levels).
        client = SimpleNamespace(
            _providers={
                "openai": SimpleNamespace(model="qwen/qwen4-35b-a3b", reasoning_effort="xhigh"),
            },
            _chain=["openai"],
        )
        assert semantic_module._resolve_model_id(client, "") == "qwen/qwen4-35b-a3b#xhigh"

    def test_no_effort_keeps_bare_model_key(self):
        client = SimpleNamespace(
            _providers={
                "openai": SimpleNamespace(model="qwen/qwen4-35b-a3b", reasoning_effort=None),
            },
            _chain=["openai"],
        )
        assert semantic_module._resolve_model_id(client, "") == "qwen/qwen4-35b-a3b"

    def test_provider_without_effort_attribute_stays_bare(self):
        # Fakes predating the effort field (no attribute at all) must keep working.
        client = SimpleNamespace(
            _providers={"ollama": SimpleNamespace(model="llama3.2")},
            _chain=["ollama"],
        )
        assert semantic_module._resolve_model_id(client, "") == "llama3.2"


class TestSuccess:
    @pytest.mark.asyncio
    async def test_annotation_enriches_additively_and_raises_risk(self, tmp_path):
        engine, storage = _make_storage(tmp_path)
        await storage.create_table()
        endpoint = _endpoint()
        boundary = _boundary()
        client = FakeLLMClient().push(_annotation())

        result = await enrich_with_llm(
            [_slice()],
            endpoints=[endpoint],
            boundaries=[boundary],
            storage=storage,
            use_llm=True,
            llm_client=client,
        )

        assert result.llm_status == "ok"
        assert result.slices_considered == 1
        assert result.slices_queried == 1
        assert result.slices_from_cache == 0
        assert result.slices_per_asset_capped == 0
        assert result.link_table_slices_demoted == 0
        # Endpoint enrichment: additive only.
        assert endpoint.required_gates == ["admin"]  # duplicate gate deduped
        assert endpoint.sink_tags == ["admin_mutation"]  # invalid tag dropped
        assert "Hidden admin mutation contract" in endpoint.semantic_notes
        assert endpoint.risk == "high"  # medium -> high, never down
        # Deterministic Paso A findings untouched.
        assert endpoint.path_template == "/api/admin/panel"
        assert endpoint.method == "POST"
        assert endpoint.body_keys == ["role"]
        assert endpoint.kind == "shadow"
        # Boundary gets the note and the same upward-only risk move.
        assert "Hidden admin mutation contract" in boundary.semantic_notes
        assert boundary.risk == "high"
        assert boundary.boundary_type == "postmessage"
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_risk_is_never_lowered_by_the_annotation(self, tmp_path):
        engine, storage = _make_storage(tmp_path)
        await storage.create_table()
        endpoint = _endpoint(risk="high")
        client = FakeLLMClient().push(
            SliceSemanticAnnotation(contract_note="", risk_upgrade="medium")
        )

        result = await enrich_with_llm(
            [_slice()],
            endpoints=[endpoint],
            boundaries=[],
            storage=storage,
            use_llm=True,
            llm_client=client,
        )
        assert result.llm_status == "ok"
        # A "medium" upgrade must never move a deterministic "high" down.
        assert endpoint.risk == "high"
        await engine.dispose()


class TestSliceCache:
    @pytest.mark.asyncio
    async def test_second_run_is_free_and_never_calls_the_provider(self, tmp_path):
        engine, storage = _make_storage(tmp_path)
        await storage.create_table()
        client = FakeLLMClient().push(_annotation())

        first = await enrich_with_llm(
            [_slice()],
            endpoints=[_endpoint()],
            boundaries=[],
            storage=storage,
            use_llm=True,
            llm_client=client,
        )
        assert (first.slices_queried, first.slices_from_cache) == (1, 0)
        calls_after_first = len(client.structured_calls)

        # Empty the queue on purpose: any provider call in run 2 would raise
        # LLMError("queue is empty") and flip the status to degraded.
        client.queue.clear()
        fresh_endpoint = _endpoint()
        second = await enrich_with_llm(
            [_slice()],
            endpoints=[fresh_endpoint],
            boundaries=[],
            storage=storage,
            use_llm=True,
            llm_client=client,
        )

        assert second.llm_status == "ok"
        assert second.slices_from_cache == 1
        assert second.slices_queried == 0
        assert len(client.structured_calls) == calls_after_first  # zero new calls
        # The cached annotation still enriches the fresh entry.
        assert fresh_endpoint.required_gates == ["admin"]
        assert fresh_endpoint.risk == "high"
        await engine.dispose()


class TestDegraded:
    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "error",
        [
            LLMTimeout("openai"),
            LLMUnavailable("openai"),
            LLMSchemaError("invalid JSON/schema"),
        ],
        ids=["timeout", "unavailable", "schema"],
    )
    async def test_provider_error_degrades_and_keeps_paso_a(self, tmp_path, error):
        engine, storage = _make_storage(tmp_path)
        await storage.create_table()
        endpoint = _endpoint()
        boundary = _boundary()
        client = FakeLLMClient().push(error)

        result = await enrich_with_llm(
            [_slice()],
            endpoints=[endpoint],
            boundaries=[boundary],
            storage=storage,
            use_llm=True,
            llm_client=client,
        )

        assert result.llm_status == "degraded"
        assert result.llm_note != ""
        # Paso A fully intact: nothing annotated, nothing removed.
        assert endpoint.risk == "medium"
        assert endpoint.semantic_notes == ""
        assert endpoint.required_gates == []
        assert endpoint.sink_tags == []
        assert boundary.risk == "medium"
        assert boundary.semantic_notes == ""
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_unconfigured_provider_degrades_without_raising(self, tmp_path, monkeypatch):
        def _no_provider(*args, **kwargs):
            raise LLMUnavailable("ollama", "no provider configured")

        monkeypatch.setattr(semantic_module, "create_client_from_config", _no_provider)
        engine, storage = _make_storage(tmp_path)
        await storage.create_table()
        endpoint = _endpoint()

        result = await enrich_with_llm(
            [_slice()],
            endpoints=[endpoint],
            boundaries=[],
            storage=storage,
            use_llm=True,
            llm_client=None,
        )

        assert result.llm_status == "degraded"
        assert result.llm_note != ""
        assert endpoint.risk == "medium"
        assert endpoint.semantic_notes == ""
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_fallback_disabled_never_builds_a_client(self, tmp_path, monkeypatch):
        def _must_not_be_called(*args, **kwargs):
            raise AssertionError("create_client_from_config must not run with fallback off")

        monkeypatch.setattr(semantic_module, "create_client_from_config", _must_not_be_called)
        engine, storage = _make_storage(tmp_path)
        await storage.create_table()

        result = await enrich_with_llm(
            [_slice()],
            endpoints=[_endpoint()],
            boundaries=[],
            storage=storage,
            use_llm=True,
            llm_client=None,
            allow_config_fallback=False,
        )
        assert result.llm_status == "degraded"
        assert result.llm_note != ""
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_empty_slices_with_valid_client_is_ok(self, tmp_path):
        engine, storage = _make_storage(tmp_path)
        await storage.create_table()
        result = await enrich_with_llm(
            [],
            endpoints=[],
            boundaries=[],
            storage=storage,
            use_llm=True,
            llm_client=FakeLLMClient(),
        )
        assert result.llm_status == "ok"
        assert result.slices_considered == 0
        await engine.dispose()


class TestJsonModeFallback:
    """Providers that reject ``json_mode`` get one plain-text retry."""

    @pytest.mark.asyncio
    async def test_json_mode_rejection_retries_with_plain_text(self, tmp_path):
        # OpenRouter models without JSON-mode support answer the structured
        # call with HTTP 400; the pass must retry once with plain text and
        # parse the JSON out of a <think>-wrapped, fenced answer.
        engine, storage = _make_storage(tmp_path)
        await storage.create_table()
        endpoint = _endpoint()
        client = FakeLLMClient().push(LLMError("HTTP 400: response_format json_object not supported")).push(
            "<think>reasoning step</think>\n```json\n"
            '{"inferred_gates": ["admin"], "sink_tags": [], '
            '"contract_note": "Hidden admin mutation contract", '
            '"risk_upgrade": "high"}\n```'
        )

        result = await enrich_with_llm(
            [_slice()],
            endpoints=[endpoint],
            boundaries=[],
            storage=storage,
            use_llm=True,
            llm_client=client,
        )

        assert result.llm_status == "ok"
        assert result.slices_queried == 1
        # The structured call asked for json_mode; the retry did not.
        assert client.structured_calls[0][0].json_mode is True
        assert len(client.calls) == 2  # structured attempt + plain-text retry
        assert client.calls[0].json_mode is True
        assert client.calls[1].json_mode is False
        # The parsed annotation enriched the endpoint additively.
        assert endpoint.required_gates == ["admin"]
        assert endpoint.risk == "high"
        assert "Hidden admin mutation contract" in endpoint.semantic_notes

        # The fallback annotation is cached like any other: a second run
        # never touches the provider (empty queue would raise on any call).
        second = await enrich_with_llm(
            [_slice()],
            endpoints=[_endpoint()],
            boundaries=[],
            storage=storage,
            use_llm=True,
            llm_client=FakeLLMClient(),
        )
        assert second.llm_status == "ok"
        assert second.slices_from_cache == 1
        assert second.slices_queried == 0
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_non_json_mode_error_never_triggers_the_fallback(self, tmp_path):
        engine, storage = _make_storage(tmp_path)
        await storage.create_table()
        client = FakeLLMClient().push(LLMTimeout("openai"))

        result = await enrich_with_llm(
            [_slice()],
            endpoints=[_endpoint()],
            boundaries=[],
            storage=storage,
            use_llm=True,
            llm_client=client,
        )

        assert result.llm_status == "degraded"
        # Only the structured attempt: a timeout is not a json_mode refusal.
        assert len(client.calls) == 1
        assert "timed out" in result.llm_note
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_malformed_fallback_answer_degrades(self, tmp_path):
        engine, storage = _make_storage(tmp_path)
        await storage.create_table()
        client = FakeLLMClient().push(LLMError("HTTP 400: response_format json_object not supported")).push(
            "I cannot help with that."
        )

        result = await enrich_with_llm(
            [_slice()],
            endpoints=[_endpoint()],
            boundaries=[],
            storage=storage,
            use_llm=True,
            llm_client=client,
        )

        assert result.llm_status == "degraded"
        assert "not valid annotation JSON" in result.llm_note
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_degraded_note_is_capped_at_240_chars(self, tmp_path):
        engine, storage = _make_storage(tmp_path)
        await storage.create_table()
        client = FakeLLMClient().push(LLMError("x" * 500))

        result = await enrich_with_llm(
            [_slice()],
            endpoints=[_endpoint()],
            boundaries=[],
            storage=storage,
            use_llm=True,
            llm_client=client,
        )

        assert result.llm_status == "degraded"
        assert len(result.llm_note) <= 240
        # The FIRST reason survives the cap.
        assert result.llm_note.startswith("LLM provider failed: xxx")
        await engine.dispose()


class TestRedaction:
    @pytest.mark.asyncio
    async def test_secret_literals_never_reach_the_provider(self, tmp_path):
        jwt = (
            "eyJhbGciOiJIUzI1NiJ9."
            "eyJzdWIiOiIxMjM0NTY3ODkwIn0."
            "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
        )
        bearer = "sk-live-abcdef0123456789"
        email = "admin.user@example.com"
        text = (
            f'fetch("/api/x", {{headers: {{Authorization: "Bearer {bearer}", '
            f'"X-Tok": "{jwt}"}}}}); const u = "{email}";'
        )
        engine, storage = _make_storage(tmp_path)
        await storage.create_table()
        client = FakeLLMClient().push(_annotation())

        await enrich_with_llm(
            [SliceRecord(slice_sha1="sha1-sec", score=9, text=text, source_asset="app.js")],
            endpoints=[],
            boundaries=[],
            storage=storage,
            use_llm=True,
            llm_client=client,
        )

        assert len(client.calls) == 1
        sent = client.calls[0].messages[-1].content
        assert bearer not in sent
        assert jwt not in sent
        assert email not in sent
        assert "[REDACTED" in sent
        await engine.dispose()


# ── D8: positional gating of an annotation + per-slice cap ───────────────────

NOTE = "Hidden admin mutation contract"


class TestPositionGating:
    @pytest.mark.asyncio
    async def test_only_three_of_ten_endpoints_in_the_slice_receive_the_annotation(self, tmp_path):
        engine, storage = _make_storage(tmp_path)
        await storage.create_table()
        # 10 endpoints of the slice's own asset inside [1000, 2000); the last
        # three carry hits, so they are the deterministic top of the cap.
        inside = [
            _endpoint(
                path_template=f"/api/admin/panel/{index}",
                bundle_offset=1000 + index * 100,
                hit_count=hits,
                sink_tags=["file_export"],  # deterministic signal of its own
            )
            for index, hits in enumerate([0, 0, 0, 0, 0, 0, 0, 1, 2, 3])
        ]
        client = FakeLLMClient().push(_annotation())

        result = await enrich_with_llm(
            [_slice(start=1000, end=2000)],
            endpoints=inside,
            boundaries=[],
            storage=storage,
            use_llm=True,
            llm_client=client,
        )

        assert result.llm_status == "ok"
        assert len(client.structured_calls) == 1  # one slice = one provider call
        annotated = [entry for entry in inside if entry.semantic_notes]
        assert sorted(entry.path_template for entry in annotated) == [
            "/api/admin/panel/7",
            "/api/admin/panel/8",
            "/api/admin/panel/9",
        ]
        for entry in annotated:
            assert entry.required_gates == ["admin"]
            assert entry.sink_tags == ["file_export", "admin_mutation"]
            assert entry.semantic_notes == NOTE
            assert entry.risk == "high"
        for entry in inside:
            if entry in annotated:
                continue
            # The 7 over the cap keep ONLY their own deterministic signals.
            assert entry.semantic_notes == ""
            assert entry.required_gates == []
            assert entry.sink_tags == ["file_export"]
            assert entry.risk == "medium"
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_endpoints_outside_the_slice_window_receive_nothing(self, tmp_path):
        # The retired token matcher matched these: same asset, identical
        # snippet text. The positional gate does not (positions 500-900).
        engine, storage = _make_storage(tmp_path)
        await storage.create_table()
        outside = [
            _endpoint(
                path_template=f"/api/outside/{index}",
                bundle_offset=500 + index * 100,
                slice_snippet=SLICE_TEXT,
            )
            for index in range(5)
        ]
        inside = _endpoint(
            path_template="/api/inside", bundle_offset=1500, slice_snippet=SLICE_TEXT
        )
        client = FakeLLMClient().push(_annotation())

        result = await enrich_with_llm(
            [_slice(start=1000, end=2000)],
            endpoints=[*outside, inside],
            boundaries=[],
            storage=storage,
            use_llm=True,
            llm_client=client,
        )

        assert result.llm_status == "ok"
        assert len(client.structured_calls) == 1
        assert inside.semantic_notes == NOTE
        assert inside.risk == "high"
        for entry in outside:
            assert entry.semantic_notes == ""
            assert entry.required_gates == []
            assert entry.sink_tags == []
            assert entry.risk == "medium"
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_unknown_position_never_receives_a_note(self, tmp_path):
        engine, storage = _make_storage(tmp_path)
        await storage.create_table()
        blocked = _endpoint(path_template="/api/blocked", bundle_offset=-1)
        in_range = _endpoint(path_template="/api/in-range", bundle_offset=1500)
        client = FakeLLMClient().push(_annotation())

        result = await enrich_with_llm(
            [_slice(start=0, end=2000)],
            endpoints=[blocked, in_range],
            boundaries=[],
            storage=storage,
            use_llm=True,
            llm_client=client,
        )

        assert result.llm_status == "ok"
        assert blocked.semantic_notes == ""
        assert blocked.required_gates == []
        assert blocked.sink_tags == []
        assert blocked.risk == "medium"
        assert in_range.semantic_notes == NOTE
        assert in_range.risk == "high"
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_other_asset_at_the_same_position_gets_nothing(self, tmp_path):
        engine, storage = _make_storage(tmp_path)
        await storage.create_table()
        other_asset = _endpoint(
            path_template="/api/other-asset", source_asset="vendor.js", bundle_offset=1500
        )
        own_asset = _endpoint(path_template="/api/own-asset", bundle_offset=1500)
        client = FakeLLMClient().push(_annotation())

        result = await enrich_with_llm(
            [_slice(asset="app.js", start=1000, end=2000)],
            endpoints=[other_asset, own_asset],
            boundaries=[],
            storage=storage,
            use_llm=True,
            llm_client=client,
        )

        assert result.llm_status == "ok"
        assert own_asset.semantic_notes == NOTE
        assert other_asset.semantic_notes == ""
        assert other_asset.required_gates == []
        assert other_asset.risk == "medium"
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_boundary_gate_uses_its_offset(self, tmp_path):
        engine, storage = _make_storage(tmp_path)
        await storage.create_table()
        in_range = _boundary(offset=1500)
        out_of_range = _boundary(offset=500)
        other_asset = _boundary(offset=1500, source_asset="vendor.js")
        client = FakeLLMClient().push(_annotation())

        result = await enrich_with_llm(
            [_slice(start=1000, end=2000)],
            endpoints=[],
            boundaries=[in_range, out_of_range, other_asset],
            storage=storage,
            use_llm=True,
            llm_client=client,
        )

        assert result.llm_status == "ok"
        assert in_range.semantic_notes == NOTE
        assert in_range.risk == "high"
        assert out_of_range.semantic_notes == ""
        assert out_of_range.risk == "medium"
        assert other_asset.semantic_notes == ""
        assert other_asset.risk == "medium"
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_cap_ties_break_by_offset_then_endpoint_key(self, tmp_path):
        engine, storage = _make_storage(tmp_path)
        await storage.create_table()
        # All four are in range and same asset: two share hit_count 2 and
        # offset 1100 → the endpoint key decides; the third slot goes to the
        # lower offset at the same hit_count. The zero-hit one is left out.
        entry_b = _endpoint(path_template="/api/b", hit_count=2, bundle_offset=1050)
        entry_a = _endpoint(path_template="/api/a", hit_count=2, bundle_offset=1100)
        entry_c = _endpoint(path_template="/api/c", hit_count=2, bundle_offset=1100)
        entry_d = _endpoint(path_template="/api/d", hit_count=0, bundle_offset=1001)
        client = FakeLLMClient().push(_annotation())

        result = await enrich_with_llm(
            [_slice(start=1000, end=2000)],
            endpoints=[entry_d, entry_c, entry_a, entry_b],
            boundaries=[],
            storage=storage,
            use_llm=True,
            llm_client=client,
        )

        assert result.llm_status == "ok"
        annotated = sorted(
            entry.path_template for entry in (entry_a, entry_b, entry_c, entry_d) if entry.semantic_notes
        )
        assert annotated == ["/api/a", "/api/b", "/api/c"]
        assert entry_d.semantic_notes == ""
        assert entry_d.risk == "medium"
        await engine.dispose()


# ── D10: slice budget (per-asset cap, two stages, counters) ──────────────────

HIDDEN_SLICE_TEXT = 'fetch("/api/v1/third", {method: "GET", headers: {"X-Role": "admin"}})'


class TestSliceBudget:
    def test_link_table_detector(self):
        assert semantic_module.is_link_table_slice(_link_table_text()) is True
        # Below 8 distinct URLs the ratio alone is not enough.
        assert semantic_module.is_link_table_slice(_link_table_text(count=7)) is False
        # Ordinary code slice: one path literal among plenty of code.
        assert semantic_module.is_link_table_slice(SLICE_TEXT) is False

    def test_repeated_url_does_not_reach_eight_distinct_tokens(self):
        text = "const A=[" + ",".join('"/api/v1/same/items"' for _ in range(12)) + "];"
        assert semantic_module.is_link_table_slice(text) is False

    def test_many_urls_buried_in_code_are_not_a_link_table(self):
        urls = ",".join(f'"/api/v1/resource-{index}/items"' for index in range(8))
        text = "const a=1;" * 30 + f"const U=[{urls}];"
        assert semantic_module.is_link_table_slice(text) is False

    @pytest.mark.asyncio
    async def test_fifth_slice_of_the_same_asset_never_reaches_the_provider(self, tmp_path):
        engine, storage = _make_storage(tmp_path)
        await storage.create_table()
        slices = [
            _slice(sha1=f"sha1-{index}", score=10 - index, asset="app.js") for index in range(5)
        ]
        # Only four answers are scripted: a fifth call would raise and degrade.
        client = FakeLLMClient()
        for _ in range(4):
            client.push(_annotation())

        result = await enrich_with_llm(
            slices,
            endpoints=[],
            boundaries=[],
            storage=storage,
            use_llm=True,
            llm_client=client,
        )

        assert result.llm_status == "ok"
        assert (
            result.slices_considered,
            result.slices_queried,
            result.slices_per_asset_capped,
            result.link_table_slices_demoted,
        ) == (4, 4, 1, 0)
        assert len(client.structured_calls) == 4
        # The fifth slice (lowest score) was never paid for nor cached.
        assert await storage.get_cached_slice_annotation("sha1-4", "default") is None
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_link_table_never_runs_when_the_budget_is_filled_by_normal_slices(self, tmp_path):
        engine, storage = _make_storage(tmp_path)
        await storage.create_table()
        normal = _slice(text=SLICE_TEXT, sha1="sha1-normal", score=10, asset="app.js")
        # Higher score than the normal slice: demotion beats the score.
        table = _slice(
            text=_link_table_text(), sha1="sha1-table", score=99, asset="cdn.globex.test/app.js"
        )
        client = FakeLLMClient().push(_annotation())

        result = await enrich_with_llm(
            [table, normal],
            endpoints=[],
            boundaries=[],
            storage=storage,
            use_llm=True,
            max_llm_slices=1,
            llm_client=client,
        )

        assert result.llm_status == "ok"
        assert (
            result.slices_considered,
            result.slices_queried,
            result.link_table_slices_demoted,
            result.slices_per_asset_capped,
        ) == (1, 1, 1, 0)
        assert len(client.calls) == 1
        assert SLICE_TEXT in client.calls[0].messages[-1].content
        assert await storage.get_cached_slice_annotation("sha1-table", "default") is None
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_link_table_runs_with_leftover_budget_at_the_end(self, tmp_path):
        engine, storage = _make_storage(tmp_path)
        await storage.create_table()
        normal = _slice(text=SLICE_TEXT, sha1="sha1-normal", score=10, asset="app.js")
        table = _slice(
            text=_link_table_text(), sha1="sha1-table", score=99, asset="cdn.globex.test/app.js"
        )
        client = FakeLLMClient().push(_annotation()).push(_annotation())

        result = await enrich_with_llm(
            [table, normal],
            endpoints=[],
            boundaries=[],
            storage=storage,
            use_llm=True,
            max_llm_slices=2,
            llm_client=client,
        )

        assert result.llm_status == "ok"
        assert (
            result.slices_considered,
            result.slices_queried,
            result.link_table_slices_demoted,
        ) == (2, 2, 1)
        assert len(client.calls) == 2
        # Normal slice first, link table last (degraded, never excluded).
        assert SLICE_TEXT in client.calls[0].messages[-1].content
        assert "/api/v1/resource-0/items" in client.calls[1].messages[-1].content
        assert await storage.get_cached_slice_annotation("sha1-table", "default") is not None
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_slice_of_only_hidden_endpoints_is_demoted_to_stage_two(self, tmp_path):
        engine, storage = _make_storage(tmp_path)
        await storage.create_table()
        hidden_asset = "cdn.globex.test/app.js"
        hidden_endpoint = _endpoint(
            path_template="/api/v1/third",
            source_asset=hidden_asset,
            bundle_offset=500,
            category="third_party",
        )
        visible_endpoint = _endpoint(path_template="/api/admin/panel", bundle_offset=500, category="in_scope")
        hidden_slice = _slice(
            text=HIDDEN_SLICE_TEXT, sha1="sha1-hidden", score=99, asset=hidden_asset
        )
        visible_slice = _slice(text=SLICE_TEXT, sha1="sha1-visible", score=10, asset="app.js")

        # Budget of 1: the in-scope slice wins over the hidden one despite
        # its lower score.
        first_client = FakeLLMClient().push(_annotation())
        first = await enrich_with_llm(
            [hidden_slice, visible_slice],
            endpoints=[hidden_endpoint, visible_endpoint],
            boundaries=[],
            storage=storage,
            use_llm=True,
            max_llm_slices=1,
            llm_client=first_client,
        )
        assert first.llm_status == "ok"
        assert (first.slices_considered, first.link_table_slices_demoted) == (1, 0)
        assert len(first_client.calls) == 1
        assert SLICE_TEXT in first_client.calls[0].messages[-1].content
        # No annotation leaked onto the hidden endpoint from the visible slice.
        assert hidden_endpoint.semantic_notes == ""
        assert hidden_endpoint.risk == "medium"

        # Leftover budget: the hidden slice still runs, at the end (fresh
        # sha1s so the cache of the first pass is not reused).
        fresh_hidden = _slice(
            text=HIDDEN_SLICE_TEXT, sha1="sha1-hidden", score=99, asset=hidden_asset
        )
        fresh_visible = _slice(text=SLICE_TEXT, sha1="sha1-visible-2", score=10, asset="app.js")
        second_client = FakeLLMClient().push(_annotation()).push(_annotation())
        second = await enrich_with_llm(
            [fresh_hidden, fresh_visible],
            endpoints=[hidden_endpoint, visible_endpoint],
            boundaries=[],
            storage=storage,
            use_llm=True,
            max_llm_slices=2,
            llm_client=second_client,
        )
        assert second.llm_status == "ok"
        assert second.slices_considered == 2
        assert len(second_client.calls) == 2
        assert SLICE_TEXT in second_client.calls[0].messages[-1].content
        assert HIDDEN_SLICE_TEXT in second_client.calls[1].messages[-1].content
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_mixed_categories_do_not_demote_the_slice(self, tmp_path):
        engine, storage = _make_storage(tmp_path)
        await storage.create_table()
        mixed_asset = "cdn.globex.test/app.js"
        mixed_slice = _slice(
            text=HIDDEN_SLICE_TEXT, sha1="sha1-mixed", score=99, asset=mixed_asset
        )
        mixed_endpoints = [
            _endpoint(
                path_template="/api/mixed/a",
                source_asset=mixed_asset,
                bundle_offset=100,
                category="in_scope",
            ),
            _endpoint(
                path_template="/api/mixed/b",
                source_asset=mixed_asset,
                bundle_offset=200,
                category="noise",
            ),
        ]
        normal_slice = _slice(text=SLICE_TEXT, sha1="sha1-normal", score=10, asset="app.js")
        client = FakeLLMClient().push(_annotation())

        result = await enrich_with_llm(
            [mixed_slice, normal_slice],
            endpoints=mixed_endpoints,
            boundaries=[],
            storage=storage,
            use_llm=True,
            max_llm_slices=1,
            llm_client=client,
        )

        assert result.llm_status == "ok"
        assert len(client.calls) == 1
        # Not demoted: the mixed slice is a stage-one slice and its higher
        # score takes the single slot.
        assert HIDDEN_SLICE_TEXT in client.calls[0].messages[-1].content
        assert result.link_table_slices_demoted == 0
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_hidden_endpoints_outside_the_window_do_not_demote_the_slice(self, tmp_path):
        engine, storage = _make_storage(tmp_path)
        await storage.create_table()
        hidden_asset = "cdn.globex.test/app.js"
        out_of_range_hidden = _endpoint(
            path_template="/api/v1/third",
            source_asset=hidden_asset,
            bundle_offset=1500,  # outside the slice window [0, 1000)
            category="third_party",
        )
        hidden_slice = _slice(
            text=HIDDEN_SLICE_TEXT, sha1="sha1-hidden", score=99, asset=hidden_asset
        )
        normal_slice = _slice(text=SLICE_TEXT, sha1="sha1-normal", score=10, asset="app.js")
        client = FakeLLMClient().push(_annotation())

        result = await enrich_with_llm(
            [hidden_slice, normal_slice],
            endpoints=[out_of_range_hidden],
            boundaries=[],
            storage=storage,
            use_llm=True,
            max_llm_slices=1,
            llm_client=client,
        )

        assert result.llm_status == "ok"
        assert len(client.calls) == 1
        # The slice owns no in-range endpoint, so it is NOT demoted and its
        # higher score takes the slot.
        assert HIDDEN_SLICE_TEXT in client.calls[0].messages[-1].content
        assert out_of_range_hidden.semantic_notes == ""
        await engine.dispose()

# ── D19 (J2c): discarded slices go to stage two ──────────────────────────────


class TestDiscardedSliceSelection:
    """A slice whose own endpoints are all discarded is demoted like hidden ones."""

    @pytest.mark.asyncio
    async def test_slice_of_only_discarded_endpoints_goes_to_stage_two(self, tmp_path):
        engine, storage = _make_storage(tmp_path)
        await storage.create_table()
        discarded = _endpoint(
            host="app.acme.example", path_template="/static/chunk-1.js",
            source_asset="app.acme.example/app.js", bundle_offset=100,
        )
        visible = _endpoint(
            host="app.acme.example", path_template="/api/admin/panel",
            source_asset="app.acme.example/other.js", bundle_offset=100,
        )
        discarded_slice = _slice(
            text=HIDDEN_SLICE_TEXT, sha1="sha1-discarded", score=99,
            asset="app.acme.example/app.js",
        )
        visible_slice = _slice(
            text=SLICE_TEXT, sha1="sha1-visible", score=10,
            asset="app.acme.example/other.js",
        )
        client = FakeLLMClient().push(_annotation())

        result = await enrich_with_llm(
            [discarded_slice, visible_slice],
            endpoints=[discarded, visible],
            boundaries=[],
            storage=storage,
            use_llm=True,
            max_llm_slices=1,
            llm_client=client,
            is_discarded=lambda entry: entry.path_template == "/static/chunk-1.js",
        )

        assert result.llm_status == "ok"
        assert (result.slices_considered, result.slices_queried) == (1, 1)
        assert len(client.calls) == 1
        assert SLICE_TEXT in client.calls[0].messages[-1].content
        assert discarded.semantic_notes == ""
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_mixed_hidden_and_discarded_endpoints_still_demote(self, tmp_path):
        engine, storage = _make_storage(tmp_path)
        await storage.create_table()
        asset = "app.acme.example/mixed.js"
        hidden = _endpoint(
            host="app.acme.example", path_template="/api/mixed/hidden",
            source_asset=asset, bundle_offset=100, category="third_party",
        )
        discarded = _endpoint(
            host="app.acme.example", path_template="/api/mixed/discarded",
            source_asset=asset, bundle_offset=200, category="in_scope",
        )
        visible = _endpoint(
            host="app.acme.example", path_template="/api/admin/panel",
            source_asset="app.acme.example/other.js", bundle_offset=100,
        )
        mixed_slice = _slice(text=HIDDEN_SLICE_TEXT, sha1="sha1-mixed", score=99, asset=asset)
        visible_slice = _slice(
            text=SLICE_TEXT, sha1="sha1-visible", score=10,
            asset="app.acme.example/other.js",
        )
        client = FakeLLMClient().push(_annotation())

        result = await enrich_with_llm(
            [mixed_slice, visible_slice],
            endpoints=[hidden, discarded, visible],
            boundaries=[],
            storage=storage,
            use_llm=True,
            max_llm_slices=1,
            llm_client=client,
            is_discarded=lambda entry: entry.path_template == "/api/mixed/discarded",
        )

        assert result.llm_status == "ok"
        assert len(client.calls) == 1
        assert SLICE_TEXT in client.calls[0].messages[-1].content
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_a_visible_endpoint_keeps_the_slice_in_stage_one(self, tmp_path):
        engine, storage = _make_storage(tmp_path)
        await storage.create_table()
        asset = "app.acme.example/mixed.js"
        discarded = _endpoint(
            host="app.acme.example", path_template="/api/mixed/discarded",
            source_asset=asset, bundle_offset=100,
        )
        visible = _endpoint(
            host="app.acme.example", path_template="/api/mixed/visible",
            source_asset=asset, bundle_offset=200,
        )
        mixed_slice = _slice(text=HIDDEN_SLICE_TEXT, sha1="sha1-mixed", score=99, asset=asset)
        other_slice = _slice(
            text=SLICE_TEXT, sha1="sha1-other", score=10,
            asset="app.acme.example/other.js",
        )
        client = FakeLLMClient().push(_annotation())

        result = await enrich_with_llm(
            [mixed_slice, other_slice],
            endpoints=[discarded, visible],
            boundaries=[],
            storage=storage,
            use_llm=True,
            max_llm_slices=1,
            llm_client=client,
            is_discarded=lambda entry: entry.path_template == "/api/mixed/discarded",
        )

        assert result.llm_status == "ok"
        # Not demoted: the higher-scored mixed slice takes the only slot.
        assert len(client.calls) == 1
        assert HIDDEN_SLICE_TEXT in client.calls[0].messages[-1].content
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_slice_with_no_owned_endpoint_is_not_demoted_by_the_predicate(self, tmp_path):
        engine, storage = _make_storage(tmp_path)
        await storage.create_table()
        visible = _endpoint(
            host="app.acme.example", path_template="/api/admin/panel",
            source_asset="app.acme.example/other.js", bundle_offset=100,
        )
        empty_slice = _slice(
            text=HIDDEN_SLICE_TEXT, sha1="sha1-empty", score=99,
            asset="app.acme.example/empty.js",
        )
        visible_slice = _slice(
            text=SLICE_TEXT, sha1="sha1-visible", score=10,
            asset="app.acme.example/other.js",
        )
        client = FakeLLMClient().push(_annotation())

        result = await enrich_with_llm(
            [empty_slice, visible_slice],
            endpoints=[visible],
            boundaries=[],
            storage=storage,
            use_llm=True,
            max_llm_slices=1,
            llm_client=client,
            is_discarded=lambda entry: True,
        )

        assert result.llm_status == "ok"
        assert len(client.calls) == 1
        assert HIDDEN_SLICE_TEXT in client.calls[0].messages[-1].content
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_none_predicate_keeps_the_old_selection(self, tmp_path):
        engine, storage = _make_storage(tmp_path)
        await storage.create_table()
        endpoint = _endpoint(
            host="app.acme.example", path_template="/static/chunk-1.js",
            source_asset="app.acme.example/app.js", bundle_offset=100,
        )
        discarded_slice = _slice(
            text=HIDDEN_SLICE_TEXT, sha1="sha1-discarded", score=99,
            asset="app.acme.example/app.js",
        )
        other_slice = _slice(
            text=SLICE_TEXT, sha1="sha1-other", score=10,
            asset="app.acme.example/other.js",
        )
        client = FakeLLMClient().push(_annotation())

        result = await enrich_with_llm(
            [discarded_slice, other_slice],
            endpoints=[endpoint],
            boundaries=[],
            storage=storage,
            use_llm=True,
            max_llm_slices=1,
            llm_client=client,
        )

        assert result.llm_status == "ok"
        assert len(client.calls) == 1
        assert HIDDEN_SLICE_TEXT in client.calls[0].messages[-1].content
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_cached_annotation_of_a_discarded_slice_is_kept(self, tmp_path):
        engine, storage = _make_storage(tmp_path)
        await storage.create_table()
        cached = SliceSemanticAnnotation(
            inferred_gates=["operator"],
            sink_tags=[],
            contract_note="Kept note from an earlier run",
            risk_upgrade="none",
        )
        await storage.put_cached_slice_annotation(
            "sha1-discarded", "default", cached.model_dump()
        )
        discarded = _endpoint(
            host="app.acme.example", path_template="/static/chunk-1.js",
            source_asset="app.acme.example/app.js", bundle_offset=100,
        )
        visible = _endpoint(
            host="app.acme.example", path_template="/api/admin/panel",
            source_asset="app.acme.example/other.js", bundle_offset=100,
        )
        discarded_slice = _slice(
            text=HIDDEN_SLICE_TEXT, sha1="sha1-discarded", score=99,
            asset="app.acme.example/app.js",
        )
        visible_slice = _slice(
            text=SLICE_TEXT, sha1="sha1-visible", score=10,
            asset="app.acme.example/other.js",
        )
        client = FakeLLMClient().push(_annotation())

        result = await enrich_with_llm(
            [discarded_slice, visible_slice],
            endpoints=[discarded, visible],
            boundaries=[],
            storage=storage,
            use_llm=True,
            max_llm_slices=2,
            llm_client=client,
            is_discarded=lambda entry: entry.path_template == "/static/chunk-1.js",
        )

        assert result.llm_status == "ok"
        # Visible slice first (stage one), discarded last (leftover budget);
        # the cached annotation is applied, only the visible one is queried.
        assert (result.slices_considered, result.slices_queried, result.slices_from_cache) == (2, 1, 1)
        assert len(client.calls) == 1
        assert SLICE_TEXT in client.calls[0].messages[-1].content
        assert discarded.semantic_notes == "Kept note from an earlier run"
        await engine.dispose()
