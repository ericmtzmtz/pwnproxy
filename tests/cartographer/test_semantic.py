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


def _slice(text: str = SLICE_TEXT, sha1: str = "sha1-a", score: int = 10) -> SliceRecord:
    return SliceRecord(slice_sha1=sha1, score=score, text=text, source_asset="app.js")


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
    }
    data.update(overrides)
    return EndpointEntry(**data)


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