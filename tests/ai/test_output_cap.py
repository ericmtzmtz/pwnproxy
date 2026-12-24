"""Output-cap contract (Bug B): a provider stopping AT max_tokens.

Covers: ``response_hit_cap`` detects ``finish_reason="length"`` (authoritative)
and falls back to the token-count heuristic ONLY when no finish reason was
reported; ``generate_structured`` raises ``LLMOutputTruncated`` instead of
burning a schema retry on an answer that can never grow (zero retries), while
a capped-but-VALID answer is still returned and normal stop-retries are
untouched; and every provider adapter captures the wire-level stop signal into
``LLMResponse.finish_reason`` (OpenAI passthrough, Anthropic ``max_tokens``
normalized to ``length``, Ollama ``done_reason``).
"""

from __future__ import annotations

import httpx
import pytest
from pydantic import BaseModel

from pwnproxy.ai.llm.client import UnifiedLLMClient
from pwnproxy.ai.llm.errors import LLMOutputTruncated
from pwnproxy.ai.llm.models import LLMMessage, LLMRequest, LLMResponse, response_hit_cap
from pwnproxy.ai.llm.providers.anthropic import AnthropicProvider
from pwnproxy.ai.llm.providers.ollama import OllamaProvider
from pwnproxy.ai.llm.providers.openai import OpenAIProvider


class Out(BaseModel):
    answer: int


class ScriptedProvider:
    """Duck-typed provider double returning scripted responses; records calls."""

    name = "scripted"

    def __init__(self, responses: list[LLMResponse]):
        self.responses = list(responses)
        self.requests: list[LLMRequest] = []

    async def generate(self, request: LLMRequest, http):  # noqa: ANN001 - client contract
        self.requests.append(request)
        return self.responses.pop(0)


def _client(provider: ScriptedProvider) -> UnifiedLLMClient:
    return UnifiedLLMClient(providers={provider.name: provider}, chain=[provider.name])


def _req(max_tokens: int = 64) -> LLMRequest:
    return LLMRequest(
        messages=[LLMMessage(role="user", content="give me json")], max_tokens=max_tokens
    )


def _resp(text: str, *, finish_reason: str = "", output_tokens: int = 10) -> LLMResponse:
    return LLMResponse(
        text=text, provider="scripted", model="m", finish_reason=finish_reason,
        output_tokens=output_tokens,
    )


class TestResponseHitCap:
    def test_finish_reason_length_is_a_cap(self):
        assert response_hit_cap(_resp("", finish_reason="length"), 2048) is True

    def test_token_count_at_cap_without_finish_reason(self):
        assert response_hit_cap(_resp("", output_tokens=2048), 2048) is True

    def test_reported_stop_never_triggers_the_token_heuristic(self):
        # A natural stop exactly at the cap is NOT a truncation when the
        # provider told us so: the finish reason is authoritative.
        assert response_hit_cap(_resp("", finish_reason="stop", output_tokens=2048), 2048) is False

    def test_below_cap_does_not_trigger(self):
        assert response_hit_cap(_resp("", output_tokens=100), 2048) is False


class TestGenerateStructuredCap:
    @pytest.mark.asyncio
    async def test_capped_invalid_answer_raises_without_schema_retry(self):
        provider = ScriptedProvider([_resp('{"answer": 12', finish_reason="length", output_tokens=64)])
        client = _client(provider)
        with pytest.raises(LLMOutputTruncated):
            await client.generate_structured(_req(), Out)
        assert len(provider.requests) == 1  # zero schema retries for a capped call

    @pytest.mark.asyncio
    async def test_capped_but_valid_answer_is_still_returned(self):
        provider = ScriptedProvider([_resp('{"answer": 5}', finish_reason="length", output_tokens=64)])
        client = _client(provider)
        parsed, _ = await client.generate_structured(_req(), Out)
        assert parsed.answer == 5
        assert len(provider.requests) == 1

    @pytest.mark.asyncio
    async def test_normal_invalid_answer_still_retries_once(self):
        provider = ScriptedProvider(
            [
                _resp("not json", finish_reason="stop"),
                _resp('{"answer": 7}', finish_reason="stop"),
            ]
        )
        client = _client(provider)
        parsed, _ = await client.generate_structured(_req(), Out)
        assert parsed.answer == 7
        assert len(provider.requests) == 2

    @pytest.mark.asyncio
    async def test_retry_that_hits_the_cap_raises_truncated(self):
        provider = ScriptedProvider(
            [
                _resp("nope", finish_reason="stop"),
                _resp('{"answer":', finish_reason="length", output_tokens=64),
            ]
        )
        client = _client(provider)
        with pytest.raises(LLMOutputTruncated):
            await client.generate_structured(_req(), Out)
        assert len(provider.requests) == 2  # first try + one retry, no further


def _http_with(payload: dict) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.MockTransport(lambda req: httpx.Response(200, json=payload)))


class TestProvidersCaptureFinishReason:
    @pytest.mark.asyncio
    async def test_openai_adapter_passes_through_finish_reason(self):
        http = _http_with(
            {"choices": [{"message": {"content": "{}"}, "finish_reason": "length"}], "usage": {}}
        )
        provider = OpenAIProvider(api_key="k", base_url="http://openai.test")
        resp = await provider.generate(_req(), http)
        assert resp.finish_reason == "length"
        await http.aclose()

    @pytest.mark.asyncio
    async def test_anthropic_max_tokens_stop_reason_maps_to_length(self):
        http = _http_with(
            {"content": [{"type": "text", "text": "{}"}], "stop_reason": "max_tokens", "usage": {}}
        )
        provider = AnthropicProvider(api_key="k", base_url="http://anthropic.test")
        resp = await provider.generate(_req(), http)
        assert resp.finish_reason == "length"
        await http.aclose()

    @pytest.mark.asyncio
    async def test_ollama_done_reason_is_captured(self):
        http = _http_with({"message": {"content": "{}"}, "done": True, "done_reason": "length"})
        provider = OllamaProvider(base_url="http://ollama.test")
        resp = await provider.generate(_req(), http)
        assert resp.finish_reason == "length"
        await http.aclose()
