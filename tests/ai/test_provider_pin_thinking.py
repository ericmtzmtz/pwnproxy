"""LLMRequest.provider pin + effort/thinking wire payloads per provider (tasks 1.2, 1.5b).

Only ``httpx.MockTransport`` (no real network). Covers:

- A: a request with ``provider`` set reaches ONLY that provider; its failure
  (error, timeout, open circuit, provider unknown to the client) ends the call
  with that provider named and sends zero requests to every other provider.
  Without ``provider`` the existing chain behavior is byte-identical.
- B: ``effort`` (``reasoning_effort`` of the request model suffix / provider
  setting) and ``thinking`` are mapped to each provider's documented wire
  field: OpenRouter ``reasoning`` map, DeepSeek ``thinking.type`` /
  ``reasoning_effort`` mapping, OpenAI-compatible ``reasoning_effort``,
  Anthropic ``output_config.effort`` + ``thinking.type``, Ollama ``think``.
  A value that cannot be expressed is NOT sent and a warning is logged
  without prompt content. ``thinking=None`` sends nothing.
"""
from __future__ import annotations

import json
import logging

import httpx
import pytest
from pydantic import ValidationError

from pwnproxy.ai.llm.client import UnifiedLLMClient
from pwnproxy.ai.llm.errors import LLMTimeout, LLMUnavailable
from pwnproxy.ai.llm.models import LLMMessage, LLMRequest
from pwnproxy.ai.llm.providers.anthropic import AnthropicProvider
from pwnproxy.ai.llm.providers.ollama import OllamaProvider
from pwnproxy.ai.llm.providers.openai import OpenAIProvider

BASE_MESSAGES = [{"role": "user", "content": "prompt-body"}]
BASE_TEMPERATURE = 0.2
BASE_MAX_TOKENS = 2048


def _req(
    *,
    model: str | None = None,
    provider: str | None = None,
    thinking: str | None = None,
    effort: str | None = None,
) -> LLMRequest:
    return LLMRequest(
        messages=[LLMMessage(role="user", content="prompt-body")],
        model=model,
        provider=provider,
        thinking=thinking,  # type: ignore[arg-type]
        effort=effort,  # type: ignore[arg-type]
    )


class _RecordingProvider:
    """Fake provider recording every call and answering/raising as told."""

    def __init__(self, name: str, *, fail: Exception | None = None, answer: str = "ok"):
        self.name = name
        self.fail = fail
        self.answer = answer
        self.calls = 0

    async def generate(self, request, http):  # noqa: ARG002 - same signature as Provider
        from pwnproxy.ai.llm.models import LLMResponse

        self.calls += 1
        if self.fail is not None:
            raise self.fail
        return LLMResponse(text=self.answer, provider=self.name, model=request.model or "m")


class TestProviderPin:
    @pytest.mark.asyncio
    async def test_pinned_request_reaches_only_that_provider(self):
        openai = _RecordingProvider("openai")
        anthropic = _RecordingProvider("anthropic")
        ollama = _RecordingProvider("ollama")
        client = UnifiedLLMClient(
            providers={"openai": openai, "anthropic": anthropic, "ollama": ollama},
            chain=["openai", "anthropic", "ollama"],
        )
        resp = await client.generate(_req(provider="anthropic", model="claude-x"))
        assert (resp.provider, openai.calls, anthropic.calls, ollama.calls) == (
            "anthropic",
            0,
            1,
            0,
        )
        await client.aclose()

    @pytest.mark.asyncio
    async def test_pinned_provider_failure_touches_no_other_provider(self):
        openai = _RecordingProvider("openai")
        anthropic = _RecordingProvider("anthropic", fail=LLMUnavailable("anthropic", "boom"))
        ollama = _RecordingProvider("ollama")
        client = UnifiedLLMClient(
            providers={"openai": openai, "anthropic": anthropic, "ollama": ollama},
            chain=["openai", "anthropic", "ollama"],
        )
        with pytest.raises(LLMUnavailable) as ei:
            await client.generate(_req(provider="anthropic", model="claude-x"))
        assert (str(ei.value), openai.calls, anthropic.calls, ollama.calls) == (
            "boom",
            0,
            1,
            0,
        )
        await client.aclose()

    @pytest.mark.asyncio
    async def test_pinned_provider_timeout_touches_no_other_provider(self):
        openai = _RecordingProvider("openai")
        anthropic = _RecordingProvider("anthropic", fail=LLMTimeout("anthropic"))
        client = UnifiedLLMClient(
            providers={"openai": openai, "anthropic": anthropic},
            chain=["openai", "anthropic"],
        )
        with pytest.raises(LLMTimeout):
            await client.generate(_req(provider="anthropic", model="claude-x"))
        assert (openai.calls, anthropic.calls) == (0, 1)
        await client.aclose()

    @pytest.mark.asyncio
    async def test_pinned_provider_with_open_circuit_fails_without_touching_anyone(self):
        openai = _RecordingProvider("openai")
        anthropic = _RecordingProvider("anthropic")
        client = UnifiedLLMClient(
            providers={"openai": openai, "anthropic": anthropic},
            chain=["openai", "anthropic"],
            circuit_threshold=1,
            cooldown_s=60.0,
        )
        client.circuit.record_failure("anthropic")
        assert client.circuit.is_open("anthropic") is True
        with pytest.raises(LLMUnavailable) as ei:
            await client.generate(_req(provider="anthropic", model="claude-x"))
        assert ("anthropic" in str(ei.value), openai.calls, anthropic.calls) == (True, 0, 0)
        await client.aclose()

    @pytest.mark.asyncio
    async def test_pinned_provider_unknown_to_the_client_fails_naming_it(self):
        openai = _RecordingProvider("openai")
        client = UnifiedLLMClient(providers={"openai": openai}, chain=["openai"])
        with pytest.raises(LLMUnavailable) as ei:
            await client.generate(_req(provider="anthropic", model="claude-x"))
        assert (str(ei.value), openai.calls) == (
            "pinned provider 'anthropic' is not configured",
            0,
        )
        await client.aclose()

    @pytest.mark.asyncio
    async def test_without_provider_the_chain_still_falls_back(self):
        openai = _RecordingProvider("openai", fail=LLMUnavailable("openai", "down"))
        anthropic = _RecordingProvider("anthropic", answer="from anthropic")
        client = UnifiedLLMClient(
            providers={"openai": openai, "anthropic": anthropic},
            chain=["openai", "anthropic"],
        )
        resp = await client.generate(_req(model="claude-x"))
        assert (resp.text, openai.calls, anthropic.calls) == ("from anthropic", 1, 1)
        await client.aclose()

    @pytest.mark.asyncio
    async def test_without_provider_the_chain_still_works_on_the_first_provider(self):
        openai = _RecordingProvider("openai", answer="from openai")
        anthropic = _RecordingProvider("anthropic")
        client = UnifiedLLMClient(
            providers={"openai": openai, "anthropic": anthropic},
            chain=["openai", "anthropic"],
        )
        resp = await client.generate(_req())
        assert (resp.text, openai.calls, anthropic.calls) == ("from openai", 1, 0)
        await client.aclose()

    def test_request_defaults_preserve_the_old_shape(self):
        req = LLMRequest(messages=[LLMMessage(role="user", content="hi")])
        assert (req.provider, req.thinking) == (None, None)


def _openai_handler(seen: dict, *, status: int = 200, body: dict | None = None):
    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["payload"] = json.loads(request.content)
        if status != 200:
            return httpx.Response(status, json=body or {"error": "x"})
        return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}]})

    return handler


class TestRequestEffortField:
    def test_defaults_are_none_and_effort_validates(self):
        req = LLMRequest(messages=[LLMMessage(role="user", content="hi")])
        assert (req.provider, req.thinking, req.effort) == (None, None, None)
        assert _req(effort="minimal").effort == "minimal"
        with pytest.raises(ValidationError):
            LLMRequest(messages=[LLMMessage(role="user", content="hi")], effort="max")  # type: ignore[arg-type]


class TestOpenAIThinkingAndEffort:
    @pytest.mark.asyncio
    async def test_openrouter_thinking_on_sends_reasoning_enabled(self):
        seen: dict = {}
        provider = OpenAIProvider(
            model="qwen/qwen4-35b-a3b", api_key="sk-x", base_url="https://openrouter.ai/api/v1"
        )
        async with httpx.AsyncClient(transport=httpx.MockTransport(_openai_handler(seen))) as http:
            await provider.generate(_req(thinking="on"), http)
        assert seen["payload"] == {
            "model": "qwen/qwen4-35b-a3b",
            "messages": BASE_MESSAGES,
            "temperature": BASE_TEMPERATURE,
            "max_tokens": BASE_MAX_TOKENS,
            "reasoning": {"enabled": True},
        }

    @pytest.mark.asyncio
    async def test_openrouter_thinking_off_sends_reasoning_disabled(self):
        seen: dict = {}
        provider = OpenAIProvider(
            model="qwen/qwen4-35b-a3b", api_key="sk-x", base_url="https://openrouter.ai/api/v1"
        )
        async with httpx.AsyncClient(transport=httpx.MockTransport(_openai_handler(seen))) as http:
            await provider.generate(_req(thinking="off"), http)
        assert seen["payload"] == {
            "model": "qwen/qwen4-35b-a3b",
            "messages": BASE_MESSAGES,
            "temperature": BASE_TEMPERATURE,
            "max_tokens": BASE_MAX_TOKENS,
            "reasoning": {"enabled": False},
        }

    @pytest.mark.asyncio
    async def test_openrouter_explicit_effort_wins_over_suffix_and_config(self):
        seen: dict = {}
        provider = OpenAIProvider(
            model="qwen/qwen4-35b-a3b#high",
            api_key="sk-x",
            base_url="https://openrouter.ai/api/v1",
        )
        async with httpx.AsyncClient(transport=httpx.MockTransport(_openai_handler(seen))) as http:
            await provider.generate(_req(effort="xhigh"), http)
        assert seen["payload"] == {
            "model": "qwen/qwen4-35b-a3b",
            "messages": BASE_MESSAGES,
            "temperature": BASE_TEMPERATURE,
            "max_tokens": BASE_MAX_TOKENS,
            "reasoning": {"effort": "xhigh"},
        }

    @pytest.mark.asyncio
    async def test_openrouter_explicit_effort_wins_over_config_only(self):
        seen: dict = {}
        provider = OpenAIProvider(
            model="qwen/qwen4-35b-a3b",
            api_key="sk-x",
            base_url="https://openrouter.ai/api/v1",
            reasoning_effort="low",
        )
        async with httpx.AsyncClient(transport=httpx.MockTransport(_openai_handler(seen))) as http:
            await provider.generate(_req(effort="xhigh"), http)
        assert seen["payload"] == {
            "model": "qwen/qwen4-35b-a3b",
            "messages": BASE_MESSAGES,
            "temperature": BASE_TEMPERATURE,
            "max_tokens": BASE_MAX_TOKENS,
            "reasoning": {"effort": "xhigh"},
        }

    @pytest.mark.asyncio
    async def test_openrouter_explicit_effort_and_thinking_on_both_sent(self):
        seen: dict = {}
        provider = OpenAIProvider(
            model="qwen/qwen4-35b-a3b", api_key="sk-x", base_url="https://openrouter.ai/api/v1"
        )
        async with httpx.AsyncClient(transport=httpx.MockTransport(_openai_handler(seen))) as http:
            await provider.generate(_req(effort="high", thinking="on"), http)
        assert seen["payload"] == {
            "model": "qwen/qwen4-35b-a3b",
            "messages": BASE_MESSAGES,
            "temperature": BASE_TEMPERATURE,
            "max_tokens": BASE_MAX_TOKENS,
            "reasoning": {"effort": "high", "enabled": True},
        }

    @pytest.mark.asyncio
    async def test_openrouter_thinking_off_wins_over_effort(self, caplog):
        seen: dict = {}
        provider = OpenAIProvider(
            model="qwen/qwen4-35b-a3b", api_key="sk-x", base_url="https://openrouter.ai/api/v1"
        )
        with caplog.at_level(logging.WARNING):
            async with httpx.AsyncClient(
                transport=httpx.MockTransport(_openai_handler(seen))
            ) as http:
                await provider.generate(_req(effort="high", thinking="off"), http)
        # thinking=off wins: the contradictory effort is not sent at all.
        assert seen["payload"] == {
            "model": "qwen/qwen4-35b-a3b",
            "messages": BASE_MESSAGES,
            "temperature": BASE_TEMPERATURE,
            "max_tokens": BASE_MAX_TOKENS,
            "reasoning": {"enabled": False},
        }

    @pytest.mark.asyncio
    async def test_openrouter_thinking_on_wins_over_effort_none(self):
        seen: dict = {}
        provider = OpenAIProvider(
            model="qwen/qwen4-35b-a3b", api_key="sk-x", base_url="https://openrouter.ai/api/v1"
        )
        async with httpx.AsyncClient(transport=httpx.MockTransport(_openai_handler(seen))) as http:
            await provider.generate(_req(effort="none", thinking="on"), http)
        assert seen["payload"] == {
            "model": "qwen/qwen4-35b-a3b",
            "messages": BASE_MESSAGES,
            "temperature": BASE_TEMPERATURE,
            "max_tokens": BASE_MAX_TOKENS,
            "reasoning": {"enabled": True},
        }

    @pytest.mark.asyncio
    async def test_deepseek_thinking_uses_its_type_field(self):
        seen: dict = {}
        provider = OpenAIProvider(
            model="deepseek-chat", api_key="sk-x", base_url="https://api.deepseek.com/v1"
        )
        async with httpx.AsyncClient(transport=httpx.MockTransport(_openai_handler(seen))) as http:
            await provider.generate(_req(thinking="on"), http)
        assert seen["payload"] == {
            "model": "deepseek-chat",
            "messages": BASE_MESSAGES,
            "temperature": BASE_TEMPERATURE,
            "max_tokens": BASE_MAX_TOKENS,
            "thinking": {"type": "enabled"},
        }

    @pytest.mark.asyncio
    async def test_deepseek_thinking_off_disables(self):
        seen: dict = {}
        provider = OpenAIProvider(
            model="deepseek-chat", api_key="sk-x", base_url="https://api.deepseek.com/v1"
        )
        async with httpx.AsyncClient(transport=httpx.MockTransport(_openai_handler(seen))) as http:
            await provider.generate(_req(thinking="off"), http)
        assert seen["payload"] == {
            "model": "deepseek-chat",
            "messages": BASE_MESSAGES,
            "temperature": BASE_TEMPERATURE,
            "max_tokens": BASE_MAX_TOKENS,
            "thinking": {"type": "disabled"},
        }

    @pytest.mark.asyncio
    @pytest.mark.parametrize("effort", ["low", "high"])
    async def test_deepseek_native_effort_levels_are_sent_verbatim(self, effort):
        seen: dict = {}
        provider = OpenAIProvider(
            model="deepseek-chat", api_key="sk-x", base_url="https://api.deepseek.com/v1"
        )
        async with httpx.AsyncClient(transport=httpx.MockTransport(_openai_handler(seen))) as http:
            await provider.generate(_req(effort=effort), http)
        assert seen["payload"] == {
            "model": "deepseek-chat",
            "messages": BASE_MESSAGES,
            "temperature": BASE_TEMPERATURE,
            "max_tokens": BASE_MAX_TOKENS,
            "reasoning_effort": effort,
        }

    @pytest.mark.asyncio
    async def test_deepseek_none_uses_its_documented_thinking_off_switch(self):
        seen: dict = {}
        provider = OpenAIProvider(
            model="deepseek-chat", api_key="sk-x", base_url="https://api.deepseek.com/v1"
        )
        async with httpx.AsyncClient(transport=httpx.MockTransport(_openai_handler(seen))) as http:
            await provider.generate(_req(effort="none"), http)
        assert seen["payload"] == {
            "model": "deepseek-chat",
            "messages": BASE_MESSAGES,
            "temperature": BASE_TEMPERATURE,
            "max_tokens": BASE_MAX_TOKENS,
            "thinking": {"type": "disabled"},
        }

    @pytest.mark.asyncio
    @pytest.mark.parametrize("effort", ["minimal", "medium", "xhigh"])
    async def test_deepseek_non_native_effort_is_not_translated_and_warns(self, effort, caplog):
        seen: dict = {}
        provider = OpenAIProvider(
            model="deepseek-chat", api_key="sk-x", base_url="https://api.deepseek.com/v1"
        )
        with caplog.at_level(logging.WARNING):
            async with httpx.AsyncClient(
                transport=httpx.MockTransport(_openai_handler(seen))
            ) as http:
                await provider.generate(_req(effort=effort), http)
        # No silent translation: a level DeepSeek does not take natively is
        # left out (never mapped to low/high) and a warning names it.
        assert seen["payload"] == {
            "model": "deepseek-chat",
            "messages": BASE_MESSAGES,
            "temperature": BASE_TEMPERATURE,
            "max_tokens": BASE_MAX_TOKENS,
        }
        assert any(effort in r.getMessage() for r in caplog.records)
        assert "prompt-body" not in " ".join(r.getMessage() for r in caplog.records)

    @pytest.mark.asyncio
    async def test_deepseek_legacy_config_effort_keeps_old_behavior(self):
        # No explicit request.effort/thinking: the legacy path sends the old
        # top-level ``reasoning_effort`` untouched (byte-identical to master).
        seen: dict = {}
        provider = OpenAIProvider(
            model="deepseek-chat",
            api_key="sk-x",
            base_url="https://api.deepseek.com/v1",
            reasoning_effort="xhigh",
        )
        async with httpx.AsyncClient(transport=httpx.MockTransport(_openai_handler(seen))) as http:
            await provider.generate(_req(), http)
        assert seen["payload"] == {
            "model": "deepseek-chat",
            "messages": BASE_MESSAGES,
            "temperature": BASE_TEMPERATURE,
            "max_tokens": BASE_MAX_TOKENS,
            "reasoning_effort": "xhigh",
        }

    @pytest.mark.asyncio
    async def test_generic_openai_effort_goes_to_reasoning_effort(self):
        seen: dict = {}
        provider = OpenAIProvider(
            model="gpt-4o-mini", api_key="sk-x", base_url="https://api.openai.com/v1"
        )
        async with httpx.AsyncClient(transport=httpx.MockTransport(_openai_handler(seen))) as http:
            await provider.generate(_req(effort="low"), http)
        assert seen["payload"] == {
            "model": "gpt-4o-mini",
            "messages": BASE_MESSAGES,
            "temperature": BASE_TEMPERATURE,
            "max_tokens": BASE_MAX_TOKENS,
            "reasoning_effort": "low",
        }

    @pytest.mark.asyncio
    async def test_openrouter_legacy_config_effort_still_sent_with_thinking_on(self):
        # Point 1 + 4: no explicit effort, legacy config effort behaves as in
        # master; an explicit thinking="on" is merged into the reasoning map.
        seen: dict = {}
        provider = OpenAIProvider(
            model="qwen/qwen4-35b-a3b",
            api_key="sk-x",
            base_url="https://openrouter.ai/api/v1",
            reasoning_effort="high",
        )
        async with httpx.AsyncClient(transport=httpx.MockTransport(_openai_handler(seen))) as http:
            await provider.generate(_req(thinking="on"), http)
        assert seen["payload"] == {
            "model": "qwen/qwen4-35b-a3b",
            "messages": BASE_MESSAGES,
            "temperature": BASE_TEMPERATURE,
            "max_tokens": BASE_MAX_TOKENS,
            "reasoning": {"effort": "high", "enabled": True},
        }

    @pytest.mark.asyncio
    async def test_openrouter_thinking_off_suppresses_legacy_config_effort(self):
        # Point 4: thinking="off" wins over a legacy config effort (not sent).
        seen: dict = {}
        provider = OpenAIProvider(
            model="qwen/qwen4-35b-a3b",
            api_key="sk-x",
            base_url="https://openrouter.ai/api/v1",
            reasoning_effort="high",
        )
        async with httpx.AsyncClient(transport=httpx.MockTransport(_openai_handler(seen))) as http:
            await provider.generate(_req(thinking="off"), http)
        assert seen["payload"] == {
            "model": "qwen/qwen4-35b-a3b",
            "messages": BASE_MESSAGES,
            "temperature": BASE_TEMPERATURE,
            "max_tokens": BASE_MAX_TOKENS,
            "reasoning": {"enabled": False},
        }

    @pytest.mark.asyncio
    async def test_generic_openai_compatible_warns_for_thinking_and_sends_nothing(self, caplog):
        seen: dict = {}
        provider = OpenAIProvider(
            model="gpt-4o-mini", api_key="sk-x", base_url="https://api.openai.com/v1"
        )
        with caplog.at_level(logging.WARNING):
            async with httpx.AsyncClient(
                transport=httpx.MockTransport(_openai_handler(seen))
            ) as http:
                await provider.generate(_req(thinking="on"), http)
        assert seen["payload"] == {
            "model": "gpt-4o-mini",
            "messages": BASE_MESSAGES,
            "temperature": BASE_TEMPERATURE,
            "max_tokens": BASE_MAX_TOKENS,
        }
        assert any("thinking" in r.getMessage() for r in caplog.records)
        assert "prompt-body" not in " ".join(r.getMessage() for r in caplog.records)

    @pytest.mark.asyncio
    async def test_generic_openai_compatible_has_no_thinking_value(self, caplog):
        # A generic compatible host has no documented on/off switch: even an
        # explicit thinking="off" is not sent and warns.
        seen: dict = {}
        provider = OpenAIProvider(
            model="gpt-4o-mini", api_key="sk-x", base_url="https://compatible.example.test/v1"
        )
        with caplog.at_level(logging.WARNING):
            async with httpx.AsyncClient(
                transport=httpx.MockTransport(_openai_handler(seen))
            ) as http:
                await provider.generate(_req(thinking="off"), http)
        assert seen["payload"] == {
            "model": "gpt-4o-mini",
            "messages": BASE_MESSAGES,
            "temperature": BASE_TEMPERATURE,
            "max_tokens": BASE_MAX_TOKENS,
        }
        assert any("thinking" in r.getMessage() for r in caplog.records)

    @pytest.mark.asyncio
    async def test_wafer_effort_goes_to_reasoning_effort_and_thinking_to_type(self):
        seen: dict = {}
        provider = OpenAIProvider(
            model="GLM-5.3", api_key="sk-x", base_url="https://pass.wafer.ai/v1"
        )
        async with httpx.AsyncClient(transport=httpx.MockTransport(_openai_handler(seen))) as http:
            await provider.generate(_req(effort="high", thinking="on"), http)
        assert seen["payload"] == {
            "model": "GLM-5.3",
            "messages": BASE_MESSAGES,
            "temperature": BASE_TEMPERATURE,
            "max_tokens": BASE_MAX_TOKENS,
            "reasoning_effort": "high",
            "thinking": {"type": "enabled"},
        }

    @pytest.mark.asyncio
    async def test_wafer_thinking_off_wins_over_effort(self):
        seen: dict = {}
        provider = OpenAIProvider(
            model="GLM-5.3", api_key="sk-x", base_url="https://pass.wafer.ai/v1"
        )
        async with httpx.AsyncClient(transport=httpx.MockTransport(_openai_handler(seen))) as http:
            await provider.generate(_req(effort="medium", thinking="off"), http)
        assert seen["payload"] == {
            "model": "GLM-5.3",
            "messages": BASE_MESSAGES,
            "temperature": BASE_TEMPERATURE,
            "max_tokens": BASE_MAX_TOKENS,
            "thinking": {"type": "disabled"},
        }

    @pytest.mark.asyncio
    async def test_service_is_detected_by_host_not_substring(self):
        # ``openrouter.ai.evil.test`` is NOT OpenRouter: an explicit effort
        # uses the generic OpenAI-compatible field, never the reasoning map.
        seen: dict = {}
        provider = OpenAIProvider(
            model="qwen/qwen4-35b-a3b",
            api_key="sk-x",
            base_url="https://openrouter.ai.evil.test/v1",
        )
        async with httpx.AsyncClient(transport=httpx.MockTransport(_openai_handler(seen))) as http:
            await provider.generate(_req(effort="high"), http)
        assert seen["payload"] == {
            "model": "qwen/qwen4-35b-a3b",
            "messages": BASE_MESSAGES,
            "temperature": BASE_TEMPERATURE,
            "max_tokens": BASE_MAX_TOKENS,
            "reasoning_effort": "high",
        }

    @pytest.mark.asyncio
    async def test_explicit_thinking_on_suppresses_an_inherited_legacy_effort_of_none(self):
        # Bug B (31-dic-2026): an explicit thinking="on" is the highest
        # priority; an inherited legacy effort of "none" (suffix or config)
        # must not be sent as reasoning_effort:"none" next to thinking enabled.
        for provider_kwargs, model_arg in (
            ({}, "deepseek-chat#none"),
            ({"reasoning_effort": "none"}, "deepseek-chat"),
        ):
            seen: dict = {}
            provider = OpenAIProvider(
                model=model_arg,
                api_key="sk-x",
                base_url="https://api.deepseek.com/v1",
                **provider_kwargs,
            )
            async with httpx.AsyncClient(
                transport=httpx.MockTransport(_openai_handler(seen))
            ) as http:
                await provider.generate(_req(thinking="on"), http)
            assert seen["payload"] == {
                "model": "deepseek-chat",
                "messages": BASE_MESSAGES,
                "temperature": BASE_TEMPERATURE,
                "max_tokens": BASE_MAX_TOKENS,
                "thinking": {"type": "enabled"},
            }

    @pytest.mark.asyncio
    async def test_explicit_thinking_on_suppresses_an_inherited_wafer_effort_of_none(self):
        for provider_kwargs, model_arg in (
            ({}, "GLM-5.3#none"),
            ({"reasoning_effort": "none"}, "GLM-5.3"),
        ):
            seen: dict = {}
            provider = OpenAIProvider(
                model=model_arg,
                api_key="sk-x",
                base_url="https://pass.wafer.ai/v1",
                **provider_kwargs,
            )
            async with httpx.AsyncClient(
                transport=httpx.MockTransport(_openai_handler(seen))
            ) as http:
                await provider.generate(_req(thinking="on"), http)
            assert seen["payload"] == {
                "model": "GLM-5.3",
                "messages": BASE_MESSAGES,
                "temperature": BASE_TEMPERATURE,
                "max_tokens": BASE_MAX_TOKENS,
                "thinking": {"type": "enabled"},
            }

    @pytest.mark.asyncio
    async def test_explicit_thinking_on_suppresses_an_inherited_openrouter_effort_of_none(self):
        seen: dict = {}
        provider = OpenAIProvider(
            model="qwen/qwen4-35b-a3b",
            api_key="sk-x",
            base_url="https://openrouter.ai/api/v1",
            reasoning_effort="none",
        )
        async with httpx.AsyncClient(transport=httpx.MockTransport(_openai_handler(seen))) as http:
            await provider.generate(_req(thinking="on"), http)
        assert seen["payload"] == {
            "model": "qwen/qwen4-35b-a3b",
            "messages": BASE_MESSAGES,
            "temperature": BASE_TEMPERATURE,
            "max_tokens": BASE_MAX_TOKENS,
            "reasoning": {"enabled": True},
        }

    @pytest.mark.asyncio
    async def test_explicit_thinking_on_still_merges_a_legacy_effort_that_does_not_contradict(
        self,
    ):
        # The suppression is only for the contradictory "none": any other
        # inherited legacy effort keeps merging with thinking="on".
        seen: dict = {}
        provider = OpenAIProvider(
            model="deepseek-chat",
            api_key="sk-x",
            base_url="https://api.deepseek.com/v1",
            reasoning_effort="high",
        )
        async with httpx.AsyncClient(transport=httpx.MockTransport(_openai_handler(seen))) as http:
            await provider.generate(_req(thinking="on"), http)
        assert seen["payload"] == {
            "model": "deepseek-chat",
            "messages": BASE_MESSAGES,
            "temperature": BASE_TEMPERATURE,
            "max_tokens": BASE_MAX_TOKENS,
            "reasoning_effort": "high",
            "thinking": {"type": "enabled"},
        }

    @pytest.mark.asyncio
    async def test_no_effort_no_thinking_is_byte_identical_to_before(self):
        seen: dict = {}
        provider = OpenAIProvider(model="gpt-4o-mini", api_key="sk-x")
        async with httpx.AsyncClient(transport=httpx.MockTransport(_openai_handler(seen))) as http:
            await provider.generate(_req(), http)
        assert seen["payload"] == {
            "model": "gpt-4o-mini",
            "messages": BASE_MESSAGES,
            "temperature": BASE_TEMPERATURE,
            "max_tokens": BASE_MAX_TOKENS,
        }


def _anthropic_handler(seen: dict):
    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["headers"] = dict(request.headers)
        seen["payload"] = json.loads(request.content)
        return httpx.Response(200, json={"content": [{"type": "text", "text": "ok"}]})

    return handler


class TestAnthropicThinkingAndEffort:
    @pytest.mark.asyncio
    @pytest.mark.parametrize("effort", ["low", "medium", "high", "xhigh"])
    async def test_explicit_effort_goes_to_output_config(self, effort):
        seen: dict = {}
        provider = AnthropicProvider(model="claude-x", api_key="ak")
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(_anthropic_handler(seen))
        ) as http:
            await provider.generate(_req(effort=effort), http)
        assert seen["payload"] == {
            "model": "claude-x",
            "messages": BASE_MESSAGES,
            "temperature": BASE_TEMPERATURE,
            "max_tokens": BASE_MAX_TOKENS,
            "output_config": {"effort": effort},
        }

    @pytest.mark.asyncio
    async def test_explicit_effort_none_uses_the_documented_thinking_off_switch(self):
        seen: dict = {}
        provider = AnthropicProvider(model="claude-x", api_key="ak")
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(_anthropic_handler(seen))
        ) as http:
            await provider.generate(_req(effort="none"), http)
        assert seen["payload"] == {
            "model": "claude-x",
            "messages": BASE_MESSAGES,
            "temperature": BASE_TEMPERATURE,
            "max_tokens": BASE_MAX_TOKENS,
            "thinking": {"type": "disabled"},
        }

    @pytest.mark.asyncio
    async def test_anthropic_does_not_accept_or_translate_minimal(self, caplog):
        # Anthropic's own levels are low/medium/high/xhigh/max: minimal does
        # not exist there. No silent translation: not sent + warning.
        seen: dict = {}
        provider = AnthropicProvider(model="claude-x", api_key="ak")
        with caplog.at_level(logging.WARNING):
            async with httpx.AsyncClient(
                transport=httpx.MockTransport(_anthropic_handler(seen))
            ) as http:
                await provider.generate(_req(effort="minimal"), http)
        assert seen["payload"] == {
            "model": "claude-x",
            "messages": BASE_MESSAGES,
            "temperature": BASE_TEMPERATURE,
            "max_tokens": BASE_MAX_TOKENS,
        }
        assert any("minimal" in r.getMessage() for r in caplog.records)

    @pytest.mark.asyncio
    async def test_anthropic_legacy_suffix_is_ignored_as_in_master(self):
        seen: dict = {}
        provider = AnthropicProvider(model="claude-x#xhigh", api_key="ak")
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(_anthropic_handler(seen))
        ) as http:
            await provider.generate(_req(), http)
        assert seen["payload"] == {
            "model": "claude-x",
            "messages": BASE_MESSAGES,
            "temperature": BASE_TEMPERATURE,
            "max_tokens": BASE_MAX_TOKENS,
        }

    @pytest.mark.asyncio
    async def test_anthropic_legacy_config_effort_is_ignored_as_in_master(self):
        seen: dict = {}
        provider = AnthropicProvider(model="claude-x", api_key="ak", reasoning_effort="high")
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(_anthropic_handler(seen))
        ) as http:
            await provider.generate(_req(), http)
        assert seen["payload"] == {
            "model": "claude-x",
            "messages": BASE_MESSAGES,
            "temperature": BASE_TEMPERATURE,
            "max_tokens": BASE_MAX_TOKENS,
        }

    @pytest.mark.asyncio
    async def test_thinking_on_is_not_sent_because_temperature_is_0_2(self, caplog):
        # With temperature 0.2 (always in this payload) Anthropic thinking is
        # a 400 (it only accepts temperature 1), so ``on`` is not sent.
        seen: dict = {}
        provider = AnthropicProvider(model="claude-x", api_key="ak")
        with caplog.at_level(logging.WARNING):
            async with httpx.AsyncClient(
                transport=httpx.MockTransport(_anthropic_handler(seen))
            ) as http:
                await provider.generate(_req(thinking="on"), http)
        assert seen["payload"] == {
            "model": "claude-x",
            "messages": BASE_MESSAGES,
            "temperature": BASE_TEMPERATURE,
            "max_tokens": BASE_MAX_TOKENS,
        }
        assert any("thinking" in r.getMessage() for r in caplog.records)

    @pytest.mark.asyncio
    async def test_thinking_off_sends_disabled(self):
        seen: dict = {}
        provider = AnthropicProvider(model="claude-x", api_key="ak")
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(_anthropic_handler(seen))
        ) as http:
            await provider.generate(_req(thinking="off"), http)
        assert seen["payload"] == {
            "model": "claude-x",
            "messages": BASE_MESSAGES,
            "temperature": BASE_TEMPERATURE,
            "max_tokens": BASE_MAX_TOKENS,
            "thinking": {"type": "disabled"},
        }

    @pytest.mark.asyncio
    async def test_thinking_off_wins_over_effort(self):
        seen: dict = {}
        provider = AnthropicProvider(model="claude-x", api_key="ak")
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(_anthropic_handler(seen))
        ) as http:
            await provider.generate(_req(effort="high", thinking="off"), http)
        assert seen["payload"] == {
            "model": "claude-x",
            "messages": BASE_MESSAGES,
            "temperature": BASE_TEMPERATURE,
            "max_tokens": BASE_MAX_TOKENS,
            "thinking": {"type": "disabled"},
        }

    @pytest.mark.asyncio
    async def test_no_effort_no_thinking_sends_nothing_extra(self):
        seen: dict = {}
        provider = AnthropicProvider(model="claude-x", api_key="ak")
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(_anthropic_handler(seen))
        ) as http:
            await provider.generate(_req(), http)
        assert seen["payload"] == {
            "model": "claude-x",
            "messages": BASE_MESSAGES,
            "temperature": BASE_TEMPERATURE,
            "max_tokens": BASE_MAX_TOKENS,
        }
        assert seen["headers"]["x-api-key"] == "ak"


def _ollama_handler(seen: dict):
    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["payload"] = json.loads(request.content)
        return httpx.Response(200, json={"message": {"content": "ok"}})

    return handler


class TestOllamaThinkingAndEffort:
    @pytest.mark.asyncio
    async def test_thinking_on_sends_think_true(self):
        seen: dict = {}
        provider = OllamaProvider(model="llama3.2")
        async with httpx.AsyncClient(transport=httpx.MockTransport(_ollama_handler(seen))) as http:
            await provider.generate(_req(thinking="on"), http)
        assert seen["payload"] == {
            "model": "llama3.2",
            "messages": BASE_MESSAGES,
            "stream": False,
            "options": {"temperature": BASE_TEMPERATURE},
            "think": True,
        }

    @pytest.mark.asyncio
    async def test_thinking_off_sends_think_false(self):
        seen: dict = {}
        provider = OllamaProvider(model="llama3.2")
        async with httpx.AsyncClient(transport=httpx.MockTransport(_ollama_handler(seen))) as http:
            await provider.generate(_req(thinking="off"), http)
        assert seen["payload"] == {
            "model": "llama3.2",
            "messages": BASE_MESSAGES,
            "stream": False,
            "options": {"temperature": BASE_TEMPERATURE},
            "think": False,
        }

    @pytest.mark.asyncio
    async def test_explicit_effort_none_maps_to_think_false(self):
        seen: dict = {}
        provider = OllamaProvider(model="llama3.2")
        async with httpx.AsyncClient(transport=httpx.MockTransport(_ollama_handler(seen))) as http:
            await provider.generate(_req(effort="none"), http)
        assert seen["payload"] == {
            "model": "llama3.2",
            "messages": BASE_MESSAGES,
            "stream": False,
            "options": {"temperature": BASE_TEMPERATURE},
            "think": False,
        }

    @pytest.mark.asyncio
    @pytest.mark.parametrize("effort", ["minimal", "low", "medium", "high", "xhigh"])
    async def test_explicit_effort_level_warns_and_sends_nothing_extra(self, effort, caplog):
        seen: dict = {}
        provider = OllamaProvider(model="llama3.2")
        with caplog.at_level(logging.WARNING):
            async with httpx.AsyncClient(
                transport=httpx.MockTransport(_ollama_handler(seen))
            ) as http:
                await provider.generate(_req(effort=effort), http)
        assert seen["payload"] == {
            "model": "llama3.2",
            "messages": BASE_MESSAGES,
            "stream": False,
            "options": {"temperature": BASE_TEMPERATURE},
        }
        assert any("effort" in r.getMessage() for r in caplog.records)

    @pytest.mark.asyncio
    async def test_thinking_off_wins_over_effort(self):
        seen: dict = {}
        provider = OllamaProvider(model="llama3.2")
        async with httpx.AsyncClient(transport=httpx.MockTransport(_ollama_handler(seen))) as http:
            await provider.generate(_req(effort="high", thinking="off"), http)
        assert seen["payload"] == {
            "model": "llama3.2",
            "messages": BASE_MESSAGES,
            "stream": False,
            "options": {"temperature": BASE_TEMPERATURE},
            "think": False,
        }

    @pytest.mark.asyncio
    async def test_thinking_on_wins_over_effort_none(self):
        seen: dict = {}
        provider = OllamaProvider(model="llama3.2")
        async with httpx.AsyncClient(transport=httpx.MockTransport(_ollama_handler(seen))) as http:
            await provider.generate(_req(effort="none", thinking="on"), http)
        assert seen["payload"] == {
            "model": "llama3.2",
            "messages": BASE_MESSAGES,
            "stream": False,
            "options": {"temperature": BASE_TEMPERATURE},
            "think": True,
        }

    @pytest.mark.asyncio
    async def test_legacy_config_effort_is_ignored_as_in_master(self):
        seen: dict = {}
        provider = OllamaProvider(model="llama3.2", reasoning_effort="none")
        async with httpx.AsyncClient(transport=httpx.MockTransport(_ollama_handler(seen))) as http:
            await provider.generate(_req(), http)
        assert seen["payload"] == {
            "model": "llama3.2",
            "messages": BASE_MESSAGES,
            "stream": False,
            "options": {"temperature": BASE_TEMPERATURE},
        }

    @pytest.mark.asyncio
    async def test_no_thinking_no_effort_sends_nothing_extra(self):
        seen: dict = {}
        provider = OllamaProvider(model="llama3.2")
        async with httpx.AsyncClient(transport=httpx.MockTransport(_ollama_handler(seen))) as http:
            await provider.generate(_req(), http)
        assert seen["payload"] == {
            "model": "llama3.2",
            "messages": BASE_MESSAGES,
            "stream": False,
            "options": {"temperature": BASE_TEMPERATURE},
        }


class _ModelRecordingProvider(_RecordingProvider):
    """Fake provider that also remembers each request's provider/model/effort."""

    def __init__(self, name: str, *, fail=None, answer="ok"):
        super().__init__(name, fail=fail, answer=answer)
        self.seen: list[tuple[str | None, str | None, str | None]] = []

    async def generate(self, request, http):  # noqa: ARG002
        self.seen.append((request.provider, request.model, request.effort))
        return await super().generate(request, http)


class TestPinnedModelFallback:
    """D2: [pwnagent] pinned_model_fallback (LLMRequest.pinned_fallback)."""

    @pytest.mark.asyncio
    async def test_pinned_fallback_on_continues_through_the_chain_with_provider_model(self):
        anthropic = _ModelRecordingProvider(
            "anthropic", fail=LLMUnavailable("anthropic", "down")
        )
        openai = _ModelRecordingProvider("openai", answer="from openai")
        client = UnifiedLLMClient(
            providers={"anthropic": anthropic, "openai": openai},
            chain=["openai", "anthropic"],
        )
        request = LLMRequest(
            messages=[LLMMessage(role="user", content="prompt-body")],
            provider="anthropic",
            model="claude-x",
            effort="low",
            pinned_fallback=True,
        )
        resp = await client.generate(request)
        assert resp.text == "from openai"
        # First attempt: the pinned provider with the pinned model+effort.
        assert anthropic.seen == [("anthropic", "claude-x", "low")]
        # Fallback attempt: the chain's other provider with NO pinned model
        # (its own configured model is used) and no pinned effort.
        assert openai.seen == [(None, None, None)]
        await client.aclose()

    @pytest.mark.asyncio
    async def test_pinned_fallback_off_still_never_falls_back(self):
        anthropic = _ModelRecordingProvider(
            "anthropic", fail=LLMUnavailable("anthropic", "down")
        )
        openai = _ModelRecordingProvider("openai", answer="from openai")
        client = UnifiedLLMClient(
            providers={"anthropic": anthropic, "openai": openai},
            chain=["openai", "anthropic"],
        )
        request = LLMRequest(
            messages=[LLMMessage(role="user", content="prompt-body")],
            provider="anthropic",
            model="claude-x",
        )
        with pytest.raises(LLMUnavailable):
            await client.generate(request)
        assert (anthropic.calls, openai.calls) == (1, 0)
        await client.aclose()

    @pytest.mark.asyncio
    async def test_pinned_fallback_reaches_the_other_provider_only_after_the_pin_fails(self):
        anthropic = _ModelRecordingProvider("anthropic", answer="from anthropic")
        openai = _ModelRecordingProvider("openai", answer="from openai")
        client = UnifiedLLMClient(
            providers={"anthropic": anthropic, "openai": openai},
            chain=["openai", "anthropic"],
        )
        request = LLMRequest(
            messages=[LLMMessage(role="user", content="prompt-body")],
            provider="anthropic",
            model="claude-x",
            pinned_fallback=True,
        )
        resp = await client.generate(request)
        assert (resp.text, anthropic.seen, openai.calls) == (
            "from anthropic",
            [("anthropic", "claude-x", None)],
            0,
        )
        await client.aclose()

    @pytest.mark.asyncio
    async def test_pinned_fallback_records_fallback_from_in_the_ledger(self):
        class Ledger:
            def __init__(self):
                self.ok: list[dict] = []

            async def record_ok(self, resp, summary, **kw):
                self.ok.append(kw)

            async def record_error(self, *a, **kw):
                pass

        ledger = Ledger()
        anthropic = _RecordingProvider(
            "anthropic", fail=LLMUnavailable("anthropic", "down")
        )
        openai = _RecordingProvider("openai", answer="from openai")
        client = UnifiedLLMClient(
            providers={"anthropic": anthropic, "openai": openai},
            chain=["openai", "anthropic"],
            ledger=ledger,  # type: ignore[arg-type]
        )
        resp = await client.generate(
            LLMRequest(
                messages=[LLMMessage(role="user", content="prompt-body")],
                provider="anthropic",
                model="claude-x",
                pinned_fallback=True,
            )
        )
        assert resp.text == "from openai"
        assert [kw["fallback_from"] for kw in ledger.ok] == ["anthropic"]
        await client.aclose()


class TestResolvedEffortIsNotSent:
    """A resolved request whose effort was ignored must not fall back to config.

    ``effort_resolved=True`` means the caller (the role route resolution)
    already decided effort/thinking: when ``request.effort`` is ``None`` the
    provider must not inject the configured ``reasoning_effort`` -- the route
    dropped that value on purpose (unsupported / contradicted) and must not
    send it anyway.
    """

    def test_effort_resolved_defaults_to_false(self):
        req = LLMRequest(messages=[LLMMessage(role="user", content="prompt-body")])
        assert getattr(req, "effort_resolved", "missing") is False

    @pytest.mark.asyncio
    async def test_resolved_request_does_not_use_the_configured_reasoning_effort(self):
        seen: dict = {}
        provider = OpenAIProvider(
            model="qwen/qwen4-35b-a3b",
            api_key="sk-x",
            base_url="https://openrouter.ai/api/v1",
            reasoning_effort="high",
        )
        req = LLMRequest(
            messages=[LLMMessage(role="user", content="prompt-body")],
            effort_resolved=True,
        )
        async with httpx.AsyncClient(transport=httpx.MockTransport(_openai_handler(seen))) as http:
            await provider.generate(req, http)
        assert seen["payload"] == {
            "model": "qwen/qwen4-35b-a3b",
            "messages": BASE_MESSAGES,
            "temperature": BASE_TEMPERATURE,
            "max_tokens": BASE_MAX_TOKENS,
        }

    @pytest.mark.asyncio
    async def test_unresolved_request_keeps_the_legacy_config_fallback(self):
        seen: dict = {}
        provider = OpenAIProvider(
            model="qwen/qwen4-35b-a3b",
            api_key="sk-x",
            base_url="https://openrouter.ai/api/v1",
            reasoning_effort="high",
        )
        async with httpx.AsyncClient(transport=httpx.MockTransport(_openai_handler(seen))) as http:
            await provider.generate(_req(), http)
        assert seen["payload"] == {
            "model": "qwen/qwen4-35b-a3b",
            "messages": BASE_MESSAGES,
            "temperature": BASE_TEMPERATURE,
            "max_tokens": BASE_MAX_TOKENS,
            "reasoning": {"effort": "high"},
        }

    @pytest.mark.asyncio
    async def test_resolved_request_with_an_explicit_effort_sends_the_explicit_value(self):
        seen: dict = {}
        provider = OpenAIProvider(
            model="qwen/qwen4-35b-a3b",
            api_key="sk-x",
            base_url="https://openrouter.ai/api/v1",
            reasoning_effort="low",
        )
        req = LLMRequest(
            messages=[LLMMessage(role="user", content="prompt-body")],
            effort="xhigh",
            effort_resolved=True,
        )
        async with httpx.AsyncClient(transport=httpx.MockTransport(_openai_handler(seen))) as http:
            await provider.generate(req, http)
        assert seen["payload"] == {
            "model": "qwen/qwen4-35b-a3b",
            "messages": BASE_MESSAGES,
            "temperature": BASE_TEMPERATURE,
            "max_tokens": BASE_MAX_TOKENS,
            "reasoning": {"effort": "xhigh"},
        }


class _FieldsRecordingProvider(_RecordingProvider):
    """Fake provider remembering every field of the request it received."""

    def __init__(self, name: str, *, fail=None, answer="ok"):
        super().__init__(name, fail=fail, answer=answer)
        self.seen: list[tuple] = []

    async def generate(self, request, http):  # noqa: ARG002
        self.seen.append(
            (
                request.provider,
                request.model,
                request.effort,
                request.thinking,
                request.effort_resolved,
            )
        )
        return await super().generate(request, http)


class TestChainFallbackRequestCopy:
    """Fallback attempts clear the per-attempt fields, not an unpinned model."""

    @pytest.mark.asyncio
    async def test_pinned_fallback_resets_effort_resolved_on_the_next_provider(self):
        anthropic = _FieldsRecordingProvider(
            "anthropic", fail=LLMUnavailable("anthropic", "down")
        )
        openai = _FieldsRecordingProvider("openai", answer="from openai")
        client = UnifiedLLMClient(
            providers={"anthropic": anthropic, "openai": openai},
            chain=["openai", "anthropic"],
        )
        request = LLMRequest(
            messages=[LLMMessage(role="user", content="prompt-body")],
            provider="anthropic",
            model="claude-x",
            effort="low",
            effort_resolved=True,
            pinned_fallback=True,
        )
        resp = await client.generate(request)
        assert (
            resp.text,
            anthropic.seen,
            openai.seen,
        ) == (
            "from openai",
            [("anthropic", "claude-x", "low", None, True)],
            [(None, None, None, None, False)],
        )
        await client.aclose()

    @pytest.mark.asyncio
    async def test_unpinned_chain_fallback_keeps_the_model_and_clears_the_new_fields(self):
        openai = _FieldsRecordingProvider("openai", fail=LLMUnavailable("openai", "down"))
        anthropic = _FieldsRecordingProvider("anthropic", answer="from anthropic")
        client = UnifiedLLMClient(
            providers={"openai": openai, "anthropic": anthropic},
            chain=["openai", "anthropic"],
        )
        request = LLMRequest(
            messages=[LLMMessage(role="user", content="prompt-body")],
            model="vendor/model-a",
            effort="low",
            thinking="off",
            effort_resolved=True,
        )
        resp = await client.generate(request)
        assert (
            resp.text,
            openai.seen,
            anthropic.seen,
        ) == (
            "from anthropic",
            [(None, "vendor/model-a", "low", "off", True)],
            [(None, "vendor/model-a", None, None, False)],
        )
        await client.aclose()


class TestSkippedChainHeadIsNotTheFirstAttempt:
    """A skipped chain head (absent provider or open circuit) is never the first attempt.

    ``attempt_request`` is the original ONLY for the first name of the
    candidate list. When that name is skipped before any call is made, the
    next provider is still a fallback attempt: it receives the cleared
    effort/thinking/``effort_resolved`` fields, keeps ``model`` (an unpinned
    request never clears it), and a pinned request's skip error is unchanged.
    """

    @pytest.mark.asyncio
    async def test_open_circuit_head_does_not_leak_its_effort_to_the_next_provider(self):
        openai = _FieldsRecordingProvider("openai")
        anthropic = _FieldsRecordingProvider("anthropic", answer="from anthropic")
        client = UnifiedLLMClient(
            providers={"openai": openai, "anthropic": anthropic},
            chain=["openai", "anthropic"],
            circuit_threshold=1,
            cooldown_s=60.0,
        )
        client.circuit.record_failure("openai")
        assert client.circuit.is_open("openai") is True
        request = LLMRequest(
            messages=[LLMMessage(role="user", content="prompt-body")],
            model="vendor/model-a",
            effort="high",
            effort_resolved=True,
        )
        resp = await client.generate(request)
        assert (
            resp.text,
            openai.seen,
            anthropic.seen,
        ) == (
            "from anthropic",
            [],
            [(None, "vendor/model-a", None, None, False)],
        )
        await client.aclose()

    @pytest.mark.asyncio
    async def test_absent_head_does_not_leak_its_effort_to_the_next_provider(self):
        anthropic = _FieldsRecordingProvider("anthropic", answer="from anthropic")
        client = UnifiedLLMClient(
            providers={"anthropic": anthropic},
            chain=["openai", "anthropic"],
        )
        request = LLMRequest(
            messages=[LLMMessage(role="user", content="prompt-body")],
            model="vendor/model-a",
            effort="high",
            thinking="off",
            effort_resolved=True,
        )
        resp = await client.generate(request)
        assert (resp.text, anthropic.seen) == (
            "from anthropic",
            [(None, "vendor/model-a", None, None, False)],
        )
        await client.aclose()

    @pytest.mark.asyncio
    async def test_pinned_open_circuit_error_is_unchanged(self):
        openai = _FieldsRecordingProvider("openai")
        client = UnifiedLLMClient(
            providers={"openai": openai},
            chain=["openai"],
            circuit_threshold=1,
            cooldown_s=60.0,
        )
        client.circuit.record_failure("openai")
        with pytest.raises(LLMUnavailable) as ei:
            await client.generate(
                LLMRequest(
                    messages=[LLMMessage(role="user", content="prompt-body")],
                    provider="openai",
                    model="vendor/model-a",
                    effort="high",
                    effort_resolved=True,
                )
            )
        assert (str(ei.value), openai.seen) == (
            "pinned provider 'openai' is unavailable (circuit open)",
            [],
        )
        await client.aclose()

    @pytest.mark.asyncio
    async def test_pinned_absent_provider_error_is_unchanged(self):
        openai = _FieldsRecordingProvider("openai")
        client = UnifiedLLMClient(providers={"openai": openai}, chain=["openai"])
        with pytest.raises(LLMUnavailable) as ei:
            await client.generate(
                LLMRequest(
                    messages=[LLMMessage(role="user", content="prompt-body")],
                    provider="anthropic",
                    model="claude-x",
                    effort="high",
                    effort_resolved=True,
                )
            )
        assert (str(ei.value), openai.seen) == (
            "pinned provider 'anthropic' is not configured",
            [],
        )
        await client.aclose()