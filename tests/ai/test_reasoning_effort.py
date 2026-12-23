"""reasoning_effort + OpenCode-style ``#effort`` model suffix (REASONING_EFFORTS contract).

Covers: TOML parsing of both forms (``model = "base#effort"`` shortcut and the
explicit ``reasoning_effort`` field), the negative cases (invalid suffix, invalid
field, conflicting pair, missing model name), and the wire payload of each
provider: OpenRouter gets ``reasoning`` (``{"effort": ...}`` / ``{"enabled": False}``),
OpenAI-direct gets top-level ``reasoning_effort``, and no effort means neither key.
"""
import json
from pathlib import Path

import httpx
import pytest

from pwnproxy.ai.llm.config import (
    REASONING_EFFORTS,
    LLMSettings,
    ProviderSettings,
    load_llm_config,
)
from pwnproxy.ai.llm.errors import LLMConfigError
from pwnproxy.ai.llm.models import LLMMessage, LLMRequest
from pwnproxy.ai.llm.providers import build_providers
from pwnproxy.ai.llm.providers.anthropic import AnthropicProvider
from pwnproxy.ai.llm.providers.ollama import OllamaProvider
from pwnproxy.ai.llm.providers.openai import OpenAIProvider

VALID_EFFORTS = "none, minimal, low, medium, high, xhigh"
BASE_MESSAGES = [{"role": "user", "content": "hi"}]
BASE_PAYLOAD_KEYS = {
    "messages": BASE_MESSAGES,
    "temperature": 0.2,
    "max_tokens": 2048,
}


def _write_config(tmp_path: Path, content: str) -> Path:
    (tmp_path / "config.toml").write_text(content, encoding="utf-8")
    return tmp_path


def _req(model: str | None = None) -> LLMRequest:
    return LLMRequest(messages=[LLMMessage(role="user", content="hi")], model=model)


def _ok_handler(seen: dict):
    def handler(request: httpx.Request) -> httpx.Response:
        seen["payload"] = json.loads(request.content)
        return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}]})

    return handler


class TestTomlParsing:
    def test_model_suffix_becomes_clean_model_and_effort(self, tmp_path):
        _write_config(tmp_path, '[ai.openai]\nmodel = "qwen/qwen4-35b-a3b#xhigh"\napi_key = "sk-x"\n')
        s = load_llm_config(config_dir=tmp_path)
        assert (s.openai.model, s.openai.reasoning_effort) == ("qwen/qwen4-35b-a3b", "xhigh")

    def test_explicit_reasoning_effort_field(self, tmp_path):
        _write_config(
            tmp_path,
            '[ai.openai]\nmodel = "qwen/qwen4-35b-a3b"\nreasoning_effort = "high"\n',
        )
        s = load_llm_config(config_dir=tmp_path)
        assert (s.openai.model, s.openai.reasoning_effort) == ("qwen/qwen4-35b-a3b", "high")

    def test_suffix_and_matching_field_agree(self, tmp_path):
        _write_config(
            tmp_path,
            '[ai.openai]\nmodel = "qwen/qwen4-35b-a3b#low"\nreasoning_effort = "low"\n',
        )
        s = load_llm_config(config_dir=tmp_path)
        assert (s.openai.model, s.openai.reasoning_effort) == ("qwen/qwen4-35b-a3b", "low")

    def test_suffix_is_case_insensitive_and_normalized(self, tmp_path):
        _write_config(tmp_path, '[ai.openai]\nmodel = "qwen/qwen4-35b-a3b#XHigh"\n')
        s = load_llm_config(config_dir=tmp_path)
        assert (s.openai.model, s.openai.reasoning_effort) == ("qwen/qwen4-35b-a3b", "xhigh")

    def test_effort_supported_in_other_sections_too(self, tmp_path):
        _write_config(tmp_path, '[ai.anthropic]\nmodel = "claude-x#medium"\n')
        s = load_llm_config(config_dir=tmp_path)
        assert (s.anthropic.model, s.anthropic.reasoning_effort) == ("claude-x", "medium")

    def test_plain_model_without_effort_unchanged(self, tmp_path):
        _write_config(tmp_path, '[ai.openai]\nmodel = "gpt-4o"\n')
        s = load_llm_config(config_dir=tmp_path)
        assert (s.openai.model, s.openai.reasoning_effort) == ("gpt-4o", None)


class TestInvalidEffort:
    def test_invalid_suffix_rejected(self, tmp_path):
        _write_config(tmp_path, '[ai.openai]\nmodel = "qwen/qwen4-35b-a3b#ultra"\n')
        with pytest.raises(LLMConfigError) as ei:
            load_llm_config(config_dir=tmp_path)
        assert str(ei.value) == f"Invalid reasoning effort 'ultra'; expected one of: {VALID_EFFORTS}"

    def test_invalid_explicit_field_rejected(self, tmp_path):
        _write_config(tmp_path, '[ai.openai]\nreasoning_effort = "bogus"\n')
        with pytest.raises(LLMConfigError) as ei:
            load_llm_config(config_dir=tmp_path)
        assert str(ei.value) == f"Invalid reasoning effort 'bogus'; expected one of: {VALID_EFFORTS}"

    def test_conflicting_suffix_and_field_rejected(self, tmp_path):
        _write_config(
            tmp_path,
            '[ai.openai]\nmodel = "qwen/qwen4-35b-a3b#low"\nreasoning_effort = "xhigh"\n',
        )
        with pytest.raises(LLMConfigError) as ei:
            load_llm_config(config_dir=tmp_path)
        assert str(ei.value) == (
            "Conflicting reasoning effort for model 'qwen/qwen4-35b-a3b': "
            "model suffix '#low' vs reasoning_effort 'xhigh'"
        )

    def test_suffix_without_model_name_rejected(self, tmp_path):
        _write_config(tmp_path, '[ai.openai]\nmodel = "#xhigh"\n')
        with pytest.raises(LLMConfigError) as ei:
            load_llm_config(config_dir=tmp_path)
        assert str(ei.value) == "Invalid model '#xhigh': missing model name before '#'"


class TestProviderSettings:
    def test_suffix_normalized_at_construction(self):
        s = ProviderSettings(model="qwen/qwen4-35b-a3b#xhigh")
        assert (s.model, s.reasoning_effort) == ("qwen/qwen4-35b-a3b", "xhigh")

    def test_defaults_have_no_effort(self):
        s = ProviderSettings()
        assert (s.model, s.reasoning_effort) == (None, None)

    def test_build_providers_passes_effort_through(self):
        settings = LLMSettings(
            openai=ProviderSettings(model="qwen/qwen4-35b-a3b", reasoning_effort="xhigh")
        )
        providers = build_providers(settings)
        assert (providers["openai"].model, providers["openai"].reasoning_effort) == (
            "qwen/qwen4-35b-a3b",
            "xhigh",
        )
        assert providers["ollama"].reasoning_effort is None


class TestOpenAIWirePayload:
    @pytest.mark.asyncio
    async def test_openrouter_effort_payload(self):
        seen = {}
        provider = OpenAIProvider(
            model="qwen/qwen4-35b-a3b",
            api_key="sk-x",
            base_url="https://openrouter.ai/api/v1",
            reasoning_effort="xhigh",
        )
        async with httpx.AsyncClient(transport=httpx.MockTransport(_ok_handler(seen))) as http:
            await provider.generate(_req(), http)
        assert seen["payload"] == {
            "model": "qwen/qwen4-35b-a3b",
            **BASE_PAYLOAD_KEYS,
            "reasoning": {"effort": "xhigh"},
        }

    @pytest.mark.asyncio
    async def test_openrouter_none_disables_reasoning(self):
        seen = {}
        provider = OpenAIProvider(
            model="qwen/qwen4-35b-a3b",
            base_url="https://openrouter.ai/api/v1",
            reasoning_effort="none",
        )
        async with httpx.AsyncClient(transport=httpx.MockTransport(_ok_handler(seen))) as http:
            await provider.generate(_req(), http)
        assert seen["payload"] == {
            "model": "qwen/qwen4-35b-a3b",
            **BASE_PAYLOAD_KEYS,
            "reasoning": {"enabled": False},
        }

    @pytest.mark.asyncio
    async def test_openai_direct_uses_reasoning_effort_field(self):
        seen = {}
        provider = OpenAIProvider(model="o3-mini", api_key="sk-x", reasoning_effort="high")
        async with httpx.AsyncClient(transport=httpx.MockTransport(_ok_handler(seen))) as http:
            await provider.generate(_req(), http)
        assert seen["payload"] == {
            "model": "o3-mini",
            **BASE_PAYLOAD_KEYS,
            "reasoning_effort": "high",
        }

    @pytest.mark.asyncio
    async def test_no_effort_sends_no_reasoning_key(self):
        seen = {}
        provider = OpenAIProvider(api_key="sk-x")
        async with httpx.AsyncClient(transport=httpx.MockTransport(_ok_handler(seen))) as http:
            await provider.generate(_req(), http)
        # Backward compat: byte-identical shape to a pre-effort request.
        assert seen["payload"] == {"model": "gpt-4o-mini", **BASE_PAYLOAD_KEYS}

    @pytest.mark.asyncio
    async def test_request_model_suffix_is_stripped_and_wins(self):
        seen = {}
        provider = OpenAIProvider(
            model="fallback-model",
            base_url="https://openrouter.ai/api/v1",
            reasoning_effort="low",
        )
        async with httpx.AsyncClient(transport=httpx.MockTransport(_ok_handler(seen))) as http:
            await provider.generate(_req("qwen/qwen4-35b-a3b#high"), http)
        assert seen["payload"] == {
            "model": "qwen/qwen4-35b-a3b",
            **BASE_PAYLOAD_KEYS,
            "reasoning": {"effort": "high"},
        }

    @pytest.mark.asyncio
    async def test_invalid_request_suffix_raises_config_error(self):
        async with httpx.AsyncClient(transport=httpx.MockTransport(_ok_handler({}))) as http:
            with pytest.raises(LLMConfigError) as ei:
                await OpenAIProvider(api_key="k").generate(_req("model#ultra"), http)
        assert str(ei.value) == f"Invalid reasoning effort 'ultra'; expected one of: {VALID_EFFORTS}"


class TestOtherProvidersStripSuffix:
    """Ollama/Anthropic have no effort knob: the wire model must stay clean."""

    @pytest.mark.asyncio
    async def test_ollama_strips_request_suffix(self):
        seen = {}

        def handler(request: httpx.Request) -> httpx.Response:
            seen["payload"] = json.loads(request.content)
            return httpx.Response(200, json={"message": {"content": "ok"}})

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            await OllamaProvider().generate(_req("llama3.2#high"), http)
        assert seen["payload"] == {
            "model": "llama3.2",
            "messages": BASE_MESSAGES,
            "stream": False,
            "options": {"temperature": 0.2},
        }

    @pytest.mark.asyncio
    async def test_anthropic_strips_request_suffix(self):
        seen = {}

        def handler(request: httpx.Request) -> httpx.Response:
            seen["payload"] = json.loads(request.content)
            return httpx.Response(200, json={"content": [{"type": "text", "text": "ok"}]})

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            await AnthropicProvider(api_key="ak").generate(_req("claude-x#low"), http)
        assert seen["payload"] == {
            "model": "claude-x",
            "messages": BASE_MESSAGES,
            "temperature": 0.2,
            "max_tokens": 2048,
        }

    def test_valid_efforts_tuple_is_the_contract(self):
        assert REASONING_EFFORTS == ("none", "minimal", "low", "medium", "high", "xhigh")