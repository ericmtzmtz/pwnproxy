"""Cached prompt tokens: the optional ``cached_input_price_per_mtok`` price.

OpenAI-compatible backends report the cached part of the prompt under
``usage.prompt_tokens_details.cached_tokens`` (total included in
``prompt_tokens``) and DeepSeek under ``usage.prompt_cache_hit_tokens``.
Pricing those at the full input rate overcharged real runs about three
times, so tripping the spending limits early. Covers: the config key and
its validation, the parser on both wire formats and every malformed value,
the arithmetic in ``Provider._configured_cost`` (cached price set and
unset), the model-identity rule, OpenRouter precedence, and Anthropic /
Ollama staying unchanged.

MockTransport only: no real network, no real provider.
"""

from __future__ import annotations

import pytest

from pwnproxy.ai.llm.config import LLMSettings, ProviderSettings, load_llm_config
from pwnproxy.ai.llm.errors import LLMConfigError
from pwnproxy.ai.llm.models import LLMMessage, LLMRequest, LLMResponse
from pwnproxy.ai.llm.providers import build_providers
from pwnproxy.ai.llm.providers.anthropic import AnthropicProvider
from pwnproxy.ai.llm.providers.ollama import OllamaProvider
from pwnproxy.ai.llm.providers.openai import OpenAIProvider, _cached_prompt_tokens

# The measured Wafer run that motivated this fix: 0.83 USD billed by the
# provider, 2.64 USD recorded because cached prompt tokens were priced as
# fresh input. Prices in USD per million tokens.
_RUN_PROMPT = 34_450_000   # 4.03M uncached + 30.42M cached, total prompt
_RUN_CACHED = 30_420_000
_RUN_OUTPUT = 727_900
_WAFER_PRICES = {
    "input_price_per_mtok": 0.066,
    "output_price_per_mtok": 0.5,
    "cached_input_price_per_mtok": 0.0065,
}
_WAFER_NO_CACHED_PRICES = {
    "input_price_per_mtok": 0.066,
    "output_price_per_mtok": 0.5,
}
_WAFER_COST_WITH_CACHED = 0.82766
_WAFER_COST_WITHOUT_CACHED = 2.63765

# Small exact operands for the formula tests: input 1_000_000 (400_000 cached)
# at 1.0/Mtok, cached at 0.25/Mtok, output 2_000_000 at 0.5/Mtok ->
# 600_000*1 + 400_000*0.25 + 2_000_000*0.5 = 0.6 + 0.1 + 1.0 = 1.7 (all exact).
_PRICES = {
    "input_price_per_mtok": 1.0,
    "output_price_per_mtok": 0.5,
    "cached_input_price_per_mtok": 0.25,
}
_EXACT_COST = 1.7


def _request(model: str | None = None) -> LLMRequest:
    return LLMRequest(messages=[LLMMessage(role="user", content="hi")], model=model)


def _http_with(payload: dict):
    import httpx

    return httpx.AsyncClient(
        transport=httpx.MockTransport(lambda req: httpx.Response(200, json=payload))
    )


def _openai_payload(usage: dict) -> dict:
    return {"choices": [{"message": {"content": "ok"}}], "usage": usage}


class TestCachedPriceConfig:
    def test_cached_price_is_optional_and_defaults_to_none(self):
        settings = ProviderSettings(model="m")
        assert settings.cached_input_price_per_mtok is None

    def test_cached_price_zero_is_a_valid_price(self):
        settings = ProviderSettings(
            model="m", input_price_per_mtok=0.5, output_price_per_mtok=1.0,
            cached_input_price_per_mtok=0.0,
        )
        assert settings.cached_input_price_per_mtok == 0.0

    def test_cached_price_accepted_next_to_the_other_two(self):
        settings = ProviderSettings(model="m", **_WAFER_PRICES)
        assert (
            settings.input_price_per_mtok,
            settings.output_price_per_mtok,
            settings.cached_input_price_per_mtok,
        ) == (0.066, 0.5, 0.0065)

    @pytest.mark.parametrize(
        "kwargs",
        [
            {"cached_input_price_per_mtok": 0.25},
            {"input_price_per_mtok": 0.25, "cached_input_price_per_mtok": 0.1},
            {"output_price_per_mtok": 0.5, "cached_input_price_per_mtok": 0.1},
        ],
    )
    def test_cached_price_without_the_other_two_is_a_config_error(self, kwargs):
        with pytest.raises(LLMConfigError, match="cached_input_price_per_mtok requires"):
            ProviderSettings(model="m", **kwargs)

    @pytest.mark.parametrize(
        "bad",
        [-0.1, float("inf"), float("nan")],
    )
    def test_negative_infinite_or_nan_cached_price_is_a_config_error(self, bad):
        with pytest.raises(LLMConfigError, match="finite, non-negative"):
            ProviderSettings(
                model="m", input_price_per_mtok=1.0, output_price_per_mtok=0.5,
                cached_input_price_per_mtok=bad,
            )

    def test_cached_price_read_from_every_provider_section_of_the_file(
        self, tmp_path, monkeypatch
    ):
        for var in ("PWNPROXY_AI_OPENAI_API_KEY", "OPENAI_API_KEY"):
            monkeypatch.delenv(var, raising=False)
        (tmp_path / "config.toml").write_text(
            """
            [ai.ollama]
            input_price_per_mtok = 0.1
            output_price_per_mtok = 0.2
            cached_input_price_per_mtok = 0.05

            [ai.openai]
            input_price_per_mtok = 0.25
            output_price_per_mtok = 0.5
            cached_input_price_per_mtok = 0.012

            [ai.anthropic]
            input_price_per_mtok = 3
            output_price_per_mtok = 15
            cached_input_price_per_mtok = 0.3
            """,
            encoding="utf-8",
        )
        settings = load_llm_config(config_dir=tmp_path)
        assert (
            settings.ollama.cached_input_price_per_mtok,
            settings.openai.cached_input_price_per_mtok,
            settings.anthropic.cached_input_price_per_mtok,
        ) == (0.05, 0.012, 0.3)

    def test_cached_price_alone_in_the_file_is_a_config_error(self, tmp_path, monkeypatch):
        monkeypatch.delenv("OPENAI_API_KEY", raising=False)
        (tmp_path / "config.toml").write_text(
            "[ai.openai]\ncached_input_price_per_mtok = 0.01\n", encoding="utf-8",
        )
        with pytest.raises(LLMConfigError, match="cached_input_price_per_mtok requires"):
            load_llm_config(config_dir=tmp_path)

    def test_build_providers_passes_the_cached_price_to_each_provider(self):
        settings = LLMSettings(
            openai=ProviderSettings(model="gpt-x", **_WAFER_PRICES),
            anthropic=ProviderSettings(model="claude-x", **_WAFER_PRICES),
            ollama=ProviderSettings(model="llama-x", **_WAFER_PRICES),
        )
        providers = build_providers(settings)
        assert (
            providers["openai"].cached_input_price_per_mtok,
            providers["anthropic"].cached_input_price_per_mtok,
            providers["ollama"].cached_input_price_per_mtok,
        ) == (0.0065, 0.0065, 0.0065)


class TestCachedTokenParsing:
    def test_openai_usage_prompt_tokens_details_cached_tokens(self):
        usage = {"prompt_tokens": 100, "prompt_tokens_details": {"cached_tokens": 40}}
        assert _cached_prompt_tokens(usage, 100) == 40

    def test_deepseek_usage_prompt_cache_hit_tokens(self):
        usage = {"prompt_tokens": 100, "prompt_cache_hit_tokens": 60}
        assert _cached_prompt_tokens(usage, 100) == 60

    def test_openai_field_wins_over_deepseek_field(self):
        usage = {
            "prompt_tokens": 100,
            "prompt_tokens_details": {"cached_tokens": 40},
            "prompt_cache_hit_tokens": 60,
        }
        assert _cached_prompt_tokens(usage, 100) == 40

    def test_deepseek_field_read_when_openai_field_is_unusable(self):
        usage = {
            "prompt_tokens": 100,
            "prompt_tokens_details": {"cached_tokens": "lots"},
            "prompt_cache_hit_tokens": 60,
        }
        assert _cached_prompt_tokens(usage, 100) == 60

    @pytest.mark.parametrize(
        "details",
        [
            {"cached_tokens": None},
            {"cached_tokens": -5},
            {"cached_tokens": True},
            {"cached_tokens": False},
            {"cached_tokens": "40"},
            {"cached_tokens": []},
            {"cached_tokens": {}},
            {},
            None,
            "40",
        ],
    )
    def test_unusable_openai_field_counts_as_zero(self, details):
        assert _cached_prompt_tokens({"prompt_tokens": 100, "prompt_tokens_details": details}, 100) == 0

    @pytest.mark.parametrize(
        "hit",
        [None, -5, True, False, "60", [], {}],
    )
    def test_unusable_deepseek_field_counts_as_zero(self, hit):
        usage = {"prompt_tokens": 100, "prompt_cache_hit_tokens": hit}
        assert _cached_prompt_tokens(usage, 100) == 0

    def test_missing_fields_count_as_zero(self):
        assert _cached_prompt_tokens({"prompt_tokens": 100}, 100) == 0

    @pytest.mark.parametrize(
        "usage",
        [
            {"prompt_tokens": 100, "prompt_tokens_details": {"cached_tokens": 500}},
            {"prompt_tokens": 100, "prompt_cache_hit_tokens": 500},
        ],
    )
    def test_cached_tokens_are_capped_at_the_prompt_total(self, usage):
        assert _cached_prompt_tokens(usage, 100) == 100

    def test_cached_tokens_capped_to_zero_when_prompt_is_zero(self):
        usage = {"prompt_tokens": 0, "prompt_tokens_details": {"cached_tokens": 40}}
        assert _cached_prompt_tokens(usage, 0) == 0

    def test_float_cached_count_is_truncated(self):
        usage = {"prompt_tokens": 100, "prompt_tokens_details": {"cached_tokens": 40.9}}
        assert _cached_prompt_tokens(usage, 100) == 40


class TestCachedPricingFormula:
    @staticmethod
    def _provider(**kwargs) -> OpenAIProvider:
        return OpenAIProvider(
            model="wafer-model", api_key="k",
            base_url="https://api.wafer.ai/v1", **kwargs,
        )

    @pytest.mark.asyncio
    async def test_measured_wafer_run_with_the_cached_price(self):
        payload = _openai_payload({
            "prompt_tokens": _RUN_PROMPT,
            "completion_tokens": _RUN_OUTPUT,
            "prompt_tokens_details": {"cached_tokens": _RUN_CACHED},
        })
        http = _http_with(payload)
        resp = await self._provider(**_WAFER_PRICES).generate(_request(), http)
        assert resp.cost_usd == pytest.approx(_WAFER_COST_WITH_CACHED)
        assert resp.input_tokens == _RUN_PROMPT
        assert resp.output_tokens == _RUN_OUTPUT
        assert resp.cached_input_tokens == _RUN_CACHED
        await http.aclose()

    @pytest.mark.asyncio
    async def test_measured_wafer_run_without_a_cached_price_keeps_the_full_input_price(self):
        payload = _openai_payload({
            "prompt_tokens": _RUN_PROMPT,
            "completion_tokens": _RUN_OUTPUT,
            "prompt_tokens_details": {"cached_tokens": _RUN_CACHED},
        })
        http = _http_with(payload)
        resp = await self._provider(**_WAFER_NO_CACHED_PRICES).generate(_request(), http)
        assert resp.cost_usd == pytest.approx(_WAFER_COST_WITHOUT_CACHED)
        assert resp.cached_input_tokens == _RUN_CACHED
        await http.aclose()

    @pytest.mark.asyncio
    async def test_cached_price_zero_prices_cached_tokens_free(self):
        payload = _openai_payload({
            "prompt_tokens": 1_000_000,
            "completion_tokens": 0,
            "prompt_tokens_details": {"cached_tokens": 1_000_000},
        })
        http = _http_with(payload)
        provider = self._provider(
            input_price_per_mtok=1.0, output_price_per_mtok=0.5,
            cached_input_price_per_mtok=0.0,
        )
        resp = await provider.generate(_request(), http)
        assert resp.cost_usd == 0.0
        await http.aclose()

    @pytest.mark.asyncio
    async def test_deepseek_prompt_cache_hit_tokens_is_priced_the_same(self):
        payload = _openai_payload({
            "prompt_tokens": _RUN_PROMPT,
            "completion_tokens": _RUN_OUTPUT,
            "prompt_cache_hit_tokens": _RUN_CACHED,
        })
        http = _http_with(payload)
        resp = await self._provider(**_WAFER_PRICES).generate(_request(), http)
        assert resp.cost_usd == pytest.approx(_WAFER_COST_WITH_CACHED)
        assert resp.cached_input_tokens == _RUN_CACHED
        await http.aclose()

    @pytest.mark.asyncio
    async def test_cached_tokens_without_cached_price_exact_formula(self):
        payload = _openai_payload({
            "prompt_tokens": 1_000_000,
            "completion_tokens": 2_000_000,
            "prompt_tokens_details": {"cached_tokens": 400_000},
        })
        http = _http_with(payload)
        provider = self._provider(
            input_price_per_mtok=1.0, output_price_per_mtok=0.5,
        )
        resp = await provider.generate(_request(), http)
        # 1_000_000 * 1.0 + 2_000_000 * 0.5 = 2.0, cached at the input price.
        assert resp.cost_usd == 2.0
        await http.aclose()

    @pytest.mark.asyncio
    async def test_cached_tokens_with_cached_price_exact_formula(self):
        payload = _openai_payload({
            "prompt_tokens": 1_000_000,
            "completion_tokens": 2_000_000,
            "prompt_tokens_details": {"cached_tokens": 400_000},
        })
        http = _http_with(payload)
        resp = await self._provider(**_PRICES).generate(_request(), http)
        assert resp.cost_usd == _EXACT_COST
        await http.aclose()

    @pytest.mark.asyncio
    async def test_cached_greater_than_prompt_is_capped_for_billing(self):
        payload = _openai_payload({
            "prompt_tokens": 1_000_000,
            "completion_tokens": 2_000_000,
            "prompt_tokens_details": {"cached_tokens": 5_000_000},
        })
        http = _http_with(payload)
        resp = await self._provider(**_PRICES).generate(_request(), http)
        # All 1_000_000 prompt tokens priced as cached: 0.25 + 1.0 = 1.25.
        assert resp.cost_usd == 1.25
        assert resp.cached_input_tokens == 1_000_000
        assert resp.input_tokens == 1_000_000
        await http.aclose()

    @pytest.mark.asyncio
    async def test_negative_cached_count_counts_as_zero(self):
        payload = _openai_payload({
            "prompt_tokens": 1_000_000,
            "completion_tokens": 2_000_000,
            "prompt_tokens_details": {"cached_tokens": -400_000},
        })
        http = _http_with(payload)
        resp = await self._provider(**_PRICES).generate(_request(), http)
        assert resp.cost_usd == 2.0
        assert resp.cached_input_tokens == 0
        await http.aclose()

    @pytest.mark.asyncio
    async def test_overridden_model_with_a_cached_price_is_still_not_priced(self):
        payload = _openai_payload({
            "prompt_tokens": 1_000_000,
            "completion_tokens": 2_000_000,
            "prompt_tokens_details": {"cached_tokens": 400_000},
        })
        http = _http_with(payload)
        resp = await self._provider(**_PRICES).generate(_request(model="other-model"), http)
        assert resp.cost_usd is None
        assert resp.cached_input_tokens == 400_000
        await http.aclose()

    @pytest.mark.asyncio
    async def test_openrouter_reported_cost_wins_over_cached_prices(self):
        payload = _openai_payload({
            "prompt_tokens": _RUN_PROMPT,
            "completion_tokens": _RUN_OUTPUT,
            "prompt_tokens_details": {"cached_tokens": _RUN_CACHED},
            "cost": 0.83,
        })
        http = _http_with(payload)
        provider = OpenAIProvider(
            model="wafer-model", api_key="k",
            base_url="https://openrouter.ai/api/v1", **_WAFER_PRICES,
        )
        resp = await provider.generate(_request(), http)
        assert resp.cost_usd == 0.83
        assert resp.cached_input_tokens == _RUN_CACHED
        await http.aclose()

    @pytest.mark.asyncio
    async def test_no_cached_tokens_reported_leaves_the_response_default(self):
        payload = _openai_payload({
            "prompt_tokens": 1_000_000, "completion_tokens": 2_000_000,
        })
        http = _http_with(payload)
        resp = await self._provider(**_PRICES).generate(_request(), http)
        assert resp.cached_input_tokens == 0
        assert resp.cost_usd == 2.0
        await http.aclose()


class TestOtherProvidersKeepTheirBehaviour:
    @pytest.mark.asyncio
    async def test_anthropic_reads_no_cached_tokens_and_prices_the_whole_input(self):
        # Anthropic reports cache reads under usage.cache_read_input_tokens,
        # which this provider does not read yet: the call is priced at the
        # full input price and cached_input_tokens stays 0.
        http = _http_with({
            "content": [{"type": "text", "text": "ok"}],
            "usage": {
                "input_tokens": 1_000_000,
                "output_tokens": 2_000_000,
                "cache_read_input_tokens": 400_000,
            },
        })
        provider = AnthropicProvider(model="claude-test", api_key="k", **_PRICES)
        resp = await provider.generate(_request(), http)
        assert resp.cached_input_tokens == 0
        # 1_000_000 * 1.0 + 2_000_000 * 0.5 = 2.0 (the whole input at the
        # full price, cache_read_input_tokens ignored).
        assert resp.cost_usd == 2.0
        await http.aclose()

    @pytest.mark.asyncio
    async def test_ollama_is_still_free_with_a_cached_price_configured(self):
        http = _http_with({
            "message": {"content": "ok"},
            "prompt_eval_count": 1_000_000, "eval_count": 2_000_000,
        })
        provider = OllamaProvider(model="llama-test", **_PRICES)
        resp = await provider.generate(_request(), http)
        assert resp.cost_usd == 0.0
        assert resp.cached_input_tokens == 0
        await http.aclose()


def test_llm_response_cached_tokens_defaults_to_zero():
    assert LLMResponse(text="ok", provider="openai", model="m").cached_input_tokens == 0
