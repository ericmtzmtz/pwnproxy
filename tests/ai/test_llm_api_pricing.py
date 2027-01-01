"""Provider-published model prices (``GET {base_url}/models``).

Covers ``pwnproxy.ai.llm.pricing`` and its use by the OpenAI-compatible
provider: both catalogue formats (Wafer microcents/cents, OpenRouter USD per
token), exact-over-rounded, unknown model, malformed values, one currency
rule, the cost order (OpenRouter reported cost > API price of the exact model
> configured prices > None), pricing of a model the config does not name, the
extra GET's limits (one request for many concurrent callers, cache TTL with
an injected clock, failure TTL, stale prices kept after a failed refresh, no
API key in logs, no redirect following, a hanging or 500 endpoint that still
lets the generation succeed), and the measured real case repeated with
Wafer's published prices.

MockTransport and an injected clock only: no network, no real provider.
"""
from __future__ import annotations

import asyncio
import logging

import httpx
import pytest

from pwnproxy.ai.llm.client import UnifiedLLMClient
from pwnproxy.ai.llm.config import LLMSettings, ProviderSettings
from pwnproxy.ai.llm.models import LLMMessage, LLMRequest, LLMResponse
from pwnproxy.ai.llm.pricing import (
    CACHE_TTL_S,
    FAILURE_TTL_S,
    ModelPrice,
    PriceSource,
    price_from_catalog,
)
from pwnproxy.ai.llm.providers import build_providers
from pwnproxy.ai.llm.providers.openai import OpenAIProvider

#: Wafer's published prices for DeepSeek-V4.1-Flash-1214: 6,600,000,
#: 50,000,000 and 650,000 microcents per million tokens.
WAFER_MODEL = "DeepSeek-V4.1-Flash-1214"
WAFER_PRICE = ModelPrice(input=0.066, cached_input=0.0065, output=0.5)

#: The measured run: 4.03M uncached + 30.42M cached prompt tokens, 0.7279M
#: output tokens. Wafer's published prices give about 0.8277 USD.
_RUN_PROMPT = 34_450_000
_RUN_CACHED = 30_420_000
_RUN_OUTPUT = 727_900
_RUN_COST = 0.82766


def _wafer_catalog(model: str = WAFER_MODEL, **overrides: object) -> dict:
    pricing = {
        "currency": "usd",
        "input_microcents_per_million": 6_600_000,
        "output_microcents_per_million": 50_000_000,
        "cache_read_microcents_per_million": 650_000,
    }
    pricing.update(overrides)
    return {"data": [{"id": model, "wafer": {"pricing": pricing}}]}


def _openrouter_catalog(model: str = "vendor/m") -> dict:
    return {
        "data": [
            {
                "id": model,
                # USD per token: 0.00000015 / 0.0000006 / 0.000000075.
                "pricing": {
                    "prompt": "0.00000015",
                    "completion": "0.0000006",
                    "input_cache_read": "0.000000075",
                },
            }
        ]
    }


def _request(model: str | None = None) -> LLMRequest:
    return LLMRequest(messages=[LLMMessage(role="user", content="hi")], model=model)


class _Handler:
    """MockTransport handler: catalogue GETs vs chat POSTs, call counting."""

    def __init__(self, catalog: dict | None = None, *, status: int = 200, hang: bool = False):
        self.catalog = catalog
        self.status = status
        self.hang = hang
        self.catalog_calls = 0
        self.chat_calls = 0
        self.seen_auth: list[str | None] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/models"):
            self.catalog_calls += 1
            self.seen_auth.append(request.headers.get("Authorization"))
            if self.hang:
                raise httpx.ReadTimeout("hang", request=request)
            if self.status != 200:
                return httpx.Response(self.status, json={"error": "nope"})
            return httpx.Response(200, json=self.catalog)
        self.chat_calls += 1
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": "ok"}}],
                "usage": {
                    "prompt_tokens": _RUN_PROMPT,
                    "completion_tokens": _RUN_OUTPUT,
                    "prompt_tokens_details": {"cached_tokens": _RUN_CACHED},
                },
            },
        )

    def http(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=httpx.MockTransport(self))


class TestCatalogueParsing:
    def test_wafer_microcents_give_exact_usd_per_mtok(self):
        assert price_from_catalog(_wafer_catalog(), WAFER_MODEL) == ModelPrice(
            input=0.066, cached_input=0.0065, output=0.5
        )

    def test_wafer_rounded_cents_used_only_when_exact_is_absent(self):
        catalog = _wafer_catalog(
            input_microcents_per_million=None,
            output_microcents_per_million=None,
            cache_read_microcents_per_million=None,
            input_cents_per_million=7,
            output_cents_per_million=50,
            cache_read_cents_per_million=1,
        )
        # A ``None`` exact field is malformed, so the rounded sibling answers.
        assert price_from_catalog(catalog, WAFER_MODEL) == ModelPrice(
            input=0.07, cached_input=0.01, output=0.5
        )

    def test_wafer_exact_wins_over_rounded(self):
        catalog = _wafer_catalog(
            input_cents_per_million=99,
            output_cents_per_million=99,
            cache_read_cents_per_million=99,
        )
        assert price_from_catalog(catalog, WAFER_MODEL) == WAFER_PRICE

    def test_openrouter_per_token_strings_converted_to_per_mtok(self):
        assert price_from_catalog(_openrouter_catalog(), "vendor/m") == ModelPrice(
            input=0.15, cached_input=0.075, output=0.6
        )

    def test_openrouter_overrides_are_ignored(self):
        catalog = _openrouter_catalog()
        catalog["data"][0]["pricing"]["overrides"] = {
            "0-1683": {"prompt": "0.001", "completion": "0.001"}
        }
        assert price_from_catalog(catalog, "vendor/m") == ModelPrice(
            input=0.15, cached_input=0.075, output=0.6
        )

    def test_unknown_model_is_none(self):
        assert price_from_catalog(_wafer_catalog(), "other-model") is None

    def test_no_alias_or_prefix_matching(self):
        catalog = {"data": [{"id": WAFER_MODEL, "wafer": _wafer_catalog()["data"][0]["wafer"]}]}
        assert price_from_catalog(catalog, WAFER_MODEL.lower()) is None
        assert price_from_catalog(catalog, f"x/{WAFER_MODEL}") is None

    def test_other_currency_is_no_price(self):
        assert price_from_catalog(_wafer_catalog(currency="eur"), WAFER_MODEL) is None

    def test_missing_currency_is_no_price(self):
        catalog = _wafer_catalog()
        del catalog["data"][0]["wafer"]["pricing"]["currency"]
        assert price_from_catalog(catalog, WAFER_MODEL) is None

    @pytest.mark.parametrize(
        "input_value",
        [-1, True, "0.066", None, float("inf"), [], {}],
    )
    def test_malformed_input_price_drops_the_whole_price(self, input_value):
        catalog = _wafer_catalog(
            input_microcents_per_million=input_value,
            input_cents_per_million=None,
        )
        assert price_from_catalog(catalog, WAFER_MODEL) is None

    @pytest.mark.parametrize(
        "output_value",
        [-1, True, "0.5", None, float("nan"), [], {}],
    )
    def test_malformed_output_price_drops_the_whole_price(self, output_value):
        catalog = _wafer_catalog(
            output_microcents_per_million=output_value,
            output_cents_per_million=None,
        )
        assert price_from_catalog(catalog, WAFER_MODEL) is None

    @pytest.mark.parametrize(
        "cached_value",
        [-1, True, "0.0065", float("inf"), [], {}],
    )
    def test_malformed_cached_price_only_drops_the_cached_price(self, cached_value):
        catalog = _wafer_catalog(
            cache_read_microcents_per_million=cached_value,
            cache_read_cents_per_million=None,
        )
        assert price_from_catalog(catalog, WAFER_MODEL) == ModelPrice(
            input=0.066, cached_input=None, output=0.5
        )

    def test_openrouter_malformed_cached_only_drops_the_cached_price(self):
        catalog = _openrouter_catalog()
        catalog["data"][0]["pricing"]["input_cache_read"] = "free"
        assert price_from_catalog(catalog, "vendor/m") == ModelPrice(
            input=0.15, cached_input=None, output=0.6
        )

    @pytest.mark.parametrize("data", [None, [], {"nope": []}, {"data": "x"}, "text", 42])
    def test_other_shapes_are_no_price(self, data):
        assert price_from_catalog(data, WAFER_MODEL) is None

    def test_zero_prices_are_valid(self):
        catalog = _wafer_catalog(
            input_microcents_per_million=0,
            output_microcents_per_million=0,
            cache_read_microcents_per_million=0,
        )
        assert price_from_catalog(catalog, WAFER_MODEL) == ModelPrice(
            input=0.0, cached_input=0.0, output=0.0
        )


class TestPriceSource:
    @pytest.mark.asyncio
    async def test_measured_wafer_run_priced_from_the_published_catalogue(self):
        handler = _Handler(_wafer_catalog())
        source = PriceSource()
        provider = OpenAIProvider(
            model=WAFER_MODEL, api_key="k", base_url="https://api.wafer.ai/v1",
            price_source=source,
        )
        async with handler.http() as http:
            resp = await provider.generate(_request(), http)
        assert resp.cost_usd == pytest.approx(_RUN_COST)
        assert resp.cached_input_tokens == _RUN_CACHED
        assert (handler.catalog_calls, handler.chat_calls) == (1, 1)

    @pytest.mark.asyncio
    async def test_api_price_wins_over_a_different_configured_price(self):
        handler = _Handler(_wafer_catalog())
        provider = OpenAIProvider(
            model=WAFER_MODEL, api_key="k", base_url="https://api.wafer.ai/v1",
            input_price_per_mtok=1.0, output_price_per_mtok=2.0,
            cached_input_price_per_mtok=0.5, price_source=PriceSource(),
        )
        async with handler.http() as http:
            resp = await provider.generate(_request(), http)
        assert resp.cost_usd == pytest.approx(_RUN_COST)

    @pytest.mark.asyncio
    async def test_model_override_is_priced_through_the_api(self):
        # A role pinned to another model of the same provider: the config
        # names a different model, yet the API price prices the call.
        catalog = _wafer_catalog(model="OTHER-MODEL")
        handler = _Handler(catalog)
        provider = OpenAIProvider(
            model=WAFER_MODEL, api_key="k", base_url="https://api.wafer.ai/v1",
            price_source=PriceSource(),
        )
        async with handler.http() as http:
            resp = await provider.generate(_request(model="OTHER-MODEL"), http)
        assert resp.cost_usd == pytest.approx(_RUN_COST)

    @pytest.mark.asyncio
    async def test_model_override_with_no_published_price_and_no_config_depth_is_unknown(self):
        # Only the configured model id has a published price; an override
        # to a model nobody publishes is ``None``, never the configured
        # model's tariff.
        handler = _Handler(_wafer_catalog())
        provider = OpenAIProvider(
            model=WAFER_MODEL, api_key="k", base_url="https://api.wafer.ai/v1",
            price_source=PriceSource(),
        )
        async with handler.http() as http:
            resp = await provider.generate(_request(model="some-other-model"), http)
        assert resp.cost_usd is None

    @pytest.mark.asyncio
    async def test_api_price_without_cached_rate_bills_cached_at_input_price(self):
        catalog = _wafer_catalog(
            cache_read_microcents_per_million=None,
            cache_read_cents_per_million=None,
        )
        handler = _Handler(catalog)
        provider = OpenAIProvider(
            model=WAFER_MODEL, api_key="k", base_url="https://api.wafer.ai/v1",
            price_source=PriceSource(),
        )
        async with handler.http() as http:
            resp = await provider.generate(_request(), http)
        expected = (
            _RUN_PROMPT * 0.066 + _RUN_OUTPUT * 0.5
        ) / 1_000_000
        assert resp.cost_usd == pytest.approx(expected)

    @pytest.mark.asyncio
    async def test_falls_back_to_configured_prices_when_the_api_has_no_price(self):
        handler = _Handler(_wafer_catalog(model="some-other-model"))
        provider = OpenAIProvider(
            model=WAFER_MODEL, api_key="k", base_url="https://api.wafer.ai/v1",
            input_price_per_mtok=1.0, output_price_per_mtok=2.0,
            price_source=PriceSource(),
        )
        async with handler.http() as http:
            resp = await provider.generate(_request(), http)
        # All prompt tokens at the configured input price: 34.45M * 1.0 +
        # 0.7279M * 2.0 = 35.9058.
        assert resp.cost_usd == pytest.approx(
            (_RUN_PROMPT * 1.0 + _RUN_OUTPUT * 2.0) / 1_000_000
        )

    @pytest.mark.asyncio
    async def test_falls_back_to_configured_prices_when_the_api_fails(self):
        handler = _Handler(status=500)
        provider = OpenAIProvider(
            model=WAFER_MODEL, api_key="k", base_url="https://api.wafer.ai/v1",
            input_price_per_mtok=1.0, output_price_per_mtok=2.0,
            price_source=PriceSource(),
        )
        async with handler.http() as http:
            resp = await provider.generate(_request(), http)
        assert resp.cost_usd == pytest.approx(
            (_RUN_PROMPT * 1.0 + _RUN_OUTPUT * 2.0) / 1_000_000
        )

    @pytest.mark.asyncio
    async def test_generation_succeeds_when_the_models_endpoint_hangs(self):
        handler = _Handler(_wafer_catalog(), hang=True)
        provider = OpenAIProvider(
            model=WAFER_MODEL, api_key="k", base_url="https://api.wafer.ai/v1",
            price_source=PriceSource(),
        )
        async with handler.http() as http:
            resp = await provider.generate(_request(), http)
        assert resp.text == "ok"
        assert resp.cost_usd is None

    @pytest.mark.asyncio
    async def test_generation_succeeds_when_the_models_endpoint_returns_500(self):
        handler = _Handler(_wafer_catalog(), status=500)
        provider = OpenAIProvider(
            model=WAFER_MODEL, api_key="k", base_url="https://api.wafer.ai/v1",
            price_source=PriceSource(),
        )
        async with handler.http() as http:
            resp = await provider.generate(_request(), http)
        assert resp.text == "ok"
        assert resp.cost_usd is None

    @pytest.mark.asyncio
    async def test_one_catalogue_request_for_many_concurrent_calls(self):
        handler = _Handler(_wafer_catalog())
        source = PriceSource()
        provider = OpenAIProvider(
            model=WAFER_MODEL, api_key="k", base_url="https://api.wafer.ai/v1",
            price_source=source,
        )

        async def one() -> float | None:
            async with handler.http() as http:
                return (await provider.generate(_request(), http)).cost_usd

        results = await asyncio.gather(*(one() for _ in range(10)))
        assert handler.catalog_calls == 1
        assert handler.chat_calls == 10
        assert all(cost == pytest.approx(_RUN_COST) for cost in results)

    @pytest.mark.asyncio
    async def test_cache_expires_after_the_ttl_with_an_injected_clock(self):
        now = [1000.0]
        handler = _Handler(_wafer_catalog())
        source = PriceSource(clock=lambda: now[0])
        api = "k"
        async with handler.http() as http:
            assert await source.price_for("https://api.wafer.ai/v1", WAFER_MODEL, api_key=api, http=http) == WAFER_PRICE
            now[0] += CACHE_TTL_S - 1
            assert await source.price_for("https://api.wafer.ai/v1", WAFER_MODEL, api_key=api, http=http) == WAFER_PRICE
            assert handler.catalog_calls == 1
            now[0] += 2  # past the TTL
            assert await source.price_for("https://api.wafer.ai/v1", WAFER_MODEL, api_key=api, http=http) == WAFER_PRICE
            assert handler.catalog_calls == 2

    @pytest.mark.asyncio
    async def test_failed_fetch_is_remembered_for_the_failure_ttl(self):
        now = [1000.0]
        handler = _Handler(status=500)
        source = PriceSource(clock=lambda: now[0])
        async with handler.http() as http:
            assert await source.price_for("https://api.wafer.ai/v1", WAFER_MODEL, api_key="k", http=http) is None
            assert await source.price_for("https://api.wafer.ai/v1", WAFER_MODEL, api_key="k", http=http) is None
            assert handler.catalog_calls == 1
            now[0] += FAILURE_TTL_S + 1
            assert await source.price_for("https://api.wafer.ai/v1", WAFER_MODEL, api_key="k", http=http) is None
            assert handler.catalog_calls == 2

    @pytest.mark.asyncio
    async def test_stale_prices_are_kept_after_a_failed_refresh(self):
        now = [1000.0]
        handler = _Handler(_wafer_catalog())
        source = PriceSource(clock=lambda: now[0])
        async with handler.http() as http:
            assert await source.price_for("https://api.wafer.ai/v1", WAFER_MODEL, api_key="k", http=http) == WAFER_PRICE
            # Past the TTL and the endpoint now fails: the last good prices
            # still answer the lookup.
            now[0] += CACHE_TTL_S + 1
            handler.status = 500
            assert await source.price_for("https://api.wafer.ai/v1", WAFER_MODEL, api_key="k", http=http) == WAFER_PRICE
            assert handler.catalog_calls == 2

    @pytest.mark.asyncio
    async def test_cached_price_survives_a_failed_refresh(self):
        now = [1000.0]
        handler = _Handler(_wafer_catalog())
        source = PriceSource(clock=lambda: now[0])
        async with handler.http() as http:
            first = await source.price_for("https://api.wafer.ai/v1", WAFER_MODEL, api_key="k", http=http)
            now[0] += CACHE_TTL_S + 1
            handler.status = 500
            second = await source.price_for("https://api.wafer.ai/v1", WAFER_MODEL, api_key="k", http=http)
        assert first == second == WAFER_PRICE

    @pytest.mark.asyncio
    async def test_cache_key_separates_accounts(self):
        handler = _Handler(_wafer_catalog())
        source = PriceSource()
        async with handler.http() as http:
            await source.price_for("https://api.wafer.ai/v1", WAFER_MODEL, api_key="key-one", http=http)
            await source.price_for("https://api.wafer.ai/v1", WAFER_MODEL, api_key="key-two", http=http)
        # Two accounts on one gateway still fetch separately.
        assert handler.catalog_calls == 2

    @pytest.mark.asyncio
    async def test_repr_and_warning_logs_never_contain_the_api_key(self, caplog):
        secret = "sk-super-secret-key-value"
        handler = _Handler(_wafer_catalog())
        handler.status = 200
        source = PriceSource()
        async with handler.http() as http:
            await source.price_for("https://api.wafer.ai/v1", WAFER_MODEL, api_key=secret, http=http)

        failing = _Handler(status=500)
        with caplog.at_level(logging.WARNING, logger="pwnproxy.ai.llm.pricing"):
            async with failing.http() as http:
                await source.price_for(
                    "https://api.wafer.ai/v2", WAFER_MODEL, api_key=secret, http=http
                )

        assert repr(source) == "PriceSource(catalogues=1)"
        assert secret not in repr(source)
        assert [r.getMessage() for r in caplog.records] and all(
            secret not in r.getMessage() for r in caplog.records
        )
        assert all(secret not in str(r.args) for r in caplog.records)

    @pytest.mark.asyncio
    async def test_authorization_header_sent_to_the_catalogue(self):
        handler = _Handler(_wafer_catalog())
        source = PriceSource()
        async with handler.http() as http:
            await source.price_for("https://api.wafer.ai/v1", WAFER_MODEL, api_key="sk-secret", http=http)
        assert handler.seen_auth == ["Bearer sk-secret"]

    @pytest.mark.asyncio
    async def test_no_authorization_header_without_a_key(self):
        handler = _Handler(_wafer_catalog())
        source = PriceSource()
        async with handler.http() as http:
            await source.price_for("https://api.wafer.ai/v1", WAFER_MODEL, api_key=None, http=http)
        assert handler.seen_auth == [None]

    @pytest.mark.asyncio
    async def test_redirect_is_not_followed(self):
        seen = []

        def redirect(request: httpx.Request) -> httpx.Response:
            seen.append(str(request.url))
            if request.url.path.endswith("/models"):
                return httpx.Response(302, headers={"Location": "https://elsewhere.test/models"})
            return httpx.Response(200, json=_wafer_catalog())

        source = PriceSource()
        async with httpx.AsyncClient(transport=httpx.MockTransport(redirect)) as http:
            assert await source.price_for("https://api.wafer.ai/v1", WAFER_MODEL, api_key="k", http=http) is None
        assert seen == ["https://api.wafer.ai/v1/models"]

    @pytest.mark.asyncio
    async def test_oversized_catalogue_is_refused(self, monkeypatch):
        import pwnproxy.ai.llm.pricing as pricing_mod

        monkeypatch.setattr(pricing_mod, "MAX_RESPONSE_BYTES", 32)
        source = PriceSource()
        async with httpx.AsyncClient(transport=httpx.MockTransport(_Handler(_wafer_catalog()))) as http:
            assert await source.price_for("https://api.wafer.ai/v1", WAFER_MODEL, api_key="k", http=http) is None

    @pytest.mark.asyncio
    async def test_failure_log_has_no_key_body_or_full_url(self, caplog):
        handler = _Handler(status=500)
        # The 500 body carries a secret echo; it must not reach the log.
        def logged_handler(request: httpx.Request) -> httpx.Response:
            if request.url.path.endswith("/models"):
                return httpx.Response(500, json={"error": "boom sk-secret-token"})
            return handler(request)

        source = PriceSource()
        with caplog.at_level(logging.WARNING, logger="pwnproxy.ai.llm.pricing"):
            async with httpx.AsyncClient(transport=httpx.MockTransport(logged_handler)) as http:
                assert await source.price_for(
                    "https://api.wafer.ai/v1", WAFER_MODEL, api_key="sk-secret-token", http=http
                ) is None
        messages = [r.getMessage() for r in caplog.records]
        assert len(messages) == 1
        assert "sk-secret-token" not in messages[0]
        assert "boom" not in messages[0]
        assert "https://api.wafer.ai/v1/models" not in messages[0]
        assert "api.wafer.ai" in messages[0]

    @pytest.mark.asyncio
    async def test_network_error_reads_as_no_price(self):
        def failing(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("refused", request=request)

        source = PriceSource()
        async with httpx.AsyncClient(transport=httpx.MockTransport(failing)) as http:
            assert await source.price_for("https://api.wafer.ai/v1", WAFER_MODEL, api_key="k", http=http) is None


class TestCostOrder:
    @pytest.mark.asyncio
    async def test_openrouter_reported_cost_wins_over_the_catalogue(self):
        seen = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(request.url.path)
            if request.url.path.endswith("/models"):
                return httpx.Response(200, json=_openrouter_catalog())
            return httpx.Response(
                200,
                json={
                    "choices": [{"message": {"content": "ok"}}],
                    "usage": {
                        "prompt_tokens": _RUN_PROMPT,
                        "completion_tokens": _RUN_OUTPUT,
                        "prompt_tokens_details": {"cached_tokens": _RUN_CACHED},
                        "cost": 0.83,
                    },
                },
            )

        provider = OpenAIProvider(
            model="vendor/m", api_key="k", base_url="https://openrouter.ai/api/v1",
            price_source=PriceSource(),
        )
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            resp = await provider.generate(_request(), http)
        assert resp.cost_usd == 0.83
        # OpenRouter's own cost is authoritative: the catalogue need not be
        # fetched at all for a call that already came priced.
        assert seen == ["/api/v1/chat/completions"]

    @pytest.mark.asyncio
    async def test_openrouter_catalogue_price_used_when_usage_has_no_cost(self):
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path.endswith("/models"):
                return httpx.Response(200, json=_openrouter_catalog())
            return httpx.Response(
                200,
                json={
                    "choices": [{"message": {"content": "ok"}}],
                    "usage": {"prompt_tokens": 0, "completion_tokens": 0},
                },
            )

        provider = OpenAIProvider(
            model="vendor/m", api_key="k", base_url="https://openrouter.ai/api/v1",
            price_source=PriceSource(),
        )
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            resp = await provider.generate(_request(), http)
        assert resp.cost_usd == 0.0

    @pytest.mark.asyncio
    async def test_configured_prices_used_when_the_catalogue_has_no_price(self):
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path.endswith("/models"):
                return httpx.Response(200, json=_wafer_catalog(model="other"))
            return httpx.Response(
                200,
                json={
                    "choices": [{"message": {"content": "ok"}}],
                    "usage": {"prompt_tokens": 1_000_000, "completion_tokens": 2_000_000},
                },
            )

        provider = OpenAIProvider(
            model=WAFER_MODEL, api_key="k", base_url="https://api.wafer.ai/v1",
            input_price_per_mtok=1.0, output_price_per_mtok=0.5,
            price_source=PriceSource(),
        )
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            resp = await provider.generate(_request(), http)
        assert resp.cost_usd == 2.0

    @pytest.mark.asyncio
    async def test_no_source_no_prices_is_unknown(self):
        provider = OpenAIProvider(
            model=WAFER_MODEL, api_key="k", base_url="https://api.wafer.ai/v1",
        )
        async with _Handler(_wafer_catalog()).http() as http:
            resp = await provider.generate(_request(), http)
        assert resp.cost_usd is None


class TestBuildProvidersWiring:
    def test_build_providers_injects_one_shared_price_source_into_openai(self):
        settings = LLMSettings(
            openai=ProviderSettings(model=WAFER_MODEL, api_key="k", base_url="https://api.wafer.ai/v1"),
        )
        providers = build_providers(settings)
        assert isinstance(providers["openai"].price_source, PriceSource)
        # Only the OpenAI-compatible provider reads published prices.
        assert not hasattr(providers["anthropic"], "price_source")
        assert not hasattr(providers["ollama"], "price_source")

    def test_two_builds_share_the_process_wide_source(self):
        settings = LLMSettings(
            openai=ProviderSettings(model=WAFER_MODEL, api_key="k", base_url="https://api.wafer.ai/v1"),
        )
        first = build_providers(settings)["openai"]
        second = build_providers(settings)["openai"]
        assert first.price_source is second.price_source

    def test_an_injected_source_is_used_as_is(self):
        source = PriceSource()
        settings = LLMSettings(
            openai=ProviderSettings(model=WAFER_MODEL, api_key="k", base_url="https://api.wafer.ai/v1"),
        )
        assert build_providers(settings, price_source=source)["openai"].price_source is source


class TestPinnedProviderPricing:
    """A role pinned to ANOTHER provider/model is priced with THAT provider and model.

    The role route puts ``provider`` and ``model`` on the LLMRequest. The pinned
    provider object (built from its own ``[ai.<provider>]`` section: base_url,
    api_key, configured prices) receives that request, so the price lookup uses
    the pinned provider's base_url and api_key and the pinned model id — never
    the chain default's model or its configured tariff.
    """

    @pytest.mark.asyncio
    async def test_role_pinned_to_another_model_is_priced_from_that_model_catalogue(self):
        handler = _Handler(_wafer_catalog(model="OTHER-MODEL"))
        settings = LLMSettings(
            provider="openai",
            openai=ProviderSettings(
                model=WAFER_MODEL,
                api_key="sk-openai-key",
                base_url="https://api.wafer.ai/v1",
                input_price_per_mtok=1.0,
                output_price_per_mtok=2.0,
            ),
            anthropic=ProviderSettings(model="claude-x", api_key=None),
            ollama=ProviderSettings(model="llama-x"),
        )
        providers = build_providers(settings, price_source=PriceSource())
        client = UnifiedLLMClient(
            providers=providers,
            chain=["openai"],
            transport=httpx.MockTransport(handler),
        )
        request = LLMRequest(
            messages=[LLMMessage(role="user", content="hi")],
            provider="openai",
            model="OTHER-MODEL",
        )
        resp = await client.generate(request)
        assert (resp.provider, resp.model) == ("openai", "OTHER-MODEL")
        # The published catalogue price of OTHER-MODEL wins over the config's
        # WAFER_MODEL tariff (which applies to the configured model only).
        assert resp.cost_usd == pytest.approx(_RUN_COST)
        await client.aclose()

    @pytest.mark.asyncio
    async def test_pinned_other_provider_is_priced_by_that_provider_and_model(self):
        """Pinned to ``anthropic`` while the chain head is ``openai``: the
        OpenAI-compatible provider is never called or priced for the call; the
        pinned provider answers and its response is what carries the cost.
        """
        openai = _Handler(_wafer_catalog())
        settings = LLMSettings(
            provider="openai",
            openai=ProviderSettings(
                model=WAFER_MODEL, api_key="k", base_url="https://api.wafer.ai/v1"
            ),
            anthropic=ProviderSettings(model="claude-x", api_key="sk-ant-key"),
            ollama=ProviderSettings(model="llama-x"),
        )
        providers = build_providers(settings, price_source=PriceSource())
        seen: list[tuple[str | None, str | None]] = []
        providers["anthropic"] = _PinnedProviderProbe("anthropic", seen, cost_usd=0.5)
        client = UnifiedLLMClient(
            providers=providers,
            chain=["openai", "anthropic"],
            transport=httpx.MockTransport(openai),
        )
        request = LLMRequest(
            messages=[LLMMessage(role="user", content="hi")],
            provider="anthropic",
            model="claude-pinned",
        )
        resp = await client.generate(request)
        assert (
            resp.provider,
            resp.model,
            resp.cost_usd,
            seen,
            openai.chat_calls,
            openai.catalog_calls,
        ) == ("anthropic", "claude-pinned", 0.5, [("anthropic", "claude-pinned")], 0, 0)
        await client.aclose()


class _PinnedProviderProbe:
    """Minimal provider double: records the pinned request and returns a cost."""

    def __init__(
        self,
        name: str,
        seen: list[tuple[str | None, str | None]],
        *,
        cost_usd: float,
    ) -> None:
        self.name = name
        self._seen = seen
        self._cost_usd = cost_usd

    async def generate(self, request, http):  # noqa: ARG002 - provider signature
        self._seen.append((request.provider, request.model))
        return LLMResponse(
            text="from anthropic",
            provider=self.name,
            model=request.model or "m",
            cost_usd=self._cost_usd,
        )
