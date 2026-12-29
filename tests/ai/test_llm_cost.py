"""LLM call cost (pwnagent lot B0, commit 3).

Covers ``LLMResponse.cost_usd`` end to end: the config keys
(``input_price_per_mtok`` / ``output_price_per_mtok``) and their validation,
the order consulted to price a call (OpenRouter ``usage.cost`` — with the
BYOK upstream charge added when present — then Ollama's free ``0.0``, then
the configured per-million-token prices for the configured model only, then
``None``), and the ledger column with its additive migration over a legacy
``ai_usage.db`` that predates both ``agent`` and ``cost_usd``.

MockTransport only: no real network, no real provider.
"""

from __future__ import annotations

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.ai.llm.config import LLMSettings, ProviderSettings, load_llm_config
from pwnproxy.ai.llm.errors import LLMConfigError
from pwnproxy.ai.llm.models import LLMMessage, LLMRequest, LLMResponse
from pwnproxy.ai.llm.providers import build_providers
from pwnproxy.ai.llm.providers.anthropic import AnthropicProvider
from pwnproxy.ai.llm.providers.ollama import OllamaProvider
from pwnproxy.ai.llm.providers.openai import OpenAIProvider
from pwnproxy.ai.llm.usage import UsageLedger

# 1_000_000 input tokens at $0.25/Mtok + 2_000_000 output at $0.50/Mtok = 1.25,
# every operand exactly representable, so the assertions can be exact.
_IN_TOKENS = 1_000_000
_OUT_TOKENS = 2_000_000
_PRICES = {"input_price_per_mtok": 0.25, "output_price_per_mtok": 0.5}
_CONFIGURED_COST = 1.25


def _request(model: str | None = None) -> LLMRequest:
    return LLMRequest(messages=[LLMMessage(role="user", content="hi")], model=model)


def _http_with(payload: dict):
    import httpx

    return httpx.AsyncClient(
        transport=httpx.MockTransport(lambda req: httpx.Response(200, json=payload))
    )


def _openai_payload(usage: dict) -> dict:
    return {"choices": [{"message": {"content": "ok"}}], "usage": usage}


class TestPriceConfig:
    def test_both_prices_accepted_together_including_zero(self):
        settings = ProviderSettings(
            model="m", input_price_per_mtok=0.0, output_price_per_mtok=0.0,
        )
        assert (settings.input_price_per_mtok, settings.output_price_per_mtok) == (0.0, 0.0)

    def test_no_prices_is_the_default(self):
        settings = ProviderSettings(model="m")
        assert (settings.input_price_per_mtok, settings.output_price_per_mtok) == (None, None)

    @pytest.mark.parametrize(
        "kwargs",
        [
            {"input_price_per_mtok": 0.25},
            {"output_price_per_mtok": 0.5},
        ],
    )
    def test_only_one_price_is_a_config_error(self, kwargs):
        with pytest.raises(LLMConfigError, match="must be set together"):
            ProviderSettings(model="m", **kwargs)

    @pytest.mark.parametrize(
        "kwargs",
        [
            {"input_price_per_mtok": -0.25, "output_price_per_mtok": 0.5},
            {"input_price_per_mtok": 0.25, "output_price_per_mtok": -0.5},
            {"input_price_per_mtok": float("inf"), "output_price_per_mtok": 0.5},
            {"input_price_per_mtok": 0.25, "output_price_per_mtok": float("nan")},
        ],
    )
    def test_negative_infinite_or_nan_price_is_a_config_error(self, kwargs):
        with pytest.raises(LLMConfigError, match="finite, non-negative"):
            ProviderSettings(model="m", **kwargs)

    def test_prices_read_from_every_provider_section_of_the_file(self, tmp_path, monkeypatch):
        for var in ("PWNPROXY_AI_OPENAI_API_KEY", "OPENAI_API_KEY"):
            monkeypatch.delenv(var, raising=False)
        (tmp_path / "config.toml").write_text(
            """
            [ai.ollama]
            input_price_per_mtok = 0.1
            output_price_per_mtok = 0.2

            [ai.openai]
            input_price_per_mtok = 0.25
            output_price_per_mtok = 0.5

            [ai.anthropic]
            input_price_per_mtok = 3
            output_price_per_mtok = 15
            """,
            encoding="utf-8",
        )
        settings = load_llm_config(config_dir=tmp_path)
        assert (settings.ollama.input_price_per_mtok, settings.ollama.output_price_per_mtok) == (0.1, 0.2)
        assert (settings.openai.input_price_per_mtok, settings.openai.output_price_per_mtok) == (0.25, 0.5)
        assert (settings.anthropic.input_price_per_mtok, settings.anthropic.output_price_per_mtok) == (3.0, 15.0)

    def test_one_sided_price_in_the_file_is_a_config_error(self, tmp_path, monkeypatch):
        monkeypatch.delenv("OPENAI_API_KEY", raising=False)
        (tmp_path / "config.toml").write_text(
            '[ai.openai]\ninput_price_per_mtok = 0.25\n', encoding="utf-8",
        )
        with pytest.raises(LLMConfigError, match="must be set together"):
            load_llm_config(config_dir=tmp_path)

    def test_build_providers_passes_the_prices_to_each_provider(self):
        settings = LLMSettings(
            openai=ProviderSettings(model="gpt-x", **_PRICES),
            anthropic=ProviderSettings(model="claude-x", **_PRICES),
            ollama=ProviderSettings(model="llama-x", **_PRICES),
        )
        providers = build_providers(settings)
        for name in ("openai", "anthropic", "ollama"):
            assert providers[name].input_price_per_mtok == 0.25
            assert providers[name].output_price_per_mtok == 0.5


class TestOpenRouterCost:
    @staticmethod
    def _provider(**kwargs) -> OpenAIProvider:
        return OpenAIProvider(
            model="vendor/test-model", api_key="k",
            base_url="https://openrouter.ai/api/v1", **kwargs,
        )

    @pytest.mark.asyncio
    async def test_usage_cost_is_the_cost(self):
        http = _http_with(_openai_payload({
            "prompt_tokens": 10, "completion_tokens": 5, "cost": 0.25,
        }))
        resp = await self._provider().generate(_request(), http)
        assert resp.cost_usd == 0.25
        await http.aclose()

    @pytest.mark.asyncio
    async def test_usage_cost_wins_over_configured_prices(self):
        http = _http_with(_openai_payload({
            "prompt_tokens": _IN_TOKENS, "completion_tokens": _OUT_TOKENS, "cost": 0.25,
        }))
        resp = await self._provider(**_PRICES).generate(_request(), http)
        assert resp.cost_usd == 0.25
        await http.aclose()

    @pytest.mark.asyncio
    async def test_byok_adds_the_upstream_inference_cost(self):
        # OpenRouter docs (usage accounting): ``cost_details.
        # upstream_inference_cost`` is the charge billed by the upstream
        # provider and is only reported for BYOK requests, where the
        # provider invoices inference separately from OpenRouter's own
        # charge in ``usage.cost`` — the real total is the sum.
        http = _http_with(_openai_payload({
            "prompt_tokens": 10, "completion_tokens": 5, "cost": 0.25,
            "is_byok": True,
            "cost_details": {"upstream_inference_cost": 0.5},
        }))
        resp = await self._provider().generate(_request(), http)
        assert resp.cost_usd == 0.75
        await http.aclose()

    @pytest.mark.asyncio
    async def test_upstream_cost_is_ignored_when_not_byok(self):
        http = _http_with(_openai_payload({
            "prompt_tokens": 10, "completion_tokens": 5, "cost": 0.25,
            "is_byok": False,
            "cost_details": {"upstream_inference_cost": 0.5},
        }))
        resp = await self._provider().generate(_request(), http)
        assert resp.cost_usd == 0.25
        await http.aclose()

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "upstream",
        [None, "0.5", True, -0.5],
    )
    async def test_unusable_upstream_cost_adds_nothing(self, upstream):
        http = _http_with(_openai_payload({
            "prompt_tokens": 10, "completion_tokens": 5, "cost": 0.25,
            "is_byok": True,
            "cost_details": {"upstream_inference_cost": upstream},
        }))
        resp = await self._provider().generate(_request(), http)
        assert resp.cost_usd == 0.25
        await http.aclose()

    @pytest.mark.asyncio
    @pytest.mark.parametrize("bad_cost", ["0.25", True, -0.25])
    async def test_unusable_usage_cost_falls_through_to_configured_prices(self, bad_cost):
        http = _http_with(_openai_payload({
            "prompt_tokens": _IN_TOKENS, "completion_tokens": _OUT_TOKENS, "cost": bad_cost,
        }))
        resp = await self._provider(**_PRICES).generate(_request(), http)
        assert resp.cost_usd == _CONFIGURED_COST
        await http.aclose()

    @pytest.mark.asyncio
    async def test_unusable_usage_cost_without_prices_is_unknown_not_zero(self):
        http = _http_with(_openai_payload({
            "prompt_tokens": 10, "completion_tokens": 5, "cost": "free!",
        }))
        resp = await self._provider().generate(_request(), http)
        assert resp.cost_usd is None
        await http.aclose()

    @pytest.mark.asyncio
    async def test_usage_cost_outside_openrouter_is_not_read(self):
        http = _http_with(_openai_payload({
            "prompt_tokens": 10, "completion_tokens": 5, "cost": 0.25,
        }))
        provider = OpenAIProvider(
            model="gpt-x", api_key="k", base_url="https://api.openai.com/v1",
        )
        resp = await provider.generate(_request(), http)
        assert resp.cost_usd is None
        await http.aclose()


class TestConfiguredPriceCost:
    @pytest.mark.asyncio
    async def test_anthropic_configured_model_prices_the_call(self):
        http = _http_with({
            "content": [{"type": "text", "text": "ok"}],
            "usage": {"input_tokens": _IN_TOKENS, "output_tokens": _OUT_TOKENS},
        })
        provider = AnthropicProvider(model="claude-test", api_key="k", **_PRICES)
        resp = await provider.generate(_request(), http)
        assert resp.cost_usd == _CONFIGURED_COST
        await http.aclose()

    @pytest.mark.asyncio
    async def test_anthropic_other_requested_model_is_not_priced(self):
        http = _http_with({
            "content": [{"type": "text", "text": "ok"}],
            "usage": {"input_tokens": _IN_TOKENS, "output_tokens": _OUT_TOKENS},
        })
        provider = AnthropicProvider(model="claude-test", api_key="k", **_PRICES)
        resp = await provider.generate(_request(model="claude-other"), http)
        assert resp.cost_usd is None
        await http.aclose()

    @pytest.mark.asyncio
    async def test_openai_compatible_other_requested_model_is_not_priced(self):
        http = _http_with(_openai_payload({
            "prompt_tokens": _IN_TOKENS, "completion_tokens": _OUT_TOKENS,
        }))
        provider = OpenAIProvider(
            model="gpt-test", api_key="k", base_url="https://api.deepseek.com", **_PRICES,
        )
        resp = await provider.generate(_request(model="deepseek-other"), http)
        assert resp.cost_usd is None
        await http.aclose()

    @pytest.mark.asyncio
    async def test_openai_compatible_requested_configured_model_is_priced(self):
        http = _http_with(_openai_payload({
            "prompt_tokens": _IN_TOKENS, "completion_tokens": _OUT_TOKENS,
        }))
        provider = OpenAIProvider(
            model="gpt-test", api_key="k", base_url="https://api.deepseek.com", **_PRICES,
        )
        resp = await provider.generate(_request(model="gpt-test"), http)
        assert resp.cost_usd == _CONFIGURED_COST
        await http.aclose()

    @pytest.mark.asyncio
    async def test_no_prices_anywhere_is_unknown(self):
        http = _http_with({
            "content": [{"type": "text", "text": "ok"}],
            "usage": {"input_tokens": _IN_TOKENS, "output_tokens": _OUT_TOKENS},
        })
        provider = AnthropicProvider(model="claude-test", api_key="k")
        resp = await provider.generate(_request(), http)
        assert resp.cost_usd is None
        await http.aclose()


class TestOllamaCost:
    @pytest.mark.asyncio
    async def test_ollama_is_free_even_with_prices_configured(self):
        http = _http_with({
            "message": {"content": "ok"},
            "prompt_eval_count": _IN_TOKENS, "eval_count": _OUT_TOKENS,
        })
        provider = OllamaProvider(model="llama-test", **_PRICES)
        resp = await provider.generate(_request(), http)
        assert resp.cost_usd == 0.0
        await http.aclose()


# A ledger from before this change: no `agent`, no `cost_usd`.
_LEGACY_SCHEMA = """
CREATE TABLE ai_usage (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts VARCHAR(40),
    provider VARCHAR(30) NOT NULL,
    model VARCHAR(100),
    status VARCHAR(10) NOT NULL,
    input_tokens INTEGER,
    output_tokens INTEGER,
    latency_ms INTEGER,
    error TEXT,
    request_summary TEXT,
    workflow VARCHAR(30),
    operation VARCHAR(30),
    fallback_from VARCHAR(30),
    fallback_to VARCHAR(30),
    circuit_state VARCHAR(15),
    schema_retry INTEGER,
    success BOOLEAN
)
"""


class TestLedgerCost:
    @pytest.mark.asyncio
    async def test_legacy_database_gains_the_cost_column(self, tmp_path):
        engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'legacy.db'}")
        async with engine.begin() as conn:
            await conn.execute(text(_LEGACY_SCHEMA))
            await conn.execute(
                text(
                    "INSERT INTO ai_usage (ts, provider, model, status, input_tokens, "
                    "output_tokens, latency_ms, success) VALUES "
                    "('2026-01-01T00:00:00+00:00', 'openai', 'gpt-4', 'ok', 10, 20, 150, 1)"
                )
            )

        ledger = UsageLedger(engine)
        await ledger._ensure_table()
        await ledger.record_ok(LLMResponse(
            text="ok", provider="openai", model="gpt-4", cost_usd=1.25,
        ))
        await ledger.record_ok(LLMResponse(
            text="ok", provider="anthropic", model="claude-test",
        ))
        await ledger.record_error("ollama", "error", "down")

        async with engine.connect() as conn:
            columns = {
                row[1]
                for row in (await conn.execute(text("PRAGMA table_info(ai_usage)"))).fetchall()
            }
            rows = [
                tuple(row)
                for row in (await conn.execute(
                    text("SELECT provider, cost_usd FROM ai_usage ORDER BY id")
                )).fetchall()
            ]
        assert "cost_usd" in columns
        assert rows == [
            ("openai", None),        # legacy row: unknown cost, never read as 0
            ("openai", 1.25),        # record_ok persists resp.cost_usd
            ("anthropic", None),     # no cost known -> NULL
            ("ollama", None),        # record_error without a cost -> NULL
        ]
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_record_error_can_carry_an_explicit_cost(self, tmp_path):
        engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'usage.db'}")
        ledger = UsageLedger(engine)
        await ledger.record_error("openai", "error", "boom", cost_usd=0.5)

        async with engine.connect() as conn:
            row = (await conn.execute(
                text("SELECT cost_usd FROM ai_usage WHERE status = 'error'")
            )).one()
        assert row[0] == 0.5
        await engine.dispose()
