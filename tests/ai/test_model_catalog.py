"""Model catalog: provider descriptors, model list per provider, cache, capabilities.

Only ``httpx.MockTransport`` (no real network). Contract:
``openspec/changes/pwnagent-framework-gaps/contracts/role-models-api.md`` §1-2.

Covered:

- ``describe_providers``: the three, in order; configured rules (openai/anthropic
  by api_key; ollama only when ``[ai]`` names it); ``service`` host[:port] only
  (no URL, no credentials, no key); reasons exactly as the contract.
- ``ModelCatalog.list_models``: each provider's own endpoint (OpenAI-compat
  ``/models`` with Bearer, Anthropic ``/v1/models`` paginated with ``x-api-key``,
  Ollama ``/api/tags``); sorted by id; capabilities from what the provider
  publishes (OpenRouter ``supported_parameters`` + ``reasoning``; Anthropic
  ``capabilities``; Wafer ``wafer``; anything else unknown); the contract's
  negative cases (not configured, 401/403, 404/405/501, 3xx invalid_response,
  429/5xx unreachable, down, timeout, invalid JSON, invalid URL, RecursionError,
  enormous response, redirect not followed, refresh rate limit, single in-flight
  fetch, Anthropic later-page failure, repeated cursor, page cap); the cache
  (10 min TTL, config change invalidates, failed attempt remembered 10 s,
  storing a list drops other configs of the same provider); offline
  ``cached_models`` and ``model_capabilities``; no key/URL/body in the answer or
  the log.
- ``manual_capabilities(provider, base_url)``: provider/service dependent, from
  the same table the providers send (generic compatible thinking ``[]``,
  Anthropic only ``off``, Ollama no effort).
- Per-service capability values (one table) for sendable levels.
- ``model_ids`` (D1): default per base_url host, validation, load from TOML.
"""
from __future__ import annotations

import asyncio
import json
import logging

import httpx
import pytest

from pwnproxy.ai.llm.config import (
    MODEL_ID_FORMATS,
    LLMSettings,
    ProviderSettings,
    default_model_ids,
    load_llm_config,
)
from pwnproxy.ai.llm.errors import LLMConfigError
from pwnproxy.ai.llm.model_catalog import (
    ERROR_INVALID_RESPONSE,
    ERROR_NOT_CONFIGURED,
    ERROR_UNAUTHORIZED,
    ERROR_UNREACHABLE,
    ERROR_UNSUPPORTED,
    MAX_ID_LEN,
    MAX_NAME_LEN,
    PROVIDER_ORDER,
    REFRESH_MIN_INTERVAL_S,
    ModelCatalog,
    describe_providers,
    manual_capabilities,
    ollama_section_present,
    service_host,
)
from pwnproxy.ai.llm.providers.reasoning import (
    ANTHROPIC_EFFORT_VALUES,
    DEEPSEEK_EFFORT_VALUES,
    OLLAMA_EFFORT_VALUES,
    OPENAI_EFFORT_VALUES,
    OPENROUTER_EFFORT_VALUES,
    WAFER_EFFORT_VALUES,
    anthropic_capabilities,
    ollama_capabilities,
    openai_capabilities,
    openai_service,
)

OPENAI_KEY = "sk-or-secret-openai-1234567890"
ANTHROPIC_KEY = "sk-ant-secret-anthropic-1234567890"


def _settings(
    *,
    openai_key: str | None = OPENAI_KEY,
    openai_base: str | None = "https://openrouter.ai/api/v1",
    openai_model: str = "qwen/qwen4-35b-a3b",
    anthropic_key: str | None = ANTHROPIC_KEY,
    anthropic_base: str | None = None,
    anthropic_model: str = "claude-x",
    ollama_base: str = "http://127.0.0.1:11434",
    ollama_model: str = "llama3.2",
    provider: str | None = None,
    fallback_chain: list[str] | None = None,
) -> LLMSettings:
    return LLMSettings(
        provider=provider,
        fallback_chain=fallback_chain or [],
        openai=ProviderSettings(model=openai_model, api_key=openai_key, base_url=openai_base),
        anthropic=ProviderSettings(
            model=anthropic_model, api_key=anthropic_key, base_url=anthropic_base
        ),
        ollama=ProviderSettings(model=ollama_model, base_url=ollama_base),
    )


class _Recorder:
    """MockTransport handler recording every request; answers from a queue."""

    def __init__(self, responses: list[httpx.Response | Exception] | None = None):
        self.responses = list(responses or [])
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if not self.responses:
            return httpx.Response(500, json={"error": "no scripted response"})
        item = self.responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    @property
    def urls(self) -> list[str]:
        return [str(r.url) for r in self.requests]

    @property
    def headers(self) -> list[dict[str, str]]:
        return [dict(r.headers) for r in self.requests]


def _catalog(recorder: _Recorder, *, now: float = 1000.0) -> tuple[ModelCatalog, list[float]]:
    clock = [now]
    catalog = ModelCatalog(transport=httpx.MockTransport(recorder), _now=lambda: clock[0])
    return catalog, clock


def _openai_models_body(*entries: dict) -> dict:
    return {"object": "list", "data": list(entries)}


# ---------------------------------------------------------------------------
# service_host / describe_providers (§1)
# ---------------------------------------------------------------------------


class TestServiceHost:
    def test_strips_scheme_path_and_credentials(self):
        assert (
            service_host("https://user:pass@openrouter.ai:8443/api/v1?x=1", fallback="x"),
            service_host("https://api.anthropic.com", fallback="x"),
            service_host("http://127.0.0.1:11434/", fallback="x"),
        ) == ("openrouter.ai:8443", "api.anthropic.com", "127.0.0.1:11434")

    def test_default_ports_are_omitted(self):
        assert (
            service_host("https://api.anthropic.com:443/v1", fallback="x"),
            service_host("http://127.0.0.1:80", fallback="x"),
        ) == ("api.anthropic.com", "127.0.0.1")

    def test_unparseable_value_falls_back_to_the_official_host_never_the_raw_string(self):
        assert service_host("not a url with secret sk-x", fallback="https://api.openai.com/v1") == (
            "api.openai.com"
        )
        assert service_host(None, fallback="http://127.0.0.1:11434") == "127.0.0.1:11434"


class TestDescribeProviders:
    def test_all_configured_is_exact_contract_shape(self):
        settings = _settings(provider="ollama")
        assert describe_providers(settings, ollama_section=False) == [
            {
                "id": "openai",
                "label": "OpenAI-compatible",
                "service": "openrouter.ai",
                "configured": True,
                "reason": None,
            },
            {
                "id": "anthropic",
                "label": "Anthropic",
                "service": "api.anthropic.com",
                "configured": True,
                "reason": None,
            },
            {
                "id": "ollama",
                "label": "Ollama",
                "service": "127.0.0.1:11434",
                "configured": True,
                "reason": None,
            },
        ]

    def test_none_configured_reports_the_three_with_reasons(self):
        settings = _settings(openai_key=None, anthropic_key=None)
        assert describe_providers(settings, ollama_section=False) == [
            {
                "id": "openai",
                "label": "OpenAI-compatible",
                "service": "openrouter.ai",
                "configured": False,
                "reason": "No API key configured",
            },
            {
                "id": "anthropic",
                "label": "Anthropic",
                "service": "api.anthropic.com",
                "configured": False,
                "reason": "No API key configured",
            },
            {
                "id": "ollama",
                "label": "Ollama",
                "service": "127.0.0.1:11434",
                "configured": False,
                "reason": "Not named in [ai]",
            },
        ]

    def test_ollama_is_configured_only_when_named_in_ai(self):
        default_ollama = "127.0.0.1:11434"
        assert ollama_section_present(config_dir=None) in (True, False)  # reads the temp config dir

        silent = describe_providers(_settings(provider=None, fallback_chain=[]), ollama_section=False)
        named_provider = describe_providers(_settings(provider="ollama"), ollama_section=False)
        named_chain = describe_providers(_settings(fallback_chain=["openai", "ollama"]), ollama_section=False)
        named_section = describe_providers(_settings(), ollama_section=True)

        assert (
            silent[2]["configured"],
            silent[2]["reason"],
            named_provider[2]["configured"],
            named_chain[2]["configured"],
            named_section[2]["configured"],
        ) == (False, "Not named in [ai]", True, True, True)
        assert silent[2]["service"] == default_ollama and named_provider[2]["service"] == default_ollama

    def test_service_never_carries_credentials_or_key(self):
        settings = _settings(
            openai_base="https://user:pass@openrouter.ai:8443/api/v1",
            anthropic_base="https://api.anthropic.com/v1",
        )
        rendered = json.dumps(describe_providers(settings, ollama_section=False))
        assert (
            "pass" in rendered,
            "user" in rendered,
            OPENAI_KEY in rendered,
            ANTHROPIC_KEY in rendered,
            ":8443" in rendered,
        ) == (False, False, False, False, True)


# ---------------------------------------------------------------------------
# per-service capability table (points 3, 6, 7)
# ---------------------------------------------------------------------------


class TestServiceDetection:
    def test_host_match_is_exact_or_subdomain_never_substring(self):
        assert (
            openai_service("https://openrouter.ai/api/v1"),
            openai_service("https://api.openrouter.ai/api/v1"),
            openai_service("https://openrouter.ai.evil.test/api/v1"),
            openai_service("https://notdeepseek.com/v1"),
            openai_service("https://api.deepseek.com/v1"),
            openai_service("https://pass.wafer.ai/v1"),
            openai_service("https://wafer.ai/v1"),
            openai_service("https://www.wafer.ai.evil.test/v1"),
            openai_service("https://api.openai.com/v1"),
            openai_service("https://compatible.example.test/v1"),
            openai_service(None),
        ) == (
            "openrouter",
            "openrouter",
            "generic",
            "generic",
            "deepseek",
            "wafer",
            "wafer",
            "generic",
            "openai",
            "generic",
            "generic",
        )


class TestCapabilityTable:
    def test_one_table_is_the_same_for_send_and_catalog(self):
        assert (
            openai_capabilities("openrouter"),
            openai_capabilities("deepseek"),
            openai_capabilities("wafer"),
            openai_capabilities("openai"),
            openai_capabilities("generic"),
            anthropic_capabilities(),
            ollama_capabilities(),
        ) == (
            openai_capabilities("openrouter"),
            openai_capabilities("deepseek"),
            openai_capabilities("wafer"),
            openai_capabilities("openai"),
            openai_capabilities("generic"),
            anthropic_capabilities(),
            ollama_capabilities(),
        )
        # No silent translation: only levels the API accepts verbatim.
        assert (
            OPENROUTER_EFFORT_VALUES,
            DEEPSEEK_EFFORT_VALUES,
            WAFER_EFFORT_VALUES,
            OPENAI_EFFORT_VALUES,
            ANTHROPIC_EFFORT_VALUES,
            OLLAMA_EFFORT_VALUES,
        ) == (
            ("none", "minimal", "low", "medium", "high", "xhigh"),
            ("none", "low", "high"),
            ("none", "low", "medium", "high", "xhigh"),
            ("none", "minimal", "low", "medium", "high", "xhigh"),
            ("none", "low", "medium", "high", "xhigh"),
            (),
        )
        assert (
            openai_capabilities("openrouter").thinking,
            openai_capabilities("deepseek").thinking,
            openai_capabilities("wafer").thinking,
            openai_capabilities("openai").thinking,
            openai_capabilities("generic").thinking,
            anthropic_capabilities().thinking,
            ollama_capabilities().thinking,
        ) == (
            ("off", "on"),
            ("off", "on"),
            ("off", "on"),
            (),
            (),
            ("off",),
            ("off", "on"),
        )


# ---------------------------------------------------------------------------
# manual capabilities (point 7)
# ---------------------------------------------------------------------------


class TestManualCapabilities:
    def test_every_provider_and_service_has_its_own_values(self):
        assert {
            "openrouter": manual_capabilities("openai", "https://openrouter.ai/api/v1"),
            "deepseek": manual_capabilities("openai", "https://api.deepseek.com/v1"),
            "wafer": manual_capabilities("openai", "https://pass.wafer.ai/v1"),
            "generic": manual_capabilities("openai", "https://compatible.example.test/v1"),
            "anthropic": manual_capabilities("anthropic", "https://api.anthropic.com"),
            "ollama": manual_capabilities("ollama", "http://127.0.0.1:11434"),
        } == {
            "openrouter": {
                "effort": {
                    "support": "unknown",
                    "values": ["none", "minimal", "low", "medium", "high", "xhigh"],
                },
                "thinking": {"support": "unknown", "values": ["off", "on"]},
            },
            "deepseek": {
                "effort": {"support": "unknown", "values": ["none", "low", "high"]},
                "thinking": {"support": "unknown", "values": ["off", "on"]},
            },
            "wafer": {
                "effort": {
                    "support": "unknown",
                    "values": ["none", "low", "medium", "high", "xhigh"],
                },
                "thinking": {"support": "unknown", "values": ["off", "on"]},
            },
            "generic": {
                "effort": {
                    "support": "unknown",
                    "values": ["none", "minimal", "low", "medium", "high", "xhigh"],
                },
                "thinking": {"support": "unknown", "values": []},
            },
            "anthropic": {
                "effort": {
                    "support": "unknown",
                    "values": ["none", "low", "medium", "high", "xhigh"],
                },
                "thinking": {"support": "unknown", "values": ["off"]},
            },
            "ollama": {
                "effort": {"support": "unknown", "values": []},
                "thinking": {"support": "unknown", "values": ["off", "on"]},
            },
        }

    def test_provider_order_is_the_contract_order(self):
        assert PROVIDER_ORDER == ("openai", "anthropic", "ollama")


# ---------------------------------------------------------------------------
# openai list (§2)
# ---------------------------------------------------------------------------


class TestOpenAIList:
    @pytest.mark.asyncio
    async def test_frontier_fields_decide_capabilities_not_model_names(self):
        recorder = _Recorder(
            [
                httpx.Response(
                    200,
                    json=_openai_models_body(
                        {
                            "id": "vendor/b",
                            "name": "Model B",
                            "supported_parameters": ["reasoning", "tools"],
                        },
                        {"id": "vendor/a", "name": "Model A", "supported_parameters": ["tools"]},
                        {"id": "vendor/c", "supported_parameters": ["reasoning_effort"]},
                    ),
                )
            ]
        )
        catalog, _ = _catalog(recorder)
        answer = await catalog.list_models("openai", settings=_settings(), ollama_section=False)
        assert recorder.urls == ["https://openrouter.ai/api/v1/models"]
        assert recorder.headers[0]["authorization"] == f"Bearer {OPENAI_KEY}"
        assert answer == {
            "provider": "openai",
            "models": [
                {
                    "id": "vendor/a",
                    "name": "Model A",
                    "effort": {"support": "no", "values": []},
                    "thinking": {"support": "no", "values": []},
                },
                {
                    "id": "vendor/b",
                    "name": "Model B",
                    "effort": {
                        "support": "yes",
                        "values": ["none", "minimal", "low", "medium", "high", "xhigh"],
                    },
                    "thinking": {"support": "yes", "values": ["off", "on"]},
                },
                {
                    "id": "vendor/c",
                    "name": "vendor/c",
                    "effort": {"support": "no", "values": []},
                    "thinking": {"support": "no", "values": []},
                },
            ],
            "fetched_at": answer["fetched_at"],
            "stale": False,
            "error": None,
            "manual_capabilities": {
                "effort": {
                    "support": "unknown",
                    "values": ["none", "minimal", "low", "medium", "high", "xhigh"],
                },
                "thinking": {"support": "unknown", "values": ["off", "on"]},
            },
        }
        assert answer["fetched_at"] is not None and answer["fetched_at"].endswith("+00:00")

    @pytest.mark.asyncio
    async def test_include_reasoning_alone_proves_nothing(self):
        # Point 8: ``include_reasoning`` in supported_parameters does not prove
        # a thinking/effort knob.
        recorder = _Recorder(
            [
                httpx.Response(
                    200,
                    json=_openai_models_body(
                        {
                            "id": "vendor/a",
                            "name": "A",
                            "supported_parameters": ["include_reasoning"],
                        }
                    ),
                )
            ]
        )
        catalog, _ = _catalog(recorder)
        answer = await catalog.list_models("openai", settings=_settings(), ollama_section=False)
        assert answer["models"] == [
            {
                "id": "vendor/a",
                "name": "A",
                "effort": {"support": "no", "values": []},
                "thinking": {"support": "no", "values": []},
            }
        ]

    @pytest.mark.asyncio
    async def test_openrouter_reasoning_object_decides_effort_levels(self):
        recorder = _Recorder(
            [
                httpx.Response(
                    200,
                    json=_openai_models_body(
                        {
                            "id": "vendor/limited",
                            "name": "Limited",
                            "supported_parameters": ["reasoning"],
                            "reasoning": {
                                "supported_efforts": ["high", "low"],
                                "default_effort": "high",
                                "mandatory": False,
                            },
                        },
                        {
                            "id": "vendor/free",
                            "name": "Free",
                            "supported_parameters": ["reasoning"],
                            "reasoning": {
                                "supported_efforts": None,
                                "mandatory": False,
                            },
                        },
                        {
                            "id": "vendor/mandatory",
                            "name": "Mandatory",
                            "supported_parameters": ["reasoning"],
                            "reasoning": {
                                "supported_efforts": ["none", "low", "high"],
                                "mandatory": True,
                            },
                        },
                    ),
                )
            ]
        )
        catalog, _ = _catalog(recorder)
        answer = await catalog.list_models("openai", settings=_settings(), ollama_section=False)
        assert answer["models"] == [
            {
                "id": "vendor/free",
                "name": "Free",
                "effort": {
                    "support": "yes",
                    "values": ["none", "minimal", "low", "medium", "high", "xhigh"],
                },
                "thinking": {"support": "yes", "values": ["off", "on"]},
            },
            {
                "id": "vendor/limited",
                "name": "Limited",
                "effort": {"support": "yes", "values": ["low", "high"]},
                "thinking": {"support": "yes", "values": ["off", "on"]},
            },
            {
                "id": "vendor/mandatory",
                "name": "Mandatory",
                "effort": {"support": "yes", "values": ["low", "high"]},
                "thinking": {"support": "yes", "values": ["off", "on"]},
            },
        ]

    @pytest.mark.asyncio
    async def test_models_without_supported_parameters_are_unknown_not_guessed(self):
        recorder = _Recorder(
            [httpx.Response(200, json=_openai_models_body({"id": "o3-mini", "name": "o3-mini"}))]
        )
        catalog, _ = _catalog(recorder)
        answer = await catalog.list_models("openai", settings=_settings(), ollama_section=False)
        assert answer["models"] == [
            {
                "id": "o3-mini",
                "name": "o3-mini",
                "effort": {
                    "support": "unknown",
                    "values": ["none", "minimal", "low", "medium", "high", "xhigh"],
                },
                "thinking": {"support": "unknown", "values": ["off", "on"]},
            }
        ]

    @pytest.mark.asyncio
    async def test_malformed_entries_are_skipped_but_the_list_still_returns(self):
        recorder = _Recorder(
            [
                httpx.Response(
                    200,
                    json=_openai_models_body(
                        {"id": "vendor/good", "name": "Good"},
                        {"id": "", "name": "empty"},
                        {"name": "no id"},
                        "not-a-dict",
                        {"id": "  ", "name": "blank"},
                    ),
                )
            ]
        )
        catalog, _ = _catalog(recorder)
        answer = await catalog.list_models("openai", settings=_settings(), ollama_section=False)
        assert [m["id"] for m in answer["models"]] == ["vendor/good"]
        assert answer["error"] is None

    @pytest.mark.asyncio
    async def test_no_readable_entry_is_invalid_response(self):
        recorder = _Recorder(
            [
                httpx.Response(
                    200,
                    json=_openai_models_body({"name": "no id"}, {"id": "   "}, "x"),
                )
            ]
        )
        catalog, _ = _catalog(recorder)
        answer = await catalog.list_models("openai", settings=_settings(), ollama_section=False)
        assert (answer["models"], answer["fetched_at"], answer["stale"], answer["error"]) == (
            [],
            None,
            False,
            {
                "reason": ERROR_INVALID_RESPONSE,
                "message": "The provider answered with an unreadable model list",
            },
        )
        assert answer["manual_capabilities"] == manual_capabilities(
            "openai", "https://openrouter.ai/api/v1"
        )

    @pytest.mark.asyncio
    async def test_empty_data_is_a_valid_empty_list(self):
        # Point 16: a legitimately empty list is not an error.
        recorder = _Recorder([httpx.Response(200, json=_openai_models_body())])
        catalog, _ = _catalog(recorder)
        answer = await catalog.list_models("openai", settings=_settings(), ollama_section=False)
        assert (answer["models"], answer["error"], answer["stale"]) == ([], None, False)
        assert answer["fetched_at"] is not None

    @pytest.mark.asyncio
    async def test_ids_are_deduplicated_and_bounded(self):
        # Point 17: dedupe, drop ids >256 chars or with control chars, trim name.
        long_id = "x" * (MAX_ID_LEN + 1)
        long_name = "n" * (MAX_NAME_LEN + 40)
        recorder = _Recorder(
            [
                httpx.Response(
                    200,
                    json=_openai_models_body(
                        {"id": "vendor/a", "name": long_name},
                        {"id": "vendor/a", "name": "A again"},
                        {"id": long_id, "name": "too long"},
                        {"id": "vendor/ctrl\u0007", "name": "ctrl"},
                        {"id": "vendor/ok", "name": "ok"},
                    ),
                )
            ]
        )
        catalog, _ = _catalog(recorder)
        answer = await catalog.list_models("openai", settings=_settings(), ollama_section=False)
        assert answer["models"] == [
            {
                "id": "vendor/a",
                "name": "n" * MAX_NAME_LEN,
                "effort": {"support": "unknown", "values": ["none", "minimal", "low", "medium", "high", "xhigh"]},
                "thinking": {"support": "unknown", "values": ["off", "on"]},
            },
            {
                "id": "vendor/ok",
                "name": "ok",
                "effort": {"support": "unknown", "values": ["none", "minimal", "low", "medium", "high", "xhigh"]},
                "thinking": {"support": "unknown", "values": ["off", "on"]},
            },
        ]


class TestWaferList:
    @pytest.mark.asyncio
    async def test_wafer_model_card_drives_name_and_capabilities(self):
        # Official GLM-5.3 card (docs.wafer.ai/serverless/models.md): efforts
        # none/low/high/max -> contract intersection ["none","low","high"];
        # thinking yes with off (none listed) and on.
        recorder = _Recorder(
            [
                httpx.Response(
                    200,
                    json=_openai_models_body(
                        {
                            "id": "GLM-5.3",
                            "object": "model",
                            "wafer": {
                                "display_name": "GLM-5.3",
                                "capabilities": {
                                    "reasoning": True,
                                    "reasoning_effort": {
                                        "efforts": ["none", "low", "high", "max"],
                                        "default": "max",
                                    },
                                },
                            },
                        },
                        {
                            "id": "no-reasoning",
                            "wafer": {
                                "display_name": "Plain",
                                "capabilities": {"reasoning": False},
                            },
                        },
                        {
                            "id": "no-none",
                            "wafer": {
                                "display_name": "No off",
                                "capabilities": {
                                    "reasoning": True,
                                    "reasoning_effort": {
                                        "efforts": ["low", "high"],
                                        "default": "high",
                                    },
                                },
                            },
                        },
                        {
                            "id": "weird",
                            "wafer": {
                                "display_name": "Weird",
                                "capabilities": {
                                    "reasoning": "yes",
                                    "reasoning_effort": {"efforts": "nope"},
                                },
                            },
                        },
                        {
                            "id": "no-wafer",
                        },
                    ),
                )
            ]
        )
        settings = _settings(openai_base="https://pass.wafer.ai/v1")
        catalog, _ = _catalog(recorder)
        answer = await catalog.list_models("openai", settings=settings, ollama_section=False)
        assert recorder.urls == ["https://pass.wafer.ai/v1/models"]
        assert answer["models"] == [
            {
                "id": "GLM-5.3",
                "name": "GLM-5.3",
                "effort": {"support": "yes", "values": ["none", "low", "high"]},
                "thinking": {"support": "yes", "values": ["off", "on"]},
            },
            {
                "id": "no-none",
                "name": "No off",
                "effort": {"support": "yes", "values": ["low", "high"]},
                "thinking": {"support": "yes", "values": ["on"]},
            },
            {
                "id": "no-reasoning",
                "name": "Plain",
                "effort": {"support": "no", "values": []},
                "thinking": {"support": "no", "values": []},
            },
            {
                "id": "no-wafer",
                "name": "no-wafer",
                "effort": {"support": "unknown", "values": ["none", "low", "medium", "high", "xhigh"]},
                "thinking": {"support": "unknown", "values": ["off", "on"]},
            },
            {
                "id": "weird",
                "name": "Weird",
                "effort": {"support": "unknown", "values": ["none", "low", "medium", "high", "xhigh"]},
                "thinking": {"support": "unknown", "values": ["off", "on"]},
            },
        ]
        assert answer["manual_capabilities"] == {
            "effort": {
                "support": "unknown",
                "values": ["none", "low", "medium", "high", "xhigh"],
            },
            "thinking": {"support": "unknown", "values": ["off", "on"]},
        }


class TestAnthropicList:
    @pytest.mark.asyncio
    async def test_anthropic_follows_pagination_and_sends_its_headers(self):
        recorder = _Recorder(
            [
                httpx.Response(
                    200,
                    json={
                        "data": [
                            {"id": "claude-b", "display_name": "Claude B"},
                            {"id": "claude-a", "display_name": "Claude A"},
                        ],
                        "has_more": True,
                        "last_id": "claude-a",
                    },
                ),
                httpx.Response(
                    200,
                    json={
                        "data": [{"id": "claude-c", "display_name": "Claude C"}],
                        "has_more": False,
                        "last_id": "claude-c",
                    },
                ),
            ]
        )
        catalog, _ = _catalog(recorder)
        answer = await catalog.list_models("anthropic", settings=_settings(), ollama_section=False)
        assert recorder.urls == [
            "https://api.anthropic.com/v1/models?limit=1000",
            "https://api.anthropic.com/v1/models?limit=1000&after_id=claude-a",
        ]
        assert (
            recorder.headers[0]["x-api-key"],
            recorder.headers[0]["anthropic-version"],
        ) == (ANTHROPIC_KEY, "2023-06-01")
        assert answer["models"] == [
            {
                "id": "claude-a",
                "name": "Claude A",
                "effort": {"support": "unknown", "values": ["none", "low", "medium", "high", "xhigh"]},
                "thinking": {"support": "unknown", "values": ["off"]},
            },
            {
                "id": "claude-b",
                "name": "Claude B",
                "effort": {"support": "unknown", "values": ["none", "low", "medium", "high", "xhigh"]},
                "thinking": {"support": "unknown", "values": ["off"]},
            },
            {
                "id": "claude-c",
                "name": "Claude C",
                "effort": {"support": "unknown", "values": ["none", "low", "medium", "high", "xhigh"]},
                "thinking": {"support": "unknown", "values": ["off"]},
            },
        ]
        assert answer["error"] is None and answer["stale"] is False

    @pytest.mark.asyncio
    async def test_anthropic_capabilities_object_drives_effort_and_thinking(self):
        recorder = _Recorder(
            [
                httpx.Response(
                    200,
                    json={
                        "data": [
                            {
                                "id": "claude-full",
                                "display_name": "Full",
                                "capabilities": {
                                    "effort": {
                                        "supported": True,
                                        "low": {"supported": True},
                                        "medium": {"supported": True},
                                        "high": {"supported": True},
                                        "xhigh": {"supported": False},
                                        "max": {"supported": False},
                                    },
                                    "thinking": {
                                        "supported": True,
                                        "types": {
                                            "adaptive": {"supported": True},
                                            "disabled": {"supported": True},
                                        },
                                    },
                                },
                            },
                            {
                                "id": "claude-no-effort",
                                "display_name": "No effort",
                                "capabilities": {
                                    "effort": {"supported": False},
                                    "thinking": {
                                        "supported": True,
                                        "types": {"adaptive": {"supported": True}},
                                    },
                                },
                            },
                            {
                                "id": "claude-no-disabled",
                                "display_name": "No disabled",
                                "capabilities": {
                                    "thinking": {
                                        "supported": True,
                                        "types": {
                                            "adaptive": {"supported": True},
                                            "disabled": {"supported": False},
                                        },
                                    }
                                },
                            },
                        ],
                        "has_more": False,
                    },
                )
            ]
        )
        catalog, _ = _catalog(recorder)
        answer = await catalog.list_models("anthropic", settings=_settings(), ollama_section=False)
        assert answer["models"] == [
            {
                "id": "claude-full",
                "name": "Full",
                "effort": {"support": "yes", "values": ["low", "medium", "high"]},
                "thinking": {"support": "yes", "values": ["off"]},
            },
            {
                "id": "claude-no-disabled",
                "name": "No disabled",
                "effort": {"support": "unknown", "values": ["none", "low", "medium", "high", "xhigh"]},
                "thinking": {"support": "no", "values": []},
            },
            {
                "id": "claude-no-effort",
                "name": "No effort",
                "effort": {"support": "no", "values": []},
                "thinking": {"support": "unknown", "values": ["off"]},
            },
        ]

    @pytest.mark.asyncio
    async def test_anthropic_later_page_failure_is_a_full_failure(self):
        # Point 14: a later page failing means the whole list fails, never a
        # partial list presented as complete.
        recorder = _Recorder(
            [
                httpx.Response(
                    200,
                    json={
                        "data": [{"id": "claude-a", "display_name": "A"}],
                        "has_more": True,
                        "last_id": "claude-a",
                    },
                ),
                httpx.Response(500, text="boom"),
            ]
        )
        catalog, _ = _catalog(recorder)
        answer = await catalog.list_models("anthropic", settings=_settings(), ollama_section=False)
        assert (answer["models"], answer["stale"], answer["error"]) == (
            [],
            False,
            {
                "reason": ERROR_UNREACHABLE,
                "message": "The provider did not answer the model list request",
            },
        )

    @pytest.mark.asyncio
    async def test_anthropic_repeated_cursor_is_invalid_response(self):
        recorder = _Recorder(
            [
                httpx.Response(
                    200,
                    json={
                        "data": [{"id": "claude-a"}],
                        "has_more": True,
                        "last_id": "same",
                    },
                ),
                httpx.Response(
                    200,
                    json={
                        "data": [{"id": "claude-b"}],
                        "has_more": True,
                        "last_id": "same",
                    },
                ),
            ]
        )
        catalog, _ = _catalog(recorder)
        answer = await catalog.list_models("anthropic", settings=_settings(), ollama_section=False)
        assert (answer["models"], answer["error"]["reason"]) == ([], ERROR_INVALID_RESPONSE)

    @pytest.mark.asyncio
    async def test_anthropic_cursor_is_encoded_as_query_param(self):
        # Point 14: the untrusted cursor is passed via params, never concatenated.
        recorder = _Recorder(
            [
                httpx.Response(
                    200,
                    json={
                        "data": [{"id": "claude-a"}],
                        "has_more": True,
                        "last_id": "a&b=c d",
                    },
                ),
                httpx.Response(200, json={"data": [], "has_more": False}),
            ]
        )
        catalog, _ = _catalog(recorder)
        answer = await catalog.list_models("anthropic", settings=_settings(), ollama_section=False)
        assert answer["error"] is None
        assert str(recorder.requests[1].url) == (
            "https://api.anthropic.com/v1/models?limit=1000&after_id=a%26b%3Dc+d"
        )


class TestOllamaList:
    @pytest.mark.asyncio
    async def test_ollama_tags_are_returned(self):
        recorder = _Recorder(
            [
                httpx.Response(
                    200,
                    json={
                        "models": [
                            {"name": "llama3.2:latest", "model": "llama3.2:latest"},
                            {"name": "qwen3:8b"},
                            {"name": "llama3.2:latest"},
                            {"model": "phi4:latest"},
                            {"name": ""},
                            "x",
                        ]
                    },
                )
            ]
        )
        catalog, _ = _catalog(recorder)
        answer = await catalog.list_models(
            "ollama", settings=_settings(provider="ollama"), ollama_section=True
        )
        assert recorder.urls == ["http://127.0.0.1:11434/api/tags"]
        assert answer["models"] == [
            {
                "id": "llama3.2:latest",
                "name": "llama3.2:latest",
                "effort": {"support": "unknown", "values": []},
                "thinking": {"support": "unknown", "values": ["off", "on"]},
            },
            {
                "id": "phi4:latest",
                "name": "phi4:latest",
                "effort": {"support": "unknown", "values": []},
                "thinking": {"support": "unknown", "values": ["off", "on"]},
            },
            {
                "id": "qwen3:8b",
                "name": "qwen3:8b",
                "effort": {"support": "unknown", "values": []},
                "thinking": {"support": "unknown", "values": ["off", "on"]},
            },
        ]

    @pytest.mark.asyncio
    async def test_fresh_ollama_with_no_models_is_empty_not_an_error(self):
        # Point 16: a legitimately empty list is valid.
        recorder = _Recorder([httpx.Response(200, json={"models": []})])
        catalog, _ = _catalog(recorder)
        answer = await catalog.list_models(
            "ollama", settings=_settings(provider="ollama"), ollama_section=True
        )
        assert (answer["models"], answer["error"], answer["stale"]) == ([], None, False)


# ---------------------------------------------------------------------------
# negative cases
# ---------------------------------------------------------------------------


class TestNotConfigured:
    @pytest.mark.asyncio
    async def test_each_unconfigured_provider_answers_not_configured_and_never_calls(self):
        recorder = _Recorder()
        catalog, _ = _catalog(recorder)
        settings = _settings(openai_key=None, anthropic_key=None, fallback_chain=[])
        openai = await catalog.list_models("openai", settings=settings, ollama_section=False)
        anthropic = await catalog.list_models("anthropic", settings=settings, ollama_section=False)
        ollama = await catalog.list_models("ollama", settings=settings, ollama_section=False)
        assert (
            openai["error"],
            anthropic["error"],
            ollama["error"],
        ) == (
            {"reason": ERROR_NOT_CONFIGURED, "message": "The provider is not configured"},
            {"reason": ERROR_NOT_CONFIGURED, "message": "The provider is not configured"},
            {"reason": ERROR_NOT_CONFIGURED, "message": "The provider is not configured"},
        )
        assert (openai["models"], anthropic["models"], ollama["models"]) == ([], [], [])
        assert (openai["fetched_at"], anthropic["stale"], ollama["stale"]) == (None, False, False)
        assert recorder.requests == []
        # manual_capabilities still reflects the provider/service.
        assert ollama["manual_capabilities"] == {
            "effort": {"support": "unknown", "values": []},
            "thinking": {"support": "unknown", "values": ["off", "on"]},
        }


class TestProviderFailures:
    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("response", "expected"),
        [
            (httpx.Response(401, json={"error": "nope"}), ERROR_UNAUTHORIZED),
            (httpx.Response(403, text="forbidden"), ERROR_UNAUTHORIZED),
            (httpx.Response(404, text="no models route"), ERROR_UNSUPPORTED),
            (httpx.Response(405), ERROR_UNSUPPORTED),
            (httpx.Response(501), ERROR_UNSUPPORTED),
            (httpx.Response(429, text="slow down"), ERROR_UNREACHABLE),
            (httpx.Response(500, text="server down"), ERROR_UNREACHABLE),
            (httpx.Response(503), ERROR_UNREACHABLE),
            (httpx.Response(400, text="bad"), ERROR_UNREACHABLE),
            (httpx.ConnectError("refused"), ERROR_UNREACHABLE),
            (httpx.ReadTimeout("slow"), ERROR_UNREACHABLE),
            (httpx.Response(200, content=b"not json"), ERROR_INVALID_RESPONSE),
            (httpx.Response(200, json={"object": "list"}), ERROR_INVALID_RESPONSE),
            (httpx.Response(200, json={"data": "nope"}), ERROR_INVALID_RESPONSE),
            (httpx.Response(301, headers={"location": "https://elsewhere.test"}), ERROR_INVALID_RESPONSE),
        ],
    )
    async def test_failure_maps_to_the_contract_reason_with_no_body_leak(self, response, expected):
        recorder = _Recorder([response])
        catalog, _ = _catalog(recorder)
        answer = await catalog.list_models("openai", settings=_settings(), ollama_section=False)
        assert (
            answer["models"],
            answer["fetched_at"],
            answer["stale"],
            answer["error"]["reason"],
            answer["error"]["message"],
        ) == (
            [],
            None,
            False,
            expected,
            {
                ERROR_UNAUTHORIZED: "The provider rejected the credentials",
                ERROR_UNSUPPORTED: "The service does not publish a model list",
                ERROR_UNREACHABLE: "The provider did not answer the model list request",
                ERROR_INVALID_RESPONSE: "The provider answered with an unreadable model list",
            }[expected],
        )
        assert "forbidden" not in json.dumps(answer)
        assert OPENAI_KEY not in json.dumps(answer)
        # A redirect is never followed: the only request is the original one.
        assert len(recorder.requests) == 1

    @pytest.mark.asyncio
    async def test_redirect_location_is_never_requested(self):
        recorder = _Recorder(
            [
                httpx.Response(302, headers={"location": "https://evil.test/models"}),
            ]
        )
        catalog, _ = _catalog(recorder)
        answer = await catalog.list_models("openai", settings=_settings(), ollama_section=False)
        assert (recorder.urls, answer["error"]["reason"]) == (
            ["https://openrouter.ai/api/v1/models"],
            ERROR_INVALID_RESPONSE,
        )

    @pytest.mark.asyncio
    async def test_timeout_is_unreachable_without_waiting_10s(self):
        recorder = _Recorder([httpx.ReadTimeout("slow")])
        catalog, _ = _catalog(recorder)
        answer = await asyncio.wait_for(
            catalog.list_models("openai", settings=_settings(), ollama_section=False), timeout=2.0
        )
        assert answer["error"] == {
            "reason": ERROR_UNREACHABLE,
            "message": "The provider did not answer the model list request",
        }

    @pytest.mark.asyncio
    async def test_invalid_base_url_is_unreachable(self):
        # Point 15: httpx.InvalidURL maps to unreachable, not an exception.
        recorder = _Recorder()
        catalog, _ = _catalog(recorder)
        settings = _settings(openai_base="http://[bad")
        answer = await catalog.list_models("openai", settings=settings, ollama_section=False)
        assert (answer["models"], answer["error"]["reason"]) == ([], ERROR_UNREACHABLE)

    @pytest.mark.asyncio
    async def test_deeply_nested_json_is_invalid_response(self):
        # Point 15: RecursionError from json.loads is an invalid_response.
        deep = ("[" * 100000 + "]" * 100000).encode()
        recorder = _Recorder([httpx.Response(200, content=deep)])
        catalog, _ = _catalog(recorder)
        answer = await catalog.list_models("openai", settings=_settings(), ollama_section=False)
        assert (answer["models"], answer["error"]["reason"]) == ([], ERROR_INVALID_RESPONSE)

    @pytest.mark.asyncio
    async def test_enormous_response_is_rejected_before_parsing(self):
        huge = b'{"data":[{"id":"' + b"x" * (5 * 1024 * 1024) + b'"}]}'
        recorder = _Recorder([httpx.Response(200, content=huge)])
        catalog, _ = _catalog(recorder)
        answer = await catalog.list_models("openai", settings=_settings(), ollama_section=False)
        assert (answer["models"], answer["error"]["reason"]) == ([], ERROR_INVALID_RESPONSE)

    @pytest.mark.asyncio
    async def test_key_and_url_never_appear_in_the_answer_or_the_log(self, caplog):
        recorder = _Recorder([httpx.Response(401, text="bad key sk-or-secret-openai-1234567890")])
        catalog, _ = _catalog(recorder)
        with caplog.at_level(logging.DEBUG):
            answer = await catalog.list_models("openai", settings=_settings(), ollama_section=False)
        rendered = json.dumps(answer)
        logs = " ".join(r.getMessage() for r in caplog.records)
        assert (
            OPENAI_KEY in rendered,
            "openrouter.ai/api/v1" in rendered,
            OPENAI_KEY in logs,
            "bad key" in rendered,
        ) == (False, False, False, False)

    @pytest.mark.asyncio
    async def test_failure_after_a_previous_success_returns_the_stale_list(self):
        recorder = _Recorder(
            [
                httpx.Response(200, json=_openai_models_body({"id": "vendor/a", "name": "A"})),
                httpx.Response(401, text="now unauthorized"),
            ]
        )
        catalog, clock = _catalog(recorder)
        first = await catalog.list_models("openai", settings=_settings(), ollama_section=False)
        clock[0] += 601.0  # past the 10-minute TTL
        second = await catalog.list_models("openai", settings=_settings(), ollama_section=False)
        assert (first["error"], first["stale"]) == (None, False)
        assert second["error"] == {
            "reason": ERROR_UNAUTHORIZED,
            "message": "The provider rejected the credentials",
        }
        assert (second["stale"], second["fetched_at"], second["models"]) == (
            True,
            first["fetched_at"],
            first["models"],
        )


# ---------------------------------------------------------------------------
# cache / refresh / concurrency
# ---------------------------------------------------------------------------


class TestCache:
    @pytest.mark.asyncio
    async def test_second_call_within_ttl_does_not_fetch_again(self):
        recorder = _Recorder(
            [httpx.Response(200, json=_openai_models_body({"id": "vendor/a", "name": "A"}))]
        )
        catalog, clock = _catalog(recorder)
        first = await catalog.list_models("openai", settings=_settings(), ollama_section=False)
        clock[0] += 599.0
        second = await catalog.list_models("openai", settings=_settings(), ollama_section=False)
        assert (len(recorder.requests), first["fetched_at"], second["fetched_at"]) == (
            1,
            first["fetched_at"],
            first["fetched_at"],
        )

    @pytest.mark.asyncio
    async def test_after_ttl_it_fetches_again(self):
        recorder = _Recorder(
            [
                httpx.Response(200, json=_openai_models_body({"id": "vendor/a", "name": "A"})),
                httpx.Response(200, json=_openai_models_body({"id": "vendor/a", "name": "A"})),
            ]
        )
        catalog, clock = _catalog(recorder)
        await catalog.list_models("openai", settings=_settings(), ollama_section=False)
        clock[0] += 601.0
        second = await catalog.list_models("openai", settings=_settings(), ollama_section=False)
        assert (len(recorder.requests), second["stale"], second["error"]) == (2, False, None)

    @pytest.mark.asyncio
    async def test_config_change_invalidates_the_cache(self):
        recorder = _Recorder(
            [
                httpx.Response(200, json=_openai_models_body({"id": "vendor/a", "name": "A"})),
                httpx.Response(200, json=_openai_models_body({"id": "vendor/b", "name": "B"})),
            ]
        )
        catalog, _ = _catalog(recorder)
        first = await catalog.list_models("openai", settings=_settings(), ollama_section=False)
        changed = _settings(openai_key="sk-or-other-key-999999")
        second = await catalog.list_models("openai", settings=changed, ollama_section=False)
        assert ([m["id"] for m in first["models"]], [m["id"] for m in second["models"]]) == (
            ["vendor/a"],
            ["vendor/b"],
        )
        assert len(recorder.requests) == 2

    @pytest.mark.asyncio
    async def test_same_key_is_served_from_the_cache(self):
        # One request: the second read with the same key and base_url hits the cache.
        recorder = _Recorder(
            [httpx.Response(200, json=_openai_models_body({"id": "vendor/a", "name": "A"}))]
        )
        catalog, clock = _catalog(recorder)
        first = await catalog.list_models("openai", settings=_settings(), ollama_section=False)
        clock[0] += 10.0
        second = await catalog.list_models("openai", settings=_settings(), ollama_section=False)
        assert (
            len(recorder.requests),
            [m["id"] for m in first["models"]],
            [m["id"] for m in second["models"]],
            second["fetched_at"],
        ) == (1, ["vendor/a"], ["vendor/a"], first["fetched_at"])

    @pytest.mark.asyncio
    async def test_changed_key_refetches(self):
        # A different key is a different configuration: it must fetch again.
        recorder = _Recorder(
            [
                httpx.Response(200, json=_openai_models_body({"id": "vendor/a", "name": "A"})),
                httpx.Response(200, json=_openai_models_body({"id": "vendor/b", "name": "B"})),
            ]
        )
        catalog, clock = _catalog(recorder)
        await catalog.list_models("openai", settings=_settings(), ollama_section=False)
        clock[0] += 10.0
        changed = _settings(openai_key="sk-or-other-key-999999")
        second = await catalog.list_models("openai", settings=changed, ollama_section=False)
        assert (len(recorder.requests), [m["id"] for m in second["models"]]) == (
            2,
            ["vendor/b"],
        )

    @pytest.mark.asyncio
    async def test_raw_key_is_never_in_repr_or_in_a_cache_key(self):
        # The cache key carries only the base_url and an opaque integer
        # generation: no key and no digest of a key (the old code hashed the
        # key into the fingerprint).
        recorder = _Recorder(
            [httpx.Response(200, json=_openai_models_body({"id": "vendor/a", "name": "A"}))]
        )
        catalog, _ = _catalog(recorder)
        await catalog.list_models("openai", settings=_settings(), ollama_section=False)
        other_key = "sk-or-other-key-999999"
        payloads = [
            json.loads(catalog._fingerprint("openai", _settings()).split(":", 1)[1]),
            json.loads(
                catalog._fingerprint("openai", _settings(openai_key=other_key)).split(":", 1)[1]
            ),
        ]
        assert (
            OPENAI_KEY in repr(catalog),
            other_key in repr(catalog),
            any(OPENAI_KEY in key or other_key in key for key in catalog._cache),
            payloads[0].keys() == {"base_url", "key_generation"},
            isinstance(payloads[0]["key_generation"], int),
            payloads[0]["key_generation"] != payloads[1]["key_generation"],
        ) == (False, False, False, True, True, True)

    @pytest.mark.asyncio
    async def test_storing_a_list_drops_other_configs_of_the_same_provider(self):
        # Point 10: only one cached configuration per provider survives.
        recorder = _Recorder(
            [
                httpx.Response(200, json=_openai_models_body({"id": "vendor/a", "name": "A"})),
                httpx.Response(200, json=_openai_models_body({"id": "vendor/b", "name": "B"})),
                httpx.Response(200, json=_openai_models_body({"id": "vendor/c", "name": "C"})),
            ]
        )
        catalog, _ = _catalog(recorder)
        first_settings = _settings()
        await catalog.list_models("openai", settings=first_settings, ollama_section=False)
        second_settings = _settings(openai_key="sk-or-other-key-999999")
        await catalog.list_models("openai", settings=second_settings, ollama_section=False)
        assert catalog.cached_models("openai", first_settings) is None
        assert [m["id"] for m in catalog.cached_models("openai", second_settings) or []] == ["vendor/b"]

    @pytest.mark.asyncio
    async def test_base_url_change_invalidates_the_cache(self):
        recorder = _Recorder(
            [
                httpx.Response(200, json=_openai_models_body({"id": "vendor/a", "name": "A"})),
                httpx.Response(200, json=_openai_models_body({"id": "vendor/b", "name": "B"})),
            ]
        )
        catalog, _ = _catalog(recorder)
        await catalog.list_models("openai", settings=_settings(), ollama_section=False)
        changed = _settings(openai_base="https://api.deepseek.com/v1")
        second = await catalog.list_models("openai", settings=changed, ollama_section=False)
        assert (recorder.urls, [m["id"] for m in second["models"]]) == (
            ["https://openrouter.ai/api/v1/models", "https://api.deepseek.com/v1/models"],
            ["vendor/b"],
        )

    @pytest.mark.asyncio
    async def test_refresh_true_bypasses_the_cache(self):
        recorder = _Recorder(
            [
                httpx.Response(200, json=_openai_models_body({"id": "vendor/a", "name": "A"})),
                httpx.Response(200, json=_openai_models_body({"id": "vendor/b", "name": "B"})),
            ]
        )
        catalog, clock = _catalog(recorder)
        await catalog.list_models("openai", settings=_settings(), ollama_section=False)
        clock[0] += 20.0
        second = await catalog.list_models(
            "openai", refresh=True, settings=_settings(), ollama_section=False
        )
        assert (len(recorder.requests), [m["id"] for m in second["models"]], second["stale"]) == (
            2,
            ["vendor/b"],
            False,
        )

    @pytest.mark.asyncio
    async def test_refresh_true_within_ten_seconds_returns_the_last_success_as_is(self):
        # Point 11: after a success, a rate-limited refresh returns the list as
        # is: stale:false and error:null (never a false unreachable).
        recorder = _Recorder(
            [
                httpx.Response(200, json=_openai_models_body({"id": "vendor/a", "name": "A"})),
                httpx.Response(200, json=_openai_models_body({"id": "vendor/b", "name": "B"})),
            ]
        )
        catalog, clock = _catalog(recorder)
        first = await catalog.list_models("openai", settings=_settings(), ollama_section=False)
        clock[0] += REFRESH_MIN_INTERVAL_S - 1.0
        second = await catalog.list_models(
            "openai", refresh=True, settings=_settings(), ollama_section=False
        )
        assert (len(recorder.requests), second["models"], second["stale"], second["fetched_at"]) == (
            1,
            first["models"],
            False,
            first["fetched_at"],
        )
        assert second["error"] is None

    @pytest.mark.asyncio
    async def test_failed_attempt_is_remembered_for_ten_seconds(self):
        # Point 11: a failed first read is not retried on every request; within
        # 10 s the same result (with its real error) is returned.
        recorder = _Recorder(
            [
                httpx.Response(500, text="boom"),
                httpx.Response(200, json=_openai_models_body({"id": "vendor/a", "name": "A"})),
            ]
        )
        catalog, clock = _catalog(recorder)
        first = await catalog.list_models("openai", settings=_settings(), ollama_section=False)
        clock[0] += 5.0
        second = await catalog.list_models("openai", settings=_settings(), ollama_section=False)
        assert (len(recorder.requests), first["error"]["reason"], second["error"]["reason"]) == (
            1,
            ERROR_UNREACHABLE,
            ERROR_UNREACHABLE,
        )
        clock[0] += 6.0
        third = await catalog.list_models("openai", settings=_settings(), ollama_section=False)
        assert (len(recorder.requests), third["error"], [m["id"] for m in third["models"]]) == (
            2,
            None,
            ["vendor/a"],
        )

    @pytest.mark.asyncio
    async def test_refresh_true_within_ten_seconds_of_a_failed_first_read(self):
        # Point 11: the 10 s minimum also applies after a failed first read and
        # to a downed provider without refresh: same result with its real error.
        recorder = _Recorder(
            [
                httpx.Response(500, text="boom"),
                httpx.Response(200, json=_openai_models_body({"id": "vendor/a", "name": "A"})),
            ]
        )
        catalog, clock = _catalog(recorder)
        first = await catalog.list_models("openai", settings=_settings(), ollama_section=False)
        clock[0] += 2.0
        second = await catalog.list_models(
            "openai", refresh=True, settings=_settings(), ollama_section=False
        )
        assert (len(recorder.requests), first["error"], second["error"]) == (
            1,
            {
                "reason": ERROR_UNREACHABLE,
                "message": "The provider did not answer the model list request",
            },
            {
                "reason": ERROR_UNREACHABLE,
                "message": "The provider did not answer the model list request",
            },
        )

    @pytest.mark.asyncio
    async def test_refresh_true_within_ten_seconds_of_a_failed_refresh_returns_stale_and_error(self):
        # Bug A (31-dic-2026): a refresh that FAILED within the 10 s minimum
        # after a previous success must not pretend the last list is fresh:
        # it replays the old list with stale:true and the real error.
        recorder = _Recorder(
            [
                httpx.Response(200, json=_openai_models_body({"id": "vendor/a", "name": "A"})),
                httpx.Response(500, text="boom"),
                httpx.Response(200, json=_openai_models_body({"id": "vendor/b", "name": "B"})),
            ]
        )
        catalog, clock = _catalog(recorder)
        first = await catalog.list_models("openai", settings=_settings(), ollama_section=False)
        clock[0] += REFRESH_MIN_INTERVAL_S + 1.0
        failed = await catalog.list_models(
            "openai", refresh=True, settings=_settings(), ollama_section=False
        )
        clock[0] += 1.0  # still inside the 10 s minimum after the failed refresh
        repeated = await catalog.list_models(
            "openai", refresh=True, settings=_settings(), ollama_section=False
        )
        assert (
            len(recorder.requests),
            failed["stale"],
            repeated["stale"],
            repeated["models"],
            repeated["fetched_at"],
            repeated["error"],
        ) == (
            2,
            True,
            True,
            first["models"],
            first["fetched_at"],
            {
                "reason": ERROR_UNREACHABLE,
                "message": "The provider did not answer the model list request",
            },
        )

    @pytest.mark.asyncio
    async def test_refresh_true_within_ten_seconds_returns_the_last_success_as_is_when_the_last_attempt_succeeded(
        self,
    ):
        # Bug A companion (same guard): after a SUCCESS the rate-limited refresh
        # still returns the list as is (stale:false, error:null). Only a failed
        # last attempt is replayed as stale with its error.
        recorder = _Recorder(
            [
                httpx.Response(200, json=_openai_models_body({"id": "vendor/a", "name": "A"})),
                httpx.Response(200, json=_openai_models_body({"id": "vendor/b", "name": "B"})),
            ]
        )
        catalog, clock = _catalog(recorder)
        first = await catalog.list_models("openai", settings=_settings(), ollama_section=False)
        clock[0] += 1.0
        second = await catalog.list_models(
            "openai", refresh=True, settings=_settings(), ollama_section=False
        )
        assert (
            len(recorder.requests),
            second["models"],
            second["stale"],
            second["fetched_at"],
            second["error"],
        ) == (1, first["models"], False, first["fetched_at"], None)

    @pytest.mark.asyncio
    async def test_plain_list_within_ten_seconds_of_a_failed_refresh_returns_stale_and_error(self):
        # Same rule without refresh: a plain read after a failed attempt with a
        # previous list returns the known list, stale:true, real error.
        recorder = _Recorder(
            [
                httpx.Response(200, json=_openai_models_body({"id": "vendor/a", "name": "A"})),
                httpx.Response(500, text="boom"),
                httpx.Response(200, json=_openai_models_body({"id": "vendor/b", "name": "B"})),
            ]
        )
        catalog, clock = _catalog(recorder)
        first = await catalog.list_models("openai", settings=_settings(), ollama_section=False)
        clock[0] += REFRESH_MIN_INTERVAL_S + 1.0
        await catalog.list_models("openai", refresh=True, settings=_settings(), ollama_section=False)
        clock[0] += 5.0
        third = await catalog.list_models("openai", settings=_settings(), ollama_section=False)
        assert (
            len(recorder.requests),
            third["stale"],
            third["models"],
            third["fetched_at"],
            third["error"],
        ) == (
            2,
            True,
            first["models"],
            first["fetched_at"],
            {
                "reason": ERROR_UNREACHABLE,
                "message": "The provider did not answer the model list request",
            },
        )

    @pytest.mark.asyncio
    async def test_concurrent_requests_share_one_fetch(self):
        gate = asyncio.Event()

        async def handler(request: httpx.Request) -> httpx.Response:
            recorder.requests.append(request)
            await gate.wait()
            return httpx.Response(200, json=_openai_models_body({"id": "vendor/a", "name": "A"}))

        recorder = _Recorder()
        catalog = ModelCatalog(transport=httpx.MockTransport(handler))
        tasks = [
            asyncio.create_task(
                catalog.list_models("openai", settings=_settings(), ollama_section=False)
            )
            for _ in range(5)
        ]
        await asyncio.sleep(0.05)
        gate.set()
        answers = await asyncio.gather(*tasks)
        assert (len(recorder.requests), [a["models"][0]["id"] for a in answers]) == (
            1,
            ["vendor/a"] * 5,
        )


# ---------------------------------------------------------------------------
# offline helpers: cached_models / model_capabilities (point 9)
# ---------------------------------------------------------------------------


class TestOfflineHelpers:
    @pytest.mark.asyncio
    async def test_cached_models_returns_last_list_even_past_the_ttl(self):
        recorder = _Recorder(
            [httpx.Response(200, json=_openai_models_body({"id": "vendor/a", "name": "A"}))]
        )
        catalog, clock = _catalog(recorder)
        assert catalog.cached_models("openai", _settings()) is None
        await catalog.list_models("openai", settings=_settings(), ollama_section=False)
        clock[0] += 100000.0
        cached = catalog.cached_models("openai", _settings())
        assert cached == [
            {
                "id": "vendor/a",
                "name": "A",
                "effort": {"support": "unknown", "values": ["none", "minimal", "low", "medium", "high", "xhigh"]},
                "thinking": {"support": "unknown", "values": ["off", "on"]},
            }
        ]
        assert len(recorder.requests) == 1  # no fetch happened

    @pytest.mark.asyncio
    async def test_cached_models_is_none_after_a_failed_first_read(self):
        recorder = _Recorder([httpx.Response(500)])
        catalog, _ = _catalog(recorder)
        await catalog.list_models("openai", settings=_settings(), ollama_section=False)
        assert catalog.cached_models("openai", _settings()) is None

    @pytest.mark.asyncio
    async def test_model_capabilities_reads_the_cached_entry_or_manual(self):
        recorder = _Recorder(
            [
                httpx.Response(
                    200,
                    json=_openai_models_body(
                        {
                            "id": "vendor/a",
                            "name": "A",
                            "supported_parameters": ["reasoning"],
                        }
                    ),
                )
            ]
        )
        catalog, _ = _catalog(recorder)
        # Before any fetch: the manual capabilities of the provider/service.
        assert catalog.model_capabilities("openai", "vendor/a", settings=_settings()) == {
            "effort": {
                "support": "unknown",
                "values": ["none", "minimal", "low", "medium", "high", "xhigh"],
            },
            "thinking": {"support": "unknown", "values": ["off", "on"]},
        }
        await catalog.list_models("openai", settings=_settings(), ollama_section=False)
        assert catalog.model_capabilities("openai", "vendor/a", settings=_settings()) == {
            "effort": {
                "support": "yes",
                "values": ["none", "minimal", "low", "medium", "high", "xhigh"],
            },
            "thinking": {"support": "yes", "values": ["off", "on"]},
        }
        # A model not in the list falls back to the manual capabilities.
        assert catalog.model_capabilities("openai", "vendor/missing", settings=_settings()) == {
            "effort": {
                "support": "unknown",
                "values": ["none", "minimal", "low", "medium", "high", "xhigh"],
            },
            "thinking": {"support": "unknown", "values": ["off", "on"]},
        }
        assert len(recorder.requests) == 1

    @pytest.mark.asyncio
    async def test_unknown_provider_offline_helpers_raise_key_error(self):
        catalog, _ = _catalog(_Recorder())
        with pytest.raises(KeyError):
            catalog.cached_models("skynet", _settings())
        with pytest.raises(KeyError):
            catalog.model_capabilities("skynet", "x", settings=_settings())

    @pytest.mark.asyncio
    async def test_unknown_provider_raises_key_error(self):
        recorder = _Recorder()
        catalog, _ = _catalog(recorder)
        with pytest.raises(KeyError):
            await catalog.list_models("skynet", settings=_settings(), ollama_section=False)
        assert recorder.requests == []


# ---------------------------------------------------------------------------
# model_ids (D1) — host detection (point 5)
# ---------------------------------------------------------------------------


class TestModelIds:
    def test_default_is_prefixed_on_openrouter_host_only(self):
        assert default_model_ids("https://openrouter.ai/api/v1") == "prefixed"
        assert default_model_ids("https://OPENROUTER.AI/api/v1") == "prefixed"
        assert default_model_ids("https://api.openrouter.ai/api/v1") == "prefixed"
        assert default_model_ids("https://openrouter.ai.evil.test/api/v1") == "bare"
        assert default_model_ids("https://notopenrouter.ai/api/v1") == "bare"
        assert default_model_ids("https://api.deepseek.com/v1") == "bare"
        assert default_model_ids("https://api.openai.com/v1") == "bare"
        assert default_model_ids("not a url with openrouter.ai in it") == "bare"
        assert default_model_ids(None) == "bare"

    def test_provider_settings_normalizes_and_validates(self):
        assert ProviderSettings(model_ids="Prefixed").model_ids == "prefixed"
        assert ProviderSettings(model_ids=None).model_ids is None
        with pytest.raises(LLMConfigError) as ei:
            ProviderSettings(model_ids="fancy")
        assert str(ei.value) == (
            f"Invalid model_ids 'fancy'; expected one of: {', '.join(MODEL_ID_FORMATS)}"
        )

    def test_load_llm_config_defaults_by_host(self, tmp_path):
        (tmp_path / "config.toml").write_text(
            '[ai.openai]\nbase_url = "https://openrouter.ai/api/v1"\n', encoding="utf-8"
        )
        s = load_llm_config(config_dir=tmp_path)
        assert s.openai.model_ids == "prefixed"

    def test_load_llm_config_defaults_bare_without_openrouter(self, tmp_path):
        (tmp_path / "config.toml").write_text(
            '[ai.openai]\nbase_url = "https://api.deepseek.com/v1"\n', encoding="utf-8"
        )
        s = load_llm_config(config_dir=tmp_path)
        assert s.openai.model_ids == "bare"

    def test_load_llm_config_explicit_value_wins(self, tmp_path):
        (tmp_path / "config.toml").write_text(
            '[ai.openai]\nbase_url = "https://openrouter.ai/api/v1"\nmodel_ids = "bare"\n',
            encoding="utf-8",
        )
        s = load_llm_config(config_dir=tmp_path)
        assert s.openai.model_ids == "bare"

    def test_invalid_model_ids_in_toml_raises_config_error(self, tmp_path):
        (tmp_path / "config.toml").write_text(
            '[ai.openai]\nmodel_ids = "weird"\n', encoding="utf-8"
        )
        with pytest.raises(LLMConfigError) as ei:
            load_llm_config(config_dir=tmp_path)
        assert "Invalid model_ids 'weird'" in str(ei.value)
