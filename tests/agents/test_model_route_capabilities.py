"""``build_model_route`` capability filtering (contract §3) and the D1 pin suffix.

Covers the second-round defects:

- A value the final provider cannot express is NOT published: the route
  returns it as ``null`` with source ``none`` and the dropped value only in
  ``ignored``. This applies to any source (role included): a role-chosen
  value outside the provider's real capability values is not sent either.
- ``ignored`` reasons split by capability support: ``no`` / ``yes`` outside
  the model's values -> ``"Not supported by this model"``; ``unknown``
  outside the provider's capability table -> ``"Not supported by this
  provider"``.
- With no catalog the provider capability table (``reasoning.py``) decides,
  not "everything sent".
- A legacy pin whose ``#effort`` suffix is not one of ``REASONING_EFFORTS``
  (``openai/m#max``) is untranslatable: provider/model ``null``, ``usable``
  false, a reason naming the bad effort, and the text stays as ``legacy_pin``.

No network, no database: pure functions over ``LLMSettings`` and a stub catalog.
"""

from __future__ import annotations

from pwnproxy.ai.llm.config import LLMSettings, ProviderSettings
from pwnproxy.services.agents.model_routing import (
    LlmConfig,
    build_model_route,
    route_legacy_pin,
)
from pwnproxy.services.agents.resolution import resolve_role_llm

OPENAI_KEY = "sk-or-test-openai-1234567890"
ANTHROPIC_KEY = "sk-ant-test-anthropic-1234567890"
EMPTY = LlmConfig()


def _settings(
    *,
    openai_base: str = "https://api.openai.com/v1",
    openai_effort: str | None = None,
    anthropic_effort: str | None = None,
) -> LLMSettings:
    return LLMSettings(
        provider=None,
        fallback_chain=[],
        openai=ProviderSettings(
            model="vendor/model-a",
            api_key=OPENAI_KEY,
            base_url=openai_base,
            reasoning_effort=openai_effort,
        ),
        anthropic=ProviderSettings(
            model="claude-x", api_key=ANTHROPIC_KEY, reasoning_effort=anthropic_effort
        ),
        ollama=ProviderSettings(model="llama3.2"),
    )


class _StubCatalog:
    """Offline catalog double: one fixed capability block, no cached list."""

    def __init__(self, caps: dict) -> None:
        self._caps = caps

    def model_capabilities(self, provider: str, model: str, *, settings=None) -> dict:
        return self._caps

    def cached_models(self, provider: str, settings=None):
        return None


def _route(settings, *, llm, defaults=None, legacy_pin=None, catalog=None):
    return build_model_route(
        llm=llm,
        legacy_pin=legacy_pin,
        defaults=defaults or EMPTY,
        settings=settings,
        catalog=catalog,
        ollama_section=False,
    )


UNKNOWN_CAPS = {
    "effort": {"support": "unknown", "values": ["low"]},
    "thinking": {"support": "unknown", "values": []},
}


class TestUnknownSupportUsesTheProviderTable:
    def test_without_catalog_the_provider_table_drops_an_unexpressible_value(self):
        # Anthropic's table has no `minimal`; it never translates it, so the
        # route must not claim it is sent.
        settings = _settings()
        route = _route(
            settings,
            llm=LlmConfig(provider="anthropic", model="claude-x", effort="minimal"),
        )
        assert (
            route.effort,
            route.effort_source,
            route.thinking,
            route.thinking_source,
            route.ignored,
        ) == (
            None,
            "none",
            None,
            "none",
            (
                {
                    "field": "effort",
                    "value": "minimal",
                    "reason": "Not supported by this provider",
                },
            ),
        )

    def test_without_catalog_keeps_a_value_inside_the_provider_table(self):
        settings = _settings()
        route = _route(
            settings,
            llm=LlmConfig(provider="anthropic", model="claude-x", effort="high"),
        )
        assert (route.effort, route.effort_source, route.ignored) == ("high", "role", ())

    def test_without_catalog_ollama_exposes_no_effort_level(self):
        settings = _settings()
        settings = settings.model_copy(update={"ollama": ProviderSettings(model="llama3.2")})
        route = _route(
            settings,
            llm=LlmConfig(provider="ollama", model="llama3.2", effort="medium"),
        )
        assert (
            route.effort,
            route.effort_source,
            route.ignored,
        ) == (
            None,
            "none",
            (
                {
                    "field": "effort",
                    "value": "medium",
                    "reason": "Not supported by this provider",
                },
            ),
        )

    def test_without_catalog_the_openai_service_has_no_thinking_switch(self):
        settings = _settings()
        route = _route(
            settings,
            llm=LlmConfig(provider="openai", model="vendor/model-a", thinking="on"),
        )
        assert (
            route.thinking,
            route.thinking_source,
            route.ignored,
        ) == (
            None,
            "none",
            (
                {
                    "field": "thinking",
                    "value": "on",
                    "reason": "Not supported by this provider",
                },
            ),
        )


class TestCatalogCapabilityFiltering:
    def test_unknown_support_drops_a_value_outside_the_values(self):
        settings = _settings()
        route = _route(
            settings,
            llm=LlmConfig(provider="anthropic", model="claude-x", effort="high"),
            catalog=_StubCatalog(UNKNOWN_CAPS),
        )
        assert (
            route.effort,
            route.effort_source,
            route.ignored,
        ) == (
            None,
            "none",
            (
                {
                    "field": "effort",
                    "value": "high",
                    "reason": "Not supported by this provider",
                },
            ),
        )

    def test_unknown_support_keeps_a_value_inside_the_values(self):
        settings = _settings()
        route = _route(
            settings,
            llm=LlmConfig(provider="anthropic", model="claude-x", effort="low"),
            catalog=_StubCatalog(UNKNOWN_CAPS),
        )
        assert (route.effort, route.effort_source, route.ignored) == ("low", "role", ())

    def test_yes_support_outside_the_values_uses_the_model_reason(self):
        settings = _settings()
        caps = {
            "effort": {"support": "yes", "values": ["low", "high"]},
            "thinking": {"support": "unknown", "values": ["off", "on"]},
        }
        route = _route(
            settings,
            llm=LlmConfig(provider="anthropic", model="claude-x", effort="xhigh"),
            catalog=_StubCatalog(caps),
        )
        assert (
            route.effort,
            route.effort_source,
            route.ignored,
        ) == (
            None,
            "none",
            (
                {
                    "field": "effort",
                    "value": "xhigh",
                    "reason": "Not supported by this model",
                },
            ),
        )

    def test_no_support_uses_the_model_reason_and_null(self):
        settings = _settings()
        caps = {
            "effort": {"support": "no", "values": []},
            "thinking": {"support": "unknown", "values": ["off", "on"]},
        }
        route = _route(
            settings,
            llm=LlmConfig(provider="anthropic", model="claude-x", effort="high"),
            catalog=_StubCatalog(caps),
        )
        assert (
            route.effort,
            route.effort_source,
            route.ignored,
        ) == (
            None,
            "none",
            (
                {
                    "field": "effort",
                    "value": "high",
                    "reason": "Not supported by this model",
                },
            ),
        )

    def test_an_ignored_thinking_value_is_null_and_reported(self):
        settings = _settings()
        caps = {
            "effort": {"support": "unknown", "values": ["low"]},
            "thinking": {"support": "unknown", "values": ["off"]},
        }
        route = _route(
            settings,
            llm=LlmConfig(provider="anthropic", model="claude-x", thinking="on"),
            catalog=_StubCatalog(caps),
        )
        assert (
            route.thinking,
            route.thinking_source,
            route.ignored,
        ) == (
            None,
            "none",
            (
                {
                    "field": "thinking",
                    "value": "on",
                    "reason": "Not supported by this provider",
                },
            ),
        )

    def test_resolve_role_llm_does_not_send_an_ignored_effort(self):
        settings = _settings()
        resolved = resolve_role_llm(
            {"provider": "anthropic", "model": "claude-x", "effort": "high", "thinking": None},
            None,
            settings=settings,
            catalog=_StubCatalog(UNKNOWN_CAPS),
            ollama_section=False,
        )
        assert (resolved.effort, resolved.effort_source) == (None, "none")


class TestLegacyPinEffortSuffix:
    def test_unknown_effort_suffix_is_not_translatable(self):
        settings = _settings()
        route = route_legacy_pin("openai/m#max", settings, ollama_section=False)
        assert (route.provider, route.model, route.effort, route.usable, route.reason) == (
            None,
            None,
            None,
            False,
            "Unknown effort 'max'; expected one of: none, minimal, low, medium, high, xhigh",
        )

    def test_known_effort_suffix_still_translates(self):
        settings = _settings()
        route = route_legacy_pin("anthropic/claude-x#high", settings, ollama_section=False)
        assert (route.provider, route.model, route.effort, route.usable) == (
            "anthropic",
            "claude-x",
            "high",
            True,
        )

    def test_model_route_publishes_a_bad_suffix_pin_as_legacy_pin(self):
        settings = _settings()
        route = _route(settings, llm=EMPTY, legacy_pin="openai/m#max")
        assert (
            route.provider,
            route.model,
            route.model_source,
            route.effort,
            route.effort_source,
            route.usable,
            route.reason,
        ) == (
            None,
            None,
            "role",
            None,
            "none",
            False,
            "Unknown effort 'max'; expected one of: none, minimal, low, medium, high, xhigh",
        )
