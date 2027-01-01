"""Tests for D1 routing and :func:`resolve_role_llm` (tasks 6.3, 1.3).

Covers ``design.md`` D1's routing table row by row against
:func:`~pwnproxy.services.agents.model_routing.route_legacy_pin` (the one
translation function the REST reads and the loop use), the contract §0/§3
inheritance of :func:`~pwnproxy.services.agents.resolution.resolve_role_llm`,
and the D2 rule that an unusable pin never silently falls back to the chain.

``resolve_agent_model`` was removed (no production caller left after the loop
and the orchestrator moved to ``resolve_role_llm``); its rows live here now,
one per D1 row, with the same expectations.
"""

from __future__ import annotations

from pwnproxy.ai.llm.config import LLMSettings, ProviderSettings, load_llm_config
from pwnproxy.services.agents.model_routing import route_legacy_pin
from pwnproxy.services.agents.resolution import resolve_role_llm

OPENAI_KEY = "sk-or-test-openai-1234567890"
ANTHROPIC_KEY = "sk-ant-test-anthropic-1234567890"


def _clean_settings(tmp_path, monkeypatch):
    monkeypatch.delenv("PWNPROXY_AI_PROVIDER", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    return load_llm_config(config_dir=tmp_path)


def _settings(
    *,
    openai_key: str | None = OPENAI_KEY,
    openai_base: str | None = "https://openrouter.ai/api/v1",
    openai_model_ids: str | None = None,
    anthropic_key: str | None = ANTHROPIC_KEY,
    ollama_named: bool = False,
    provider: str | None = None,
    fallback_chain: list[str] | None = None,
) -> LLMSettings:
    """An LLMSettings object with the explicit fields each D1 row reads."""
    return LLMSettings(
        provider=provider,
        fallback_chain=fallback_chain or [],
        openai=ProviderSettings(
            model="gpt-4o-mini",
            api_key=openai_key,
            base_url=openai_base,
            model_ids=openai_model_ids,
        ),
        anthropic=ProviderSettings(model="claude-3-5-haiku-latest", api_key=anthropic_key),
        ollama=ProviderSettings(model="llama3.2"),
    )


class TestRouteLegacyPin:
    """One test per row of ``design.md`` D1, plus the ambiguous/unconfigured cases.

    (These are the expectations ``resolve_agent_model``'s rows had: the
    translation is the same function both paths always shared.)
    """

    # Row 1: native prefix, native provider configured -> the native provider.
    def test_row1_openai_prefix_with_openai_configured(self):
        settings = _settings(openai_model_ids="prefixed")
        route = route_legacy_pin("openai/deepseek-ai/x", settings, ollama_section=False)
        assert (route.provider, route.model, route.usable, route.reason) == (
            "openai",
            "deepseek-ai/x",
            True,
            None,
        )

    def test_row1_anthropic_prefix_with_anthropic_configured(self):
        settings = _settings()
        route = route_legacy_pin("anthropic/claude-x#high", settings, ollama_section=False)
        assert (route.provider, route.model, route.effort, route.usable) == (
            "anthropic",
            "claude-x",
            "high",
            True,
        )

    def test_row1_ollama_prefix_with_ollama_configured(self):
        settings = _settings(provider="ollama", ollama_named=True)
        route = route_legacy_pin("ollama/llama3.2", settings, ollama_section=True)
        assert (route.provider, route.model, route.usable) == ("ollama", "llama3.2", True)

    def test_effort_suffix_is_parsed_out_of_the_model_id(self):
        settings = _settings()
        route = route_legacy_pin("anthropic/claude-x#xhigh", settings, ollama_section=False)
        assert (route.provider, route.model, route.effort) == ("anthropic", "claude-x", "xhigh")

    # Row 2: anthropic/ollama prefix, native off, openai prefixed -> openai full id.
    def test_row2_anthropic_prefix_with_anthropic_off_and_prefixed_ids_goes_to_openai_full(self):
        settings = _settings(anthropic_key=None, openai_model_ids="prefixed")
        route = route_legacy_pin("anthropic/claude-x", settings, ollama_section=False)
        assert (route.provider, route.model, route.usable) == (
            "openai",
            "anthropic/claude-x",
            True,
        )

    def test_row2_ollama_prefix_with_ollama_off_and_prefixed_ids_goes_to_openai_full(self):
        settings = _settings(openai_model_ids="prefixed")
        route = route_legacy_pin("ollama/llama3.2", settings, ollama_section=False)
        assert (route.provider, route.model, route.usable) == ("openai", "ollama/llama3.2", True)

    def test_row2_with_bare_ids_keeps_the_native_translation_and_is_not_usable(self):
        # A native prefix keeps its translation for the UI (contract §5); the
        # provider is not configured, so `usable: false` with its reason and
        # no silent chain fallback (D2).
        settings = _settings(anthropic_key=None, openai_model_ids="bare")
        route = route_legacy_pin("anthropic/claude-x", settings, ollama_section=False)
        assert (route.provider, route.model, route.usable, route.reason) == (
            "anthropic",
            "claude-x",
            False,
            "anthropic: No API key configured",
        )

    # Row 3: openai prefix, prefixed ids, rest has no '/' -> openai full id.
    def test_row3_openai_prefix_prefixed_ids_rest_without_slash_goes_to_openai_full(self):
        settings = _settings(openai_model_ids="prefixed")
        route = route_legacy_pin("openai/claude-x", settings, ollama_section=False)
        assert (route.provider, route.model, route.usable) == ("openai", "openai/claude-x", True)

    def test_row3_prefixed_ids_rest_with_slash_is_row1_native_rest(self):
        settings = _settings(openai_model_ids="prefixed")
        route = route_legacy_pin("openai/anthropic/claude-x", settings, ollama_section=False)
        assert (route.provider, route.model) == ("openai", "anthropic/claude-x")

    def test_row3_bare_ids_with_openai_prefix_is_row1_native_with_rest_unprefixed(self):
        settings = _settings(openai_model_ids="bare")
        route = route_legacy_pin("openai/claude-x", settings, ollama_section=False)
        assert (route.provider, route.model, route.usable) == ("openai", "claude-x", True)

    # Row 4: any other prefix -> openai if it has its own base_url.
    def test_row4_unknown_prefix_with_own_base_url_prefixed_goes_to_openai_full(self):
        settings = _settings(openai_model_ids="prefixed")
        route = route_legacy_pin("deepseek/deepseek-chat", settings, ollama_section=False)
        assert (route.provider, route.model, route.usable) == (
            "openai",
            "deepseek/deepseek-chat",
            True,
        )

    def test_row4_unknown_prefix_with_own_base_url_bare_strips_prefix(self):
        settings = _settings(openai_model_ids="bare")
        route = route_legacy_pin("deepseek/deepseek-chat", settings, ollama_section=False)
        assert (route.provider, route.model, route.usable) == ("openai", "deepseek-chat", True)

    def test_row4_unknown_prefix_without_base_url_is_not_translatable(self):
        settings = _settings(openai_base=None, openai_model_ids="bare")
        route = route_legacy_pin("deepseek/deepseek-chat", settings, ollama_section=False)
        assert (route.provider, route.model, route.usable, route.reason) == (
            None,
            None,
            False,
            "Unknown provider 'deepseek'",
        )

    # Row 5: nothing applies -> not usable with a reason.
    def test_row5_unrecognized_pin_format_is_not_usable(self):
        settings = _settings()
        route = route_legacy_pin("not-a-pin", settings, ollama_section=False)
        assert (route.provider, route.model, route.usable, route.reason) == (
            None,
            None,
            False,
            "Unrecognized model format; expected 'provider/model'",
        )

    def test_row5_openai_unconfigured_keeps_translation_and_is_not_usable(self):
        settings = _settings(openai_key=None, openai_model_ids="bare")
        route = route_legacy_pin("openai/gpt-4o-mini", settings, ollama_section=False)
        assert (route.provider, route.model, route.usable, route.reason) == (
            "openai",
            "gpt-4o-mini",
            False,
            "openai: No API key configured",
        )

    # Ambiguous case: openai+anthropic both configured, `anthropic/claude-x`
    # goes native; forcing openrouter (openai) requires the full `openai/anthropic/claude-x`.
    def test_ambiguous_forcing_openai_with_prefixed_ids_uses_full_id(self):
        settings = _settings(
            openai_key=OPENAI_KEY,
            anthropic_key=ANTHROPIC_KEY,
            openai_model_ids="prefixed",
        )
        native = route_legacy_pin("anthropic/claude-x", settings, ollama_section=False)
        forced = route_legacy_pin("openai/anthropic/claude-x", settings, ollama_section=False)
        assert (
            (native.provider, native.model),
            (forced.provider, forced.model),
        ) == (("anthropic", "claude-x"), ("openai", "anthropic/claude-x"))

    # ollama configured only when named in [ai] (provider/chain/section).
    def test_ollama_configured_only_when_named(self):
        named = _settings(provider="ollama")
        not_named = _settings()
        with_named = route_legacy_pin("ollama/llama3.2", named, ollama_section=True)
        # Not named -> openrouter host defaults model_ids to prefixed -> row 2
        # to openai with the full id.
        without_named = route_legacy_pin("ollama/llama3.2", not_named, ollama_section=False)
        assert (
            (with_named.provider, with_named.model, with_named.usable),
            (without_named.provider, without_named.model, without_named.usable),
        ) == (("ollama", "llama3.2", True), ("openai", "ollama/llama3.2", True))

    def test_ollama_unconfigured_and_openai_bare_keeps_translation_and_is_not_usable(self):
        settings = _settings(openai_model_ids="bare")
        route = route_legacy_pin("ollama/llama3.2", settings, ollama_section=False)
        assert (route.provider, route.model, route.usable, route.reason) == (
            "ollama",
            "llama3.2",
            False,
            "ollama: Not named in [ai]",
        )


class TestResolveRoleLLM:
    """Contract §0/§3 inheritance and D2 pin rule for the loop/orchestrator."""

    def test_no_pin_anywhere_leaves_the_chain_to_decide(self, tmp_path, monkeypatch):
        settings = _clean_settings(tmp_path, monkeypatch)
        resolved = resolve_role_llm(None, None, settings=settings, ollama_section=False)
        # `model_route` publishes the `[ai]` chain head (ollama here) as
        # ai_config, but the request itself stays unpinned (contract §6: only
        # a role or agent-default pin skips the chain).
        assert (
            resolved.provider,
            resolved.model,
            resolved.usable,
            resolved.model_source,
            resolved.effort,
            resolved.effort_source,
        ) == (None, None, True, "ai_config", None, "none")

    def test_role_llm_pin_wins_over_the_legacy_pin(self):
        settings = _settings()
        resolved = resolve_role_llm(
            {"provider": "openai", "model": "vendor/model-a", "effort": None, "thinking": None},
            "anthropic/claude-x#high",
            settings=settings,
            ollama_section=False,
        )
        assert (
            resolved.provider,
            resolved.model,
            resolved.effort,
            resolved.usable,
            resolved.model_source,
        ) == ("openai", "vendor/model-a", None, True, "role")

    def test_unusable_legacy_pin_blocks_and_carries_the_reason(self):
        settings = _settings(anthropic_key=None, openai_model_ids="bare")
        resolved = resolve_role_llm(None, "anthropic/claude-x#low", settings=settings, ollama_section=False)
        # The pin is a PRIMARY pin (role): `usable: false` with the provider's
        # reason is what blocks the call (D2). The translated provider/model
        # stay on the published route for the UI, but the request itself is
        # pinned to that unusable provider too -- the caller checks `usable`
        # before sending.
        assert (
            resolved.provider,
            resolved.model,
            resolved.effort,
            resolved.usable,
            resolved.reason,
        ) == ("anthropic", "claude-x", "low", False, "No API key configured")

    def test_untranslatable_legacy_pin_blocks_with_its_reason(self):
        settings = _settings(openai_base=None, openai_model_ids="bare")
        resolved = resolve_role_llm(None, "openrouter/meta/muse#high", settings=settings, ollama_section=False)
        assert (
            resolved.provider,
            resolved.model,
            resolved.effort,
            resolved.usable,
            resolved.reason,
        ) == (None, None, "high", False, "Unknown provider 'openrouter'")

    def test_role_effort_wins_over_an_inherited_contradicting_thinking(self):
        # Contract §0/§3: the role's own value wins; the inherited value that
        # contradicts it is NOT sent and is reported in `ignored`.
        settings = _settings()
        resolved = resolve_role_llm(
            {"provider": "anthropic", "model": "claude-x", "effort": "high", "thinking": None},
            None,
            defaults_llm={"provider": None, "model": None, "effort": None, "thinking": "off"},
            settings=settings,
            ollama_section=False,
        )
        assert (
            resolved.effort,
            resolved.thinking,
            resolved.effort_source,
            resolved.thinking_source,
        ) == ("high", None, "role", "none")

    def test_role_thinking_wins_over_an_inherited_contradicting_effort(self):
        # OpenRouter base (openai provider): supports the thinking switch, so
        # the contradiction rule itself is what is under test here.
        settings = _settings(openai_base="https://openrouter.ai/api/v1")
        resolved = resolve_role_llm(
            {"provider": "openai", "model": "vendor/model-a", "effort": None, "thinking": "on"},
            None,
            defaults_llm={"provider": None, "model": None, "effort": "none", "thinking": None},
            settings=settings,
            ollama_section=False,
        )
        assert (
            resolved.effort,
            resolved.thinking,
            resolved.effort_source,
            resolved.thinking_source,
        ) == (None, "on", "none", "role")

    def test_agent_default_wins_over_ai_config_when_both_are_inherited(self):
        # Both inherited and contradictory: the agent default's thinking wins
        # over the `[ai]` effort the openai section would send on the wire.
        # OpenRouter base: it supports the thinking switch (api.openai.com
        # would filter `on` out as unsupported by the provider).
        settings = LLMSettings(
            provider="openai",
            fallback_chain=[],
            openai=ProviderSettings(
                model="vendor/model-a",
                api_key=OPENAI_KEY,
                base_url="https://openrouter.ai/api/v1",
                reasoning_effort="none",
            ),
            anthropic=ProviderSettings(model="claude-x", api_key=None),
            ollama=ProviderSettings(model="llama3.2"),
        )
        resolved = resolve_role_llm(
            None,
            None,
            defaults_llm={"provider": None, "model": None, "effort": None, "thinking": "on"},
            settings=settings,
            ollama_section=False,
        )
        assert (resolved.effort, resolved.thinking, resolved.effort_source) == (
            None,
            "on",
            "none",
        )

    def test_agent_default_pin_is_used_when_the_role_has_none(self):
        settings = _settings()
        resolved = resolve_role_llm(
            None,
            None,
            defaults_llm={
                "provider": "anthropic",
                "model": "claude-x",
                "effort": "medium",
                "thinking": None,
            },
            settings=settings,
            ollama_section=False,
        )
        assert (
            resolved.provider,
            resolved.model,
            resolved.effort,
            resolved.model_source,
            resolved.effort_source,
        ) == ("anthropic", "claude-x", "medium", "agent_default", "agent_default")

    def test_ai_config_effort_is_inherited_with_its_ai_config_source(self):
        settings = LLMSettings(
            provider="openai",
            fallback_chain=[],
            openai=ProviderSettings(
                model="vendor/model-a",
                api_key=OPENAI_KEY,
                base_url="https://api.openai.com/v1",
                reasoning_effort="low",
            ),
            anthropic=ProviderSettings(model="claude-x", api_key=None),
            ollama=ProviderSettings(model="llama3.2"),
        )
        resolved = resolve_role_llm(None, None, settings=settings, ollama_section=False)
        assert (
            resolved.provider,
            resolved.model,
            resolved.effort,
            resolved.effort_source,
            resolved.usable,
        ) == (None, None, "low", "ai_config", True)

    def test_role_effort_wins_over_the_ai_config_effort(self):
        settings = LLMSettings(
            provider="openai",
            fallback_chain=[],
            openai=ProviderSettings(
                model="vendor/model-a",
                api_key=OPENAI_KEY,
                base_url="https://api.openai.com/v1",
                reasoning_effort="low",
            ),
            anthropic=ProviderSettings(model="claude-x", api_key=None),
            ollama=ProviderSettings(model="llama3.2"),
        )
        resolved = resolve_role_llm(
            {"provider": None, "model": None, "effort": "xhigh", "thinking": None},
            None,
            settings=settings,
            ollama_section=False,
        )
        assert (resolved.effort, resolved.effort_source) == ("xhigh", "role")
