"""``build_model_route`` (contract §0/§3): effort/thinking inheritance + contradictions.

Covers the rules the published ``model_route`` and the loop's request share:

- ``effort`` inherits the ``[ai.<provider>].reasoning_effort`` of the FINAL
  provider with source ``ai_config`` -- and only for a provider that really
  sends that setting (the OpenAI-compatible one; Anthropic and Ollama ignore
  it on the legacy path).
- A role's own ``thinking`` (or ``effort``) wins over an inherited value that
  contradicts it; the inherited value is not sent and shows in ``ignored``
  with a readable reason.
- Two inherited values that contradict each other: the agent default wins
  over ``[ai]``.

No network, no database: pure function over an in-memory ``LLMSettings``.
"""

from __future__ import annotations

from pwnproxy.ai.llm.config import LLMSettings, ProviderSettings
from pwnproxy.services.agents.model_routing import LlmConfig, build_model_route

OPENAI_KEY = "sk-or-test-openai-1234567890"
ANTHROPIC_KEY = "sk-ant-test-anthropic-1234567890"
OLLAMA_EMPTY = LlmConfig()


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


def _route(settings, *, llm, defaults=None, legacy_pin=None):
    return build_model_route(
        llm=llm,
        legacy_pin=legacy_pin,
        defaults=defaults or OLLAMA_EMPTY,
        settings=settings,
        catalog=None,
        ollama_section=False,
    )


class TestEffortInheritanceFromAiConfig:
    def test_openai_effort_is_published_with_ai_config_source(self):
        settings = _settings(openai_effort="low")
        route = _route(
            settings,
            llm=LlmConfig(provider="openai", model="vendor/model-a"),
        )
        assert (
            route.provider,
            route.model,
            route.effort,
            route.effort_source,
            route.thinking,
            route.thinking_source,
            route.usable,
            route.ignored,
        ) == (
            "openai",
            "vendor/model-a",
            "low",
            "ai_config",
            None,
            "none",
            True,
            (),
        )

    def test_role_effort_wins_over_ai_config(self):
        settings = _settings(openai_effort="low")
        route = _route(
            settings,
            llm=LlmConfig(provider="openai", model="vendor/model-a", effort="xhigh"),
        )
        assert (route.effort, route.effort_source) == ("xhigh", "role")

    def test_agent_default_effort_wins_over_ai_config(self):
        settings = _settings(openai_effort="low")
        route = _route(
            settings,
            llm=LlmConfig(provider="openai", model="vendor/model-a"),
            defaults=LlmConfig(effort="medium"),
        )
        assert (route.effort, route.effort_source) == ("medium", "agent_default")

    def test_anthropic_effort_is_not_claimed_because_it_is_not_sent(self):
        # Anthropic ignores `reasoning_effort` on the legacy path: publishing
        # it would claim a value the provider never sends.
        settings = _settings(anthropic_effort="high")
        route = _route(settings, llm=LlmConfig(provider="anthropic", model="claude-x"))
        assert (route.provider, route.effort, route.effort_source) == (
            "anthropic",
            None,
            "none",
        )

    def test_ollama_effort_is_not_claimed_because_it_is_not_sent(self):
        settings = _settings(openai_effort="low")
        route = _route(
            settings,
            llm=LlmConfig(provider="ollama", model="llama3.2"),
        )
        assert (route.provider, route.effort, route.effort_source) == ("ollama", None, "none")

    def test_ai_config_effort_follows_the_final_provider_not_the_chain_head(self):
        # `[ai]` chain head is openai; the role pins anthropic: no inherited
        # effort (anthropic sends none), never openai's value.
        settings = _settings(openai_effort="low", anthropic_effort="high")
        route = _route(settings, llm=LlmConfig(provider="anthropic", model="claude-x"))
        assert (route.effort, route.effort_source) == (None, "none")

    def test_ai_config_effort_when_nothing_is_pinned_uses_the_chain_head(self):
        # With no pin anywhere the published route names the `[ai]` chain head
        # (ollama here, unconfigured) and claims no effort for it: ollama
        # never sends `reasoning_effort`.
        settings = _settings(openai_effort="low")
        settings = settings.model_copy(
            update={"ollama": ProviderSettings(model="llama3.2")}
        )
        route = _route(settings, llm=OLLAMA_EMPTY)
        assert (
            route.provider,
            route.model,
            route.effort,
            route.effort_source,
            route.thinking,
            route.thinking_source,
        ) == ("ollama", "llama3.2", None, "none", None, "none")


class TestContradictingInheritedValues:
    def test_role_thinking_off_wins_over_an_inherited_effort(self):
        # OpenRouter base: it supports the thinking switch, so this tests the
        # contradiction rule itself (api.openai.com has no thinking toggle and
        # would filter `off` out as unsupported).
        settings = _settings(openai_effort="low", openai_base="https://openrouter.ai/api/v1")
        route = _route(
            settings,
            llm=LlmConfig(provider="openai", model="vendor/model-a", thinking="off"),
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
            "off",
            "role",
            (
                {
                    "field": "effort",
                    "value": "low",
                    "reason": "Ignored because thinking is off",
                },
            ),
        )

    def test_role_thinking_on_wins_over_an_inherited_effort_of_none(self):
        settings = _settings(openai_effort="none", openai_base="https://openrouter.ai/api/v1")
        route = _route(
            settings,
            llm=LlmConfig(provider="openai", model="vendor/model-a", thinking="on"),
        )
        assert (
            route.effort,
            route.thinking,
            route.ignored,
        ) == (
            None,
            "on",
            (
                {
                    "field": "effort",
                    "value": "none",
                    "reason": "Ignored because thinking is on",
                },
            ),
        )

    def test_role_effort_wins_over_an_inherited_thinking_off(self):
        settings = _settings()
        route = _route(
            settings,
            llm=LlmConfig(provider="openai", model="vendor/model-a", effort="high"),
            defaults=LlmConfig(thinking="off"),
        )
        assert (
            route.effort,
            route.thinking,
            route.thinking_source,
            route.ignored,
        ) == (
            "high",
            None,
            "none",
            (
                {
                    "field": "thinking",
                    "value": "off",
                    "reason": "Ignored because effort is high",
                },
            ),
        )

    def test_agent_default_thinking_wins_over_the_ai_config_effort(self):
        settings = _settings(openai_effort="low", openai_base="https://openrouter.ai/api/v1")
        route = _route(
            settings,
            llm=LlmConfig(provider="openai", model="vendor/model-a"),
            defaults=LlmConfig(thinking="off"),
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
            "off",
            "agent_default",
            (
                {
                    "field": "effort",
                    "value": "low",
                    "reason": "Ignored because the agent default sets thinking",
                },
            ),
        )

    def test_agent_default_effort_wins_over_the_ai_config_driven_pair(self):
        # The agent default sets an effort; `[ai]` contributes nothing but the
        # same provider's model. An inherited effort that does not contradict
        # anything is kept, no `ignored` entry.
        settings = _settings(openai_effort="low")
        route = _route(
            settings,
            llm=LlmConfig(provider="openai", model="vendor/model-a"),
            defaults=LlmConfig(effort="high"),
        )
        assert (route.effort, route.effort_source, route.thinking, route.ignored) == (
            "high",
            "agent_default",
            None,
            (),
        )

    def test_role_thinking_wins_over_a_legacy_pin_effort_suffix(self):
        # A legacy pin's `#effort` suffix is a role-level value too; the role's
        # explicit `llm.thinking` (its own llm object) wins over it.
        settings = _settings()
        route = build_model_route(
            llm=LlmConfig(thinking="off"),
            legacy_pin="anthropic/claude-x#high",
            defaults=OLLAMA_EMPTY,
            settings=settings,
            catalog=None,
            ollama_section=False,
        )
        assert (
            route.provider,
            route.model,
            route.effort,
            route.effort_source,
            route.thinking,
            route.thinking_source,
            route.ignored,
        ) == (
            "anthropic",
            "claude-x",
            None,
            "none",
            "off",
            "role",
            (
                {
                    "field": "effort",
                    "value": "high",
                    "reason": "Ignored because thinking is off",
                },
            ),
        )

    def test_non_contradicting_pair_is_sent_together(self):
        settings = _settings(openai_effort="high", openai_base="https://openrouter.ai/api/v1")
        route = _route(
            settings,
            llm=LlmConfig(provider="openai", model="vendor/model-a", thinking="on"),
        )
        assert (route.effort, route.thinking, route.ignored) == ("high", "on", ())
