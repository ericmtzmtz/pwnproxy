"""Tests for :mod:`pwnproxy.services.agents.resolution` (task 6.3).

Mirrors the monkeypatch pattern ``tests/ai/test_config_usage.py`` already uses
for a from-scratch ``[ai]`` config: clear the three environment variables that
would otherwise let the developer's real shell override the resolved chain,
so the "no pinned model" case deterministically resolves to the local-first
``ollama`` default.
"""

from __future__ import annotations

from pwnproxy.ai.llm.config import load_llm_config
from pwnproxy.services.agents.resolution import resolve_agent_model


def _clean_settings(tmp_path, monkeypatch):
    monkeypatch.delenv("PWNPROXY_AI_PROVIDER", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    return load_llm_config(config_dir=tmp_path)


class TestResolveAgentModel:
    def test_explicit_model_passes_through_unchanged(self):
        resolved = resolve_agent_model("web-vulns", "anthropic/claude-3-5-haiku-latest#low")
        assert resolved.agent_key == "web-vulns"
        assert resolved.request_model == "anthropic/claude-3-5-haiku-latest#low"
        assert resolved.provider_hint is None

    def test_explicit_model_does_not_touch_settings_at_all(self, tmp_path, monkeypatch):
        # An explicit model short-circuits before `settings` is ever read, so
        # passing `None` here must not raise even though it would be invalid
        # for the "no pinned model" branch.
        resolved = resolve_agent_model("pwnproxy", "gpt-4o-mini", settings=None)
        assert resolved.request_model == "gpt-4o-mini"

    def test_null_model_leaves_request_model_none(self, tmp_path, monkeypatch):
        settings = _clean_settings(tmp_path, monkeypatch)
        resolved = resolve_agent_model("pwnproxy", None, settings=settings)
        assert resolved.request_model is None

    def test_null_model_hints_at_the_resolved_chain_head(self, tmp_path, monkeypatch):
        settings = _clean_settings(tmp_path, monkeypatch)
        resolved = resolve_agent_model("pwnproxy", None, settings=settings)
        # No cloud provider key configured -> resolve_chain's local-first
        # fallback is ["ollama"]; the hint must name that head and its model,
        # read from the very settings object passed in (never hardcoded).
        assert resolved.provider_hint == f"ollama/{settings.ollama.model}"

    def test_agent_key_is_always_carried_through(self, tmp_path, monkeypatch):
        settings = _clean_settings(tmp_path, monkeypatch)
        resolved = resolve_agent_model("taxonomy-planner", None, settings=settings)
        assert resolved.agent_key == "taxonomy-planner"

    def test_defaults_to_real_config_when_settings_omitted(self):
        # Smoke test: `settings=None` must load a real LLMSettings (via
        # `load_llm_config()` against the isolated test home) instead of
        # raising, whatever the developer's real environment happens to hold.
        resolved = resolve_agent_model("pwnproxy", None)
        assert resolved.agent_key == "pwnproxy"
