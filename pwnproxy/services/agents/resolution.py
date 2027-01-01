"""Resolve which model a native agent role's LLM call should use (task 6.3, 1.3).

Reuses the existing ``[ai]`` config and fallback-chain mechanism
(:mod:`pwnproxy.ai.llm.config`, :mod:`pwnproxy.ai.llm.providers`) instead of
inventing a second one, per
``openspec/changes/pwnagent/design.md`` D11 ("Modelo: ``agents.model`` o el de
la configuración ``[ai]``") and the D1 routing table of
``pwnagent-framework-gaps``:

- A legacy ``agents.model`` pin (``provider/model[#effort]``) is translated into
  ``(provider, model, effort)`` by :func:`pwnproxy.services.agents.model_routing.route_legacy_pin`
  following D1's table: a native prefix whose provider is configured stays
  native; an ``anthropic``/``ollama`` prefix with the native provider off and
  ``[ai.openai] model_ids = "prefixed"`` goes to ``openai`` with the full id; an
  ``openai`` prefix with ``prefixed`` ids and no ``/`` in the rest goes to
  ``openai`` with the full id; any other prefix (``deepseek/...``) goes to
  ``openai`` when it has its own ``base_url``, using ``model_ids`` to decide how
  much of the id travels; anything else is NOT usable and carries a reason.
  **An unusable pin never falls back to the chain silently** (D2): the caller
  gets ``usable=False`` and the reason.
- When a role has no pin (``None``) this also returns ``provider=None``,
  ``model=None``: the request is left to whichever provider
  :func:`~pwnproxy.ai.llm.providers.resolve_chain` picks today, identically to
  every other caller of :class:`~pwnproxy.ai.llm.client.UnifiedLLMClient`.

:func:`resolve_role_llm` is the only caller-facing entry point: it delegates to
:func:`pwnproxy.services.agents.model_routing.build_model_route`, the same
function that publishes ``model_route`` in ``GET /agents``, so the route the
Web paints and the request the loop sends can never disagree.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from pwnproxy.ai.llm.config import LLMSettings, load_llm_config
from pwnproxy.services.agents.model_routing import (
    build_model_route,
    normalize_llm,
)

__all__ = ["ResolvedRoleLLM", "resolve_role_llm"]


@dataclass(frozen=True)
class ResolvedRoleLLM:
    """The LLM request fields for one role call after inheritance (D1/D2, contract §3).

    ``provider``/``model``/``effort``/``thinking`` are what the caller puts on
    ``LLMRequest``; ``None`` means "leave it to the chain / provider default".
    ``usable=False`` with ``reason`` means the call must NOT be made (blocked):
    either a pinned model that cannot be routed to a configured provider
    (contract §5: never silently use the default), or a provider that is not
    configured. ``request_model`` (legacy composite) is kept for callers that
    still read it.
    """

    provider: str | None
    model: str | None
    effort: str | None
    thinking: str | None
    usable: bool
    reason: str | None
    model_source: str = "none"
    effort_source: str = "none"
    thinking_source: str = "none"


def resolve_role_llm(
    role_llm: dict[str, str | None] | None,
    role_legacy_model: str | None,
    *,
    defaults_llm: dict[str, str | None] | None = None,
    settings: LLMSettings | None = None,
    catalog: Any = None,
    ollama_section: bool | None = None,
) -> ResolvedRoleLLM:
    """Resolve what one role's LLM call sends (provider/model/effort/thinking).

    This is the loop/orchestrator's single entry point (D1, D2, contract §3):
    it applies the role's stored ``llm`` object (contract §0, all four fields
    ``None`` = default), the PwnAgent agent defaults, then ``[ai]``; a legacy
    ``agents.model`` text is translated by the D1 table when the role has no
    explicit ``llm`` provider/model. It returns the same ``usable``/``reason``
    the published ``model_route`` shows, computed by the same function
    (:func:`pwnproxy.services.agents.model_routing.build_model_route`).
    """
    effective_settings = settings if settings is not None else load_llm_config()
    role = normalize_llm(role_llm) if role_llm is not None else normalize_llm(None)
    defaults = normalize_llm(defaults_llm) if defaults_llm is not None else normalize_llm(None)
    route = build_model_route(
        llm=role,
        legacy_pin=role_legacy_model,
        defaults=defaults,
        settings=effective_settings,
        catalog=catalog,
        ollama_section=ollama_section,
    )
    # The route already nulls every value it ignores (unsupported or
    # contradicted), so what is published is exactly what is sent.
    effort = route.effort
    thinking = route.thinking

    # Contract §6 / D2: only when neither the role nor the PwnAgent defaults
    # pin a model does the `[ai]` fallback chain decide. In that case we do NOT
    # pin `provider`/`model` on the request (the chain keeps its fallback).
    # `model_route` still publishes the effective provider/model from `[ai]`.
    pinned = route.model_source in ("role", "agent_default")
    provider = route.provider if pinned else None
    model = route.model if pinned else None

    # D2 blocks on a PIN that cannot be routed. When nothing is pinned the chain
    # decides and the LLM client itself reports unavailability (``LLMUnavailable``)
    # as a blocked task; that is not a "model not usable" stop and must not
    # preempt the chain (or a test double) before any call is made.
    usable = route.usable if pinned else True
    reason = route.reason if pinned else None

    return ResolvedRoleLLM(
        provider=provider,
        model=model,
        effort=effort,
        thinking=thinking,
        usable=usable,
        reason=reason,
        model_source=route.model_source,
        effort_source=route.effort_source,
        thinking_source=route.thinking_source,
    )


