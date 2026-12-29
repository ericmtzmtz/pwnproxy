"""Resolve which model a native agent role's LLM call should use (task 6.3).

Reuses the existing ``[ai]`` config and fallback-chain mechanism
(:mod:`pwnproxy.ai.llm.config`, :mod:`pwnproxy.ai.llm.providers`) instead of
inventing a second one, per
``openspec/changes/pwnagent/design.md`` D11 ("Modelo: ``agents.model`` o el de
la configuración ``[ai]``"):

- When a role has an explicit ``agents.model`` value, that string is returned
  unchanged as the value to put on ``LLMRequest.model`` — exactly what every
  :class:`~pwnproxy.ai.llm.providers.base.Provider` already knows how to apply
  (a bare model id, optionally with a ``#effort`` suffix parsed by
  :func:`pwnproxy.ai.llm.config.resolve_model_and_effort`).
- When a role has no pinned model (``None``, the common case), this also
  returns ``None`` for ``LLMRequest.model``: the request is left to whichever
  provider :func:`~pwnproxy.ai.llm.providers.resolve_chain` picks today,
  identically to every other caller of
  :class:`~pwnproxy.ai.llm.client.UnifiedLLMClient`. No new selection logic is
  introduced here — :attr:`ResolvedAgentModel.provider_hint` is a read-only,
  best-effort description of what that existing mechanism will pick, for
  logging or a future UI, computed by calling the same two functions, never by
  re-implementing their decision.

Ledger wiring note: ``pwnproxy.ai.llm.usage.UsageLedger.record_ok`` does not
have an ``agent`` column/kwarg yet — it is being added by a parallel lot (D6:
"``UsageLedger`` gana una columna ``agent`` nullable"). :attr:`ResolvedAgentModel.agent_key`
is carried here so that, once that kwarg exists, a caller can do
``ledger.record_ok(response, agent=resolved.agent_key)`` without this module
changing.
"""

from __future__ import annotations

from dataclasses import dataclass

from pwnproxy.ai.llm.config import LLMSettings, load_llm_config
from pwnproxy.ai.llm.providers import resolve_chain

__all__ = ["ResolvedAgentModel", "resolve_agent_model"]


@dataclass(frozen=True)
class ResolvedAgentModel:
    """What :func:`resolve_agent_model` decided for one agent's next LLM call.

    Attributes:
        agent_key: The role's catalog key, carried through for the usage
            ledger (see the module docstring's wiring note).
        request_model: Value to set on ``LLMRequest.model``. ``None`` when the
            role has no pinned model: the request is left to whichever
            provider the existing fallback chain picks.
        provider_hint: Best-effort ``"<provider>/<model>"`` description of
            which provider and model the call will *actually* end up using
            when ``request_model`` is ``None`` — the head of
            :func:`~pwnproxy.ai.llm.providers.resolve_chain` plus that
            provider's own configured model. Purely informational; the real
            selection still happens inside
            :class:`~pwnproxy.ai.llm.client.UnifiedLLMClient` at call time
            (chain order, circuit breaker), not here. ``None`` when an
            explicit ``request_model`` made the hint moot, or when the chain
            resolved to nothing (no provider configured at all).
    """

    agent_key: str
    request_model: str | None
    provider_hint: str | None


def resolve_agent_model(
    agent_key: str,
    agent_model: str | None,
    settings: LLMSettings | None = None,
) -> ResolvedAgentModel:
    """Resolve the model an agent's next LLM call should use.

    Args:
        agent_key: The role's catalog key (``agents.key``).
        agent_model: The role's ``agents.model`` column value — ``None`` or an
            explicit model string.
        settings: ``[ai]`` config to resolve the default against when
            *agent_model* is ``None``. Defaults to
            :func:`pwnproxy.ai.llm.config.load_llm_config` (the real,
            environment-backed configuration) when omitted; tests pass an
            explicit :class:`~pwnproxy.ai.llm.config.LLMSettings` instead.

    Returns:
        The :class:`ResolvedAgentModel` for this call.
    """
    if agent_model:
        return ResolvedAgentModel(agent_key=agent_key, request_model=agent_model, provider_hint=None)

    effective_settings = settings if settings is not None else load_llm_config()
    chain = resolve_chain(effective_settings)
    provider_hint: str | None = None
    if chain:
        head = chain[0]
        head_model = getattr(effective_settings, head).model
        provider_hint = f"{head}/{head_model}"
    return ResolvedAgentModel(agent_key=agent_key, request_model=None, provider_hint=provider_hint)
