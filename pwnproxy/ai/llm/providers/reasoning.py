"""Per-service reasoning capabilities and wire mapping (one source of truth).

An OpenAI-compatible service is identified by **host** (the exact domain or a
subdomain of it), never by a substring of the whole URL: ``openrouter.ai``,
``deepseek.com``, ``wafer.ai``, ``openai.com``. That detection is used for the
explicit ``LLMRequest.effort`` / ``LLMRequest.thinking`` fields and for the
``model_ids`` default. The legacy path (no explicit fields) keeps the
historical ``openai.py`` substring checks untouched so existing consumers
(Cartographer, triage, reports) keep sending byte-identical payloads.

Every provider/service publishes ONE :class:`ServiceCapabilities`: the effort
levels its API accepts verbatim, in contract order (``none`` only when there
is a documented way to turn reasoning off), and the thinking values it
accepts. Both the request builder (sending) and the model catalog read the
same object, so the catalog can never advertise a value the provider would
drop, and the provider never translates a level the API does not accept.

Official sources (checked 31-dic-2026):

- OpenRouter ``reasoning`` object: https://openrouter.ai/docs/guides/best-practices/reasoning-tokens
  (``effort`` is one of ``max|xhigh|high|medium|low|minimal|none``; ``enabled``
  is the on/off switch).
- OpenAI ``reasoning_effort``: https://platform.openai.com/docs/guides/reasoning
  (``none|minimal|low|medium|high|xhigh``).
- DeepSeek thinking mode: https://api-docs.deepseek.com/guides/thinking_mode/
  (``reasoning_effort`` accepts ``low|high|max``; the six project levels are
  mapped by DeepSeek itself and anything else is a 400; ``thinking:
  {"type": "enabled"|"disabled"}`` is the toggle; ``temperature`` is ignored
  in thinking mode but does not error).
- Wafer chat completions, "Reasoning": https://docs.wafer.ai/serverless/chat-completions
  (``reasoning_effort`` accepts ``none|low|medium|high|xhigh|max``;
  ``thinking: {"type": "enabled"|"disabled"}`` is an equivalent field;
  ``minimal``/``xlow`` only for models that list them; unknown value = 400).
- Wafer models list: https://docs.wafer.ai/serverless/models
  (``wafer.capabilities.reasoning`` and ``wafer.capabilities.reasoning_effort``
  ``{efforts, default}``).
- Anthropic effort: https://platform.claude.com/docs/en/build-with-claude/effort
  (``output_config.effort`` accepts ``low|medium|high|xhigh|max``; ``minimal``
  and ``none`` do not exist). Anthropic thinking configuration:
  https://platform.claude.com/docs/en/build-with-claude/thinking/reference/configuration
  (with ``anthropic-version: 2023-06-01`` and thinking, ``temperature`` must
  be 1; any other value returns a 400 error; ``max_tokens`` covers thinking
  and text together; models differ in which thinking ``types`` they accept).
- Ollama chat ``think``: https://docs.ollama.com/api/chat
  (boolean, or a model-defined level on models that accept one).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal
from urllib.parse import urlsplit

from pwnproxy.ai.llm.config import REASONING_EFFORTS

#: Logical service behind an OpenAI-compatible ``base_url``. ``generic`` is any
#: host that is not one of the documented services.
OpenAIService = Literal["openrouter", "deepseek", "wafer", "openai", "generic"]

#: Host suffixes (exact domain or a subdomain: ``pass.wafer.ai`` is wafer).
_SERVICE_HOSTS: tuple[tuple[str, str], ...] = (
    ("openrouter.ai", "openrouter"),
    ("deepseek.com", "deepseek"),
    ("wafer.ai", "wafer"),
    ("openai.com", "openai"),
)

#: The six project levels, in contract order.
PROJECT_EFFORTS: tuple[str, ...] = REASONING_EFFORTS

#: OpenRouter's ``reasoning.effort`` accepts the project's six levels verbatim
#: (``none`` is reasoning off).
OPENROUTER_EFFORT_VALUES: tuple[str, ...] = REASONING_EFFORTS
#: DeepSeek's thinking mode accepts ``reasoning_effort`` low/high/max, and
#: ``none`` through its documented off-switch ``thinking: {"type": "disabled"}``
#: (https://api-docs.deepseek.com/guides/thinking_mode/, "Thinking Mode Toggle
#: and Effort Control"). ``max`` is not a project level; the levels it maps
#: (minimal->low, medium->high, xhigh->high) are NOT native, so they are not
#: offered: only what DeepSeek takes verbatim, plus ``none`` for the switch.
DEEPSEEK_EFFORT_VALUES: tuple[str, ...] = ("none", "low", "high")
#: Wafer accepts ``none|low|medium|high|xhigh|max`` natively; it drops ``max``
#: (not a project level) and ``minimal`` (only for models that list it).
WAFER_EFFORT_VALUES: tuple[str, ...] = ("none", "low", "medium", "high", "xhigh")
#: OpenAI's own documented Chat Completions levels: all six project levels fit.
OPENAI_EFFORT_VALUES: tuple[str, ...] = REASONING_EFFORTS
#: Anthropic ``output_config.effort``: low/medium/high/xhigh/max. ``minimal``
#: is not a level there (Anthropic sends ``low`` for it) so it is never offered
#: or translated. ``none`` is offered because Anthropic has a documented off
#: switch (``thinking: {"type": "disabled"}``, accepted on many models; on
#: some newer models it returns a 400, which comes back through the normal
#: error path).
ANTHROPIC_EFFORT_VALUES: tuple[str, ...] = ("none", "low", "medium", "high", "xhigh")
#: Ollama has no effort level: ``think`` is a boolean (plus model-defined
#: names). ``none`` is the documented off switch (``think: false``), and it is
#: expressed as a thinking value, not as an effort.
OLLAMA_EFFORT_VALUES: tuple[str, ...] = ()
#: Anthropic: the request payload always carries ``temperature: 0.2`` and
#: thinking only accepts ``temperature: 1`` (400 otherwise), so ``on`` cannot
#: be sent without changing that. Only ``off`` is offered/published.
ANTHROPIC_THINKING_VALUES: tuple[str, ...] = ("off",)


@dataclass(frozen=True)
class ServiceCapabilities:
    """What one provider/service can express natively (effort and thinking)."""

    effort: tuple[str, ...]
    thinking: tuple[str, ...]


def openai_service(base_url: str | None) -> OpenAIService:
    """Which OpenAI-compatible service *base_url* points at, by host only."""
    host = _host(base_url)
    for suffix, service in _SERVICE_HOSTS:
        if host == suffix or host.endswith(f".{suffix}"):
            return service  # type: ignore[return-value]
    return "generic"


def _host(base_url: str | None) -> str:
    raw = (base_url or "").strip()
    if not raw:
        return ""
    try:
        parts = urlsplit(raw if "://" in raw else f"http://{raw}")
    except ValueError:
        return ""
    return (parts.hostname or "").lower().rstrip(".")


def openai_capabilities(service: OpenAIService) -> ServiceCapabilities:
    """The single capability table for one OpenAI-compatible service.

    This is the ONLY place that says what a service can send. The request
    builder and the model catalog both read it, so ``values`` in the catalog
    can never advertise something the provider would drop.

    A ``generic`` OpenAI-compatible host has no documented on/off switch for
    thinking (``[]``) and only ``reasoning_effort`` (the six levels).
    """
    if service == "openrouter":
        return ServiceCapabilities(effort=OPENROUTER_EFFORT_VALUES, thinking=("off", "on"))
    if service == "deepseek":
        return ServiceCapabilities(effort=DEEPSEEK_EFFORT_VALUES, thinking=("off", "on"))
    if service == "wafer":
        return ServiceCapabilities(effort=WAFER_EFFORT_VALUES, thinking=("off", "on"))
    if service == "openai":
        return ServiceCapabilities(effort=OPENAI_EFFORT_VALUES, thinking=())
    return ServiceCapabilities(effort=OPENAI_EFFORT_VALUES, thinking=())


def anthropic_capabilities() -> ServiceCapabilities:
    """Anthropic: ``output_config.effort`` levels and only the ``off`` switch."""
    return ServiceCapabilities(effort=ANTHROPIC_EFFORT_VALUES, thinking=ANTHROPIC_THINKING_VALUES)


def ollama_capabilities() -> ServiceCapabilities:
    """Ollama: no effort level; ``think`` boolean expressed as off/on."""
    return ServiceCapabilities(effort=OLLAMA_EFFORT_VALUES, thinking=("off", "on"))


def provider_capabilities(provider: str, service: OpenAIService) -> ServiceCapabilities:
    """Capabilities for one of the three providers, given the OpenAI service."""
    if provider == "anthropic":
        return anthropic_capabilities()
    if provider == "ollama":
        return ollama_capabilities()
    return openai_capabilities(service)


def effort_values_for(provider: str, base_url: str | None) -> list[str]:
    """Capability values to publish for ``effort`` of *provider* at *base_url*."""
    service: OpenAIService = openai_service(base_url) if provider == "openai" else "generic"
    return list(provider_capabilities(provider, service).effort)


def thinking_values_for(provider: str, base_url: str | None) -> list[str]:
    """Capability values to publish for ``thinking`` of *provider* at *base_url*."""
    service: OpenAIService = openai_service(base_url) if provider == "openai" else "generic"
    return list(provider_capabilities(provider, service).thinking)


__all__ = [
    "ANTHROPIC_EFFORT_VALUES",
    "ANTHROPIC_THINKING_VALUES",
    "DEEPSEEK_EFFORT_VALUES",
    "OLLAMA_EFFORT_VALUES",
    "OPENAI_EFFORT_VALUES",
    "OPENROUTER_EFFORT_VALUES",
    "PROJECT_EFFORTS",
    "WAFER_EFFORT_VALUES",
    "OpenAIService",
    "ServiceCapabilities",
    "anthropic_capabilities",
    "effort_values_for",
    "ollama_capabilities",
    "openai_capabilities",
    "openai_service",
    "provider_capabilities",
    "thinking_values_for",
]
