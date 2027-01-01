"""Pydantic models shared across the LLM layer."""
import copy
from typing import Literal

from pydantic import BaseModel, Field, model_validator

from pwnproxy.ai.llm.errors import LLMConfigError


class LLMToolSpec(BaseModel):
    """One tool offered to the model, described as a JSON-Schema function.

    This is the provider-agnostic data shape; each provider renders it into
    its own wire format: OpenAI-compatible backends and Ollama use
    ``{"type": "function", "function": {name, description, parameters}}``,
    Anthropic uses the flat ``{name, description, input_schema}``.
    """

    name: str
    description: str
    #: JSON Schema object describing the tool's arguments (embedded as
    #: OpenAI/Ollama's ``function.parameters`` or Anthropic's
    #: ``input_schema`` by the provider that sends it).
    parameters: dict


class LLMToolCall(BaseModel):
    """One tool invocation the model asked for, already normalized.

    ``arguments`` is always a ``dict``: the wire-level parsing (a JSON string
    on OpenAI-compatible backends, an already-parsed object on Ollama and
    Anthropic) happens inside the provider that produced this call — nothing
    downstream ever sees a raw JSON string. A provider that cannot parse the
    raw arguments keeps the call instead of dropping it: ``arguments`` then
    carries ``{"_parse_error": ..., "_raw_arguments": ...}`` so nothing the
    model asked for is silently lost (see each provider's ``_parse_tool_calls``
    for the exact shape).
    """

    id: str
    name: str
    arguments: dict


class LLMMessage(BaseModel):
    role: Literal["system", "user", "assistant", "tool"]
    content: str
    #: Set on a ``"tool"`` message: the ``LLMToolCall.id`` this is the result
    #: of. Providers use it to address the result at the matching call
    #: (OpenAI-compatible: ``tool_call_id``; Anthropic: ``tool_use_id``).
    tool_call_id: str | None = None
    #: Set on a ``"tool"`` message: the tool's name. Ollama's wire format has
    #: no call id (see providers/ollama.py) and keys a tool result by name
    #: (``tool_name``) instead.
    name: str | None = None
    #: Set on an ``"assistant"`` message: the calls the model asked for on that
    #: turn, exactly as they arrived in ``LLMResponse.tool_calls``. The
    #: ``"tool"`` messages that answer them follow it in the history.
    tool_calls: list[LLMToolCall] = Field(default_factory=list)
    #: Set on an ``"assistant"`` message: opaque payload copied from
    #: ``LLMResponse.provider_state``. Only the provider that created it reads
    #: it; everyone else carries it untouched.
    provider_state: dict | None = None


class LLMRequest(BaseModel):
    messages: list[LLMMessage]
    model: str | None = None
    #: Pin the call to one provider, e.g. ``"anthropic"``. When set,
    #: ``UnifiedLLMClient.generate`` calls ONLY that provider and never falls
    #: through the chain: a failure there ends the call with that provider's
    #: error (see ``design.md`` D2). ``None`` keeps the usual fallback chain.
    provider: str | None = None
    #: Ask the provider to think or not: ``"on"`` / ``"off"``; ``None`` sends
    #: nothing and lets the provider's own default apply. Each provider maps
    #: it to its own wire field (see ``pwnproxy/ai/llm/providers/*.py``).
    #: Only an EXPLICIT ``thinking`` uses the new wire mapping; the legacy
    #: ``#effort`` suffix / ``reasoning_effort`` settings keep their old
    #: behavior byte-identical for existing consumers.
    thinking: Literal["on", "off"] | None = None
    #: Explicit reasoning effort for this call (``none``..``xhigh``). When set
    #: it wins over the model ``#effort`` suffix and the provider settings,
    #: AND is what turns on the per-service wire mapping (point A). ``None``
    #: leaves the legacy suffix/settings path untouched.
    effort: Literal["none", "minimal", "low", "medium", "high", "xhigh"] | None = None
    #: The caller already resolved ``effort``/``thinking`` for this request
    #: (the role/agent-default/``[ai]`` route with its capability filtering).
    #: When ``True`` and ``effort`` is ``None``, the provider must NOT fall
    #: back to its configured ``reasoning_effort`` or a ``#effort`` suffix:
    #: an ignored value was dropped on purpose and must not be sent. ``False``
    #: (default) keeps the legacy suffix/settings path byte-identical.
    effort_resolved: bool = False
    #: ``[pwnagent] pinned_model_fallback`` (design D2): when ``True`` and
    #: ``provider`` is pinned, a failing pinned provider lets the call continue
    #: down the chain -- each later provider uses ITS OWN configured model
    #: (``model`` is cleared for those attempts) and the ledger records
    #: ``fallback_from``. ``False`` (default) never falls back: the pinned
    #: provider's failure ends the call.
    pinned_fallback: bool = False
    temperature: float = 0.2
    max_tokens: int = 2048
    json_mode: bool = False
    #: Tools offered to the model for this call. Mutually exclusive with
    #: ``json_mode`` (see ``_reject_json_mode_with_tools`` below): tool
    #: calling and native JSON mode are distinct, non-combinable provider
    #: features. ``UnifiedLLMClient.generate_structured`` (json_mode-only)
    #: strips ``tools`` before sending, even if a caller set both.
    tools: list[LLMToolSpec] | None = None
    #: Time limit for this call, in seconds. ``None`` keeps the provider's own.
    timeout_s: float | None = None
    #: Hunt run this call belongs to (pwnagent metrics per role, design D17).
    #: For the usage ledger ONLY: no provider serializes it onto the wire.
    run_id: str | None = None

    @model_validator(mode="after")
    def _reject_json_mode_with_tools(self) -> "LLMRequest":
        """Refuse a request that sets both ``json_mode`` and a non-empty ``tools``.

        Raises:
            LLMConfigError: when both are set. Not a ``ValueError``, so
                pydantic propagates it unwrapped (see
                ``docs/sesiones/ai.md`` — same behavior already relied on by
                ``ProviderSettings`` in ``config.py``). An empty ``tools``
                list is equivalent to "no tools" and never rejected.
        """
        if self.json_mode and self.tools:
            raise LLMConfigError(
                "LLMRequest.json_mode and LLMRequest.tools are mutually "
                "exclusive: a request can set one, never both"
            )
        return self


class LLMResponse(BaseModel):
    text: str
    provider: str
    model: str
    #: Total prompt tokens the backend billed (cached and fresh together).
    input_tokens: int = 0
    output_tokens: int = 0
    #: Part of ``input_tokens`` the backend served from its prompt cache.
    #: ``input_tokens`` keeps its meaning (the whole prompt), so token
    #: counters do not change; this only splits the input for pricing.
    #: Zero when the provider reports no cached tokens.
    cached_input_tokens: int = 0
    latency_ms: int = 0
    #: Wire-level stop signal, normalized to ``"length"`` when the answer died
    #: at the output-token cap (Anthropic's ``max_tokens`` maps to it) and to
    #: ``"tool_calls"`` when the model stopped to invoke a tool (Anthropic's
    #: ``tool_use`` maps to it; OpenAI already spells it this way natively;
    #: Ollama has no such signal, so its provider sets this whenever
    #: ``tool_calls`` is non-empty). Empty when the provider reports nothing.
    finish_reason: str = ""
    #: Tool calls the model asked for this turn. Defaults to an empty list,
    #: never ``None``, so every consumer can iterate or check truthiness
    #: without a null guard first (``for call in resp.tool_calls`` and
    #: ``if resp.tool_calls`` both just work). This was a judgment call: the
    #: ``model``/``tools`` fields on ``LLMRequest`` use ``| None`` instead,
    #: but those are "was anything configured at all" questions answered
    #: once per request, while ``tool_calls`` is read in a loop on every
    #: response — see docs/sesiones/ai.md for the full rationale.
    tool_calls: list[LLMToolCall] = Field(default_factory=list)
    #: Cost of this call in USD. ``None`` means "unknown", never "free": a
    #: spending limit must not read a missing price as ``0``.
    cost_usd: float | None = None
    #: What the provider needs back on the next turn (e.g. reasoning blocks).
    #: Opaque: see ``LLMMessage.provider_state``.
    provider_state: dict | None = None

    def as_message(self) -> LLMMessage:
        """Return the ``assistant`` turn to append to the history.

        It goes before the ``"tool"`` messages that answer ``tool_calls``. The
        calls and the provider state are deep copies, so editing the history
        never alters this response (nor the other way around).
        """
        return LLMMessage(
            role="assistant",
            content=self.text,
            tool_calls=[call.model_copy(deep=True) for call in self.tool_calls],
            provider_state=copy.deepcopy(self.provider_state),
        )


def response_hit_cap(resp: LLMResponse, max_tokens: int) -> bool:
    """True when *resp* stopped because of the output-token cap.

    The reported ``finish_reason`` is authoritative; the token-count heuristic
    fires ONLY when the provider reported no finish reason, so a natural stop
    exactly at the cap is never misread as a truncation. A response that
    stopped to invoke a tool (``finish_reason == "tool_calls"``) is never
    considered capped: that branch only matches ``"length"``, and a non-empty
    ``finish_reason`` short-circuits the token-count heuristic too.
    """
    if resp.finish_reason == "length":
        return True
    return (
        not resp.finish_reason
        and resp.output_tokens > 0
        and resp.output_tokens >= max_tokens
    )
