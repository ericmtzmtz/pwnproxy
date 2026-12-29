"""OpenAI adapter: chat completions with native JSON mode.

Also serves every OpenAI-compatible backend reached by ``base_url``
(OpenRouter, DeepSeek, ...). Those backends differ in one way that matters
for history replay: a request carrying ``tools`` must get the previous
turns' reasoning back verbatim — DeepSeek rejects it with HTTP 400 when a
turn's ``reasoning_content`` is missing (even a turn that asked for no
tool), and OpenRouter requires its ``reasoning_details`` blocks unmodified
and in order. ``provider_state`` (see ``_provider_state``) carries exactly
that, tagged with the identity that produced it so a fallback to another
provider, ``base_url`` or model never replays one model's reasoning into
another.
"""
import copy
import json
from typing import ClassVar

import httpx

from pwnproxy.ai.llm.config import resolve_model_and_effort
from pwnproxy.ai.llm.models import LLMMessage, LLMRequest, LLMResponse, LLMToolCall
from pwnproxy.ai.llm.providers.base import (
    Provider,
    function_tool_specs,
    provider_state_matches,
    valid_usd_amount,
)


def _is_openrouter(base_url: str) -> bool:
    return "openrouter.ai" in base_url.lower()


def _openrouter_cost(usage: dict) -> float | None:
    """Cost reported by OpenRouter in ``usage``, or ``None`` when unusable.

    ``usage.cost`` is the amount OpenRouter charged for the call. On a BYOK
    request (``usage.is_byok``) the upstream provider bills inference
    separately, and OpenRouter reports that charge in
    ``usage.cost_details.upstream_inference_cost`` — a field it only fills
    for BYOK requests (usage-accounting docs: "only available for BYOK
    requests; for all other requests it will be 0 or null") — so the real
    total is the sum of both. An upstream figure that is not a usable
    number adds nothing. A missing/unusable ``usage.cost`` (text, boolean,
    negative) reads as no data and the caller falls through to the
    configured prices.
    """
    cost = valid_usd_amount(usage.get("cost"))
    if cost is None:
        return None
    if usage.get("is_byok") is True:
        details = usage.get("cost_details")
        if isinstance(details, dict):
            upstream = valid_usd_amount(details.get("upstream_inference_cost"))
            if upstream is not None:
                cost += upstream
    return cost


def _render_message(
    m: LLMMessage, *, provider: str, base_url: str, model: str
) -> dict:
    """Render one ``LLMMessage`` in OpenAI-compatible wire shape.

    A ``"tool"`` message carries its ``tool_call_id`` alongside ``content``;
    every other role is just ``{role, content}``. ``name`` is never sent on a
    tool message: the modern ``tools``/``tool_calls`` API (unlike the
    deprecated ``function_call``/``function`` role) addresses a result purely
    by ``tool_call_id``, and the official schema has no ``name`` property
    there.

    An ``"assistant"`` message with ``tool_calls`` renders them back in the
    wire shape the model produced them — ``arguments`` as a JSON string
    (``json.dumps`` of the normalized dict, so a ``_parse_error`` call
    replays as valid JSON instead of breaking the payload) and ``content``
    as ``null`` when the turn said nothing. Its stored reasoning
    (``reasoning_details`` when present and non-empty, else
    ``reasoning_content``) is attached only when the state's identity
    matches this call (see ``provider_state_matches``).
    """
    rendered: dict = {"role": m.role, "content": m.content}
    if m.role == "tool":
        rendered["tool_call_id"] = m.tool_call_id or ""
    if m.role == "assistant":
        if m.tool_calls:
            rendered["content"] = m.content or None
            rendered["tool_calls"] = [
                {
                    "id": call.id,
                    "type": "function",
                    "function": {
                        "name": call.name,
                        "arguments": json.dumps(call.arguments),
                    },
                }
                for call in m.tool_calls
            ]
        state = m.provider_state
        if provider_state_matches(state, provider=provider, base_url=base_url, model=model):
            assert state is not None  # provider_state_matches implies a dict
            details = state.get("reasoning_details")
            if details:
                rendered["reasoning_details"] = copy.deepcopy(details)
            elif state.get("reasoning_content") is not None:
                rendered["reasoning_content"] = copy.deepcopy(state["reasoning_content"])
    return rendered


def _provider_state(
    message: dict, *, provider: str, base_url: str, model: str
) -> dict | None:
    """Build the opaque state to replay from one response ``message``.

    Keeps ``reasoning_details`` when it comes back non-empty (OpenRouter's
    structured blocks, which must return untouched and in order); otherwise
    ``reasoning_content`` when present (DeepSeek's thinking text, which
    must return on *every* previous assistant turn of a ``tools`` request).
    The identity recorded is the provider, this ``base_url`` and the model
    REQUESTED in the payload — not the ``data["model"]`` the backend
    reports back, which may carry a dated snapshot suffix. Returns ``None``
    when there is nothing to replay.
    """
    identity = {"provider": provider, "base_url": base_url, "model": model}
    details = message.get("reasoning_details")
    if details:
        return {**identity, "reasoning_details": copy.deepcopy(details)}
    reasoning_content = message.get("reasoning_content")
    if reasoning_content is not None:
        return {**identity, "reasoning_content": copy.deepcopy(reasoning_content)}
    return None


def _parse_tool_calls(raw_calls: list | None) -> list[LLMToolCall]:
    """Normalize OpenAI-compatible ``message.tool_calls`` into ``LLMToolCall``.

    ``function.arguments`` arrives as a JSON string on the wire. A call whose
    arguments fail to parse — or parse to something other than a JSON object
    — is kept, never dropped: the model did ask for it. Its ``arguments``
    becomes ``{"_parse_error": ..., "_raw_arguments": ...}`` instead, so a
    caller always receives a ``dict`` it can branch on rather than a parsing
    exception blowing up the whole request.
    """
    calls: list[LLMToolCall] = []
    for call in raw_calls or []:
        if not isinstance(call, dict):
            continue
        function = call.get("function") or {}
        raw_arguments = function.get("arguments")
        try:
            parsed = json.loads(raw_arguments) if isinstance(raw_arguments, str) else raw_arguments
            if not isinstance(parsed, dict):
                raise ValueError("arguments did not parse to a JSON object")
            arguments: dict = parsed
        except (TypeError, ValueError) as exc:
            arguments = {"_parse_error": str(exc), "_raw_arguments": raw_arguments}
        calls.append(
            LLMToolCall(id=call.get("id") or "", name=function.get("name", ""), arguments=arguments)
        )
    return calls


class OpenAIProvider(Provider):
    name: ClassVar[str] = "openai"
    default_model: ClassVar[str] = "gpt-4o-mini"

    @property
    def default_base_url(self) -> str:
        return "https://api.openai.com/v1"

    async def generate(self, request: LLMRequest, http: httpx.AsyncClient) -> LLMResponse:
        # ``request.model`` may carry a ``#effort`` suffix in code; the request
        # level wins over the provider-level ``reasoning_effort`` setting.
        request_model, request_effort = resolve_model_and_effort(request.model, None)
        effort = request_effort if request_effort is not None else self.reasoning_effort
        payload_model: str = request_model or self.model or self.default_model
        payload: dict = {
            # The wire model is ALWAYS the clean id — never ``base#effort``.
            "model": payload_model,
            "messages": [
                _render_message(m, provider=self.name, base_url=self.base_url, model=payload_model)
                for m in request.messages
            ],
            "temperature": request.temperature,
            "max_tokens": request.max_tokens,
        }
        if request.json_mode:
            payload["response_format"] = {"type": "json_object"}
        if request.tools:
            payload["tools"] = function_tool_specs(request.tools)
        if effort is not None:
            if _is_openrouter(self.base_url):
                # OpenRouter /api/v1/chat/completions contract.
                payload["reasoning"] = {"enabled": False} if effort == "none" else {"effort": effort}
            else:
                # OpenAI-direct / compatible endpoints contract.
                payload["reasoning_effort"] = effort
        data = await self._post(
            http,
            f"{self.base_url}/chat/completions",
            {"Authorization": f"Bearer {self.api_key}"} if self.api_key else {},
            payload,
            timeout_s=request.timeout_s,
        )
        choice = (data.get("choices") or [{}])[0]
        message = choice.get("message") or {}
        usage = data.get("usage") or {}
        input_tokens = int(usage.get("prompt_tokens") or 0)
        output_tokens = int(usage.get("completion_tokens") or 0)
        # Cost order: OpenRouter's own accounting when this endpoint is
        # OpenRouter; otherwise (or when it reported nothing usable) the
        # configured per-token prices, which only apply to the configured
        # model; otherwise unknown (None), never a guessed zero.
        cost_usd = _openrouter_cost(usage) if _is_openrouter(self.base_url) else None
        if cost_usd is None:
            cost_usd = self._configured_cost(
                input_tokens=input_tokens, output_tokens=output_tokens, model=payload_model
            )
        return LLMResponse(
            text=message.get("text") or message.get("content") or "",
            provider=self.name,
            model=data.get("model", payload["model"]),
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            latency_ms=getattr(self, "last_latency_ms", 0),
            # OpenAI already spells the tool-call stop "tool_calls" natively —
            # no normalization needed, unlike Anthropic/Ollama.
            finish_reason=str(choice.get("finish_reason") or ""),
            tool_calls=_parse_tool_calls(message.get("tool_calls")),
            cost_usd=cost_usd,
            provider_state=_provider_state(
                message, provider=self.name, base_url=self.base_url, model=payload_model
            ),
        )
