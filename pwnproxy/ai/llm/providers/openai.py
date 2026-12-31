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
import math
from typing import ClassVar

import httpx

from pwnproxy.ai.llm.config import resolve_model_and_effort
from pwnproxy.ai.llm.models import LLMMessage, LLMRequest, LLMResponse, LLMToolCall
from pwnproxy.ai.llm.pricing import ModelPrice, PriceSource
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


def _usable_token_count(raw: object) -> int | None:
    """Return *raw* as a non-negative whole token count, or ``None``.

    A token count arriving from the wire must be a real JSON number
    (``int``/``float``, never ``bool``), finite and non-negative; anything
    else — missing, negative, boolean, text, malformed container — is not a
    usable count.
    """
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        return None
    if isinstance(raw, float) and not math.isfinite(raw):
        return None
    count = int(raw)
    return count if count >= 0 else None


def _cached_prompt_tokens(usage: dict, prompt_tokens: int) -> int:
    """Prompt tokens the backend served from its cache, or ``0``.

    OpenAI-format backends report the cache hit under
    ``usage.prompt_tokens_details.cached_tokens`` (and the total in
    ``prompt_tokens`` includes them). DeepSeek spells the same figure
    ``prompt_cache_hit_tokens`` at the top level, read only when the OpenAI
    field carries nothing usable. Any value that is not a real, non-negative
    JSON number (missing, negative, boolean, text, malformed container)
    reads as ``0``, and the result is capped at the prompt total: cached
    tokens are a subset of the prompt, never more.
    """
    details = usage.get("prompt_tokens_details")
    cached = _usable_token_count(
        details.get("cached_tokens") if isinstance(details, dict) else None
    )
    if cached is None:
        cached = _usable_token_count(usage.get("prompt_cache_hit_tokens"))
    if cached is None:
        return 0
    return min(cached, max(prompt_tokens, 0))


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

    def __init__(
        self,
        model: str | None = None,
        api_key: str | None = None,
        base_url: str | None = None,
        timeout_s: float = 30.0,
        reasoning_effort: str | None = None,
        input_price_per_mtok: float | None = None,
        output_price_per_mtok: float | None = None,
        cached_input_price_per_mtok: float | None = None,
        price_source: PriceSource | None = None,
    ) -> None:
        # ``price_source`` reads the prices the backend publishes for the
        # requested model (``GET {base_url}/models``) and is the FIRST price
        # source of a call; the configured ``*_price_per_mtok`` keys stay as
        # the fallback. ``None`` (direct construction in unit tests) disables
        # the lookup entirely, so a test whose MockTransport only answers
        # chat completions is never sent an extra GET.
        super().__init__(
            model=model,
            api_key=api_key,
            base_url=base_url,
            timeout_s=timeout_s,
            reasoning_effort=reasoning_effort,
            input_price_per_mtok=input_price_per_mtok,
            output_price_per_mtok=output_price_per_mtok,
            cached_input_price_per_mtok=cached_input_price_per_mtok,
        )
        self.price_source = price_source

    @property
    def default_base_url(self) -> str:
        return "https://api.openai.com/v1"

    def _api_price(
        self, price: ModelPrice, *, input_tokens: int, output_tokens: int, cached_input_tokens: int
    ) -> float:
        """Price a call from one published price, never mixing sources.

        Input and output always come from *price*. Cached tokens use the
        published cached rate; when the provider publishes none they pay the
        full published input price (never understated). With no published
        cached rate the whole prompt is billed at the input price, which is
        exactly what ``Provider._configured_cost`` computes when this price
        is passed to it.
        """
        cached_rate = (
            price.cached_input if price.cached_input is not None else price.input
        )
        cached = min(max(cached_input_tokens, 0), max(input_tokens, 0))
        fresh = input_tokens - cached
        return (
            fresh * price.input + cached * cached_rate + output_tokens * price.output
        ) / 1_000_000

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
        cached_input_tokens = _cached_prompt_tokens(usage, input_tokens)
        # Cost order, never mixing sources within one call:
        # 1. the cost the provider reports in the response (OpenRouter's
        #    ``usage.cost``, BYOK upstream charge included) always wins;
        # 2. otherwise the price the backend publishes for the EXACT model
        #    requested (``GET {base_url}/models``), so a model other than the
        #    configured one is still priced and config.toml need not follow
        #    rate changes;
        # 3. otherwise the configured per-token prices, which only apply to
        #    the configured model;
        # 4. otherwise unknown (``None``), never a guessed zero.
        # Cached prompt tokens are part of ``input_tokens``; the pricing
        # splits them out (published cached rate, else full input rate).
        cost_usd = _openrouter_cost(usage) if _is_openrouter(self.base_url) else None
        if cost_usd is None and self.price_source is not None:
            api_price = await self.price_source.price_for(
                self.base_url, payload_model, api_key=self.api_key, http=http
            )
            if api_price is not None:
                cost_usd = self._api_price(
                    api_price,
                    input_tokens=input_tokens,
                    output_tokens=output_tokens,
                    cached_input_tokens=cached_input_tokens,
                )
        if cost_usd is None:
            cost_usd = self._configured_cost(
                input_tokens=input_tokens,
                output_tokens=output_tokens,
                model=payload_model,
                cached_input_tokens=cached_input_tokens,
            )
        return LLMResponse(
            text=message.get("text") or message.get("content") or "",
            provider=self.name,
            model=data.get("model", payload["model"]),
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            cached_input_tokens=cached_input_tokens,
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
