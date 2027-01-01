"""Ollama adapter: POST /api/chat on a local daemon. No API key required.

Thinking continuity: thinking-capable models return the reasoning trace in
a separate ``message.thinking`` field, and Ollama's own tool-calling guide
(https://docs.ollama.com/capabilities/tool-calling) appends the whole
assistant message — ``thinking`` included — before the tool results, in
follow-up requests as well. So a non-empty ``thinking`` is kept in
``provider_state`` and replayed on the matching assistant turn, but only
when the stored identity (provider, ``base_url``, requested model) matches
the current call: one model's trace is not another model's context.
"""
import copy
import logging
from typing import ClassVar

import httpx

from pwnproxy.ai.llm.config import resolve_model_and_effort
from pwnproxy.ai.llm.errors import LLMUnavailable
from pwnproxy.ai.llm.models import LLMMessage, LLMRequest, LLMResponse, LLMToolCall
from pwnproxy.ai.llm.providers.base import Provider, function_tool_specs, provider_state_matches

logger = logging.getLogger(__name__)


def _render_message(
    m: LLMMessage, *, provider: str, base_url: str, model: str
) -> dict:
    """Render one ``LLMMessage`` in Ollama's wire shape.

    Ollama's tool-result message has no call-id field at all — its own
    ``message.tool_calls`` never carries one either (see
    ``_parse_tool_calls``). A result is addressed by ``tool_name`` instead,
    so a ``"tool"`` message carries ``tool_name`` from ``LLMMessage.name``,
    never ``tool_call_id``.

    An ``"assistant"`` message with ``tool_calls`` renders them as
    ``{"function": {"name", "arguments"}}`` with the arguments as an
    already-parsed object (Ollama never takes a JSON string here — the
    mirror image of the OpenAI wire). A stored ``thinking`` is attached
    only when its identity matches this call.
    """
    rendered: dict = {"role": m.role, "content": m.content}
    if m.role == "tool" and m.name:
        rendered["tool_name"] = m.name
    if m.role == "assistant":
        if m.tool_calls:
            rendered["tool_calls"] = [
                {
                    "function": {
                        "name": call.name,
                        "arguments": copy.deepcopy(call.arguments),
                    }
                }
                for call in m.tool_calls
            ]
        state = m.provider_state
        if provider_state_matches(state, provider=provider, base_url=base_url, model=model):
            assert state is not None  # provider_state_matches implies a dict
            if state.get("thinking"):
                rendered["thinking"] = copy.deepcopy(state["thinking"])
    return rendered


def _provider_state(
    message: dict, *, provider: str, base_url: str, model: str
) -> dict | None:
    """Build the opaque state to replay from one response ``message``.

    Keeps a non-empty ``thinking`` trace (see the module docstring for why
    it goes back into the history), tagged with the provider, ``base_url``
    and the model requested in the payload. Returns ``None`` when the
    response carried no thinking.
    """
    thinking = message.get("thinking")
    if not thinking:
        return None
    return {
        "provider": provider,
        "base_url": base_url,
        "model": model,
        "thinking": copy.deepcopy(thinking),
    }


def _parse_tool_calls(raw_calls: list | None) -> list[LLMToolCall]:
    """Normalize Ollama's ``message.tool_calls`` into ``LLMToolCall``.

    Unlike OpenAI, ``function.arguments`` already arrives as a parsed JSON
    object (never a string to decode) — but Ollama assigns no call id at all;
    each entry is just ``{"function": {name, arguments}}``. An id is
    synthesized from the call's position in the response (``call_0``,
    ``call_1``, ...) purely so every ``LLMToolCall`` has a non-empty ``id``;
    it carries no meaning from the provider, and a caller that needs to
    address a specific result back to Ollama MUST use ``name``/``tool_name``
    (see ``_render_message``), never this synthesized id.
    """
    calls: list[LLMToolCall] = []
    for i, call in enumerate(raw_calls or []):
        if not isinstance(call, dict):
            continue
        function = call.get("function") or {}
        raw_arguments = function.get("arguments")
        arguments = raw_arguments if isinstance(raw_arguments, dict) else {}
        calls.append(LLMToolCall(id=f"call_{i}", name=function.get("name", ""), arguments=arguments))
    return calls


class OllamaProvider(Provider):
    name: ClassVar[str] = "ollama"
    default_model: ClassVar[str] = "llama3.2"

    @property
    def default_base_url(self) -> str:
        return "http://127.0.0.1:11434"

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
    ):
        # Every ``Provider.__init__`` parameter must be accepted here too:
        # ``build_providers`` passes them all by keyword (see ai.md trap).
        super().__init__(
            model=model,
            api_key=None,
            base_url=base_url,
            timeout_s=timeout_s,
            reasoning_effort=reasoning_effort,
            input_price_per_mtok=input_price_per_mtok,
            output_price_per_mtok=output_price_per_mtok,
            cached_input_price_per_mtok=cached_input_price_per_mtok,
        )

    def _apply_thinking(self, payload: dict, thinking: str | None) -> None:
        """Ollama's ``think`` flag (https://docs.ollama.com/api/chat).

        ``on`` -> ``true``, ``off`` -> ``false``; ``None`` sends nothing (the
        model's own default). A model that does not support thinking answers
        with a provider error, not a silent ignore.
        """
        if thinking is None:
            return
        payload["think"] = thinking == "on"

    def _apply_effort(self, payload: dict, effort: str, *, thinking: str | None) -> None:
        """Ollama's ``think`` can only express ``none`` (as ``think: false``).

        Ollama's ``think`` accepts a boolean, plus model-defined *string*
        names that differ per model (``/api/show``); the project's six levels
        are not documented values there. So only ``none`` is sent, and any
        other explicit level is left out with a warning — never translated.
        ``thinking`` wins over a contradictory effort (point 4): ``on`` with
        ``none`` sends nothing extra; ``off`` with any effort sends only the
        ``off`` switch.
        """
        if thinking == "on" and effort == "none":
            return
        if thinking == "off":
            return
        if effort == "none":
            payload["think"] = False
            return
        logger.warning(
            "ollama provider cannot express effort=%r (only 'none' maps to think=false); not sent",
            effort,
        )

    async def generate(self, request: LLMRequest, http: httpx.AsyncClient) -> LLMResponse:
        # ``request.model`` may carry a ``#effort`` suffix in code. The wire
        # model is always the clean id; the suffix is dropped and, as in
        # master, Ollama has no effort knob for that legacy path.
        request_model, _suffix_effort = resolve_model_and_effort(request.model, None)
        payload_model: str = request_model or self.model or self.default_model
        payload: dict = {
            "model": payload_model,
            "messages": [
                _render_message(m, provider=self.name, base_url=self.base_url, model=payload_model)
                for m in request.messages
            ],
            "stream": False,
            "options": {"temperature": request.temperature},
        }
        if request.json_mode:
            payload["format"] = "json"
        if request.tools:
            payload["tools"] = function_tool_specs(request.tools)
        if request.thinking is not None:
            self._apply_thinking(payload, request.thinking)
        if request.effort is not None:
            self._apply_effort(payload, request.effort, thinking=request.thinking)
        data = await self._post(
            http, f"{self.base_url}/api/chat", {}, payload, timeout_s=request.timeout_s,
        )
        message = data.get("message") or {}
        content = message.get("content")
        if content is None:
            raise LLMUnavailable(self.name, "ollama response missing message.content")
        tool_calls = _parse_tool_calls(message.get("tool_calls"))
        # Ollama reports no distinct "tool_calls" done_reason — it says
        # "stop" even on a response whose message carries tool_calls — so
        # normalize it here to the same signal the other providers give
        # natively (OpenAI) or after normalization (Anthropic's "tool_use").
        finish_reason = "tool_calls" if tool_calls else str(data.get("done_reason") or "")
        return LLMResponse(
            text=content,
            provider=self.name,
            model=data.get("model", payload["model"]),
            input_tokens=int(data.get("prompt_eval_count") or 0),
            output_tokens=int(data.get("eval_count") or 0),
            latency_ms=getattr(self, "last_latency_ms", 0),
            finish_reason=finish_reason,
            tool_calls=tool_calls,
            # A local daemon bills nothing: cost is known and exactly zero,
            # ahead of any configured prices (which a self-hosted model
            # would never be charged anyway).
            cost_usd=0.0,
            provider_state=_provider_state(
                message, provider=self.name, base_url=self.base_url, model=payload_model
            ),
        )
