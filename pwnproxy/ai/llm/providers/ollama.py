"""Ollama adapter: POST /api/chat on a local daemon. No API key required."""
from typing import ClassVar

import httpx

from pwnproxy.ai.llm.config import resolve_model_and_effort
from pwnproxy.ai.llm.errors import LLMUnavailable
from pwnproxy.ai.llm.models import LLMMessage, LLMRequest, LLMResponse, LLMToolCall
from pwnproxy.ai.llm.providers.base import Provider, function_tool_specs


def _render_message(m: LLMMessage) -> dict:
    """Render one ``LLMMessage`` in Ollama's wire shape.

    Ollama's tool-result message has no call-id field at all — its own
    ``message.tool_calls`` never carries one either (see
    ``_parse_tool_calls``). A result is addressed by ``tool_name`` instead,
    so a ``"tool"`` message carries ``tool_name`` from ``LLMMessage.name``,
    never ``tool_call_id``.
    """
    rendered: dict = {"role": m.role, "content": m.content}
    if m.role == "tool" and m.name:
        rendered["tool_name"] = m.name
    return rendered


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
    ):
        super().__init__(
            model=model,
            api_key=None,
            base_url=base_url,
            timeout_s=timeout_s,
            reasoning_effort=reasoning_effort,
        )

    async def generate(self, request: LLMRequest, http: httpx.AsyncClient) -> LLMResponse:
        # Ollama has no effort knob: strip any ``#effort`` suffix so the wire
        # model is always the clean id.
        request_model, _ = resolve_model_and_effort(request.model, None)
        payload: dict = {
            "model": request_model or self.model,
            "messages": [_render_message(m) for m in request.messages],
            "stream": False,
            "options": {"temperature": request.temperature},
        }
        if request.json_mode:
            payload["format"] = "json"
        if request.tools:
            payload["tools"] = function_tool_specs(request.tools)
        data = await self._post(http, f"{self.base_url}/api/chat", {}, payload)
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
        )
