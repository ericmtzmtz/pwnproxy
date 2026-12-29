"""OpenAI adapter: chat completions with native JSON mode."""
import json
from typing import ClassVar

import httpx

from pwnproxy.ai.llm.config import resolve_model_and_effort
from pwnproxy.ai.llm.models import LLMMessage, LLMRequest, LLMResponse, LLMToolCall
from pwnproxy.ai.llm.providers.base import Provider, function_tool_specs


def _is_openrouter(base_url: str) -> bool:
    return "openrouter.ai" in base_url.lower()


def _render_message(m: LLMMessage) -> dict:
    """Render one ``LLMMessage`` in OpenAI-compatible wire shape.

    A ``"tool"`` message carries its ``tool_call_id`` alongside ``content``;
    every other role is just ``{role, content}``. ``name`` is never sent on a
    tool message: the modern ``tools``/``tool_calls`` API (unlike the
    deprecated ``function_call``/``function`` role) addresses a result purely
    by ``tool_call_id``, and the official schema has no ``name`` property
    there.
    """
    rendered: dict = {"role": m.role, "content": m.content}
    if m.role == "tool":
        rendered["tool_call_id"] = m.tool_call_id or ""
    return rendered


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
        payload: dict = {
            # The wire model is ALWAYS the clean id — never ``base#effort``.
            "model": request_model or self.model,
            "messages": [_render_message(m) for m in request.messages],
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
        )
        choice = (data.get("choices") or [{}])[0]
        message = choice.get("message") or {}
        usage = data.get("usage") or {}
        return LLMResponse(
            text=message.get("text") or message.get("content") or "",
            provider=self.name,
            model=data.get("model", payload["model"]),
            input_tokens=int(usage.get("prompt_tokens") or 0),
            output_tokens=int(usage.get("completion_tokens") or 0),
            latency_ms=getattr(self, "last_latency_ms", 0),
            # OpenAI already spells the tool-call stop "tool_calls" natively —
            # no normalization needed, unlike Anthropic/Ollama.
            finish_reason=str(choice.get("finish_reason") or ""),
            tool_calls=_parse_tool_calls(message.get("tool_calls")),
        )
