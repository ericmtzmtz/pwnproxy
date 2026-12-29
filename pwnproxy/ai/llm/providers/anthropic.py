"""Anthropic adapter: messages API (system goes in its own field)."""
from typing import ClassVar

import httpx

from pwnproxy.ai.llm.config import resolve_model_and_effort
from pwnproxy.ai.llm.models import LLMMessage, LLMRequest, LLMResponse, LLMToolCall
from pwnproxy.ai.llm.providers.base import Provider


def _build_messages(messages: list[LLMMessage]) -> list[dict]:
    """Render messages for Anthropic's Messages API.

    ``system`` messages are excluded (the caller folds them into the
    top-level ``system`` field instead, see ``generate()``). A ``"tool"``
    message becomes a ``tool_result`` content block on a ``user`` turn:
    Anthropic requires strictly alternating ``user``/``assistant`` turns, and
    a single assistant turn can ask for several tools at once, so their
    results must land as ONE user turn with one block per call — never as
    several consecutive user turns, which Anthropic would reject. Consecutive
    ``"tool"`` messages are therefore merged into the same rendered turn.
    """
    rendered: list[dict] = []
    for m in messages:
        if m.role == "system":
            continue
        if m.role == "tool":
            block = {
                "type": "tool_result",
                "tool_use_id": m.tool_call_id or "",
                "content": m.content,
            }
            last = rendered[-1] if rendered else None
            if last is not None and last.get("role") == "user" and isinstance(last.get("content"), list):
                last["content"].append(block)
            else:
                rendered.append({"role": "user", "content": [block]})
            continue
        rendered.append({"role": m.role, "content": m.content})
    return rendered


def _parse_tool_calls(content_blocks: list | None) -> list[LLMToolCall]:
    """Normalize Anthropic's ``tool_use`` content blocks into ``LLMToolCall``.

    ``input`` arrives already parsed as a JSON object (Anthropic's response
    is structured JSON throughout, unlike OpenAI's string-encoded
    ``function.arguments``), so there is no parse-failure branch to decide
    here — only a defensive fallback to ``{}`` if a future response shape
    ever sends something else.
    """
    calls: list[LLMToolCall] = []
    for block in content_blocks or []:
        if not isinstance(block, dict) or block.get("type") != "tool_use":
            continue
        raw_input = block.get("input")
        calls.append(
            LLMToolCall(
                id=block.get("id", ""),
                name=block.get("name", ""),
                arguments=raw_input if isinstance(raw_input, dict) else {},
            )
        )
    return calls


class AnthropicProvider(Provider):
    name: ClassVar[str] = "anthropic"
    default_model: ClassVar[str] = "claude-3-5-haiku-latest"

    @property
    def default_base_url(self) -> str:
        return "https://api.anthropic.com"

    async def generate(self, request: LLMRequest, http: httpx.AsyncClient) -> LLMResponse:
        system_parts = [m.content for m in request.messages if m.role == "system"]
        messages = _build_messages(request.messages)
        # Anthropic's thinking API is out of scope here: strip any ``#effort``
        # suffix so the wire model is always the clean id.
        request_model, _ = resolve_model_and_effort(request.model, None)
        payload: dict = {
            "model": request_model or self.model,
            "messages": messages,
            "temperature": request.temperature,
            "max_tokens": request.max_tokens,
        }
        if system_parts:
            payload["system"] = "\n\n".join(system_parts)
        if request.tools:
            # Anthropic's tool spec is flat (no "function" envelope, and the
            # schema key is "input_schema" rather than "parameters") — unlike
            # OpenAI/Ollama, so it is not rendered via the shared
            # ``function_tool_specs`` helper.
            payload["tools"] = [
                {"name": t.name, "description": t.description, "input_schema": t.parameters}
                for t in request.tools
            ]
        data = await self._post(
            http,
            f"{self.base_url}/v1/messages",
            {
                "x-api-key": self.api_key or "",
                "anthropic-version": "2023-06-01",
            },
            payload,
        )
        content_blocks = data.get("content") or []
        text = "".join(
            block.get("text", "")
            for block in content_blocks
            if isinstance(block, dict) and block.get("type") == "text"
        )
        usage = data.get("usage") or {}
        stop_reason = str(data.get("stop_reason") or "")
        if stop_reason == "max_tokens":
            finish_reason = "length"
        elif stop_reason == "tool_use":
            finish_reason = "tool_calls"
        else:
            finish_reason = stop_reason
        return LLMResponse(
            text=text,
            provider=self.name,
            model=data.get("model", payload["model"]),
            input_tokens=int(usage.get("input_tokens") or 0),
            output_tokens=int(usage.get("output_tokens") or 0),
            latency_ms=getattr(self, "last_latency_ms", 0),
            # Anthropic spells the cap "max_tokens" and the tool stop
            # "tool_use"; normalized above to the cross-provider vocabulary
            # ("length" / "tool_calls").
            finish_reason=finish_reason,
            tool_calls=_parse_tool_calls(content_blocks),
        )
