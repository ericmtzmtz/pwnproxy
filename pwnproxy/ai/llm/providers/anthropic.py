"""Anthropic adapter: messages API (system goes in its own field).

Thinking/reasoning continuity: when a response carries ``thinking`` or
``redacted_thinking`` blocks, they are kept in ``provider_state`` verbatim
(with their original position) and replayed on the matching assistant turn
of the next request — Anthropic's extended-thinking tool use requires the
signed thinking blocks back unchanged, ahead of the ``tool_use`` blocks
they produced. The stored blocks are only replayed when the identity
(provider, ``base_url``, requested model) matches the current call.
"""
import copy
import logging
from typing import ClassVar

import httpx

from pwnproxy.ai.llm.config import resolve_model_and_effort
from pwnproxy.ai.llm.models import LLMMessage, LLMRequest, LLMResponse, LLMToolCall
from pwnproxy.ai.llm.providers.base import Provider, provider_state_matches
from pwnproxy.ai.llm.providers.reasoning import anthropic_capabilities

logger = logging.getLogger(__name__)


def _thinking_entries(state: dict | None) -> list[tuple[object, dict]]:
    """Extract ``(original_index, block)`` pairs from a stored provider state."""
    if not state:
        return []
    raw = state.get("thinking_blocks")
    if not isinstance(raw, list):
        return []
    entries: list[tuple[object, dict]] = []
    for entry in raw:
        if isinstance(entry, dict) and isinstance(entry.get("block"), dict):
            entries.append((entry.get("index"), copy.deepcopy(entry["block"])))
    return entries


def _build_messages(
    messages: list[LLMMessage], *, provider: str, base_url: str, model: str
) -> list[dict]:
    """Render messages for Anthropic's Messages API.

    ``system`` messages are excluded (the caller folds them into the
    top-level ``system`` field instead, see ``generate()``). A ``"tool"``
    message becomes a ``tool_result`` content block on a ``user`` turn:
    Anthropic requires strictly alternating ``user``/``assistant`` turns, and
    a single assistant turn can ask for several tools at once, so their
    results must land as ONE user turn with one block per call — never as
    several consecutive user turns, which Anthropic would reject. Consecutive
    ``"tool"`` messages are therefore merged into the same rendered turn.

    An ``"assistant"`` message with ``tool_calls`` (or with replayable
    thinking blocks) renders as a block list: the text block when the turn
    said something, one ``tool_use`` block per call, and each stored
    ``thinking``/``redacted_thinking`` block re-inserted at the position it
    originally occupied — but only when the state's identity matches this
    call. A plain assistant turn keeps the plain-string rendering.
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
        if m.role == "assistant":
            thinking = (
                _thinking_entries(m.provider_state)
                if provider_state_matches(
                    m.provider_state, provider=provider, base_url=base_url, model=model
                )
                else []
            )
            if m.tool_calls or thinking:
                blocks: list[dict] = []
                if m.content:
                    blocks.append({"type": "text", "text": m.content})
                for call in m.tool_calls:
                    blocks.append({
                        "type": "tool_use",
                        "id": call.id,
                        "name": call.name,
                        "input": copy.deepcopy(call.arguments),
                    })
                for index, thinking_block in thinking:
                    if isinstance(index, int) and not isinstance(index, bool):
                        position = max(0, min(index, len(blocks)))
                    else:
                        position = len(blocks)
                    blocks.insert(position, thinking_block)
                rendered.append({"role": m.role, "content": blocks})
                continue
        rendered.append({"role": m.role, "content": m.content})
    return rendered


def _provider_state(
    content_blocks: list, *, provider: str, base_url: str, model: str
) -> dict | None:
    """Build the opaque state to replay from one response's content blocks.

    Keeps every ``thinking`` / ``redacted_thinking`` block untouched, tagged
    with its original index so ``_build_messages`` can restore its position
    (``signature`` / ``data`` included — editing either invalidates the
    block for Anthropic). Returns ``None`` when the response carried none.
    """
    entries = [
        {"index": i, "block": copy.deepcopy(block)}
        for i, block in enumerate(content_blocks)
        if isinstance(block, dict) and block.get("type") in ("thinking", "redacted_thinking")
    ]
    if not entries:
        return None
    return {
        "provider": provider,
        "base_url": base_url,
        "model": model,
        "thinking_blocks": entries,
    }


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

    def _apply_effort(self, payload: dict, effort: str, *, thinking: str | None) -> None:
        """Send ``output_config: {"effort": ...}`` for an EXPLICIT effort only.

        Anthropic's own levels are low/medium/high/xhigh (plus ``max``, not a
        project level). ``minimal`` is NOT a level there and is never
        translated: an explicit value outside the list is left out with a
        warning (point 3). ``none`` uses Anthropic's documented off switch
        (``thinking: {"type": "disabled"}``), not an effort level.

        ``thinking`` wins over a contradictory effort (point 4): ``off``
        with any effort, or ``on`` with ``none``, sends no effort at all.
        """
        if thinking == "off" and effort != "none":
            return
        if thinking == "on" and effort == "none":
            return
        capabilities = anthropic_capabilities()
        if effort not in capabilities.effort:
            logger.warning(
                "anthropic provider cannot express effort=%r (expected one of: %s); not sent",
                effort,
                ", ".join(capabilities.effort),
            )
            return
        if effort == "none":
            # ``none`` is Anthropic's documented off switch, not an effort level.
            payload["thinking"] = {"type": "disabled"}
            return
        payload["output_config"] = {"effort": effort}

    def _apply_thinking(self, payload: dict, thinking: str) -> None:
        """Send the documented thinking switch: only ``off`` is safe here.

        Through the capability table: this payload always carries
        ``temperature: 0.2`` and Anthropic's thinking configuration only
        accepts ``temperature: 1`` (with API version ``2023-06-01``, any other
        value returns a 400), so ``on`` is not offered and not sent — a
        warning names the gap. ``off`` sends ``thinking: {"type": "disabled"}``
        (accepted by models that expose the ``disabled`` thinking type; the
        others answer with their own 400 through the normal error path).
        """
        capabilities = anthropic_capabilities()
        if thinking not in capabilities.thinking:
            logger.warning(
                "anthropic provider cannot express thinking=%r (expected one of: %s); not sent",
                thinking,
                ", ".join(capabilities.thinking) or "none",
            )
            return
        payload["thinking"] = {"type": "disabled"}

    async def generate(self, request: LLMRequest, http: httpx.AsyncClient) -> LLMResponse:
        system_parts = [m.content for m in request.messages if m.role == "system"]
        # ``request.model`` may carry a ``#effort`` suffix in code. The wire
        # model is always the clean id; the suffix is dropped and, as in
        # master, Anthropic has no effort knob for that legacy path.
        request_model, _suffix_effort = resolve_model_and_effort(request.model, None)
        payload_model: str = request_model or self.model or self.default_model
        messages = _build_messages(
            request.messages, provider=self.name, base_url=self.base_url, model=payload_model
        )
        payload: dict = {
            "model": payload_model,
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
        if request.effort is not None:
            self._apply_effort(payload, request.effort, thinking=request.thinking)
        if request.thinking is not None:
            self._apply_thinking(payload, request.thinking)
        data = await self._post(
            http,
            f"{self.base_url}/v1/messages",
            {
                "x-api-key": self.api_key or "",
                "anthropic-version": "2023-06-01",
            },
            payload,
            timeout_s=request.timeout_s,
        )
        content_blocks = data.get("content") or []
        text = "".join(
            block.get("text", "")
            for block in content_blocks
            if isinstance(block, dict) and block.get("type") == "text"
        )
        usage = data.get("usage") or {}
        input_tokens = int(usage.get("input_tokens") or 0)
        output_tokens = int(usage.get("output_tokens") or 0)
        # Anthropic reports no per-call cost, so the configured prices are
        # the only source — and only for the configured model (see
        # ``Provider._configured_cost``); otherwise the cost is unknown.
        cost_usd = self._configured_cost(
            input_tokens=input_tokens, output_tokens=output_tokens, model=payload_model
        )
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
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            latency_ms=getattr(self, "last_latency_ms", 0),
            # Anthropic spells the cap "max_tokens" and the tool stop
            # "tool_use"; normalized above to the cross-provider vocabulary
            # ("length" / "tool_calls").
            finish_reason=finish_reason,
            tool_calls=_parse_tool_calls(content_blocks),
            cost_usd=cost_usd,
            provider_state=_provider_state(
                content_blocks, provider=self.name, base_url=self.base_url, model=payload_model
            ),
        )
