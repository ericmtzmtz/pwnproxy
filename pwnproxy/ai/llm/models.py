"""Pydantic models shared across the LLM layer."""
from typing import Literal

from pydantic import BaseModel


class LLMMessage(BaseModel):
    role: Literal["system", "user", "assistant"]
    content: str


class LLMRequest(BaseModel):
    messages: list[LLMMessage]
    model: str | None = None
    temperature: float = 0.2
    max_tokens: int = 2048
    json_mode: bool = False


class LLMResponse(BaseModel):
    text: str
    provider: str
    model: str
    input_tokens: int = 0
    output_tokens: int = 0
    latency_ms: int = 0
    #: Wire-level stop signal, normalized to ``"length"`` when the answer died
    #: at the output-token cap (Anthropic's ``max_tokens`` maps to it). Empty
    #: when the provider reports nothing.
    finish_reason: str = ""


def response_hit_cap(resp: LLMResponse, max_tokens: int) -> bool:
    """True when *resp* stopped because of the output-token cap.

    The reported ``finish_reason`` is authoritative; the token-count heuristic
    fires ONLY when the provider reported no finish reason, so a natural stop
    exactly at the cap is never misread as a truncation.
    """
    if resp.finish_reason == "length":
        return True
    return (
        not resp.finish_reason
        and resp.output_tokens > 0
        and resp.output_tokens >= max_tokens
    )
