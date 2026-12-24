"""OpenAI adapter: chat completions with native JSON mode."""
from typing import ClassVar

import httpx

from pwnproxy.ai.llm.config import resolve_model_and_effort
from pwnproxy.ai.llm.models import LLMRequest, LLMResponse
from pwnproxy.ai.llm.providers.base import Provider


def _is_openrouter(base_url: str) -> bool:
    return "openrouter.ai" in base_url.lower()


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
            "messages": [{"role": m.role, "content": m.content} for m in request.messages],
            "temperature": request.temperature,
            "max_tokens": request.max_tokens,
        }
        if request.json_mode:
            payload["response_format"] = {"type": "json_object"}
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
            finish_reason=str(choice.get("finish_reason") or ""),
        )
