"""Provider contract: turn an LLMRequest into an LLMResponse via httpx."""
import asyncio
import math
import time
from abc import ABC, abstractmethod
from typing import ClassVar

import httpx

from pwnproxy.ai.llm.config import resolve_model_and_effort
from pwnproxy.ai.llm.errors import LLMRateLimited, LLMTimeout, LLMUnavailable
from pwnproxy.ai.llm.models import LLMRequest, LLMResponse, LLMToolSpec


def provider_state_matches(
    state: dict | None, *, provider: str, base_url: str, model: str
) -> bool:
    """True when *state* was produced by this exact provider identity.

    A provider's opaque state (reasoning blocks, thinking text) only makes
    sense to the backend and model that produced it: a fallback chain can
    swap provider, ``base_url`` or model between turns, and the previous
    model's reasoning must never be replayed into a different one. All
    three identity fields must match exactly; a state missing any of them
    (hand-built, or from an older writer) never matches.
    """
    return bool(state) and (
        state.get("provider") == provider
        and state.get("base_url") == base_url
        and state.get("model") == model
    )


def valid_usd_amount(value: object) -> float | None:
    """Return *value* as a float when it is a usable USD amount, else ``None``.

    Usable means a real JSON number (``int``/``float``, never ``bool`` —
    ``True`` is an ``int`` in Python but it is not one dollar), finite and
    non-negative. Provider-reported costs arrive untrusted from the wire:
    a string, a boolean or a negative number must read as "no data", never
    as a spendable figure.
    """
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    amount = float(value)
    return amount if math.isfinite(amount) and amount >= 0 else None


def function_tool_specs(tools: list[LLMToolSpec]) -> list[dict]:
    """Render tool specs in the function-calling wire shape OpenAI and Ollama share.

    Both backends expect the same ``{"type": "function", "function": {name,
    description, parameters}}`` envelope. Anthropic's is flat instead
    (``{name, description, input_schema}``) and renders its own in
    ``anthropic.py`` rather than reusing this helper.
    """
    return [
        {
            "type": "function",
            "function": {
                "name": t.name,
                "description": t.description,
                "parameters": t.parameters,
            },
        }
        for t in tools
    ]


class Provider(ABC):
    """HTTP adapter for one backend. Stateless: the shared AsyncClient is injected."""

    name: ClassVar[str] = ""
    default_model: ClassVar[str] = ""

    def __init__(
        self,
        model: str | None = None,
        api_key: str | None = None,
        base_url: str | None = None,
        timeout_s: float = 30.0,
        reasoning_effort: str | None = None,
        input_price_per_mtok: float | None = None,
        output_price_per_mtok: float | None = None,
    ):
        # A ``#effort`` suffix on the configured model is split off and kept as
        # ``self.reasoning_effort``; ``self.model`` is always the clean id.
        self.model, self.reasoning_effort = resolve_model_and_effort(model, reasoning_effort)
        if not self.model:
            self.model = self.default_model
        self.api_key = api_key
        self.base_url = (base_url or self.default_base_url).rstrip("/")
        self.timeout_s = timeout_s
        #: Configured USD prices per million tokens for ``self.model`` only;
        #: both set or both ``None`` (``ProviderSettings`` enforces that).
        self.input_price_per_mtok = input_price_per_mtok
        self.output_price_per_mtok = output_price_per_mtok

    def _configured_cost(
        self, *, input_tokens: int, output_tokens: int, model: str
    ) -> float | None:
        """Price a call from the configured per-million-token prices, or ``None``.

        The configured prices describe THIS provider's configured model, so
        they only apply when the model requested for this call (the clean,
        effort-suffix-free payload model) is exactly that model. A request
        that overrides the model gets no price from somebody else's tariff:
        ``None`` ("unknown"), never a guess.
        """
        in_price = self.input_price_per_mtok
        out_price = self.output_price_per_mtok
        if in_price is None or out_price is None:
            return None
        if model != self.model:
            return None
        return (input_tokens * in_price + output_tokens * out_price) / 1_000_000

    @property
    def default_base_url(self) -> str:
        raise NotImplementedError

    @abstractmethod
    async def generate(self, request: LLMRequest, http: httpx.AsyncClient) -> LLMResponse:
        ...

    async def _post(
        self,
        http: httpx.AsyncClient,
        url: str,
        headers: dict,
        payload: dict,
        timeout_s: float | None = None,
    ) -> dict:
        """POST *payload* as JSON; *timeout_s* overrides ``self.timeout_s`` when set.

        The deadline is enforced twice. Passing it to httpx alone is not a
        wall-clock bound: httpx resets its read timeout on every received
        byte, and some backends (documented for DeepSeek) drip empty
        keep-alive lines for minutes during long inferences, so the read
        deadline would never fire while bytes keep arriving.
        ``asyncio.timeout`` caps the whole call regardless of keep-alives;
        its expiry surfaces as ``TimeoutError`` and maps to the same
        ``LLMTimeout`` as an httpx timeout.
        """
        effective_timeout = timeout_s if timeout_s is not None else self.timeout_s
        start = time.monotonic()
        try:
            async with asyncio.timeout(effective_timeout):
                resp = await http.post(
                    url,
                    headers=headers,
                    json=payload,
                    timeout=effective_timeout,
                )
                resp.raise_for_status()
                data = resp.json()
        except (TimeoutError, httpx.TimeoutException) as e:
            raise LLMTimeout(self.name) from e
        except httpx.HTTPStatusError as e:
            status = e.response.status_code
            if status == 429 or status >= 500:
                # Transient — retryable at the client level with backoff.
                retry_after = 0.0
                raw = e.response.headers.get("retry-after")
                if raw:
                    try:
                        retry_after = float(raw)
                    except (TypeError, ValueError):
                        retry_after = 0.0
                raise LLMRateLimited(self.name, f"HTTP {status} from {self.name}", retry_after) from e
            raise LLMUnavailable(self.name, f"HTTP {status} from {self.name}") from e
        except httpx.HTTPError as e:
            raise LLMUnavailable(self.name, f"{type(e).__name__}: {e}") from e
        except ValueError as e:
            raise LLMUnavailable(self.name, "response was not valid JSON") from e
        self.last_latency_ms = int((time.monotonic() - start) * 1000)
        return data
