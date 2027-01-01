"""Provider contract: turn an LLMRequest into an LLMResponse via httpx."""
import asyncio
import json
import math
import re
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


#: Cap for the provider error excerpt embedded in ``LLMUnavailable`` /
#: ``LLMRateLimited`` messages: enough to diagnose a 400 (unsupported
#: ``response_format``, unknown model, …) without dumping the whole body.
_PROVIDER_ERROR_EXCERPT_MAX_CHARS = 300

#: ``key=value`` secrets inside a provider error body. Runs FIRST (before the
#: bare-token patterns below) and keeps the key name; the value charset stops
#: at quotes/brackets so surrounding punctuation survives the redaction.
_PROVIDER_ERROR_ASSIGNMENT_RE = re.compile(
    r"\b(api[_-]?key|access[_-]?token|refresh[_-]?token|authorization|password|secret)"
    r"\b\s*[:=]\s*[^\s\"',;\]\)}]+",
    re.IGNORECASE,
)

#: Bare secret-shaped tokens that must never survive into a raised message,
#: even when a provider echoes request data back inside its error body.
_PROVIDER_ERROR_SECRET_RES: tuple[re.Pattern[str], ...] = (
    re.compile(r"Bearer\s+\S+", re.IGNORECASE),
    re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{8,}\b"),
)


def _sanitize_provider_error(text: str) -> str:
    """One-line, secret-free, length-capped excerpt of a provider error body.

    Control characters and whitespace runs collapse to single spaces, the
    secret-shaped fragments in :data:`_PROVIDER_ERROR_SECRET_RES` are
    redacted, and the result is truncated to
    :data:`_PROVIDER_ERROR_EXCERPT_MAX_CHARS` characters.
    """
    cleaned = re.sub(r"[\x00-\x1f\x7f]", " ", text)
    cleaned = _PROVIDER_ERROR_ASSIGNMENT_RE.sub(r"\1=[REDACTED]", cleaned)
    for pattern in _PROVIDER_ERROR_SECRET_RES:
        cleaned = pattern.sub("[REDACTED]", cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned[:_PROVIDER_ERROR_EXCERPT_MAX_CHARS]


def _provider_error_excerpt(response: httpx.Response) -> str:
    """Sanitized excerpt of an HTTP error response body, or ``""``.

    Providers report the actionable reason in different envelopes
    (OpenAI-style ``{"error": {"message": ...}}``, a top-level
    ``message``/``detail`` field, Anthropic's nested ``error.message``);
    the known message fields win over the raw body so the excerpt stays
    the provider's own explanation instead of JSON plumbing. Anything
    unparsable falls back to the raw text, always through
    :func:`_sanitize_provider_error`.
    """
    try:
        raw = response.text
    except (httpx.HTTPError, UnicodeDecodeError, RuntimeError):
        # Unreadable body (not read yet, bad encoding): the status alone
        # must still raise cleanly.
        return ""
    if not raw or not raw.strip():
        return ""
    candidate = raw
    try:
        parsed = json.loads(raw)
    except (TypeError, ValueError):
        parsed = None
    if isinstance(parsed, dict):
        nested = parsed.get("error")
        fields: list[object] = []
        if isinstance(nested, dict):
            fields.append(nested.get("message"))
        elif isinstance(nested, str):
            fields.append(nested)
        fields.extend([parsed.get("message"), parsed.get("detail")])
        for value in fields:
            if isinstance(value, str) and value.strip():
                candidate = value
                break
    return _sanitize_provider_error(candidate)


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
        cached_input_price_per_mtok: float | None = None,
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
        #: input and output both set or both ``None`` (``ProviderSettings``
        #: enforces that). ``cached_input_price_per_mtok`` is optional: ``None``
        #: prices cached prompt tokens at the full input price.
        self.input_price_per_mtok = input_price_per_mtok
        self.output_price_per_mtok = output_price_per_mtok
        self.cached_input_price_per_mtok = cached_input_price_per_mtok
        #: Model-id shape of an OpenAI-compatible service (``prefixed``/``bare``,
        #: see ``design.md`` D1). ``build_providers`` sets it on the openai
        #: provider only; the others leave it ``None``.
        self.model_ids: str | None = None

    def _configured_cost(
        self,
        *,
        input_tokens: int,
        output_tokens: int,
        model: str,
        cached_input_tokens: int = 0,
    ) -> float | None:
        """Price a call from the configured per-million-token prices, or ``None``.

        The configured prices describe THIS provider's configured model, so
        they only apply when the model requested for this call (the clean,
        effort-suffix-free payload model) is exactly that model. A request
        that overrides the model gets no price from somebody else's tariff:
        ``None`` ("unknown"), never a guess.

        ``input_tokens`` is the whole prompt (cached tokens included);
        ``cached_input_tokens`` is the part served from the prompt cache and
        is billed at ``cached_input_price_per_mtok`` when configured. Without
        a cached price those tokens keep the full input price, so the cost is
        never understated. A cached count outside ``0..input_tokens`` is
        clamped into that range: this is a billing figure and must not go
        negative or bill more cached tokens than the prompt had.
        """
        in_price = self.input_price_per_mtok
        out_price = self.output_price_per_mtok
        if in_price is None or out_price is None:
            return None
        if model != self.model:
            return None
        cached = min(max(cached_input_tokens, 0), max(input_tokens, 0))
        cached_price = (
            self.cached_input_price_per_mtok
            if self.cached_input_price_per_mtok is not None
            else in_price
        )
        fresh_tokens = input_tokens - cached
        return (
            fresh_tokens * in_price + cached * cached_price + output_tokens * out_price
        ) / 1_000_000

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
            # The provider's own error text is what makes a 4xx diagnosable
            # (unsupported response_format, unknown model, …) and lets the
            # semantic pass detect json_mode rejections; keeping only the
            # status buried exactly that. Carry a sanitized excerpt.
            excerpt = _provider_error_excerpt(e.response)
            detail = f"HTTP {status} from {self.name}"
            if excerpt:
                detail = f"{detail}: {excerpt}"
            if status == 429 or status >= 500:
                # Transient — retryable at the client level with backoff.
                retry_after = 0.0
                raw = e.response.headers.get("retry-after")
                if raw:
                    try:
                        retry_after = float(raw)
                    except (TypeError, ValueError):
                        retry_after = 0.0
                raise LLMRateLimited(self.name, detail, retry_after) from e
            raise LLMUnavailable(self.name, detail) from e
        except httpx.HTTPError as e:
            raise LLMUnavailable(self.name, f"{type(e).__name__}: {e}") from e
        except ValueError as e:
            raise LLMUnavailable(self.name, "response was not valid JSON") from e
        self.last_latency_ms = int((time.monotonic() - start) * 1000)
        return data
