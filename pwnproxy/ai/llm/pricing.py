"""Provider-published model prices, read from ``GET {base_url}/models``.

Providers change their rates without notice, so asking the user to keep
``config.toml`` in sync is a losing game. This module reads the price the
provider itself publishes for the exact model requested and hands it to the
OpenAI-compatible provider as the FIRST price source; the configured
``*_price_per_mtok`` keys stay as the fallback.

Supported catalogue formats:

* **Wafer** — ``item.wafer.pricing`` with ``currency == "usd"``.
  ``input_microcents_per_million`` / ``output_microcents_per_million`` /
  ``cache_read_microcents_per_million`` are exact (1 cent = 1,000,000
  microcents); the ``*_cents_per_million`` siblings are rounded and used
  only when the exact field is absent.
* **OpenRouter** — ``item.pricing.prompt``, ``.completion`` and
  ``.input_cache_read`` as strings in USD per TOKEN. ``overrides`` (the
  time-of-day prices) are ignored: OpenRouter reports the real cost of each
  call anyway, which still wins.

Everything is defensive: a malformed value drops only that field (a bad
cached price leaves input and output usable), any other currency means "no
price", and a failed fetch is cached for a short while so an unreachable or
priceless endpoint never slows a generation down. Callers get ``None`` when
no price is known, never a guess.

The cache key is ``(base_url, api_key or "")`` in process memory only, so two
accounts on the same gateway do not share prices. The provider already holds
the raw key; it just never appears in a log line, an exception text or a
``repr``.
"""
from __future__ import annotations

import asyncio
import json
import logging
import math
import time
from collections.abc import Callable
from dataclasses import dataclass

import httpx

logger = logging.getLogger(__name__)

#: 1 cent = 1,000,000 microcents (the Wafer catalogue's exact unit).
MICROCENTS_PER_CENT = 1_000_000
#: OpenRouter publishes USD per token; prices here are USD per million.
PER_MTOKEN = 1_000_000

#: How long a fetched catalogue is trusted.
CACHE_TTL_S = 3600.0
#: How long a failed fetch is remembered, so a hopeless endpoint is not hit
#: again for every generation.
FAILURE_TTL_S = 300.0
#: Hard limit for the whole catalogue request (it must never delay a call).
FETCH_TIMEOUT_S = 5.0
#: Largest catalogue body accepted, in bytes.
MAX_RESPONSE_BYTES = 4 * 1024 * 1024


@dataclass(frozen=True)
class ModelPrice:
    """One model's prices in USD per million tokens.

    ``cached_input`` is ``None`` when the provider publishes no cached rate:
    cached tokens are then billed at the full input price, so the cost is
    never understated.
    """

    input: float
    cached_input: float | None
    output: float


def _number(value: object) -> float | None:
    """Return *value* as a finite, non-negative float, or ``None``.

    A real JSON number only: booleans are not prices, and text, ``None`` and
    non-finite floats are malformed.
    """
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    number = float(value)
    if not math.isfinite(number) or number < 0:
        return None
    return number


def _per_token_str(value: object) -> float | None:
    """OpenRouter's per-token price -> USD per million tokens, or ``None``."""
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        return None
    try:
        per_token = float(value)
    except (TypeError, ValueError):
        return None
    number = _number(per_token)
    return number * PER_MTOKEN if number is not None else None


def _cents_to_mtok(pricing: dict, exact_key: str, rounded_key: str) -> float | None:
    """Read an exact ``*_microcents_per_million`` price, else the rounded cents.

    Wafer publishes ``<x>_microcents_per_million`` where 1 cent = 1,000,000
    microcents, so 6,600,000 microcents = 6.6 cents = 0.066 USD per million
    tokens. The rounded ``<x>_cents_per_million`` sibling is used only when
    the exact field is absent. Either way the answer is USD/Mtok.
    """
    exact = _number(pricing.get(exact_key))
    if exact is not None:
        return exact / (MICROCENTS_PER_CENT * 100)
    cents = _number(pricing.get(rounded_key))
    if cents is None:
        return None
    return cents / 100


def _wafer_price(item: dict) -> ModelPrice | None:
    wafer = item.get("wafer")
    if not isinstance(wafer, dict):
        return None
    pricing = wafer.get("pricing")
    if not isinstance(pricing, dict):
        return None
    currency = pricing.get("currency")
    if not isinstance(currency, str) or currency.lower() != "usd":
        return None
    input_price = _cents_to_mtok(
        pricing, "input_microcents_per_million", "input_cents_per_million"
    )
    output_price = _cents_to_mtok(
        pricing, "output_microcents_per_million", "output_cents_per_million"
    )
    if input_price is None or output_price is None:
        return None
    cached_price = _cents_to_mtok(
        pricing,
        "cache_read_microcents_per_million",
        "cache_read_cents_per_million",
    )
    return ModelPrice(input=input_price, cached_input=cached_price, output=output_price)


def _openrouter_price(item: dict) -> ModelPrice | None:
    pricing = item.get("pricing")
    if not isinstance(pricing, dict):
        return None
    input_price = _per_token_str(pricing.get("prompt"))
    output_price = _per_token_str(pricing.get("completion"))
    if input_price is None or output_price is None:
        return None
    return ModelPrice(
        input=input_price,
        cached_input=_per_token_str(pricing.get("input_cache_read")),
        output=output_price,
    )


def _item_price(item: object) -> ModelPrice | None:
    if not isinstance(item, dict):
        return None
    return _wafer_price(item) or _openrouter_price(item)


def price_from_catalog(data: object, model: str) -> ModelPrice | None:
    """Return the published price of *model* in a catalogue body, or ``None``.

    Matches the exact model id (no prefix or alias guessing): pricing an
    alias at the wrong model's rate would be a guess, and a guess is never
    returned. Wafer's format is tried first, then OpenRouter's; a malformed
    item simply yields ``None``.
    """
    if not isinstance(data, dict):
        return None
    items = data.get("data")
    if not isinstance(items, list):
        return None
    for item in items:
        if isinstance(item, dict) and item.get("id") == model:
            price = _item_price(item)
            if price is not None:
                return price
    return None


class PriceSource:
    """Per-process cache of provider-published prices.

    One instance lives for the whole process so every construction path
    shares the same cache. Building a provider never fetches: the first call
    that needs a price asks here, and concurrent calls against one
    ``base_url`` share a single in-flight catalogue request.

    A failed fetch keeps the last good catalogue (stale prices) and only
    remembers the failure for :data:`FAILURE_TTL_S`; a base URL that returned
    an unusable or empty catalogue is not asked again before the TTL.
    """

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        #: ``(base_url, api_key or "")`` -> ``(catalog_prices, fetched_at)``.
        self._good: dict[tuple[str, str], tuple[dict[str, ModelPrice], float]] = {}
        #: ``(base_url, api_key or "")`` -> time the failure was remembered.
        self._failed_at: dict[tuple[str, str], float] = {}
        #: ``(base_url, api_key or "")`` -> lock serializing its fetch.
        self._locks: dict[tuple[str, str], asyncio.Lock] = {}

    def __repr__(self) -> str:
        """Never show the cache keys: they hold the API key."""
        return f"PriceSource(catalogues={len(self._good)})"

    def _fresh(self, key: tuple[str, str], now: float) -> dict[str, ModelPrice] | None:
        entry = self._good.get(key)
        if entry is not None and now - entry[1] < CACHE_TTL_S:
            return entry[0]
        return None

    def _recently_failed(self, key: tuple[str, str], now: float) -> bool:
        failed_at = self._failed_at.get(key)
        return failed_at is not None and now - failed_at < FAILURE_TTL_S

    async def price_for(
        self,
        base_url: str,
        model: str,
        *,
        api_key: str | None,
        http: httpx.AsyncClient,
    ) -> ModelPrice | None:
        """Price of *model* as published by ``base_url``, or ``None``.

        Never raises: any failure (network, timeout, bad JSON, unexpected
        shape) reads as "no price" and is logged as one warning without the
        key, the body or the full URL.
        """
        base = base_url.rstrip("/")
        key = (base, api_key or "")
        if self._fresh(key, self._clock()) is None and not self._recently_failed(
            key, self._clock()
        ):
            await self._refresh(key, base, api_key=api_key, http=http)
        entry = self._good.get(key)
        return entry[0].get(model) if entry is not None else None

    async def _refresh(
        self,
        key: tuple[str, str],
        base_url: str,
        *,
        api_key: str | None,
        http: httpx.AsyncClient,
    ) -> None:
        """Fetch the catalogue for *key* once, even for concurrent callers.

        The per-key lock serializes them; whoever arrives second re-checks
        the cache under the lock and finds the first one's fresh answer, so
        one request serves the whole burst.
        """
        lock = self._locks.setdefault(key, asyncio.Lock())
        async with lock:
            now = self._clock()
            if self._fresh(key, now) is not None or self._recently_failed(key, now):
                return
            await self._fetch_once(key, base_url, api_key, http)

    async def _fetch_once(
        self,
        key: tuple[str, str],
        base_url: str,
        api_key: str | None,
        http: httpx.AsyncClient,
    ) -> None:
        try:
            data = await _read_catalog(http, base_url, api_key)
            prices = _catalog_prices(data)
        except Exception as exc:  # never let a price lookup break a call
            self._failed_at[key] = self._clock()
            logger.warning(
                "price catalogue fetch for %s failed (%s); using the configured prices",
                _safe_host(base_url),
                type(exc).__name__,
            )
            return
        if prices is None:
            self._failed_at[key] = self._clock()
            logger.warning(
                "price catalogue from %s is unusable; using the configured prices",
                _safe_host(base_url),
            )
            return
        self._good[key] = (prices, self._clock())
        self._failed_at.pop(key, None)


def _safe_host(url: str) -> str:
    """Host and path of *url* for log lines — never query, never key."""
    try:
        parsed = httpx.URL(url)
    except Exception:
        return "<invalid>"
    return f"{parsed.host}{parsed.path}"


def _catalog_prices(data: object) -> dict[str, ModelPrice] | None:
    """All priced models of one catalogue body, or ``None`` if malformed."""
    if not isinstance(data, dict):
        return None
    items = data.get("data")
    if not isinstance(items, list):
        return None
    prices: dict[str, ModelPrice] = {}
    for item in items:
        if not isinstance(item, dict):
            continue
        model_id = item.get("id")
        if not isinstance(model_id, str) or not model_id:
            continue
        price = _item_price(item)
        if price is not None:
            prices[model_id] = price
    return prices


async def _read_catalog(
    http: httpx.AsyncClient, base_url: str, api_key: str | None
) -> object:
    """GET ``{base_url}/models`` with a hard timeout and a size cap.

    Returns the parsed JSON (whatever shape it has; the caller validates).
    Redirects are not followed (a redirect to another origin would leak the
    key), and reading stops once the body exceeds :data:`MAX_RESPONSE_BYTES`.
    """
    url = f"{base_url}/models"
    headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
    async with asyncio.timeout(FETCH_TIMEOUT_S):
        async with http.stream(
            "GET", url, headers=headers, timeout=FETCH_TIMEOUT_S, follow_redirects=False
        ) as resp:
            if resp.status_code != 200:
                raise httpx.HTTPStatusError(
                    f"status {resp.status_code}", request=resp.request, response=resp
                )
            chunks: list[bytes] = []
            size = 0
            async for chunk in resp.aiter_bytes():
                size += len(chunk)
                if size > MAX_RESPONSE_BYTES:
                    raise ValueError("price catalogue response too large")
                chunks.append(chunk)
    return json.loads(b"".join(chunks).decode("utf-8"))


#: Process-wide source: building a provider never fetches; the first call
#: that needs a price asks this one.
_default_source = PriceSource()


def default_price_source() -> PriceSource:
    """The process-wide price cache shared by every provider construction."""
    return _default_source
