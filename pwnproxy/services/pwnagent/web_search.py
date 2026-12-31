"""``web_search``: SearXNG or Brave adapter (design D13).

One query out to a search provider and back with up to 10 results of title,
URL and snippet. Born ``deny`` and, without a configured provider, not offered
at all (the registry leaves it out).

The refusal rule is absolute: a query that names ANY host the scope knows —
an in-scope host, the bare apex of a ``*.x`` include, or a host the operator
explicitly excluded with ``out_of_scope`` (all of them are names a search
provider must not receive: today's leak of an excluded host is a future
finding given away) — or that carries a detected secret is refused ALWAYS,
whatever the permission mode says and even with an explicit approval. ``ask``
does not rescue it. The check runs here, inside the handler, so no path
(fresh call, resumed call, allow, ask-then-approve) can skip it; a refused
query never reaches the provider's address.

The Brave API key comes from an environment variable named in ``config.toml``
(``api_key_env``) and NEVER leaves the process: it is not logged, not in an
error, not in the tool result. Only the header is built here.

Configuration (:mod:`pwnproxy.services.pwnagent.config`) exposes
:class:`~pwnproxy.services.pwnagent.external_config.WebSearchConfig`; this
module contains the pure query/refusal logic and the two HTTP adapters over
an injectable ``httpx.AsyncClient`` factory.
"""

from __future__ import annotations

import logging
import os
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Any, Protocol

import httpx

from pwnproxy.services.hunt.sanitize import sanitize_text
from pwnproxy.services.pwnagent.host_mentions import mention_verdict
from pwnproxy.services.session.manager import ScopeConfig

logger = logging.getLogger(__name__)

#: Default result cap; the spec says "up to 10".
MAX_RESULTS = 10

#: Per-request timeout for a search call: a hung provider must not hold a turn.
SEARCH_TIMEOUT_S = 15.0

#: Byte cap on the provider's response body read for parsing. Read STREAMING:
#: a provider that sends a 200 MB body is cut here, not buffered whole and
#: then sliced.
MAX_RESPONSE_BYTES = 256 * 1024

#: Bytes read per chunk while streaming the body.
_READ_CHUNK_BYTES = 16 * 1024


class SearchError(RuntimeError):
    """A search failure that never carries the query, the key or a URL with it."""


@dataclass(frozen=True)
class SearchResult:
    """One result row of either provider."""

    title: str
    url: str
    snippet: str


@dataclass(frozen=True)
class ProviderConfig:
    """Which provider and where it lives (already resolved from config.toml).

    Attributes:
        provider: ``"searxng"`` or ``"brave"``.
        base_url: SearXNG instance base URL (ignored for Brave).
        api_key_env: Environment variable name holding the Brave key. ``""``
            when the provider does not need one.
    """

    provider: str
    base_url: str = ""
    api_key_env: str = ""


class SearchTransport(Protocol):
    """The one HTTP call a search needs; tests pass a fake."""

    async def get(
        self, url: str, *, params: Mapping[str, Any] | None, headers: Mapping[str, str] | None
    ) -> tuple[int, bytes]: ...


class HttpxSearchTransport:
    """Real transport: one streaming GET, no redirects, cut at the byte cap.

    The body is read in chunks with ``iter_bytes`` and the read stops as soon
    as :data:`MAX_RESPONSE_BYTES` is reached: a provider streaming a huge body
    is cut here rather than downloaded whole and sliced afterwards.
    """

    def __init__(self, *, timeout_s: float = SEARCH_TIMEOUT_S) -> None:
        self._timeout_s = timeout_s

    async def get(
        self, url: str, *, params: Mapping[str, Any] | None, headers: Mapping[str, str] | None
    ) -> tuple[int, bytes]:
        async with httpx.AsyncClient(timeout=self._timeout_s, follow_redirects=False) as client:
            async with client.stream(
                "GET", url, params=dict(params or {}), headers=dict(headers or {})
            ) as response:
                chunks: list[bytes] = []
                total = 0
                async for chunk in response.aiter_bytes(chunk_size=_READ_CHUNK_BYTES):
                    if not chunk:
                        continue
                    room = MAX_RESPONSE_BYTES - total
                    if len(chunk) >= room:
                        chunks.append(chunk[:room])
                        total += room
                        break
                    chunks.append(chunk)
                    total += len(chunk)
                    if total >= MAX_RESPONSE_BYTES:
                        break
                return response.status_code, b"".join(chunks)

    def __repr__(self) -> str:
        return f"HttpxSearchTransport(timeout_s={self._timeout_s!r})"


def search_api_key(config: ProviderConfig) -> str:
    """Read the Brave key from its environment variable; ``""`` when absent.

    The value is returned to the header builder only. Callers never log it,
    echo it or put it in an error: :func:`search` reports a missing key as a
    plain message naming the VARIABLE, never the value.
    """
    if not config.api_key_env:
        return ""
    return (os.environ.get(config.api_key_env) or "").strip()


def _query_refusal(scope: ScopeConfig, query: str) -> str | None:
    """The refusal message for a query naming a scope host or a secret."""
    verdict = mention_verdict(scope, query)
    if verdict.ok:
        return None
    if verdict.reason == "secret_detected":
        return (
            "web_search refused: the query appears to contain a secret; "
            "search queries leave the process to a third party and never carry credentials"
        )
    return (
        "web_search refused: the query names a host of the active scope "
        "('" + verdict.host + "'); a search provider never learns the target's name"
    )


def _searxng_request(config: ProviderConfig, query: str, limit: int) -> tuple[str, dict[str, Any], dict[str, str]]:
    base = config.base_url.rstrip("/")
    if not base:
        raise SearchError("searxng provider has no base_url configured")
    return (
        f"{base}/search",
        {"q": query, "format": "json", "count": limit},
        {"Accept": "application/json"},
    )


def _brave_request(config: ProviderConfig, query: str, limit: int) -> tuple[str, dict[str, Any], dict[str, str]]:
    key = search_api_key(config)
    if not key:
        # Never name the value; the variable's NAME is the fix.
        raise SearchError(
            "brave provider has no API key: set the environment variable it names"
        )
    return (
        "https://api.search.brave.com/res/v1/web/search",
        {"q": query, "count": limit},
        {"Accept": "application/json", "X-Subscription-Token": key},
    )


def _clean(text: Any) -> str:
    """Third-party result text: sanitized like the rest of the registry.

    Title, URL and snippet are written by the provider and pass through the
    same secret redaction as every other tool answer, so a provider echoing a
    credential back never puts it in the model's context.
    """
    return sanitize_text(str(text or ""))


def _parse_searxng(payload: Any, limit: int) -> list[SearchResult]:
    if not isinstance(payload, dict):
        raise SearchError("searxng returned a non-object body")
    rows = payload.get("results")
    if not isinstance(rows, list):
        return []
    out: list[SearchResult] = []
    for row in rows[:limit]:
        if not isinstance(row, dict):
            continue
        out.append(
            SearchResult(
                title=_clean(row.get("title")),
                url=_clean(row.get("url")),
                snippet=_clean(row.get("content")),
            )
        )
    return out


def _parse_brave(payload: Any, limit: int) -> list[SearchResult]:
    if not isinstance(payload, dict):
        raise SearchError("brave returned a non-object body")
    web = payload.get("web")
    rows = web.get("results") if isinstance(web, dict) else None
    if not isinstance(rows, list):
        return []
    out: list[SearchResult] = []
    for row in rows[:limit]:
        if not isinstance(row, dict):
            continue
        out.append(
            SearchResult(
                title=_clean(row.get("title")),
                url=_clean(row.get("url")),
                snippet=_clean(row.get("description")),
            )
        )
    return out


def _decode_json(body: bytes) -> Any:
    import json

    try:
        return json.loads(body.decode("utf-8", errors="replace"))
    except ValueError:
        raise SearchError("search provider returned a non-JSON body") from None


async def search(
    config: ProviderConfig,
    scope: ScopeConfig,
    query: str,
    *,
    limit: int = MAX_RESULTS,
    transport: SearchTransport | None = None,
) -> list[SearchResult]:
    """Run one web query, refusing target-naming or secret queries first.

    Args:
        config: Provider and its location.
        scope: The LIVE scope (read per call so an edit takes effect).
        query: The model's query text.
        limit: Result cap, clamped to ``1..MAX_RESULTS``.
        transport: Injectable HTTP transport (tests pass a counting fake).

    Returns:
        Up to ``limit`` results.

    Raises:
        SearchError: the query was refused, or the provider failed. The
            message never carries the query, the key or a provider URL.
    """
    refusal = _query_refusal(scope, query)
    if refusal is not None:
        raise SearchError(refusal)
    capped = max(1, min(int(limit), MAX_RESULTS))
    provider = config.provider.strip().lower()
    if provider == "searxng":
        url, params, headers = _searxng_request(config, query, capped)
        parser = _parse_searxng
    elif provider == "brave":
        url, params, headers = _brave_request(config, query, capped)
        parser = _parse_brave
    else:
        raise SearchError("web search provider is not configured")
    http = transport or HttpxSearchTransport()
    try:
        status, body = await http.get(url, params=params, headers=headers)
    except (httpx.HTTPError, OSError):
        raise SearchError("search provider could not be reached") from None
    if status >= 400:
        raise SearchError(f"search provider answered with status {status}")
    return parser(_decode_json(body), capped)


#: The callable the tool registry uses: injectable ``transport`` for tests.
SearchFn = Callable[..., Awaitable[list[SearchResult]]]


__all__ = [
    "MAX_RESULTS",
    "MAX_RESPONSE_BYTES",
    "SEARCH_TIMEOUT_S",
    "HttpxSearchTransport",
    "ProviderConfig",
    "SearchError",
    "SearchFn",
    "SearchResult",
    "SearchTransport",
    "search",
    "search_api_key",
]
