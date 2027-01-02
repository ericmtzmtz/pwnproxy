"""Strictly guarded async static-asset harvester for the cartographer.

The policy below is enforced in code, not advisory:

- ``GET`` and ``HEAD`` only; redirects are never followed.
- ``https`` scheme only; ``http`` only when the exact ``scheme://netloc``
  appears in ``allowed_http_origins`` (origins derived from in-scope flows).
- The path (query stripped) must end in ``.js``, ``.mjs`` or ``.js.map``.
  Known API-path prefixes (``/api/``, ``/auth/``, ``/graphql``,
  ``/internalAppApi/``, ``/v1/`` .. ``/v5/``) are rejected **unless** the
  full path sits under an unambiguous static root (``/assets/``,
  ``/static/``, ``/_next/``, ``/~backend/build/``).
- Scope gate: the session scope must be open (``target_gate_code() is
  None``), the URL must not match any ``out_of_scope`` pattern, and it must
  either be directly in scope or be a CDN asset referenced from in-scope
  traffic (``referenced_from_in_scope_urls``).
- **Strict mode** (``strict_scope=True``; server-set mark ``enforce_scope``
  for a non-``full`` token, task 0.6 of ``pwnagent-framework-gaps``): every
  URL is judged with ``ScopeConfig.target_blocked_reason`` of the LIVE scope
  read per request (``scope_provider``) — a copied scope would go stale. No
  reference exception (a CDN outside the scope is refused), a missing scope
  fails closed as ``scope_off``. The verdict runs BEFORE the disk cache and
  BEFORE the rate-limit wait (so refused URLs never sleep and never answer
  from the cache), and again AFTER the wait, immediately before sending (a
  host excluded during the wait is not contacted). A refusal consumes no
  request budget and is counted once in ``FetcherStats.skipped_by_reason``.
- **Zero credentials:** every outbound request carries exactly
  ``{"User-Agent": ..., "Accept": "*/*"}`` — cookies and Authorization are
  never forwarded, whatever the session holds.
- Rate limit ``min_interval_s`` between outbound requests (default 0.25 s),
  hard per-run cap ``max_requests`` (default 35, constructor validates
  ``1..100``), per-file byte cap ``max_bytes`` (default 15 MB) checked from
  ``Content-Length`` before streaming and again while streaming.
- Successful GET bodies are cached on disk under ``cache_dir`` keyed by the
  SHA-256 of the cleaned URL, so re-runs cost zero requests.
- A ``.js.map`` answering ``301/302/401/403/404`` is **not** fatal: the
  result comes back with its ``status_code`` and ``sourcemap_closed=True``
  (the map is closed; do not chase redirects into a login page).

``client`` (``httpx.AsyncClient``), ``clock`` and ``sleep`` are injectable so
tests run against ``httpx.MockTransport`` with zero real network.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import time
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass, field
from fnmatch import fnmatch
from typing import Any
from urllib.parse import urlsplit

import httpx

from pwnproxy.services.cartographer.chunk_manifest import normalize_url_set
from pwnproxy.services.session.target_policy import (
    TARGET_SCOPE_OFF,
    build_target_blocked_message,
)
from pwnproxy.shared.send_gate import on_request
from pwnproxy.shared.session_headers import add_session_headers

ALLOWED_EXTENSIONS = (".js", ".mjs", ".js.map")

#: Paths under these roots are unambiguously static build output.
STATIC_ROOTS = ("/assets/", "/static/", "/_next/", "/~backend/build/")

#: API surfaces rejected even when something ends in a static extension.
FORBIDDEN_PREFIXES = (
    "/api/", "/auth/", "/graphql", "/internalAppApi/",
    "/v1/", "/v2/", "/v3/", "/v4/", "/v5/",
)

DEFAULT_MIN_INTERVAL_S = 0.25
DEFAULT_MAX_REQUESTS = 35
DEFAULT_MAX_BYTES = 15_000_000
#: Standard browser User-Agent. Cloudflare Managed Rules 403 the previous
#: custom ``pwnproxy-cartographer/1.0`` UA on real sites (studio.arc.io,
#: portal.arc.io), burning the whole request budget with zero assets. The
#: safety invariant is unchanged: CLEAN_HEADERS carries ONLY these two
#: headers, built fresh per request.
USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

#: The ONLY headers this fetcher ever sends. Built fresh per request so no
#: caller-supplied mapping can leak a Cookie or an Authorization header.
CLEAN_HEADERS = {"User-Agent": USER_AGENT, "Accept": "*/*"}

#: Statuses that close a source map for good (never retried, never chased).
SOURCEMAP_CLOSED_STATUSES = (301, 302, 401, 403, 404)


class StaticAssetPolicyError(ValueError):
    """Raised when a URL or request would violate the static-asset policy."""


class StaticRequestBudgetExceeded(StaticAssetPolicyError):
    """Raised when the hard per-run request cap would be exceeded."""


class AssetTooLarge(StaticAssetPolicyError):
    """Raised when a response exceeds the per-file byte cap."""


class StaticAssetScopeRefused(StaticAssetPolicyError):
    """Strict-mode refusal: the URL failed the live scope verdict.

    Carries the target-policy vocabulary ``reason`` (``scope_off``,
    ``scope_no_rules`` or ``out_of_scope``) so the caller can count the
    omission without parsing the sentence.
    """

    def __init__(self, url: str, reason: str, message: str) -> None:
        super().__init__(message)
        self.url = url
        self.reason = reason


@dataclass
class FetchResult:
    url: str
    status_code: int | None = None
    content_type: str | None = None
    content_length: int | None = None
    body: bytes | None = None
    from_cache: bool = False
    sourcemap_closed: bool = False
    error: str | None = None


@dataclass
class FetcherStats:
    requests_made: int = 0
    cache_hits: int = 0
    bytes_downloaded: int = 0
    errors: list[str] = field(default_factory=list)
    #: Strict-mode omissions: URLs the live scope refused, counted per
    #: target-policy reason (``scope_off``, ``scope_no_rules``,
    #: ``out_of_scope``). Empty outside strict mode.
    skipped_by_reason: dict[str, int] = field(default_factory=dict)


def _int_or_none(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _matches_pattern(pattern: str, url: str) -> bool:
    """Same matching vocabulary as ``ScopeConfig._match`` (Burp-style globs)."""
    parts = urlsplit(url)
    candidates = (parts.netloc or "", parts.hostname or "", url)
    if any(fnmatch(target, pattern) for target in candidates):
        return True
    return bool(pattern.startswith("*.") and any(fnmatch(target, pattern[2:]) for target in candidates))


class StaticAssetFetcher:
    """Rate-limited, budget-capped, cache-backed GET/HEAD for static assets.

    Args:
        cache_dir: Directory for the SHA-256-keyed body cache (created).
        scope: Session ``ScopeConfig``-like object (``target_gate_code``,
            ``is_in_scope``, ``out_of_scope``). ``None`` refuses every fetch.
        client: Injectable ``httpx.AsyncClient`` (tests use MockTransport).
        allowed_http_origins: Exact ``scheme://netloc`` strings where plain
            ``http`` is tolerated (derived from in-scope flows upstream).
        referenced_urls: CDN/asset URLs referenced from in-scope traffic;
            they pass the scope gate unless they match ``out_of_scope``.
            Ignored in strict mode (no reference exception).
        strict_scope: When true, every request is judged against the LIVE
            scope (:attr:`scope_provider`) with ``target_blocked_reason`` —
            no reference exception, ``scope_off`` when no scope is readable.
        scope_provider: Callable returning the live scope for each request
            (strict mode). Without one, the ``scope`` passed at construction
            is the only scope the fetcher can see.
        min_interval_s / max_requests / max_bytes: Hard guard rails.
        clock / sleep: Injectable timing (fake clocks in tests).
    """

    def __init__(
        self,
        cache_dir: str,
        *,
        scope: Any = None,
        client: httpx.AsyncClient | None = None,
        allowed_http_origins: Iterable[str] = (),
        referenced_urls: Iterable[str] = (),
        strict_scope: bool = False,
        scope_provider: Callable[[], Any] | None = None,
        min_interval_s: float = DEFAULT_MIN_INTERVAL_S,
        max_requests: int = DEFAULT_MAX_REQUESTS,
        max_bytes: int = DEFAULT_MAX_BYTES,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        if not 1 <= max_requests <= 100:
            raise ValueError(f"max_requests must be within 1..100, got {max_requests}")
        self.cache_dir = cache_dir
        self.min_interval_s = min_interval_s
        self.max_requests = max_requests
        self.max_bytes = max_bytes
        self.scope = scope
        self.strict_scope = strict_scope
        self._scope_provider = scope_provider
        self._allowed_http_origins = frozenset(allowed_http_origins)
        self._referenced = normalize_url_set(referenced_urls)
        self._owns_client = client is None
        self._client = client or httpx.AsyncClient(
            headers=dict(CLEAN_HEADERS),
            follow_redirects=False,
            timeout=30.0,
            event_hooks={"request": [on_request, add_session_headers]},
        )
        self._clock = clock
        self._sleep = sleep
        self._next_allowed = 0.0
        self.stats = FetcherStats()
        os.makedirs(cache_dir, exist_ok=True)

    # -- policy ------------------------------------------------------------------

    def validate_asset_url(self, url: str) -> str:
        """Return the cleaned URL (no query, no fragment) or raise."""
        parts = urlsplit(url)
        scheme = parts.scheme.lower()
        if scheme != "https":
            origin = f"{scheme}://{parts.netloc}"
            if scheme != "http" or origin not in self._allowed_http_origins:
                raise StaticAssetPolicyError(
                    f"scheme not allowed: {parts.scheme!r} (https only; http requires "
                    f"an allowed origin, got {origin!r})"
                )
        path = parts.path.lower()
        if not path.endswith(ALLOWED_EXTENSIONS):
            raise StaticAssetPolicyError(
                f"path does not end with {ALLOWED_EXTENSIONS}: {parts.path!r}"
            )
        under_static_root = any(path.startswith(root) for root in STATIC_ROOTS)
        if not under_static_root:
            for prefix in FORBIDDEN_PREFIXES:
                # Paths are matched lowercased; the real-world prefix is
                # "/internalAppApi/" (camelCase), so compare case-insensitively.
                if path.startswith(prefix.lower()):
                    raise StaticAssetPolicyError(
                        f"path under forbidden API prefix {prefix!r}: {parts.path!r}"
                    )
        return parts._replace(query="", fragment="").geturl()

    def _check_scope(self, url: str) -> None:
        if self.scope is None:
            raise StaticAssetPolicyError("no scope configured; refusing outbound fetch")
        gate = self.scope.target_gate_code()
        if gate is not None:
            raise StaticAssetPolicyError(build_target_blocked_message(gate, job="Cartographer"))
        for pattern in getattr(self.scope, "out_of_scope", None) or []:
            if _matches_pattern(pattern, url):
                raise StaticAssetPolicyError(
                    f"matches out_of_scope pattern {pattern!r}: {url}"
                )
        if self.scope.is_in_scope(url):
            return
        cleaned = urlsplit(url)
        cleaned_url = cleaned._replace(query="", fragment="").geturl()
        if cleaned_url in self._referenced:
            return
        raise StaticAssetPolicyError(
            f"not in scope and not referenced from in-scope traffic: {url}"
        )

    def _live_scope(self) -> Any:
        """The scope to judge a strict-mode request against, right now.

        Re-read on every request: a scope handed over at construction would
        go stale the moment the session excludes a host or turns the scope
        off, and the fetcher would keep reaching it.
        """
        if self._scope_provider is not None:
            return self._scope_provider()
        return self.scope

    def _strict_check_scope(self, url: str) -> None:
        """Strict-mode verdict: the live scope's ``target_blocked_reason``.

        No reference exception (a CDN outside the scope is refused like any
        other host) and no ``is_in_scope`` shortcut (with the scope off it
        accepts everything): the single target-policy verdict decides, and a
        scope that cannot be read fails closed as ``scope_off``.

        Raises:
            StaticAssetScopeRefused: the live scope refuses *url* (counted in
                ``skipped_by_reason`` once, by :meth:`_record_skip`).
        """
        scope = self._live_scope()
        if scope is None or not hasattr(scope, "target_blocked_reason"):
            self._record_skip(url, TARGET_SCOPE_OFF)
            return
        reason = scope.target_blocked_reason(url)
        if reason is not None:
            self._record_skip(url, reason)

    def _record_skip(self, url: str, reason: str) -> None:
        """Count one refusal by reason and raise it."""
        self.stats.skipped_by_reason[reason] = self.stats.skipped_by_reason.get(reason, 0) + 1
        raise StaticAssetScopeRefused(url, reason, f"refused by live scope ({reason}): {url}")

    async def _strict_admit(self, url: str, cache_get: Callable[[str], Any]) -> FetchResult | None:
        """Strict-mode admission sequence for HEAD and GET.

        One place for the two methods so the order is frozen:

        1. Judge *url* against the live scope BEFORE the cache and before
           ``_reserve_slot``: a refused URL neither answers from the cache nor
           waits out the rate-limit interval, and its refusal costs no
           request budget (``requests_made`` is not touched). A run of
           refused URLs therefore sleeps nowhere.
        2. Only once admitted: the cache may answer (a hit returns it and
           ``cache_hits`` goes up).
        3. On a miss, ``_reserve_slot`` waits the rate-limit interval (and
           raises ``StaticRequestBudgetExceeded`` when the budget is gone),
           then the verdict runs AGAIN right before sending — a host excluded
           during the wait is refused (still counted once: this pass only
           reaches here after the first one admitted the URL, and a refusal
           raises on the spot).
        4. Back to the caller: ``requests_made`` is incremented just before
           the request goes out.

        Returns the cached :class:`FetchResult` when there is one, else
        ``None`` (the caller sends the request).
        """
        self._strict_check_scope(url)
        cached = cache_get(url)
        if cached is not None:
            self.stats.cache_hits += 1
            return cached
        await self._reserve_slot()
        self._strict_check_scope(url)
        return None

    # -- rate limit / budget ------------------------------------------------------

    async def _reserve_slot(self) -> None:
        if self.stats.requests_made >= self.max_requests:
            raise StaticRequestBudgetExceeded(
                f"hard cap of {self.max_requests} outbound requests reached"
            )
        now = self._clock()
        if now < self._next_allowed:
            await self._sleep(self._next_allowed - now)
        self._next_allowed = self._clock() + self.min_interval_s

    # -- disk cache ----------------------------------------------------------------

    def _cache_key(self, url: str, method: str = "GET") -> str:
        seed = url if method == "GET" else f"HEAD:{url}"
        return hashlib.sha256(seed.encode("utf-8")).hexdigest()

    def _body_cache_paths(self, url: str) -> tuple[str, str]:
        key = self._cache_key(url)
        return (
            os.path.join(self.cache_dir, key + ".body"),
            os.path.join(self.cache_dir, key + ".meta.json"),
        )

    def _cache_get(self, url: str) -> FetchResult | None:
        body_path, meta_path = self._body_cache_paths(url)
        if not (os.path.exists(body_path) and os.path.exists(meta_path)):
            return None
        with open(meta_path, encoding="utf-8") as handle:
            meta = json.load(handle)
        with open(body_path, "rb") as handle:
            body = handle.read()
        return FetchResult(
            url=url,
            status_code=meta.get("status_code"),
            content_type=meta.get("content_type"),
            content_length=meta.get("content_length"),
            body=body,
            from_cache=True,
        )

    def _cache_put(self, url: str, result: FetchResult) -> None:
        body_path, meta_path = self._body_cache_paths(url)
        with open(meta_path, "w", encoding="utf-8") as handle:
            json.dump(
                {
                    "url": url,
                    "status_code": result.status_code,
                    "content_type": result.content_type,
                    "content_length": result.content_length,
                },
                handle,
            )
        with open(body_path, "wb") as handle:
            handle.write(result.body or b"")

    def _head_cache_path(self, url: str) -> str:
        return os.path.join(self.cache_dir, self._cache_key(url, "HEAD") + ".head.json")

    def _head_cache_get(self, url: str) -> FetchResult | None:
        path = self._head_cache_path(url)
        if not os.path.exists(path):
            return None
        with open(path, encoding="utf-8") as handle:
            meta = json.load(handle)
        return FetchResult(
            url=url,
            status_code=meta.get("status_code"),
            content_type=meta.get("content_type"),
            content_length=meta.get("content_length"),
            body=None,
            from_cache=True,
        )

    def _head_cache_put(self, url: str, result: FetchResult) -> None:
        with open(self._head_cache_path(url), "w", encoding="utf-8") as handle:
            json.dump(
                {
                    "url": url,
                    "status_code": result.status_code,
                    "content_type": result.content_type,
                    "content_length": result.content_length,
                },
                handle,
            )

    # -- requests --------------------------------------------------------------------

    def _sourcemap_closed(self, url: str, status_code: int | None) -> bool:
        if status_code not in SOURCEMAP_CLOSED_STATUSES:
            return False
        return urlsplit(url).path.lower().endswith(".js.map")

    async def head(self, url: str) -> FetchResult:
        """HEAD one guarded asset URL (never follows redirects)."""
        clean = self.validate_asset_url(url)
        if self.strict_scope:
            cached = await self._strict_admit(clean, self._head_cache_get)
            if cached is not None:
                return cached
            self.stats.requests_made += 1
        else:
            self._check_scope(clean)
            cached = self._head_cache_get(clean)
            if cached is not None:
                self.stats.cache_hits += 1
                return cached
            await self._reserve_slot()
            self.stats.requests_made += 1
        try:
            response = await self._client.request("HEAD", clean, headers=dict(CLEAN_HEADERS))
        except httpx.HTTPError as exc:
            self.stats.errors.append(f"HEAD {clean}: {exc}")
            return FetchResult(url=clean, error=str(exc))
        result = FetchResult(
            url=clean,
            status_code=response.status_code,
            content_type=response.headers.get("content-type"),
            content_length=_int_or_none(response.headers.get("content-length")),
            sourcemap_closed=self._sourcemap_closed(clean, response.status_code),
        )
        self._head_cache_put(clean, result)
        return result

    async def get(self, url: str) -> FetchResult:
        """GET one guarded asset URL with streaming byte-cap enforcement."""
        clean = self.validate_asset_url(url)
        if self.strict_scope:
            cached = await self._strict_admit(clean, self._cache_get)
            if cached is not None:
                return cached
            self.stats.requests_made += 1
        else:
            self._check_scope(clean)
            cached = self._cache_get(clean)
            if cached is not None:
                self.stats.cache_hits += 1
                return cached
            await self._reserve_slot()
            self.stats.requests_made += 1
        chunks: list[bytes] = []
        declared: int | None = None
        content_type: str | None = None
        status_code: int | None = None
        try:
            async with self._client.stream(
                "GET", clean, headers=dict(CLEAN_HEADERS)
            ) as response:
                status_code = response.status_code
                content_type = response.headers.get("content-type")
                declared = _int_or_none(response.headers.get("content-length"))
                if status_code != 200:
                    return FetchResult(
                        url=clean,
                        status_code=status_code,
                        content_type=content_type,
                        content_length=declared,
                        sourcemap_closed=self._sourcemap_closed(clean, status_code),
                    )
                if declared is not None and declared > self.max_bytes:
                    raise AssetTooLarge(
                        f"declared Content-Length {declared} exceeds max_bytes {self.max_bytes}"
                    )
                total = 0
                async for chunk in response.aiter_bytes():
                    total += len(chunk)
                    if total > self.max_bytes:
                        raise AssetTooLarge(
                            f"streamed body exceeds max_bytes {self.max_bytes}"
                        )
                    chunks.append(chunk)
        except httpx.HTTPError as exc:
            self.stats.errors.append(f"GET {clean}: {exc}")
            return FetchResult(url=clean, error=str(exc))
        body = b"".join(chunks)
        self.stats.bytes_downloaded += len(body)
        result = FetchResult(
            url=clean,
            status_code=status_code,
            content_type=content_type,
            content_length=declared,
            body=body,
        )
        self._cache_put(clean, result)
        return result

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()

    async def __aenter__(self) -> StaticAssetFetcher:
        return self

    async def __aexit__(self, *exc_info: object) -> None:
        await self.aclose()