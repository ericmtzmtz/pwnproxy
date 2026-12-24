"""Plugin bridge over the public raw-wire facade (change ``raw-wire-transport``, lote B).

``PluginContext.wire_client`` is a :class:`PluginWireClient`: it wraps
:mod:`pwnproxy.shared.wire` (``RawHttp1Client``, ``RawH2Client``,
``check_benign_framing_acceptance``) so built-in and installed plugins can send
raw probes without touching ``shared/wire`` internals. Two gates run before any
socket opens, in this order:

1. **Scope** — the active session's target scope. Out of scope raises
   :class:`~pwnproxy.shared.wire.ScopeViolationError` and consumes **no** rate
   quota.
2. **Rate limit** — a per-plugin sliding window (``max_requests`` requests per
   ``window_seconds``). A burst beyond it raises :class:`WireRateLimitError`
   naming the limit and the plugin, never a silent drop; rejected requests are
   not counted as sent (``sent_count`` only rises when a request passes both
   gates and leaves).

Scoring/desync logic itself lives in the private ``pwnproxy-pro`` (design D9):
this bridge is transport + gates, nothing more.
"""

from __future__ import annotations

import time
from collections import deque
from collections.abc import Callable, Sequence

from pwnproxy.shared.wire import (
    REASON_OUT_OF_SCOPE,
    FramingComparisonResult,
    RawH2Client,
    RawHttp1Client,
    RawWirePairResult,
    RawWireRequest,
    RawWireResponse,
    RawWireTarget,
    ScopeViolationError,
    check_benign_framing_acceptance,
)

#: ``url -> bool``, compatible with ``ScopeConfig.is_in_scope``.
ScopeChecker = Callable[[str], bool]

#: Safe defaults: 20 requests per second, overridable per client (per plugin).
DEFAULT_MAX_REQUESTS = 20
DEFAULT_WINDOW_SECONDS = 1.0


class WireRateLimitError(Exception):
    """Raised when a plugin's burst exceeds its configured wire rate limit.

    Explicit by design: a throttled probe must surface, never vanish. The
    message names both the limit and the plugin that hit it.
    """

    def __init__(
        self, plugin_name: str, max_requests: int, window_seconds: float
    ) -> None:
        self.plugin_name = plugin_name
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        super().__init__(
            f"plugin {plugin_name!r} exceeded its wire rate limit: "
            f"{max_requests} request(s) per {window_seconds:g}s window"
        )


class PluginWireClient:
    """Rate-limited, scope-gated facade of ``pwnproxy.shared.wire`` for plugins.

    One instance per plugin (the loader injects it into ``PluginContext``).
    Every method enforces the scope gate first and the rate limit second,
    before any socket is opened; ``sent_count`` counts only the requests that
    passed both gates and were handed to the underlying client.
    """

    def __init__(
        self,
        scope_checker: ScopeChecker,
        *,
        plugin_name: str = "anonymous",
        max_requests: int = DEFAULT_MAX_REQUESTS,
        window_seconds: float = DEFAULT_WINDOW_SECONDS,
        ssl_insecure: bool = False,
        upstream_proxy: str | None = None,
    ) -> None:
        """Args:
            scope_checker: ``url -> bool`` of the ACTIVE session scope. Called
                with ``target.url`` before every send; ``False`` raises
                :class:`~pwnproxy.shared.wire.ScopeViolationError`.
            plugin_name: names the plugin in rate-limit errors.
            max_requests / window_seconds: the sliding-window limit. Defaults
                are the safe 20 req/s; build one client per plugin to keep the
                budget per plugin.
            ssl_insecure / upstream_proxy: forwarded to the underlying clients
                (same semantics as the proxy configuration).
        """
        if max_requests < 1:
            raise ValueError("max_requests must be >= 1")
        if window_seconds <= 0:
            raise ValueError("window_seconds must be > 0")
        self.plugin_name = plugin_name
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        #: Requests that passed both gates and were sent (rejected ones never).
        self.sent_count = 0
        self._scope_checker = scope_checker
        self._stamps: deque[float] = deque()
        self._http1 = RawHttp1Client(
            scope_checker, ssl_insecure=ssl_insecure, upstream_proxy=upstream_proxy
        )
        self._h2 = RawH2Client(
            scope_checker, ssl_insecure=ssl_insecure, upstream_proxy=upstream_proxy
        )

    # -- public API ----------------------------------------------------------

    async def send_single(
        self, target: RawWireTarget, request: RawWireRequest
    ) -> RawWireResponse:
        """One raw request on its own dedicated socket (1 unit of quota)."""
        self._enforce_scope(target)
        self._reserve(1)
        return await self._http1.send_single(target, request)

    async def send_pair(
        self,
        target: RawWireTarget,
        first: RawWireRequest,
        second: RawWireRequest,
        pause_ms: int = 0,
    ) -> RawWirePairResult:
        """Keep-alive pair over ONE dedicated socket (2 units of quota)."""
        self._enforce_scope(target)
        self._reserve(2)
        return await self._http1.send_pair(target, first, second, pause_ms=pause_ms)

    async def send_h2(
        self,
        target: RawWireTarget,
        headers: Sequence[tuple[str, str]],
        data: bytes = b"",
        *,
        read_timeout_s: float = 5.0,
        connect_timeout_s: float = 5.0,
    ) -> RawWireResponse:
        """One raw HTTP/2 probe on its own connection and stream (1 unit)."""
        self._enforce_scope(target)
        self._reserve(1)
        return await self._h2.send_probe(
            target,
            headers,
            data,
            read_timeout_s=read_timeout_s,
            connect_timeout_s=connect_timeout_s,
        )

    async def check_framing(
        self,
        target: RawWireTarget,
        *,
        path: str = "/",
        read_timeout_s: float = 5.0,
    ) -> FramingComparisonResult:
        """Benign framing-acceptance comparison (2 units of quota).

        Both requests are fully terminated chunked and each rides its own
        dedicated socket; the result records the obfuscated and control
        reactions plus ``divergent``.
        """
        self._enforce_scope(target)
        self._reserve(2)
        return await check_benign_framing_acceptance(
            self._http1, target, path=path, read_timeout_s=read_timeout_s
        )

    # -- the two gates ---------------------------------------------------------

    def _enforce_scope(self, target: RawWireTarget) -> None:
        """The mandatory scope gate: runs BEFORE any socket, quota untouched."""
        url = target.url
        if not self._scope_checker(url):
            raise ScopeViolationError(target_url=url, reason=REASON_OUT_OF_SCOPE)

    def _reserve(self, count: int) -> None:
        """Book *count* requests in the sliding window, or raise explicitly.

        Stamps are added only after BOTH gates accepted: a request rejected by
        the scope gate never reaches here, and a request rejected by the limit
        itself is not counted. ``sent_count`` rises only here — the sole point
        where a request is known to be leaving.
        """
        now = time.monotonic()
        cutoff = now - self.window_seconds
        while self._stamps and self._stamps[0] <= cutoff:
            self._stamps.popleft()
        if len(self._stamps) + count > self.max_requests:
            raise WireRateLimitError(self.plugin_name, self.max_requests, self.window_seconds)
        for _ in range(count):
            self._stamps.append(now)
        self.sent_count += count