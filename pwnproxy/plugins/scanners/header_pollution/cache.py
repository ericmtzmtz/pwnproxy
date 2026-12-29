"""The cache signal: two identical replays, and what a cache says about them.

The cache step asks for one thing and nothing more: send the **same** request twice,
with no duplicate and no marker, and look at what came back. Two readings are compared:

* **whether a cache is in front** - the response carries a cache status (``X-Cache``,
  ``X-Cache-Lookup``, ``CF-Cache-Status``, ``X-Vercel-Cache``, ``Akamai-Cache-Status``),
  ``Age``, ``Via`` or ``Cache-Control``. A status that *declares* the response was not
  stored (``NOCACHE`` as in ``CONFIG_NOCACHE``, ``BYPASS``, ``DYNAMIC``, ``PRIVATE``,
  ``UNCACHEABLE``), a ``Cache-Control`` forbidding shared storage (``no-store``/
  ``private``) without real storage evidence, or a lone ``Age: 0`` means **no** cache is
  in front, however the border dressed the answer (seen in the wild: a login endpoint
  answering ``X-Cache: CONFIG_NOCACHE``);
* **whether the two answers differ** - the status or the SHA-256 of the body.

A cache signal needs both, and the confirmation pair needs a *pattern*: four bodies all
different from each other under unchanged statuses are per-request noise (a rotated CSRF
token, a nonce), not a reproducible divergence. ``Age`` *increasing* between two identical
requests is normal (every cache ages a copy) and is deliberately **not** counted as
divergence: doing so would report every cached page in the world as poisoned.

The body is hashed and dropped, exactly like the HPP observation: nothing the target sent
can leak into a log, an evidence line or the audit.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

import httpx

#: Response headers whose value states how a cache layer treated the response
#: (lowercase: httpx normalises names).
CACHE_STATUS_HEADERS = (
    "x-cache",
    "x-cache-lookup",
    "cf-cache-status",
    "x-vercel-cache",
    "akamai-cache-status",
)

#: Response headers that prove a cache saw the response without a status declaration.
CACHE_HEADERS = ("age", "via")

#: Tokens in a cache status proving the response was stored and served (``TCP_HIT`` and
#: ``MEM_HIT`` contain ``HIT``; ``PRAGMA_HIT`` contains it too).
STORED_TOKENS = ("HIT", "STALE", "REVALIDATED")

#: Tokens in a cache status declaring the response was **not** stored or was bypassed.
NOT_STORED_TOKENS = ("NOCACHE", "BYPASS", "DYNAMIC", "PRIVATE", "UNCACHEABLE")

#: What an absent cache header is read as: the empty string, so a truthiness test says
#: "no cache evidence" without inventing a value.
NO_CACHE_VALUE = ""


def _age_seconds(value: str) -> int | None:
    """``Age`` as a number of seconds, or ``None`` when it is absent or not a number."""
    try:
        return int(value.strip())
    except ValueError:
        return None


@dataclass(frozen=True)
class CacheObservation:
    """What one replay of the captured request looked like, cache headers included.

    Attributes:
        status: HTTP status code.
        body_hash: SHA-256 of the response content.
        age: ``Age`` as received, or ``""``.
        x_cache: ``X-Cache`` as received, or ``""``.
        via: ``Via`` as received, or ``""``.
        x_cache_lookup: ``X-Cache-Lookup`` as received, or ``""``.
        cf_cache_status: ``CF-Cache-Status`` as received, or ``""``.
        x_vercel_cache: ``X-Vercel-Cache`` as received, or ``""``.
        akamai_cache_status: ``Akamai-Cache-Status`` as received, or ``""``.
        cache_control: ``Cache-Control`` as received, or ``""``.
    """

    status: int | None
    body_hash: str
    age: str = NO_CACHE_VALUE
    x_cache: str = NO_CACHE_VALUE
    via: str = NO_CACHE_VALUE
    x_cache_lookup: str = NO_CACHE_VALUE
    cf_cache_status: str = NO_CACHE_VALUE
    x_vercel_cache: str = NO_CACHE_VALUE
    akamai_cache_status: str = NO_CACHE_VALUE
    cache_control: str = NO_CACHE_VALUE

    def _status_values(self) -> tuple[str, ...]:
        """The raw values of every cache-status header this response carried."""
        return (
            self.x_cache,
            self.x_cache_lookup,
            self.cf_cache_status,
            self.x_vercel_cache,
            self.akamai_cache_status,
        )

    @property
    def status_cache_headers(self) -> tuple[tuple[str, str], ...]:
        """The cache-status headers that came back, named for the evidence line."""
        pairs = (
            ("X-Cache-Lookup", self.x_cache_lookup),
            ("CF-Cache-Status", self.cf_cache_status),
            ("X-Vercel-Cache", self.x_vercel_cache),
            ("Akamai-Cache-Status", self.akamai_cache_status),
        )
        return tuple((name, value) for name, value in pairs if value)

    @property
    def served_by_cache(self) -> bool:
        """Whether a poisonable cache is in front of this response.

        A cache status declaring the response was **not** stored (``NOCACHE`` as in
        ``CONFIG_NOCACHE``, ``BYPASS``, ``DYNAMIC``, ``PRIVATE``, ``UNCACHEABLE``) wins
        over every weak signal unless another status declares real storage; so does a
        ``Cache-Control`` forbidding shared storage (``no-store``/``private``) without
        a stored token or ``Age > 0``. A lone ``Age: 0`` proves nothing either: zero
        seconds only counts when another header shows a cache layer is really there.
        What remains counts as a cache in front: stored tokens (``HIT``, ``TCP_HIT``,
        ``MEM_HIT``, ``STALE``, ``REVALIDATED``), numeric ``Age > 0``, or any cache-layer
        header present (``Age``/``X-Cache``/``Via`` and the status headers) without an
        explicit bypass - the split-cache shape (``X-Cache: MISS`` with ``Age: 0``)
        included.
        """
        statuses = [value.upper() for value in self._status_values() if value]
        joined = " ".join(statuses)
        stored = any(token in joined for token in STORED_TOKENS)
        bypassed = any(token in joined for token in NOT_STORED_TOKENS)
        age = _age_seconds(self.age)
        control = self.cache_control.lower()
        if bypassed and not stored:
            return False
        if ("no-store" in control or "private" in control) and not (
            stored or (age is not None and age > 0)
        ):
            return False
        if age == 0 and not any((*self._status_values(), self.via)):
            return False
        return bool(self.age or self.x_cache or self.via) or bool(statuses)


@dataclass(frozen=True)
class CacheDivergence:
    """Two different answers to the same request, both served through a cache.

    Attributes:
        first: First response of the pair.
        second: Second response of the pair.
    """

    first: CacheObservation
    second: CacheObservation

    @property
    def status_changed(self) -> bool:
        """Whether the two answers carried different statuses."""
        return self.first.status != self.second.status

    @property
    def body_changed(self) -> bool:
        """Whether the two answers carried different bodies."""
        return self.first.body_hash != self.second.body_hash

    def repeated(self, again: CacheDivergence) -> bool:
        """Whether a second identical pair reproduced the divergence deterministically.

        Reproduction is a **pattern**, not "the body changed again": a page whose body
        changes on every request (a rotated nonce, a CSRF token, a live counter) makes
        four bodies all different from each other under unchanged statuses, which
        describes randomness per request - never a cache key - and does **not** repeat.
        What repeats is a deterministic pattern across the two pairs: at least one body
        hash seen again (an alternating or split cache serving ``{hA, hB}``), or a
        reproducible status change (``(200, 400)`` answered ``(200, 400)`` again). The
        status pair has to match between rounds either way.
        """
        if (again.first.status, again.second.status) != (self.first.status, self.second.status):
            return False
        hashes = {
            self.first.body_hash,
            self.second.body_hash,
            again.first.body_hash,
            again.second.body_hash,
        }
        if not self.status_changed and len(hashes) == 4:
            return False
        return (
            again.body_changed
            and again.first.served_by_cache
            and again.second.served_by_cache
        )


def observe_cache(response: httpx.Response) -> CacheObservation:
    """Summarise one response of the cache step; the body is consumed and not kept.

    Args:
        response: What the core's client returned for one replay.

    Returns:
        The observation compared by :func:`compare_cache`.
    """
    content = response.content or b""
    headers = response.headers or {}
    return CacheObservation(
        status=response.status_code,
        body_hash=hashlib.sha256(content).hexdigest(),
        age=str(headers.get("age", NO_CACHE_VALUE)),
        x_cache=str(headers.get("x-cache", NO_CACHE_VALUE)),
        via=str(headers.get("via", NO_CACHE_VALUE)),
        x_cache_lookup=str(headers.get("x-cache-lookup", NO_CACHE_VALUE)),
        cf_cache_status=str(headers.get("cf-cache-status", NO_CACHE_VALUE)),
        x_vercel_cache=str(headers.get("x-vercel-cache", NO_CACHE_VALUE)),
        akamai_cache_status=str(headers.get("akamai-cache-status", NO_CACHE_VALUE)),
        cache_control=str(headers.get("cache-control", NO_CACHE_VALUE)),
    )


def compare_cache(first: CacheObservation, second: CacheObservation) -> CacheDivergence | None:
    """Return the cache divergence of one identical pair, or ``None`` when there is none.

    Args:
        first: First response of the pair.
        second: Second response of the pair.

    Returns:
        ``None`` when a cache is not visible in both responses, or when both answers are
        identical; otherwise the divergence to report (or to confirm with a second pair).
    """
    if not (first.served_by_cache and second.served_by_cache):
        return None
    if first.status == second.status and first.body_hash == second.body_hash:
        return None
    return CacheDivergence(first=first, second=second)
