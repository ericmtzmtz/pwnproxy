"""The two cache readings: what counts as a cache, and what counts as a repeat.

Two contracts are pinned here, both learned from a real false positive on a login
endpoint behind an edge that declared ``X-Cache: CONFIG_NOCACHE``:

* **what counts as a cache in front**: a response whose cache status *declares it was
  not stored* (``X-Cache: CONFIG_NOCACHE``, ``BYPASS``, ``DYNAMIC``, ``PRIVATE``,
  ``UNCACHEABLE``), or whose ``Cache-Control`` forbids shared storage (``no-store``,
  ``private``) without any real storage evidence (a stored token or ``Age > 0``), was
  not served through a poisonable cache. A lone ``Age: 0`` proves nothing either.
  Real signals (``HIT``/``TCP_HIT``/``MEM_HIT``/``STALE``/``REVALIDATED``, numeric
  ``Age > 0``, a cache proxy present without an explicit bypass) still count, and so
  does the split-cache shape (``X-Cache: MISS`` with ``Age: 0``).
* **what counts as a repeat**: four bodies all different from each other under
  unchanged statuses are per-request noise (a rotated CSRF token, a nonce), **not** a
  reproducible divergence. Only a deterministic pattern across the two pairs repeats:
  a body seen again (an alternating or split cache ``{hA, hB}``) or a reproducible
  status change such as ``(200, 400)`` answered ``(200, 400)`` again.
"""

from __future__ import annotations

import dataclasses
from typing import Any

import pytest

from pwnproxy.plugins.scanners.header_pollution.cache import (
    CacheDivergence,
    CacheObservation,
    observe_cache,
)
from pwnproxy.plugins.scanners.header_pollution.detector import HeaderPollutionDetector
from pwnproxy.shared.models import Flow
from pwnproxy.shared.scan.finding import Finding
from pwnproxy.shared.scan.pollution.config import PollutionConfig

from ._fake_replayer import (
    FakeReplayer,
    Responder,
    ScriptedTarget,
    response,
)

#: What a cache in front of the target says (the shape the detector tests use).
CACHED = {"age": "3", "x-cache": "HIT"}

#: Headers of the captured flow: one candidate (Host) and one that is not.
CAPTURED = {"host": "lab.test", "accept": "text/html"}

#: Status declarations that mean the border did **not** store the response.
NOT_STORED = [
    {"x-cache": "CONFIG_NOCACHE"},
    {"cf-cache-status": "BYPASS"},
    {"x-vercel-cache": "DYNAMIC"},
    {"akamai-cache-status": "PRIVATE"},
    {"x-cache": "UNCACHEABLE"},
    {"cache-control": "no-store"},
    {"cache-control": "private, max-age=60"},
    {"age": "0"},
]

#: Signals that really do put a cache in front of the target.
STORED = [
    {"age": "7"},
    {"x-cache": "HIT"},
    {"via": "1.1 varnish"},
    {"x-cache": "TCP_HIT"},
    {"age": "0", "x-cache": "MISS"},  # the split-cache shape
    {"x-cache": "HIT", "cache-control": "no-store"},  # real storage beats the directive
    {"age": "5", "cache-control": "private"},  # Age > 0 is storage evidence
    {"cf-cache-status": "HIT"},
]


def _observation(body: str, status: int = 200) -> CacheObservation:
    """An observation behind a visible cache (the body string stands for its hash)."""
    return CacheObservation(status=status, body_hash=body, age="3", x_cache="HIT")


def _flow(url: str = "https://lab.test/report") -> Flow:
    return Flow(id="flow-1", method="GET", url=url, request_headers=dict(CAPTURED))


def _detector(
    responder: Responder, *, headers: tuple[str, ...] = ()
) -> tuple[HeaderPollutionDetector, FakeReplayer]:
    replayer = FakeReplayer(responder)
    config = PollutionConfig(depth="standard", max_requests_per_flow=10, pollute_headers=headers)
    return HeaderPollutionDetector(replayer, config=config), replayer


async def _scan(detector: HeaderPollutionDetector, flow: Flow) -> list[Finding]:
    return [finding async for finding in detector.scan(flow)]


def _payload_of(findings: list[Finding]) -> list[dict[str, Any]]:
    """The findings as dicts without the clock field (a value no test can predict)."""
    return [
        {key: value for key, value in dataclasses.asdict(finding).items() if key != "timestamp"}
        for finding in findings
    ]


class RotatingTokenTarget:
    """A login page that rotates its CSRF token on every request (the field case).

    The body carries a different ``__RequestVerificationToken`` per request, exactly
    like the login endpoint that produced the false positive.
    """

    def __init__(self, headers: dict[str, str]) -> None:
        self.headers = headers
        self.requests = 0

    def __call__(self, sent: Any) -> Any:
        del sent
        self.requests += 1
        token = f"csrf-token-{self.requests}"
        return response(
            200,
            f'<input name="__RequestVerificationToken" value="{token}"/>',
            self.headers,
        )


@pytest.mark.parametrize("headers", NOT_STORED)
def test_a_response_that_declares_it_was_not_stored_is_not_served_by_cache(headers: dict):
    observed = observe_cache(response(200, "<html>login</html>", headers))

    assert observed.served_by_cache is False


@pytest.mark.parametrize("headers", STORED)
def test_a_real_cache_signal_still_counts_as_served_by_cache(headers: dict):
    observed = observe_cache(response(200, "<html>dashboard</html>", headers))

    assert observed.served_by_cache is True


def test_the_observation_keeps_every_cache_status_header_it_received():
    observed = observe_cache(response(200, "body", {
        "X-Cache-Lookup": "Hit From Disktank",
        "CF-Cache-Status": "REVALIDATED",
        "X-Vercel-Cache": "PRERENDER",
        "Akamai-Cache-Status": "PRAGMA_HIT from a--d",
        "Cache-Control": "max-age=60",
    }))

    assert (
        observed.x_cache_lookup,
        observed.cf_cache_status,
        observed.x_vercel_cache,
        observed.akamai_cache_status,
        observed.cache_control,
    ) == ("Hit From Disktank", "REVALIDATED", "PRERENDER", "PRAGMA_HIT from a--d", "max-age=60")


def test_four_bodies_all_different_are_noise_not_a_repeat():
    pair = CacheDivergence(_observation("h1"), _observation("h2"))
    again = CacheDivergence(_observation("h3"), _observation("h4"))

    assert pair.repeated(again) is False


def test_an_alternating_cache_repeats():
    first, second = _observation("hA"), _observation("hB")

    assert CacheDivergence(first, second).repeated(CacheDivergence(first, second)) is True


def test_a_reproducible_status_change_repeats_even_with_new_bodies():
    pair = CacheDivergence(_observation("h1", 200), _observation("h2", 400))
    again = CacheDivergence(_observation("h3", 200), _observation("h4", 400))

    assert pair.repeated(again) is True


def test_a_status_pair_that_differs_between_rounds_does_not_repeat():
    pair = CacheDivergence(_observation("h1", 200), _observation("h2", 200))
    again = CacheDivergence(_observation("h3", 200), _observation("h4", 400))

    assert pair.repeated(again) is False


@pytest.mark.asyncio
async def test_the_rotating_login_case_publishes_nothing():
    """The field false positive: a login page behind a border that says
    ``CONFIG_NOCACHE``, rotating its CSRF token on every request. No cache is in
    front, so the cache step sees two answers and stops - no confirmation pair.
    """
    detector, replayer = _detector(RotatingTokenTarget({"X-Cache": "CONFIG_NOCACHE"}))

    findings = await _scan(detector, _flow())

    assert (findings, len(replayer.calls)) == ([], 2)


@pytest.mark.asyncio
async def test_rotating_bodies_behind_a_real_cache_are_only_tentative():
    """Four different bodies under ``Age: 3``/``X-Cache: HIT``: the cache is real but
    the divergence does not repeat deterministically, so the signal stays weak.
    """
    target = ScriptedTarget([
        (200, "csrf-1", CACHED),
        (200, "csrf-2", CACHED),
        (200, "csrf-3", CACHED),
        (200, "csrf-4", CACHED),
    ])
    detector, replayer = _detector(target)

    findings = await _scan(detector, _flow())

    assert _payload_of(findings) == [
        {
            "scanner": "header-pollution",
            "url": "https://lab.test/report",
            "method": "GET",
            "param_name": "(cache key)",
            "param_location": "header",
            "technique": "web-cache-poisoning",
            "severity": "low",
            "confidence": "tentative",
            "payload": "the captured request, sent twice with no transform",
            "evidence": (
                "Two identical replays of the captured request, both served through a cache "
                "(Age: 3, X-Cache: HIT), returned different responses: the response body "
                "changed. The cache key depends on something the client controls. A second "
                "pair of identical replays did not reproduce it, so this is a weak signal "
                "for review, not a confirmed cache defect (cache headers seen: Age: 3, "
                "X-Cache: HIT)."
            ),
            "extra": {},
            "request_data": None,
            "response_data": None,
        }
    ]
    assert (len(replayer.calls), detector.requests_sent) == (4, 4)


@pytest.mark.asyncio
async def test_a_cache_status_header_alone_is_named_in_the_evidence():
    """When only ``CF-Cache-Status`` puts the cache in front, the evidence names it
    instead of showing empty parentheses.
    """
    target = ScriptedTarget([
        (200, "one", {"cf-cache-status": "HIT"}),
        (200, "two", {"cf-cache-status": "HIT"}),
        (200, "three", {"cf-cache-status": "HIT"}),
        (200, "four", {"cf-cache-status": "HIT"}),
    ])
    detector, _ = _detector(target)

    findings = await _scan(detector, _flow())

    assert [finding.evidence for finding in findings] == [
        "Two identical replays of the captured request, both served through a cache "
        "(CF-Cache-Status: HIT), returned different responses: the response body "
        "changed. The cache key depends on something the client controls. A second "
        "pair of identical replays did not reproduce it, so this is a weak signal for "
        "review, not a confirmed cache defect (cache headers seen: CF-Cache-Status: HIT)."
    ]
