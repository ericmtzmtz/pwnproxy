"""Header pollution and cache poisoning, as a differential observation.

For every header of the captured request that is **in the configured list** and present
on the wire, the detector sends two rounds through the core's replayer: **control** (the
header twice with the captured value) and **probe** (the same plus a random marker). A
response that changed (status, body hash, or the marker reflected) is the differential;
with ``standard`` the probe is repeated and the finding is only emitted when the second
round observed **exactly** the same thing, so a page with a nonce or a timestamp is never
reported.

The cache step is the third signal: the **captured request twice, unchanged**
(``{"kind": "unchanged"}``), because the claim is about two answers to the same request
under the same cache key. When both answers came through a visible cache (a cache status
header, ``Age`` or ``Via``) and differ, the pair is repeated: what repeats is
``inferred``/``medium``, the one that does not is published as ``tentative``/``low``.
``fast`` omits this step.

Limits are honoured before a round starts: a flow never exceeds ``max_requests_per_flow``
replays - controls, confirmations and the cache pair counted - and a header whose round
does not fit is not started. Headers outside ``pollute_headers`` are never probed and
candidates the capture does not carry are not invented.

**One probe per endpoint and header, for as long as the plugin is loaded**: a
:class:`~pwnproxy.shared.scan.probe_memory.ProbeMemory` keyed by ``(origin, path,
header)`` - and, for the cache step, by ``(origin, path)`` - remembers what was already
tried, so a navigation that repeats the same endpoint does not re-spend the target's
budget.

The marker is random and inert: ``hp`` plus eight hexadecimal characters; it cannot
break out of the request it is placed in (this is a differential observation).
"""

from __future__ import annotations

import secrets
from collections.abc import AsyncIterator, Callable, Sequence
from typing import Protocol

import httpx

from pwnproxy.plugins.scanners.header_pollution.cache import (
    CacheDivergence,
    CacheObservation,
    compare_cache,
    observe_cache,
)
from pwnproxy.plugins.scanners.header_pollution.finding import (
    build_cache_finding,
    build_header_finding,
)
from pwnproxy.shared.models import Flow
from pwnproxy.shared.scan.finding import Finding
from pwnproxy.shared.scan.params import InjectionPoint
from pwnproxy.shared.scan.pollution import messages
from pwnproxy.shared.scan.pollution.config import PollutionConfig
from pwnproxy.shared.scan.pollution.observation import (
    Differential,
    Observation,
    compare,
    observe,
)
from pwnproxy.shared.scan.pollution.transforms import (
    duplicate_header_payload,
    unchanged_payload,
)
from pwnproxy.shared.scan.probe_memory import ProbeKey, ProbeMemory, probe_key
from pwnproxy.shared.scan.replayers.pollution import point_for_flow
from pwnproxy.shared.scan.run_depth import runs_as

#: Location a header finding points at (the ``Finding`` vocabulary of the core).
HEADER_LOCATION = "header"

#: Replays of one header: control + probe, plus the confirmation of ``standard``.
BASE_ROUND = 2

#: Replays of the cache step: two identical replays plus the confirmation pair.
CACHE_ROUND = 4


class ReplayClient(Protocol):
    """The slice of ``RequestReplayer`` this detector uses (the real one and the fake)."""

    async def replay(self, point: InjectionPoint, payload: str) -> httpx.Response | None:
        """Send ``point`` with the transform described by the JSON ``payload``."""
        ...


def default_marker() -> str:
    """Return a fresh marker: random, and inert in any request context."""
    return f"hp{secrets.token_hex(4)}"


def candidates(flow: Flow, pollute_headers: Sequence[str]) -> list[tuple[str, str]]:
    """Headers of ``flow`` a duplicate can be tested on, in the configured order.

    A header is a candidate when the operator's list names it **and** the captured request
    carries it: the probe sends "the captured value plus a marker", so without a captured
    value there is nothing to duplicate and the detector does not invent one. Matching is
    case-insensitive (HTTP header names are), and the name reported is the configured
    spelling, which is what the operator wrote and what the finding will show.

    Args:
        flow: Flow the core delivered to the plugin.
        pollute_headers: Configured list (already validated against the allowed set).

    Returns:
        ``(configured name, captured value)`` for each candidate.
    """
    captured = {name.lower(): value or "" for name, value in flow.request_headers.items()}
    return [
        (name, captured[name.lower()])
        for name in pollute_headers
        if name.lower() in captured
    ]


def header_key(flow: Flow, header: str) -> ProbeKey:
    """Memory key of one duplicated-header probe of ``flow``.

    The name is lower-cased because header names are case-insensitive: ``Host`` and ``host``
    are the same header and therefore the same probe.
    """
    return probe_key(flow.url, "header", header.lower())


def cache_key(flow: Flow) -> ProbeKey:
    """Memory key of the cache step of ``flow``: one pair per endpoint, not per header."""
    return probe_key(flow.url, "cache")


class HeaderPollutionDetector:
    """One plugin instance's detector: replays through ``replayer`` and yields findings.

    Attributes:
        requests_sent: Replays of the flow being scanned (reset at the start of each
            flow). Exposed so the tests and the log can prove a limit was respected.
        probes: The probes this detector already tried, shared with the detector that
            replaces it when a setting is written.
    """

    def __init__(
        self,
        replayer: ReplayClient,
        *,
        config: PollutionConfig | None = None,
        marker_factory: Callable[[], str] = default_marker,
        probes: ProbeMemory | None = None,
    ) -> None:
        """Create the detector.

        Args:
            replayer: The core replayer (or a fake in the unit tests).
            config: Run configuration; the documented defaults when omitted.
            marker_factory: Marker generator, injectable so a test can pin the text of
                an evidence line. Production uses :func:`default_marker`.
            probes: Memory of the probes already tried; a fresh, empty one when omitted.
                The plugin passes its own so a settings write keeps it.
        """
        self._replayer = replayer
        self._config = config or PollutionConfig()
        self._marker_factory = marker_factory
        self._probes = probes if probes is not None else ProbeMemory()
        self._sent = 0
        self._capped = False

    @property
    def requests_sent(self) -> int:
        """Replays sent for the flow being scanned."""
        return self._sent

    @property
    def capped(self) -> bool:
        """Whether the flow's request budget cut this scan short (glass-box coverage)."""
        return self._capped

    @property
    def probes(self) -> ProbeMemory:
        """The probes this detector already tried (the plugin's memory)."""
        return self._probes

    @property
    def max_requests_per_flow(self) -> int:
        """Replays this detector may send for one flow."""
        return self._config.max_requests_per_flow

    @property
    def round_requests(self) -> int:
        """Replays one header needs: control + probe (+ confirmation).

        ``deep`` runs as ``standard``, so it confirms like ``standard`` does.
        """
        return BASE_ROUND if runs_as(self._config.depth) == "fast" else BASE_ROUND + 1

    @property
    def cache_requests(self) -> int:
        """Replays the cache step needs: none with ``fast`` (``fast`` omits it)."""
        return 0 if runs_as(self._config.depth) == "fast" else CACHE_ROUND

    def skip_reason(self, flow: Flow) -> str | None:
        """Why this flow sends nothing, in words, or ``None`` when it will run: the
        cache step and each candidate header are checked against the probe memory;
        ``fast`` has no cache step.
        """
        if self.cache_requests and cache_key(flow) not in self._probes:
            return None
        carried = candidates(flow, self._config.pollute_headers)
        if any(header_key(flow, name) not in self._probes for name, _ in carried):
            return None
        if not carried:
            return messages.no_candidate_headers()
        return messages.nothing_left_to_probe()

    async def scan(self, flow: Flow) -> AsyncIterator[Finding]:
        """Test the cache key and the candidate headers of ``flow``.

        The cache step goes first and is skipped - not half started - when the budget
        cannot hold it; the cache pair and each already-probed header are skipped,
        without a request, while the plugin stays loaded.
        """
        self._sent = 0
        self._capped = False
        cache_finding = await self._cache_signal(flow)
        if cache_finding is not None:
            yield cache_finding
        for header, value in candidates(flow, self._config.pollute_headers):
            key = header_key(flow, header)
            if key in self._probes:
                continue
            if self._sent + self.round_requests > self._config.max_requests_per_flow:
                self._capped = True  # the flow's budget cut the remaining headers
                break
            self._probes.add(key)
            finding = await self._probe(flow, header, value)
            if finding is not None:
                yield finding

    async def _probe(self, flow: Flow, header: str, value: str) -> Finding | None:
        """Run the rounds of one header and decide whether it is a finding."""
        target = point_for_flow(flow, header, value, HEADER_LOCATION)
        marker = self._marker_factory()
        control = await self._observe(target, value, value, "")
        probe = await self._observe(target, value, f"{value}{marker}", marker)
        if control is None or probe is None:
            return None
        differential = compare(control, probe)
        if differential is None or not await self._confirmed(target, value, marker, differential):
            return None
        return build_header_finding(flow, header, marker, differential)

    async def _confirmed(
        self, target: InjectionPoint, value: str, marker: str, differential: Differential
    ) -> bool:
        """Whether the differential holds: immediately with ``fast``, on a second round otherwise.

        The depth this run actually executes at decides: ``deep`` (and a manual ``hunt``)
        run as ``standard``, so they confirm too.
        """
        if runs_as(self._config.depth) != "standard":
            return True
        again = await self._observe(target, value, f"{value}{marker}", marker)
        return again is not None and differential.repeated(again)

    async def _cache_signal(self, flow: Flow) -> Finding | None:
        """Send the captured request twice unchanged and report a divergence a cache served."""
        if self.cache_requests == 0:
            return None
        key = cache_key(flow)
        if key in self._probes:
            return None
        if self._sent + self.cache_requests > self._config.max_requests_per_flow:
            self._capped = True  # the flow's budget cannot hold the cache pair
            return None
        self._probes.add(key)
        target = point_for_flow(flow, "", "", HEADER_LOCATION)
        first = await self._observe_cache(target)
        second = await self._observe_cache(target)
        if first is None or second is None:
            return None
        divergence = compare_cache(first, second)
        if divergence is None:
            return None
        repeated = await self._cache_repeated(divergence, target)
        return build_cache_finding(flow, divergence, repeated=repeated)

    async def _cache_repeated(self, divergence: CacheDivergence, target: InjectionPoint) -> bool:
        """Send a second identical pair and say whether it diverged the same way."""
        third = await self._observe_cache(target)
        fourth = await self._observe_cache(target)
        if third is None or fourth is None:
            return False
        again = compare_cache(third, fourth)
        return again is not None and divergence.repeated(again)

    async def _observe(
        self, point: InjectionPoint, first: str, second: str, marker: str
    ) -> Observation | None:
        """Send one duplicated-header round and summarise it (``None`` when nothing came back)."""
        self._sent += 1
        response = await self._replayer.replay(
            point, duplicate_header_payload(point.name, first, second)
        )
        if response is None:
            return None
        return observe(response, marker)

    async def _observe_cache(self, point: InjectionPoint) -> CacheObservation | None:
        """Send the captured request unchanged and summarise it (``None`` when nothing came back)."""
        self._sent += 1
        response = await self._replayer.replay(point, unchanged_payload())
        if response is None:
            return None
        return observe_cache(response)
