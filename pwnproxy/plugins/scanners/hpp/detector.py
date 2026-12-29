"""The HPP differential: duplicate a parameter and watch who wins.

For every parameter of the captured request that a duplicate can be tested on - query
string and ``application/x-www-form-urlencoded`` body - the detector sends two rounds
through the core's replayer:

1. **control** - ``name=v&name=v``: the same value twice;
2. **probe** - ``name=v&name=vMARKER``: the captured value plus a random marker.

When the two responses are indistinguishable nothing is reported (the "control without
a differential" case). When they differ, the probe is repeated once (``standard``) and
the finding is only emitted if the second probe observed **exactly** the same thing: a
page with a nonce or a timestamp is never reported.

Limits are honoured before a round starts, so a flow can never exceed
``max_requests_per_flow`` replays - control, probe and confirmation all counted - and a
parameter whose round does not fit is not started at all instead of being left half
tested.

**One probe per endpoint and parameter, for as long as the plugin is loaded**: a
:class:`~pwnproxy.shared.scan.probe_memory.ProbeMemory` keyed by
``(origin, path, parameter, location)`` says whether this parameter of this endpoint was
already tried. The memory replaces the per-flow set a detector would reset on every
flow, so the same entry point reached by twenty flows - a polling transport, a page that
searches as you type - is probed once, and nothing is reported twice.

**Parameters of the protocol are not probed**: a flow whose path carries a
``socket.io``/``engine.io`` segment is skipped whole, because duplicating
``transport``/``sid``/``EIO`` breaks the transport's framing rather than testing the
application, and so is the ``_`` jQuery appends to bust caches. The rest of that flow's
parameters are still probed.

The marker is random and inert: ``pp`` plus eight hexadecimal characters. It carries no
quote, angle bracket, separator or space, so it cannot break out of the request it is
placed in and nothing about the target is exploited (this is a differential
observation, not an attack).
"""

from __future__ import annotations

import secrets
from collections.abc import AsyncIterator, Callable
from typing import Protocol

import httpx

from pwnproxy.plugins.scanners.hpp.finding import build_finding
from pwnproxy.shared.models import Flow
from pwnproxy.shared.scan.finding import Finding
from pwnproxy.shared.scan.params import InjectionPoint
from pwnproxy.shared.scan.params import extract as extract_parameters
from pwnproxy.shared.scan.pollution import messages
from pwnproxy.shared.scan.pollution.config import PollutionConfig
from pwnproxy.shared.scan.pollution.observation import (
    Differential,
    Observation,
    compare,
    observe,
)
from pwnproxy.shared.scan.pollution.transforms import duplicate_param_payload
from pwnproxy.shared.scan.probe_memory import ProbeMemory, probe_key
from pwnproxy.shared.scan.replayers.pollution import point_for_flow
from pwnproxy.shared.scan.run_depth import runs_as
from pwnproxy.shared.scan.urls import path_of

#: Content type whose body carries form parameters, the only body a duplicate applies to.
FORM_CONTENT_TYPE = "application/x-www-form-urlencoded"

#: Replays of one parameter: control + probe, plus the confirmation of ``standard``.
BASE_ROUND = 2

#: Path segments of a realtime transport.
#:
#: ``/socket.io/?EIO=4&transport=polling&sid=.`` is the polling channel of Socket.IO: its
#: parameters belong to Engine.IO, and a duplicated one makes the transport answer an error
#: about its own framing. That is a differential of the protocol, not of the application, so
#: no parameter of such a route is probed at all. Compared without regard to case, because
#: Express routes are case-insensitive by default.
PROTOCOL_PATH_SEGMENTS: tuple[str, ...] = ("socket.io", "engine.io")

#: Parameters every page carries to defeat caches, never to reach the application:
#: ``_`` is jQuery's cache-buster. They are not probed on any route.
CACHE_BUSTER_PARAMETERS: tuple[str, ...] = ("_",)


class ReplayClient(Protocol):
    """The slice of ``RequestReplayer`` this detector uses (the real one and the fake)."""

    async def replay(self, point: InjectionPoint, payload: str) -> httpx.Response | None:
        """Send ``point`` with the transform described by the JSON ``payload``."""
        ...


def default_marker() -> str:
    """Return a fresh marker: random, and inert in any request context."""
    return f"pp{secrets.token_hex(4)}"


def parameters(flow: Flow) -> list[InjectionPoint]:
    """Points of ``flow`` a duplicated parameter can be tested on.

    The extraction is the core's (``pwnproxy.shared.scan.params.extract``, a public
    module of the contract), filtered three times:

    * to the two locations where a repeated *name* is meaningful: the query string, and a
      body that is form-urlencoded. JSON and XML bodies are out (a repeated key there is a
      different defect), and so are cookies and headers - headers are the other scanner's
      job;
    * out, completely, for a flow whose path is a realtime transport
      (:data:`PROTOCOL_PATH_SEGMENTS`): its parameters belong to the protocol;
    * out, parameter by parameter, for the cache-busters of
      :data:`CACHE_BUSTER_PARAMETERS`, which are never an input of the application.

    Args:
        flow: Flow the core delivered to the plugin.

    Returns:
        The candidate points, in the order the core extracted them; empty for a transport
        route.
    """
    if _is_transport_route(flow.url):
        return []
    is_form = FORM_CONTENT_TYPE in _header(flow.request_headers, "content-type")
    return [
        point
        for point in extract_parameters(flow)
        if point.name
        and point.name not in CACHE_BUSTER_PARAMETERS
        and (point.location == "query" or (point.location == "body" and is_form))
    ]


def _is_transport_route(url: str) -> bool:
    """Whether ``url``'s path has a realtime-transport segment (:data:`PROTOCOL_PATH_SEGMENTS`)."""
    segments = {segment.lower() for segment in path_of(url).split("/")}
    return any(segment in segments for segment in PROTOCOL_PATH_SEGMENTS)


class HppDetector:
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
        """Replays one parameter needs: control + probe (+ confirmation).

        ``deep`` runs as ``standard``, so it confirms like ``standard`` does.
        """
        return BASE_ROUND if runs_as(self._config.depth) == "fast" else BASE_ROUND + 1

    def skip_reason(self, flow: Flow) -> str | None:
        """Why this flow sends nothing at all, in words, or ``None`` when it will run.

        The guards ``scan`` applies before its first request: a flow with no testable
        parameter, or one whose every parameter was already probed while the plugin stays
        loaded. The plugin records this as the scan's glass-box ``skip_reason``.
        """
        points = parameters(flow)
        if not points:
            return messages.no_testable_parameters()
        if all(
            probe_key(flow.url, "parameter", point.name, point.location) in self._probes
            for point in points
        ):
            return messages.parameters_already_probed()
        return None

    async def scan(self, flow: Flow) -> AsyncIterator[Finding]:
        """Test every parameter of ``flow`` and yield the deterministic differentials.

        A parameter of an endpoint already probed since the plugin was loaded is skipped
        without a request, and so is a parameter whose round does not fit the flow's
        budget - the two checks that keep a repeated navigation from re-spending the
        target's requests.

        Args:
            flow: Flow the core delivered to the plugin.

        Yields:
            One ``Finding`` per parameter whose differential is deterministic.
        """
        self._sent = 0
        self._capped = False
        for point in parameters(flow):
            key = probe_key(flow.url, "parameter", point.name, point.location)
            if key in self._probes:
                continue
            if self._sent + self.round_requests > self._config.max_requests_per_flow:
                self._capped = True  # the flow's budget cut the remaining parameters
                break
            self._probes.add(key)
            finding = await self._probe(flow, point)
            if finding is not None:
                yield finding

    async def _probe(self, flow: Flow, point: InjectionPoint) -> Finding | None:
        """Run the rounds of one parameter and decide whether it is a finding."""
        target = point_for_flow(flow, point.name, point.value, point.location)
        marker = self._marker_factory()
        control = await self._observe(target, point.value, point.value, "")
        probe = await self._observe(target, point.value, f"{point.value}{marker}", marker)
        if control is None or probe is None:
            return None
        differential = compare(control, probe)
        if differential is None or not await self._confirmed(target, point.value, marker, differential):
            return None
        return build_finding(flow, point, marker, differential)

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

    async def _observe(
        self, point: InjectionPoint, first: str, second: str, marker: str
    ) -> Observation | None:
        """Send one round and summarise it (``None`` when nothing came back)."""
        self._sent += 1
        response = await self._replayer.replay(
            point, duplicate_param_payload(point.name, first, second)
        )
        if response is None:
            return None
        return observe(response, marker)


def _header(headers: dict[str, str], name: str) -> str:
    """Case-insensitive header lookup (HTTP header names are case-insensitive)."""
    for key, value in headers.items():
        if key.lower() == name.lower():
            return value or ""
    return ""
