"""The HPP differential, parameter by parameter.

Every test here drives the **real detector** against a scripted target
(:mod:`tests.scanners._fake_replayer`): the fake replaces the network, so the transform
that would go on the wire, the rounds that were sent and the limit that was respected
are all observable.

The expected values come from the spec, not from the code: a determinist last-value
differential is ``inferred``/``low``, a stable answer is nothing at all, a page that
changes between identical requests is nothing at all, and the marker is a random inert
string (``pp`` + eight hexadecimal characters).
"""

from __future__ import annotations

import dataclasses
import string
from typing import Any

import pytest

from pwnproxy.plugins.scanners.hpp.detector import HppDetector, default_marker, parameters
from pwnproxy.plugins.scanners.hpp.plugin import HppPlugin
from pwnproxy.shared.models import Flow
from pwnproxy.shared.scan.finding import Finding
from pwnproxy.shared.scan.pollution.config import PollutionConfig
from pwnproxy.shared.scan.probe_memory import ProbeMemory

from ._fake_replayer import (
    FakeReplayer,
    IgnoresDuplicates,
    LastValueWins,
    Responder,
    SilentTarget,
    UnstableLastValueWins,
)

#: Fixed marker so the evidence line can be asserted literally.
MARKER = "ppMARKER1"

#: Characters a marker may use: letters and digits only, nothing a request splits on.
INERT = frozenset(string.ascii_letters + string.digits)


@pytest.fixture
def config_dir(tmp_path, monkeypatch):
    """Point the settings store at a throwaway directory for this test."""
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(tmp_path))
    return tmp_path


def _flow(url: str = "https://lab.test/search?q=7", **overrides: Any) -> Flow:
    values: dict[str, Any] = {"id": "flow-1", "method": "GET", "url": url, "request_headers": {}}
    values.update(overrides)
    return Flow(**values)


def _detector(
    responder: Responder,
    *,
    depth: str = "standard",
    limit: int = 10,
    marker: str | None = MARKER,
    probes: ProbeMemory | None = None,
) -> tuple[HppDetector, FakeReplayer]:
    replayer = FakeReplayer(responder)
    config = PollutionConfig(depth=depth, max_requests_per_flow=limit)
    detector = HppDetector(
        replayer,
        config=config,
        marker_factory=(lambda: marker) if marker is not None else default_marker,
        probes=probes,
    )
    return detector, replayer


async def _scan(detector: HppDetector, flow: Flow) -> list[Finding]:
    return [finding async for finding in detector.scan(flow)]


def _payload_of(findings: list[Finding]) -> list[dict[str, Any]]:
    """The findings as dicts without the clock field (a value no test can predict)."""
    return [
        {key: value for key, value in dataclasses.asdict(finding).items() if key != "timestamp"}
        for finding in findings
    ]


@pytest.mark.asyncio
async def test_a_deterministic_differential_is_published_once():
    detector, replayer = _detector(LastValueWins())

    findings = await _scan(detector, _flow())

    assert _payload_of(findings) == [
        {
            "scanner": "hpp",
            "url": "https://lab.test/search?q=7",
            "method": "GET",
            "param_name": "q",
            "param_location": "query",
            "technique": "parameter-pollution",
            "severity": "low",
            "confidence": "inferred",
            "payload": "q=<value>&q=<value>ppMARKER1",
            "evidence": (
                "Parameter 'q' (query) was sent twice and the response changed: the server used "
                "the last value. Observed: the response body changed, the marker 'ppMARKER1' "
                "appeared in the body."
            ),
            "extra": {},
            "request_data": None,
            "response_data": None,
        }
    ]
    assert [call.second for call in replayer.calls] == ["7", "7ppMARKER1", "7ppMARKER1"]


@pytest.mark.asyncio
async def test_the_control_without_a_differential_publishes_nothing():
    detector, replayer = _detector(IgnoresDuplicates())

    findings = await _scan(detector, _flow())

    # Both rounds were sent (the control and the probe), and neither is reported.
    assert (findings, [(call.first, call.second) for call in replayer.calls]) == (
        [],
        [("7", "7"), ("7", "7ppMARKER1")],
    )


@pytest.mark.asyncio
async def test_a_flow_without_parameters_sends_nothing():
    detector, replayer = _detector(LastValueWins())

    findings = await _scan(detector, _flow("https://lab.test/report"))

    assert (findings, replayer.calls, detector.requests_sent) == ([], [], 0)


@pytest.mark.asyncio
async def test_the_request_limit_caps_the_replays_of_one_flow():
    detector, replayer = _detector(LastValueWins(), limit=6)

    findings = await _scan(detector, _flow("https://lab.test/search?a=1&b=2&c=3&d=4"))

    # Three replays per parameter (control, probe, confirmation): two parameters fit.
    assert (len(findings), len(replayer.calls), detector.requests_sent) == (2, 6, 6)


@pytest.mark.asyncio
async def test_a_round_that_does_not_fit_the_limit_is_not_started():
    detector, replayer = _detector(LastValueWins(), limit=2)  # a standard round needs 3

    findings = await _scan(detector, _flow("https://lab.test/search?a=1&b=2"))

    assert (findings, replayer.calls) == ([], [])


@pytest.mark.asyncio
async def test_fast_depth_skips_the_confirmation_round():
    fast_detector, fast_replayer = _detector(LastValueWins(), depth="fast")
    standard_detector, standard_replayer = _detector(LastValueWins(), depth="standard")

    fast_findings = await _scan(fast_detector, _flow())
    standard_findings = await _scan(standard_detector, _flow())

    assert (
        len(fast_findings),
        len(fast_replayer.calls),
        len(standard_findings),
        len(standard_replayer.calls),
    ) == (1, 2, 1, 3)


@pytest.mark.asyncio
async def test_deep_depth_runs_the_same_rounds_as_standard():
    """The stored ``deep`` is read back as written and the detector runs it as
    ``standard``: the confirmation round runs, exactly as with ``standard``.
    """
    deep_replayer = FakeReplayer(LastValueWins())
    deep_detector = HppDetector(
        deep_replayer,
        config=PollutionConfig.from_plugin_config({"depth": "deep"}),
        marker_factory=lambda: MARKER,
    )
    standard_detector, standard_replayer = _detector(LastValueWins(), depth="standard")

    deep_findings = await _scan(deep_detector, _flow())
    standard_findings = await _scan(standard_detector, _flow())

    assert (
        len(deep_findings),
        len(deep_replayer.calls),
        len(standard_findings),
        len(standard_replayer.calls),
    ) == (1, 3, 1, 3)


@pytest.mark.asyncio
async def test_a_differential_that_does_not_repeat_is_not_published():
    detector, replayer = _detector(UnstableLastValueWins())

    findings = await _scan(detector, _flow())

    # The confirmation round observed a different page, so there is no differential.
    assert (findings, len(replayer.calls)) == ([], 3)


@pytest.mark.asyncio
async def test_a_silent_target_publishes_nothing():
    detector, replayer = _detector(SilentTarget())

    findings = await _scan(detector, _flow())

    assert (findings, len(replayer.calls)) == ([], 2)


@pytest.mark.asyncio
async def test_a_parameter_that_already_appeared_twice_is_tested_once():
    detector, replayer = _detector(LastValueWins())

    findings = await _scan(detector, _flow("https://lab.test/search?q=1&q=2"))

    assert (len(findings), [call.name for call in replayer.calls]) == (1, ["q", "q", "q"])


@pytest.mark.asyncio
async def test_a_form_parameter_is_tested_in_the_body():
    flow = _flow(
        "https://lab.test/login",
        method="POST",
        request_headers={"content-type": "application/x-www-form-urlencoded"},
        request_body=b"user=ana&next=%2Fhome",
    )
    detector, replayer = _detector(LastValueWins())

    findings = await _scan(detector, flow)

    assert [
        (finding.param_name, finding.param_location, finding.payload) for finding in findings
    ] == [
        ("user", "body", "user=<value>&user=<value>ppMARKER1"),
        ("next", "body", "next=<value>&next=<value>ppMARKER1"),
    ]
    assert [call.point.location for call in replayer.calls] == ["body"] * 6


def test_only_query_and_form_parameters_are_candidates():
    form = _flow(
        "https://lab.test/login?next=%2Fhome",
        method="POST",
        request_headers={"content-type": "application/x-www-form-urlencoded", "cookie": "session=abc"},
        request_body=b"user=ana&pass=x",
    )

    assert [(point.name, point.location) for point in parameters(form)] == [
        ("next", "query"),
        ("user", "body"),
        ("pass", "body"),
    ]


def test_a_json_body_is_not_a_candidate():
    flow = _flow(
        "https://lab.test/api/orders",
        method="POST",
        request_headers={"content-type": "application/json"},
        request_body=b'{"user": "ana", "page": 1}',
    )

    assert parameters(flow) == []


@pytest.mark.asyncio
async def test_the_marker_is_random_and_inert():
    markers = [default_marker() for _ in range(20)]

    assert (
        len(set(markers)),
        all(set(marker) <= INERT for marker in markers),
        all(marker.startswith("pp") and len(marker) == 10 for marker in markers),
    ) == (20, True, True)


@pytest.mark.asyncio
async def test_each_scan_uses_a_fresh_marker_on_the_wire():
    detector, replayer = _detector(LastValueWins(), marker=None)

    # Two scans, two endpoints: the same endpoint would be probed once, so the marker
    # comparison needs a second endpoint to reach the wire at all.
    await _scan(detector, _flow())
    await _scan(detector, _flow("https://lab.test/report?q=7"))

    first = replayer.calls[1].second.removeprefix("7")
    second = replayer.calls[4].second.removeprefix("7")
    assert (first != second, set(first) <= INERT, set(second) <= INERT) == (True, True, True)


@pytest.mark.asyncio
async def test_the_first_flow_of_an_endpoint_probes_and_publishes():
    detector, replayer = _detector(LastValueWins())

    findings = await _scan(detector, _flow())

    assert (
        [finding.param_name for finding in findings],
        [call.second for call in replayer.calls],
        len(detector.probes),
    ) == (["q"], ["7", "7ppMARKER1", "7ppMARKER1"], 1)


@pytest.mark.asyncio
async def test_a_flow_that_repeats_a_probe_sends_nothing_and_publishes_nothing():
    detector, replayer = _detector(LastValueWins())

    first = await _scan(detector, _flow())
    calls_after_the_first = list(replayer.calls)
    second = await _scan(detector, _flow("https://lab.test/search?q=9"))

    # Same origin, same path, same parameter and location: the second flow only changed the
    # captured value, which does not make it a new probe.
    assert (
        len(first),
        second,
        replayer.calls,
        detector.requests_sent,
        len(detector.probes),
    ) == (1, [], calls_after_the_first, 0, 1)


@pytest.mark.asyncio
async def test_the_same_path_on_another_origin_is_probed_again():
    detector, replayer = _detector(LastValueWins())

    await _scan(detector, _flow("https://lab.test/search?q=7"))
    findings = await _scan(detector, _flow("http://lab.test/search?q=7"))

    assert (len(findings), len(replayer.calls), len(detector.probes)) == (1, 6, 2)


@pytest.mark.asyncio
async def test_a_shared_memory_is_the_same_memory_for_two_detectors():
    probes = ProbeMemory()
    first, first_replayer = _detector(LastValueWins(), probes=probes)
    await _scan(first, _flow())
    second, second_replayer = _detector(LastValueWins(), depth="fast", probes=probes)

    findings = await _scan(second, _flow())

    assert (
        findings,
        second_replayer.calls,
        len(first_replayer.calls),
        second.probes is probes,
        len(probes),
    ) == ([], [], 3, True, 1)


@pytest.mark.asyncio
async def test_a_realtime_transport_route_is_never_probed():
    detector, replayer = _detector(LastValueWins())

    polling = await _scan(
        detector, _flow("https://lab.test/socket.io/?EIO=4&transport=polling&sid=abc")
    )
    shouted = await _scan(detector, _flow("https://lab.test/SOCKET.IO/x?sid=abc&transport=polling"))

    # The server would answer the duplicate differently (that is what the transport does
    # with a malformed frame), and nothing is sent anyway: the parameters are the
    # protocol's.
    assert ([polling, shouted], replayer.calls, detector.requests_sent) == ([[], []], [], 0)


@pytest.mark.asyncio
async def test_the_cache_buster_parameter_is_never_probed():
    detector, replayer = _detector(LastValueWins())

    findings = await _scan(detector, _flow("https://lab.test/search?q=7&_=1699999999"))

    assert (
        [finding.param_name for finding in findings],
        {call.name for call in replayer.calls},
    ) == (["q"], {"q"})


@pytest.mark.asyncio
async def test_writing_a_setting_rebuilds_the_detector_and_keeps_the_memory(config_dir):
    plugin = HppPlugin()
    await plugin.on_load()
    before = plugin.detector
    key = ("https://lab.test:8443", "/search", "parameter", "q", "query")
    plugin.probes.add(key)

    plugin.config_write({"depth": "fast"})

    after = plugin.detector
    assert (
        after is not None,
        after is not before,
        after.probes is plugin.probes,
        key in plugin.probes,
        after.round_requests,
    ) == (True, True, True, True, 2)
    await plugin.on_unload()


@pytest.mark.asyncio
async def test_reloading_the_plugin_empties_the_memory(config_dir):
    plugin = HppPlugin()
    await plugin.on_load()
    key = ("https://lab.test:8443", "/search", "parameter", "q", "query")
    plugin.probes.add(key)

    await plugin.on_unload()
    await plugin.on_load()

    assert (len(plugin.probes), key in plugin.probes, plugin.detector.probes is plugin.probes) == (
        0,
        False,
        True,
    )
    await plugin.on_unload()
