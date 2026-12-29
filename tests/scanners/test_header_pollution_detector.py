"""Header pollution and cache poisoning, header by header.

Every test here drives the **real detector** against a scripted target
(:mod:`tests.scanners._fake_replayer`): the fake replaces the network, so the transform
that would go on the wire, the rounds that were sent, the cache pair and the limit that
was respected are all observable.

The expected values come from the spec, not from the code: a reflected marker is
``inferred``/``low``; two different answers to the same request behind a cache are
``web-cache-poisoning``/``medium``/``inferred`` when the divergence repeats and only
``tentative``/``low`` when it does not; a header outside the configured list is never
probed; ``fast`` omits both the confirmation round and the cache step.
"""

from __future__ import annotations

import dataclasses
import string
from typing import Any

import pytest

from pwnproxy.plugins.core.base import PluginContext
from pwnproxy.plugins.scanners.header_pollution import (
    DEFAULT_POLLUTE_HEADERS,
    PLUGIN_NAME,
    TECHNIQUES,
)
from pwnproxy.plugins.scanners.header_pollution.detector import (
    HeaderPollutionDetector,
    candidates,
    default_marker,
)
from pwnproxy.plugins.scanners.header_pollution.finding import CACHE_TECHNIQUE, HEADER_TECHNIQUE
from pwnproxy.plugins.scanners.header_pollution.plugin import (
    HeaderPollutionPlugin,
    canonical_headers,
)
from pwnproxy.shared.models import Flow
from pwnproxy.shared.scan.finding import Finding
from pwnproxy.shared.scan.pollution.config import PollutionConfig
from pwnproxy.shared.scan.probe_memory import ProbeMemory

from ._fake_replayer import (
    FakeReplayer,
    IgnoresDuplicates,
    ReflectsSecondValue,
    Responder,
    ScriptedTarget,
    SilentTarget,
    UnstableReflection,
)

#: Fixed marker so the evidence line can be asserted literally.
MARKER = "hpMARKER1"

#: Characters a marker may use: letters and digits only, nothing a request splits on.
INERT = frozenset(string.ascii_letters + string.digits)

#: What a cache in front of the target says (Age and X-Cache).
CACHED = {"age": "3", "x-cache": "HIT"}

#: Headers of the captured flow of most tests: one candidate (Host) and one that is not.
CAPTURED = {"host": "lab.test", "accept": "text/html"}


@pytest.fixture
def config_dir(tmp_path, monkeypatch):
    """Point the settings store at a throwaway directory for this test."""
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(tmp_path))
    return tmp_path


def _flow(url: str = "https://lab.test/report", **overrides: Any) -> Flow:
    values: dict[str, Any] = {
        "id": "flow-1",
        "method": "GET",
        "url": url,
        "request_headers": dict(CAPTURED),
    }
    values.update(overrides)
    return Flow(**values)


def _detector(
    responder: Responder,
    *,
    depth: str = "standard",
    limit: int = 10,
    headers: tuple[str, ...] = DEFAULT_POLLUTE_HEADERS,
    marker: str | None = MARKER,
    probes: ProbeMemory | None = None,
) -> tuple[HeaderPollutionDetector, FakeReplayer]:
    replayer = FakeReplayer(responder)
    config = PollutionConfig(depth=depth, max_requests_per_flow=limit, pollute_headers=headers)
    detector = HeaderPollutionDetector(
        replayer,
        config=config,
        marker_factory=(lambda: marker) if marker is not None else default_marker,
        probes=probes,
    )
    return detector, replayer


async def _scan(detector: HeaderPollutionDetector, flow: Flow) -> list[Finding]:
    return [finding async for finding in detector.scan(flow)]


def _payload_of(findings: list[Finding]) -> list[dict[str, Any]]:
    """The findings as dicts without the clock field (a value no test can predict)."""
    return [
        {key: value for key, value in dataclasses.asdict(finding).items() if key != "timestamp"}
        for finding in findings
    ]


@pytest.mark.asyncio
async def test_a_duplicated_header_reflected_in_the_body_is_published():
    detector, replayer = _detector(ReflectsSecondValue())

    findings = await _scan(detector, _flow())

    assert _payload_of(findings) == [
        {
            "scanner": PLUGIN_NAME,
            "url": "https://lab.test/report",
            "method": "GET",
            "param_name": "Host",
            "param_location": "header",
            "technique": "header-pollution",
            "severity": "low",
            "confidence": "inferred",
            "payload": "Host: <value>; Host: <value>hpMARKER1",
            "evidence": (
                "Header 'Host' (header) was sent twice and the response changed: the server "
                "used the last value. Observed: the response body changed, the marker "
                "'hpMARKER1' appeared in the body."
            ),
            "extra": {},
            "request_data": None,
            "response_data": None,
        }
    ]
    # The cache pair goes first (the captured request, unchanged), then the three rounds.
    assert [(call.kind, call.name) for call in replayer.calls] == [
        ("unchanged", ""),
        ("unchanged", ""),
        ("duplicate-header", "Host"),
        ("duplicate-header", "Host"),
        ("duplicate-header", "Host"),
    ]
    assert [call.second for call in replayer.calls[2:]] == [
        "lab.test",
        "lab.testhpMARKER1",
        "lab.testhpMARKER1",
    ]


@pytest.mark.asyncio
async def test_two_identical_replays_that_diverge_the_same_way_twice_are_poisoning():
    target = ScriptedTarget([
        (200, "cached for ana", CACHED),
        (200, "cached for bia", CACHED),
        (200, "cached for ana", CACHED),
        (200, "cached for bia", CACHED),
    ])
    detector, replayer = _detector(target, headers=())

    findings = await _scan(detector, _flow())

    assert _payload_of(findings) == [
        {
            "scanner": PLUGIN_NAME,
            "url": "https://lab.test/report",
            "method": "GET",
            "param_name": "(cache key)",
            "param_location": "header",
            "technique": "web-cache-poisoning",
            "severity": "medium",
            "confidence": "inferred",
            "payload": "the captured request, sent twice with no transform",
            "evidence": (
                "Two identical replays of the captured request, both served through a cache "
                "(Age: 3, X-Cache: HIT), returned different responses: the response body "
                "changed. The cache key depends on something the client controls."
            ),
            "extra": {},
            "request_data": None,
            "response_data": None,
        }
    ]
    assert (len(replayer.calls), detector.requests_sent) == (4, 4)
    assert {call.kind for call in replayer.calls} == {"unchanged"}


@pytest.mark.asyncio
async def test_headers_outside_the_configured_list_are_never_probed():
    detector, replayer = _detector(
        ReflectsSecondValue(),
        depth="fast",
        headers=("X-Forwarded-Host",),
    )

    findings = await _scan(
        detector,
        _flow(request_headers={"host": "lab.test", "cookie": "session=abc", "user-agent": "qa"}),
    )

    # Host is captured, Cookie and User-Agent too, but none of them is in the list.
    assert (findings, replayer.calls, detector.requests_sent) == ([], [], 0)


@pytest.mark.asyncio
async def test_a_cache_divergence_that_does_not_repeat_is_only_tentative():
    target = ScriptedTarget([
        (200, "one", CACHED),
        (200, "two", CACHED),
        (200, "three", CACHED),
        (200, "three", CACHED),
    ])
    detector, replayer = _detector(target, headers=())

    findings = await _scan(detector, _flow())

    assert _payload_of(findings) == [
        {
            "scanner": PLUGIN_NAME,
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
                "pair of identical replays did not reproduce it, so this is a weak signal for "
                "review, not a confirmed cache defect (cache headers seen: Age: 3, X-Cache: HIT)."
            ),
            "extra": {},
            "request_data": None,
            "response_data": None,
        }
    ]
    assert (len(replayer.calls), detector.requests_sent) == (4, 4)


@pytest.mark.asyncio
@pytest.mark.parametrize("in_response_header", [False, True])
async def test_a_marker_reflected_in_the_response_is_published(in_response_header: bool):
    detector, replayer = _detector(ReflectsSecondValue(in_response_header=in_response_header))

    findings = await _scan(detector, _flow())

    body_echo = "the response body changed, " if not in_response_header else ""
    where = "a response header" if in_response_header else "the body"
    assert [finding.evidence for finding in findings] == [
        "Header 'Host' (header) was sent twice and the response changed: the server used the "
        f"last value. Observed: {body_echo}the marker 'hpMARKER1' appeared in {where}."
    ]
    assert [finding.param_name for finding in findings] == ["Host"]
    assert len(replayer.calls) == 5


@pytest.mark.asyncio
async def test_a_page_that_changes_on_every_request_is_not_published():
    detector, replayer = _detector(UnstableReflection())

    findings = await _scan(detector, _flow())

    # Three rounds of the header (the confirmation saw a different page) and the cache pair.
    assert (findings, len(replayer.calls)) == ([], 5)


@pytest.mark.asyncio
async def test_a_header_that_does_not_change_the_response_is_not_reported():
    detector, replayer = _detector(IgnoresDuplicates())

    findings = await _scan(detector, _flow())

    assert (findings, len(replayer.calls), detector.requests_sent) == ([], 4, 4)


@pytest.mark.asyncio
async def test_fast_depth_skips_the_confirmation_round_and_the_cache_step():
    fast, fast_replayer = _detector(ReflectsSecondValue(), depth="fast")
    standard, standard_replayer = _detector(ReflectsSecondValue(), depth="standard")

    fast_findings = await _scan(fast, _flow())
    standard_findings = await _scan(standard, _flow())

    assert (
        len(fast_findings),
        [call.kind for call in fast_replayer.calls],
        len(standard_findings),
        len(standard_replayer.calls),
    ) == (1, ["duplicate-header", "duplicate-header"], 1, 5)


@pytest.mark.asyncio
async def test_deep_depth_runs_the_standard_rounds_and_the_cache_step():
    """The stored ``deep`` is read back as written and the detector runs it as
    ``standard``: the cache pair and the confirmation round run, exactly as with
    ``standard``.
    """
    deep_replayer = FakeReplayer(ReflectsSecondValue())
    deep = HeaderPollutionDetector(
        deep_replayer,
        config=PollutionConfig.from_plugin_config(
            {"depth": "deep", "pollute_headers": list(DEFAULT_POLLUTE_HEADERS)}
        ),
        marker_factory=lambda: MARKER,
    )
    standard, standard_replayer = _detector(ReflectsSecondValue(), depth="standard")

    deep_findings = await _scan(deep, _flow())
    standard_findings = await _scan(standard, _flow())

    assert (
        len(deep_findings),
        [call.kind for call in deep_replayer.calls],
        len(standard_findings),
        len(standard_replayer.calls),
    ) == (
        1,
        ["unchanged", "unchanged", "duplicate-header", "duplicate-header", "duplicate-header"],
        1,
        5,
    )


@pytest.mark.asyncio
async def test_the_cache_step_sends_the_captured_request_unchanged():
    target = ScriptedTarget([(200, "same", CACHED), (200, "same", CACHED)])
    detector, replayer = _detector(target, headers=())

    findings = await _scan(detector, _flow())

    # A static cached page: the two answers are equal, so there is nothing to report and
    # no confirmation pair is sent.
    assert (findings, [call.kind for call in replayer.calls]) == (
        [],
        ["unchanged", "unchanged"],
    )
    assert replayer.calls[0].point.original_headers == CAPTURED


@pytest.mark.asyncio
async def test_a_dynamic_page_without_cache_headers_is_not_reported():
    target = ScriptedTarget([(200, "one", {}), (200, "two", {})])
    detector, replayer = _detector(target, headers=())

    findings = await _scan(detector, _flow())

    assert (findings, len(replayer.calls)) == ([], 2)


@pytest.mark.asyncio
async def test_the_request_limit_caps_the_replays_of_one_flow():
    captured = {"host": "lab.test", "x-forwarded-host": "a.test", "x-forwarded-for": "10.0.0.1"}
    detector, replayer = _detector(ReflectsSecondValue(), depth="fast", limit=3)

    findings = await _scan(detector, _flow(request_headers=captured))

    # Two replays per header and a limit of three: one header is tested, the next is not
    # started at all (no half test on the wire).
    assert (len(findings), len(replayer.calls), detector.requests_sent) == (1, 2, 2)


@pytest.mark.asyncio
async def test_the_cache_step_is_skipped_when_it_does_not_fit_the_limit():
    detector, replayer = _detector(ReflectsSecondValue(), limit=3)

    findings = await _scan(detector, _flow())

    # Four replays do not fit in three, so the cache pair is not started; the header round
    # (three replays) does fit and is reported.
    assert (len(findings), [call.kind for call in replayer.calls]) == (
        1,
        ["duplicate-header", "duplicate-header", "duplicate-header"],
    )


@pytest.mark.asyncio
async def test_a_silent_target_publishes_nothing():
    detector, replayer = _detector(SilentTarget())

    findings = await _scan(detector, _flow())

    assert (findings, len(replayer.calls), detector.requests_sent) == ([], 4, 4)


def test_the_emitted_techniques_are_the_advertised_ones():
    assert (HEADER_TECHNIQUE, CACHE_TECHNIQUE) == TECHNIQUES


@pytest.mark.asyncio
async def test_a_header_already_probed_is_not_probed_again_by_the_next_flow():
    detector, replayer = _detector(ReflectsSecondValue(), headers=("X-Forwarded-Host",))
    captured = {"host": "lab.test", "x-forwarded-host": "a.test"}

    first = await _scan(detector, _flow(request_headers=dict(captured)))
    calls_after_the_first = list(replayer.calls)
    second = await _scan(detector, _flow(request_headers=dict(captured)))

    # The cache pair (two unchanged replays that agree, so no confirmation pair) plus the
    # three rounds of the header; the second flow repeats the endpoint and the header, so
    # it costs no request at all.
    assert (
        [finding.param_name for finding in first],
        len(calls_after_the_first),
        second,
        replayer.calls,
        detector.requests_sent,
    ) == (["X-Forwarded-Host"], 5, [], calls_after_the_first, 0)


@pytest.mark.asyncio
async def test_the_cache_step_is_not_repeated_for_the_same_endpoint():
    target = ScriptedTarget([
        (200, "cached for ana", CACHED),
        (200, "cached for bia", CACHED),
        (200, "cached for ana", CACHED),
        (200, "cached for bia", CACHED),
    ])
    detector, replayer = _detector(target, headers=())

    first = await _scan(detector, _flow())
    second = await _scan(detector, _flow("https://lab.test/report?page=2"))

    # The scripted target raises if a fifth request ever arrives: the pair is sent once.
    assert (
        [finding.technique for finding in first],
        len(replayer.calls),
        second,
        len(detector.probes),
    ) == (["web-cache-poisoning"], 4, [], 1)


@pytest.mark.asyncio
async def test_a_shared_memory_is_the_same_memory_for_two_detectors():
    probes = ProbeMemory()
    target = ScriptedTarget([(200, "same", CACHED), (200, "same", CACHED)])
    first, first_replayer = _detector(target, headers=(), probes=probes)
    await _scan(first, _flow())
    second, second_replayer = _detector(target, headers=(), probes=probes)

    findings = await _scan(second, _flow())

    assert (
        findings,
        second_replayer.calls,
        len(first_replayer.calls),
        second.probes is probes,
    ) == ([], [], 2, True)


def test_only_configured_and_captured_headers_are_candidates():
    flow = _flow(
        request_headers={
            "Host": "lab.test",
            "x-forwarded-host": "a.test",
            "x-forwarded-for": "10.0.0.1",
            "cookie": "session=abc",
        }
    )

    assert candidates(flow, DEFAULT_POLLUTE_HEADERS) == [
        ("Host", "lab.test"),
        ("X-Forwarded-Host", "a.test"),
        ("X-Forwarded-For", "10.0.0.1"),
    ]
    assert candidates(flow, ("x-forwarded-host",)) == [("x-forwarded-host", "a.test")]
    assert candidates(flow, ()) == []


def test_the_marker_is_random_and_inert():
    markers = [default_marker() for _ in range(20)]

    assert (
        len(set(markers)),
        all(set(marker) <= INERT for marker in markers),
        all(marker.startswith("hp") and len(marker) == 10 for marker in markers),
    ) == (20, True, True)


def test_pollute_headers_is_validated_and_keeps_the_configured_order():
    assert canonical_headers(["x-forwarded-for", "Host", "X-Forwarded-For"]) == (
        "X-Forwarded-For",
        "Host",
    )


@pytest.mark.parametrize(
    ("raw", "message"),
    [
        (["X-Custom"], "invalid pollute_headers entry 'X-Custom' - expected one of Host"),
        ("Host", "invalid pollute_headers - expected a list of header names"),
    ],
)
def test_a_header_outside_the_allowed_set_is_refused(raw: Any, message: str):
    with pytest.raises(ValueError) as error:
        canonical_headers(raw)

    assert message in str(error.value)


@pytest.mark.asyncio
async def test_the_plugin_builds_the_detector_from_its_configuration(config_dir):
    plugin = HeaderPollutionPlugin(
        context=PluginContext(config={"depth": "fast", "pollute_headers": ["x-forwarded-host"]})
    )

    await plugin.on_load()

    assert (
        isinstance(plugin.detector, HeaderPollutionDetector),
        plugin.detector.round_requests,
        plugin.detector.cache_requests,
        plugin.config_read()["pollute_headers"],
    ) == (True, 2, 0, ["X-Forwarded-Host"])
    await plugin.on_unload()
