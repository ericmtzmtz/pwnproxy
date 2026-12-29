"""Glass-box coverage of the two pollution scanners.

Every plugin reports the scan's coverage through the core's accumulator: a flow with
nothing to test is ``skipped`` with the reason in words (never a silent no-op), a flow
that runs is ``ran`` with the real replays it sent and whether the flow's budget cut
it, and a flow that raised is ``failed`` with the error *type* only. The detectors
here are the real ones, wired to :mod:`tests.scanners._fake_replayer` exactly as their
own suites do - only the network is fake - and the plugins are the real ones, because
the recording lives in ``on_flow``.

The hunt half pins the config boundary: ``hunt`` loads only from a manual scan
(``manual_scan: True``), runs as every ``standard`` round with the hunt ceiling, is
refused anywhere else, and is never written to a settings file.
"""

from __future__ import annotations

from typing import Any

import pytest

from pwnproxy.plugins.core.base import PluginContext
from pwnproxy.plugins.core.config_schema import SchemaViolation
from pwnproxy.plugins.scanners.header_pollution import DEFAULT_POLLUTE_HEADERS
from pwnproxy.plugins.scanners.header_pollution.detector import HeaderPollutionDetector
from pwnproxy.plugins.scanners.header_pollution.plugin import HeaderPollutionPlugin
from pwnproxy.plugins.scanners.hpp.detector import HppDetector
from pwnproxy.plugins.scanners.hpp.plugin import HppPlugin
from pwnproxy.shared.models import Flow
from pwnproxy.shared.scan.pollution import messages
from pwnproxy.shared.scan.pollution.config import PollutionConfig
from pwnproxy.shared.scan.run_depth import HUNT_MAX_REQUESTS_PER_FLOW

from ._fake_replayer import (
    FakeReplayer,
    LastValueWins,
    ReflectsSecondValue,
)

#: The two plugins under test, and the headers list their config carries.
SCANNERS = (HppPlugin, HeaderPollutionPlugin)


@pytest.fixture
def config_dir(tmp_path, monkeypatch):
    """Point the settings store at a throwaway directory for this test."""
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(tmp_path))
    return tmp_path


def _plugin(plugin_class: type, **config: Any):
    return plugin_class(context=PluginContext(config=dict(config)))


def _flow(url: str, *, query: str | None = None, headers: dict[str, str] | None = None) -> Flow:
    """A captured flow as the core delivers it (query in wire form, headers as sent)."""
    return Flow(
        id="flow-1",
        method="GET",
        url=f"{url}?{query}" if query else url,
        request_headers=headers or {},
    )


def _wire(plugin, detector) -> None:
    """Swap the plugin's emitter for the fake one, keeping the counter contract."""
    fake = FakeReplayer(detector)
    plugin._replayer = fake
    return fake


# --- hpp ---------------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_hpp_reports_a_flow_with_nothing_testable_as_skipped(config_dir):
    plugin = _plugin(HppPlugin, depth="fast")
    await plugin.on_load()

    findings = [finding async for finding in plugin.on_flow(_flow("https://lab.test/report"))]

    assert (findings, plugin.take_coverage()) == (
        [],
        {
            "scanner": "hpp",
            "status": "skipped",
            "points_total": 0,
            "points_truncated": 0,
            "requests_sent": 0,
            "requests_failed": 0,
            "points": [],
            "capped": False,
            "skip_reason": messages.no_testable_parameters(),
            "error": None,
        },
    )
    await plugin.on_unload()


@pytest.mark.asyncio
async def test_hpp_reports_a_scanned_flow_as_ran_with_its_real_replays(config_dir):
    plugin = _plugin(HppPlugin)
    await plugin.on_load()
    # The real detector against a fake target: the plugin's recording is what is under
    # test here, the detector's own rounds are pinned by test_hpp_detector.py. The
    # counters come from the emitter (the fake keeps the contract), never from the
    # detector's own tally.
    fake = _wire(plugin, LastValueWins())
    plugin._detector = HppDetector(fake, config=PollutionConfig())

    findings = [
        finding async for finding in plugin.on_flow(_flow("https://lab.test/search", query="id=1"))
    ]

    assert (len(findings), plugin.take_coverage()) == (
        1,
        {
            "scanner": "hpp",
            "status": "ran",
            "points_total": 0,
            "points_truncated": 0,
            "requests_sent": 3,  # control + probe + confirmation, one standard round
            "requests_failed": 0,
            "points": [],
            "capped": False,
            "skip_reason": None,
            "error": None,
        },
    )
    await plugin.on_unload()


# --- header-pollution ---------------------------------------------------------------------


@pytest.mark.asyncio
async def test_header_pollution_reports_a_flow_with_no_candidate_headers_as_skipped(config_dir):
    plugin = _plugin(HeaderPollutionPlugin, depth="fast")
    await plugin.on_load()

    findings = [finding async for finding in plugin.on_flow(_flow("https://lab.test/report"))]

    assert (findings, plugin.take_coverage()) == (
        [],
        {
            "scanner": "header-pollution",
            "status": "skipped",
            "points_total": 0,
            "points_truncated": 0,
            "requests_sent": 0,
            "requests_failed": 0,
            "points": [],
            "capped": False,
            "skip_reason": messages.no_candidate_headers(),
            "error": None,
        },
    )
    await plugin.on_unload()


@pytest.mark.asyncio
async def test_header_pollution_reports_a_scanned_flow_as_ran_with_its_real_replays(config_dir):
    plugin = _plugin(HeaderPollutionPlugin, depth="fast")
    await plugin.on_load()
    fake = _wire(plugin, ReflectsSecondValue())
    plugin._detector = HeaderPollutionDetector(
        fake,
        config=PollutionConfig(
            depth="fast", pollute_headers=DEFAULT_POLLUTE_HEADERS
        ),
    )

    findings = [
        finding
        async for finding in plugin.on_flow(
            _flow("https://lab.test/report", headers={"X-Forwarded-Host": "lab.test"})
        )
    ]

    assert (len(findings), plugin.take_coverage()) == (
        1,
        {
            "scanner": "header-pollution",
            "status": "ran",
            "points_total": 0,
            "points_truncated": 0,
            "requests_sent": 2,  # control + probe; 'fast' has no confirmation and no cache step
            "requests_failed": 0,
            "points": [],
            "capped": False,
            "skip_reason": None,
            "error": None,
        },
    )
    await plugin.on_unload()


# --- the failure half: one flow raises, the scan says so ------------------------------------


class Explodes:
    """A target whose answer raises mid-scan (the exception carries request data)."""

    def __call__(self, sent: Any) -> Any:
        del sent
        raise RuntimeError("cookie=session=SECRET leaked into the message")


@pytest.mark.asyncio
async def test_a_flow_that_raises_is_failed_with_the_error_type_only(config_dir):
    plugin = _plugin(HppPlugin, depth="fast")
    await plugin.on_load()
    fake = _wire(plugin, Explodes())
    plugin._detector = HppDetector(fake, config=PollutionConfig(depth="fast"))

    findings = [
        finding
        async for finding in plugin.on_flow(_flow("https://lab.test/search", query="id=1"))
    ]
    coverage = plugin.take_coverage()

    assert findings == []
    assert (coverage["status"], coverage["error"], coverage["requests_sent"]) == (
        "failed",
        "RuntimeError",
        0,  # the failure path records the error type, not the flow's partial sends
    )
    # The message never reaches the report: it can carry request data.
    assert "SECRET" not in str(coverage)


@pytest.mark.asyncio
async def test_one_flow_failing_does_not_hide_the_flow_that_ran(config_dir):
    """The spec's two-things-at-once case: a flow runs, the next raises. The failed
    report keeps the points and requests the successful flow accumulated, so the
    result says both things: what ran (3 replays, 1 finding) and that a flow failed
    (``RuntimeError``).
    """
    plugin = _plugin(HppPlugin)
    await plugin.on_load()

    good = _wire(plugin, LastValueWins())
    plugin._detector = HppDetector(good, config=PollutionConfig())
    ran = [
        finding
        async for finding in plugin.on_flow(_flow("https://lab.test/search", query="id=1"))
    ]

    boom = _wire(plugin, Explodes())
    plugin._detector = HppDetector(boom, config=PollutionConfig())
    failed_flow = [
        finding
        async for finding in plugin.on_flow(_flow("https://lab.test/search", query="id=2"))
    ]
    coverage = plugin.take_coverage()

    assert len(ran) == 1 and failed_flow == []
    assert (coverage["status"], coverage["error"], coverage["requests_sent"]) == (
        "failed",
        "RuntimeError",
        3,  # the replays of the flow that ran, kept in the failed report
    )
    await plugin.on_unload()


# --- hunt: the manual-only depth -------------------------------------------------------------


@pytest.mark.parametrize("plugin_class", SCANNERS)
@pytest.mark.asyncio
async def test_a_manual_hunt_scan_loads_every_standard_round_with_the_hunt_ceiling(
    config_dir, plugin_class
):
    plugin = _plugin(plugin_class, depth="hunt", manual_scan=True)

    await plugin.on_load()

    assert (plugin.config_read()["depth"], plugin.config_read()["max_requests_per_flow"]) == (
        "standard",
        HUNT_MAX_REQUESTS_PER_FLOW,
    )
    await plugin.on_unload()


@pytest.mark.parametrize("plugin_class", SCANNERS)
@pytest.mark.asyncio
async def test_hunt_outside_a_manual_scan_is_refused_with_the_words_of_the_load_path(
    config_dir, plugin_class
):
    plugin = _plugin(plugin_class, depth="hunt")

    with pytest.raises(ValueError) as error:
        await plugin.on_load()

    assert str(error.value) == "invalid depth 'hunt' - expected one of fast, standard, deep"
    assert plugin.detector is None


@pytest.mark.parametrize("plugin_class", SCANNERS)
@pytest.mark.asyncio
async def test_hunt_is_never_written_to_a_settings_file(config_dir, plugin_class):
    plugin = _plugin(plugin_class, depth="hunt", manual_scan=True)
    await plugin.on_load()

    with pytest.raises(SchemaViolation):
        plugin.config_write({"depth": "hunt"})

    assert plugin.config_read()["depth"] == "standard"
    await plugin.on_unload()


@pytest.mark.parametrize("plugin_class", SCANNERS)
@pytest.mark.asyncio
async def test_a_manual_hunt_scan_wins_over_the_stored_depth(config_dir, plugin_class):
    stored = _plugin(plugin_class)
    stored.config_write({"depth": "fast"})  # stored before any load: the operator's choice
    reloaded = _plugin(plugin_class, depth="hunt", manual_scan=True)

    await reloaded.on_load()

    assert (reloaded.config_read()["depth"], reloaded.config_read()["max_requests_per_flow"]) == (
        "standard",
        HUNT_MAX_REQUESTS_PER_FLOW,
    )
    await reloaded.on_unload()


@pytest.mark.parametrize("plugin_class", SCANNERS)
@pytest.mark.asyncio
async def test_a_settings_write_after_hunt_normalises_the_ceiling_back_into_the_schema(
    config_dir, plugin_class
):
    plugin = _plugin(plugin_class, depth="hunt", manual_scan=True)
    await plugin.on_load()

    plugin.config_write({"depth": "standard"})

    assert plugin.config_read()["max_requests_per_flow"] == 10
    await plugin.on_unload()
