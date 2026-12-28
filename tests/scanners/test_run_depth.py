"""How the pollution scanners run each detection depth.

The depth vocabulary lives in the core (:mod:`pwnproxy.shared.scan.stage`); the rules
migrated here are the two the scanners share: ``deep`` runs as ``standard`` and ``hunt``
runs as ``standard`` with the hunt ceiling, and only a manual scan may ask for ``hunt``.
The expected values come from the spec, not from the code.
"""

from __future__ import annotations

import pytest

from pwnproxy.shared.scan import run_depth
from pwnproxy.shared.scan.pollution.config import (
    DEFAULT_MAX_REQUESTS_PER_FLOW,
    MAX_REQUESTS_CEILING,
    PollutionConfig,
)
from pwnproxy.shared.scan.stage import AUTO_SCAN_DEPTHS, MANUAL_SCAN_DEPTHS


def test_the_published_depths_are_the_cores_three():
    assert (run_depth.DEPTHS, run_depth.DEFAULT_DEPTH) == (AUTO_SCAN_DEPTHS, "standard")
    assert run_depth.DEPTHS == ("fast", "standard", "deep")


def test_hunt_is_a_manual_depth_the_published_schema_never_offers():
    assert run_depth.HUNT_DEPTH == "hunt"
    assert "hunt" not in run_depth.DEPTHS  # the schema's enum keeps its three values
    assert MANUAL_SCAN_DEPTHS == ("fast", "standard", "deep", "hunt")


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("fast", "fast"),
        ("standard", "standard"),
        ("DEEP", "deep"),  # stored and read back as written; running it is runs_as' job
        ("  Standard  ", "standard"),
    ],
)
def test_validate_depth_keeps_the_value_and_only_checks_membership(raw, expected):
    assert run_depth.validate_depth(raw) == expected


def test_an_unknown_depth_is_refused_with_the_words_of_the_load_path():
    with pytest.raises(ValueError) as error:
        run_depth.validate_depth("ultra")

    assert str(error.value) == "invalid depth 'ultra' - expected one of fast, standard, deep"


def test_a_manual_validator_accepts_hunt_and_names_the_four_depths_otherwise():
    assert run_depth.validate_depth("hunt", allow_hunt=True) == "hunt"
    assert run_depth.validate_depth("  HUNT  ", allow_hunt=True) == "hunt"

    with pytest.raises(ValueError) as error:
        run_depth.validate_depth("ultra", allow_hunt=True)

    assert str(error.value) == "invalid depth 'ultra' - expected one of fast, standard, deep, hunt"


def test_hunt_is_refused_wherever_hunt_is_not_allowed():
    with pytest.raises(ValueError) as error:
        run_depth.validate_depth("hunt")

    assert str(error.value) == "invalid depth 'hunt' - expected one of fast, standard, deep"


@pytest.mark.parametrize(
    ("depth", "expected"),
    [
        ("fast", "fast"),
        ("standard", "standard"),
        ("deep", "standard"),
        ("hunt", "standard"),
    ],
)
def test_deep_and_hunt_run_as_standard(depth, expected):
    assert run_depth.runs_as(depth) == expected


@pytest.mark.parametrize(
    ("config", "expected"),
    [
        (None, False),
        ({}, False),
        ({"manual_scan": True}, True),
        ({"manual_scan": False}, False),
        ({"manual_scan": "yes"}, False),  # only the core's True counts, never a truthy string
        ({"depth": "hunt"}, False),  # the depth alone never makes a scan manual
    ],
)
def test_is_manual_scan_is_the_cores_flag_and_nothing_else(config, expected):
    assert run_depth.is_manual_scan(config) is expected


def test_the_hunt_ceiling_is_the_published_one():
    assert run_depth.HUNT_MAX_REQUESTS_PER_FLOW == 100_000


def test_the_config_defaults_are_the_documented_ones():
    config = PollutionConfig.from_plugin_config(None)

    assert (config.depth, config.max_requests_per_flow, config.pollute_headers) == (
        "standard",
        DEFAULT_MAX_REQUESTS_PER_FLOW,
        (),
    )
    assert (DEFAULT_MAX_REQUESTS_PER_FLOW, MAX_REQUESTS_CEILING) == (10, 20)


def test_a_deep_config_stays_deep_until_the_detector_runs_it():
    config = PollutionConfig.from_plugin_config({"depth": "deep"})

    assert (config.depth, run_depth.runs_as(config.depth)) == ("deep", "standard")


def test_a_manual_hunt_runs_as_standard_with_the_hunt_ceiling():
    hunt = PollutionConfig.from_plugin_config({"depth": "hunt"}, allow_hunt=True)
    plain = PollutionConfig.from_plugin_config({})

    assert (hunt.depth, hunt.max_requests_per_flow) == ("standard", run_depth.HUNT_MAX_REQUESTS_PER_FLOW)
    assert (plain.depth, plain.max_requests_per_flow) == ("standard", DEFAULT_MAX_REQUESTS_PER_FLOW)


def test_the_run_config_refuses_hunt_without_a_manual_scan():
    with pytest.raises(ValueError) as error:
        PollutionConfig.from_plugin_config({"depth": "hunt", "manual_scan": True})

    assert str(error.value) == "invalid depth 'hunt' - expected one of fast, standard, deep"


@pytest.mark.parametrize("limit", [1, 10, 20])
def test_every_request_limit_inside_the_published_range_is_kept(limit):
    assert PollutionConfig.from_plugin_config({"max_requests_per_flow": limit}).max_requests_per_flow == limit


@pytest.mark.parametrize("limit", [0, 21, -1])
def test_a_request_limit_outside_the_published_range_is_refused(limit):
    with pytest.raises(ValueError) as error:
        PollutionConfig.from_plugin_config({"max_requests_per_flow": limit})

    assert str(error.value) == f"invalid max_requests_per_flow '{limit}' - expected 1..{MAX_REQUESTS_CEILING}"


def test_a_request_limit_that_is_not_a_number_is_refused():
    with pytest.raises(ValueError) as error:
        PollutionConfig.from_plugin_config({"max_requests_per_flow": "muchas"})

    assert str(error.value) == "invalid max_requests_per_flow 'muchas' - expected an integer"


def test_pollute_headers_keep_the_configured_order_deduplicated():
    config = PollutionConfig.from_plugin_config(
        {"pollute_headers": ["Host", "X-Forwarded-Host", "Host"]}
    )

    assert config.pollute_headers == ("Host", "X-Forwarded-Host")


def test_pollute_headers_must_be_a_list_of_names():
    with pytest.raises(ValueError) as error:
        PollutionConfig.from_plugin_config({"pollute_headers": "Host"})

    assert str(error.value) == (
        "invalid pollute_headers - expected a list of header names, got 'str'"
    )
