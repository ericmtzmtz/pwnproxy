"""The four-factor score and the fixed table that turns it into a severity (7.2-7.3).

The scorer is the part of the product a client will argue with, so the tests pin the
properties the design promises rather than the arithmetic of one example:

* a reachable identifier scores strictly higher than a random one;
* an undeclared environment can never publish ``critical``;
* development stays ``low`` when nothing sensitive leaked;
* the same factors give the same number and the same band, twice;
* a band only changes at its threshold — one point below is still the lower band.

The exact points live in :mod:`pwnproxy.shared.scan.impact.scoring` and the README documents
them, so a change there is a product decision that has to touch both.
"""

from __future__ import annotations

import json

import pytest

from pwnproxy.shared.scan.impact import (
    CLASS_WEIGHTS,
    ENVIRONMENT_WEIGHT,
    OBJECT_POINTS,
    SEVERITY_RULE,
    assess,
    detect,
    ease_of,
    object_scope,
    sensitivity_of,
    severity_for_score,
)

PAN_AND_IBAN = json.dumps(
    {"card": "4111 1111 1111 1111", "iban": "GB82 WEST 1234 5698 7654 32", "owner": "ana@client.test"}
)
SEQ = "8812"
UUID4 = "9f8b1c2d-3e4f-4a5b-8c9d-0e1f2a3b4c5d"


def _score(body: str, *, object_value: str = SEQ, environment: str = "prod", refresh: str = "none"):
    return assess(
        object_value=object_value,
        confidence="confirmed",
        refresh=refresh,
        report=detect(body),
        environment=environment,
    )


def test_a_sequential_identifier_scores_strictly_higher_than_a_random_uuid():
    sequential = _score('{"order":"8812","total":100}', object_value=SEQ)
    random = _score('{"order":"8812","total":100}', object_value=UUID4)

    assert (
        sequential.score > random.score,
        (sequential.score, sequential.severity),
        (random.score, random.severity),
        sequential.breakdown["factors"]["object_scope"]["value"],
        random.breakdown["factors"]["object_scope"]["value"],
    ) == (True, (45, "medium"), (25, "low"), "sequential", "opaque")


def test_an_undeclared_environment_never_publishes_critical():
    production = _score(PAN_AND_IBAN, environment="prod")
    unknown = _score(PAN_AND_IBAN, environment="unknown")

    assert (
        (production.severity, production.score),
        (unknown.breakdown["table_severity"], unknown.breakdown["capped_by"]),
        (unknown.severity, unknown.score),
    ) == (
        ("critical", 82),
        ("critical", "environment:unknown"),
        ("high", 82),
    )


def test_production_with_sensitive_pii_and_a_sequential_object_is_critical():
    result = _score(PAN_AND_IBAN, environment="prod")

    assert (
        result.severity,
        result.score,
        result.breakdown["factors"]["sensitivity"]["value"],
        result.breakdown["factors"]["object_scope"]["value"],
        result.breakdown["factors"]["environment"]["value"],
    ) == ("critical", 82, "pan", "sequential", "prod")


def test_development_without_pii_stays_low():
    result = _score('{"order":"8812","created":"2026-11-22T10:00:00Z"}', environment="dev")

    assert (
        result.severity,
        result.score,
        result.breakdown["factors"]["sensitivity"]["points"],
        result.breakdown["factors"]["sensitivity"]["value"],
    ) == ("low", 18, 0, "none")


def test_the_same_factors_produce_the_same_score_and_severity_in_two_runs():
    first = _score(PAN_AND_IBAN, environment="staging")
    second = _score(PAN_AND_IBAN, environment="staging")

    assert (first.score, first.severity, first.breakdown) == (
        second.score,
        second.severity,
        second.breakdown,
    )
    assert json.dumps(first.breakdown, sort_keys=True) == json.dumps(second.breakdown, sort_keys=True)


def test_a_score_one_point_below_a_threshold_stays_in_the_lower_band():
    assert [severity_for_score(score) for score in (29, 30, 59, 60, 79, 80)] == [
        "low",
        "medium",
        "medium",
        "high",
        "high",
        "critical",
    ]


@pytest.mark.parametrize("score", [-10, 0, 100, 140])
def test_a_score_outside_the_range_is_clamped_instead_of_rejected(score):
    assert severity_for_score(score) in {"low", "critical"}


def test_the_predominant_class_weighs_more_than_volume_and_breadth_combined():
    report = detect(PAN_AND_IBAN)
    points, predominant = sensitivity_of(report)

    assert (predominant, points, CLASS_WEIGHTS["pan"]) == (
        "pan",
        min(40, CLASS_WEIGHTS["pan"] + 2),
        35,
    )


def test_volume_adds_points_without_passing_the_factor_ceiling():
    many = json.dumps({"cards": ["4111 1111 1111 1111"] * 30})

    assert sensitivity_of(detect(many)) == (40, "pan")


def test_a_refreshed_credential_lowers_the_ease_factor():
    fresh = _score('{"order":"8812"}')
    refreshed = _score('{"order":"8812"}', refresh="refreshed")

    assert (
        refreshed.breakdown["factors"]["ease"],
        fresh.breakdown["factors"]["ease"],
        refreshed.score < fresh.score,
    ) == (
        {"value": "requires-precondition", "points": 12, "max": 20},
        {"value": "confirmed", "points": 20, "max": 20},
        True,
    )


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("8812", "sequential"),
        (UUID4, "opaque"),
        ("9f8b1c2e-3e4f-1a5b-8c9d-0e1f2a3b4c5d", "guessable"),
        ("a1b2c3d4", "guessable"),
        ("order-42", "guessable"),
        ("a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6", "opaque"),
        ("", "not_applicable"),
    ],
)
def test_the_object_identifier_is_classified_by_shape(value, expected):
    assert object_scope(value) == expected


@pytest.mark.parametrize(
    ("confidence", "refresh", "expected"),
    [
        ("confirmed", "none", "confirmed"),
        ("confirmed", "refreshed", "requires-precondition"),
        ("inferred", "none", "inferred"),
    ],
)
def test_the_ease_factor_follows_the_confidence_and_the_refresh(confidence, refresh, expected):
    assert ease_of(confidence, refresh) == expected


def test_the_breakdown_documents_the_four_factors_and_the_rule_version():
    breakdown = _score(PAN_AND_IBAN).breakdown

    assert (
        breakdown["rule"],
        breakdown["thresholds"],
        sorted(breakdown["factors"]),
        {name: factor["points"] for name, factor in breakdown["factors"].items() if "points" in factor},
        breakdown["factors"]["environment"],
        breakdown["raw_points"],
        breakdown["score"],
    ) == (
        SEVERITY_RULE,
        {"critical": 80, "high": 60, "medium": 30, "low": 0},
        ["ease", "environment", "object_scope", "sensitivity"],
        {
            "ease": 20,
            "object_scope": OBJECT_POINTS["sequential"],
            "sensitivity": 37,
        },
        {"value": "prod", "weight": ENVIRONMENT_WEIGHT["prod"], "max_severity": "critical"},
        82,
        82,
    )
