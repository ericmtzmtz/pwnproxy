"""The four-factor impact score of a confirmed cell (design D9, task 7.2).

Four explicit factors, integer points each, one multiplication and one band lookup:

========================  ==========================================================
factor                    what it measures and how it is scored
========================  ==========================================================
``object_scope``          how reachable the object is: ``sequential`` 25,
                          ``guessable`` 15 (short slug, UUID v1),
                          ``not_applicable`` 15 (function-level access, no object
                          to guess), ``opaque`` 5 (random UUID)
``ease``                  how directly the attacker got there: ``confirmed`` 20,
                          ``requires-precondition`` 12 (the credential had to be
                          refreshed mid-cell), ``inferred`` 5
``sensitivity``           personal data found in the response: the weight of the
                          most sensitive class (``credential_material`` and ``pan``
                          35, ``national_id`` 30, ``iban`` 28, ``address`` 18,
                          ``phone`` 12, ``email`` 10), plus 5 when the body carries
                          25 matches or more (3 from 5), plus 2 for a second class;
                          capped at 40
``environment``         ``prod`` full weight, ``staging`` 70 %, ``dev`` 40 %,
                          ``unknown`` full weight but capped at ``high`` by
                          :mod:`pwnproxy.shared.scan.impact.severity` — an undeclared
                          environment neither inflates nor deflates the score, and
                          the ceiling stops it from claiming ``critical``
========================  ==========================================================

``score = round_half_up((object + ease + sensitivity) × environment / 100)``, an
integer between 0 and 100, so the same cell always produces the same number: no
clock, no randomness, no model (scenario ``reproducibilidad-del-mapeo``).

The whole breakdown — the four factor values, their points, the predominant PII
class and the band table — travels in ``extra["pro"]["severity"]`` so the operator
can re-derive the number, change the environment and see what moves (scenario
``desglose-presente-en-el-finding``).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from pwnproxy.shared.scan.impact import pii
from pwnproxy.shared.scan.impact.severity import (
    ENVIRONMENT_CAPS,
    SCORE_THRESHOLDS,
    SEVERITY_RULE,
    apply_cap,
    severity_for_score,
)

#: Points of the object-identifier factor.
OBJECT_POINTS: dict[str, int] = {
    "sequential": 25,
    "guessable": 15,
    "not_applicable": 15,
    "opaque": 5,
}

#: Points of the exploitation-ease factor.
EASE_POINTS: dict[str, int] = {
    "confirmed": 20,
    "requires-precondition": 12,
    "inferred": 5,
}

#: Weight of each PII class in the sensitivity factor.
CLASS_WEIGHTS: dict[str, int] = {
    "credential_material": 35,
    "pan": 35,
    "national_id": 30,
    "iban": 28,
    "address": 18,
    "phone": 12,
    "email": 10,
}

#: Ceiling of the sensitivity factor.
MAX_SENSITIVITY = 40

#: ``(matches, extra points)``: volume adds points from the first threshold met.
VOLUME_STEPS: tuple[tuple[int, int], ...] = ((25, 5), (5, 3))

#: Extra points when the body carries more than one class of personal data.
BREADTH_POINTS = 2

#: Weight of each environment, in percent. ``unknown`` is neutral on purpose: the
#: uncertainty is expressed by the ceiling of :mod:`pwnproxy.shared.scan.impact.severity`,
#: not by a discount that would quietly deflate a real leak.
ENVIRONMENT_WEIGHT: dict[str, int] = {"prod": 100, "staging": 70, "dev": 40, "unknown": 100}

#: What a random (v4) UUID looks like: an opaque identifier.
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

#: A time-based (v1) UUID: guessable, because its shape leaks the moment it was made.
_UUID_V1 = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-1[0-9a-f]{3}-")

#: A short hexadecimal key: guessable by enumeration long before 2**128 tries.
_SHORT_HEX = re.compile(r"^[0-9a-f]{4,15}$")


@dataclass(frozen=True)
class ImpactAssessment:
    """Score of one cell and the breakdown that explains it.

    Attributes:
        score: Impact score, ``0-100``.
        severity: Published severity, after the environment ceiling.
        breakdown: JSON-ready ``extra["pro"]["severity"]``.
    """

    score: int
    severity: str
    breakdown: dict[str, Any]


def object_scope(value: str) -> str:
    """Classify the object identifier the cell reaches for.

    Args:
        value: Identifier taken from the flow's path (``""`` on a function-level
            cell, which has no object to guess).

    Returns:
        ``sequential``, ``guessable``, ``opaque`` or ``not_applicable``.
    """
    if not value:
        return "not_applicable"
    if value.isdigit():
        return "sequential"
    lowered = value.lower()
    if _UUID_V1.match(lowered):
        return "guessable"
    if _UUID.match(lowered):
        return "opaque"
    if len(lowered) < 16 and _SHORT_HEX.match(lowered):
        return "guessable"
    if len(value) <= 8 and any(character.isdigit() for character in value):
        return "guessable"
    return "opaque"


def ease_of(confidence: str, refresh: str) -> str:
    """Classify how directly the attacker reached the data.

    Args:
        confidence: ``confirmed`` or ``inferred`` (a cell that only matches shape).
        refresh: ``none``, ``refreshed`` or ``failed`` — a refreshed credential means
            the attacker needed a previous step to get in.

    Returns:
        ``confirmed``, ``requires-precondition`` or ``inferred``.
    """
    if confidence != "confirmed":
        return "inferred"
    if refresh == "refreshed":
        return "requires-precondition"
    return "confirmed"


def sensitivity_of(report: pii.PiiReport) -> tuple[int, str]:
    """Points of the data-sensitivity factor and its predominant class.

    Args:
        report: Masked PII classification of the attacker's response.

    Returns:
        The points (``0`` when there is no PII, never a minimum) and the class that
        weighed the most (``"none"`` when nothing was found).
    """
    if not report.classes:
        return 0, "none"
    predominant = max(report.classes, key=lambda name: (CLASS_WEIGHTS.get(name, 0), -pii.PII_CLASSES.index(name)))
    points = CLASS_WEIGHTS.get(predominant, 0)
    total = report.total
    for threshold, bonus in VOLUME_STEPS:
        if total >= threshold:
            points += bonus
            break
    if len(report.classes) > 1:
        points += BREADTH_POINTS
    return min(MAX_SENSITIVITY, points), predominant


def assess(
    *,
    object_value: str,
    confidence: str,
    refresh: str,
    report: pii.PiiReport,
    environment: str,
) -> ImpactAssessment:
    """Score one confirmed cell and map it to a severity.

    Args:
        object_value: Identifier of the object in the path (``""`` for BFLA).
        confidence: Verdict confidence of the cell.
        refresh: What the cell did with the attacker's credential.
        report: PII found in the attacker's response.
        environment: ``prod``/``staging``/``dev``/``unknown``; an unrecognised value
            is treated as ``unknown`` (the settings' safe default).

    Returns:
        Score, severity and the breakdown to store under ``extra["pro"]["severity"]``.
    """
    scope = object_scope(object_value)
    ease = ease_of(confidence, refresh)
    sensitivity, predominant = sensitivity_of(report)
    environment = environment if environment in ENVIRONMENT_WEIGHT else "unknown"
    raw = OBJECT_POINTS[scope] + EASE_POINTS[ease] + sensitivity
    score = (raw * ENVIRONMENT_WEIGHT[environment] + 50) // 100
    table_severity = severity_for_score(score)
    severity, cap = apply_cap(table_severity, environment)
    breakdown = {
        "value": severity,
        "score": score,
        "rule": SEVERITY_RULE,
        "thresholds": dict(SCORE_THRESHOLDS) | {"low": 0},
        "table_severity": table_severity,
        "capped_by": cap,
        "raw_points": raw,
        "factors": {
            "object_scope": {"value": scope, "points": OBJECT_POINTS[scope], "max": 25},
            "ease": {"value": ease, "points": EASE_POINTS[ease], "max": 20},
            "sensitivity": {
                "value": predominant,
                "points": sensitivity,
                "max": MAX_SENSITIVITY,
                "classes": dict(sorted(report.counts.items())),
            },
            "environment": {
                "value": environment,
                "weight": ENVIRONMENT_WEIGHT[environment],
                "max_severity": ENVIRONMENT_CAPS[environment],
            },
        },
    }
    return ImpactAssessment(score=score, severity=severity, breakdown=breakdown)
