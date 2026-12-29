"""Impact of a confirmed cell: what leaked (PII) and how bad it is (severity).

Two independent pieces, both deterministic and local (design D9):

* :mod:`pwnproxy.shared.scan.impact.pii` classifies the personal data of the attacker's
  response and only ever returns **masked** values plus counts;
* :mod:`pwnproxy.shared.scan.impact.scoring` turns four explicit factors — object scope,
  exploitation ease, data sensitivity and environment — into an integer score, and
  :mod:`pwnproxy.shared.scan.impact.severity` maps that score to a band through a fixed
  table with an environment ceiling.

The finding stores both under ``extra["pro"]`` (``pii`` and ``severity``), so the
number a client reads can always be re-derived from what the report shows.
"""

from __future__ import annotations

from pwnproxy.shared.scan.impact.pii import PII_CLASSES, PiiReport, detect, masked_values
from pwnproxy.shared.scan.impact.scoring import (
    CLASS_WEIGHTS,
    EASE_POINTS,
    ENVIRONMENT_WEIGHT,
    OBJECT_POINTS,
    ImpactAssessment,
    assess,
    ease_of,
    object_scope,
    sensitivity_of,
)
from pwnproxy.shared.scan.impact.severity import (
    SCORE_THRESHOLDS,
    SEVERITIES,
    SEVERITY_RULE,
    apply_cap,
    severity_for_score,
)

__all__ = [
    "CLASS_WEIGHTS",
    "EASE_POINTS",
    "ENVIRONMENT_WEIGHT",
    "OBJECT_POINTS",
    "PII_CLASSES",
    "SCORE_THRESHOLDS",
    "SEVERITIES",
    "SEVERITY_RULE",
    "ImpactAssessment",
    "PiiReport",
    "apply_cap",
    "assess",
    "detect",
    "ease_of",
    "masked_values",
    "object_scope",
    "sensitivity_of",
    "severity_for_score",
]
