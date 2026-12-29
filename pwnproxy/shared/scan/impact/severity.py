"""Score → severity: one fixed table, no model involved (design D9, task 7.3).

The table is the whole contract of severity in this product, so it lives in one
function and nowhere else:

===========================  ==========
score                        severity
===========================  ==========
0 – 29                       ``low``
30 – 59                      ``medium``
60 – 79                      ``high``
80 – 100                     ``critical``
===========================  ==========

Two rules ride on top of the table and both can only *lower* a band, never raise it:

* an **unknown environment** caps the result at ``high``: the operator did not say
  whether the target is production, so the product refuses to claim ``critical``
  (scenario ``entorno-desconocido-no-infla-la-severidad``);
* the score itself is computed by :mod:`pwnproxy.shared.scan.impact.scoring` from four
  integer factors, so the same input always yields the same number and the same
  band — there is no clock, no randomness and no network here
  (scenario ``reproducibilidad-del-mapeo``).

The rule version (:data:`SEVERITY_RULE`) travels inside every finding's
``extra["pro"]["severity"]``, so a report written by an older build is still
explainable when the table changes.
"""

from __future__ import annotations

#: Version of the whole impact rule (factors + table). Bump on any change.
SEVERITY_RULE = "impact-score-m3-v1"

#: Band ceilings, highest first: the first threshold a score reaches wins.
SCORE_THRESHOLDS: tuple[tuple[str, int], ...] = (
    ("critical", 80),
    ("high", 60),
    ("medium", 30),
)

#: Lowest band, used when no threshold is reached.
LOW = "low"

#: Severities in ascending order (for reports and tables).
SEVERITIES: tuple[str, ...] = ("low", "medium", "high", "critical")

#: Highest severity each environment may reach (``None`` means uncapped).
ENVIRONMENT_CAPS: dict[str, str] = {
    "prod": "critical",
    "staging": "critical",
    "dev": "medium",
    "unknown": "high",
}

#: The caps expressed as the reason written into ``extra["pro"]["severity"]``.
CAP_REASONS = {
    "dev": "environment:dev",
    "unknown": "environment:unknown",
}


def severity_for_score(score: int) -> str:
    """Band of ``score`` according to the fixed table.

    Args:
        score: Impact score; values outside ``0-100`` are clamped, never rejected.

    Returns:
        ``low``, ``medium``, ``high`` or ``critical``.

    Notes:
        The bands are half-open upwards: ``30`` is ``medium``, ``59`` is ``medium``
        and ``60`` is ``high``, so a single point can only cross a band when it is
        the threshold itself (scenario ``umbral-no-se-cruza-por-un-solo-punto``).
    """
    clamped = max(0, min(100, int(score)))
    for name, threshold in SCORE_THRESHOLDS:
        if clamped >= threshold:
            return name
    return LOW


def apply_cap(severity: str, environment: str) -> tuple[str, str | None]:
    """Lower ``severity`` to the ceiling of ``environment``.

    Args:
        severity: Severity the table produced.
        environment: ``prod``, ``staging``, ``dev`` or ``unknown`` (anything else
            is treated as ``unknown``, the safe default of the settings).

    Returns:
        The severity to publish and, when a cap applied, the reason to record; the
        reason is ``None`` when the table's band was already at or below the cap.
    """
    ceiling = ENVIRONMENT_CAPS.get(environment, ENVIRONMENT_CAPS["unknown"])
    if SEVERITIES.index(severity) <= SEVERITIES.index(ceiling):
        return severity, None
    return ceiling, CAP_REASONS.get(environment, f"environment:{environment}")
