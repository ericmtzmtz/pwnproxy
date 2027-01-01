"""Readiness of the pwnagent roles a person expects to be in place.

The route that answers this (``GET /api/v1/pwnagent/readiness``) only
informs: nothing here changes or blocks anything. The truth behind each
sentence lives in the code that actually consumes the role:

- ``orchestrator``: :func:`pwnproxy.services.pwnagent.orchestrator.run_orchestrator_turn`
  reads the role with ``get_agent("orchestrator")`` -- no ``enabled`` check --
  and uses its ``system_prompt``, its enabled skills and its model when the
  row exists. Without the row the turn runs with the generic action
  vocabulary and the PwnAgent/``[ai]`` default model. A disabled row reports
  ``disabled`` with its own sentence (design D9: the state AND its
  consequence): the turn uses it as it is, its prompt, skills and model
  included.
- ``reviewer``: :func:`pwnproxy.services.pwnagent.verification.create_review_task`
  needs the row in the catalog AND ``enabled``; a review whose role is
  missing or disabled is born ``blocked`` with
  :data:`~pwnproxy.services.pwnagent.verification.REVIEWER_MISSING_SUMMARY`,
  and :func:`~pwnproxy.services.pwnagent.review_dispatch.requeue_reviews`
  only moves it back to ``proposed`` once the role is enabled again. A
  disabled row therefore reads ``disabled``: the reviewer loop would refuse
  it as "role is missing or disabled" and the review stays blocked.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any, Literal, Protocol, runtime_checkable

from pwnproxy.services.pwnagent.verification import REVIEWER_ROLE

#: Role key of the orchestrator turn (``orchestrator._ORCHESTRATOR_KEY``).
ORCHESTRATOR_ROLE = "orchestrator"

#: The roles this module reports on, in the published order.
ROLES: tuple[str, ...] = (ORCHESTRATOR_ROLE, REVIEWER_ROLE)

#: Status vocabulary of the published rows.
ROLE_STATUSES: tuple[str, ...] = ("ok", "missing", "disabled")

RoleStatus = Literal["ok", "missing", "disabled"]

#: The consequence sentence per role and non-``ok`` status (design D9: the
#: state AND its consequence). A disabled orchestrator is no exception: the
#: turn ignores ``enabled``, so the sentence says it is still used.
ORCHESTRATOR_MISSING_TEXT = "Runs use generic instructions and the default model"
ORCHESTRATOR_DISABLED_TEXT = "The orchestrator is disabled but runs still use it"
REVIEWER_MISSING_TEXT = "Reviews stay blocked until an enabled reviewer role exists"
REVIEWER_DISABLED_TEXT = "Reviews stay blocked until the reviewer role is enabled"


@runtime_checkable
class _RoleRecordLike(Protocol):
    """What this module reads from an ``AgentRecord``: its ``enabled`` flag."""

    enabled: bool


def _orchestrator_status(record: _RoleRecordLike | None) -> RoleStatus:
    """The row exists with ``enabled = false`` -> ``disabled`` (still used)."""
    if record is None:
        return "missing"
    return "ok" if record.enabled else "disabled"


def _reviewer_status(record: _RoleRecordLike | None) -> RoleStatus:
    """Reviews need the row in the catalog and enabled."""
    if record is None:
        return "missing"
    return "ok" if record.enabled else "disabled"


def readiness_report(
    records: Iterable[_RoleRecordLike | None],
) -> list[dict[str, Any]]:
    """The readiness list, in the fixed order of :data:`ROLES`.

    Args:
        records: The catalog records in the order of :data:`ROLES` (``None``
            when the catalog has no row for that role), as read with
            ``AgentsStorage.get_agent``.

    Returns:
        One ``{"key", "status", "text"}`` dict per role of :data:`ROLES`:
        the role key, its status and the consequence sentence (``None``
        when ``ok``).
    """
    matched = list(records)
    if len(matched) != len(ROLES):
        raise ValueError(f"readiness expects {len(ROLES)} role records, got {len(matched)}")
    statuses = {
        ORCHESTRATOR_ROLE: _orchestrator_status,
        REVIEWER_ROLE: _reviewer_status,
    }
    texts = {
        (ORCHESTRATOR_ROLE, "missing"): ORCHESTRATOR_MISSING_TEXT,
        (ORCHESTRATOR_ROLE, "disabled"): ORCHESTRATOR_DISABLED_TEXT,
        (REVIEWER_ROLE, "missing"): REVIEWER_MISSING_TEXT,
        (REVIEWER_ROLE, "disabled"): REVIEWER_DISABLED_TEXT,
    }
    rows: list[dict[str, Any]] = []
    for role, record in zip(ROLES, matched, strict=True):
        status = statuses[role](record)
        rows.append({"key": role, "status": status, "text": texts.get((role, status))})
    return rows


__all__ = [
    "ORCHESTRATOR_DISABLED_TEXT",
    "ORCHESTRATOR_MISSING_TEXT",
    "ORCHESTRATOR_ROLE",
    "REVIEWER_DISABLED_TEXT",
    "REVIEWER_MISSING_TEXT",
    "REVIEWER_ROLE",
    "ROLES",
    "ROLE_STATUSES",
    "RoleStatus",
    "readiness_report",
]
