"""Per-role metrics of one pwnagent run (design D17, tasks.md 8.3).

Contract (``contracts/board-api.md`` section 5)::

    GET /api/v1/pwnagent/metrics?run_id=   (any token; no run_id = active run; 404 unknown)

    {
      "run_id": "r-1",
      "roles": [
        {
          "role": "api-audit",
          "tasks": { "total": 6, "open": 1, "candidate": 2, "clean": 1, "partial": 1,
                     "blocked": 0, "discarded": 1, "unknown": 0 },
          "cost": 0.42,
          "cost_unknown_calls": 3,
          "reviewed": 2,
          "refuted": 1,
          "refuted_percent": 50.0,
          "proposals": { "proposed": 4, "approved": 2, "discarded": 1, "pending": 1, "useful": 1 }
        }
      ]
    }

Attribution rules (the contract states them; this module applies them):

- ``tasks`` counts by the role that WORKS the task, reviews excluded; the
  seven categories are exclusive and sum to ``total``. ``unknown`` are the
  closed tasks with no recorded result (older rows).
- ``reviewed``/``refuted`` belong to the AUTHOR of the reviewed task, never
  to the ``reviewer`` role, and only closed reviews count. With
  ``reviewed: 0`` the percentage is ``null``, never ``0``.
- ``proposals`` belongs to the role that PROPOSED the task, computed by
  :func:`pwnproxy.services.pwnagent.proposals.proposal_metrics` (Lot 2b).
- A value that cannot be known is ``null``, never ``0``.

Cost: :func:`collect_role_metrics` reads the per-call usage ledger
(``ai_usage.db``, :class:`pwnproxy.ai.llm.usage.UsageLedger`) scoped to THIS
run (``UsageLedger.rows_for_run``) and folds it per role with
:func:`sum_role_costs`. A role with work but no ledger row of this run (a run
from before the ledger carried a run id) answers ``cost``/``cost_unknown_calls``
``null`` -- never ``0``.
"""

from __future__ import annotations

import logging
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from pwnproxy.ai.llm.usage import UsageLedger, default_ledger_engine
from pwnproxy.services.pwnagent.contracts import TaskStatus
from pwnproxy.services.pwnagent.proposals import load_proposal, proposal_metrics

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncEngine

logger = logging.getLogger(__name__)

#: The ``tasks`` categories of the contract, in the order they are published.
TASK_CATEGORIES: tuple[str, ...] = (
    "total",
    "open",
    "candidate",
    "clean",
    "partial",
    "blocked",
    "discarded",
    "unknown",
)

#: ``status`` values that mean "still open" (not closed, not discarded).
_OPEN_STATUSES: frozenset[str] = frozenset(
    {
        TaskStatus.PROPOSED.value,
        TaskStatus.IN_PROGRESS.value,
        TaskStatus.AWAITING_HUMAN.value,
    }
)

#: ``hunt_tasks.result`` values that have a category of their own.
_RESULT_CATEGORIES: frozenset[str] = frozenset({"candidate", "clean", "partial", "blocked"})

#: ``hunt_tasks.verdict`` of a review that refuted the task it reviewed.
VERDICT_REFUTED = "refuted"

#: The five ``proposals`` counters, in the order the contract lists them.
PROPOSAL_COUNTERS: tuple[str, ...] = ("proposed", "approved", "discarded", "pending", "useful")


@dataclass(frozen=True)
class RoleCost:
    """Known and unknown LLM spend of ONE role in ONE run, in USD.

    ``known_usd`` is the sum of the priced calls, or ``None`` when no call of
    that role reported a price (unknown, never ``0.0``); ``unknown_calls``
    is how many calls reported no price at all.
    """

    known_usd: float | None = None
    unknown_calls: int = 0


def task_category(status: str, result: str | None) -> str:
    """The ``tasks`` category of ONE work task (contract section 5).

    A discarded task is ``discarded``; a task still open is ``open``; a
    closed task is its recorded ``result`` (``candidate``/``clean``/
    ``partial``/``blocked``) or ``unknown`` when nothing was recorded (a
    review row, an older row).
    """
    if status == TaskStatus.DISCARDED.value:
        return "discarded"
    if status in _OPEN_STATUSES:
        return "open"
    if result in _RESULT_CATEGORIES:
        return str(result)
    return "unknown"


def sum_role_costs(rows: Sequence[Mapping[str, Any]]) -> dict[str, RoleCost]:
    """Fold run-scoped ledger rows into ``{agent: RoleCost}`` (pure).

    Each row is ``{"agent": <role key>, "cost_usd": float | None}``. A row
    whose ``cost_usd`` is ``None`` counts as an uncosted call: it adds
    nothing to ``known_usd`` and one to ``unknown_calls``, so a role with
    only uncosted calls answers ``known_usd: None`` (never ``0.0``).
    """
    totals: dict[str, RoleCost] = {}
    for row in rows:
        agent = str(row.get("agent") or "")
        if not agent:
            continue  # a call the ledger did not attribute to any role
        current = totals.get(agent, RoleCost())
        price = row.get("cost_usd")
        if price is None:
            totals[agent] = RoleCost(
                known_usd=current.known_usd, unknown_calls=current.unknown_calls + 1
            )
            continue
        known = current.known_usd
        totals[agent] = RoleCost(
            known_usd=(float(price) if known is None else known + float(price)),
            unknown_calls=current.unknown_calls,
        )
    return totals


def _text(value: Any) -> str:
    return str(value) if value is not None else ""


def _task_rows(tasks: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Normalize published board items / plain rows to the fields read here."""
    rows: list[dict[str, Any]] = []
    for task in tasks:
        raw_proposal = task.get("proposal")
        if isinstance(raw_proposal, Mapping):
            proposal: dict[str, Any] | None = dict(raw_proposal)
        elif raw_proposal:
            proposal = load_proposal(raw_proposal)
        else:
            proposal = None
        rows.append(
            {
                "id": _text(task.get("id")),
                "role": _text(task.get("role")),
                "status": _text(task.get("status")),
                "result": _text(task.get("result")) or None,
                "kind": _text(task.get("kind")) or "work",
                "parent_id": _text(task.get("parent_id")) or None,
                "verdict": _text(task.get("verdict")) or None,
                "by_role": proposal.get("by_role") if proposal else None,
                "proposal_decision": task.get("proposal_decision"),
            }
        )
    return rows


def compute_role_metrics(
    *,
    run_id: str,
    tasks: Sequence[Mapping[str, Any]],
    costs: Mapping[str, RoleCost] | None = None,
) -> dict[str, Any]:
    """The contract's response (section 5) for *run_id*.

    Args:
        run_id: The run being described.
        tasks: Every task of the run, work and review. A published board
            item (``GET /board``) or a plain mapping with the same field
            names is fine; ``proposal`` may be the stored JSON or the loaded
            object.
        costs: Per-role spend of THIS run, from :func:`sum_role_costs`.
            ``None`` (a run that has no ledger rows of its own: an older run,
            or a ledger read that failed) or a role absent from it (no row
            of that role) means the cost cannot be known for that role:
            ``cost`` and ``cost_unknown_calls`` are ``None`` -- never ``0``.

    Returns:
        ``{"run_id": run_id, "roles": [role object, ...]}``, one entry per
        role that worked a task, reviewed for one or proposed one, sorted by
        role key. A role with none of those is absent, so an empty ``roles``
        list means no role did anything in this run.
    """
    rows = _task_rows(tasks)
    buckets: dict[str, dict[str, Any]] = {}

    def _bucket(role: str) -> dict[str, Any]:
        bucket = buckets.get(role)
        if bucket is None:
            bucket = {
                "tasks": {name: 0 for name in TASK_CATEGORIES},
                "reviewed": 0,
                "refuted": 0,
            }
            buckets[role] = bucket
        return bucket

    for row in rows:
        if row["kind"] == "review" or not row["role"]:
            continue
        tasks_count = _bucket(row["role"])["tasks"]
        tasks_count["total"] += 1
        category = task_category(row["status"], row["result"])
        tasks_count[category] += 1

    # A review attributes to the AUTHOR of the reviewed task, never to the
    # reviewer role, and only when it is CLOSED (done, with a verdict).
    by_id = {row["id"]: row for row in rows if row["id"]}
    for row in rows:
        if (
            row["kind"] != "review"
            or row["status"] != TaskStatus.DONE.value
            or not row["verdict"]
        ):
            continue
        parent = by_id.get(row["parent_id"] or "")
        if parent is None or parent["kind"] == "review" or not parent["role"]:
            continue
        bucket = _bucket(parent["role"])
        bucket["reviewed"] += 1
        if row["verdict"] == VERDICT_REFUTED:
            bucket["refuted"] += 1

    leads = proposal_metrics(
        [
            {
                "id": row["id"] or None,
                "status": row["status"],
                "result": row["result"],
                "kind": row["kind"],
                "parent_id": row["parent_id"],
                "by_role": row["by_role"],
                "proposal_decision": row["proposal_decision"],
                "verdict": row["verdict"],
            }
            for row in rows
        ]
    )

    roles: list[dict[str, Any]] = []
    for role in sorted(set(buckets) | set(leads)):
        bucket = buckets.get(role) or {
            "tasks": {name: 0 for name in TASK_CATEGORIES},
            "reviewed": 0,
            "refuted": 0,
        }
        cost = costs.get(role) if costs is not None else None
        reviewed = bucket["reviewed"]
        refuted = bucket["refuted"]
        roles.append(
            {
                "role": role,
                "tasks": bucket["tasks"],
                "cost": cost.known_usd if cost is not None else None,
                "cost_unknown_calls": cost.unknown_calls if cost is not None else None,
                "reviewed": reviewed,
                "refuted": refuted,
                "refuted_percent": round(100.0 * refuted / reviewed, 1) if reviewed else None,
                "proposals": _proposal_counts(leads.get(role)),
            }
        )
    return {"run_id": run_id, "roles": roles}


def _proposal_counts(leads: Mapping[str, Any] | None) -> dict[str, int]:
    """The five ``proposals`` counters, zeros when the role proposed none.

    The contract only left ``proposals`` nullable before Lot 2b existed;
    now every role publishes the object with its counters (design D17).
    """
    source = leads or {}
    return {name: int(source.get(name, 0)) for name in PROPOSAL_COUNTERS}


async def collect_role_metrics(
    service: Any, *, run_id: str, ledger: UsageLedger | None = None
) -> dict[str, Any]:
    """Read the run's tasks and its per-call spend, and compute the metrics.

    The tasks come from ``PwnAgentService.list_tasks`` (already run-scoped,
    so a task of another run never counts). The cost comes from the usage
    ledger read by ``run_id`` (``UsageLedger.rows_for_run``, the run id the
    loop and the orchestrator stamp on every request) and folded per role by
    :func:`sum_role_costs`.

    A role with work but no ledger row of this run -- a run from before the
    ledger carried a run id -- keeps ``cost``/``cost_unknown_calls`` ``null``
    (never ``0``). A ledger that cannot be opened or read is logged and
    treated the same way: a read endpoint never answers ``500`` for a
    missing optional file.

    Args:
        service: The pwnagent service holding the run's tasks.
        run_id: The run being described.
        ledger: The usage ledger to read; ``None`` opens the default
            ``ai_usage.db`` under the config dir.
    """
    tasks = (await service.list_tasks(run_id)).item["tasks"]
    costs: dict[str, RoleCost] | None = None
    own_engine: AsyncEngine | None = None
    try:
        if ledger is None:
            own_engine = default_ledger_engine()
            active_ledger = UsageLedger(own_engine)
        else:
            active_ledger = ledger
        rows = await active_ledger.rows_for_run(run_id)
    except Exception:
        logger.warning(
            "could not read ai_usage for run %s; per-role cost stays null", run_id, exc_info=True
        )
        rows = None
    finally:
        if own_engine is not None:
            await own_engine.dispose()
    if rows is not None:
        costs = sum_role_costs(rows)
    return compute_role_metrics(run_id=run_id, tasks=tasks, costs=costs)


__all__ = [
    "PROPOSAL_COUNTERS",
    "TASK_CATEGORIES",
    "VERDICT_REFUTED",
    "RoleCost",
    "collect_role_metrics",
    "compute_role_metrics",
    "sum_role_costs",
    "task_category",
]
