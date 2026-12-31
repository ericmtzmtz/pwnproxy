"""Server-side review bookkeeping of a pwnagent turn (design D5, Lot 2).

The model never creates or dispatches a review: code does. This module is the
one step :func:`~pwnproxy.services.pwnagent.turn.run_turn` runs after the
orchestrator (and also when the orchestrator is skipped) and before the final
``scan_tasks_to_run``. It does three things, in order:

1. Every ``done`` work task that asks for a review (``candidate`` close, or
   ``clean`` with ``review_requested``) and has none gets its review row
   (:func:`ensure_reviews`; idempotent, one review per task, and a legacy
   task with ``result`` null is never touched because
   :func:`...verification.should_create_review` requires a ``result``).
2. A review left ``blocked`` for want of a ``reviewer`` role goes back to
   ``proposed`` once the role catalog has one enabled (:func:`requeue_reviews`
   and :meth:`...service.PwnAgentService.requeue_review`); its ``summary`` and
   ``closed_at`` are cleared and its ``role_version`` set to the role's.
3. Every ``kind = "review"`` task in ``proposed`` is patched to
   ``in_progress`` (:func:`dispatch_proposed_reviews`) so the same turn's
   final scan picks it up and the reviewer loop runs. When the run is braked
   (a brake question open or a limit crossed) nothing is dispatched: a review
   stays ``proposed`` until a person answers the brake (spec
   ``agent-verification``: "la revisión queda proposed y no se ejecuta hasta
   que una persona responda al freno").
"""

from __future__ import annotations

import logging

from pwnproxy.services.agents.storage import AgentsStorage
from pwnproxy.services.pwnagent.service import PwnAgentService
from pwnproxy.services.pwnagent.verification import (
    REVIEWER_MISSING_SUMMARY,
    REVIEWER_ROLE,
    TASK_KIND_REVIEW,
    create_review_task,
    should_create_review,
)

logger = logging.getLogger(__name__)


async def ensure_reviews(
    service: PwnAgentService,
    run_id: str,
    *,
    agents: AgentsStorage | None,
) -> tuple[str, ...]:
    """Create the missing review of every qualifying ``done`` work task.

    Idempotent: a task that already has a review row is left alone (the
    service's ``create_review_task`` returns ``(existing, False)``). Tasks
    closed before this lot (``result`` null) never qualify.

    Returns:
        The ids of the review rows created (once each, in task order).
    """
    tasks = (await service.list_tasks(run_id)).item["tasks"]
    reviewed = {
        str(task["parent_id"])
        for task in tasks
        if task.get("kind") == TASK_KIND_REVIEW and task.get("parent_id")
    }
    created_ids: list[str] = []
    for task in tasks:
        task_id = str(task["id"])
        if task_id in reviewed:
            continue
        if not should_create_review(task):
            continue
        review, created = await create_review_task(service, parent_task=task, agents=agents)
        if created and review is not None:
            created_ids.append(str(review["id"]))
    return tuple(created_ids)


async def requeue_reviews(
    service: PwnAgentService,
    run_id: str,
    *,
    agents: AgentsStorage | None,
) -> tuple[str, ...]:
    """Return ``blocked`` reviews to ``proposed`` when ``reviewer`` now exists.

    Only a review blocked for the missing ``reviewer`` role
    (``summary == REVIEWER_MISSING_SUMMARY``) is requeued, and only when the
    role catalog has the role enabled. The review takes the role's current
    ``version`` as its ``role_version``.

    Returns:
        The ids of the reviews requeued, in task order.
    """
    if agents is None:
        return ()
    review_role = await agents.get_agent(REVIEWER_ROLE)
    if review_role is None or not review_role.enabled:
        return ()
    tasks = (await service.list_tasks(run_id)).item["tasks"]
    requeued: list[str] = []
    for task in tasks:
        if task.get("kind") != TASK_KIND_REVIEW:
            continue
        if task.get("status") != "blocked":
            continue
        if task.get("summary") != REVIEWER_MISSING_SUMMARY:
            continue
        try:
            await service.requeue_review(str(task["id"]), role_version=review_role.version)
        except Exception:
            logger.warning(
                "could not requeue blocked review %s (changed under us?)",
                task["id"],
                exc_info=True,
            )
            continue
        requeued.append(str(task["id"]))
    return tuple(requeued)


async def dispatch_proposed_reviews(service: PwnAgentService, run_id: str) -> tuple[str, ...]:
    """Move every ``proposed`` review of *run_id* to ``in_progress``.

    Only ``kind = "review"`` rows: a proposed WORK task waits for the
    orchestrator's ``dispatch_task``, never for code.

    Returns:
        The ids of the reviews dispatched, in task order.
    """
    tasks = (await service.list_tasks(run_id)).item["tasks"]
    dispatched: list[str] = []
    for task in tasks:
        if task.get("kind") != TASK_KIND_REVIEW:
            continue
        if task.get("status") != "proposed":
            continue
        try:
            await service.patch_task(str(task["id"]), status="in_progress")
        except Exception:
            logger.warning(
                "could not dispatch review %s (changed under us?)", task["id"], exc_info=True
            )
            continue
        dispatched.append(str(task["id"]))
    return tuple(dispatched)


async def advance_reviews(
    service: PwnAgentService,
    run_id: str,
    *,
    agents: AgentsStorage | None,
    braked: bool,
) -> dict[str, tuple[str, ...]]:
    """The whole review step of one turn (see the module docstring).

    Returns:
        ``{"created": (...), "requeued": (...), "dispatched": (...)}``. The
        three tuples are empty when there was nothing to do; ``requeued``
        and ``dispatched`` are empty when *braked* is true (the run's brake
        is engaged or due, so nothing may start until a person answers).
    """
    created = await ensure_reviews(service, run_id, agents=agents)
    if braked:
        return {"created": created, "requeued": (), "dispatched": ()}
    requeued = await requeue_reviews(service, run_id, agents=agents)
    dispatched = await dispatch_proposed_reviews(service, run_id)
    return {"created": created, "requeued": requeued, "dispatched": dispatched}


__all__ = [
    "advance_reviews",
    "dispatch_proposed_reviews",
    "ensure_reviews",
    "requeue_reviews",
]
