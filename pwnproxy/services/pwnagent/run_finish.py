"""What stops the orchestrator from finishing a run (pure, no database).

One question, answered from data the caller already read: the run's serialized
board tasks (``PwnAgentService.list_tasks`` items), its serialized pending
approvals and pending questions, and the coverage object
:func:`~pwnproxy.services.pwnagent.coverage.compute_coverage` returns. No read,
no write and no wiring lives here -- the caller reads those four things and
passes them in; :func:`finish_blockers` returns the tuple of
:class:`FinishBlocker` in the fixed code order below (an empty tuple means the
run can finish).

The codes, always in this order:

1. ``tasks_open`` -- a task still ``proposed``, ``in_progress`` or
   ``awaiting_human``. A review that is its own open task is already this code
   (a review row is a board task like any other).
2. ``tasks_blocked`` -- a task left ``blocked``: relaunch or discard it.
3. ``reviews_pending`` -- a ``done`` task whose result waits for its review:
   the same rule :func:`...verification.should_create_review` applies to decide
   that a review is owed (a ``candidate`` close always, a ``clean`` close only
   with ``review_requested``), and no review row exists yet for that task (the
   ``review`` field of the task item is ``None``). A task whose review exists
   and is itself an open task is counted by code 1, never here twice.
4. ``approvals_open`` -- a pending approval still awaits a person.
5. ``questions_open`` -- a pending question still awaits a person.
6. ``coverage_gaps`` -- coverage is available AND ``gaps_total > 0``: the
   hosts of the gaps are the ids. ``coverage`` ``None`` or ``available`` false
   does NOT block: there is no map to review, and a run must not stay open
   forever because of it.

An unknown task status counts as open (the safe side). No title, question or
any other text written by a model or taken from the target ever reaches
``text``: every blocker sentence is a fixed server string plus counts.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from pwnproxy.services.pwnagent.contracts import TaskStatus
from pwnproxy.services.pwnagent.verification import should_create_review

#: Statuses that keep the run open (an unknown status counts as open too).
OPEN_TASK_STATUSES: frozenset[str] = frozenset(
    {
        TaskStatus.PROPOSED.value,
        TaskStatus.IN_PROGRESS.value,
        TaskStatus.AWAITING_HUMAN.value,
    }
)

#: A blocker carries at most this many ids (``count`` is still the real total).
IDS_LIMIT = 10

#: Fixed codes and their fixed server sentences (never model or target text).
TASKS_OPEN_CODE = "tasks_open"
TASKS_BLOCKED_CODE = "tasks_blocked"
REVIEWS_PENDING_CODE = "reviews_pending"
APPROVALS_OPEN_CODE = "approvals_open"
QUESTIONS_OPEN_CODE = "questions_open"
COVERAGE_GAPS_CODE = "coverage_gaps"

TASKS_OPEN_TEXT = (
    "Open tasks remain: finish, discard or assign them before the run can finish."
)
TASKS_BLOCKED_TEXT = "Blocked tasks remain: relaunch them or discard them."
REVIEWS_PENDING_TEXT = (
    "Done tasks wait for their review: its review task must be created and closed."
)
APPROVALS_OPEN_TEXT = "Pending approvals still wait for a person."
QUESTIONS_OPEN_TEXT = "Open questions still wait for a person."
COVERAGE_GAPS_TEXT = (
    "Hosts of the application map have no finished task: cover them or explain why not."
)


@dataclass(frozen=True)
class FinishBlocker:
    """One reason a run cannot finish.

    Attributes:
        code: Stable machine code (one of the ``*_CODE`` constants).
        text: Short English sentence for the model. Never carries a title, a
            question or any other model/target text.
        count: The real total of items behind the blocker.
        ids: At most :data:`IDS_LIMIT` ids, in input order.
    """

    code: str
    text: str
    count: int
    ids: tuple[str, ...]


def _id_of(item: dict[str, Any]) -> str:
    """The item's id as a string ("" when it has none)."""
    value = item.get("id")
    return "" if value is None else str(value)


def _blocker(code: str, text: str, items: list[dict[str, Any]]) -> FinishBlocker:
    ids = tuple(_id_of(item) for item in items)
    return FinishBlocker(
        code=code,
        text=text,
        count=len(ids),
        ids=ids[:IDS_LIMIT],
    )


def _task_status(task: dict[str, Any]) -> str:
    return str(task.get("status") or "")


def _open_tasks(tasks: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    """Open tasks: the three open statuses AND any unknown status (safe side).

    ``blocked`` and the terminal statuses (``done``, ``discarded``) are NOT
    open: a blocked task is its own code (``tasks_blocked``), never counted
    twice here.
    """
    return [
        task
        for task in tasks
        if _task_status(task)
        not in {TaskStatus.DONE.value, TaskStatus.DISCARDED.value, TaskStatus.BLOCKED.value}
    ]


def _blocked_tasks(tasks: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    return [task for task in tasks if _task_status(task) == TaskStatus.BLOCKED.value]


def _pending_reviews(tasks: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    """``done`` tasks that still owe a review and have no review row yet.

    The "owes a review" half is :func:`...verification.should_create_review`
    (a ``candidate`` close always, a ``clean`` close only with
    ``review_requested``; a review never begets a review). The "has no review
    row yet" half is the task item's ``review`` field (``None`` when no review
    exists -- the computed inverse the board publishes).
    """
    return [
        task
        for task in tasks
        if should_create_review(task) and task.get("review") is None
    ]


def _pending_approvals(open_approvals: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    return [item for item in open_approvals if isinstance(item, dict)]


def _pending_questions(open_questions: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    return [item for item in open_questions if isinstance(item, dict)]


def _coverage_gap_items(coverage: dict[str, Any] | None) -> list[dict[str, Any]] | None:
    """The gap dicts when coverage is available and has gaps; ``None`` otherwise."""
    if not isinstance(coverage, dict):
        return None
    if coverage.get("available") is not True:
        return None
    total = coverage.get("gaps_total")
    if not isinstance(total, int) or total <= 0:
        return None
    gaps = coverage.get("gaps")
    if not isinstance(gaps, list):
        return None
    return [gap for gap in gaps if isinstance(gap, dict)]


def _coverage_blocker(coverage: dict[str, Any] | None) -> FinishBlocker | None:
    gaps = _coverage_gap_items(coverage)
    if gaps is None or not gaps:
        return None
    total = coverage.get("gaps_total") if isinstance(coverage, dict) else None
    if not isinstance(total, int):
        total = len(gaps)
    ids = tuple(str(gap.get("host") or "") for gap in gaps)[:IDS_LIMIT]
    return FinishBlocker(
        code=COVERAGE_GAPS_CODE,
        text=COVERAGE_GAPS_TEXT,
        count=total,
        ids=ids,
    )


def finish_blockers(
    *,
    tasks: Sequence[dict[str, Any]],
    open_approvals: Sequence[dict[str, Any]],
    open_questions: Sequence[dict[str, Any]],
    coverage: dict[str, Any] | None,
) -> tuple[FinishBlocker, ...]:
    """Every reason *the run* cannot finish, in the fixed code order.

    Args:
        tasks: The run's serialized board items (``list_tasks`` items).
        open_approvals: The run's serialized pending approvals.
        open_questions: The run's serialized pending questions.
        coverage: The dict ``compute_coverage`` returns, or ``None``.

    Returns:
        The blockers in the order ``tasks_open``, ``tasks_blocked``,
        ``reviews_pending``, ``approvals_open``, ``questions_open``,
        ``coverage_gaps``. An empty tuple means the run can finish.
    """
    blockers: list[FinishBlocker] = []

    open_tasks = _open_tasks(tasks)
    if open_tasks:
        blockers.append(_blocker(TASKS_OPEN_CODE, TASKS_OPEN_TEXT, open_tasks))

    blocked_tasks = _blocked_tasks(tasks)
    if blocked_tasks:
        blockers.append(_blocker(TASKS_BLOCKED_CODE, TASKS_BLOCKED_TEXT, blocked_tasks))

    pending_reviews = _pending_reviews(tasks)
    if pending_reviews:
        blockers.append(
            _blocker(REVIEWS_PENDING_CODE, REVIEWS_PENDING_TEXT, pending_reviews)
        )

    pending_approvals = _pending_approvals(open_approvals)
    if pending_approvals:
        blockers.append(
            _blocker(APPROVALS_OPEN_CODE, APPROVALS_OPEN_TEXT, pending_approvals)
        )

    pending_questions = _pending_questions(open_questions)
    if pending_questions:
        blockers.append(
            _blocker(QUESTIONS_OPEN_CODE, QUESTIONS_OPEN_TEXT, pending_questions)
        )

    coverage_blocker = _coverage_blocker(coverage)
    if coverage_blocker is not None:
        blockers.append(coverage_blocker)

    return tuple(blockers)


def finish_refusal_text(blockers: Sequence[FinishBlocker]) -> str:
    """One line joining *blockers* with their counts (the rejection reason)."""
    if not blockers:
        return ""
    return "Cannot finish the run: " + "; ".join(
        f"{blocker.text} ({blocker.count})" for blocker in blockers
    )


__all__ = [
    "APPROVALS_OPEN_CODE",
    "APPROVALS_OPEN_TEXT",
    "COVERAGE_GAPS_CODE",
    "COVERAGE_GAPS_TEXT",
    "IDS_LIMIT",
    "OPEN_TASK_STATUSES",
    "QUESTIONS_OPEN_CODE",
    "QUESTIONS_OPEN_TEXT",
    "REVIEWS_PENDING_CODE",
    "REVIEWS_PENDING_TEXT",
    "TASKS_BLOCKED_CODE",
    "TASKS_BLOCKED_TEXT",
    "TASKS_OPEN_CODE",
    "TASKS_OPEN_TEXT",
    "FinishBlocker",
    "finish_blockers",
    "finish_refusal_text",
]
