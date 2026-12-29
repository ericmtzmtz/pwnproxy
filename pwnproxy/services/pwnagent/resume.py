"""Decide which tasks a turn must run (C2, tasks 3.4 scan side).

The scan always decides from the real work board, never from the turn's
``trigger``/``trigger_ref``: ``enqueue_turn`` coalescing makes those
unreliable (one queued turn may group several messages and events). The
rules, in order:

1. Every ``in_progress`` task runs. A saved ``pending`` of kind ``human``
   resumes with the person's answer (``post_message`` already moved the
   task back to ``in_progress`` when the answer landed); a ``pending`` of
   kind ``approval`` here is another part's bug -- logged and treated as a
   plain continuation instead of sinking the whole scan.
2. An ``awaiting_human`` task paused for an approval whose hunt approval
   is already decided is patched back to ``in_progress`` and resumes with
   ``approved``/``rejected``. The approval link lives only in the
   ``question`` message payload (``approval_id``), never in ``agent_state``.
3. The oldest ``blocked`` task carrying ``summary == "approval queue
   busy"`` returns to ``in_progress`` -- but only while no approval is
   pending in the run (the loop re-asks for approval by itself on a bare
   ``run()``).
4. Everything else (``proposed``, terminal, blocked for another reason,
   ``awaiting_human`` on a human question with no answer yet) does not run.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any

from pwnproxy.services.hunt.service import HuntService
from pwnproxy.services.pwnagent.loop import ResumeInput
from pwnproxy.services.pwnagent.service import PwnAgentService

logger = logging.getLogger(__name__)

#: ``summary`` the turn applies when a specialist pauses for approval but
#: another approval is already pending in the run (D7: one at a time).
APPROVAL_QUEUE_BUSY_SUMMARY = "approval queue busy"


@dataclass(frozen=True)
class TaskToRun:
    """One task a turn must run, and how to resume its loop."""

    task_id: str
    role: str
    host: str | None
    resume: ResumeInput | None  # None = clean start or unpaused continuation


def _pending_kind(task_item: dict[str, Any]) -> str | None:
    """The saved ``pending.kind`` of a task, or ``None`` when not paused."""
    state = task_item.get("agent_state")
    if not isinstance(state, dict):
        return None
    pending = state.get("pending")
    if not isinstance(pending, dict):
        return None
    kind = pending.get("kind")
    return kind if isinstance(kind, str) else None


async def scan_tasks_to_run(
    service: PwnAgentService, hunt: HuntService, *, run_id: str
) -> tuple[TaskToRun, ...]:
    """All tasks of *run_id* the next loop runs must pick up right now.

    See the module docstring for the exact rules. Tasks the scan itself
    moves (decided approval, freed approval queue) are patched to
    ``in_progress`` here, in scan order; a task that changed under the
    scan (a person closed it by hand) is skipped with a warning instead of
    failing the whole scan.
    """
    tasks = (await service.list_tasks(run_id)).item["tasks"]

    approvals_by_id: dict[str, dict[str, Any]] | None = None

    async def approvals() -> dict[str, dict[str, Any]]:
        nonlocal approvals_by_id
        if approvals_by_id is None:
            rows = (await hunt.list_approvals(run_id)).item["approvals"]
            approvals_by_id = {str(row["id"]): row for row in rows}
        return approvals_by_id

    to_run: list[TaskToRun] = []
    blocked_queue_busy: list[dict[str, Any]] = []

    for task in tasks:
        task_id = task["id"]
        status = task["status"]
        if status == "in_progress":
            kind = _pending_kind(task)
            resume: ResumeInput | None = None
            if kind == "human":
                resume = await _human_resume(service, task)
            elif kind == "approval":
                logger.error(
                    "task %s is in_progress with an approval pending; "
                    "treating as a plain continuation",
                    task_id,
                )
            elif kind is not None:
                logger.warning("task %s has unknown pending kind %r; plain continuation", task_id, kind)
            to_run.append(TaskToRun(task_id, task["role"], task["host"], resume))
        elif status == "awaiting_human":
            if _pending_kind(task) != "approval":
                continue
            resumed = await _approval_resume(service, approvals, task)
            if resumed is not None:
                to_run.append(resumed)
        elif status == "blocked" and task.get("summary") == APPROVAL_QUEUE_BUSY_SUMMARY:
            blocked_queue_busy.append(task)
        # Every other status never enters (rule 4).

    if blocked_queue_busy:
        by_id = await approvals()
        if not any(row["status"] == "pending" for row in by_id.values()):
            oldest = min(blocked_queue_busy, key=lambda t: str(t["updated_at"]))
            if await _patch_to_in_progress(service, oldest):
                to_run.append(TaskToRun(oldest["id"], oldest["role"], oldest["host"], None))

    return tuple(to_run)


async def _human_resume(service: PwnAgentService, task: dict[str, Any]) -> ResumeInput | None:
    """The person's answer to the task's open question, if it already landed."""
    question = await service.latest_question(task["id"])
    if question is None:
        logger.warning("task %s paused for a human has no question message; plain continuation", task["id"])
        return None
    answer = await service.reply_to(question.item["id"])
    if answer is None:
        logger.warning("task %s paused for a human has no answer yet; plain continuation", task["id"])
        return None
    return ResumeInput(kind="answer", text=answer.item["body"])


async def _approval_resume(service: PwnAgentService, approvals, task: dict[str, Any]) -> TaskToRun | None:
    """Resume an approval-paused task whose hunt approval was decided."""
    task_id = task["id"]
    question = await service.latest_question(task_id)
    payload = question.item.get("payload") if question is not None else None
    approval_id = payload.get("approval_id") if isinstance(payload, dict) else None
    if approval_id is None:
        logger.warning("task %s paused for approval has no approval_id link; skipping", task_id)
        return None
    row = (await approvals()).get(str(approval_id))
    if row is None or row["status"] == "pending":
        return None
    if not await _patch_to_in_progress(service, task):
        return None
    resume = ResumeInput(
        kind="approved" if row["status"] == "approved" else "rejected",
        text=row.get("decision_reason") or "",
    )
    return TaskToRun(task_id, task["role"], task["host"], resume)


async def _patch_to_in_progress(service: PwnAgentService, task: dict[str, Any]) -> bool:
    """Move *task* ``awaiting_human``/``blocked`` -> ``in_progress`` (races skipped)."""
    try:
        await service.patch_task(task["id"], status="in_progress")
    except Exception:
        logger.warning("could not resume task %s during scan (changed under us?)", task["id"], exc_info=True)
        return False
    return True


__all__ = ["APPROVAL_QUEUE_BUSY_SUMMARY", "TaskToRun", "scan_tasks_to_run"]
