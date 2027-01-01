"""Decide whether a blocked board task can be relaunched (redispatch).

A person relaunches a ``blocked`` task through
``POST /api/v1/pwnagent/board/{task_id}/redispatch``. The task goes back to
``proposed`` (a legal move in :mod:`~pwnproxy.services.pwnagent.contracts`' D3
table, ``BLOCKED -> PROPOSED``) keeping its saved progress (``agent_state``).

ONE function, :func:`redispatch_decision`, decides whether a task can be
redispatched, and both the board serializer (``can_redispatch`` /
``redispatch_blocked_reason`` on every task) and the route (its ``409``
``{code, text}``) call it -- so the board never shows a button the route would
refuse, nor hides one it would accept.

The caller reads the run's status once (never one query per task): every task
of one board list belongs to a single run.
"""

from __future__ import annotations

from pwnproxy.services.hunt.contracts import TERMINAL_STATES
from pwnproxy.services.pwnagent.contracts import TaskStatus

#: Why a task cannot be relaunched (``detail.code`` of the 409; the same code
#: the serializer's ``redispatch_blocked_reason`` text belongs to).
NOT_BLOCKED_CODE = "not_blocked"
RUN_CLOSED_CODE = "run_closed"

#: Server-side text of each refusal code (``detail.text`` of the 409, and the
#: board's ``redispatch_blocked_reason``).
NOT_BLOCKED_TEXT = "Task is not blocked"
RUN_CLOSED_TEXT = "The run is closed"

_REFUSAL_TEXTS: dict[str, str] = {
    NOT_BLOCKED_CODE: NOT_BLOCKED_TEXT,
    RUN_CLOSED_CODE: RUN_CLOSED_TEXT,
}


class RedispatchRefused(Exception):
    """A task cannot be relaunched (the route's ``409`` ``{code, text}``)."""

    def __init__(self, code: str) -> None:
        self.code = code
        self.text = _REFUSAL_TEXTS[code]
        super().__init__(self.text)

    def detail(self) -> dict[str, str]:
        return {"code": self.code, "text": self.text}


def refusal_code(task_status: str, run_status: str) -> str | None:
    """The refusal code for a task of a run, or ``None`` when it can be relaunched.

    ``task_status`` is the task's persisted status; ``run_status`` the status of
    the hunt run that owns it. Checks the task first (a task that is not
    ``blocked`` is refused whatever the run's state), then the run (a terminal
    run refuses every write: D17).
    """
    if task_status != TaskStatus.BLOCKED.value:
        return NOT_BLOCKED_CODE
    if run_status in TERMINAL_STATES:
        return RUN_CLOSED_CODE
    return None


def redispatch_decision(
    task_status: str, run_status: str
) -> tuple[bool, str | None]:
    """``(can_redispatch, redispatch_blocked_reason)`` for one board task."""
    code = refusal_code(task_status, run_status)
    if code is None:
        return True, None
    return False, _REFUSAL_TEXTS[code]


__all__ = [
    "NOT_BLOCKED_CODE",
    "NOT_BLOCKED_TEXT",
    "RUN_CLOSED_CODE",
    "RUN_CLOSED_TEXT",
    "RedispatchRefused",
    "redispatch_decision",
    "refusal_code",
]
