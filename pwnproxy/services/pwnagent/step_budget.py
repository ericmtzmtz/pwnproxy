"""Per-role step budgets: pure prompt/result text (no IO, no state).

One specialist loop has a step budget that depends on its ROLE
(``[pwnagent.max_steps_by_role]``; see
:func:`pwnproxy.services.pwnagent.config.resolve_max_steps`):

- a positive limit: the system block states it and every model call carries a
  fresh transient message saying how many steps remain; the last allowed step
  offers ONLY ``finish_task`` and asks the model to close with what was
  established and what was not tested. If the model still does not close, the
  loop closes the task with a ``partial`` result built from the model's last
  text and the tools that ran (never ``clean``).
- ``0``: no step limit. The system block says so and that the cost cap and
  the turn time still apply; the loop has no step cap at all (the other
  brakes -- per-task cost, request budget, scope, approvals, turn timeout --
  are untouched).

This module only builds the text pieces so they are testable without a loop.
"""
from __future__ import annotations

from collections.abc import Sequence

#: Delimiters of the transient steps-remaining message. It is appended to the
#: COPY of the history sent to the model on each call and never written to
#: ``state.history``, so it is never persisted in ``agent_state``.
STEPS_REMAINING_BEGIN = "<<<PWNPROXY-STEPS-REMAINING>>>"
STEPS_REMAINING_END = "<<<PWNPROXY-STEPS-REMAINING-END>>>"

#: Instruction of the last allowed step: the ONLY tool offered is
#: ``finish_task``; the model is told to close with what it established, what
#: it did not test and why.
LAST_STEP_INSTRUCTION = (
    "This is your LAST step: no further tool calls are possible. You may only "
    "call finish_task now. Close with what was established, what was not tested "
    "and why, and mark the task partial when the work stayed incomplete. Never "
    "report clean unless the task was really tested and nothing was found."
)

#: Last-step instruction of a ``kind = "review"`` task: the only close tool is
#: ``finish_review``, so the work-task text (which names ``finish_task``) would
#: offer a tool the loop never offers a review.
LAST_STEP_INSTRUCTION_REVIEW = (
    "This is your LAST step: no further tool calls are possible. You may only "
    "call finish_review now. Give the verdict the evidence supports and the "
    "reasons; use inconclusive when the evidence you saw does not settle it."
)


def last_step_instruction(*, is_review: bool = False) -> str:
    """The last-step instruction for a work task or a review task."""
    return LAST_STEP_INSTRUCTION_REVIEW if is_review else LAST_STEP_INSTRUCTION

#: Opening of the forced ``partial`` summary when the model did not close on
#: its last step.
FORCED_PARTIAL_HEADER = (
    "Closed by the step budget: the model did not call finish_task on its last step. "
    "Status is partial (the work stayed incomplete); nothing below is a confirmed result."
)

#: Sentence used when the model produced no text at all on its last step.
_NO_TEXT = "(the model produced no text on its last step)"


def steps_available_text(max_steps: int) -> str:
    """The ``- steps available:`` value of the system block for *max_steps*.

    ``0`` is "no step limit" and says so, with the brakes that still apply.
    """
    if max_steps == 0:
        return (
            "no step limit for this role; the per-task cost cap and the turn time "
            "limit still apply, and so do the request budget, the scope and the "
            "approval rules"
        )
    return str(max_steps)


def steps_remaining_message(max_steps: int, remaining: int) -> str:
    """The transient per-call message telling the model how many steps remain.

    *remaining* is ``max_steps - steps_done`` (at least 0). Delimited with its
    own marker pair so it can never be confused with a tool answer or a
    system block.
    """
    noun = "step" if remaining == 1 else "steps"
    return (
        f"{STEPS_REMAINING_BEGIN}\n"
        f"Steps remaining: {remaining} {noun} (limit {max_steps} for this role)."
        + (" This is your last step." if remaining == 1 else "")
        + f"\n{STEPS_REMAINING_END}"
    )


def forced_partial_summary(
    *,
    last_text: str,
    executed_tools: Sequence[str],
    steps: int,
    max_steps: int,
) -> str:
    """Summary of the ``partial`` result the loop closes with by itself.

    Built from the model's last text (the literal final answer that was not a
    valid ``finish_task``) and what tools actually ran, so a task closed by the
    step budget never ends with an empty "max steps reached" row.
    """
    text = last_text.strip() or _NO_TEXT
    tools_line = ", ".join(executed_tools) if executed_tools else "(none)"
    return (
        f"{FORCED_PARTIAL_HEADER}\n"
        f"Steps used: {steps} of {max_steps}.\n"
        f"Tools run: {tools_line}.\n"
        f"Model's last text:\n{text}"
    )
