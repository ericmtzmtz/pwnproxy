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

#: Instruction of the closing call granted when the per-task COST budget is
#: nearly spent (80 % of the cap): one last call that may only close. It says
#: the cost budget is what runs out, never the steps, so the model does not
#: expect the step count to be the reason.
LAST_CALL_COST_INSTRUCTION = (
    "This is your LAST call: the per-task cost budget is nearly spent (not the "
    "step limit), so no further tool calls are possible. You may only call "
    "finish_task now. Close with what was established, what was not tested and "
    "why, and mark the task partial when the work stayed incomplete. Never "
    "report clean unless the task was really tested and nothing was found."
)

#: Same closing call for a ``kind = "review"`` task: the only close tool is
#: ``finish_review`` and the verdict must be the one the evidence supports.
LAST_CALL_COST_INSTRUCTION_REVIEW = (
    "This is your LAST call: the per-task cost budget is nearly spent (not the "
    "step limit), so no further tool calls are possible. You may only call "
    "finish_review now. Give the verdict the evidence supports and the reasons; "
    "use inconclusive when the evidence you saw does not settle it."
)

#: Opening of the forced ``partial`` summary when the model did not close on
#: its last step (the step budget ran out).
FORCED_PARTIAL_HEADER = (
    "Closed by the step budget: the model did not call finish_task on its last step. "
    "Status is partial (the work stayed incomplete); nothing below is a confirmed result."
)

#: The same header when what ran out was the per-task COST budget (last call
#: granted at 80 % of the cap and still not closed): the header must name the
#: real cause, never blame steps that were still left.
FORCED_PARTIAL_HEADER_COST = (
    "Closed by the cost budget: the model did not call finish_task on its last call. "
    "Status is partial (the work stayed incomplete); nothing below is a confirmed result."
)


def last_call_cost_instruction(*, is_review: bool = False) -> str:
    """The cost-exhaustion closing instruction for a work or a review task."""
    return (
        LAST_CALL_COST_INSTRUCTION_REVIEW if is_review else LAST_CALL_COST_INSTRUCTION
    )


def cost_last_call_message(known_cost_usd: float, max_cost_usd: float) -> str:
    """The transient message announcing the cost-driven closing call.

    Delimited with the same marker pair as the steps message, so it is never
    persisted in ``agent_state`` either. Says which budget is running out and
    how much of it is spent.
    """
    spent = min(known_cost_usd / max_cost_usd * 100.0, 100.0) if max_cost_usd > 0 else 0.0
    return (
        f"{STEPS_REMAINING_BEGIN}\n"
        f"Cost budget nearly spent: ${known_cost_usd:.4f} of ${max_cost_usd:.4f} "
        f"({spent:.0f}%). This is your last call: close now."
        f"\n{STEPS_REMAINING_END}"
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
    cause: str = "steps",
) -> str:
    """Summary of the ``partial`` result the loop closes with by itself.

    Built from the model's last text (the literal final answer that was not a
    valid ``finish_task``) and what tools actually ran, so a task closed by the
    step budget never ends with an empty "max steps reached" row.

    *cause* names which budget ran out: ``"steps"`` (the default) uses
    :data:`FORCED_PARTIAL_HEADER`, ``"cost"`` uses
    :data:`FORCED_PARTIAL_HEADER_COST` so the summary never blames a step
    limit that was not the reason.
    """
    text = last_text.strip() or _NO_TEXT
    tools_line = ", ".join(executed_tools) if executed_tools else "(none)"
    header = FORCED_PARTIAL_HEADER_COST if cause == "cost" else FORCED_PARTIAL_HEADER
    steps_line = (
        f"Steps used: {steps} (no step limit)."
        if max_steps == 0
        else f"Steps used: {steps} of {max_steps}."
    )
    return (
        f"{header}\n"
        f"{steps_line}\n"
        f"Tools run: {tools_line}.\n"
        f"Model's last text:\n{text}"
    )
