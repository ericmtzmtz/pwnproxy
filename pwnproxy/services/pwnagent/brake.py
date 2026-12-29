"""The run brake (D4/D15, task 3.7): when a run hits a limit, it stops
queueing automatic turns and asks a human instead.

Two measures, both computed from the tables -- no new columns:

**Cost.** Sum of ``hunt_turns.cost`` over the run, INCLUDING ``failed`` and
``cancelled`` turns (that money was spent). Compared against
``max_cost_per_run_usd * (1 + confirmations)``, where a confirmation is a
human reply to a ``{brake: "cost"}`` question (several replies to the SAME
question still count once -- each confirmation opens one more tranche).

**Turns without a human.** Count of turns with trigger ``task_result`` or
``approval_decided``, not ``cancelled``, created STRICTLY AFTER the last
human signal. Signals, by timestamp: any human message in the run, any
``kickoff``/``manual`` turn, and any decided hunt approval
(``decided_at`` set). Looking at the message itself -- not only at turn
triggers -- matters because a human message that arrives while a
``task_result`` turn is already queued groups into that turn without
changing its trigger; but the turn was created BEFORE the message, so the
strictly-after comparison correctly leaves it out of the count.

While a brake question (a ``question`` message whose payload carries
``brake``) has no human reply, :attr:`BrakeStatus.engaged` is true and
``due`` is ``None``: the worker enqueues nothing automatic meanwhile.
:func:`engage_brake` posts that question; when both limits are reached at
once, cost goes first.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from typing import Literal

from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncEngine, async_sessionmaker

from pwnproxy.services.hunt.storage import HuntApprovalORM
from pwnproxy.services.pwnagent.config import PwnAgentConfig
from pwnproxy.services.pwnagent.contracts import MessageKind, TriggerType, TurnState
from pwnproxy.services.pwnagent.service import PwnAgentChange, PwnAgentService
from pwnproxy.services.pwnagent.storage import HuntMessageORM, HuntTurnORM

logger = logging.getLogger(__name__)

#: Payload/hand-off values a brake question can carry (``payload["brake"]``).
BrakeKind = Literal["cost", "turns"]


@dataclass(frozen=True)
class BrakeStatus:
    """One run's brake state right now (see the module docstring for how
    each measure is computed).

    Attributes:
        engaged: A brake question is still unanswered.
        question_id: That question's message id (``None`` when not engaged).
        due: The limit reached and waiting to be engaged (``None`` while
            engaged, or while nothing is reached). Cost wins over turns.
        spent_usd: Sum of the run's turn costs (known spend -- see
            :func:`engage_brake` on unknown-cost turns).
        cost_limit_usd: Current tranche: the configured per-run cap times
            one plus the number of cost confirmations so far.
        turns_without_human: Automatic turns since the last human signal.
    """

    engaged: bool
    question_id: int | None
    due: BrakeKind | None
    spent_usd: float
    cost_limit_usd: float
    turns_without_human: int


def _payload_brake(payload_text: str | None) -> BrakeKind | None:
    """The ``brake`` value of a message payload, or ``None`` if it has none
    (missing, unparseable, not an object, or not ``cost``/``turns``)."""
    if not payload_text:
        return None
    try:
        parsed = json.loads(payload_text)
    except (ValueError, TypeError):
        return None
    if not isinstance(parsed, dict):
        return None
    value = parsed.get("brake")
    if value in ("cost", "turns"):
        return value
    return None


async def brake_status(engine: AsyncEngine, run_id: str, config: PwnAgentConfig) -> BrakeStatus:
    """Compute *run_id*'s brake state against *config* (read-only).

    Args:
        engine: The session's shared hunt/pwnagent engine.
        run_id: The run to measure.
        config: The ``[pwnagent]`` limits to measure against.
    """
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with factory() as session:
        spent_raw = await session.scalar(
            select(func.coalesce(func.sum(HuntTurnORM.cost), 0.0)).where(
                HuntTurnORM.run_id == run_id
            )
        )
        spent_usd = float(spent_raw or 0.0)

        # Human replies in this run -> the messages they answer. One set
        # serves both measures below: confirmations (distinct cost-brake
        # questions answered) and engagement (a brake question with no
        # human reply pointing at it).
        reply_target_ids = {
            target
            for target in (
                await session.execute(
                    select(HuntMessageORM.in_reply_to).where(
                        HuntMessageORM.run_id == run_id,
                        HuntMessageORM.author_kind == "human",
                        HuntMessageORM.in_reply_to.is_not(None),
                    )
                )
            )
            .scalars()
            .all()
            if target is not None
        }
        confirmations = 0
        if reply_target_ids:
            parents = (
                (
                    await session.execute(
                        select(HuntMessageORM).where(
                            HuntMessageORM.id.in_(reply_target_ids),
                            HuntMessageORM.run_id == run_id,
                        )
                    )
                )
                .scalars()
                .all()
            )
            confirmations = len(
                {
                    parent.id
                    for parent in parents
                    if parent.kind == MessageKind.QUESTION.value
                    and _payload_brake(parent.payload) == "cost"
                }
            )
        cost_limit_usd = config.max_cost_per_run_usd * (1 + confirmations)

        # Last human signal, by timestamp: a human message, a kickoff/
        # manual turn, or a decided approval -- whichever is newest.
        signal_times: list[str] = []
        for latest in (
            await session.scalar(
                select(func.max(HuntMessageORM.ts)).where(
                    HuntMessageORM.run_id == run_id,
                    HuntMessageORM.author_kind == "human",
                )
            ),
            await session.scalar(
                select(func.max(HuntTurnORM.created_at)).where(
                    HuntTurnORM.run_id == run_id,
                    HuntTurnORM.trigger.in_(
                        [TriggerType.KICKOFF.value, TriggerType.MANUAL.value]
                    ),
                )
            ),
            await session.scalar(
                select(func.max(HuntApprovalORM.decided_at)).where(
                    HuntApprovalORM.run_id == run_id,
                    HuntApprovalORM.decided_at.is_not(None),
                )
            ),
        ):
            if latest:
                signal_times.append(latest)
        cutoff = max(signal_times) if signal_times else None

        turns_query = (
            select(func.count())
            .select_from(HuntTurnORM)
            .where(
                HuntTurnORM.run_id == run_id,
                HuntTurnORM.trigger.in_(
                    [TriggerType.TASK_RESULT.value, TriggerType.APPROVAL_DECIDED.value]
                ),
                HuntTurnORM.state != TurnState.CANCELLED.value,
            )
        )
        if cutoff is not None:
            turns_query = turns_query.where(HuntTurnORM.created_at > cutoff)
        turns_without_human = int(await session.scalar(turns_query) or 0)

        questions = (
            (
                await session.execute(
                    select(HuntMessageORM)
                    .where(
                        HuntMessageORM.run_id == run_id,
                        HuntMessageORM.kind == MessageKind.QUESTION.value,
                    )
                    .order_by(HuntMessageORM.id.asc())
                )
            )
            .scalars()
            .all()
        )
    open_question_id: int | None = None
    for question in questions:
        if _payload_brake(question.payload) is None:
            continue
        if question.id not in reply_target_ids:
            open_question_id = question.id
            break

    if open_question_id is not None:
        return BrakeStatus(
            engaged=True,
            question_id=open_question_id,
            due=None,
            spent_usd=spent_usd,
            cost_limit_usd=cost_limit_usd,
            turns_without_human=turns_without_human,
        )
    due: BrakeKind | None = None
    if spent_usd >= cost_limit_usd:
        due = "cost"
    elif turns_without_human >= config.max_turns_without_human:
        due = "turns"
    return BrakeStatus(
        engaged=False,
        question_id=None,
        due=due,
        spent_usd=spent_usd,
        cost_limit_usd=cost_limit_usd,
        turns_without_human=turns_without_human,
    )


async def _has_unknown_cost(service: PwnAgentService, run_id: str) -> bool:
    """True when any FINISHED turn of *run_id* has unpriced spend: no cost
    recorded, or some calls reported no cost (``cost_unknown_calls > 0``).
    Queued/running turns do not count -- their spend has not happened."""
    factory = async_sessionmaker(service.engine, expire_on_commit=False)
    async with factory() as session:
        count = await session.scalar(
            select(func.count())
            .select_from(HuntTurnORM)
            .where(
                HuntTurnORM.run_id == run_id,
                HuntTurnORM.state.in_(
                    [
                        TurnState.DONE.value,
                        TurnState.FAILED.value,
                        TurnState.CANCELLED.value,
                    ]
                ),
                or_(
                    HuntTurnORM.cost.is_(None),
                    HuntTurnORM.cost_unknown_calls > 0,
                ),
            )
        )
    return bool(count or 0)


async def engage_brake(
    service: PwnAgentService, status: BrakeStatus, run_id: str
) -> PwnAgentChange:
    """Post the brake ``question`` for a due limit (D4/D15).

    The message carries ``payload = {"brake": "cost" | "turns"}``,
    ``author_kind``/``author`` of system, and a body stating the figures.
    When the cost figure is only a partial sum (some finished turn has
    unpriced calls), the body says so ("known cost") -- a partial sum is
    never presented as the total. If both limits are reached, cost wins,
    even over a stale *status* that still says ``turns``.

    Args:
        service: The pwnagent service (posts through its single mutation
            point, so the notice/mirroring of ``post_message`` apply).
        status: A :func:`brake_status` result (recomputed by the caller;
            this function re-checks ``engaged``/``due`` defensively).
        run_id: The run to brake.

    Returns:
        The posted question's change.

    Raises:
        ValueError: The brake is already engaged, or no limit is due.
    """
    if status.engaged:
        raise ValueError("brake is already engaged: a brake question is still unanswered")
    kind: BrakeKind | None = "cost" if status.spent_usd >= status.cost_limit_usd else status.due
    if kind is None:
        raise ValueError("brake is not due: no limit is reached")
    if kind == "cost":
        body = (
            f"Brake: run cost reached the limit — spent ${status.spent_usd:.2f} "
            f"of the ${status.cost_limit_usd:.2f} limit"
        )
        if await _has_unknown_cost(service, run_id):
            body += " (known cost; some turn costs are unknown, so the real spend may be higher)"
        body += ". Reply to this question to open another tranche and continue."
    else:
        body = (
            f"Brake: {status.turns_without_human} turns ran without a human. "
            "Reply to this question to continue the run."
        )
    return await service.post_message(
        run_id,
        author_kind="system",
        author="system",
        kind=MessageKind.QUESTION.value,
        body=body,
        payload={"brake": kind},
    )
