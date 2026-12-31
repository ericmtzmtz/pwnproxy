"""The run brake (D4/D15, task 3.7): when a run hits a limit, it stops
queueing automatic turns and asks a human instead.

Three measures, all computed from the tables -- no new columns:

**Cost.** Sum of ``hunt_turns.cost`` over the run, INCLUDING ``failed`` and
``cancelled`` turns (that money was spent). Compared against
``max_cost_per_run_usd * (1 + confirmations)``, where a confirmation is a
human reply to a ``{brake: "cost"}`` question (several replies to the SAME
question still count once -- each confirmation opens one more tranche).

**Turns without a human.** Count of turns whose trigger is AUTOMATIC
(:data:`~pwnproxy.services.pwnagent.contracts.AUTOMATIC_TRIGGERS`:
``task_result``, ``approval_decided``, ``scheduled``, ``external_message``),
not ``cancelled``, created STRICTLY AFTER the last human signal. Signals, by
timestamp: any human message in the run, any
``kickoff``/``manual`` turn, and any decided hunt approval
(``decided_at`` set). Looking at the message itself -- not only at turn
triggers -- matters because a human message that arrives while a
``task_result`` turn is already queued groups into that turn without
changing its trigger; but the turn was created BEFORE the message, so the
strictly-after comparison correctly leaves it out of the count.

**The orchestrator's own judgement (D19).** The orchestrator may emit
``suggest_stop`` with a free-text ``reason`` when it believes the run is no
longer making progress. Each suggestion is recorded as an orchestrator
``text`` message whose payload is ``{"suggest_stop": reason}`` (no new
columns, same style as the measures above). A suggestion is *consecutive*
when its marker is the latest orchestrator-authored message, no task
created by the orchestrator postdates the marker, and no human has
answered a ``suggest_stop`` brake question since. The SECOND consecutive
suggestion engages this brake through the same human gate as cost/turns
(a ``question`` with ``payload = {"brake": "suggest_stop"}`` carrying both
reasons in its body); a first suggestion only records the marker, whose
body tells the model that a second consecutive suggestion is required.

While a brake question (a ``question`` message whose payload carries
``brake``) has no human reply, :attr:`BrakeStatus.engaged` is true and
``due`` is ``None``: the worker enqueues nothing automatic meanwhile.
:func:`engage_brake` posts that question; when both limits are reached at
once, cost goes first. A ``suggest_stop`` brake is posted by
:func:`record_suggest_stop` instead (it needs the two reasons, which
:func:`engage_brake` never sees).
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
from pwnproxy.services.pwnagent.contracts import (
    AUTOMATIC_TRIGGERS,
    MessageKind,
    TriggerType,
    TurnState,
)
from pwnproxy.services.pwnagent.service import PwnAgentChange, PwnAgentService
from pwnproxy.services.pwnagent.storage import HuntMessageORM, HuntTaskORM, HuntTurnORM

logger = logging.getLogger(__name__)

#: Payload/hand-off values a brake question can carry (``payload["brake"]``).
BrakeKind = Literal["cost", "turns", "suggest_stop"]


@dataclass(frozen=True)
class BrakeStatus:
    """One run's brake state right now (see the module docstring for how
    each measure is computed).

    Attributes:
        engaged: A brake question is still unanswered.
        question_id: That question's message id (``None`` when not engaged).
        due: The limit reached and waiting to be engaged (``None`` while
            engaged, or while nothing is reached). Cost wins over turns.
            Never ``"suggest_stop"``: that brake engages directly from
            :func:`record_suggest_stop`, it is never merely due.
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
    (missing, unparseable, not an object, or not ``cost``/``turns``/
    ``suggest_stop``)."""
    if not payload_text:
        return None
    try:
        parsed = json.loads(payload_text)
    except (ValueError, TypeError):
        return None
    if not isinstance(parsed, dict):
        return None
    value = parsed.get("brake")
    if value in ("cost", "turns", "suggest_stop"):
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

        # One list of automatic triggers (contracts.AUTOMATIC_TRIGGERS):
        # task_result, approval_decided, scheduled and external_message all
        # raise the "turns without a human" measure and never reset it (the
        # signal list above names only kickoff/manual plus human messages).
        turns_query = (
            select(func.count())
            .select_from(HuntTurnORM)
            .where(
                HuntTurnORM.run_id == run_id,
                HuntTurnORM.trigger.in_(sorted(AUTOMATIC_TRIGGERS)),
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
    if kind == "suggest_stop":
        raise ValueError("suggest_stop brakes are engaged by record_suggest_stop, not engage_brake")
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


@dataclass(frozen=True)
class SuggestStopResult:
    """The outcome of one ``suggest_stop`` action (D19).

    Attributes:
        engaged: A brake question is (now, or already) waiting for a human.
        consecutive: This suggestion was the second in a row and posted that
            question. ``False`` for a first suggestion, and for a suggestion
            that arrived while a brake was already engaged.
        question_id: The open brake question's message id (``None`` when
            nothing is engaged).
        marker_id: The recorded marker message's id, on a first suggestion
            (``None`` otherwise).
        previous_reason: The first suggestion's ``reason``, when
            ``consecutive`` (``None`` otherwise).
    """

    engaged: bool
    consecutive: bool
    question_id: int | None
    marker_id: int | None
    previous_reason: str | None


def _payload_suggest_stop_reason(payload_text: str | None) -> str | None:
    """The ``reason`` of a suggestion marker payload, or ``None`` when the
    payload carries no usable ``suggest_stop`` reason."""
    if not payload_text:
        return None
    try:
        parsed = json.loads(payload_text)
    except (ValueError, TypeError):
        return None
    if not isinstance(parsed, dict):
        return None
    value = parsed.get("suggest_stop")
    return value if isinstance(value, str) and value else None


async def record_suggest_stop(
    service: PwnAgentService, run_id: str, reason: str
) -> SuggestStopResult:
    """Record one orchestrator ``suggest_stop`` and engage the brake on the
    second consecutive one (D19; see the module docstring for what counts
    as consecutive).

    A first suggestion posts only a marker ``text`` message (orchestrator
    narration carrying ``payload = {"suggest_stop": reason}``) whose body
    states up front that a second consecutive suggestion is required before
    a human is asked -- the model reads it back in the next digest. The
    second consecutive suggestion posts the usual brake ``question`` with
    ``payload = {"brake": "suggest_stop"}`` and BOTH reasons in its body,
    through the same human gate as cost/turns. While ANY brake question
    stands unanswered nothing new is posted and the open question is
    reported back.

    Args:
        service: The pwnagent service (posts through its single mutation
            point, so the notice/mirroring of ``post_message`` apply).
        run_id: The run the suggestion belongs to.
        reason: Why the orchestrator believes there is no more progress.

    Returns:
        What happened (see :class:`SuggestStopResult`).
    """
    factory = async_sessionmaker(service.engine, expire_on_commit=False)
    async with factory() as session:
        rows = (
            (
                await session.execute(
                    select(HuntMessageORM)
                    .where(HuntMessageORM.run_id == run_id)
                    .order_by(HuntMessageORM.id.asc())
                )
            )
            .scalars()
            .all()
        )
        reply_target_ids = {
            row.in_reply_to
            for row in rows
            if row.author_kind == "human" and row.in_reply_to is not None
        }
        open_question_id: int | None = None
        answered_suggest_question_ids: set[int] = set()
        for row in rows:
            if row.kind != MessageKind.QUESTION.value or _payload_brake(row.payload) is None:
                continue
            assert row.id is not None
            if row.id in reply_target_ids:
                if _payload_brake(row.payload) == "suggest_stop":
                    answered_suggest_question_ids.add(row.id)
            elif open_question_id is None:
                open_question_id = row.id
        orchestrator_rows = [
            row for row in rows if row.author_kind == "agent" and row.author == "orchestrator"
        ]
        marker = orchestrator_rows[-1] if orchestrator_rows else None
        previous_reason = (
            _payload_suggest_stop_reason(marker.payload) if marker is not None else None
        )
        consecutive = (
            marker is not None
            and previous_reason is not None
            and not any(question_id > marker.id for question_id in answered_suggest_question_ids)
        )
        if consecutive:
            assert marker is not None
            task_after_marker = await session.scalar(
                select(func.count())
                .select_from(HuntTaskORM)
                .where(
                    HuntTaskORM.run_id == run_id,
                    HuntTaskORM.created_by == "agent:orchestrator",
                    HuntTaskORM.created_at > marker.ts,
                )
            )
            consecutive = not bool(task_after_marker or 0)
    if open_question_id is not None:
        return SuggestStopResult(
            engaged=True,
            consecutive=False,
            question_id=open_question_id,
            marker_id=None,
            previous_reason=None,
        )
    if consecutive:
        assert previous_reason is not None
        body = (
            "Brake: the orchestrator suggested stopping this run twice in a row "
            f'with no other action in between. First suggestion: "{previous_reason}". '
            f'Second suggestion: "{reason}". '
            "Reply to this question to continue the run."
        )
        change = await service.post_message(
            run_id,
            author_kind="system",
            author="system",
            kind=MessageKind.QUESTION.value,
            body=body,
            payload={"brake": "suggest_stop"},
        )
        return SuggestStopResult(
            engaged=True,
            consecutive=True,
            question_id=int(change.item["id"]),
            marker_id=None,
            previous_reason=previous_reason,
        )
    body = (
        "Stop suggestion recorded (1 of 2): a second consecutive suggest_stop "
        f"action is required before a human is asked to decide. Reason: {reason}"
    )
    change = await service.post_message(
        run_id,
        author_kind="agent",
        author="orchestrator",
        kind=MessageKind.TEXT.value,
        body=body,
        payload={"suggest_stop": reason},
    )
    return SuggestStopResult(
        engaged=False,
        consecutive=False,
        question_id=None,
        marker_id=int(change.item["id"]),
        previous_reason=None,
    )
