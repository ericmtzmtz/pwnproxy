"""The run brake (D4/D15, task 3.7): when a run hits a limit, it stops
queueing automatic turns and asks a human instead.

Three measures, all computed from the tables -- no new columns:

**Cost.** Sum of ``hunt_turns.cost`` over the run, INCLUDING ``failed`` and
``cancelled`` turns (that money was spent). Compared against
``max_cost_per_run_usd * (1 + confirmations)``, where a confirmation is a
human reply to a ``{brake: "cost"}`` question (several replies to the SAME
question still count once -- each confirmation opens one more tranche).

Only runs WITHOUT their own limits are measured this way (see below). A run
whose ``hunt_runs.run_limits`` is a JSON object carrying a numeric
``cost_usd`` limit has its own limit that will pause it instead: for such a
run the cost brake is retired -- ``due`` is never ``"cost"`` and
``cost_limit_usd`` is the run's own ``run_limits["cost_usd"]`` (the
``max_cost_per_run_usd`` figure and confirmation tranches are NOT used).
Its ``turns`` and ``suggest_stop`` brakes are unchanged, and an already open
brake question keeps ``engaged`` exactly as before. A run with ``run_limits``
NULL (or not an object, or without a cost limit) keeps the behaviour above
exactly.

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

**What counts as a human reply** is decided in ONE place,
:func:`resolve_brake_questions` (every consumer -- ``brake_status``,
:func:`record_suggest_stop`, the worker's cost notice -- reads that), so the
state shown and the behaviour cannot disagree. There are two kinds of answer:

- An **explicit reply**: a human message whose ``in_reply_to`` points at the
  question. This is the only thing that answers a ``cost`` brake, because
  answering it authorizes another block of spending; it is also what opens a
  new confirmation tranche.
- A **later plain human message** in the same run (a human message with a
  higher id than the question, whether or not it replies to it): this
  answers a ``turns`` or ``suggest_stop`` brake question, whose gate only
  asks "was the person told and did they speak again" -- the real client
  sends a plain chat message when the person types in the chat box instead
  of using Reply on the question. A message older than the question never
  lifts it, and neither does a non-human message (agent, system, external).

A ``cost`` question answered by a plain message stays open; it is never
silent because :func:`post_cost_brake_notice` posts ONE system notice per
plain human message saying the cost limit still stops the run and that the
question needs Reply.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Literal

from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from pwnproxy.services.hunt.service import _decoded_run_limits
from pwnproxy.services.hunt.storage import HuntApprovalORM, HuntRunORM
from pwnproxy.services.pwnagent.config import PwnAgentConfig
from pwnproxy.services.pwnagent.contracts import (
    AUTOMATIC_TRIGGERS,
    MessageKind,
    TriggerType,
    TurnState,
)
from pwnproxy.services.pwnagent.run_limits import MODE_ASK_ME, MODE_YOLO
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


#: Brake kinds a later plain human message answers (see the module docstring):
#: their gate is "the person spoke again", not "the person authorized money".
_PLAIN_MESSAGE_ANSWERS: frozenset[BrakeKind] = frozenset({"turns", "suggest_stop"})

#: Payload marker of the system notice posted when a plain human message
#: leaves a cost brake open (see :func:`post_cost_brake_notice`).
COST_BRAKE_NOTICE_MARK = "cost_brake_notice"


@dataclass(frozen=True)
class BrakeQuestion:
    """One brake ``question`` message and how a human answered it.

    Attributes:
        question_id: The question's message id.
        kind: Its ``payload["brake"]`` value.
        explicit_reply: A human message points at it with ``in_reply_to``
            (this is what answers a ``cost`` brake).
        plain_message_id: The id of a later plain human message in the same
            run that answers it (``turns``/``suggest_stop`` only), or
            ``None``.
        answered: The question no longer engages the brake.
    """

    question_id: int
    kind: BrakeKind
    explicit_reply: bool
    plain_message_id: int | None
    answered: bool


@dataclass(frozen=True)
class BrakeResolution:
    """The one answer to "which brake question is open, and how was each
    answered?" -- computed by :func:`resolve_brake_questions`.

    Attributes:
        open_question_id: The first (lowest id) brake question still
            unanswered, or ``None`` when every brake question is answered.
        questions: Every brake question of the run, oldest first.
        confirmations: Distinct ``cost`` brake questions with an explicit
            reply (one per tranche opened; a plain message never counts).
        later_human_message_ids: Ids of human messages that are a LATER plain
            message than ``open_question_id`` (the messages a cost notice is
            still owed for), oldest first.
    """

    open_question_id: int | None
    questions: tuple[BrakeQuestion, ...]
    confirmations: int
    later_human_message_ids: tuple[int, ...]

    def question(self, question_id: int) -> BrakeQuestion | None:
        """The resolved brake question with *question_id*, or ``None``."""
        for question in self.questions:
            if question.question_id == question_id:
                return question
        return None


async def resolve_brake_questions(engine: AsyncEngine, run_id: str) -> BrakeResolution:
    """Resolve every brake ``question`` of *run_id* against its human messages.

    The SINGLE place that decides whether a brake question is still open; all
    consumers (``brake_status``, :func:`record_suggest_stop`,
    :func:`post_cost_brake_notice`) call it so they can never disagree.

    A brake question is a ``question`` message whose payload carries a valid
    ``brake`` value (``cost``/``turns``/``suggest_stop``), ordered by id. Its
    answer is:

    - **explicit**: a human message in this run whose ``in_reply_to`` is the
      question's id;
    - **plain**: a later human message in this run (higher id), which answers
      a ``turns``/``suggest_stop`` question only -- a ``cost`` question needs
      the explicit reply.

    Read-only.
    """
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with factory() as session:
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
        human_rows = (
            (
                await session.execute(
                    select(HuntMessageORM)
                    .where(
                        HuntMessageORM.run_id == run_id,
                        HuntMessageORM.author_kind == "human",
                    )
                    .order_by(HuntMessageORM.id.asc())
                )
            )
            .scalars()
            .all()
        )
    human_ids = [int(row.id) for row in human_rows]
    explicit_reply_ids = {int(row.in_reply_to) for row in human_rows if row.in_reply_to is not None}

    resolved: list[BrakeQuestion] = []
    for question in questions:
        kind = _payload_brake(question.payload)
        if kind is None:
            continue
        assert question.id is not None
        question_id = int(question.id)
        explicit = question_id in explicit_reply_ids
        plain_message_id: int | None = None
        if not explicit and kind in _PLAIN_MESSAGE_ANSWERS:
            later = [human_id for human_id in human_ids if human_id > question_id]
            if later:
                plain_message_id = later[0]
        resolved.append(
            BrakeQuestion(
                question_id=question_id,
                kind=kind,
                explicit_reply=explicit,
                plain_message_id=plain_message_id,
                answered=explicit or plain_message_id is not None,
            )
        )

    open_question_id = next(
        (question.question_id for question in resolved if not question.answered), None
    )
    confirmations = sum(
        1 for question in resolved if question.kind == "cost" and question.explicit_reply
    )
    later_human_message_ids: tuple[int, ...] = ()
    if open_question_id is not None:
        open_kind = next(
            question.kind for question in resolved if question.question_id == open_question_id
        )
        if open_kind == "cost":
            later_human_message_ids = tuple(
                human_id for human_id in human_ids if human_id > open_question_id
            )
    return BrakeResolution(
        open_question_id=open_question_id,
        questions=tuple(resolved),
        confirmations=confirmations,
        later_human_message_ids=later_human_message_ids,
    )


async def _own_cost_limit_usd(session: AsyncSession, run_id: str) -> float | None:
    """The run's own ``cost_usd`` limit from ``hunt_runs.run_limits``, or ``None``.

    ``None`` when the run has no stored limits (NULL column, pre-column row),
    the decoded value is not a JSON object, or it carries no numeric
    ``cost_usd``. Decoded with the same :func:`_decoded_run_limits` the hunt
    service uses to publish the run, so both read the same object.
    """
    raw = await session.scalar(
        select(HuntRunORM.run_limits).where(HuntRunORM.id == run_id)
    )
    decoded = _decoded_run_limits(raw)
    if decoded is None:
        return None
    value = decoded.get("cost_usd")
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value)


async def _own_idle_turns_limit(session: AsyncSession, run_id: str) -> int | None:
    """The run's own ``idle_turns`` limit when the supervisor enforces it, or ``None``.

    ``None`` (the turns brake keeps its old behaviour) unless the run is a
    run-mode run: ``hunt_runs.run_mode`` is ``ask_me`` or ``yolo`` AND its own
    ``hunt_runs.run_limits`` carries a numeric ``idle_turns``. Such a run's
    idle limit is enforced by the supervisor (it pauses the run with
    ``by="limit"``/``reason="idle_turns"``), so the old "turns without a
    human" brake is retired -- ``due`` is never ``"turns"``.

    A run with no mode (``None``, older; or a ``supervised`` one) keeps the
    turns brake exactly as before.
    """
    row = (
        await session.execute(
            select(HuntRunORM.run_mode, HuntRunORM.run_limits).where(
                HuntRunORM.id == run_id
            )
        )
    ).first()
    if row is None:
        return None
    mode = str(row.run_mode or "").strip().lower()
    if mode not in (MODE_ASK_ME, MODE_YOLO):
        return None
    decoded = _decoded_run_limits(row.run_limits)
    if decoded is None:
        return None
    value = decoded.get("idle_turns")
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if float(value) != int(value):
        return None
    return int(value)


async def brake_status(engine: AsyncEngine, run_id: str, config: PwnAgentConfig) -> BrakeStatus:
    """Compute *run_id*'s brake state against *config* (read-only).

    A run whose own ``hunt_runs.run_limits`` carries a ``cost_usd`` limit no
    longer trips the cost brake: ``due`` is never ``"cost"`` and
    ``cost_limit_usd`` is that own limit (its own limit pauses it instead).
    ``turns`` and an already open question (``engaged``) are unchanged.

    Args:
        engine: The session's shared hunt/pwnagent engine.
        run_id: The run to measure.
        config: The ``[pwnagent]`` limits to measure against.
    """
    # Which brake question is open (and which cost questions were
    # confirmed) is decided in ONE place shared by every consumer:
    # resolve_brake_questions.
    resolution = await resolve_brake_questions(engine, run_id)

    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with factory() as session:
        own_cost_limit_usd = await _own_cost_limit_usd(session, run_id)
        own_idle_limit = await _own_idle_turns_limit(session, run_id)
        spent_raw = await session.scalar(
            select(func.coalesce(func.sum(HuntTurnORM.cost), 0.0)).where(
                HuntTurnORM.run_id == run_id
            )
        )
        spent_usd = float(spent_raw or 0.0)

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

    open_question_id = resolution.open_question_id
    if own_cost_limit_usd is not None:
        # The run carries its own cost limit (``hunt_runs.run_limits``): the
        # old cost brake is retired -- its limit will pause the run instead.
        # ``due`` is never "cost" and ``cost_limit_usd`` is the run's own.
        cost_limit_usd = own_cost_limit_usd
    else:
        cost_limit_usd = config.max_cost_per_run_usd * (1 + resolution.confirmations)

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
    if own_cost_limit_usd is None and spent_usd >= cost_limit_usd:
        due = "cost"
    elif own_idle_limit is None and turns_without_human >= config.max_turns_without_human:
        # A run-mode run with its own ``idle_turns`` retires this brake: the
        # supervisor pauses it with ``by="limit"``/``reason="idle_turns"``.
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
    service: PwnAgentService,
    run_id: str,
    reason: str,
    *,
    gaps: Sequence[dict[str, str]] | None = None,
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
        gaps: Coverage gaps of the run (design D6, tasks.md 2.8): when given
            and the suggestion is the second consecutive one, the brake
            question lists them for the person deciding whether to stop.

    Returns:
        What happened (see :class:`SuggestStopResult`).
    """
    resolution = await resolve_brake_questions(service.engine, run_id)
    open_question_id = resolution.open_question_id
    answered_suggest_question_ids = {
        question.question_id
        for question in resolution.questions
        if question.kind == "suggest_stop" and question.answered
    }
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
        orchestrator_rows = [
            row for row in rows if row.author_kind == "agent" and row.author == "orchestrator"
        ]
        marker = orchestrator_rows[-1] if orchestrator_rows else None
        previous_reason = (
            _payload_suggest_stop_reason(marker.payload) if marker is not None else None
        )
        marker_id = int(marker.id) if marker is not None and marker.id is not None else -1
        consecutive = (
            marker is not None
            and previous_reason is not None
            and not any(
                question_id > marker_id for question_id in answered_suggest_question_ids
            )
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
        if gaps:
            hosts = ", ".join(str(gap.get("host") or "") for gap in gaps if gap.get("host"))
            if hosts:
                body += f" Hosts without finished work: {hosts}."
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


async def post_cost_brake_notice(
    service: PwnAgentService, run_id: str, config: PwnAgentConfig
) -> list[int]:
    """Post the one system notice a plain human message owes when a ``cost``
    brake is still open, and return the message ids it was posted for.

    A ``cost`` brake needs an explicit reply: a plain chat message does not
    answer it and never opens another tranche, so without this notice the
    run would stay stopped in silence -- the person typed "continue" (which
    did run a turn) and saw nothing explaining that the run is still braked.
    For each later plain human message than the open ``cost`` question that
    has no notice yet, ONE system message is posted through
    :meth:`PwnAgentService.post_message` saying the run is still stopped by
    its cost limit, the spent amount, the limit, and that the person must use
    Reply on the question (``#<id>``). It never duplicates: the notice
    carries ``payload = {"mark": COST_BRAKE_NOTICE_MARK, "question_id": ...,
    "for_message_id": ...}`` and a later call skips any plain message that
    already has one.

    Does nothing (returns ``[]``) when no brake question is open, or when the
    open one is not a ``cost`` brake.

    Args:
        service: The pwnagent service (posts through its single mutation
            point, so the notice/mirroring of ``post_message`` apply).
        run_id: The run to check.
        config: The ``[pwnagent]`` limits (for the limit figure).

    Returns:
        The ids of the plain human messages a notice was posted for (oldest
        first); empty when none was needed or everything was already noticed.
    """
    resolution = await resolve_brake_questions(service.engine, run_id)
    open_question_id = resolution.open_question_id
    if open_question_id is None:
        return []
    open_question = resolution.question(open_question_id)
    if open_question is None or open_question.kind != "cost":
        return []
    pending = list(resolution.later_human_message_ids)
    if not pending:
        return []
    factory = async_sessionmaker(service.engine, expire_on_commit=False)
    async with factory() as session:
        rows = (
            (
                await session.execute(
                    select(HuntMessageORM).where(
                        HuntMessageORM.run_id == run_id,
                        HuntMessageORM.author_kind == "system",
                    )
                )
            )
            .scalars()
            .all()
        )
    noticed = {
        _payload_notice_for_message_id(row.payload)
        for row in rows
        if _payload_notice_for_message_id(row.payload) is not None
    }
    posted: list[int] = []
    status = await brake_status(service.engine, run_id, config)
    for message_id in pending:
        if message_id in noticed:
            continue
        body = (
            f"The run is still stopped by its cost limit — spent ${status.spent_usd:.2f} "
            f"of the ${status.cost_limit_usd:.2f} limit. This message does not answer the "
            f"brake: use Reply on question #{open_question_id} to open another tranche and "
            "continue."
        )
        await service.post_message(
            run_id,
            author_kind="system",
            author="system",
            kind=MessageKind.SYSTEM.value,
            body=body,
            payload={
                "mark": COST_BRAKE_NOTICE_MARK,
                "question_id": open_question_id,
                "for_message_id": message_id,
            },
        )
        posted.append(message_id)
    return posted


def _payload_notice_for_message_id(payload_text: str | None) -> int | None:
    """The ``for_message_id`` of a cost-brake notice payload, or ``None``."""
    if not payload_text:
        return None
    try:
        parsed = json.loads(payload_text)
    except (ValueError, TypeError):
        return None
    if not isinstance(parsed, dict):
        return None
    if parsed.get("mark") != COST_BRAKE_NOTICE_MARK:
        return None
    value = parsed.get("for_message_id")
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    return None


__all__ = [
    "COST_BRAKE_NOTICE_MARK",
    "BrakeKind",
    "BrakeQuestion",
    "BrakeResolution",
    "BrakeStatus",
    "SuggestStopResult",
    "brake_status",
    "engage_brake",
    "post_cost_brake_notice",
    "record_suggest_stop",
    "resolve_brake_questions",
]
