"""Run supervisor: decides what to do when a turn ends without leaving work.

A pwnagent run used to sit in ``Running`` forever when a turn finished and
nothing else woke the orchestrator. The supervisor answers that with plain
code, never an LLM: it reads what the last turn did, how many idle turns came
before it, and returns ONE action -- wake the orchestrator (``enqueue``),
pause the run (``pause``), wait for the next check (``wait``) or nothing.

The module has two halves:

* pure rules -- :func:`classify_turn`, :func:`backoff_s`, :func:`observe`,
  :func:`decide` and :func:`only_person_left` -- over plain dicts; no read, no
  write, no clock of their own (``now`` is always passed in);
* the persisted state (:class:`SupervisorState`, one row per run in
  ``pwnagent_supervisor``): :func:`load_state`, :func:`save_state`,
  :func:`reset_state` and :func:`next_attempt_object`.

The worker publishes the state of a run (``autonomy.py`` reads it for the
``next_attempt`` and ``usage.idle_turns`` fields of the run's autonomy object
and calls :func:`reset_state` when a paused run is resumed). Every timestamp
is ISO 8601 UTC with offset
(:func:`pwnproxy.services.hunt.storage.utc_now_iso`) and is compared as a
``datetime``, never as text.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from weakref import WeakSet

from sqlalchemy import func, select, update
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import AsyncEngine

from pwnproxy.services.hunt.service import (
    APPROVAL_DECIDER_ORCHESTRATOR,
    APPROVAL_DECIDER_PERSON,
)
from pwnproxy.services.hunt.storage import utc_now_iso
from pwnproxy.services.pwnagent.contracts import TERMINAL_TURN_STATES, TaskStatus, TurnState
from pwnproxy.services.pwnagent.run_finish import (
    APPROVALS_OPEN_CODE,
    QUESTIONS_OPEN_CODE,
    TASKS_OPEN_CODE,
    finish_blockers,
)
from pwnproxy.services.pwnagent.run_limits import MODE_ASK_ME, MODE_YOLO
from pwnproxy.services.pwnagent.storage import HuntTurnORM, pwnagent_supervisor

logger = logging.getLogger(__name__)

# ── Vocabulary ──────────────────────────────────────────────────────────────

#: Values :func:`classify_turn` answers (also the ``last_class`` argument of
#: :func:`decide`).
CLASS_OK = "ok"
CLASS_NEUTRAL = "neutral"
CLASS_TRANSIENT = "transient"
CLASS_DEFINITIVE = "definitive"
TURN_CLASSES: frozenset[str] = frozenset(
    {CLASS_OK, CLASS_NEUTRAL, CLASS_TRANSIENT, CLASS_DEFINITIVE}
)

#: Values :func:`decide` answers as its action.
ACTION_NONE = "none"
ACTION_ENQUEUE = "enqueue"
ACTION_PAUSE = "pause"
ACTION_WAIT = "wait"
ACTIONS: frozenset[str] = frozenset({ACTION_NONE, ACTION_ENQUEUE, ACTION_PAUSE, ACTION_WAIT})

#: What :attr:`SupervisorState.next_kind` may be (``None`` = nothing pending).
NEXT_KIND_CONTINUE = "continue"
NEXT_KIND_RETRY = "retry"
NEXT_KINDS: frozenset[str] = frozenset({NEXT_KIND_CONTINUE, NEXT_KIND_RETRY})

#: ``Decision.by`` of a pause: the limit guard pauses ``by="limit"``, a
#: configuration or provider problem pauses ``by="error"``.
PAUSE_BY_ERROR = "error"
PAUSE_BY_LIMIT = "limit"

#: ``Decision.reason`` of each pause the supervisor asks for.
REASON_CONFIGURATION_ERROR = "configuration_error"
REASON_PROVIDER_ERROR = "provider_error"
REASON_IDLE_TURNS = "idle_turns"

#: ``Decision.reason`` of a non-pause action (the server sentence, never a
#: model's text).
REASON_NEW_WORK = "No new work after the last turn"
REASON_INTERRUPTED = "The last turn was interrupted"
REASON_PROVIDER_FAILED = "The model provider failed"

#: Run statuses the supervisor acts on (a paused, finished or closed run is
#: none of its business).
ACTIVE_STATUSES: frozenset[str] = frozenset({"running", "awaiting_approval"})

#: Shapes of :func:`backoff_s`: 30 s, doubling, capped at 15 min.
BACKOFF_BASE_S = 30
BACKOFF_MAX_S = 900

#: A transient failure that already retried this many times pauses the run
#: (``decide`` rule 3: ``retries > MAX_RETRIES``).
MAX_RETRIES = 5

#: ``max_attempts`` published by :func:`next_attempt_object` for a retry.
RETRY_MAX_ATTEMPTS = MAX_RETRIES

#: HTTP statuses of a failed provider call that no retry can fix: the key is
#: rejected, the account has no balance, the key is forbidden or the provider
#: does not know the model.
DEFINITIVE_HTTP_STATUSES: frozenset[int] = frozenset({401, 402, 403, 404})

#: ``"HTTP <status> from <provider>"`` as ``pwnproxy.ai.llm.providers.base``
#: builds it, anywhere in the turn's error text.
_HTTP_STATUS_RE = re.compile(r"HTTP (\d{3}) from ", re.IGNORECASE)

#: A turn error that ended the turn without a provider being at fault:
#: nothing was applied, the reply was unusable, the turn cost cap stopped it
#: or the run closed under it. All of them count as an IDLE turn (``ok``).
_IDLE_TURN_ERRORS: tuple[str, ...] = (
    "all actions rejected",
    "invalid orchestrator output",
    "turn cost cap",
    "run closed",
)

#: A turn error left by ``recover_interrupted`` (``service.py``): the process
#: died mid-turn, which says nothing about the provider or the configuration.
INTERRUPTED_BY_RESTART_ERROR = "interrupted by restart"

#: Configuration errors that are definite whatever else was tried: the text
#: of ``slots.ts``/the routing table (``Invalid model ...``, ``Invalid
#: reasoning effort ...``, ``Invalid model_ids ...``), the reason of a pin
#: that cannot be routed at all, a pinned provider the client could not build
#: (``pinned provider '<x>' is not configured``,
#: ``pwnproxy.ai.llm.client``) and an empty chain (``no LLM provider
#: configured (set an api_key or install/run Ollama)``): every one of them
#: needs a configuration change, no retry fixes it.
_CONFIGURATION_ERROR_PREFIXES: tuple[str, ...] = (
    "invalid model",
    "invalid reasoning effort",
    "invalid model_ids",
    "unrecognized model format",
    "unknown effort",
    "unknown provider",
    "model not usable",
    "no llm provider configured",
    "pinned provider '",
)

#: ``resolve_role_llm``'s own unusable reason when nothing pinned anywhere is
#: configured (``model_routing.build_model_route``): also definite.
_CONFIGURATION_ERROR_EXACT: frozenset[str] = frozenset(
    {
        "no model configured",
        "the provider is not configured",
        "not named in [ai]",
        "no api key configured",
    }
)

#: A pinned provider that is named and not the first candidate of the chain
#: (``pinned provider '<x>' is not configured``) is definite wherever it
#: sits; only the empty-chain and the pin-of-index-0 texts are prefixes.
_PINNED_PROVIDER_RE = re.compile(r"^pinned provider '[^']+' is not configured")

#: Triggers whose FIRST idle turn already counts as one: a person or a
#: kickoff asked for this turn, so an idle answer is the first one, never a
#: second chance inherited from an earlier quiet turn.
_FRESH_IDLE_TRIGGERS: frozenset[str] = frozenset({"human_message", "manual", "kickoff"})

# ── Pure classification ─────────────────────────────────────────────────────


def _as_text(value: Any) -> str:
    """The error text of a turn dict (``""`` when there is none)."""
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    return str(value)


def _is_interrupted(error: str) -> bool:
    """Whether *error* is the one ``recover_interrupted`` leaves behind."""
    return error.strip().lower() == INTERRUPTED_BY_RESTART_ERROR.lower()


def _is_configuration_error(error: str) -> bool:
    """Whether *error* names a configuration problem (bad key, bad model)."""
    lowered = error.strip().lower()
    if not lowered:
        return False
    if lowered in _CONFIGURATION_ERROR_EXACT:
        return True
    if _PINNED_PROVIDER_RE.match(lowered):
        return True
    return any(lowered.startswith(prefix) for prefix in _CONFIGURATION_ERROR_PREFIXES)


def _is_idle_end(error: str) -> bool:
    """Whether *error* ended the turn without a provider fault (counts idle)."""
    lowered = error.strip().lower()
    return any(lowered.startswith(needle) for needle in _IDLE_TURN_ERRORS)


def classify_turn(state: Any, error: Any) -> str:
    """How one finished turn is judged by the supervisor.

    Args:
        state: The turn row's state (``TurnState`` or its string value).
        error: The turn's error text (``None`` for a turn that ended well).

    Returns:
        One of:

        - ``"ok"`` -- the turn finished. A ``done`` turn, and a ``failed`` one
          whose error only says the turn ended with nothing applied
          (``all actions rejected``, ``invalid orchestrator output``,
          ``turn cost cap``, ``run closed``): the run is alive, the turn was
          just idle.
        - ``"neutral"`` -- nothing to judge: a ``cancelled`` turn (a pause, a
          session switch, a cancellation) and a turn the restart recovery
          marked ``failed``.
        - ``"definitive"`` -- no retry can fix it: a provider answered 401,
          402, 403 or 404, or the error names a model/key configuration
          problem (``no LLM provider configured``, a pinned provider that is
          not configured, ``Invalid model ...``).
        - ``"transient"`` -- any other failure (timeout, 429, 5xx, network,
          unknown text), including a mixed provider chain where ONE of the
          failures was transient.
    """
    state_text = getattr(state, "value", state)
    state_text = str(state_text or "").strip().lower()
    error_text = _as_text(error)

    if state_text == TurnState.DONE.value:
        return CLASS_OK
    if state_text == TurnState.CANCELLED.value:
        return CLASS_NEUTRAL
    if state_text == TurnState.FAILED.value:
        if _is_interrupted(error_text):
            return CLASS_NEUTRAL
        if _is_idle_end(error_text):
            return CLASS_OK
        if _is_configuration_error(error_text):
            return CLASS_DEFINITIVE
        # ``UnifiedLLMClient`` raises the error of the LAST provider it tried
        # (``HTTP <status> from <name>(: excerpt)``); a rate-limited one is
        # wrapped (``rate limited after 3 attempts (HTTP 429 from x)``), so
        # every segment of the text is read: a 401/402/403/404 there is a
        # definite configuration problem, and anything else -- 429, 5xx, a
        # network error, a "no provider configured" text -- is transient.
        # One transient failure in a mixed chain makes the whole error
        # transient: the next attempt may hit that same provider again.
        statuses = [int(match.group(1)) for match in _HTTP_STATUS_RE.finditer(error_text)]
        if statuses and all(status in DEFINITIVE_HTTP_STATUSES for status in statuses):
            return CLASS_DEFINITIVE
        return CLASS_TRANSIENT
    # queued/running/unknown: a turn that has not ended says nothing.
    return CLASS_TRANSIENT


def backoff_s(n: int) -> int:
    """Seconds to wait before attempt *n* (1-based): 30 s, doubling, cap 900.

    ``n <= 1`` (and a negative or zero *n*) answers 30 s; every step doubles
    the wait until :data:`BACKOFF_MAX_S`.
    """
    wait = BACKOFF_BASE_S
    step = 1
    while step < n and wait < BACKOFF_MAX_S:
        wait = min(wait * 2, BACKOFF_MAX_S)
        step += 1
    return wait


# ── Decision ────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Decision:
    """What the supervisor asks the worker to do after one evaluation.

    Attributes:
        action: ``none`` (do nothing), ``enqueue`` (wake the orchestrator),
            ``pause`` (pause the run) or ``wait`` (a person has the work).
        by: Only for ``pause``: ``"error"`` or ``"limit"``.
        reason: Only for ``pause``/``enqueue``: a stable code or the server
            sentence the chat shows (never a model's text).
    """

    action: str
    by: str | None = None
    reason: str | None = None


@dataclass(frozen=True)
class SupervisorState:
    """The persisted supervisor row of one run (one per run).

    Attributes:
        run_id: The run this row belongs to (primary key).
        evaluated_turn_id: The last turn id already evaluated (idempotency).
        idle_turns: Consecutive turns that ended ``ok`` without progress.
        retries: Consecutive transient provider failures since the last ok.
        next_kind: ``"continue"``, ``"retry"`` or ``None`` (nothing pending).
        next_at: ISO UTC timestamp of the next evaluation, or ``None``.
        next_reason: Server sentence of the next action (``None`` until set).
        waiting: The run waits for a person (nothing to retry yet).
        progress_mark: JSON of a :class:`.run_progress.ProgressMark`, or
            ``None``.
    """

    run_id: str
    evaluated_turn_id: int = 0
    idle_turns: int = 0
    retries: int = 0
    next_kind: str | None = None
    next_at: str | None = None
    next_reason: str | None = None
    waiting: bool = False
    progress_mark: str | None = None


def default_state(run_id: str) -> SupervisorState:
    """A fresh supervisor state for *run_id* (no row written)."""
    return SupervisorState(run_id=run_id)


def _parse_utc(value: str | None) -> datetime | None:
    """*value* as an aware UTC datetime, or ``None`` when unreadable."""
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value))
    except (TypeError, ValueError):
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _format_utc(value: datetime) -> str:
    """ISO 8601 UTC with offset (the project's timestamp form)."""
    return value.astimezone(UTC).isoformat()


def _utc_now(now: datetime | str | None) -> datetime:
    """*now* as an aware UTC datetime (``utc_now_iso`` when omitted)."""
    if now is None:
        parsed = _parse_utc(utc_now_iso())
        assert parsed is not None  # pragma: no cover - our own formatter
        return parsed
    if isinstance(now, datetime):
        if now.tzinfo is None:
            return now.replace(tzinfo=UTC)
        return now.astimezone(UTC)
    parsed = _parse_utc(str(now))
    if parsed is None:  # pragma: no cover - defensive
        return datetime.now(UTC)
    return parsed


def _turn_id(turn: Mapping[str, Any] | None) -> int:
    """The turn's id as an int (``0`` when the turn has none)."""
    if not isinstance(turn, Mapping):
        return 0
    value = turn.get("id")
    if isinstance(value, bool):
        return 0
    if isinstance(value, int):
        return value
    try:
        return int(str(value))
    except (TypeError, ValueError):
        return 0


def _turn_trigger(turn: Mapping[str, Any] | None) -> str:
    """The trigger that enqueued the turn (``""`` when unknown)."""
    if not isinstance(turn, Mapping):
        return ""
    return str(turn.get("trigger") or "").strip().lower()


def observe(
    state: SupervisorState,
    *,
    turn: Mapping[str, Any],
    progressed: bool,
    now: datetime | str | None = None,
) -> SupervisorState:
    """Fold one finished turn into *state* (idempotent by turn id).

    *state* is never mutated: a new :class:`SupervisorState` comes back. A
    turn whose ``id`` is already ``evaluated_turn_id`` or lower answers the
    same state unchanged (the worker may evaluate a turn twice).

    *turn* is the serialized ``hunt_turns`` row (``id``, ``state``, ``error``
    and ``trigger``). *progressed* is whether
    :func:`.run_progress.made_progress` found a new key since the last mark.
    """
    turn_id = _turn_id(turn)
    if turn_id <= state.evaluated_turn_id:
        return state
    moment = _utc_now(now)
    klass = classify_turn(turn.get("state") if isinstance(turn, Mapping) else None,
                          turn.get("error") if isinstance(turn, Mapping) else None)

    idle = state.idle_turns
    retries = state.retries
    kind: str | None = None
    at: str | None = None
    reason: str | None = None

    if klass == CLASS_OK:
        retries = 0
        if progressed:
            idle = 0
        elif _turn_trigger(turn) in _FRESH_IDLE_TRIGGERS:
            idle = 1
        else:
            idle = idle + 1
        kind = NEXT_KIND_CONTINUE
        at = _format_utc(moment + timedelta(seconds=backoff_s(idle)))
        reason = REASON_NEW_WORK
    elif klass == CLASS_NEUTRAL:
        idle = state.idle_turns
        retries = state.retries
        kind = NEXT_KIND_CONTINUE
        at = _format_utc(moment + timedelta(seconds=backoff_s(1)))
        reason = REASON_INTERRUPTED
    elif klass == CLASS_TRANSIENT:
        retries = state.retries + 1
        idle = state.idle_turns
        kind = NEXT_KIND_RETRY
        at = _format_utc(moment + timedelta(seconds=backoff_s(retries)))
        reason = REASON_PROVIDER_FAILED
    else:  # definitive: no retry, the run must pause
        retries = state.retries
        idle = state.idle_turns
        kind = None
        at = None
        reason = None

    return SupervisorState(
        run_id=state.run_id,
        evaluated_turn_id=turn_id,
        idle_turns=idle,
        retries=retries,
        next_kind=kind,
        next_at=at,
        next_reason=reason,
        waiting=state.waiting,
        progress_mark=state.progress_mark,
    )


def decide(
    state: SupervisorState,
    *,
    last_class: str,
    idle_limit: int | None,
    mode: str | None,
    status: str | None,
    has_active_turn: bool,
    needs_person_only: bool,
    now: datetime | str | None = None,
) -> Decision:
    """The ONE action to take for *state*, in the fixed rule order.

    Rules, first match wins:

    1. a run mode that is neither ``ask_me`` nor ``yolo``, or a status that
       is not ``running``/``awaiting_approval`` -> ``none``;
    2. ``last_class == "definitive"`` -> pause, ``by="error"``,
       ``reason="configuration_error"``;
    3. ``last_class == "transient"`` and ``retries > 5`` -> pause,
       ``by="error"``, ``reason="provider_error"``;
    4. ``idle_limit`` not ``None`` and ``idle_turns >= idle_limit`` -> pause,
       ``by="limit"``, ``reason="idle_turns"``;
    5. a queued or running turn exists -> ``none``;
    6. ``needs_person_only`` -> ``wait``;
    7. ``next_at`` set and due -> ``enqueue``; otherwise ``none``.
    """
    mode_text = str(mode or "").strip().lower()
    if mode_text not in (MODE_ASK_ME, MODE_YOLO):
        return Decision(ACTION_NONE)
    status_text = str(status or "").strip().lower()
    if status_text not in ACTIVE_STATUSES:
        return Decision(ACTION_NONE)

    if last_class == CLASS_DEFINITIVE:
        return Decision(ACTION_PAUSE, by=PAUSE_BY_ERROR, reason=REASON_CONFIGURATION_ERROR)
    if last_class == CLASS_TRANSIENT and state.retries > MAX_RETRIES:
        return Decision(ACTION_PAUSE, by=PAUSE_BY_ERROR, reason=REASON_PROVIDER_ERROR)
    if idle_limit is not None and state.idle_turns >= idle_limit:
        return Decision(ACTION_PAUSE, by=PAUSE_BY_LIMIT, reason=REASON_IDLE_TURNS)
    if has_active_turn:
        return Decision(ACTION_NONE)
    if needs_person_only:
        return Decision(ACTION_WAIT)
    due = _parse_utc(state.next_at)
    if due is not None and due <= _utc_now(now):
        return Decision(ACTION_ENQUEUE, reason=state.next_reason)
    return Decision(ACTION_NONE)


# ── Who is left (a person only, or the board too) ───────────────────────────


def _approval_decider(item: Mapping[str, Any]) -> str:
    """Who decides an approval item: ``"person"`` when unknown.

    The published item carries ``decider`` (``person``/``orchestrator``). A
    row from before the decider existed (or one whose decider is unreadable)
    reads as a person: the conservative side -- only a person could have
    decided back then (:func:`hunt.service._normalize_decider`).
    """
    if item.get("decider") == APPROVAL_DECIDER_ORCHESTRATOR:
        return APPROVAL_DECIDER_ORCHESTRATOR
    return APPROVAL_DECIDER_PERSON


def _task_items(tasks: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """The task items that are dicts (the board's own shape)."""
    return [dict(task) for task in tasks if isinstance(task, Mapping)]


def only_person_left(
    *,
    tasks: Sequence[Mapping[str, Any]],
    approvals: Sequence[Mapping[str, Any]],
    questions: Sequence[Mapping[str, Any]],
    coverage: Mapping[str, Any] | None,
) -> bool:
    """Whether the run has a person pending AND nothing else to do.

    Built on :func:`...run_finish.finish_blockers`: the blockers are the
    same ones that keep a run from finishing. This answers ``True`` only when
    every blocker of the board is a person's:

    - pending approvals whose decider is ``person`` (an approval the
      orchestrator decides is dropped before asking, so it is work, not a
      wait; an unknown decider reads as a person);
    - open questions (``questions_open``);
    - tasks ``awaiting_human`` (the ``tasks_open`` ones, but only when the
      code's open tasks are all of that status).

    Everything else -- open tasks ``proposed``/``in_progress``, ``blocked``
    tasks, pending reviews, coverage gaps -- answers ``False``. With no
    blocker at all it answers ``False`` too: the run is free to finish, not
    waiting for a person.
    """
    task_list = _task_items(tasks)
    # Every pending approval is handed to ``finish_blockers``: an approval the
    # orchestrator decides is work the run still has to do, and the person
    # ones must be known before the approval code can be trusted.
    approval_list = [dict(item) for item in approvals if isinstance(item, Mapping)]
    question_list = [dict(item) for item in questions if isinstance(item, Mapping)]
    coverage_dict = dict(coverage) if isinstance(coverage, Mapping) else None

    blockers = finish_blockers(
        tasks=task_list,
        open_approvals=approval_list,
        open_questions=question_list,
        coverage=coverage_dict,
    )
    open_codes = {blocker.code for blocker in blockers}
    # Every code that is NOT a person's: work the orchestrator (or a
    # specialist) still has to do. Any of them answers False.
    work_codes = open_codes - {
        APPROVALS_OPEN_CODE,
        QUESTIONS_OPEN_CODE,
        TASKS_OPEN_CODE,
    }
    if work_codes:
        return False

    # An approval handed to the orchestrator is work, not a wait for a person:
    # every pending approval must be one a person decides.
    if APPROVALS_OPEN_CODE in open_codes and not all(
        _approval_decider(item) == APPROVAL_DECIDER_PERSON for item in approval_list
    ):
        return False

    # ``tasks_open`` also counts proposed/in_progress tasks (and unknown
    # statuses): it is a person's only when EVERY open task awaits a human.
    if TASKS_OPEN_CODE in open_codes:
        open_statuses = {
            str(task.get("status") or "")
            for task in task_list
            if str(task.get("status") or "")
            not in {TaskStatus.DONE.value, TaskStatus.DISCARDED.value, TaskStatus.BLOCKED.value}
        }
        if open_statuses != {TaskStatus.AWAITING_HUMAN.value}:
            return False

    return bool(open_codes)


# ── Persisted state ─────────────────────────────────────────────────────────


#: Engines whose ``pwnagent_supervisor`` table was created already. A
#: :class:`weakref.WeakSet` (an async engine is hashable and weakrefable) so
#: a disposed engine leaves with it -- tests build a fresh one per case.
_ENSURED_ENGINES: WeakSet[AsyncEngine] = WeakSet()


async def ensure_supervisor_table(engine: AsyncEngine) -> None:
    """Create ``pwnagent_supervisor`` on an existing database (additive).

    The worker polls often and every read used to hit the database with a
    ``create ... checkfirst``: the creation runs ONCE per engine. An engine
    whose creation failed is not remembered, so the next call retries it.
    """
    if engine in _ENSURED_ENGINES:
        return
    try:
        async with engine.begin() as conn:
            await conn.run_sync(
                lambda sync_conn: pwnagent_supervisor.create(sync_conn, checkfirst=True)
            )
    except Exception:  # pragma: no cover - table creation is best effort
        logger.warning("could not create pwnagent_supervisor", exc_info=True)
        return
    _ENSURED_ENGINES.add(engine)


def _row_to_state(row: Any) -> SupervisorState:
    """A ``pwnagent_supervisor`` row as its in-memory state."""
    return SupervisorState(
        run_id=str(row.run_id),
        evaluated_turn_id=int(row.evaluated_turn_id or 0),
        idle_turns=int(row.idle_turns or 0),
        retries=int(row.retries or 0),
        next_kind=(str(row.next_kind) if row.next_kind else None),
        next_at=(str(row.next_at) if row.next_at else None),
        next_reason=(str(row.next_reason) if row.next_reason is not None else None),
        waiting=bool(row.waiting),
        progress_mark=(str(row.progress_mark) if row.progress_mark is not None else None),
    )


def _state_values(state: SupervisorState) -> dict[str, Any]:
    """The column values of *state* for an insert/update."""
    return {
        "run_id": state.run_id,
        "evaluated_turn_id": int(state.evaluated_turn_id),
        "idle_turns": int(state.idle_turns),
        "retries": int(state.retries),
        "next_kind": state.next_kind,
        "next_at": state.next_at,
        "next_reason": state.next_reason,
        "waiting": bool(state.waiting),
        "progress_mark": state.progress_mark,
    }


async def load_state(engine: AsyncEngine, run_id: str) -> SupervisorState:
    """The supervisor state of *run_id* (the default state when no row).

    READ-ONLY: it never creates the table. A read happens on every autonomy
    object the Web asks for, and a GET must not write; an old database
    without the table answers the default state ("never evaluated") instead
    of being mutated. The table is created by the write paths
    (:func:`save_state`) and by :func:`ensure_supervisor_table` itself.

    Raises:
        OperationalError: the table does not exist. Callers that publish a
            field instead of a state catch it (:func:`read_state` answers
            ``None``) so a missing table reads as "unknown", never as a zero
            the run never had.
    """
    async with engine.connect() as conn:
        row = (
            await conn.execute(
                select(pwnagent_supervisor).where(pwnagent_supervisor.c.run_id == run_id)
            )
        ).first()
    if row is None:
        return default_state(run_id)
    return _row_to_state(row)


async def read_state(engine: AsyncEngine, run_id: str) -> SupervisorState | None:
    """The stored supervisor state of *run_id*, or ``None`` when there is none.

    The READ path of the Web (``autonomy.py``) and never a write. ``None``
    means NOT MEASURED, for three different reasons that all publish the same
    thing: no row yet (the run was never evaluated), a missing table (an old
    database) or a read failure. The caller then publishes no ``next_attempt``
    and a ``null`` ``usage.idle_turns`` -- never a zero the run never had
    (contract section 1: those fields are ``null`` until measured).
    """
    try:
        async with engine.connect() as conn:
            row = (
                await conn.execute(
                    select(pwnagent_supervisor).where(pwnagent_supervisor.c.run_id == run_id)
                )
            ).first()
    except Exception:
        logger.debug("supervisor state of run %s unreadable", run_id, exc_info=True)
        return None
    if row is None:
        return None
    return _row_to_state(row)


async def save_state(engine: AsyncEngine, state: SupervisorState) -> SupervisorState:
    """Upsert *state* (one row per run) and return it.

    A second save of the same ``run_id`` updates the one row instead of
    inserting another: the table's primary key is ``run_id``.
    """
    await ensure_supervisor_table(engine)
    values = _state_values(state)
    async with engine.begin() as conn:
        existing = await conn.scalar(
            select(pwnagent_supervisor.c.run_id).where(
                pwnagent_supervisor.c.run_id == state.run_id
            )
        )
        if existing is None:
            await conn.execute(pwnagent_supervisor.insert().values(**values))
        else:
            await conn.execute(
                update(pwnagent_supervisor)
                .where(pwnagent_supervisor.c.run_id == state.run_id)
                .values(**values)
            )
    return state


async def _highest_finished_turn_id(engine: AsyncEngine, run_id: str) -> int:
    """The id of the highest turn of *run_id* that has already ENDED.

    Only a finished turn (``done``/``failed``/``cancelled``) is judged by the
    supervisor, so only those move the cursor. A missing table answers 0 (the
    run has no turn recorded here).
    """
    try:
        async with engine.connect() as conn:
            value = await conn.scalar(
                select(func.max(HuntTurnORM.id)).where(
                    HuntTurnORM.run_id == run_id,
                    HuntTurnORM.state.in_(tuple(t.value for t in TERMINAL_TURN_STATES)),
                )
            )
    except OperationalError:
        return 0
    if value is None:
        return 0
    try:
        return int(value)
    except (TypeError, ValueError):  # pragma: no cover - defensive
        return 0


async def reset_state(engine: AsyncEngine, run_id: str) -> SupervisorState:
    """Clear the counters, the next step and the waiting flag of *run_id*.

    ``evaluated_turn_id`` (the idempotency cursor) moves FORWARD to the
    highest finished turn of the run, never back: a resume must not re-judge
    the turn that caused the pause (the supervisor would pause again on the
    very same definitive failure). ``progress_mark`` is kept -- a reset is a
    person's action after a pause, not a new run. The returned state is the
    one now stored.
    """
    current = await read_state(engine, run_id) or default_state(run_id)
    finished = await _highest_finished_turn_id(engine, run_id)
    fresh = SupervisorState(
        run_id=run_id,
        evaluated_turn_id=max(current.evaluated_turn_id, finished),
        progress_mark=current.progress_mark,
    )
    await save_state(engine, fresh)
    return fresh



def next_attempt_object(state: SupervisorState) -> dict[str, Any] | None:
    """The published wait object of *state*, or ``None`` when nothing is due.

    Shape: ``{"at", "attempt", "max_attempts", "kind", "reason"}``. The
    ``attempt`` is ``idle_turns`` for a ``continue`` and ``retries`` for a
    ``retry`` (at least 1); ``max_attempts`` is :data:`RETRY_MAX_ATTEMPTS`
    for a retry and ``None`` for a continue (a continue has no cap of its
    own: the idle limit of the run is what pauses). ``None`` when there is no
    ``next_at`` or no ``next_kind``.
    """
    if state.next_at is None or state.next_kind is None:
        return None
    kind = state.next_kind
    if kind == NEXT_KIND_RETRY:
        attempt = max(int(state.retries), 1)
        max_attempts: int | None = RETRY_MAX_ATTEMPTS
    else:
        attempt = max(int(state.idle_turns), 1)
        max_attempts = None
    return {
        "at": state.next_at,
        "attempt": attempt,
        "max_attempts": max_attempts,
        "kind": kind,
        "reason": state.next_reason,
    }


__all__ = [
    "ACTIONS",
    "ACTION_ENQUEUE",
    "ACTION_NONE",
    "ACTION_PAUSE",
    "ACTION_WAIT",
    "ACTIVE_STATUSES",
    "BACKOFF_BASE_S",
    "BACKOFF_MAX_S",
    "CLASS_DEFINITIVE",
    "CLASS_NEUTRAL",
    "CLASS_OK",
    "CLASS_TRANSIENT",
    "DEFINITIVE_HTTP_STATUSES",
    "INTERRUPTED_BY_RESTART_ERROR",
    "MAX_RETRIES",
    "NEXT_KINDS",
    "NEXT_KIND_CONTINUE",
    "NEXT_KIND_RETRY",
    "PAUSE_BY_ERROR",
    "PAUSE_BY_LIMIT",
    "REASON_CONFIGURATION_ERROR",
    "REASON_IDLE_TURNS",
    "REASON_INTERRUPTED",
    "REASON_NEW_WORK",
    "REASON_PROVIDER_ERROR",
    "REASON_PROVIDER_FAILED",
    "RETRY_MAX_ATTEMPTS",
    "Decision",
    "SupervisorState",
    "backoff_s",
    "classify_turn",
    "decide",
    "default_state",
    "ensure_supervisor_table",
    "load_state",
    "next_attempt_object",
    "observe",
    "only_person_left",
    "read_state",
    "reset_state",
    "save_state",
]
