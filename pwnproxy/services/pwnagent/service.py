"""pwnagent service: the single mutation point for its four tables (D3).

Every write to ``hunt_tasks``/``hunt_messages``/``hunt_turns``/``hunt_participants``
happens here, mirroring :mod:`pwnproxy.services.hunt.service`'s own rule for
its four tables. Reads live here too, so callers never touch the ORM
directly.

Mirroring one pwnagent mutation into hunt's event log
------------------------------------------------------

``tasks.md`` task 2.3 (verbatim): "cada mutación emite el evento de hunt que
corresponda (``progress``, ``budget_spent``, ``finding_candidate``,
``discarded``, ``error``) a través del servicio de hunt, con
``role = ROLE_TO_HUNT_ROLE[clave]`` y ``payload.agent_role = clave``".

That one-line bullet describes the general MECHANISM (map a D11 role-catalog
key through :func:`~pwnproxy.services.pwnagent.contracts.role_to_hunt_role`,
keep the real key in ``payload.agent_role``), not a literal requirement that
every one of these seven methods feeds ONE OF ITS OWN ARGUMENTS through that
function regardless of what the argument actually holds. ``create_task``
is the one method below where this matters: its ``created_by`` parameter is
NOT a D11 role-catalog key (D3's own column comment: "participante o
agent:orchestrator") -- it is either a participant's identity or the fixed
literal string marking the orchestrator loop itself. Feeding either through
``role_to_hunt_role`` would silently fall back to ``"orchestrator"`` every
single time anyway (neither value is ever a key of
:data:`~pwnproxy.services.pwnagent.contracts.ROLE_TO_HUNT_ROLE`), so the
OBSERVABLE behavior is identical -- but writing ``role="orchestrator"``
directly, with ``created_by`` carried under its own ``payload.created_by``
key (never ``agent_role``, which is reserved for an actual D11 key), is
honest about what the value is instead of relying on an accidental,
easy-to-break coincidence. See the table's own ``create_task`` row.

D1 (design.md) separately states pwnagent's FULL allowed vocabulary is one
type wider -- ``started`` is also legal -- for pwnagent as a whole across
every lot; task 2.3's own list of 5 is narrower because it enumerates only
the types THESE SEVEN METHODS (below) can produce. Neither document is
wrong: D1 is the ceiling pwnagent may ever use (:data:`PWNAGENT_EVENT_TYPES`,
this module's validation gate, is the 6-type D1 list, so a FUTURE lot -- for
example a REST "start this engagement" endpoint -- can use ``started``
without widening this module again); this lot's methods simply never
produce it, since none of them represents "the engagement began" (a hunt
run's own creation already has zero events of its own, by hunt's own
design).

Every mutating method below maps to "the hunt event that corresponds" as
follows (a pure read -- ``get_*``/``list_*`` -- never emits one, same as
hunt's own reads):

==================  =========================================  ==========  ============================  =========================================
method              condition                                  event_type  role attribution                notes
==================  =========================================  ==========  ============================  =========================================
enqueue_turn        a NEW ``queued`` row was actually inserted  progress    orchestrator                    coalescing into an EXISTING queued row is
                                                                                                             NOT a mutation (nothing changed) -- no event
claim_turn          a turn was actually claimed                progress    orchestrator                    nothing queued -> returns ``None``, no event
finish_turn         ``state="done"``                           progress    orchestrator
finish_turn         ``state="failed"``                         error       orchestrator
finish_turn         ``state="cancelled"``                      progress    orchestrator                    also the ONE method exempt from the terminal-run guard below
cancel_queued_turn  a ``queued`` turn was cancelled            progress    orchestrator
request_turn_cancel a ``running`` turn was flagged             progress    orchestrator
release_tasks       per released task (``in_progress`` ->      progress    role_to_hunt_role(task.role)    only this method may use that transition (cut turns)
                    ``proposed``, ``agent_state`` kept)
post_human_message  the human message (+ the turn, if newly    progress    orchestrator                    one transaction: message + resume + enqueue (see its docstring)
                    enqueued)
recover_interrupted per failed turn / released task / system   error /     orchestrator (turns, messages), startup repair (see its docstring)
                    message                                    progress    role_to_hunt_role(task.role) (tasks)
create_task         always                                     progress    orchestrator                    ``create_task`` is always an orchestrator
                                                                                                             action (D5); ``created_by`` is "participante
                                                                                                             o agent:orchestrator" (D3), never a D11 role
                                                                                                             key -- carried as ``payload.created_by``,
                                                                                                             NEVER through ``role_to_hunt_role`` (see D1
                                                                                                             below)
patch_task          new status == ``discarded``                discarded   role_to_hunt_role(task.role)    the task's OWN assigned specialist (a D11
patch_task          any other legal change                     progress    role_to_hunt_role(task.role)    key) -- attributed even when the literal
                                                                                                             caller was the orchestrator's own
                                                                                                             ``close_task`` action (D5): by the time a
                                                                                                             task transitions, the specialist it names
                                                                                                             has already produced the work this event
                                                                                                             reports on
patch_task          ONLY ``agent_state`` (no *status*, no          *(none)*   --                              the specialist loop's per-step checkpoint
                                                                                                              ``summary``)                                                                                    (B3, D7): written after every step, so
                                                                                                              mirroring it would flood ``hunt_events``
                                                                                                              with one progress row per save. Status
                                                                                                              and summary changes keep emitting as above
post_message        ``author_kind == "agent"``                 progress    role_to_hunt_role(author)
post_message        ``author_kind in ("human", "system")``     progress    orchestrator
post_message        ``run_id is None`` (session-level message)  *(none)*   --                              hunt events are inherently run-scoped;
                                                                                                             nothing to attach it to
create_participant  *(never)*                                  *(none)*   --                              participants are session-scoped, like a
                                                                                                             session-level message -- no run to attach to
==================  =========================================  ==========  ============================  =========================================

``budget_spent`` and ``finding_candidate`` are validated as legal but are
never emitted by any of these seven methods: per D5's own action table,
chain-candidate updates route directly through
:meth:`pwnproxy.services.hunt.service.HuntService.update_candidate` (which
emits its OWN ``chain_proposed``/``chain_updated`` SERVER events, not a
CLIENT one), and request-budget tracking is the specialist tool-calling
loop's own concern (a later lot, D6) -- neither has a natural home among
pwnagent's own task/turn/message/participant primitives.

Guarding against a terminal run (D17)
--------------------------------------

D17 (verbatim): "Corrida terminal -> toda escritura de pwnagent 409 (como
hunt)" -- with the two deliberate exceptions detailed below
(:meth:`PwnAgentService.finish_turn`, :meth:`PwnAgentService.claim_turn`).
:meth:`PwnAgentService._require_run_open`
is the ONE guard every run-scoped mutating method below calls FIRST (after
its own 422-tier input validation/sanitization, before any 409-tier check
specific to its own entity -- the same precedence D13's REST layer already
documents: "cuerpo 422 -> sesion/engine 409/503 -> scope 403"): it reuses
:meth:`~pwnproxy.services.hunt.service.HuntService.get_run` rather than a
private read of ``hunt_runs``, deliberately -- that method ALSO triggers
hunt's own lazy abandonment sweep (D3.1) as a side effect, so a run that
went stale since the caller last looked is caught here too, not only a run
some human already explicitly closed. Whatever ``run_abandoned`` events
that sweep produces are threaded into the caller's own returned
:class:`PwnAgentChange.events` (mirrors how hunt's own methods thread their
sweep events: the method's OWN mutation event first, the sweep's events
after -- see every ``(event, *sweep_events)`` return in
:mod:`pwnproxy.services.hunt.service`).

This check runs in its OWN short-lived call against hunt's engine, entirely
separate from the ``async with self._factory()`` block that follows it for
the pwnagent-table write itself -- an inherent, narrow, accepted race
window (a run could close in between) given the two services already keep
separate transactions by design (see "Mirroring is a SEPARATE transaction"
below); there is no cross-schema foreign key to make this atomic, same
limitation already documented at the bottom of this docstring. D17's "toda
escritura 409" is read as a strong practical guarantee for the common case
(a write against an ALREADY-closed run is always rejected), not as an
airtight cross-schema constraint.

Two methods needed a deliberate call on top of just "call the guard":

- :meth:`claim_turn` has no ``run_id`` parameter (it claims session-wide).
  It reads the oldest ``queued`` candidate, checks ITS run with
  :meth:`_require_run_open`, and only then does the race-free conditional
  claim. If that run is already terminal, the candidate is stale garbage
  (``enqueue_turn`` checks the run outside the transaction that inserts,
  so a close landing mid-enqueue can strand exactly this row): claim
  cancels it -- reusing :meth:`cancel_queued_turn`'s conditional write --
  and continues with the NEXT candidate in the same call. This replaces
  A2's deliberate "raise loudly" rule (and its test): raising wedged
  EVERY other run in the session behind that one row forever, which is
  strictly worse than quietly discarding a turn whose run is gone. An
  unknown candidate run still raises ``HuntRunNotFound`` -- that shape
  can only be a caller's own earlier mistake, not a race.
- :meth:`finish_turn` is the ONE deliberate exception to this guard (an
  A2 rule changed by the turn-base lot, with its test updated to match):
  concluding a turn is not new work, it is recording the end of work
  already done. A run that closes while its turn is still ``running``
  only flags ``cancel_requested`` (D17) -- the loop must still be able to
  land that turn's cost/model/state, or the spend is silently lost and
  the row strands ``running``. So :meth:`finish_turn` never calls
  :meth:`_require_run_open`; its hunt-event mirroring stays best-effort
  (hunt rejects events on a terminal run and the change simply carries
  none). The cold-start recovery (:meth:`recover_interrupted`) remains
  the cleanup for a turn whose loop died before it could finish -- a
  different shape: no caller left at all. Every OTHER run-scoped write
  still 409s on a terminal run.

:meth:`patch_task`'s existing "task already terminal" check
(:class:`~pwnproxy.services.pwnagent.contracts.InvalidTaskTransition`) makes
this guard LARGELY redundant there in practice (2.5's hooks discard every
open task of a closing run in the SAME transaction the run itself closes
in), but it is still called, as a safety net against a transient
commit-ordering race between that hook's own transaction and a concurrent
``patch_task`` call that already passed the task-level check a moment
earlier.

:meth:`post_message` only calls this guard when ``run_id is not None`` --
same reasoning as never mirroring a session-level message into hunt's event
log (see the mapping table above): there is no run to check.
:meth:`create_participant` never calls it at all (session-scoped, no
``run_id``, same as its own hunt-event-mirroring exemption).

Mirroring is a SEPARATE transaction, best-effort
-------------------------------------------------

:meth:`PwnAgentService._emit_hunt_event` constructs
:class:`~pwnproxy.services.hunt.service.HuntService` over the SAME engine
pwnagent itself uses (:func:`pwnproxy.services.session.manager.SessionManager.get_hunt_engine`
hands out one shared engine for both), but each service owns its own
``async_sessionmaker`` -- the pwnagent row write and the mirrored hunt event
are two separate SQLite transactions against the same file, not one atomic
unit. The pwnagent write always happens FIRST and is authoritative; mirroring
into hunt's log is deliberately best-effort (caught, logged, swallowed) --
hunt's own ``contracts.py`` already calls its client events "pure log
records", never load-bearing for a run's correctness, so a failure here
(an unknown or just-closed ``run_id``) must never make an already-committed
``create_task`` look like a failure to the caller. An invalid *role* or
*event_type* literal, by contrast, is a pwnagent bug, not an environmental
failure, and is raised eagerly, before any hunt call is attempted.

This module does NOT verify ``run_id`` against ``hunt_runs`` before writing
a pwnagent row (no cross-schema foreign key is practical between
:class:`~pwnproxy.services.pwnagent.storage.PwnAgentBase` and
:class:`~pwnproxy.services.hunt.storage.HuntBase`'s separate metadata). The
caller (the orchestrator loop / REST layer of a later lot) is responsible
for resolving a real, open run before ever calling into this service -- the
same trust boundary hunt's own ``add_client_event`` already draws one level
up (it trusts its own REST layer already checked vocabulary).
"""

from __future__ import annotations

import json
import logging
import uuid
from collections.abc import Awaitable, Callable, Collection, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal, cast

from sqlalchemy import func, or_, select, update
from sqlalchemy.engine import CursorResult
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from pwnproxy.services.hunt.contracts import CLIENT_ROLES, TERMINAL_STATES
from pwnproxy.services.hunt.sanitize import FieldTooLarge, normalize_host, sanitize_text, sanitize_value

# HuntRunNotFound is never referenced BY NAME here -- it propagates
# untouched from ``self._hunt_service.get_run()`` inside
# ``_require_run_open`` (see that method's own docstring), so this module
# documents it in several "Raises:" sections without importing it.
from pwnproxy.services.hunt.service import HuntService
from pwnproxy.services.hunt.storage import HuntRunORM, utc_now_iso
from pwnproxy.services.pwnagent import lifecycle
from pwnproxy.services.pwnagent.checkers import (
    FLOWS_SINCE_LIMIT,
    FlowsSinceReader,
    flow_clause,
    flow_matches_host,
    flow_row,
)
from pwnproxy.services.pwnagent.contracts import (
    PWNAGENT_EVENT_TYPES,
    TERMINAL_TASK_STATES,
    InvalidTaskTransition,
    MessageKind,
    TaskStatus,
    TriggerType,
    TurnState,
    role_to_hunt_role,
    transition_task,
)
from pwnproxy.services.pwnagent.storage import (
    HuntLineReopenORM,
    HuntMessageORM,
    HuntParticipantORM,
    HuntTaskORM,
    HuntTurnORM,
)

logger = logging.getLogger(__name__)

#: Fixed, never-echoing 404/409 detail strings (house style, matches hunt's
#: own ``RUN_NOT_FOUND_DETAIL`` et al.).
TASK_NOT_FOUND_DETAIL = "Task not found"
TURN_NOT_FOUND_DETAIL = "Turn not found"
TURN_NOT_RUNNING_DETAIL = "Turn is not running"
MESSAGE_NOT_FOUND_DETAIL = "Message not found (in_reply_to)"
PARTICIPANT_NAME_TAKEN_DETAIL = "A participant with this name already exists"
#: D17: "corrida terminal -> toda escritura de pwnagent 409" -- same literal
#: detail hunt's own ``RUN_TERMINAL_DETAIL`` uses, kept as pwnagent's own
#: constant (not imported) since the two modules' 409 detail strings are
#: independent house style, not a shared contract.
RUN_TERMINAL_DETAIL = "Hunt run is already terminal"

#: Fixed ``hunt_turns.error`` for a turn a restart killed mid-flight
#: (:meth:`PwnAgentService.recover_interrupted`, task 3.6).
INTERRUPTED_BY_RESTART_ERROR = "interrupted by restart"

#: Body of the per-run ``system`` message recovery posts (task 3.6): says
#: the run was interrupted and that it can continue.
RECOVERY_SYSTEM_BODY = (
    "Interrupted by a restart: the turn that was running was marked failed "
    "and its in-progress tasks were returned to proposed. You can continue "
    "the run — queued turns and open questions were preserved."
)

#: Byte cap per pwnagent field name (D3). Deliberately pwnagent's OWN table,
#: separate from :data:`pwnproxy.services.hunt.sanitize.FIELD_LIMITS`: the
#: caps differ per field (this module's ``summary`` is 8KB, hunt's own is
#: 4KB) and hunt's ``check_field_size`` reads its global table internally,
#: so it cannot be reused as-is with a different table. The mechanism
#: (:class:`~pwnproxy.services.hunt.sanitize.FieldTooLarge`) IS reused
#: directly -- only the table and the tiny lookup function are pwnagent's
#: own. ``request``/``expected`` have no distinct cap of their own in D3
#: (grouped with ``hypothesis``): the same 2KB applies to all three.
_FIELD_LIMITS: dict[str, int] = {
    "title": 300,
    "question": 2 * 1024,
    "hypothesis": 2 * 1024,
    "request": 2 * 1024,
    "expected": 2 * 1024,
    "summary": 8 * 1024,
    "body": 8 * 1024,
    "agent_state": 64 * 1024,
    #: Not given its own D3 number for ``hunt_messages.payload``; borrowed
    #: from hunt's own ``payload`` cap (same conceptual field).
    "payload": 8 * 1024,
    #: Lot 2 (D4): the JSON criteria list (1..6 criteria x 300 chars + the
    #: answered evidence), capped so a giant old-format criteria list can't
    #: exceed a column write; generous enough for the normal 6 x 300 chars.
    "acceptance": 4 * 1024,
    "criteria_result": 16 * 1024,
}

#: ``hunt_messages.author_kind`` (D3). Not promoted to ``contracts.py``:
#: task 2.1's enum list is closed (``TaskStatus``/``TurnState``/
#: ``TriggerType``/``MessageKind``) and does not name this vocabulary.
#: ``external`` (D11, lot 6) is a machine client posting through
#: ``POST /pwnagent/external/messages``: set by the SERVER, never by a body,
#: and it never counts as a human reply (brake confirmations, task resume).
_AUTHOR_KINDS: frozenset[str] = frozenset({"human", "agent", "system", "external"})

#: Queued automatic triggers a human message may convert into its own turn
#: (D9/D11, lot 6). When a person's message groups into an already-queued
#: ``scheduled`` or ``external_message`` turn, that turn becomes
#: ``human_message`` with the message's id as ``trigger_ref`` (in the same
#: transaction) -- else the person's request would run as an automatic,
#: untrusted turn and be cancelled under a brake. Every other trigger
#: (``task_result``/``approval_decided``/...) keeps its existing coalescing
#: behaviour unchanged.
_CONVERTIBLE_AUTOMATIC_TRIGGERS: frozenset[str] = frozenset(
    {
        TriggerType.SCHEDULED.value,
        TriggerType.EXTERNAL_MESSAGE.value,
        TriggerType.SUPERVISOR.value,
    }
)


class PwnAgentTaskNotFound(LookupError):
    """No task with this id exists in the active session (404)."""


class PwnAgentTurnNotFound(LookupError):
    """No turn with this id exists in the active session (404)."""


class PwnAgentTurnConflict(Exception):
    """The turn is not in a state this operation allows (409)."""


class PwnAgentMessageNotFound(LookupError):
    """``in_reply_to`` does not resolve to an existing message (404)."""


class PwnAgentParticipantConflict(Exception):
    """A participant with this name already exists (409)."""


class PwnAgentLineReopenConflict(Exception):
    """The investigation line was already reopened once (design D11, 409).

    Raised by :meth:`PwnAgentService.create_task` when a reopen row for the
    same ``(run_id, line_key)`` collides on its unique index: D11 allows one
    reopen per line.
    """


class PwnAgentRunTerminal(Exception):
    """The owning hunt run is already terminal: no further pwnagent write is
    legal (D17, 409).

    Raised by :meth:`PwnAgentService._require_run_open`, the single guard
    every run-scoped mutating method below calls before touching its own
    tables -- see the module docstring's "Guarding against a terminal run"
    section for the full mechanism and the documented, deliberate
    edge-case tradeoffs (:meth:`PwnAgentService.claim_turn` cancels a
    stale queued row of a terminal run and moves on;
    :meth:`PwnAgentService.finish_turn` is exempt, by design).
    """


def _rowcount(result: Any) -> int:
    """Rows changed by a DML statement (the session types it as ``Result``)."""
    return int(cast(CursorResult[Any], result).rowcount or 0)


def _loads(value: str | None, default: Any) -> Any:
    """Best-effort JSON decode; a missing/blank column yields *default*."""
    if not value:
        return default
    try:
        return json.loads(value)
    except (ValueError, TypeError):
        return default


def _dumps(value: Any) -> str:
    """Compact JSON encode for a column write."""
    return json.dumps(value, separators=(",", ":"))


def _check_field_size(field: str, value: Any) -> None:
    """Raise :class:`~pwnproxy.services.hunt.sanitize.FieldTooLarge` when
    *value* exceeds pwnagent's own D3 byte cap for *field*.

    Args:
        field: One of :data:`_FIELD_LIMITS` (anything else is never capped).
        value: A string, or a JSON-able object (compact-JSON byte length).
    """
    if value is None:
        return
    limit = _FIELD_LIMITS.get(field)
    if limit is None:
        return
    length = len(value.encode("utf-8")) if isinstance(value, str) else len(_dumps(value).encode("utf-8"))
    if length > limit:
        raise FieldTooLarge(field, limit)


def _row_depth(row: HuntTaskORM) -> int:
    depth = row.depth
    if isinstance(depth, bool) or not isinstance(depth, int):
        return 0
    return max(0, depth)


def _row_proposal(row: HuntTaskORM) -> dict[str, Any] | None:
    """Written ``proposal`` JSON of a proposed task (legacy NULL -> ``None``)."""
    from pwnproxy.services.pwnagent.proposals import load_proposal

    if not row.proposal:
        return None
    return load_proposal(row.proposal)


def _task_item(row: HuntTaskORM, *, report_id: int | None = None) -> dict[str, Any]:
    """Published shape of one task (board contract section 1).

    ``report_id`` is the board's D13 link (master). ``review``,
    ``verdict``/``verdict_reasons`` and ``waiting`` are filled by the caller
    (``_with_review_inverse``/``_with_waiting``) -- this pure function cannot
    query. A task with no review reads ``review: null``; a review row carries
    its own verdict, and a work task's ``kind`` is ``"work"``. Lot 2b adds
    ``depth``, ``proposal``, ``discard_reason`` and ``waiting`` (always null
    here until the caller computes it).
    """
    kind = row.kind or "work"
    verdict = row.verdict if row.verdict else None
    return {
        "id": row.id,
        "run_id": row.run_id,
        "title": row.title,
        "role": row.role,
        "role_version": row.role_version,
        "host": row.host,
        "question": row.question,
        "hypothesis": row.hypothesis,
        "request": row.request,
        "expected": row.expected,
        "budget": row.budget,
        "status": row.status,
        "priority": row.priority,
        "parent_id": row.parent_id,
        "created_by": row.created_by,
        "created_at": row.created_at,
        "updated_at": row.updated_at,
        "closed_at": row.closed_at,
        "summary": row.summary,
        "agent_state": _loads(row.agent_state, None),
        "report_id": report_id,
        "evidence_task_ids": _loads(row.evidence_task_ids, None),
        "kind": kind,
        "acceptance": _loads(row.acceptance, None),
        "criteria_result": _loads(row.criteria_result, None),
        "result": row.result if row.result else None,
        "candidate_id": row.candidate_id,
        "review_requested": bool(row.review_requested),
        "review": None,
        "verdict": verdict if kind == "review" else None,
        "verdict_reasons": (row.verdict_reasons or None) if kind == "review" and verdict else None,
        # Board contract sections 1 and 2: ``waiting`` is computed by
        # the caller from the task's open question (``waiting_map``).
        "depth": _row_depth(row),
        "proposal": _row_proposal(row),
        "discard_reason": (row.discard_reason or None) if row.status == "discarded" else None,
        "waiting": None,
    }


async def _report_id_by_task(engine: AsyncEngine, task_ids: list[str]) -> dict[str, int]:
    """Highest report id of each of *task_ids* that owns one.

    Returns an empty map when ``hunt_reports`` does not exist yet on this
    database (a legacy session opened before D13): the work board must stay
    readable then, so ONLY SQLAlchemy's ``OperationalError`` (missing table)
    is tolerated -- any other failure surfaces.
    """
    if not task_ids:
        return {}
    from sqlalchemy import bindparam
    from sqlalchemy import text as sql_text

    statement = sql_text(
        "SELECT task_id, MAX(id) FROM hunt_reports WHERE task_id IN :ids GROUP BY task_id"
    ).bindparams(bindparam("ids", expanding=True))
    try:
        async with AsyncSession(bind=engine) as session:
            result = await session.execute(statement, {"ids": list(task_ids)})
            return {str(row[0]): int(row[1]) for row in result.fetchall()}
    except OperationalError:
        logger.debug("hunt_reports not readable yet", exc_info=True)
        return {}


def _turn_item(row: HuntTurnORM) -> dict[str, Any]:
    """Published shape of one turn."""
    return {
        "id": row.id,
        "run_id": row.run_id,
        "state": row.state,
        "trigger": row.trigger,
        "trigger_ref": row.trigger_ref,
        "created_at": row.created_at,
        "started_at": row.started_at,
        "ended_at": row.ended_at,
        "cost": row.cost,
        "cost_unknown_calls": row.cost_unknown_calls,
        "llm_calls": row.llm_calls,
        "model": row.model,
        "error": row.error,
        "cancel_requested": row.cancel_requested,
    }


def _message_item(row: HuntMessageORM) -> dict[str, Any]:
    """Published shape of one chat message."""
    return {
        "id": row.id,
        "run_id": row.run_id,
        "ts": row.ts,
        "author_kind": row.author_kind,
        "author": row.author,
        "kind": row.kind,
        "body": row.body,
        "payload": _loads(row.payload, None),
        "in_reply_to": row.in_reply_to,
        "task_id": row.task_id,
    }


def _participant_item(row: HuntParticipantORM) -> dict[str, Any]:
    """Published shape of one participant."""
    return {
        "id": row.id,
        "name": row.name,
        "cap": row.cap,
        "joined_at": row.joined_at,
        "last_seen_at": row.last_seen_at,
    }


@dataclass(frozen=True)
class PwnAgentChange:
    """One service call's result: the item plus every hunt event it mirrored.

    Mirrors :class:`pwnproxy.services.hunt.service.HuntChange`'s shape
    exactly: ``events`` is empty for a pure read, or for a mutation that had
    no hunt event to correspond to (see the module docstring's table); it
    holds whatever :meth:`~pwnproxy.services.hunt.service.HuntService.add_client_event`
    itself returned otherwise (the mirrored event, plus any ``run_abandoned``
    events hunt's own lazy sweep produced as a side effect of that same
    call).
    """

    item: dict[str, Any]
    events: tuple[dict[str, Any], ...] = ()


#: Which table a committed mutation touched (the ``on_change`` listener's
#: first argument). ``"participant"`` exists for symmetry with the four
#: tables even though participants never mirror into hunt's event log.
ChangeKind = Literal["message", "task", "turn", "participant"]

#: Post-commit change listener (see :class:`PwnAgentService`): awaited
#: AFTER the mutation's transaction commits, once per affected row. A
#: listener that raises is logged and swallowed -- the operation that
#: already committed still returns normally.
ChangeListener = Callable[[ChangeKind, PwnAgentChange], Awaitable[None]]


@dataclass(frozen=True)
class HumanMessageResult:
    """What :meth:`PwnAgentService.post_human_message` committed, in one
    transaction: the human's chat ``message`` and the ``turn`` it enqueued
    (newly inserted, or the already-queued one it grouped into)."""

    message: PwnAgentChange
    turn: PwnAgentChange


@dataclass(frozen=True)
class RecoveryReport:
    """What one :meth:`PwnAgentService.recover_interrupted` sweep repaired.

    Attributes:
        turns_failed: ``running`` turns moved to ``failed`` (including
            turns of already-closed runs).
        tasks_released: ``in_progress`` tasks of open runs returned to
            ``proposed`` (their ``agent_state`` is kept).
        run_ids: Every run touched by either repair -- failed turns and
            released tasks alike, open or already closed -- sorted. The
            ``system`` message goes only to the OPEN subset of these runs.
    """

    turns_failed: int
    tasks_released: int
    run_ids: tuple[str, ...]


class PwnAgentService:
    """pwnagent's work board, chat, turns and participants: the only writer
    of its four tables.

    One instance per request, over the session's ``hunt.db`` engine -- the
    SAME engine instance :class:`~pwnproxy.services.hunt.service.HuntService`
    already uses for hunt's own four tables (D1).

    Args:
        engine: The session's shared hunt/pwnagent engine.
        on_change: Optional post-commit listener (see :data:`ChangeListener`).
            Every mutation awaits it AFTER its transaction commits --
            persist first, publish after -- once per affected row, with the
            :class:`PwnAgentChange` this method returns for that row. A
            listener that raises is logged and swallowed; the committed
            operation still returns normally. Two deliberate exceptions,
            where nothing actually changed: :meth:`enqueue_turn` coalescing
            into an existing ``queued`` row, and a :meth:`patch_task` that
            carries only ``agent_state`` (a loop checkpoint, not a board
            change). Pure reads never notify.
    """

    def __init__(
        self,
        engine: AsyncEngine,
        *,
        on_change: ChangeListener | None = None,
        flow_id_checker: Callable[[list[int]], Awaitable[set[int]]] | None = None,
        flows_since_reader: FlowsSinceReader | None = None,
        role_checker: Callable[[str], Awaitable[bool]] | None = None,
    ) -> None:
        self._engine = engine
        self._on_change = on_change
        self._flow_id_checker = flow_id_checker
        self._flows_since_reader = flows_since_reader
        self._role_checker = role_checker
        self._factory = async_sessionmaker(engine, expire_on_commit=False)
        #: Cheap to construct (holds only the engine and a session factory,
        #: per its own docstring) -- built once here instead of per call.
        self._hunt_service = HuntService(engine)

    async def _report_id_of(self, task_id: str) -> int | None:
        """Highest saved report id of one task (``None`` when it has none).

        Same tolerant path as :func:`_report_id_by_task`: a session database
        whose ``hunt_reports`` table does not exist yet (a legacy session) must
        not break a task read or update, so a missing table answers ``None``
        instead of raising.
        """
        from pwnproxy.services.pwnagent.reports import ReportService

        try:
            return await ReportService(self._engine).report_id_for_task(task_id)
        except OperationalError:
            logger.debug("hunt_reports not readable yet", exc_info=True)
            return None

    @property
    def engine(self) -> AsyncEngine:
        """The async engine this service writes through (same shape as
        :class:`~pwnproxy.services.pwnagent.storage.PwnAgentStorage.engine`)."""
        return self._engine

    async def _notify(self, kind: ChangeKind, change: PwnAgentChange) -> None:
        """Await the change listener for one committed mutation, if any.

        Called only after the mutation's commit (and after its hunt-event
        mirroring, so ``change.events`` is complete). A listener failure is
        logged and swallowed: the row is already persisted, and the caller
        must not learn of a failure retroactively.
        """
        if self._on_change is None:
            return
        try:
            await self._on_change(kind, change)
        except Exception:
            logger.warning(
                "pwnagent on_change listener failed for a %s change (the mutation already committed)",
                kind,
                exc_info=True,
            )

    # -- hunt event mirroring --------------------------------------------------

    async def _emit_hunt_event(
        self,
        run_id: str,
        *,
        role: str,
        event_type: str,
        payload: dict[str, Any] | None = None,
    ) -> tuple[dict[str, Any], ...]:
        """Mirror one pwnagent mutation into hunt's event log, best-effort.

        See the module docstring ("Mirroring is a SEPARATE transaction,
        best-effort") for the full rationale.

        Raises:
            ValueError: *role* is not a member of hunt's ``CLIENT_ROLES``, or
                *event_type* is not one of :data:`PWNAGENT_EVENT_TYPES` -- a
                pwnagent bug, raised eagerly rather than swallowed.
        """
        if role not in CLIENT_ROLES:
            raise ValueError(f"{role!r} is not a member of hunt's CLIENT_ROLES")
        if event_type not in PWNAGENT_EVENT_TYPES:
            raise ValueError(f"{event_type!r} is not one of PWNAGENT_EVENT_TYPES")
        try:
            change = await self._hunt_service.add_client_event(
                run_id, role=role, event_type=event_type, payload=payload
            )
        except Exception:
            logger.warning(
                "could not mirror a pwnagent mutation into hunt's event log "
                "(run_id=%s, event_type=%s)",
                run_id,
                event_type,
                exc_info=True,
            )
            return ()
        return change.events

    async def _require_run_open(self, run_id: str) -> tuple[dict[str, Any], ...]:
        """Raise unless *run_id*'s owning hunt run is open (D17 guard).

        See the module docstring's "Guarding against a terminal run (D17)"
        section for the full mechanism, why :meth:`~pwnproxy.services.hunt.service.HuntService.get_run`
        specifically is reused (it also triggers hunt's own lazy abandonment
        sweep, D3.1), and the accepted narrow race window against the
        pwnagent-table write that follows this call in a separate
        transaction.

        Args:
            run_id: The run the caller is about to mutate under.

        Returns:
            Whatever :class:`~pwnproxy.services.hunt.service.HuntChange.events`
            this call's own lazy-sweep side effect produced (almost always
            empty) -- fold these into the caller's own returned
            :class:`PwnAgentChange.events`, AFTER the caller's own mutation
            event (mirrors hunt's own ``(event, *sweep_events)`` convention).

        Raises:
            HuntRunNotFound: Unknown run id (404) -- NOT wrapped in a
                pwnagent-specific type: this is the exact same condition
                hunt's own REST layer already maps to 404 under hunt's own
                vocabulary, so reusing it directly avoids a second exception
                type for one condition.
            PwnAgentRunTerminal: The run is already terminal (409).
        """
        change = await self._hunt_service.get_run(run_id)
        if change.item["status"] in TERMINAL_STATES:
            raise PwnAgentRunTerminal(RUN_TERMINAL_DETAIL)
        return change.events

    async def _validated_evidence_task_ids(
        self, run_id: str, evidence_task_ids: Sequence[str] | None
    ) -> list[str] | None:
        """Normalize ``evidence_task_ids`` for a new task of *run_id*.

        The same rules the orchestrator's ``create_task`` action enforces
        (design D5 / evidence hand-over): at most
        :data:`~pwnproxy.services.pwnagent.evidence_handover.MAX_EVIDENCE_TASKS`
        ids, each one an existing task of THIS run, duplicates collapsed,
        order kept. ``None`` (or an empty list) stays ``None``.

        Raises:
            ValueError: too many ids, an id that is not a non-empty string, or
                an id that is not a task of *run_id*.
        """
        if not evidence_task_ids:
            return None
        from pwnproxy.services.pwnagent.evidence_handover import MAX_EVIDENCE_TASKS

        ids = list(evidence_task_ids)
        if len(ids) > MAX_EVIDENCE_TASKS:
            raise ValueError(
                f"evidence_task_ids allows at most {MAX_EVIDENCE_TASKS} task ids"
            )
        normalized: list[str] = []
        for task_id in ids:
            if not isinstance(task_id, str) or not task_id.strip():
                raise ValueError("evidence_task_ids must be a list of task ids")
            candidate = task_id.strip()
            try:
                row = await self.get_task(candidate)
            except PwnAgentTaskNotFound:
                raise ValueError(
                    f"evidence_task_ids cites an unknown task ({candidate[:36]})"
                ) from None
            if str(row.item.get("run_id") or "") != run_id:
                raise ValueError(
                    f"evidence_task_ids cites a task of another run ({candidate[:36]})"
                )
            full = str(row.item["id"])
            if full not in normalized:
                normalized.append(full)
        return normalized or None

    async def log_rejected_action(
        self, run_id: str, *, detail: str, turn_id: int | None = None
    ) -> PwnAgentChange:
        """Record one rejected orchestrator action in the hunt event log (D5).

        Emits a ``progress`` client event (role ``orchestrator``) whose
        payload is ``{"detail": detail, "turn_id": turn_id}`` -- the
        orchestrator passes the literal
        ``orchestrator_rejected: <action>: <reason>`` line as ``detail``.
        When ``turn_id`` is not given, the run's ``running`` turn (if any)
        is resolved with one query in this service's own session factory;
        ``None`` is published when no turn is running. The mirror is
        best-effort like every :meth:`_emit_hunt_event` call: on an already
        terminal run hunt accepts no client event, so nothing is recorded
        and the returned ``events`` is empty instead of raising.

        Args:
            run_id: The run whose event log receives the rejection.
            detail: The exact detail line to store.
            turn_id: The turn that produced the rejection, when known.

        Returns:
            The detail line plus whatever event (if any) was mirrored.
        """
        if turn_id is None:
            async with self._factory() as session:
                turn_id = await session.scalar(
                    select(HuntTurnORM.id).where(
                        HuntTurnORM.run_id == run_id,
                        HuntTurnORM.state == TurnState.RUNNING.value,
                    )
                )
        events = await self._emit_hunt_event(
            run_id,
            role="orchestrator",
            event_type="progress",
            payload={"detail": detail, "turn_id": turn_id},
        )
        return PwnAgentChange(item={"run_id": run_id, "detail": detail}, events=events)

    # -- turns ------------------------------------------------------------

    async def enqueue_turn(
        self, run_id: str, *, trigger: str, trigger_ref: str | None = None
    ) -> PwnAgentChange:
        """Queue one orchestrator turn, coalescing into an existing one (D4).

        A friendly pre-check (a plain ``SELECT``) answers the common case
        cheaply; the partial unique index on ``hunt_turns`` is the
        AUTHORITATIVE, race-free guard for the rare concurrent case (mirrors
        :meth:`pwnproxy.services.hunt.service.HuntService.create_approval`).
        Coalescing into an EXISTING ``queued`` row is not a mutation -- no
        hunt event is emitted on that path (see module docstring table).

        Raises:
            ValueError: *trigger* is not a member of :class:`TriggerType`.
            HuntRunNotFound: Unknown run id (404).
            PwnAgentRunTerminal: The run is already terminal (D17, 409).
        """
        TriggerType(trigger)  # validates; raises ValueError on an unknown value
        sweep_events = await self._require_run_open(run_id)
        async with self._factory() as session:
            existing_id = await session.scalar(
                select(HuntTurnORM.id).where(
                    HuntTurnORM.run_id == run_id, HuntTurnORM.state == TurnState.QUEUED.value
                )
            )
            if existing_id is not None:
                existing = await session.get(HuntTurnORM, existing_id)
                assert existing is not None
                return PwnAgentChange(item=_turn_item(existing), events=sweep_events)
            row = HuntTurnORM(
                run_id=run_id,
                state=TurnState.QUEUED.value,
                trigger=trigger,
                trigger_ref=trigger_ref,
                created_at=utc_now_iso(),
            )
            session.add(row)
            try:
                await session.flush()
            except IntegrityError:
                await session.rollback()
                winner_id = await session.scalar(
                    select(HuntTurnORM.id).where(
                        HuntTurnORM.run_id == run_id,
                        HuntTurnORM.state == TurnState.QUEUED.value,
                    )
                )
                assert winner_id is not None  # the race's winner must exist
                winner = await session.get(HuntTurnORM, winner_id)
                assert winner is not None
                return PwnAgentChange(item=_turn_item(winner), events=sweep_events)
            await session.commit()
        events = await self._emit_hunt_event(
            run_id, role="orchestrator", event_type="progress", payload={"turn_id": row.id, "trigger": trigger}
        )
        change = PwnAgentChange(item=_turn_item(row), events=(*events, *sweep_events))
        await self._notify("turn", change)
        return change

    async def claim_turn(self) -> PwnAgentChange | None:
        """Move the oldest ``queued`` turn of the WHOLE session to ``running`` (D4).

        Session-wide, not scoped to one run: the orchestrator loop asks "what
        is there to do next" without knowing which run in advance. Race-free
        like :meth:`pwnproxy.services.hunt.service.HuntService.decide_approval`:
        a conditional ``UPDATE ... WHERE id = ? AND state = 'queued'`` and a
        rowcount check -- a concurrent claim for the SAME row leaves exactly
        one winner; this call simply returns ``None`` for the loser (the
        orchestrator loop is expected to call this again on its next poll,
        not retry internally).

        A candidate whose run is already terminal is stale garbage --
        ``enqueue_turn`` checks the run outside the inserting transaction,
        so a close landing mid-enqueue strands that ``queued`` row. Claim
        cancels it (the same conditional write as
        :meth:`cancel_queued_turn`) and moves on to the next candidate in
        the same call, instead of raising and wedging every other run in
        the session behind that row (changed from A2's raise-loudly rule;
        see the module docstring).

        Returns:
            ``None`` when nothing (claimable) is queued, or the race for
            the one candidate row found was lost.

        Raises:
            HuntRunNotFound: The candidate's run does not exist at all --
                a caller's own earlier mistake, not a race.
        """
        while True:
            async with self._factory() as session:
                # A paused run executes nothing (pwnagent-autonomy D1): its
                # queued turns stay queued untouched until resume claims them
                # -- skipped here, never cancelled (cancelling would lose the
                # work the pause promised to keep).
                candidate = (
                    await session.execute(
                        select(HuntTurnORM.id, HuntTurnORM.run_id)
                        .join(HuntRunORM, HuntRunORM.id == HuntTurnORM.run_id)
                        .where(
                            HuntTurnORM.state == TurnState.QUEUED.value,
                            HuntRunORM.status != "paused",
                        )
                        .order_by(HuntTurnORM.id.asc())
                        .limit(1)
                    )
                ).first()
                if candidate is None:
                    return None
                candidate_id, candidate_run_id = candidate
            try:
                sweep_events = await self._require_run_open(candidate_run_id)
            except PwnAgentRunTerminal:
                await self.cancel_queued_turn(candidate_run_id)
                continue
            break
        now = utc_now_iso()
        async with self._factory() as session:
            result = await session.execute(
                update(HuntTurnORM)
                .where(HuntTurnORM.id == candidate_id, HuntTurnORM.state == TurnState.QUEUED.value)
                .values(state=TurnState.RUNNING.value, started_at=now)
            )
            if _rowcount(result) == 0:
                await session.rollback()
                return None
            await session.commit()
            row = await session.get(HuntTurnORM, candidate_id)
            assert row is not None
        events = await self._emit_hunt_event(
            row.run_id, role="orchestrator", event_type="progress", payload={"turn_id": row.id}
        )
        change = PwnAgentChange(item=_turn_item(row), events=(*events, *sweep_events))
        await self._notify("turn", change)
        return change

    async def finish_turn(
        self,
        turn_id: int,
        *,
        state: str,
        cost: float | None = None,
        cost_unknown_calls: int = 0,
        llm_calls: int = 0,
        model: str | None = None,
        error: str | None = None,
    ) -> PwnAgentChange:
        """Terminate a ``running`` turn as ``done``, ``failed`` or ``cancelled`` (D4).

        The ONE deliberate exception to the module docstring's terminal-run
        guard: finishing a turn is not new work, it is recording the end of
        work already done -- closing a run only flags ``cancel_requested``
        on its ``running`` turn (D17), and that turn's loop still has to
        land its cost/model here. Requiring the run to be open (the
        original A2 rule) stranded exactly those turns ``running`` forever
        and silently lost their spend, which the cold-start recovery then
        had to guess at. So this method never raises
        ``PwnAgentRunTerminal``; hunt-event mirroring stays best-effort
        (hunt rejects events on a terminal run, :meth:`_emit_hunt_event`
        logs it and the change simply carries no events). Every OTHER
        run-scoped write still 409s on a terminal run.

        Args:
            cost: Known USD spend of the turn (``None`` = no cost data,
                never a free turn).
            cost_unknown_calls: How many of the turn's LLM calls reported
                no cost -- persisted alongside *cost* so a later reader can
                tell a total from a partial sum.
            llm_calls: How many model calls the turn sent (failed/cancelled
                ones included) -- the real size of the turn's work, whatever
                its cost figure says.

        Raises:
            ValueError: *state* is none of ``"done"``/``"failed"``/
                ``"cancelled"``, or *cost_unknown_calls* / *llm_calls* is
                negative.
            PwnAgentTurnNotFound: Unknown turn id (404).
            PwnAgentTurnConflict: The turn is not ``running`` (409).
        """
        new_state = TurnState(state)
        if new_state not in (TurnState.DONE, TurnState.FAILED, TurnState.CANCELLED):
            raise ValueError(
                f"finish_turn only accepts 'done', 'failed' or 'cancelled', got {state!r}"
            )
        if cost_unknown_calls < 0:
            raise ValueError(f"cost_unknown_calls must be >= 0, got {cost_unknown_calls!r}")
        if llm_calls < 0:
            raise ValueError(f"llm_calls must be >= 0, got {llm_calls!r}")
        sanitized_error = sanitize_text(error) if error else None
        sanitized_model = sanitize_text(model) if model else None
        async with self._factory() as session:
            row = await session.get(HuntTurnORM, turn_id)
            if row is None:
                raise PwnAgentTurnNotFound(TURN_NOT_FOUND_DETAIL)
            if row.state != TurnState.RUNNING.value:
                raise PwnAgentTurnConflict(TURN_NOT_RUNNING_DETAIL)
            row.state = new_state.value
            row.ended_at = utc_now_iso()
            row.cost = cost
            row.cost_unknown_calls = cost_unknown_calls
            row.llm_calls = llm_calls
            row.model = sanitized_model
            row.error = sanitized_error
            run_id = row.run_id
            # Outbound notice (D10) for a failed turn, inside THIS transaction.
            if new_state is TurnState.FAILED:
                try:
                    from pwnproxy.services.pwnagent.notifications import notify_turn_failed

                    await notify_turn_failed(session, run_id=run_id, turn_id=str(turn_id))
                except Exception:  # noqa: BLE001 - a notice never breaks the fact
                    logger.warning("could not record the turn_failed notification", exc_info=True)
            await session.commit()
        event_type = "error" if new_state is TurnState.FAILED else "progress"
        payload: dict[str, Any] = {"turn_id": turn_id, "state": new_state.value}
        if sanitized_error is not None:
            payload["error"] = sanitized_error
        events = await self._emit_hunt_event(
            run_id, role="orchestrator", event_type=event_type, payload=payload
        )
        change = PwnAgentChange(item=_turn_item(row), events=events)
        await self._notify("turn", change)
        await lifecycle.emit(
            lifecycle.TURN_FINISHED,
            {
                "run_id": run_id,
                "turn_id": turn_id,
                "state": new_state.value,
                "cost_usd": cost,
                "cost_unknown_calls": cost_unknown_calls,
                "llm_calls": llm_calls,
                "model": sanitized_model,
            },
        )
        return change

    async def checkpoint_turn(
        self,
        turn_id: int,
        *,
        cost: float | None,
        cost_unknown_calls: int,
        llm_calls: int,
    ) -> bool:
        """Land a running turn's metered figures mid-flight (crash safety).

        One conditional ``UPDATE ... WHERE id = ? AND state = 'running'``
        that writes the figures and stamps ``last_seen_at`` with the current
        instant. Silent by design: no notification, no hunt event, no change
        object -- it is a durability checkpoint, not a state transition.

        ``read_run_usage`` already ignores the figures of a ``running`` row
        (it reads them from the live meter instead), so a checkpoint can
        never be counted twice. The figures only start counting when the
        cold-start :meth:`recover_interrupted` flips the row to ``failed``:
        it stamps ``ended_at`` with ``last_seen_at`` so the downtime between
        the last checkpoint and the next boot is not counted as work.

        Returns:
            ``True`` when a row was updated (the turn was still ``running``),
            ``False`` otherwise -- a finished turn is left untouched.
        """
        async with self._factory() as session:
            result = await session.execute(
                update(HuntTurnORM)
                .where(HuntTurnORM.id == turn_id, HuntTurnORM.state == TurnState.RUNNING.value)
                .values(
                    cost=cost,
                    cost_unknown_calls=cost_unknown_calls,
                    llm_calls=llm_calls,
                    last_seen_at=utc_now_iso(),
                )
            )
            changed = _rowcount(result) > 0
            await session.commit()
        return changed

    async def get_turn(self, turn_id: int) -> PwnAgentChange:
        """One turn by id; 404 if unknown."""
        async with self._factory() as session:
            row = await session.get(HuntTurnORM, turn_id)
            if row is None:
                raise PwnAgentTurnNotFound(TURN_NOT_FOUND_DETAIL)
            return PwnAgentChange(item=_turn_item(row))

    async def list_turns(self, run_id: str) -> PwnAgentChange:
        """Turns of one run, oldest first (the REST ``GET /turns`` read, D13).

        A pure read: it does not validate *run_id* against ``hunt_runs``
        (same contract as :meth:`list_tasks`); the REST layer checks the
        run exists before calling it.
        """
        async with self._factory() as session:
            result = await session.execute(
                select(HuntTurnORM)
                .where(HuntTurnORM.run_id == run_id)
                .order_by(HuntTurnORM.id.asc())
            )
            rows = list(result.scalars().all())
        return PwnAgentChange(item={"turns": [_turn_item(row) for row in rows]})

    # -- turn cancellation (stop primitives, D4) ----------------------------

    async def cancel_queued_turn(self, run_id: str) -> PwnAgentChange | None:
        """Cancel *run_id*'s ``queued`` turn, if it has one (D4 stop path).

        Returns ``None`` when nothing is queued -- already claimed,
        already cancelled, or no such run. Deliberately no run-open guard
        and no 404: this is a cleanup primitive (like :meth:`finish_turn`'s
        exemption), safe to call against a run that is closing right now.
        ``ended_at`` is NOT stamped, mirroring the close hooks' own
        ``queued -> cancelled`` write exactly.
        """
        async with self._factory() as session:
            candidate_id = await session.scalar(
                select(HuntTurnORM.id).where(
                    HuntTurnORM.run_id == run_id, HuntTurnORM.state == TurnState.QUEUED.value
                )
            )
            if candidate_id is None:
                return None
            result = await session.execute(
                update(HuntTurnORM)
                .where(
                    HuntTurnORM.id == candidate_id,
                    HuntTurnORM.state == TurnState.QUEUED.value,
                )
                .values(state=TurnState.CANCELLED.value)
            )
            if _rowcount(result) == 0:
                await session.rollback()
                return None
            await session.commit()
            row = await session.get(HuntTurnORM, candidate_id)
            assert row is not None  # just updated it above
        events = await self._emit_hunt_event(
            run_id,
            role="orchestrator",
            event_type="progress",
            payload={"turn_id": row.id, "state": TurnState.CANCELLED.value},
        )
        change = PwnAgentChange(item=_turn_item(row), events=events)
        await self._notify("turn", change)
        return change

    async def request_turn_cancel(self, run_id: str) -> PwnAgentChange | None:
        """Flag *run_id*'s ``running`` turn for cooperative cancellation (D4).

        Sets ``cancel_requested`` and leaves ``state`` untouched -- the loop
        executing that row owns its end (it lands via :meth:`finish_turn`).
        Returns ``None`` when no turn is running. Idempotent: flagging an
        already-flagged turn returns its change again (and notifies again;
        listeners must tolerate duplicates).
        """
        async with self._factory() as session:
            candidate_id = await session.scalar(
                select(HuntTurnORM.id).where(
                    HuntTurnORM.run_id == run_id, HuntTurnORM.state == TurnState.RUNNING.value
                )
            )
            if candidate_id is None:
                return None
            result = await session.execute(
                update(HuntTurnORM)
                .where(
                    HuntTurnORM.id == candidate_id,
                    HuntTurnORM.state == TurnState.RUNNING.value,
                )
                .values(cancel_requested=True)
            )
            if _rowcount(result) == 0:
                await session.rollback()
                return None
            await session.commit()
            row = await session.get(HuntTurnORM, candidate_id)
            assert row is not None  # just updated it above
        events = await self._emit_hunt_event(
            run_id,
            role="orchestrator",
            event_type="progress",
            payload={"turn_id": row.id, "cancel_requested": True},
        )
        change = PwnAgentChange(item=_turn_item(row), events=events)
        await self._notify("turn", change)
        return change

    async def clear_turn_cancel_request(self, run_id: str) -> PwnAgentChange | None:
        """Undo a ``cancel_requested`` flag on *run_id*'s running turn.

        Resume during ``pausing`` cancels the pause (contract section 4): the
        worker's cancel observer must stop seeing the flag, else it would cut
        a turn the resume decided to keep running. Returns ``None`` when no
        turn is running or none was flagged. Idempotent.
        """
        async with self._factory() as session:
            candidate_id = await session.scalar(
                select(HuntTurnORM.id).where(
                    HuntTurnORM.run_id == run_id,
                    HuntTurnORM.state == TurnState.RUNNING.value,
                    HuntTurnORM.cancel_requested.is_(True),
                )
            )
            if candidate_id is None:
                return None
            result = await session.execute(
                update(HuntTurnORM)
                .where(
                    HuntTurnORM.id == candidate_id,
                    HuntTurnORM.state == TurnState.RUNNING.value,
                )
                .values(cancel_requested=False)
            )
            if _rowcount(result) == 0:
                await session.rollback()
                return None
            await session.commit()
            row = await session.get(HuntTurnORM, candidate_id)
            assert row is not None  # just updated it above
        events = await self._emit_hunt_event(
            run_id,
            role="orchestrator",
            event_type="progress",
            payload={"turn_id": row.id, "cancel_requested": False},
        )
        change = PwnAgentChange(item=_turn_item(row), events=events)
        await self._notify("turn", change)
        return change

    # -- tasks --------------------------------------------------------------

    async def _with_review_inverse(self, item: dict[str, Any]) -> dict[str, Any]:
        """Attach the computed ``review`` object to one board task item.

        The link is stored once (the review row's ``parent_id``); the
        contract publishes the inverse on the reviewed task. One query per
        item here; list reads use :meth:`_with_review_inverses` (a single
        query for the whole page) so a board never costs N queries.
        """
        from pwnproxy.services.pwnagent.verification import review_inverse_map

        target = dict(item)
        if target.get("kind") == "review":
            target["review"] = None
        else:
            reviews = await review_inverse_map(self._engine, [str(target["id"])])
            target["review"] = reviews.get(str(target["id"]))
        return (await self._with_waiting_all([target]))[0]

    async def _with_review_inverses(self, items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Attach ``review`` to a whole list of board tasks with ONE query."""
        from pwnproxy.services.pwnagent.verification import review_inverse_map

        work_ids = [str(item["id"]) for item in items if item.get("kind") != "review"]
        reviews = await review_inverse_map(self._engine, work_ids) if work_ids else {}
        result: list[dict[str, Any]] = []
        for item in items:
            target = dict(item)
            if target.get("kind") == "review":
                target["review"] = None
            else:
                target["review"] = reviews.get(str(target["id"]))
            result.append(target)
        return await self._with_waiting_all(result)

    async def _run_statuses(self, run_ids: list[str]) -> dict[str, str]:
        """``{run_id: status}`` for a batch of runs, ONE query."""
        unique = sorted({str(run_id) for run_id in run_ids if run_id})
        if not unique:
            return {}
        async with self._factory() as session:
            rows = (
                await session.execute(
                    select(HuntRunORM.id, HuntRunORM.status).where(HuntRunORM.id.in_(unique))
                )
            ).all()
        return {str(run_id): str(status) for run_id, status in rows}

    async def _with_redispatch_all(self, items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Attach ``can_redispatch``/``redispatch_blocked_reason`` to every task.

        ONE run-status query for the whole list, and only when the list has at
        least one ``blocked`` task: ``refusal_code`` checks the task first, so
        the run's status is only read for ``blocked`` items (a board without
        them does not touch ``hunt_runs`` at all -- a legacy session without
        that table still lists its board). One decision function for both
        values (:func:`pwnproxy.services.pwnagent.redispatch.redispatch_decision`).
        """
        from pwnproxy.services.pwnagent.redispatch import redispatch_decision

        blocked_run_ids = [
            str(item.get("run_id") or "")
            for item in items
            if str(item.get("status") or "") == "blocked"
        ]
        statuses = await self._run_statuses(blocked_run_ids)
        for item in items:
            run_status = statuses.get(str(item.get("run_id") or ""), "")
            can, reason = redispatch_decision(str(item.get("status") or ""), run_status)
            item["can_redispatch"] = can
            item["redispatch_blocked_reason"] = reason
        return items

    async def _with_waiting_all(self, items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Attach ``waiting`` to a list of tasks with ONE message query."""
        from pwnproxy.services.pwnagent.proposals import WAITING_KINDS, waiting_map

        awaiting_ids = [
            str(item["id"]) for item in items if item.get("status") == "awaiting_human"
        ]
        explicit: dict[str, str | None] = {}
        if awaiting_ids:
            async with self._factory() as session:
                rows = (
                    await session.execute(
                        select(HuntTaskORM.id, HuntTaskORM.waiting_kind).where(
                            HuntTaskORM.id.in_(awaiting_ids)
                        )
                    )
                ).all()
                explicit = {str(task_id): kind for task_id, kind in rows}
        probes: list[dict[str, Any]] = []
        for item in items:
            probe = dict(item)
            if item.get("status") == "awaiting_human":
                kind = explicit.get(str(item["id"]))
                if isinstance(kind, str) and kind in WAITING_KINDS:
                    probe["_waiting_kind"] = kind
            probes.append(probe)
        computed = await waiting_map(self._engine, probes)
        for item in items:
            if item.get("status") != "awaiting_human":
                item["waiting"] = None
            else:
                item["waiting"] = computed.get(str(item["id"]))
        return await self._with_redispatch_all(items)

    async def create_task(
        self,
        run_id: str,
        *,
        title: str,
        role: str,
        created_by: str,
        role_version: int | None = None,
        host: str | None = None,
        question: str | None = None,
        hypothesis: str | None = None,
        request: str | None = None,
        expected: str | None = None,
        budget: int | None = None,
        priority: int = 50,
        parent_id: str | None = None,
        evidence_task_ids: Sequence[str] | None = None,
        acceptance: list[dict[str, str]] | None = None,
        review_requested: bool = False,
        kind: str = "work",
        candidate_id: str | None = None,
        blocked_summary: str | None = None,
        reopen_line_key: str | None = None,
        reopen_evidence_task_ids: Sequence[str] | None = None,
    ) -> PwnAgentChange:
        """Propose a new work-board task, ``status: proposed`` (D3, D5 ``create_task``).

        ``acceptance`` is the JSON-ready list of ``{"id", "text"}`` criteria
        (validated here by shape only: 1..6, unique ids, text <= 300 chars --
        see :func:`pwnproxy.services.pwnagent.verification.normalize_acceptance`);
        ``None`` for a task created without them (a person's task). A
        ``kind = "review"`` row is created by the verification layer only.

        ``blocked_summary`` (review layer only) inserts the row ALREADY
        ``blocked`` with that ``summary`` and ``closed_at`` set -- the review
        created while the role catalog has no enabled ``reviewer`` role
        (design D5). It goes through this same method (and its notification
        and hunt event) instead of a raw insert.

        ``evidence_task_ids`` is the optional list of earlier board tasks of
        the same run whose stored results this task depends on; stored as a
        JSON list on the task row (``None`` when not given). Validated here
        too (at most 10 ids, each an existing task of this run): the
        orchestrator checks the same thing before calling, and the review
        layer copies the parent's ids, so no caller can bypass the rule.

        ``reopen_line_key``/``reopen_evidence_task_ids`` (design D11) record
        one reopen of an exhausted investigation line in the SAME transaction
        as the task: the caller has already validated the reopen
        (:func:`task_lines.reopen_verdict`). The unique ``(run_id, line_key)``
        index makes a second reopen of the same line an ``IntegrityError``,
        surfaced as :class:`PwnAgentLineReopenConflict`.

        Raises:
            FieldTooLarge: Any text field exceeds its D3 byte cap.
            ValueError: ``acceptance`` is not a valid criteria list, or
                ``kind`` is not ``"work"``/``"review"``, or
                ``evidence_task_ids`` breaks its limits (more than 10 ids, or
                an id that is not a task of this run).
            HuntRunNotFound: Unknown run id (404).
            PwnAgentRunTerminal: The run is already terminal (D17, 409).
            PwnAgentLineReopenConflict: The line was already reopened once.
        """
        sanitized_title = sanitize_text(title)
        _check_field_size("title", sanitized_title)
        normalized_host = sanitize_text(normalize_host(host)) if host else None
        sanitized_question = sanitize_text(question) if question else None
        _check_field_size("question", sanitized_question)
        sanitized_hypothesis = sanitize_text(hypothesis) if hypothesis else None
        _check_field_size("hypothesis", sanitized_hypothesis)
        sanitized_request = sanitize_text(request) if request else None
        _check_field_size("request", sanitized_request)
        sanitized_expected = sanitize_text(expected) if expected else None
        _check_field_size("expected", sanitized_expected)
        dumped_acceptance: str | None = None
        if acceptance is not None:
            from pwnproxy.services.pwnagent.verification import normalize_acceptance

            normalized = normalize_acceptance(acceptance)
            dumped_acceptance = _dumps(normalized)
            _check_field_size("acceptance", dumped_acceptance)
        if kind not in ("work", "review"):
            raise ValueError(f"unknown task kind {kind!r}")
        sanitized_blocked = sanitize_text(blocked_summary) if blocked_summary else None
        _check_field_size("summary", sanitized_blocked)
        normalized_evidence = await self._validated_evidence_task_ids(run_id, evidence_task_ids)
        sweep_events = await self._require_run_open(run_id)
        now = utc_now_iso()
        row = HuntTaskORM(
            id=str(uuid.uuid4()),
            run_id=run_id,
            title=sanitized_title,
            role=role,
            role_version=role_version,
            host=normalized_host,
            question=sanitized_question,
            hypothesis=sanitized_hypothesis,
            request=sanitized_request,
            expected=sanitized_expected,
            budget=budget,
            status=(
                TaskStatus.PROPOSED.value
                if sanitized_blocked is None
                else TaskStatus.BLOCKED.value
            ),
            priority=priority,
            parent_id=parent_id,
            created_by=created_by,
            created_at=now,
            updated_at=now,
            closed_at=now if sanitized_blocked is not None else None,
            summary=sanitized_blocked,
            agent_state=None,
            evidence_task_ids=(
                json.dumps(normalized_evidence) if normalized_evidence else None
            ),
            acceptance=dumped_acceptance,
            criteria_result=None,
            kind=kind,
            candidate_id=None if candidate_id is None else str(candidate_id),
            review_requested=bool(review_requested),
            result=None,
            verdict=None,
            verdict_reasons=None,
        )
        async with self._factory() as session:
            session.add(row)
            if reopen_line_key is not None:
                # D11 reopen: one row per line per run, written in the same
                # transaction as the task that used it. The unique index
                # makes a second reopen an IntegrityError, never a race.
                session.add(
                    HuntLineReopenORM(
                        run_id=run_id,
                        line_key=reopen_line_key,
                        evidence_task_ids=json.dumps(
                            list(reopen_evidence_task_ids or ())
                        ),
                        reopened_at=now,
                    )
                )
            try:
                await session.commit()
            except IntegrityError:
                await session.rollback()
                raise PwnAgentLineReopenConflict(
                    "the line was already reopened once"
                ) from None
        events = await self._emit_hunt_event(
            run_id,
            # create_task is always an orchestrator action (D5); created_by
            # is "participante o agent:orchestrator" (D3), never a D11 role
            # key -- see the module docstring's mapping table.
            role="orchestrator",
            event_type="progress",
            payload={"task_id": row.id, "title": sanitized_title, "created_by": created_by},
        )
        change = PwnAgentChange(
            item=await self._with_review_inverse(_task_item(row, report_id=None)),
            events=(*events, *sweep_events),
        )
        await self._notify("task", change)
        await lifecycle.emit(
            lifecycle.TASK_CREATED,
            {
                "run_id": run_id,
                "task_id": row.id,
                "role": role,
                "created_by": created_by,
            },
        )
        return change

    async def patch_task(
        self,
        task_id: str,
        *,
        status: str | None = None,
        summary: str | None = None,
        agent_state: dict[str, Any] | None = None,
        priority: int | None = None,
        result: str | None = None,
        criteria_result: list[dict[str, Any]] | None = None,
        verdict: str | None = None,
        verdict_reasons: str | None = None,
        candidate_id: int | str | None = None,
        discard_reason: str | None = None,
        waiting_kind: str | None = None,
        clear_waiting_kind: bool = False,
        acceptance: list[dict[str, str]] | None = None,
    ) -> PwnAgentChange:
        """Transition a task and/or update its summary/paused state (D3, D5 ``close_task``).

        Closing a task (``done``/``discarded``) clears ``agent_state`` in
        the same UPDATE: a terminal task has no loop left to resume.
        ``result``/``criteria_result`` record how a specialist closed the
        task (D4: ``candidate``/``clean``/``partial``, or ``blocked``) and
        the answered criteria; ``verdict``/``verdict_reasons`` record a
        review's close (D5); ``candidate_id`` links a ``candidate`` close to
        the hunt chain candidate the specialist named in ``finish_task``
        (stored as text, the column is ``String(36)``).

        ``waiting_kind`` is the explicit wait kind of an ``awaiting_human``
        task: giving one sets it, ``clear_waiting_kind=True`` (or any
        transition that leaves ``awaiting_human``) clears it in the same
        UPDATE -- the kind of one wait never sticks to the next. Leaving
        ``waiting_kind`` out keeps the stored value while the task stays
        ``awaiting_human``.

        When a ``kind = "review"`` row changes status, its reviewed task is
        notified again too: the computed ``review`` inverse of that task
        changed (board contract section 1).

        Raises:
            ValueError: None of *status*/*summary*/*agent_state*/*priority*/
                the close fields was given.
            PwnAgentTaskNotFound: Unknown task id (404).
            InvalidTaskTransition: The task is ALREADY terminal -- raised for
                ANY write, not only a ``status`` change -- or *status* is not
                a legal next state for the task's current one (409).
            FieldTooLarge: *summary* or *agent_state* exceeds its D3 byte cap.
            HuntRunNotFound: The task's ``run_id`` has no matching
                ``hunt_runs`` row (404) -- see the module docstring: this
                module never validates ``run_id`` against ``hunt_runs`` at
                write time, so this can only surface a caller's own earlier
                mistake.
            PwnAgentRunTerminal: The task's owning run is already terminal
                (D17, 409) -- largely redundant with the task-level
                ``InvalidTaskTransition`` check above in practice (task 2.5's
                hooks discard every open task of a closing run in the SAME
                transaction the run itself closes in), kept anyway as a
                safety net against a transient commit-ordering race between
                that hook's own transaction and this one (see the module
                docstring's "Guarding against a terminal run" section).

        A call carrying ONLY *agent_state* (no *status*, no *summary*, no
        *priority*) is the specialist loop's checkpoint (B3/D7): it writes
        no hunt event. Any *status*, *summary* or *priority* change in the
        call keeps the mirrored event described in the module docstring's
        mapping table.
        """
        if (
            status is None
            and summary is None
            and agent_state is None
            and priority is None
            and result is None
            and criteria_result is None
            and verdict is None
            and verdict_reasons is None
            and candidate_id is None
            and discard_reason is None
            and waiting_kind is None
            and not clear_waiting_kind
            and acceptance is None
        ):
            raise ValueError(
                "patch_task requires at least one of status/summary/agent_state/"
                "priority/result/criteria_result/verdict/verdict_reasons/candidate_id/"
                "discard_reason/waiting_kind/clear_waiting_kind/acceptance"
            )
        sanitized_summary = sanitize_text(summary) if summary else None
        _check_field_size("summary", sanitized_summary)
        dumped_agent_state = _dumps(sanitize_value(agent_state)) if agent_state is not None else None
        _check_field_size("agent_state", dumped_agent_state)
        if result is not None and result not in ("candidate", "clean", "partial", "blocked"):
            raise ValueError(f"unknown task result {result!r}")
        sanitized_discard_reason = sanitize_text(discard_reason) if discard_reason else None
        if sanitized_discard_reason is not None and len(sanitized_discard_reason) > 500:
            sanitized_discard_reason = sanitized_discard_reason[:500]
        if waiting_kind is not None and waiting_kind not in ("account", "question", "approval"):
            raise ValueError(f"unknown waiting kind {waiting_kind!r}")
        dumped_criteria_result: str | None = None
        if criteria_result is not None:
            from pwnproxy.services.pwnagent.verification import criteria_result_json

            dumped_criteria_result = criteria_result_json(criteria_result)
            _check_field_size("criteria_result", dumped_criteria_result)
        if verdict is not None and verdict not in ("upheld", "refuted", "inconclusive"):
            raise ValueError(f"unknown review verdict {verdict!r}")
        sanitized_reasons = sanitize_text(verdict_reasons) if verdict_reasons else None
        _check_field_size("summary", sanitized_reasons)
        dumped_acceptance: str | None = None
        if acceptance is not None:
            from pwnproxy.services.pwnagent.verification import normalize_acceptance

            dumped_acceptance = _dumps(normalize_acceptance(acceptance))
            _check_field_size("acceptance", dumped_acceptance)
        async with self._factory() as session:
            row = await session.get(HuntTaskORM, task_id)
            if row is None:
                raise PwnAgentTaskNotFound(TASK_NOT_FOUND_DETAIL)
            if row.status in TERMINAL_TASK_STATES:
                raise InvalidTaskTransition(f"Task {task_id} is already terminal ({row.status!r})")
            run_id = row.run_id
        sweep_events = await self._require_run_open(run_id)
        async with self._factory() as session:
            row = await session.get(HuntTaskORM, task_id)
            assert row is not None  # confirmed to exist in the read phase above
            if row.status in TERMINAL_TASK_STATES:
                raise InvalidTaskTransition(f"Task {task_id} is already terminal ({row.status!r})")
            new_status = TaskStatus(row.status)
            if status is not None:
                new_status = transition_task(TaskStatus(row.status), TaskStatus(status))
                row.status = new_status.value
                if new_status in TERMINAL_TASK_STATES:
                    row.closed_at = utc_now_iso()
            if sanitized_summary is not None:
                row.summary = sanitized_summary
            if priority is not None:
                row.priority = priority
            if dumped_agent_state is not None:
                row.agent_state = dumped_agent_state
            if result is not None:
                row.result = result
            if dumped_criteria_result is not None:
                row.criteria_result = dumped_criteria_result
            if verdict is not None:
                row.verdict = verdict
            if sanitized_reasons is not None:
                row.verdict_reasons = sanitized_reasons
            if candidate_id is not None:
                row.candidate_id = str(candidate_id)
            if sanitized_discard_reason is not None and new_status is TaskStatus.DISCARDED:
                row.discard_reason = sanitized_discard_reason
            # Board contract section 2: ``waiting`` is null whenever the task
            # is not ``awaiting_human``. The explicit kind lives only while the
            # task waits, so giving one sets it (and implies the awaiting
            # state the caller sets alongside) and any write that leaves
            # ``awaiting_human`` clears it in the same UPDATE.
            if waiting_kind is not None:
                row.waiting_kind = waiting_kind
            elif new_status is not TaskStatus.AWAITING_HUMAN or clear_waiting_kind:
                row.waiting_kind = None
            if dumped_acceptance is not None:
                row.acceptance = dumped_acceptance
            # Lot 2b (task 2b.7): the server records what happened to a
            # proposal when its row is dispatched, discarded or closed. Never
            # from model text.
            if row.created_by == "agent:proposal":
                self._record_proposal_decision(row, new_status, status, result)
            if new_status in TERMINAL_TASK_STATES:
                # A closed task has no loop left to resume: its checkpoint
                # dies with it, in this same UPDATE (never a separate write
                # a crash could split) -- and wins over a same-call
                # agent_state, which the line above may just have set.
                row.agent_state = None
            row.updated_at = utc_now_iso()
            await self._record_upheld_notice(
                session, row=row, new_status=new_status, verdict=verdict
            )
            await session.commit()
            # D13 "Informes guardados": a ``pentest-report`` task that ends
            # ``done`` without a saved report keeps its summary as one, so no
            # report is lost even when the role has no grant for the tool.
            # Runs after the close committed (idempotent, skips a task that
            # already owns a report).
            if (
                status is not None
                and new_status is TaskStatus.DONE
                and row.role == "pentest-report"
            ):
                try:
                    from pwnproxy.services.pwnagent.reports import ReportService

                    await ReportService(self._engine).on_task_done(task_id, row.role)
                except Exception:
                    logger.warning(
                        "automatic report for task %s could not be saved", task_id, exc_info=True
                    )
        if status is None and summary is None and priority is None:
            # Agent-state-only save (the specialist loop's per-step checkpoint,
            # B3/D7): not a board change a human or another agent needs to see
            # in hunt's trace log, and it happens after every step -- neither
            # the hunt event nor a live notify should fire on every save.
            events: tuple[dict[str, Any], ...] = ()
        else:
            event_type = "discarded" if new_status is TaskStatus.DISCARDED else "progress"
            events = await self._emit_hunt_event(
                row.run_id,
                role=role_to_hunt_role(row.role),
                event_type=event_type,
                payload={"task_id": task_id, "status": row.status, "agent_role": row.role},
            )
        change = PwnAgentChange(
            item=await self._with_review_inverse(
                _task_item(row, report_id=await self._report_id_of(task_id))
            ),
            events=(*events, *sweep_events),
        )
        if status is not None or summary is not None or priority is not None:
            await self._notify("task", change)
            if status is not None and row.kind == "review" and row.parent_id:
                # The reviewed task's computed ``review`` inverse changed too:
                # notify it again so a board watching the parent sees the new
                # review status/verdict (contract section 1).
                await self.notify_task(row.parent_id)
        if status is not None and (new_status in TERMINAL_TASK_STATES or new_status is TaskStatus.BLOCKED):
            # A task is finished for subscribers when it stops moving: terminal
            # (``done``/``discarded``) or ``blocked`` (the loop gave up on it
            # until a person unblocks it). ``blocked`` may still be reopened,
            # but no work happens on it without a human.
            await lifecycle.emit(
                lifecycle.TASK_FINISHED,
                {
                    "run_id": row.run_id,
                    "task_id": task_id,
                    "role": row.role,
                    "status": row.status,
                },
            )
        return change

    @staticmethod
    def _record_proposal_decision(
        row: HuntTaskORM,
        new_status: TaskStatus,
        status: str | None,
        result: str | None,
    ) -> None:
        """Update the server-recorded outcome of a proposal (task 2b.7).

        ``dispatched`` is set once (the first time the row leaves
        ``proposed``); ``discarded`` and its reason when it ends discarded;
        ``useful`` when it was dispatched and closed ``done`` with
        ``candidate`` and a review that is not ``refuted`` (the review result
        arrives later; :func:`pwnproxy.services.pwnagent.proposal_metrics`
        combines the row's ``proposal_decision`` with the review rows, so
        this flag records the dispatched+candidate half and the metric reader
        applies the review half -- never a model's opinion).
        """
        from pwnproxy.services.pwnagent.proposals import (
            dump_decision,
            load_decision,
        )

        decision = load_decision(row)
        # ``dispatched`` (contract section 5: "approved = ever dispatched") is
        # set the first time the task enters a running state. A lead discarded
        # straight from ``proposed`` was never approved. ``row.status`` is the
        # pre-update value here, so once set the flag is never cleared.
        if new_status in (
            TaskStatus.IN_PROGRESS,
            TaskStatus.AWAITING_HUMAN,
            TaskStatus.BLOCKED,
            TaskStatus.DONE,
        ) and not decision.get("dispatched"):
            decision["dispatched"] = True
        if new_status is TaskStatus.DISCARDED:
            decision["discarded"] = True
            decision["discard_reason"] = row.discard_reason
        if new_status is TaskStatus.DONE:
            closed = result or row.result
            if closed is not None:
                decision["closed_result"] = closed
        if not decision:
            return
        row.proposal_decision = dump_decision(decision)

    async def propose_task(
        self,
        run_id: str,
        *,
        origin_task_id: str,
        suggested_role: str,
        title: str,
        reason: str,
        question: str | None = None,
        evidence_flow_ids: list[int] | None = None,
        host: str | None = None,
        role_version: int | None = None,
    ) -> PwnAgentChange:
        """A specialist leaves a lead: a ``proposed`` task for another role (2b.1).

        Never dispatches. Origin task, run and depth come from the origin row
        (the loop's context), never from a model argument. Limits are checked
        inside the single ``BEGIN IMMEDIATE`` transaction of
        :func:`pwnproxy.services.pwnagent.proposals.propose_task`.

        Raises:
            ProposalRefused: A limit, a duplicate, an unknown/non-assignable
                role or bad evidence; nothing is written.
            PwnAgentTaskNotFound: The origin task is unknown.
            HuntRunNotFound / PwnAgentRunTerminal: Unknown or closed run.
        """
        from pwnproxy.services.pwnagent import proposals

        origin = (await self.get_task(origin_task_id)).item
        if str(origin.get("kind") or "") == "review":
            raise proposals.ProposalRefused(
                "review_cannot_propose", "a review task cannot propose leads"
            )
        if not suggested_role:
            raise proposals.ProposalRefused("role_not_assignable", "suggested_role is required")
        if suggested_role in proposals.NON_ASSIGNABLE_ROLES:
            raise proposals.ProposalRefused(
                "role_not_assignable",
                f"role {suggested_role} cannot be the suggested role of a proposal",
            )
        if self._role_checker is not None and not await self._role_checker(suggested_role):
            raise proposals.ProposalRefused(
                "role_not_assignable",
                f"unknown or disabled role {suggested_role}",
            )
        flow_ids = proposals.normalize_evidence_flow_ids(evidence_flow_ids or [])
        if flow_ids:
            available = await self.session_flow_ids(flow_ids)
            missing = [flow_id for flow_id in flow_ids if flow_id not in available]
            if missing:
                raise proposals.ProposalRefused(
                    "evidence_not_found",
                    f"evidence flow ids not in the active session: "
                    f"{', '.join(str(m) for m in missing[:5])}",
                )
        normalized_host = sanitize_text(normalize_host(host)) if host else None
        sanitized_title = sanitize_text(title).strip()
        if not sanitized_title:
            raise proposals.ProposalRefused("invalid_title", "title must not be empty")
        if len(sanitized_title) > 300:
            sanitized_title = sanitized_title[:300]
        sanitized_question = sanitize_text(question) if question else None
        if sanitized_question and len(sanitized_question.encode("utf-8")) > 2 * 1024:
            raise proposals.ProposalRefused("invalid_question", "question exceeds 2048 bytes")
        sanitized_reason = proposals.proposal_reason_text(reason)
        if not sanitized_reason:
            raise proposals.ProposalRefused("invalid_reason", "reason must not be empty")
        sweep_events = await self._require_run_open(run_id)
        try:
            stored = await proposals.propose_task(
                self._engine,
                str(origin["run_id"]),
                origin_task=origin,
                suggested_role=suggested_role,
                title=sanitized_title,
                question=sanitized_question,
                reason=sanitized_reason,
                evidence_flow_ids=flow_ids,
                host=normalized_host,
                role_version=role_version,
            )
        except proposals.ProposalRefused as exc:
            await self.log_rejected_action(
                str(origin["run_id"]), detail=f"proposal_refused: {exc.code}: {exc}"
            )
            raise
        # The origin row was re-read inside the transaction: the run and the
        # proposing role recorded on the new lead come from that row (the
        # dict returned by the transaction carries the row it actually read).
        lead_run_id = str(stored["run_id"])
        events = await self._emit_hunt_event(
            lead_run_id,
            role="orchestrator",
            event_type="progress",
            payload={
                "task_id": stored["id"],
                "title": sanitized_title,
                "created_by": proposals.PROPOSAL_CREATED_BY,
                "proposed_by": str(stored["by_role"]),
                "parent_id": str(origin["id"]),
            },
        )
        change = PwnAgentChange(
            item=(await self.get_task(str(stored["id"]))).item,
            events=(*events, *sweep_events),
        )
        await self._notify("task", change)
        return change

    async def session_flow_ids(self, flow_ids: list[int]) -> set[int]:
        """The subset of *flow_ids* that exist among this session's flows.

        Delegates on ``_flow_id_checker`` when the wiring supplied one (the
        worker hands over a reader of the session's traffic.db, the database
        the proxy actually wrote). Without it (hand-built service in tests)
        this service's own engine is tried: the ``flows`` table of that db,
        if any. Only the PROPOSED ids are queried (a session can hold
        hundreds of thousands of flows: never load them all); a failure
        yields the empty set -- no id is confirmed and the evidence check
        fails closed.
        """
        wanted = sorted({int(flow_id) for flow_id in flow_ids})
        if not wanted:
            return set()
        if self._flow_id_checker is not None:
            try:
                return set(await self._flow_id_checker(wanted))
            except Exception:
                logger.warning("could not read session flow ids for evidence check", exc_info=True)
                return set()
        try:
            from pwnproxy.shared.db import FlowRecord

            async with self._factory() as session:
                rows = await session.execute(
                    select(FlowRecord.id).where(FlowRecord.id.in_(wanted))
                )
                return {int(row[0]) for row in rows.fetchall()}
        except Exception:
            logger.debug("no flows table in this engine db (evidence check sees none)")
            return set()

    async def flows_since(
        self, *, host: str, since: datetime, limit: int = FLOWS_SINCE_LIMIT
    ) -> list[dict[str, Any]]:
        """Captured flows of *host* newer than *since*, newest first.

        Every entry carries ``id``, ``method``, ``url`` and ``timestamp`` of
        one :class:`~pwnproxy.shared.db.FlowRecord`. Same mechanism as
        :meth:`session_flow_ids`: delegates on ``_flows_since_reader`` when
        the wiring supplied one (the session's ``traffic.db``, the database
        the proxy actually wrote -- in production the service's own engine
        holds no flows at all), and without it (hand-built service in tests)
        tries the ``flows`` table of its own engine.

        *since* is normalized to UTC without a zone before comparing: the
        column stores naive UTC. The host is compared exactly after parsing
        each URL; the ``LIKE`` of the query only prefilters. A read failure
        is logged and answers the empty list: the caller never fails a turn
        over this read.
        """
        normalized = normalize_host(host)
        if not normalized or limit <= 0:
            return []
        moment = since if since.tzinfo is None else since.astimezone(UTC)
        if self._flows_since_reader is not None:
            try:
                rows = await self._flows_since_reader(normalized, moment, limit)
            except Exception:
                logger.warning(
                    "could not read session flows since the line exhaustion", exc_info=True
                )
                return []
            return [dict(row) for row in rows]
        try:
            from pwnproxy.shared.db import FlowRecord

            async with self._factory() as session:
                result = await session.execute(
                    select(FlowRecord)
                    .where(flow_clause(normalized, moment))
                    .order_by(FlowRecord.timestamp.desc(), FlowRecord.id.desc())
                    .limit(limit)
                )
                rows = result.scalars().all()
        except Exception:
            logger.debug("no flows table in this engine db (flows_since sees none)")
            return []
        return [flow_row(row) for row in rows if flow_matches_host(row.url, normalized)]

    async def read_proposal_metrics(self, run_id: str) -> dict[str, dict[str, int]]:
        """Per-role lead outcomes of one run (task 2b.7; contract section 5).

        Public read function for the Lot 8 metrics route: this lot does NOT
        expose a metrics endpoint. Returns
        ``{by_role: {"proposed", "approved", "discarded", "pending", "useful"}}``
        for every role that left at least one lead (roles with none are
        absent). Computed by the pure
        :func:`pwnproxy.services.pwnagent.proposals.proposal_metrics` over the
        run's rows; nothing here comes from a model's opinion.
        """
        from pwnproxy.services.pwnagent.proposals import load_proposal, proposal_metrics

        async with self._factory() as session:
            rows = (
                (
                    await session.execute(
                        select(HuntTaskORM).where(HuntTaskORM.run_id == run_id)
                    )
                )
                .scalars()
                .all()
            )
        plain: list[dict[str, Any]] = []
        for row in rows:
            proposal = load_proposal(row.proposal) if row.proposal else None
            plain.append(
                {
                    "id": row.id,
                    "status": row.status,
                    "result": row.result,
                    "kind": row.kind,
                    "parent_id": row.parent_id,
                    "by_role": proposal.get("by_role") if proposal else None,
                    "proposal_decision": row.proposal_decision,
                    # A review row's verdict, so ``useful`` can exclude a
                    # ``refuted`` review (board contract section 5).
                    "verdict": row.verdict,
                }
            )
        return proposal_metrics(plain)

    async def notify_task(self, task_id: str) -> None:
        """Re-publish one task's current item to the change listener.

        Used when a task changed indirectly -- its computed ``review``
        inverse moved because the review row was created or changed status
        (design D5, board contract section 1). A missing task is ignored.
        """
        try:
            change = await self.get_task(task_id)
        except PwnAgentTaskNotFound:
            return
        await self._notify("task", change)

    async def list_candidates_brief(self, run_id: str) -> PwnAgentChange:
        """The run's hunt chain candidates, brief (review prompt data).

        ``{"candidates": [{"id", "hypothesis", "evidence_flow_ids"}]}`` --
        exactly the three fields the review prompt may show (design D5: the
        reviewer judges the candidate, not the author's conclusion).
        """
        from pwnproxy.services.hunt.storage import HuntChainCandidateORM

        async with self._factory() as session:
            rows = (
                (
                    await session.execute(
                        select(HuntChainCandidateORM)
                        .where(HuntChainCandidateORM.run_id == run_id)
                        .order_by(HuntChainCandidateORM.id.asc())
                    )
                )
                .scalars()
                .all()
            )
        candidates = [
            {
                "id": row.id,
                "hypothesis": row.hypothesis,
                "evidence_flow_ids": _loads(row.evidence_flow_ids, []),
            }
            for row in rows
        ]
        return PwnAgentChange(item={"candidates": candidates})

    async def candidate_exists(self, run_id: str, candidate_id: int) -> bool:
        """Whether hunt chain candidate *candidate_id* exists in *run_id*.

        Used by the specialist loop (``finish_task`` with ``candidate_id``)
        and by ``turn._apply_result`` before storing a ``candidate_id`` on a
        reviewed task: a candidate of another run is never linked.
        """
        from pwnproxy.services.hunt.storage import HuntChainCandidateORM

        async with self._factory() as session:
            row = await session.scalar(
                select(HuntChainCandidateORM.id).where(
                    HuntChainCandidateORM.id == candidate_id,
                    HuntChainCandidateORM.run_id == run_id,
                )
            )
        return row is not None

    async def requeue_review(self, task_id: str, *, role_version: int) -> PwnAgentChange:
        """Return a ``blocked`` review to ``proposed`` so it runs again (D5).

        The transition a ``blocked`` review needs when the role catalog
        finally has an enabled ``reviewer`` role: status ``proposed``,
        ``summary`` and ``closed_at`` cleared, ``role_version`` updated to
        the role's current version. Same notification (review and its parent)
        and hunt event as any other status change.

        Raises:
            PwnAgentTaskNotFound: Unknown task id (404).
            InvalidTaskTransition: The task is not a ``blocked`` review (409).
        """
        async with self._factory() as session:
            row = await session.get(HuntTaskORM, task_id)
            if row is None:
                raise PwnAgentTaskNotFound(TASK_NOT_FOUND_DETAIL)
            if row.kind != "review" or row.status != TaskStatus.BLOCKED.value:
                raise InvalidTaskTransition(
                    f"Task {task_id} is not a blocked review (status {row.status!r})"
                )
            run_id = row.run_id
        sweep_events = await self._require_run_open(run_id)
        async with self._factory() as session:
            row = await session.get(HuntTaskORM, task_id)
            assert row is not None
            if row.kind != "review" or row.status != TaskStatus.BLOCKED.value:
                raise InvalidTaskTransition(
                    f"Task {task_id} is not a blocked review (status {row.status!r})"
                )
            row.status = TaskStatus.PROPOSED.value
            row.summary = None
            row.closed_at = None
            row.role_version = role_version
            row.updated_at = utc_now_iso()
            await session.commit()
        events = await self._emit_hunt_event(
            run_id,
            role=role_to_hunt_role(row.role),
            event_type="progress",
            payload={
                "task_id": task_id,
                "status": TaskStatus.PROPOSED.value,
                "agent_role": row.role,
                "requeued": True,
            },
        )
        change = PwnAgentChange(
            item=await self._with_review_inverse(_task_item(row)), events=(*events, *sweep_events)
        )
        await self._notify("task", change)
        if row.parent_id:
            await self.notify_task(row.parent_id)
        return change

    async def redispatch_task(self, task_id: str) -> PwnAgentChange:
        """Return a ``blocked`` task to ``proposed`` keeping its progress.

        The person-facing relaunch: status ``blocked`` -> ``proposed`` (legal in
        the D3 table), ``agent_state`` kept so the specialist loop resumes from
        its checkpoint. A ``blocked`` review keeps its kind: this only moves
        the status; ``summary``/``closed_at``/``role_version`` are untouched.

        Atomic with a conditional UPDATE ``WHERE status = 'blocked'``: a
        concurrent double call has exactly one winner (rowcount 1); the loser
        raises :class:`~pwnproxy.services.pwnagent.redispatch.RedispatchRefused`
        with ``not_blocked``. The run being terminal refuses with ``run_closed``
        (checked through :meth:`_require_run_open`: D17).

        Raises:
            PwnAgentTaskNotFound: Unknown task id (404).
            RedispatchRefused: ``not_blocked`` or ``run_closed`` (409).
        """
        from pwnproxy.services.pwnagent.redispatch import (
            NOT_BLOCKED_CODE,
            RedispatchRefused,
            refusal_code,
        )

        async with self._factory() as session:
            row = await session.get(HuntTaskORM, task_id)
            if row is None:
                raise PwnAgentTaskNotFound(TASK_NOT_FOUND_DETAIL)
            run_id = row.run_id
            task_status = row.status
        run_change = await self._hunt_service.get_run(run_id)
        refusal = refusal_code(task_status, str(run_change.item["status"]))
        if refusal is not None:
            raise RedispatchRefused(refusal)
        now = utc_now_iso()
        async with self._factory() as session:
            result = await session.execute(
                update(HuntTaskORM)
                .where(
                    HuntTaskORM.id == task_id,
                    HuntTaskORM.status == TaskStatus.BLOCKED.value,
                )
                .values(status=TaskStatus.PROPOSED.value, updated_at=now)
            )
            if _rowcount(result) == 0:
                await session.rollback()
                # Lost the race (a concurrent call moved it) or it stopped
                # being blocked between the read above and this UPDATE.
                raise RedispatchRefused(NOT_BLOCKED_CODE)
            await session.commit()
            row = await session.get(HuntTaskORM, task_id)
            assert row is not None
        events = await self._emit_hunt_event(
            run_id,
            role=role_to_hunt_role(row.role),
            event_type="progress",
            payload={
                "task_id": task_id,
                "status": TaskStatus.PROPOSED.value,
                "agent_role": row.role,
                "redispatched": True,
            },
        )
        change = PwnAgentChange(
            item=await self._with_review_inverse(
                _task_item(row, report_id=await self._report_id_of(task_id))
            ),
            events=(*events, *run_change.events),
        )
        await self._notify("task", change)
        if row.parent_id:
            await self.notify_task(row.parent_id)
        return change

    async def get_task(self, task_id: str) -> PwnAgentChange:
        """One task by id; 404 if unknown."""
        async with self._factory() as session:
            row = await session.get(HuntTaskORM, task_id)
            if row is None:
                raise PwnAgentTaskNotFound(TASK_NOT_FOUND_DETAIL)
            return PwnAgentChange(
                item=await self._with_review_inverse(
                    _task_item(row, report_id=await self._report_id_of(task_id))
                )
            )

    async def list_tasks(self, run_id: str, *, status: str | None = None) -> PwnAgentChange:
        """Tasks of one run, oldest first."""
        async with self._factory() as session:
            query = select(HuntTaskORM).where(HuntTaskORM.run_id == run_id)
            if status is not None:
                query = query.where(HuntTaskORM.status == status)
            query = query.order_by(HuntTaskORM.created_at.asc())
            result = await session.execute(query)
            rows = list(result.scalars().all())
        reports = await _report_id_by_task(self._engine, [row.id for row in rows])
        items = await self._with_review_inverses(
            [_task_item(row, report_id=reports.get(row.id)) for row in rows]
        )
        return PwnAgentChange(item={"tasks": items})

    async def list_line_reopens(self, run_id: str) -> list[dict[str, Any]]:
        """The run's accepted line reopens (design D11), oldest first.

        A read used by the repeat cutoff (``task_lines``) to know which
        exhausted lines were already reopened once. Each row is
        ``{run_id, line_key, evidence_task_ids, reopened_at}``; a session
        database from before the table existed answers ``[]`` (a missing
        table does not break the board, same tolerance as ``hunt_reports``).
        """
        async with self._factory() as session:
            query = select(HuntLineReopenORM).where(HuntLineReopenORM.run_id == run_id)
            query = query.order_by(HuntLineReopenORM.id.asc())
            try:
                result = await session.execute(query)
            except OperationalError:
                logger.debug("hunt_line_reopens not readable yet", exc_info=True)
                return []
            rows = list(result.scalars().all())
        return [
            {
                "run_id": row.run_id,
                "line_key": row.line_key,
                "evidence_task_ids": _loads(row.evidence_task_ids, []),
                "reopened_at": row.reopened_at,
            }
            for row in rows
        ]

    async def release_tasks(self, run_id: str) -> tuple[PwnAgentChange, ...]:
        """Return *run_id*'s ``in_progress`` tasks to ``proposed`` (D4 cut-turn cleanup).

        The ``in_progress -> proposed`` step the D3 transition table forbids
        in :meth:`patch_task` -- allowed ONLY here, for tasks whose loop was
        cut mid-flight; :func:`~pwnproxy.services.pwnagent.contracts.transition_task`
        still forbids it everywhere else. ``agent_state`` is KEPT: the loop
        resumes from its checkpoint when the task is dispatched again.

        A terminal run releases nothing and returns ``()``: the close hooks
        already discarded its open tasks in the closing transaction.

        Returns:
            One change per released task, oldest first (``()`` when there
            was nothing to release).

        Raises:
            HuntRunNotFound: Unknown run id (404), via ``HuntService.get_run``.
        """
        run_change = await self._hunt_service.get_run(run_id)
        if run_change.item["status"] in TERMINAL_STATES:
            return ()
        now = utc_now_iso()
        async with self._factory() as session:
            result = await session.execute(
                select(HuntTaskORM)
                .where(
                    HuntTaskORM.run_id == run_id,
                    HuntTaskORM.status == TaskStatus.IN_PROGRESS.value,
                )
                .order_by(HuntTaskORM.created_at.asc(), HuntTaskORM.id.asc())
            )
            rows = list(result.scalars().all())
            for row in rows:
                row.status = TaskStatus.PROPOSED.value
                row.updated_at = now
            if rows:
                await session.commit()
        changes: list[PwnAgentChange] = []
        for row in rows:
            events = await self._emit_hunt_event(
                run_id,
                role=role_to_hunt_role(row.role),
                event_type="progress",
                payload={
                    "task_id": row.id,
                    "status": TaskStatus.PROPOSED.value,
                    "agent_role": row.role,
                    "released": True,
                },
            )
            change = PwnAgentChange(
                item=_task_item(row, report_id=await self._report_id_of(row.id)), events=events
            )
            await self._notify("task", change)
            changes.append(change)
        return tuple(changes)

    # -- messages -------------------------------------------------------------

    async def _resume_awaiting_task(
        self,
        session: AsyncSession,
        parent: HuntMessageORM | None,
        *,
        author_kind: str,
        now: str,
    ) -> HuntTaskORM | None:
        """Return a question's task to ``in_progress``, inside *session*'s
        transaction (D7's resume path, shared by :meth:`post_message` and
        :meth:`post_human_message`).

        Only fires when the reply is a PERSON's (``author_kind="human"`` --
        an ``awaiting_human`` question is answered by a person, never by an
        agent or the system), *parent* is a ``question`` carrying a
        ``task_id`` whose task is currently ``awaiting_human``; anything
        else leaves the task untouched and returns ``None``. The caller
        owns the commit.
        """
        if (
            author_kind != "human"
            or parent is None
            or parent.kind != MessageKind.QUESTION.value
            or parent.task_id is None
        ):
            return None
        task_row = await session.get(HuntTaskORM, parent.task_id)
        if task_row is None or task_row.status != TaskStatus.AWAITING_HUMAN.value:
            return None
        task_row.status = TaskStatus.IN_PROGRESS.value
        # Board contract section 2: the explicit wait kind lives only while
        # the task is ``awaiting_human``; resuming clears it in this same
        # transaction so it never sticks to the task's next wait.
        task_row.waiting_kind = None
        task_row.updated_at = now
        return task_row

    async def _record_question_notice(
        self,
        session: AsyncSession,
        *,
        row: HuntMessageORM,
        run_id: str | None,
        kind: str,
        payload: Any,
        task_id: str | None,
    ) -> None:
        """Record the outbound notice for a ``question`` message (D10).

        One ``question`` message posted by an agent/system is one of three
        D10 events, told apart by its payload:

        - ``payload["brake"]`` -> ``brake`` (a brake question emits ONLY brake,
          never also ``question``);
        - ``payload["approval_id"]`` -> ``approval_pending``, EXCEPT when the
          payload names ``decider == "orchestrator"``: that request is decided
          inside the turn, so nobody is being asked yet and no notice goes out
          now. A request handed to a person later records it then
          (:meth:`notify_approval_handed_over`). A missing key or ``"person"``
          keeps the notice as before;
        - anything else -> ``question``.

        Recorded in the caller's transaction (no network); a failure is logged
        and never breaks the post.
        """
        if run_id is None or kind != MessageKind.QUESTION.value:
            return
        try:
            from pwnproxy.services.pwnagent.notifications import (
                notify_approval_pending,
                notify_brake,
                notify_question,
            )

            title = await self._task_title(session, task_id)
            if isinstance(payload, dict) and "brake" in payload:
                await notify_brake(session, run_id=run_id, question_id=str(row.id))
            elif isinstance(payload, dict) and payload.get("approval_id") is not None:
                if payload.get("decider") == "orchestrator":
                    return
                await notify_approval_pending(
                    session,
                    run_id=run_id,
                    approval_id=str(payload["approval_id"]),
                    title=title,
                )
            else:
                await notify_question(session, run_id=run_id, message_id=str(row.id), title=title)
        except Exception:  # noqa: BLE001 - a notice never breaks the fact
            logger.warning("could not record the question notification", exc_info=True)

    async def notify_approval_handed_over(self, approval_id: int) -> int:
        """Record the ``approval_pending`` notice of a handed-over approval.

        An approval the orchestrator was deciding is not announced when it is
        created (its question carries ``decider="orchestrator"``). When the
        orchestrator hands it to a person
        (:meth:`pwnproxy.services.hunt.service.HuntService.hand_over_approval`)
        the person is being asked for the first time, and the same outbound
        notice is recorded here -- exactly like the one a person-decided
        request records at post time, with the same ``event_key``
        (``approval_pending:<run_id>:<approval_id>``), so calling this twice
        (a repeated call, or a retry after a partial work) inserts nothing the
        second time.

        Args:
            approval_id: The hunt approval that was handed over.

        Returns:
            How many outbox rows were inserted (``0`` when the approval has no
            question message, the table is missing, or the notice already
            exists).

        Never raises for a missing question message or a notification failure:
        the hand-over itself is already committed.
        """
        try:
            async with self._factory() as session:
                question = await self._approval_question_row(session, approval_id)
                if question is None or question.run_id is None:
                    return 0
                from pwnproxy.services.pwnagent.notifications import notify_approval_pending

                title = await self._task_title(session, question.task_id)
                added = await notify_approval_pending(
                    session,
                    run_id=str(question.run_id),
                    approval_id=str(approval_id),
                    title=title,
                )
                await session.commit()
                return added
        except Exception:  # noqa: BLE001 - a notice never breaks the fact
            logger.warning(
                "could not record the approval_pending notice of approval %s",
                approval_id,
                exc_info=True,
            )
            return 0

    async def _approval_question_row(
        self, session: AsyncSession, approval_id: int
    ) -> HuntMessageORM | None:
        """The ``question`` message linking *approval_id*, or ``None``.

        The approval link lives only in the question's payload
        (``approval_id``), never in a column: read the session's questions
        newest first and stop at the first payload carrying this id. The SQL
        ``LIKE`` is a coarse pre-filter (the JSON is compact, so a numeric id
        never has a digit glued to it); the payload object decides exactly, so
        a message that merely mentions the id in its free text is not it. A
        pure read: an approval with no question message answers ``None``.
        """
        prefilter = [
            HuntMessageORM.kind == MessageKind.QUESTION.value,
            or_(
                HuntMessageORM.payload.like(f'%"approval_id":"{approval_id}"%'),
                HuntMessageORM.payload.like(f'%"approval_id":{approval_id},%'),
                HuntMessageORM.payload.like(f'%"approval_id":{approval_id}}}%'),
            ),
        ]
        rows = (
            (
                await session.execute(
                    select(HuntMessageORM)
                    .where(*prefilter)
                    .order_by(HuntMessageORM.id.desc())
                )
            )
            .scalars()
            .all()
        )
        for row in rows:
            payload = _loads(row.payload, None)
            if not isinstance(payload, dict):
                continue
            if payload.get("approval_id") is None:
                continue
            if str(payload["approval_id"]) == str(approval_id):
                return row
        return None

    async def _task_title(self, session: AsyncSession, task_id: str | None) -> str | None:
        """The task's title (for a notification's include_details), or ``None``."""
        if not task_id:
            return None
        task_row = await session.get(HuntTaskORM, task_id)
        return task_row.title or None if task_row is not None else None

    async def _record_upheld_notice(
        self,
        session: AsyncSession,
        *,
        row: HuntTaskORM,
        new_status: TaskStatus,
        verdict: str | None,
    ) -> None:
        """Record the outbound notice for a review verdict ``upheld`` (D10).

        The ONE place where a review verdict is written (``patch_task``)
        decides the event: a ``kind = "review"`` row tied to a candidate
        (``candidate_id``) that carries an ``upheld`` verdict records one
        ``candidate_upheld`` notice, in the caller's transaction (no
        network) and BEFORE the commit, so a rolled-back verdict leaves no
        notice. The outbox key is ``candidate_upheld:<run_id>:<candidate_id>``
        with a unique index on ``(event_key, channel)``: re-applying the same
        verdict (a retried turn re-patching the review) hits the duplicate and
        inserts nothing, so the event fires exactly once per candidate.

        A ``refuted`` or ``inconclusive`` verdict, a review with no candidate,
        or any non-review row records nothing.

        A notification failure is logged and never breaks the write: the
        verdict is already decided.
        """
        if row.kind != "review" or verdict != "upheld":
            return
        candidate_id = row.candidate_id
        if candidate_id is None or str(candidate_id) == "":
            return
        run_id = str(row.run_id or "")
        if not run_id:
            return
        try:
            from pwnproxy.services.pwnagent.notifications import notify_candidate_upheld

            await notify_candidate_upheld(
                session,
                run_id=run_id,
                candidate_id=str(candidate_id),
                title=row.title or None,
            )
        except Exception:  # noqa: BLE001 - a notice never breaks the fact
            logger.warning("could not record the upheld notification", exc_info=True)

    async def post_message(
        self,
        run_id: str | None,
        *,
        author_kind: str,
        author: str,
        kind: str,
        body: str,
        payload: dict[str, Any] | None = None,
        in_reply_to: int | None = None,
        task_id: str | None = None,
    ) -> PwnAgentChange:
        """Post one chat entry; may reopen a task awaiting human input (D3, D8).

        If this reply is a person's and *in_reply_to* points to an existing
        ``question`` message with a non-null ``task_id`` whose task is
        ``awaiting_human``, the task transitions back to ``in_progress``
        -- in the SAME transaction as this INSERT (D7's ``ask_human``
        resume path). Agent/system replies never resume: the question is
        waiting for a person. And *in_reply_to* must name a message of
        THIS run (session-level ``None`` included): answering another
        run's question from here would resume a task nobody here attends.

        A session-level message (``run_id=None``) never mirrors into hunt's
        event log: hunt events are inherently run-scoped (see module
        docstring table) -- and, for the same reason, never goes through
        :meth:`_require_run_open` either: there is no run to check.

        Raises:
            ValueError: *author_kind*/*kind* is not a member of its
                vocabulary.
            PwnAgentMessageNotFound: *in_reply_to* does not resolve, or
                resolves to a message of another run/session (404) --
                checked before anything is written.
            FieldTooLarge: *body* or *payload* exceeds its D3 byte cap.
            HuntRunNotFound: *run_id* is given and unknown (404).
            PwnAgentRunTerminal: *run_id* is given and already terminal
                (D17, 409).
        """
        if author_kind not in _AUTHOR_KINDS:
            raise ValueError(f"{author_kind!r} is not a member of author_kind's vocabulary")
        MessageKind(kind)  # validates; raises ValueError on an unknown value
        sanitized_body = sanitize_text(body)
        _check_field_size("body", sanitized_body)
        sanitized_payload = sanitize_value(payload) if payload is not None else None
        dumped_payload = _dumps(sanitized_payload) if sanitized_payload is not None else None
        _check_field_size("payload", dumped_payload)
        sweep_events = await self._require_run_open(run_id) if run_id is not None else ()
        now = utc_now_iso()
        async with self._factory() as session:
            if in_reply_to is not None:
                parent = await session.get(HuntMessageORM, in_reply_to)
                if parent is None or parent.run_id != run_id:
                    raise PwnAgentMessageNotFound(MESSAGE_NOT_FOUND_DETAIL)
            else:
                parent = None
            row = HuntMessageORM(
                run_id=run_id,
                ts=now,
                author_kind=author_kind,
                author=author,
                kind=kind,
                body=sanitized_body,
                payload=dumped_payload,
                in_reply_to=in_reply_to,
                task_id=task_id,
            )
            session.add(row)
            await session.flush()
            await self._resume_awaiting_task(session, parent, author_kind=author_kind, now=now)
            # Outbound notice (D10): recorded in THIS transaction, so a rolled-back
            # post leaves no notice; delivery happens later (worker sweep).
            await self._record_question_notice(
                session,
                row=row,
                run_id=run_id,
                kind=kind,
                payload=sanitized_payload,
                task_id=task_id,
            )
            await session.commit()
        if run_id is None:
            change = PwnAgentChange(item=_message_item(row))
            await self._notify("message", change)
            await lifecycle.emit(
                lifecycle.MESSAGE_RECEIVED,
                {
                    "run_id": None,
                    "message_id": row.id,
                    "author_kind": author_kind,
                    "kind": kind,
                    "author": author,
                },
            )
            return change
        role = role_to_hunt_role(author) if author_kind == "agent" else "orchestrator"
        event_payload: dict[str, Any] = {"message_id": row.id, "kind": kind, "author_kind": author_kind}
        if author_kind == "agent":
            event_payload["agent_role"] = author
        events = await self._emit_hunt_event(run_id, role=role, event_type="progress", payload=event_payload)
        change = PwnAgentChange(item=_message_item(row), events=(*events, *sweep_events))
        await self._notify("message", change)
        await lifecycle.emit(
            lifecycle.MESSAGE_RECEIVED,
            {
                "run_id": run_id,
                "message_id": row.id,
                "author_kind": author_kind,
                "kind": kind,
                "author": author,
            },
        )
        return change

    async def list_messages(
        self, *, run_id: str | None = None, after_id: int = 0, limit: int = 100
    ) -> PwnAgentChange:
        """Session-wide chat cursor; ``run_id`` optionally filters to one run."""
        async with self._factory() as session:
            query = select(HuntMessageORM).where(HuntMessageORM.id > after_id)
            if run_id is not None:
                query = query.where(HuntMessageORM.run_id == run_id)
            query = query.order_by(HuntMessageORM.id.asc()).limit(limit)
            result = await session.execute(query)
            rows = list(result.scalars().all())
        messages = [_message_item(row) for row in rows]
        next_after_id = messages[-1]["id"] if messages else after_id
        return PwnAgentChange(item={"messages": messages, "next_after_id": next_after_id})

    async def list_recent_messages(
        self,
        run_id: str | None = None,
        *,
        limit: int = 20,
        exclude_kinds: Collection[str] = (),
    ) -> PwnAgentChange:
        """The newest ``limit`` messages, oldest of the window first.

        :meth:`list_messages` is a forward cursor (ascending from
        ``after_id``); a caller that needs the LAST ``limit`` rows -- the
        orchestrator's digest window -- would have to page the whole chat
        through it. This read does that window in one ``ORDER BY id DESC``
        query and reverses it back to ascending order.

        Args:
            run_id: Restrict to one run; ``None`` reads the whole session.
            limit: Window size. ``0`` yields an empty window.
            exclude_kinds: Message kinds left out of the window entirely
                (the digest excludes ``progress`` lines); the window is
                filled from the newest row backwards, so excluded rows
                never crowd out older kept ones.

        Raises:
            ValueError: ``limit`` is negative.
        """
        if limit < 0:
            raise ValueError("limit must not be negative")
        async with self._factory() as session:
            query = select(HuntMessageORM)
            if run_id is not None:
                query = query.where(HuntMessageORM.run_id == run_id)
            if exclude_kinds:
                query = query.where(HuntMessageORM.kind.notin_(tuple(exclude_kinds)))
            query = query.order_by(HuntMessageORM.id.desc()).limit(limit)
            result = await session.execute(query)
            rows = list(reversed(list(result.scalars().all())))
        messages = [_message_item(row) for row in rows]
        next_after_id = messages[-1]["id"] if messages else 0
        return PwnAgentChange(item={"messages": messages, "next_after_id": next_after_id})

    async def _post_human_message_once(
        self, run_id: str, *, participant: str, text: str, in_reply_to: int | None
    ) -> tuple[HuntMessageORM, HuntTurnORM, bool]:
        """One attempt at :meth:`post_human_message`'s single transaction.

        Returns the message row, the turn row and whether that turn was
        newly inserted (``False`` = grouped into the already-queued one).
        Raises :class:`PwnAgentMessageNotFound` before writing anything,
        and may raise :class:`IntegrityError` from the queued-turn insert
        when a concurrent enqueue wins the slot -- the caller retries the
        WHOLE transaction once (the rollback discarded the first attempt,
        so no duplicate message can survive the retry).
        """
        now = utc_now_iso()
        async with self._factory() as session:
            parent: HuntMessageORM | None = None
            if in_reply_to is not None:
                parent = await session.get(HuntMessageORM, in_reply_to)
                if parent is None or parent.run_id != run_id:
                    raise PwnAgentMessageNotFound(MESSAGE_NOT_FOUND_DETAIL)
            message_row = HuntMessageORM(
                run_id=run_id,
                ts=now,
                author_kind="human",
                author=participant,
                kind=MessageKind.TEXT.value,
                body=text,
                payload=None,
                in_reply_to=in_reply_to,
                task_id=None,
            )
            session.add(message_row)
            await session.flush()  # assigns message_row.id (the turn's trigger_ref)
            await self._resume_awaiting_task(session, parent, author_kind="human", now=now)
            existing_id = await session.scalar(
                select(HuntTurnORM.id).where(
                    HuntTurnORM.run_id == run_id, HuntTurnORM.state == TurnState.QUEUED.value
                )
            )
            if existing_id is not None:
                turn_row = await session.get(HuntTurnORM, existing_id)
                assert turn_row is not None
                turn_created = False
                # D9/D11 (lot 6): a queued AUTOMATIC turn absorbs a human
                # message only to become the human's turn. Left as
                # ``scheduled``/``external_message``, the worker would treat
                # the human's request as untrusted/automatic and cancel it
                # under a brake; converting it here (in the same transaction)
                # makes it a ``human_message`` turn pointing at the message.
                if turn_row.trigger in _CONVERTIBLE_AUTOMATIC_TRIGGERS:
                    turn_row.trigger = TriggerType.HUMAN_MESSAGE.value
                    turn_row.trigger_ref = str(message_row.id)
            else:
                turn_row = HuntTurnORM(
                    run_id=run_id,
                    state=TurnState.QUEUED.value,
                    trigger=TriggerType.HUMAN_MESSAGE.value,
                    trigger_ref=str(message_row.id),
                    created_at=now,
                )
                session.add(turn_row)
                await session.flush()
                turn_created = True
            await session.commit()
        return message_row, turn_row, turn_created

    async def post_human_message(
        self,
        run_id: str,
        *,
        participant: str,
        text: str,
        in_reply_to: int | None = None,
    ) -> HumanMessageResult:
        """Post a human message and enqueue its turn, in ONE transaction (D8).

        The message insert, the ``awaiting_human -> in_progress`` resume
        (when *in_reply_to* answers that task's question -- the same rule
        as :meth:`post_message`, via :meth:`_resume_awaiting_task`) and the
        turn enqueue commit together or not at all: a failure anywhere
        leaves neither the message nor the turn behind. The turn enqueue
        reuses :meth:`enqueue_turn`'s coalescing rule (an already-queued
        turn is returned; the new message simply groups into it), races
        included -- on an :class:`IntegrityError` from the one-queued index
        the whole transaction retries once, which is safe precisely because
        the first attempt rolled back. One exception to "as-is": a queued
        ``scheduled`` or ``external_message`` turn becomes ``human_message``
        with this message's id as ``trigger_ref``, in the same transaction,
        so the person's request is not run as an automatic untrusted turn.

        Mirroring: the message mirrors like a human :meth:`post_message`;
        a newly inserted turn mirrors like :meth:`enqueue_turn` (a grouped
        turn mirrors nothing, as there). Notifications after the commit:
        ``("message", ...)`` always, then ``("turn", ...)`` only when the
        turn row was newly inserted.

        Raises:
            FieldTooLarge: *text* exceeds the D3 body cap.
            PwnAgentMessageNotFound: *in_reply_to* does not resolve, or
                resolves to a message of another run (404) -- raised
                before anything is written.
            HuntRunNotFound: Unknown run id (404).
            PwnAgentRunTerminal: The run is already terminal (D17, 409).
        """
        sanitized_text = sanitize_text(text)
        _check_field_size("body", sanitized_text)
        sweep_events = await self._require_run_open(run_id)
        outcome: tuple[HuntMessageORM, HuntTurnORM, bool] | None = None
        for attempt in (0, 1):
            try:
                outcome = await self._post_human_message_once(
                    run_id, participant=participant, text=sanitized_text, in_reply_to=in_reply_to
                )
                break
            except IntegrityError:
                if attempt == 1:
                    raise
        assert outcome is not None  # a second IntegrityError re-raises above
        message_row, turn_row, turn_created = outcome
        message_payload: dict[str, Any] = {
            "message_id": message_row.id,
            "kind": MessageKind.TEXT.value,
            "author_kind": "human",
        }
        if in_reply_to is not None:
            message_payload["in_reply_to"] = in_reply_to
        message_events = await self._emit_hunt_event(
            run_id, role="orchestrator", event_type="progress", payload=message_payload
        )
        message_change = PwnAgentChange(
            item=_message_item(message_row), events=(*message_events, *sweep_events)
        )
        await self._notify("message", message_change)
        await lifecycle.emit(
            lifecycle.MESSAGE_RECEIVED,
            {
                "run_id": run_id,
                "message_id": message_row.id,
                "author_kind": "human",
                "kind": MessageKind.TEXT.value,
                "author": participant,
            },
        )
        if turn_created:
            turn_events = await self._emit_hunt_event(
                run_id,
                role="orchestrator",
                event_type="progress",
                payload={"turn_id": turn_row.id, "trigger": TriggerType.HUMAN_MESSAGE.value},
            )
        else:
            turn_events = ()
        turn_change = PwnAgentChange(item=_turn_item(turn_row), events=turn_events)
        if turn_created:
            await self._notify("turn", turn_change)
        return HumanMessageResult(message=message_change, turn=turn_change)

    async def latest_question(self, task_id: str) -> PwnAgentChange | None:
        """The newest ``question`` message for *task_id*, or ``None``.

        ``None`` both when the task was never asked anything and when the
        task id is unknown -- this is a pure read ("is there an open
        question, and which is latest"), not a lookup that 404s.
        """
        async with self._factory() as session:
            row = (
                (
                    await session.execute(
                        select(HuntMessageORM)
                        .where(
                            HuntMessageORM.task_id == task_id,
                            HuntMessageORM.kind == MessageKind.QUESTION.value,
                        )
                        .order_by(HuntMessageORM.id.desc())
                        .limit(1)
                    )
                )
                .scalars()
                .first()
            )
        if row is None:
            return None
        return PwnAgentChange(item=_message_item(row))

    async def first_human_message(self, run_id: str) -> PwnAgentChange | None:
        """The run's first human ``text`` message, or ``None``.

        This is the run's goal: ``kick`` posts the title and goal as the
        first human message of the run (``POST /pwnagent/kick``), and it
        stays the goal for every later turn -- the digest keeps it separate
        and never trims it, because a long run's chat window (last 20
        messages, 300 chars each) would otherwise drop it. Pure read: an
        unknown run id or a run with no human message yields ``None``.
        """
        async with self._factory() as session:
            row = (
                (
                    await session.execute(
                        select(HuntMessageORM)
                        .where(
                            HuntMessageORM.run_id == run_id,
                            HuntMessageORM.author_kind == "human",
                            HuntMessageORM.kind == MessageKind.TEXT.value,
                        )
                        .order_by(HuntMessageORM.id.asc())
                        .limit(1)
                    )
                )
                .scalars()
                .first()
            )
        if row is None:
            return None
        return PwnAgentChange(item=_message_item(row))

    async def list_task_questions(self, task_id: str) -> PwnAgentChange:
        """Every ``question`` message for *task_id*, oldest first.

        :meth:`latest_question` is only the newest one; the approval link
        (``payload["approval_id"]``) may live in an older question when a
        later question -- the orchestrator's ``ask_human`` -- was posted on
        the same task without one. A pure read: an unknown task id yields an
        empty list, never a 404.
        """
        async with self._factory() as session:
            result = await session.execute(
                select(HuntMessageORM)
                .where(
                    HuntMessageORM.task_id == task_id,
                    HuntMessageORM.kind == MessageKind.QUESTION.value,
                )
                .order_by(HuntMessageORM.id.asc())
            )
            rows = list(result.scalars().all())
        return PwnAgentChange(item={"messages": [_message_item(row) for row in rows]})

    async def reply_to(self, message_id: int) -> PwnAgentChange | None:
        """The newest HUMAN reply to *message_id*, or ``None``.

        Agent/system replies do not count: this answers "has a person
        responded to this message (and what did they last say)?" -- the
        newest human answer wins when a question drew several.
        """
        async with self._factory() as session:
            row = (
                (
                    await session.execute(
                        select(HuntMessageORM)
                        .where(
                            HuntMessageORM.in_reply_to == message_id,
                            HuntMessageORM.author_kind == "human",
                        )
                        .order_by(HuntMessageORM.id.desc())
                        .limit(1)
                    )
                )
                .scalars()
                .first()
            )
        if row is None:
            return None
        return PwnAgentChange(item=_message_item(row))

    # -- participants ---------------------------------------------------------

    async def create_participant(self, name: str) -> PwnAgentChange:
        """Add one participant: the first in the session is ``owner``, the
        rest ``tester`` (D10).

        Participants are session-scoped (no ``run_id``): like a
        session-level message, there is no run to mirror this into hunt's
        event log, so this never emits one.

        The "first participant becomes owner" count-then-insert has the same
        narrow race two human admins joining in the same instant could hit
        (both read ``count == 0`` before either commits) as two concurrent
        first joins could, in principle, both become ``owner``. Unlike
        :meth:`enqueue_turn`/:meth:`claim_turn`, D10 does not call for a
        race-free guarantee here, and the DB has no constraint encoding
        "only one owner" (``cap`` is not unique) -- adding one would be
        scope creep for what is, in practice, a human-paced, low-frequency
        admin action. Only ``name`` uniqueness is enforced at the DB level.

        Raises:
            PwnAgentParticipantConflict: *name* is already taken (409).
        """
        sanitized_name = sanitize_text(name)
        now = utc_now_iso()
        async with self._factory() as session:
            count = await session.scalar(select(func.count()).select_from(HuntParticipantORM))
            cap = "owner" if not count else "tester"
            row = HuntParticipantORM(
                id=str(uuid.uuid4()), name=sanitized_name, cap=cap, joined_at=now, last_seen_at=now
            )
            session.add(row)
            try:
                await session.flush()
            except IntegrityError:
                await session.rollback()
                raise PwnAgentParticipantConflict(PARTICIPANT_NAME_TAKEN_DETAIL) from None
            await session.commit()
        change = PwnAgentChange(item=_participant_item(row))
        await self._notify("participant", change)
        return change

    async def list_participants(self) -> PwnAgentChange:
        """Every participant of the session, in join order."""
        async with self._factory() as session:
            result = await session.execute(
                select(HuntParticipantORM).order_by(HuntParticipantORM.joined_at.asc())
            )
            rows = list(result.scalars().all())
        return PwnAgentChange(item={"participants": [_participant_item(row) for row in rows]})

    # -- cold-start recovery (task 3.6) ---------------------------------------

    async def recover_interrupted(self) -> RecoveryReport:
        """Repair whatever a crash/restart interrupted, in one transaction.

        To run when a session becomes active and no turn may legitimately
        still be ``running``:

        - every ``running`` turn -> ``failed`` with
          ``error = "interrupted by restart"`` -- including turns of
          already-closed runs (their spend history must not strand);
        - every ``in_progress`` task of an OPEN run -> ``proposed``, with
          its ``agent_state`` kept (the loop resumes from its checkpoint);
        - one ``system`` message per affected OPEN run (a run with a
          failed turn and/or a released task) saying the work was
          interrupted and can continue (:data:`RECOVERY_SYSTEM_BODY`).

        ``queued`` turns and ``awaiting_human``/``blocked`` tasks are NOT
        touched: a queued turn will be claimed normally, and an open
        question waits for its person across restarts (D7). Tasks of
        closed runs are not released either -- the close hooks already
        discarded them when the run closed.

        Idempotent: a second consecutive call finds no ``running`` turn
        and no open-run ``in_progress`` task, so it repairs nothing and
        posts no further message (the counts come back zero).

        Mirroring/notifications happen after the single commit, per row:
        failed turns mirror as ``error``, released tasks as ``progress``
        under their own role, system messages as ``progress`` -- the
        shapes :meth:`finish_turn`/:meth:`patch_task`/:meth:`post_message`
        already use.
        """
        now = utc_now_iso()
        async with self._factory() as session:
            running_turns = list(
                (
                    await session.execute(
                        select(HuntTurnORM)
                        .where(HuntTurnORM.state == TurnState.RUNNING.value)
                        .order_by(HuntTurnORM.id.asc())
                    )
                )
                .scalars()
                .all()
            )
            for turn_row in running_turns:
                turn_row.state = TurnState.FAILED.value
                turn_row.error = INTERRUPTED_BY_RESTART_ERROR
                # Working time stops at the last mid-turn checkpoint, never
                # at this boot: the downtime between the crash and now must
                # not be counted as work. Without a checkpoint the turn
                # counts 0 seconds (``ended_at = started_at``), and only a
                # row with neither timestamp falls back to *now*.
                turn_row.ended_at = turn_row.last_seen_at or turn_row.started_at or now
                # Outbound notice (D10): a turn marked failed by the restart
                # recovery is a failed turn too, recorded in this transaction.
                try:
                    from pwnproxy.services.pwnagent.notifications import notify_turn_failed

                    await notify_turn_failed(
                        session, run_id=turn_row.run_id, turn_id=str(turn_row.id)
                    )
                except Exception:  # noqa: BLE001 - a notice never breaks the recovery
                    logger.warning(
                        "could not record the turn_failed notification (recovery)",
                        exc_info=True,
                    )
            in_progress_tasks = list(
                (
                    await session.execute(
                        select(HuntTaskORM)
                        .where(HuntTaskORM.status == TaskStatus.IN_PROGRESS.value)
                        .order_by(HuntTaskORM.created_at.asc(), HuntTaskORM.id.asc())
                    )
                )
                .scalars()
                .all()
            )
            candidate_run_ids = {row.run_id for row in running_turns} | {
                row.run_id for row in in_progress_tasks
            }
            open_run_ids: set[str] = set()
            paused_run_ids: set[str] = set()
            if candidate_run_ids:
                status_rows = (
                    await session.execute(
                        select(HuntRunORM.id, HuntRunORM.status).where(
                            HuntRunORM.id.in_(candidate_run_ids)
                        )
                    )
                ).all()
                open_run_ids = {
                    run_id
                    for run_id, status in status_rows
                    if status not in TERMINAL_STATES
                }
                paused_run_ids = {
                    run_id for run_id, status in status_rows if status == "paused"
                }
            # A paused run keeps its in_progress tasks: they are the checkpoint
            # the resume continues from (pwnagent-autonomy D1). Only a run that
            # was actively working when the process died releases to proposed.
            released_tasks = [
                row
                for row in in_progress_tasks
                if row.run_id in open_run_ids and row.run_id not in paused_run_ids
            ]
            for task_row in released_tasks:
                task_row.status = TaskStatus.PROPOSED.value
                task_row.updated_at = now
            affected_open_run_ids = {row.run_id for row in running_turns if row.run_id in open_run_ids} | {
                row.run_id for row in released_tasks
            }
            system_messages: list[HuntMessageORM] = []
            for run_id in sorted(affected_open_run_ids):
                message_row = HuntMessageORM(
                    run_id=run_id,
                    ts=now,
                    author_kind="system",
                    author="system",
                    kind=MessageKind.SYSTEM.value,
                    body=RECOVERY_SYSTEM_BODY,
                    payload=None,
                    in_reply_to=None,
                    task_id=None,
                )
                session.add(message_row)
                system_messages.append(message_row)
            await session.commit()
        touched_run_ids = tuple(
            sorted(
                {row.run_id for row in running_turns} | {row.run_id for row in released_tasks}
            )
        )
        report = RecoveryReport(
            turns_failed=len(running_turns),
            tasks_released=len(released_tasks),
            run_ids=touched_run_ids,
        )
        for turn_row in running_turns:
            events = await self._emit_hunt_event(
                turn_row.run_id,
                role="orchestrator",
                event_type="error",
                payload={
                    "turn_id": turn_row.id,
                    "state": TurnState.FAILED.value,
                    "error": INTERRUPTED_BY_RESTART_ERROR,
                },
            )
            change = PwnAgentChange(item=_turn_item(turn_row), events=events)
            await self._notify("turn", change)
        for task_row in released_tasks:
            events = await self._emit_hunt_event(
                task_row.run_id,
                role=role_to_hunt_role(task_row.role),
                event_type="progress",
                payload={
                    "task_id": task_row.id,
                    "status": TaskStatus.PROPOSED.value,
                    "agent_role": task_row.role,
                    "released": True,
                },
            )
            change = PwnAgentChange(
                item=_task_item(task_row, report_id=await self._report_id_of(task_row.id)),
                events=events,
            )
            await self._notify("task", change)
        for message_row in system_messages:
            events = await self._emit_hunt_event(
                message_row.run_id or "",
                role="orchestrator",
                event_type="progress",
                payload={
                    "message_id": message_row.id,
                    "kind": MessageKind.SYSTEM.value,
                    "author_kind": "system",
                },
            )
            change = PwnAgentChange(item=_message_item(message_row), events=events)
            await self._notify("message", change)
            await lifecycle.emit(
                lifecycle.MESSAGE_RECEIVED,
                {
                    "run_id": message_row.run_id,
                    "message_id": message_row.id,
                    "author_kind": "system",
                    "kind": MessageKind.SYSTEM.value,
                    "author": "system",
                },
            )
        return report
