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
hunt)" -- no exceptions, defensively including :meth:`PwnAgentService.claim_turn`
even though it takes no ``run_id`` of its own. :meth:`PwnAgentService._require_run_open`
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

- :meth:`claim_turn` has no ``run_id`` parameter (it claims session-wide)
  -- restructured into read-the-oldest-queued-candidate, THEN
  :meth:`_require_run_open` on its ``run_id``, THEN the race-free
  conditional claim. This should be STRUCTURALLY UNREACHABLE once this same
  lot's task 2.5 hooks are registered (``on_close``/``on_abandon`` cancel
  every ``queued`` turn of a closing run in the SAME transaction as the
  terminal transition, per D17), so hitting it is always either a
  hooks-registration bug or a narrow race against that same transaction.
  Deliberately RAISES :class:`PwnAgentRunTerminal` rather than silently
  cancelling the stale row and moving on to the next candidate: a
  hooks-misconfiguration should surface loudly, not get quietly papered
  over. Accepted tradeoff: in that (expected-impossible) scenario, the one
  stuck row blocks :meth:`claim_turn` from reaching any OTHER run's queued
  turn until a human clears it by hand.
- :meth:`finish_turn` ALSO 409s via this guard, even though this means a
  turn still ``running`` when its own run gets closed (closing only flags
  ``cancel_requested`` on a ``running`` turn per D17 -- it never forces that
  turn's own ``state``) can never call :meth:`finish_turn` again to
  conclude normally, leaving it stuck ``running`` forever from pwnagent's
  own API surface. Not a new, unhandled problem: ``tasks.md`` task 3.6 (a
  later lot) is the ALREADY-designed cleanup for exactly this shape of row
  -- on every app cold start, every turn still ``running`` -> ``failed``
  regardless of its owning run's own status.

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
from collections.abc import Collection
from dataclasses import dataclass
from typing import Any, cast

from sqlalchemy import func, select, update
from sqlalchemy.engine import CursorResult
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncEngine, async_sessionmaker

from pwnproxy.services.hunt.contracts import CLIENT_ROLES, TERMINAL_STATES
from pwnproxy.services.hunt.sanitize import FieldTooLarge, normalize_host, sanitize_text, sanitize_value

# HuntRunNotFound is never referenced BY NAME here -- it propagates
# untouched from ``self._hunt_service.get_run()`` inside
# ``_require_run_open`` (see that method's own docstring), so this module
# documents it in several "Raises:" sections without importing it.
from pwnproxy.services.hunt.service import HuntService
from pwnproxy.services.hunt.storage import utc_now_iso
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
}

#: ``hunt_messages.author_kind`` (D3). Not promoted to ``contracts.py``:
#: task 2.1's enum list is closed (``TaskStatus``/``TurnState``/
#: ``TriggerType``/``MessageKind``) and does not name this vocabulary.
_AUTHOR_KINDS: frozenset[str] = frozenset({"human", "agent", "system"})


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


class PwnAgentRunTerminal(Exception):
    """The owning hunt run is already terminal: no further pwnagent write is
    legal (D17, 409).

    Raised by :meth:`PwnAgentService._require_run_open`, the single guard
    every run-scoped mutating method below calls before touching its own
    tables -- see the module docstring's "Guarding against a terminal run"
    section for the full mechanism and the two documented, deliberate
    edge-case tradeoffs (:meth:`PwnAgentService.claim_turn`,
    :meth:`PwnAgentService.finish_turn`).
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


def _task_item(row: HuntTaskORM) -> dict[str, Any]:
    """Published shape of one task."""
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
    }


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


class PwnAgentService:
    """pwnagent's work board, chat, turns and participants: the only writer
    of its four tables.

    One instance per request, over the session's ``hunt.db`` engine -- the
    SAME engine instance :class:`~pwnproxy.services.hunt.service.HuntService`
    already uses for hunt's own four tables (D1).
    """

    def __init__(self, engine: AsyncEngine) -> None:
        self._engine = engine
        self._factory = async_sessionmaker(engine, expire_on_commit=False)
        #: Cheap to construct (holds only the engine and a session factory,
        #: per its own docstring) -- built once here instead of per call.
        self._hunt_service = HuntService(engine)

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

    async def log_rejected_action(self, run_id: str, *, detail: str) -> PwnAgentChange:
        """Record one rejected orchestrator action in the hunt event log (D5).

        Emits a ``progress`` client event (role ``orchestrator``) whose
        payload is ``{"detail": detail}`` -- the orchestrator passes the
        literal ``orchestrator_rejected: <action>: <reason>`` line. The
        mirror is best-effort like every :meth:`_emit_hunt_event` call: on
        an already terminal run hunt accepts no client event, so nothing is
        recorded and the returned ``events`` is empty instead of raising.

        Args:
            run_id: The run whose event log receives the rejection.
            detail: The exact detail line to store.

        Returns:
            The detail line plus whatever event (if any) was mirrored.
        """
        events = await self._emit_hunt_event(
            run_id, role="orchestrator", event_type="progress", payload={"detail": detail}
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
        return PwnAgentChange(item=_turn_item(row), events=(*events, *sweep_events))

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

        Returns:
            ``None`` when nothing is queued, or the race for the one
            candidate row found was lost.

        Raises:
            HuntRunTerminal, PwnAgentRunTerminal: Defensive only -- see the
                module docstring's "Guarding against a terminal run (D17)"
                section for why this should be structurally unreachable once
                task 2.5's hooks are registered, and why it raises loudly
                rather than self-healing.
        """
        async with self._factory() as session:
            candidate = (
                await session.execute(
                    select(HuntTurnORM.id, HuntTurnORM.run_id)
                    .where(HuntTurnORM.state == TurnState.QUEUED.value)
                    .order_by(HuntTurnORM.id.asc())
                    .limit(1)
                )
            ).first()
            if candidate is None:
                return None
            candidate_id, candidate_run_id = candidate
        # Defensive only -- see the module docstring and this method's own
        # docstring above: structurally unreachable once 2.5's hooks are
        # correctly registered.
        sweep_events = await self._require_run_open(candidate_run_id)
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
        return PwnAgentChange(item=_turn_item(row), events=(*events, *sweep_events))

    async def finish_turn(
        self,
        turn_id: int,
        *,
        state: str,
        cost: float | None = None,
        model: str | None = None,
        error: str | None = None,
    ) -> PwnAgentChange:
        """Terminate a ``running`` turn as ``done`` or ``failed`` (D4).

        Raises:
            ValueError: *state* is neither ``"done"`` nor ``"failed"``.
            PwnAgentTurnNotFound: Unknown turn id (404).
            PwnAgentTurnConflict: The turn is not ``running`` (409).
            HuntRunNotFound: The turn's ``run_id`` has no matching
                ``hunt_runs`` row (404) -- see the module docstring: this
                module never validates ``run_id`` against ``hunt_runs`` at
                write time, so this can only surface a caller's own earlier
                mistake.
            PwnAgentRunTerminal: The turn's owning run is already terminal
                (D17, 409) -- see the module docstring's "Guarding against a
                terminal run" section for why this can leave a turn stuck
                ``running`` (task 3.6's cold-start sweep is the designed
                cleanup for exactly that row shape).
        """
        new_state = TurnState(state)
        if new_state not in (TurnState.DONE, TurnState.FAILED):
            raise ValueError(f"finish_turn only accepts 'done' or 'failed', got {state!r}")
        sanitized_error = sanitize_text(error) if error else None
        sanitized_model = sanitize_text(model) if model else None
        async with self._factory() as session:
            row = await session.get(HuntTurnORM, turn_id)
            if row is None:
                raise PwnAgentTurnNotFound(TURN_NOT_FOUND_DETAIL)
            if row.state != TurnState.RUNNING.value:
                raise PwnAgentTurnConflict(TURN_NOT_RUNNING_DETAIL)
            run_id = row.run_id
        sweep_events = await self._require_run_open(run_id)
        now = utc_now_iso()
        async with self._factory() as session:
            row = await session.get(HuntTurnORM, turn_id)
            assert row is not None  # confirmed to exist in the read phase above
            if row.state != TurnState.RUNNING.value:
                raise PwnAgentTurnConflict(TURN_NOT_RUNNING_DETAIL)
            row.state = new_state.value
            row.ended_at = now
            row.cost = cost
            row.model = sanitized_model
            row.error = sanitized_error
            await session.commit()
        event_type = "error" if new_state is TurnState.FAILED else "progress"
        payload: dict[str, Any] = {"turn_id": turn_id}
        if sanitized_error is not None:
            payload["error"] = sanitized_error
        events = await self._emit_hunt_event(
            row.run_id, role="orchestrator", event_type=event_type, payload=payload
        )
        return PwnAgentChange(item=_turn_item(row), events=(*events, *sweep_events))

    async def get_turn(self, turn_id: int) -> PwnAgentChange:
        """One turn by id; 404 if unknown."""
        async with self._factory() as session:
            row = await session.get(HuntTurnORM, turn_id)
            if row is None:
                raise PwnAgentTurnNotFound(TURN_NOT_FOUND_DETAIL)
            return PwnAgentChange(item=_turn_item(row))

    # -- tasks --------------------------------------------------------------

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
    ) -> PwnAgentChange:
        """Propose a new work-board task, ``status: proposed`` (D3, D5 ``create_task``).

        Raises:
            FieldTooLarge: Any text field exceeds its D3 byte cap.
            HuntRunNotFound: Unknown run id (404).
            PwnAgentRunTerminal: The run is already terminal (D17, 409).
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
            status=TaskStatus.PROPOSED.value,
            priority=priority,
            parent_id=parent_id,
            created_by=created_by,
            created_at=now,
            updated_at=now,
            closed_at=None,
            summary=None,
            agent_state=None,
        )
        async with self._factory() as session:
            session.add(row)
            await session.commit()
        events = await self._emit_hunt_event(
            run_id,
            # create_task is always an orchestrator action (D5); created_by
            # is "participante o agent:orchestrator" (D3), never a D11 role
            # key -- see the module docstring's mapping table.
            role="orchestrator",
            event_type="progress",
            payload={"task_id": row.id, "title": sanitized_title, "created_by": created_by},
        )
        return PwnAgentChange(item=_task_item(row), events=(*events, *sweep_events))

    async def patch_task(
        self,
        task_id: str,
        *,
        status: str | None = None,
        summary: str | None = None,
        agent_state: dict[str, Any] | None = None,
    ) -> PwnAgentChange:
        """Transition a task and/or update its summary/paused state (D3, D5 ``close_task``).

        Raises:
            ValueError: None of *status*/*summary*/*agent_state* was given.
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

        A call carrying ONLY *agent_state* (no *status*, no *summary*) is
        the specialist loop's checkpoint (B3/D7): it writes no hunt event.
        Any *status* or *summary* change in the call keeps the mirrored
        event described in the module docstring's mapping table.
        """
        if status is None and summary is None and agent_state is None:
            raise ValueError("patch_task requires at least one of status/summary/agent_state")
        sanitized_summary = sanitize_text(summary) if summary else None
        _check_field_size("summary", sanitized_summary)
        dumped_agent_state = _dumps(sanitize_value(agent_state)) if agent_state is not None else None
        _check_field_size("agent_state", dumped_agent_state)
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
            if dumped_agent_state is not None:
                row.agent_state = dumped_agent_state
            row.updated_at = utc_now_iso()
            await session.commit()
        if status is None and summary is None:
            # Agent-state-only save (the specialist loop's per-step checkpoint,
            # B3/D7): not a board change a human or another agent needs in
            # hunt's trace log, and it happens after every step -- mirroring
            # it would add one progress row per save. A status or summary
            # change in the same call still emits exactly as before.
            events: tuple[dict[str, Any], ...] = ()
        else:
            event_type = "discarded" if new_status is TaskStatus.DISCARDED else "progress"
            events = await self._emit_hunt_event(
                row.run_id,
                role=role_to_hunt_role(row.role),
                event_type=event_type,
                payload={"task_id": task_id, "status": row.status, "agent_role": row.role},
            )
        return PwnAgentChange(item=_task_item(row), events=(*events, *sweep_events))

    async def get_task(self, task_id: str) -> PwnAgentChange:
        """One task by id; 404 if unknown."""
        async with self._factory() as session:
            row = await session.get(HuntTaskORM, task_id)
            if row is None:
                raise PwnAgentTaskNotFound(TASK_NOT_FOUND_DETAIL)
            return PwnAgentChange(item=_task_item(row))

    async def list_tasks(self, run_id: str, *, status: str | None = None) -> PwnAgentChange:
        """Tasks of one run, oldest first."""
        async with self._factory() as session:
            query = select(HuntTaskORM).where(HuntTaskORM.run_id == run_id)
            if status is not None:
                query = query.where(HuntTaskORM.status == status)
            query = query.order_by(HuntTaskORM.created_at.asc())
            result = await session.execute(query)
            rows = list(result.scalars().all())
        return PwnAgentChange(item={"tasks": [_task_item(row) for row in rows]})

    # -- messages -------------------------------------------------------------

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

        If *in_reply_to* points to an existing ``question`` message with a
        non-null ``task_id``, and that task is ``awaiting_human``, the task
        transitions back to ``in_progress`` -- in the SAME transaction as
        this INSERT (D7's ``ask_human`` resume path).

        A session-level message (``run_id=None``) never mirrors into hunt's
        event log: hunt events are inherently run-scoped (see module
        docstring table) -- and, for the same reason, never goes through
        :meth:`_require_run_open` either: there is no run to check.

        Raises:
            ValueError: *author_kind*/*kind* is not a member of its
                vocabulary.
            PwnAgentMessageNotFound: *in_reply_to* does not resolve (404).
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
                if parent is None:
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
            if (
                parent is not None
                and parent.kind == MessageKind.QUESTION.value
                and parent.task_id is not None
            ):
                task_row = await session.get(HuntTaskORM, parent.task_id)
                if task_row is not None and task_row.status == TaskStatus.AWAITING_HUMAN.value:
                    task_row.status = TaskStatus.IN_PROGRESS.value
                    task_row.updated_at = now
            await session.commit()
        if run_id is None:
            return PwnAgentChange(item=_message_item(row))
        role = role_to_hunt_role(author) if author_kind == "agent" else "orchestrator"
        event_payload: dict[str, Any] = {"message_id": row.id, "kind": kind, "author_kind": author_kind}
        if author_kind == "agent":
            event_payload["agent_role"] = author
        events = await self._emit_hunt_event(run_id, role=role, event_type="progress", payload=event_payload)
        return PwnAgentChange(item=_message_item(row), events=(*events, *sweep_events))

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
        return PwnAgentChange(item=_participant_item(row))

    async def list_participants(self) -> PwnAgentChange:
        """Every participant of the session, in join order."""
        async with self._factory() as session:
            result = await session.execute(
                select(HuntParticipantORM).order_by(HuntParticipantORM.joined_at.asc())
            )
            rows = list(result.scalars().all())
        return PwnAgentChange(item={"participants": [_participant_item(row) for row in rows]})
