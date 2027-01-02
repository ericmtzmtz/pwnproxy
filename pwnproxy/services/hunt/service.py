"""Hunt run service: the single mutation point for ``hunt.db`` (D3).

Every write to ``hunt_runs.status`` / ``ended_at`` / ``summary`` /
``end_reason`` happens here — no other module touches those columns. Reads and
writes to the other three
tables (``hunt_events``, ``hunt_chain_candidates``, ``hunt_approvals``) also
live here, so the lazy abandonment sweep (D3.1) and the lifecycle hooks
(D12) always see a consistent picture inside the same transaction.

Division of labor with the REST layer
(:mod:`pwnproxy.transport.rest.hunt`), mirroring
:mod:`pwnproxy.services.cartographer.discard_store` /
``cartographer_discards.py``: the REST layer owns the complete D7 request
contract (task 2.1) — vocabulary membership (``role``/``event_type``/
candidate ``status``), the conditional-required rule (``request_count > 0``
requires ``target_host``) and the D8 byte-size caps — and reports a
violation as ``422`` before this service is ever called. This service
trusts that content already cleared that gate and owns everything that DOES
need the database: a run/candidate/approval existing (``404``), legal state
transitions (``409``, via :mod:`pwnproxy.services.hunt.contracts`), the
approval partial-unique-index race (``409``), and the lazy abandonment
sweep + lifecycle hooks (D12). As the single mutation point it is also
where every value gets cleaned (:func:`sanitize.clean_endpoint`,
:func:`sanitize.normalize_host`) and redacted (D8,
:func:`sanitize.sanitize_value`/:func:`sanitize.sanitize_text`) right
before the INSERT — an invariant of the storage layer, not something every
REST route has to remember to call.

Every public method that can trigger the lazy abandonment sweep returns a
:class:`HuntChange`: ``item`` is the method's own result (a dict, or an
envelope dict for a list) and ``events`` is every ``hunt_events`` row this
call inserted, in insertion order — including a ``run_abandoned`` row from
the sweep, if one fired. The REST layer publishes each event in ``events``
to the ``hunt.event`` bus topic after its own commit (D5); nothing here
touches the bus directly.
"""

from __future__ import annotations

import logging
import uuid
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, cast

from sqlalchemy import func, select, update
from sqlalchemy.engine import CursorResult
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from pwnproxy.services.hunt import hooks
from pwnproxy.services.hunt.contracts import (
    CONFIRMABLE_TRIAGE_VERDICTS,
    SYSTEM_ROLE,
    TERMINAL_STATES,
    TRIAGE_VERDICTS,
    HuntRunOrigin,
    HuntStatus,
    InvalidHuntTransition,
    transition,
    transition_candidate,
)
from pwnproxy.services.hunt.sanitize import (
    clean_endpoint,
    normalize_host,
    sanitize_text,
    sanitize_value,
)
from pwnproxy.services.hunt.storage import (
    HuntApprovalORM,
    HuntChainCandidateORM,
    HuntEventORM,
    HuntRunORM,
    utc_now_iso,
)

logger = logging.getLogger(__name__)

#: Minutes of inactivity before a ``running`` run is swept into ``abandoned``
#: (D3.1). Module constant, not configurable — the design review fixed both
#: the mechanism and the value.
HUNT_STALE_MINUTES = 60

#: ``end_reason`` code of a run ended by the stale sweep (no activity for
#: ``HUNT_STALE_MINUTES``).
END_REASON_INACTIVE = "inactive"
#: ``end_reason`` code of a run closed by a person through ``POST /close``.
END_REASON_CLOSED_BY_PERSON = "closed_by_person"
#: ``end_reason`` code of a run the orchestrator finished (its ``finish_run``
#: action: every task, review, approval, question and coverage gap is done).
END_REASON_FINISHED = "finished"

#: Fixed, never-echoing 404/409 detail strings (house style, see
#: ``DISCARD_NOT_FOUND_DETAIL`` in
#: :mod:`pwnproxy.services.cartographer.discard_store`).
RUN_NOT_FOUND_DETAIL = "Hunt run not found"
RUN_TERMINAL_DETAIL = "Hunt run is already terminal"
CANDIDATE_NOT_FOUND_DETAIL = "Chain candidate not found"
APPROVAL_NOT_FOUND_DETAIL = "Approval not found"
APPROVAL_ALREADY_PENDING_DETAIL = "A pending approval already exists for this run"
APPROVAL_NOT_PENDING_DETAIL = "Approval is not pending"
APPROVAL_HANDOVER_NOT_ALLOWED_DETAIL = (
    "Only a request the orchestrator is deciding can be handed over to a person"
)
#: Who is expected to decide an approval. Only ``person`` and ``orchestrator``
#: may decide it through :meth:`HuntService.decide_approval`; ``self_cleanup``
#: is a reserved value for an automatic cleanup path that is not built yet.
APPROVAL_DECIDER_PERSON = "person"
APPROVAL_DECIDER_ORCHESTRATOR = "orchestrator"
APPROVAL_DECIDER_SELF_CLEANUP = "self_cleanup"
#: Deciders that may actually decide a request (:meth:`decide_approval`).
ACTING_APPROVAL_DECIDERS: frozenset[str] = frozenset(
    {APPROVAL_DECIDER_PERSON, APPROVAL_DECIDER_ORCHESTRATOR}
)
#: Human labels published beside each decider value (``decider_label``).
APPROVAL_DECIDER_LABELS: dict[str, str] = {
    APPROVAL_DECIDER_PERSON: "Person",
    APPROVAL_DECIDER_ORCHESTRATOR: "Orchestrator",
    APPROVAL_DECIDER_SELF_CLEANUP: "Self-cleanup",
}
#: Confirmation-gate details (D18, finding gate D20): fixed strings naming
#: the missing piece, so the caller can fix it without guessing what was
#: rejected.
EVIDENCE_EMPTY_DETAIL = (
    "Cannot confirm candidate: evidence_flow_ids is empty; "
    "record at least one captured flow id from this session as evidence first"
)
TRIAGE_MISSING_DETAIL = (
    "Cannot confirm candidate: triage_verdict is not set; "
    "triage_candidate must record will_pay or gray_area first"
)
TRIAGE_LIKELY_NA_DETAIL = (
    "Cannot confirm candidate: triage_verdict is 'likely_na'; "
    "only will_pay or gray_area may be confirmed"
)
OUTCOME_FINDING_REQUIRED_DETAIL = (
    "Cannot confirm candidate: outcome_finding_id is not set; "
    "link a finding with an assigned CVSS first"
)
OUTCOME_FINDING_MISSING_CVSS_DETAIL = (
    "Cannot confirm candidate: outcome finding has no CVSS assigned; "
    "set_finding_cvss must record its cvss_score first"
)


class HuntRunNotFound(LookupError):
    """No run with this id exists in the active session (404)."""


class HuntRunTerminal(Exception):
    """The run is terminal: no further writes are legal (409)."""


class HuntCandidateNotFound(LookupError):
    """No chain candidate with this id exists under this run (404)."""


class HuntApprovalNotFound(LookupError):
    """No approval with this id exists in the active session (404)."""


class HuntApprovalConflict(Exception):
    """A pending approval already exists, or this one is no longer pending (409)."""


class HuntActiveRunConflict(Exception):
    """Another pwnagent run is already active in this session (409).

    Carries the id of the run that is active, so the caller can name it
    (contract ``autonomy-api.md`` section 4: ``detail.run_id``).
    """

    def __init__(self, run_id: str | None) -> None:
        super().__init__("Another pwnagent run is already active")
        self.run_id = run_id


class CandidateConfirmationBlocked(Exception):
    """A ``testing -> confirmed`` transition failed the D18 evidence/triage
    gates or the D20 finding gate (409): no recorded evidence flow, an
    evidence flow that does not exist in this session, a missing/
    non-confirmable triage verdict, or no linked local finding with a CVSS
    score already assigned."""


def _rowcount(result: Any) -> int:
    """Rows changed by a DML statement (the session types it as ``Result``)."""
    return int(cast(CursorResult[Any], result).rowcount or 0)


def _parse_iso(value: str) -> datetime:
    """Parse a ``datetime.now(UTC).isoformat()`` string back to a ``datetime``."""
    return datetime.fromisoformat(value)


def _loads(value: str | None, default: Any) -> Any:
    """Best-effort JSON decode; a missing/blank column yields *default*."""
    if not value:
        return default
    import json

    try:
        return json.loads(value)
    except (ValueError, TypeError):
        return default


def _dumps(value: Any) -> str:
    """Compact JSON encode for a column write."""
    import json

    return json.dumps(value, separators=(",", ":"))


def _clean_and_sanitize_endpoint(endpoint: Mapping[str, Any]) -> dict[str, Any]:
    """Normalize ``{method, host, route_template}`` then redact its text (D7, D8)."""
    return cast(dict[str, Any], sanitize_value(clean_endpoint(endpoint)))


def _clean_action(action: Mapping[str, Any]) -> dict[str, Any]:
    """Normalize + redact one approval ``action`` (D7: adds ``reason`` to an endpoint)."""
    cleaned = clean_endpoint(action)
    cleaned["reason"] = str(action.get("reason", ""))
    return cast(dict[str, Any], sanitize_value(cleaned))


def _decoded_run_limits(raw: str | None) -> dict[str, Any] | None:
    """The run's own limit copy as a JSON object, or ``None``.

    ``None`` when the column is ``NULL`` (a run created before the column
    existed), blank, or holds something that is not a JSON object.
    """
    if not raw:
        return None
    decoded = _loads(raw, None)
    return decoded if isinstance(decoded, dict) else None


def _run_item(row: HuntRunORM, last_event_id: int | None) -> dict[str, Any]:
    """Published shape of one run (D7 "run" shared form).

    Args:
        row: The run.
        last_event_id: The highest ``hunt_events.id`` for this run, or
            ``None`` when it has none yet (D7: ``last_event_id (int|null)``).
            Always computed by the caller (:meth:`HuntService._last_event_id`
            / :meth:`HuntService._last_event_ids`) so this stays a plain,
            synchronous formatter with no DB access of its own.
    """
    return {
        "id": row.id,
        "origin": row.origin,
        "status": row.status,
        "started_at": row.started_at,
        "ended_at": row.ended_at,
        "model_policy": _loads(row.model_policy, {}),
        "host_request_budget": row.host_request_budget,
        "summary": row.summary,
        "last_event_id": last_event_id,
        "pause_by": row.pause_by,
        "pause_reason": row.pause_reason,
        "pause_since": row.pause_since,
        "end_reason": row.end_reason,
        "run_mode": row.run_mode,
        "run_limits": _decoded_run_limits(row.run_limits),
        "same_app": bool(row.same_app),
        "ignore_history": bool(row.ignore_history),
    }


def _event_item(row: HuntEventORM) -> dict[str, Any]:
    """Published shape of one event (D7 "event" shared form)."""
    return {
        "id": row.id,
        "run_id": row.run_id,
        "ts": row.ts,
        "role": row.role,
        "event_type": row.event_type,
        "target_host": row.target_host,
        "payload": _loads(row.payload, None),
        "model_used": row.model_used,
        "request_count": row.request_count,
    }


def _candidate_item(row: HuntChainCandidateORM) -> dict[str, Any]:
    """Published shape of one chain candidate (D7 "candidate" shared form)."""
    return {
        "id": row.id,
        "run_id": row.run_id,
        "created_at": row.created_at,
        "updated_at": row.updated_at,
        "status": row.status,
        "shared_key": row.shared_key,
        "write_endpoint": _loads(row.write_endpoint, {}),
        "read_endpoint": _loads(row.read_endpoint, {}),
        "hypothesis": row.hypothesis,
        "evidence_flow_ids": _loads(row.evidence_flow_ids, []),
        "outcome_finding_id": row.outcome_finding_id,
        "triage_verdict": row.triage_verdict,
        "triage_note": row.triage_note,
    }


def _normalize_decider(value: str | None) -> str | None:
    """Published form of a stored ``decider``.

    ``None`` stays ``None`` (legacy rows before the column existed); the three
    known values pass through; anything else (an old ``decided_by`` such as
    ``"full"``, a typo, a hand-edited row) reads as ``"person"`` — the
    conservative side, since only a person could ever have decided before.
    """
    if value is None:
        return None
    if value in APPROVAL_DECIDER_LABELS:
        return value
    return APPROVAL_DECIDER_PERSON


def _decider_label(decider: str | None) -> str | None:
    """Human label of a normalised decider (``None`` when no decider)."""
    if decider is None:
        return None
    return APPROVAL_DECIDER_LABELS[decider]


def _normalize_decided_by(value: str | None) -> str | None:
    """Published and written form of ``decided_by``.

    ``None`` stays ``None`` (nobody decided yet); the acting deciders pass
    through; any other stored value — the old token scope ``"full"``, a
    legacy ``"tester"`` — reads as ``"person"``: the token scope that could
    decide was always a person's.
    """
    if value is None:
        return None
    if value in ACTING_APPROVAL_DECIDERS:
        return value
    return APPROVAL_DECIDER_PERSON


def _decider_conflict_detail(decider: str | None, actor: str) -> str:
    """409 detail for a decision nobody is allowed to make (fixed strings)."""
    if actor == APPROVAL_DECIDER_ORCHESTRATOR:
        return "This request is waiting for a person."
    if decider == APPROVAL_DECIDER_ORCHESTRATOR:
        return "The orchestrator is deciding this request."
    return APPROVAL_NOT_PENDING_DETAIL


def can_decide_approval(item: Mapping[str, Any], *, is_person: bool) -> bool:
    """Whether the caller may decide this approval right now.

    True only when the request is still ``pending``, a person is the expected
    decider, and the caller IS a person (a ``full`` token). An ``agent``
    token never may (D4), and neither may a person for a request handed to
    the orchestrator. The same rule :meth:`HuntService.decide_approval`
    enforces, published so the UI can gray out the buttons without guessing.
    """
    return (
        item.get("status") == "pending"
        and _normalize_decider(item.get("decider")) == APPROVAL_DECIDER_PERSON
        and is_person
    )


def _approval_item(row: HuntApprovalORM) -> dict[str, Any]:
    """Published shape of one approval request (D7 "approval" shared form)."""
    decider = _normalize_decider(row.decider)
    decided_by = _normalize_decided_by(row.decided_by)
    return {
        "id": row.id,
        "run_id": row.run_id,
        "action": _loads(row.action, {}),
        "status": row.status,
        "requested_at": row.requested_at,
        "decided_at": row.decided_at,
        "decider": decider,
        "decider_reason": row.decider_reason,
        "decider_label": _decider_label(decider),
        "decided_by": decided_by,
        "decided_by_label": _decider_label(decided_by),
        "decision_reason": row.decision_reason,
    }


@dataclass(frozen=True)
class HuntChange:
    """One service call's result: the item plus every event it inserted.

    ``events`` is empty for a pure read that triggered no sweep abandonment,
    one entry for most writes (the event the write itself caused), or more
    when the lazy sweep (D3.1) also abandoned one or more OTHER runs of the
    session during the same call.
    """

    item: dict[str, Any]
    events: tuple[dict[str, Any], ...] = ()


class HuntService:
    """Hunt run tracking of one session: the only writer of ``hunt_runs``.

    One instance per request, over the session's ``hunt.db`` engine — cheap
    to construct (holds only the engine and a session factory).

    ``flow_exists`` (D18) answers whether a captured-flow id exists in THIS
    session's traffic store; the REST layer wires it from the session's
    traffic engine. ``None`` (direct service use/tests without a traffic
    store) skips the existence half of the evidence gate — the non-empty
    half still applies. ``finding_cvss_is_set`` (D20) is the symmetric
    checker for the outcome finding: it answers ``True`` when the finding
    exists in THIS session with a ``cvss_score`` already assigned, ``False``
    when it exists without one, and ``None`` when no such finding exists;
    the REST layer wires it from the session's scanner (findings) engine.
    ``None`` (no findings store wired) skips that existence/CVSS half — the
    requirement that an outcome finding id IS linked always applies.
    """

    def __init__(
        self,
        engine: AsyncEngine,
        flow_exists: Callable[[int], Awaitable[bool]] | None = None,
        finding_cvss_is_set: Callable[[str], Awaitable[bool | None]] | None = None,
    ) -> None:
        self._engine = engine
        self._factory = async_sessionmaker(engine, expire_on_commit=False)
        self._flow_exists = flow_exists
        self._finding_cvss_is_set = finding_cvss_is_set

    # -- internal helpers -----------------------------------------------------

    async def _get_run_row(self, session: AsyncSession, run_id: str) -> HuntRunORM:
        """Fetch a run or raise :class:`HuntRunNotFound` (404)."""
        row = await session.get(HuntRunORM, run_id)
        if row is None:
            raise HuntRunNotFound(RUN_NOT_FOUND_DETAIL)
        return row

    async def _insert_system_event(
        self,
        session: AsyncSession,
        *,
        run_id: str,
        event_type: str,
        payload: dict[str, Any],
    ) -> HuntEventORM:
        """Insert one ``system``-role event, in the SAME transaction as its trigger (D5)."""
        row = HuntEventORM(
            run_id=run_id,
            ts=utc_now_iso(),
            role=SYSTEM_ROLE,
            event_type=event_type,
            target_host=None,
            payload=_dumps(payload),
            model_used=None,
            request_count=0,
        )
        session.add(row)
        await session.flush()
        return row

    async def _cancel_pending_approval(self, session: AsyncSession, run_id: str) -> None:
        """Cancel the run's pending approval, if any (D3: same transaction as close/abandon).

        No event is published for the cancellation itself — the enclosing
        ``run_closed``/``run_abandoned`` event is the signal (D2, D5).
        """
        await session.execute(
            update(HuntApprovalORM)
            .where(HuntApprovalORM.run_id == run_id, HuntApprovalORM.status == "pending")
            .values(status="cancelled")
        )

    async def _last_event_id(self, session: AsyncSession, run_id: str) -> int | None:
        """Highest ``hunt_events.id`` for one run, or ``None`` with none yet (D7)."""
        return await session.scalar(
            select(func.max(HuntEventORM.id)).where(HuntEventORM.run_id == run_id)
        )

    async def _last_event_ids(
        self, session: AsyncSession, run_ids: list[str]
    ) -> dict[str, int]:
        """Highest ``hunt_events.id`` per run, in ONE grouped query (D7 run list)."""
        if not run_ids:
            return {}
        result = await session.execute(
            select(HuntEventORM.run_id, func.max(HuntEventORM.id))
            .where(HuntEventORM.run_id.in_(run_ids))
            .group_by(HuntEventORM.run_id)
        )
        return {run_id: last_id for run_id, last_id in result.all()}

    # -- lazy abandonment sweep (D3.1) ----------------------------------------

    async def _activity_clock(self, session: AsyncSession, run: HuntRunORM) -> datetime:
        """``max(started_at, last event ts, last approval requested_at, last decided_at)``."""
        timestamps = [_parse_iso(run.started_at)]
        last_event_ts = await session.scalar(
            select(func.max(HuntEventORM.ts)).where(HuntEventORM.run_id == run.id)
        )
        if last_event_ts:
            timestamps.append(_parse_iso(last_event_ts))
        last_requested = await session.scalar(
            select(func.max(HuntApprovalORM.requested_at)).where(
                HuntApprovalORM.run_id == run.id
            )
        )
        if last_requested:
            timestamps.append(_parse_iso(last_requested))
        last_decided = await session.scalar(
            select(func.max(HuntApprovalORM.decided_at)).where(
                HuntApprovalORM.run_id == run.id
            )
        )
        if last_decided:
            timestamps.append(_parse_iso(last_decided))
        return max(timestamps)

    async def _abandon_one(self, run_id: str) -> dict[str, Any] | None:
        """Abandon one run in its OWN transaction (D12: a bad hook never blocks
        sweeping the rest of the session's runs).

        Returns:
            The published ``run_abandoned`` event, or ``None`` when the hook
            vetoed it, a concurrent contact already changed the row, or
            ``on_abandon`` raised (the whole abandonment is reverted and
            retried on the next contact, per D12).
        """
        allowed = await hooks.consult_can_abandon(run_id)
        if not allowed:
            return None
        now = utc_now_iso()
        async with self._factory() as session:
            result = await session.execute(
                update(HuntRunORM)
                .where(HuntRunORM.id == run_id, HuntRunORM.status == HuntStatus.RUNNING.value)
                .values(
                    status=HuntStatus.ABANDONED.value,
                    ended_at=now,
                    end_reason=END_REASON_INACTIVE,
                )
            )
            if _rowcount(result) == 0:
                await session.rollback()
                return None  # a concurrent contact already moved this run
            await self._cancel_pending_approval(session, run_id)
            event_row = await self._insert_system_event(
                session,
                run_id=run_id,
                event_type="run_abandoned",
                payload={"run_id": run_id, "status": HuntStatus.ABANDONED.value},
            )
            try:
                await hooks.run_on_abandon(session, run_id)
            except Exception:
                await session.rollback()
                logger.warning(
                    "on_abandon hook raised; abandonment of run %s reverted", run_id,
                    exc_info=True,
                )
                return None
            await session.commit()
        return _event_item(event_row)

    async def _sweep_stale_runs(self) -> tuple[dict[str, Any], ...]:
        """Abandon every ``running`` run of the session past ``HUNT_STALE_MINUTES``.

        Lazy (D3.1): called by every public method in the design review's
        exact trigger list — list/get a run, add an event, read the budget,
        and every candidate/approval operation. Deliberately NOT called by
        :meth:`create_run`, :meth:`close_run` or :meth:`list_events`.

        Uses its OWN, fully self-contained session for the read pass (closed
        before any abandonment is attempted) so that each :meth:`_abandon_one`
        call — and the caller's own subsequent session — always starts a
        FRESH transaction and sees every prior commit (SQLite/WAL snapshot
        isolation would otherwise let a long-lived session miss writes made
        by a nested one).

        Returns:
            The ``run_abandoned`` events this call produced, oldest first.
        """
        async with self._factory() as session:
            result = await session.execute(
                select(HuntRunORM).where(HuntRunORM.status == HuntStatus.RUNNING.value)
            )
            running = list(result.scalars().all())
            if not running:
                return ()
            now = datetime.now(UTC)
            threshold = timedelta(minutes=HUNT_STALE_MINUTES)
            stale_ids = [
                run.id
                for run in running
                if now - await self._activity_clock(session, run) > threshold
            ]
        events: list[dict[str, Any]] = []
        for run_id in stale_ids:
            event = await self._abandon_one(run_id)
            if event is not None:
                events.append(event)
        return tuple(events)

    # -- runs -------------------------------------------------------------

    async def create_run(
        self,
        *,
        model_policy: dict[str, Any] | None = None,
        host_request_budget: int | None = None,
        origin: HuntRunOrigin = HuntRunOrigin.EXTERNAL,
        run_mode: str | None = None,
        run_limits: dict[str, Any] | None = None,
        same_app: bool = False,
        ignore_history: bool = False,
    ) -> HuntChange:
        """Open a new run, ``status: running`` (D7 ``POST /runs``).

        ``origin`` is server-decided: only the pwnagent kick passes
        :attr:`HuntRunOrigin.PWNAGENT`; direct callers get the ``EXTERNAL``
        default. Does not trigger the lazy sweep: a run that does not exist
        yet cannot be stale.

        ``run_mode`` and ``run_limits`` are the run's own copy of the mode and
        the five limits, taken when it is launched (resolved by the caller
        with :func:`~pwnproxy.services.pwnagent.run_settings.resolve_run_settings`);
        both optional and stored as given (``None`` = not kept).

        ``same_app`` and ``ignore_history`` are the run's session-history
        settings (``pwnproxy.services.pwnagent.session_history``): read
        earlier runs of the session matching every host of the same app, and
        read no earlier run at all. Stored as given (``False`` by default).
        """
        policy = model_policy if model_policy is not None else {}
        sanitized_policy = sanitize_value(policy)
        row = HuntRunORM(
            id=str(uuid.uuid4()),
            origin=origin.value,
            status=HuntStatus.RUNNING.value,
            started_at=utc_now_iso(),
            ended_at=None,
            model_policy=_dumps(sanitized_policy),
            host_request_budget=host_request_budget,
            summary=None,
            run_mode=run_mode,
            run_limits=None if run_limits is None else _dumps(run_limits),
            same_app=bool(same_app),
            ignore_history=bool(ignore_history),
        )
        async with self._factory() as session:
            if origin is HuntRunOrigin.PWNAGENT:
                other = await self._active_pwnagent_run_id(session, exclude=None)
                if other is not None:
                    raise HuntActiveRunConflict(other)
            session.add(row)
            try:
                await session.flush()
            except IntegrityError:
                await session.rollback()
                async with self._factory() as fresh:
                    other = await self._active_pwnagent_run_id(fresh, exclude=None)
                raise HuntActiveRunConflict(other) from None
            await session.commit()
        # A brand-new run has zero events: no query needed for last_event_id.
        return HuntChange(item=_run_item(row, None))

    async def _active_pwnagent_run_id(
        self, session: AsyncSession, *, exclude: str | None
    ) -> str | None:
        """Id of another active pwnagent run in this session, or ``None``.

        "Active" is ``running``/``awaiting_approval`` -- ``paused`` does NOT
        count (pwnagent-autonomy D1: a paused run allows launching another).
        Read inside the caller's transaction; the partial unique index
        ``uq_hunt_runs_one_active_pwnagent`` is the race-free backstop.
        """
        query = select(HuntRunORM.id).where(
            HuntRunORM.origin == HuntRunOrigin.PWNAGENT.value,
            HuntRunORM.status.in_(
                (HuntStatus.RUNNING.value, HuntStatus.AWAITING_APPROVAL.value)
            ),
        )
        if exclude is not None:
            query = query.where(HuntRunORM.id != exclude)
        return await session.scalar(query.limit(1))

    async def pause_run(
        self,
        run_id: str,
        *,
        pause_by: str,
        pause_reason: str,
    ) -> HuntChange:
        """Move a pwnagent run to ``paused`` and record who/why (autonomy D1).

        Idempotent: an already ``paused`` run answers its item unchanged
        (contract section 4: repeating pause answers the same). A terminal
        run raises :class:`HuntRunTerminal` (409). Does not trigger the lazy
        sweep: a paused run never expires and has nothing to sweep.

        Raises:
            HuntRunNotFound: Unknown run id (404).
            HuntRunTerminal: The run is already terminal (409).
        """
        async with self._factory() as session:
            run = await self._get_run_row(session, run_id)
            current = HuntStatus(run.status)
            if current is HuntStatus.PAUSED:
                last_event_id = await self._last_event_id(session, run_id)
                return HuntChange(item=_run_item(run, last_event_id))
            try:
                new_status = transition(current, HuntStatus.PAUSED)
            except InvalidHuntTransition:
                raise HuntRunTerminal(RUN_TERMINAL_DETAIL) from None
            run.status = new_status.value
            run.pause_by = pause_by
            run.pause_reason = pause_reason
            run.pause_since = utc_now_iso()
            event_row: HuntEventORM | None = None
            if pause_by != "person":
                # Contract section 9: a pause requested by a person does not
                # announce itself; a pause caused by anything else (a limit or
                # the supervisor, part B) emits ``run_paused``.
                event_row = await self._insert_system_event(
                    session,
                    run_id=run_id,
                    event_type="run_paused",
                    payload={
                        "run_id": run_id,
                        "status": new_status.value,
                        "pause_by": pause_by,
                        "pause_reason": pause_reason,
                    },
                )
            try:
                await session.flush()
            except IntegrityError:
                # The partial unique index only constrains active runs and
                # ``paused`` leaves the active set, so this cannot happen;
                # kept as a defensive guard, not a user-visible outcome.
                await session.rollback()
                raise
            await session.commit()
            last_event_id = event_row.id if event_row is not None else await self._last_event_id(session, run_id)
        events: tuple[dict[str, Any], ...] = (
            (_event_item(event_row),) if event_row is not None else ()
        )
        return HuntChange(item=_run_item(run, last_event_id), events=events)

    async def resume_run(self, run_id: str) -> HuntChange:
        """Return a ``paused`` run to ``awaiting_approval`` or ``running``.

        Resumes to ``awaiting_approval`` when a pending approval remains,
        else ``running`` (spec: "continuar una corrida pausada que aún la
        tiene pendiente"). Idempotent when the run is already active. Another
        active pwnagent run in the session raises :class:`HuntActiveRunConflict`
        (409, same transaction as the write).

        Raises:
            HuntRunNotFound: Unknown run id (404).
            HuntRunTerminal: The run is terminal (409).
            HuntActiveRunConflict: Another active pwnagent run exists (409).
        """
        async with self._factory() as session:
            run = await self._get_run_row(session, run_id)
            current = HuntStatus(run.status)
            if current in (HuntStatus.RUNNING, HuntStatus.AWAITING_APPROVAL):
                last_event_id = await self._last_event_id(session, run_id)
                return HuntChange(item=_run_item(run, last_event_id))
            try:
                pending_approval = await session.scalar(
                    select(HuntApprovalORM.id).where(
                        HuntApprovalORM.run_id == run_id,
                        HuntApprovalORM.status == "pending",
                    )
                )
                target = (
                    HuntStatus.AWAITING_APPROVAL
                    if pending_approval is not None
                    else HuntStatus.RUNNING
                )
                new_status = transition(current, target)
            except InvalidHuntTransition:
                raise HuntRunTerminal(RUN_TERMINAL_DETAIL) from None
            if run.origin == HuntRunOrigin.PWNAGENT.value:
                other = await self._active_pwnagent_run_id(session, exclude=run_id)
                if other is not None:
                    raise HuntActiveRunConflict(other)
            leaving_pause_by = run.pause_by
            run.status = new_status.value
            run.pause_by = None
            run.pause_reason = None
            run.pause_since = None
            event_row: HuntEventORM | None = None
            if current is HuntStatus.PAUSED and leaving_pause_by != "person":
                # Contract section 9: resuming a pause that a person requested
                # emits nothing; resuming one caused by a limit/supervisor
                # emits ``run_resumed``.
                event_row = await self._insert_system_event(
                    session,
                    run_id=run_id,
                    event_type="run_resumed",
                    payload={
                        "run_id": run_id,
                        "status": new_status.value,
                        "pause_by": leaving_pause_by,
                    },
                )
            try:
                await session.flush()
            except IntegrityError:
                await session.rollback()
                async with self._factory() as fresh:
                    other = await self._active_pwnagent_run_id(fresh, exclude=run_id)
                raise HuntActiveRunConflict(other) from None
            await session.commit()
            last_event_id = event_row.id if event_row is not None else await self._last_event_id(session, run_id)
        events: tuple[dict[str, Any], ...] = (
            (_event_item(event_row),) if event_row is not None else ()
        )
        return HuntChange(item=_run_item(run, last_event_id), events=events)

    async def get_run(self, run_id: str) -> HuntChange:
        """One run by id (D7 ``GET /runs/{run_id}``); 404 if unknown."""
        sweep_events = await self._sweep_stale_runs()
        async with self._factory() as session:
            row = await self._get_run_row(session, run_id)
            last_event_id = await self._last_event_id(session, run_id)
            return HuntChange(item=_run_item(row, last_event_id), events=sweep_events)

    async def list_runs(
        self, *, status: str | None = None, limit: int = 50, offset: int = 0
    ) -> HuntChange:
        """Runs of the session, newest first (D7 ``GET /runs``)."""
        sweep_events = await self._sweep_stale_runs()
        async with self._factory() as session:
            query = select(HuntRunORM).order_by(HuntRunORM.started_at.desc())
            if status is not None:
                query = query.where(HuntRunORM.status == status)
            result = await session.execute(query)
            rows = list(result.scalars().all())
            total = len(rows)
            page = rows[offset : offset + limit]
            # Grouped in ONE query, only for the returned page (D7 run list).
            last_ids = await self._last_event_ids(session, [row.id for row in page])
        envelope = {
            "runs": [_run_item(row, last_ids.get(row.id)) for row in page],
            "total": total,
        }
        return HuntChange(item=envelope, events=sweep_events)

    async def close_run(
        self,
        run_id: str,
        *,
        status: str,
        summary: str | None = None,
        end_reason: str | None = None,
    ) -> HuntChange:
        """Terminate a run: ``completed`` / ``failed`` / ``stopped_on_proof`` (D3, D7).

        Cancels the run's pending approval (if any) in the SAME transaction
        and writes ``summary`` — the only place it is ever written. Does NOT
        trigger the lazy sweep: a client actively closing its own run is, by
        definition, not the run the sweep would have abandoned.

        ``end_reason`` is an optional code written in this same transaction,
        next to ``status``/``ended_at``. This service does not know who is
        closing the run, so it does not claim one by default: the caller
        passes :data:`END_REASON_CLOSED_BY_PERSON` only when a person closed
        it, and ``None`` for any other caller (an agent closing its own run
        leaves ``None``).

        Raises:
            HuntRunNotFound: Unknown run id (404).
            HuntRunTerminal: The run is already terminal (409).
        """
        sanitized_summary = sanitize_text(summary) if summary else None
        async with self._factory() as session:
            run = await self._get_run_row(session, run_id)
            try:
                new_status = transition(HuntStatus(run.status), HuntStatus(status))
            except InvalidHuntTransition:
                raise HuntRunTerminal(RUN_TERMINAL_DETAIL) from None
            run.status = new_status.value
            run.ended_at = utc_now_iso()
            run.end_reason = end_reason
            run.summary = sanitized_summary
            await self._cancel_pending_approval(session, run_id)
            event_row = await self._insert_system_event(
                session,
                run_id=run_id,
                event_type="run_closed",
                payload={"run_id": run_id, "status": new_status.value},
            )
            try:
                await hooks.run_on_close(session, run_id, new_status.value)
            except Exception:
                await session.rollback()
                raise
            await session.commit()
        # event_row (``run_closed``) is the last thing inserted for this run
        # inside this very transaction: it is necessarily its last_event_id.
        return HuntChange(
            item=_run_item(run, event_row.id), events=(_event_item(event_row),)
        )

    # -- events -------------------------------------------------------------

    async def add_client_event(
        self,
        run_id: str,
        *,
        role: str,
        event_type: str,
        target_host: str | None = None,
        payload: dict[str, Any] | None = None,
        model_used: str | None = None,
        request_count: int = 0,
    ) -> HuntChange:
        """Append one CLIENT event; PURE log — never transitions the run (D3, D7).

        Trusts the caller (the REST content-validation dependency) already
        checked ``role``/``event_type`` vocabulary, the
        ``request_count > 0 => target_host`` rule and every D8 size cap.

        Raises:
            HuntRunNotFound: Unknown run id (404).
            HuntRunTerminal: The run is already terminal (409).
        """
        normalized_host = (
            sanitize_text(normalize_host(target_host)) if target_host else None
        )
        sanitized_payload = sanitize_value(payload) if payload is not None else None
        sanitized_model_used = sanitize_text(model_used) if model_used else None
        sweep_events = await self._sweep_stale_runs()
        async with self._factory() as session:
            run = await self._get_run_row(session, run_id)
            if run.status in TERMINAL_STATES:
                raise HuntRunTerminal(RUN_TERMINAL_DETAIL)
            row = HuntEventORM(
                run_id=run_id,
                ts=utc_now_iso(),
                role=role,
                event_type=event_type,
                target_host=normalized_host,
                payload=_dumps(sanitized_payload) if sanitized_payload is not None else None,
                model_used=sanitized_model_used,
                request_count=request_count,
            )
            session.add(row)
            await session.commit()
        event = _event_item(row)
        return HuntChange(item=event, events=(event, *sweep_events))

    async def list_events(
        self, *, after_id: int = 0, run_id: str | None = None, limit: int = 100
    ) -> HuntChange:
        """Session-wide event cursor (D5, D7 ``GET /events``); ``run_id`` optional.

        Does NOT trigger the lazy sweep (the design review's exact trigger
        list excludes event listing — the high-frequency, every-30-s poll).

        Raises:
            HuntRunNotFound: ``run_id`` does not belong to this session (404).
        """
        async with self._factory() as session:
            if run_id is not None:
                await self._get_run_row(session, run_id)
            query = select(HuntEventORM).where(HuntEventORM.id > after_id)
            if run_id is not None:
                query = query.where(HuntEventORM.run_id == run_id)
            query = query.order_by(HuntEventORM.id.asc()).limit(limit)
            result = await session.execute(query)
            rows = list(result.scalars().all())
        events = [_event_item(row) for row in rows]
        next_after_id = events[-1]["id"] if events else after_id
        return HuntChange(item={"events": events, "next_after_id": next_after_id})

    # -- budget ---------------------------------------------------------------

    async def hunt_budget(self, run_id: str) -> HuntChange:
        """Declared-not-measured per-host spend (D6, D7 ``GET /runs/{run_id}/budget``)."""
        sweep_events = await self._sweep_stale_runs()
        async with self._factory() as session:
            run = await self._get_run_row(session, run_id)
            result = await session.execute(
                select(HuntEventORM.target_host, func.sum(HuntEventORM.request_count))
                .where(HuntEventORM.run_id == run_id, HuntEventORM.target_host.is_not(None))
                .group_by(HuntEventORM.target_host)
            )
            rows = result.all()
        budget = run.host_request_budget
        hosts = []
        total_spent = 0
        for host, spent in rows:
            spent = int(spent or 0)
            total_spent += spent
            hosts.append(
                {
                    "host": host,
                    "spent": spent,
                    "over_budget": budget is not None and spent > budget,
                }
            )
        envelope = {
            "run_id": run_id,
            "budget": budget,
            "hosts": hosts,
            "total_spent": total_spent,
        }
        return HuntChange(item=envelope, events=sweep_events)

    # -- chain candidates -------------------------------------------------

    async def create_candidate(
        self,
        run_id: str,
        *,
        shared_key: str,
        write_endpoint: Mapping[str, Any],
        read_endpoint: Mapping[str, Any],
        hypothesis: str,
        evidence_flow_ids: list[int] | None = None,
    ) -> HuntChange:
        """Propose a chain-building candidate, ``status: proposed`` (D7).

        Raises:
            HuntRunNotFound: Unknown run id (404).
            HuntRunTerminal: The run is already terminal (409).
        """
        cleaned_write = _clean_and_sanitize_endpoint(write_endpoint)
        cleaned_read = _clean_and_sanitize_endpoint(read_endpoint)
        sanitized_key = sanitize_text(shared_key)
        sanitized_hypothesis = sanitize_text(hypothesis)
        ids = [int(flow_id) for flow_id in (evidence_flow_ids or [])]
        sweep_events = await self._sweep_stale_runs()
        async with self._factory() as session:
            run = await self._get_run_row(session, run_id)
            if run.status in TERMINAL_STATES:
                raise HuntRunTerminal(RUN_TERMINAL_DETAIL)
            now = utc_now_iso()
            row = HuntChainCandidateORM(
                run_id=run_id,
                created_at=now,
                updated_at=now,
                status="proposed",
                shared_key=sanitized_key,
                write_endpoint=_dumps(cleaned_write),
                read_endpoint=_dumps(cleaned_read),
                hypothesis=sanitized_hypothesis,
                evidence_flow_ids=_dumps(ids),
                outcome_finding_id=None,
            )
            session.add(row)
            await session.flush()
            event_row = await self._insert_system_event(
                session,
                run_id=run_id,
                event_type="chain_proposed",
                payload={"candidate_id": row.id, "status": "proposed"},
            )
            await session.commit()
        candidate = _candidate_item(row)
        event = _event_item(event_row)
        return HuntChange(item=candidate, events=(event, *sweep_events))

    async def list_candidates(self, run_id: str, *, status: str | None = None) -> HuntChange:
        """Chain candidates of one run (D7 ``GET /runs/{run_id}/candidates``)."""
        sweep_events = await self._sweep_stale_runs()
        async with self._factory() as session:
            await self._get_run_row(session, run_id)
            query = select(HuntChainCandidateORM).where(
                HuntChainCandidateORM.run_id == run_id
            )
            if status is not None:
                query = query.where(HuntChainCandidateORM.status == status)
            query = query.order_by(HuntChainCandidateORM.id.asc())
            result = await session.execute(query)
            rows = list(result.scalars().all())
        envelope = {"candidates": [_candidate_item(row) for row in rows]}
        return HuntChange(item=envelope, events=sweep_events)

    async def _check_confirmation_gates(
        self, row: HuntChainCandidateORM, outcome_finding_id: str | None = None
    ) -> None:
        """D18 gates for ``testing -> confirmed``, plus the D20 finding gate.

        Evidence first: ``evidence_flow_ids`` must be non-empty and every id
        must exist in this session (via the injected ``flow_exists``; skipped
        only when no traffic store was wired). Then triage: ``triage_verdict``
        must be confirmable (``will_pay`` / ``gray_area``). Then the outcome
        finding (D20, replacing Q3's exemption): the EFFECTIVE finding id —
        the ``outcome_finding_id`` incoming with this very call when it is
        not ``None``, otherwise the one already stored on the row, because
        this check runs BEFORE the row is updated — must be set, and (via
        the injected ``finding_cvss_is_set``; skipped only when no findings
        store was wired) must reference a finding of THIS session whose
        ``cvss_score`` is already assigned. A finding id that does not
        resolve is rejected exactly like a nonexistent evidence flow.
        Raises :class:`CandidateConfirmationBlocked` naming the missing
        piece.
        """
        stored = _loads(row.evidence_flow_ids, [])
        flow_ids = [int(flow_id) for flow_id in stored] if isinstance(stored, list) else []
        if not flow_ids:
            raise CandidateConfirmationBlocked(EVIDENCE_EMPTY_DETAIL)
        if self._flow_exists is not None:
            for flow_id in flow_ids:
                if not await self._flow_exists(flow_id):
                    raise CandidateConfirmationBlocked(
                        f"Cannot confirm candidate: evidence flow {flow_id} "
                        "does not exist in this session"
                    )
        if row.triage_verdict is None:
            raise CandidateConfirmationBlocked(TRIAGE_MISSING_DETAIL)
        if row.triage_verdict not in CONFIRMABLE_TRIAGE_VERDICTS:
            raise CandidateConfirmationBlocked(TRIAGE_LIKELY_NA_DETAIL)
        effective_finding_id = (
            outcome_finding_id if outcome_finding_id is not None else row.outcome_finding_id
        )
        if effective_finding_id is None or not str(effective_finding_id).strip():
            raise CandidateConfirmationBlocked(OUTCOME_FINDING_REQUIRED_DETAIL)
        if self._finding_cvss_is_set is not None:
            cvss_is_set = await self._finding_cvss_is_set(str(effective_finding_id))
            if cvss_is_set is None:
                raise CandidateConfirmationBlocked(
                    f"Cannot confirm candidate: outcome finding {effective_finding_id} "
                    "does not exist in this session"
                )
            if not cvss_is_set:
                raise CandidateConfirmationBlocked(OUTCOME_FINDING_MISSING_CVSS_DETAIL)

    async def triage_candidate(
        self,
        run_id: str,
        candidate_id: int,
        *,
        verdict: str,
        note: str | None = None,
    ) -> HuntChange:
        """Record the triage annotation of a candidate (D18). NOT a transition:
        ``status`` is left untouched — this only sets ``triage_verdict`` /
        ``triage_note`` so a later confirmation can clear the triage gate.

        Raises:
            HuntRunNotFound: Unknown run id (404).
            HuntCandidateNotFound: Unknown candidate id, or it belongs to a
                different run (404).
            HuntRunTerminal: The run is already terminal (409).
            ValueError: ``verdict`` is outside :data:`TRIAGE_VERDICTS`
                (unreachable through the REST layer, which validates the
                vocabulary as ``422`` first).
        """
        if verdict not in TRIAGE_VERDICTS:
            raise ValueError(f"Unknown triage verdict {verdict!r}")
        sweep_events = await self._sweep_stale_runs()
        async with self._factory() as session:
            run = await self._get_run_row(session, run_id)
            row = await session.get(HuntChainCandidateORM, candidate_id)
            if row is None or row.run_id != run_id:
                raise HuntCandidateNotFound(CANDIDATE_NOT_FOUND_DETAIL)
            if run.status in TERMINAL_STATES:
                raise HuntRunTerminal(RUN_TERMINAL_DETAIL)
            row.triage_verdict = verdict
            cleaned_note = sanitize_text(note) if note else None
            row.triage_note = cleaned_note or None
            row.updated_at = utc_now_iso()
            await session.flush()
            event_row = await self._insert_system_event(
                session,
                run_id=run_id,
                event_type="chain_updated",
                payload={
                    "candidate_id": candidate_id,
                    "status": row.status,
                    "triage_verdict": verdict,
                },
            )
            await session.commit()
        candidate = _candidate_item(row)
        event = _event_item(event_row)
        return HuntChange(item=candidate, events=(event, *sweep_events))

    async def update_candidate(
        self,
        run_id: str,
        candidate_id: int,
        *,
        status: str,
        outcome_finding_id: str | None = None,
    ) -> HuntChange:
        """Transition a chain candidate (D7 ``PATCH .../candidates/{candidate_id}``).

        ``outcome_finding_id`` stays optional on every NON-confirmed
        transition, but since D20 it is REQUIRED to confirm: the effective
        id (the incoming one when given, otherwise the stored one) must
        reference a finding of this session with its CVSS already assigned.
        Linking the finding in the same call that confirms is legal — the
        gates see the incoming id, not only the stored row.

        Raises:
            HuntRunNotFound: Unknown run id (404).
            HuntCandidateNotFound: Unknown candidate id, or it belongs to a
                different run (404).
            HuntRunTerminal: The run is already terminal (409).
            InvalidCandidateTransition: ``status`` is not a legal next state
                for the candidate's current status (409) — raised by
                :func:`pwnproxy.services.hunt.contracts.transition_candidate`
                itself for an unknown ``status`` too, since no candidate
                status has an unknown value among its legal next states.
            CandidateConfirmationBlocked: ``status == "confirmed"`` but the
                D18/D20 gates failed — no recorded evidence flow, an
                evidence flow that does not exist in this session, a missing
                / ``likely_na`` triage verdict, no linked outcome finding,
                an outcome finding that does not exist in this session, or
                one whose CVSS has not been assigned yet (409).
        """
        sweep_events = await self._sweep_stale_runs()
        async with self._factory() as session:
            run = await self._get_run_row(session, run_id)
            row = await session.get(HuntChainCandidateORM, candidate_id)
            if row is None or row.run_id != run_id:
                raise HuntCandidateNotFound(CANDIDATE_NOT_FOUND_DETAIL)
            if run.status in TERMINAL_STATES:
                raise HuntRunTerminal(RUN_TERMINAL_DETAIL)
            transition_candidate(row.status, status)
            if status == "confirmed":
                await self._check_confirmation_gates(row, outcome_finding_id)
            row.status = status
            row.updated_at = utc_now_iso()
            if outcome_finding_id is not None:
                row.outcome_finding_id = str(outcome_finding_id)
            await session.flush()
            event_row = await self._insert_system_event(
                session,
                run_id=run_id,
                event_type="chain_updated",
                payload={"candidate_id": candidate_id, "status": status},
            )
            await session.commit()
        candidate = _candidate_item(row)
        event = _event_item(event_row)
        return HuntChange(item=candidate, events=(event, *sweep_events))

    # -- approvals ----------------------------------------------------------

    async def create_approval(
        self,
        run_id: str,
        *,
        action: Mapping[str, Any],
        decider: str = APPROVAL_DECIDER_PERSON,
        decider_reason: str | None = None,
    ) -> HuntChange:
        """Request a human decision before a sensitive action (D4, D7).

        A friendly pre-check (a plain ``SELECT``) answers the common "already
        pending" case without a failed insert; the partial unique index on
        ``hunt_approvals`` is the AUTHORITATIVE, race-free guard for the rare
        concurrent case (mirrors
        :meth:`pwnproxy.services.cartographer.discard_store.DiscardStore.create`).

        Args:
            run_id: The run this request belongs to.
            action: Endpoint reference plus why (cleaned and redacted here).
            decider: Who must decide it: ``person`` (default) or
                ``orchestrator`` — only a decider that can actually decide
                (:data:`ACTING_APPROVAL_DECIDERS`); ``self_cleanup`` would
                leave the request decidable by nobody.
            decider_reason: Why, sanitized; ``None`` when not handed over.

        Raises:
            ValueError: ``decider`` is not one of :data:`ACTING_APPROVAL_DECIDERS`.
            HuntRunNotFound: Unknown run id (404).
            HuntRunTerminal: The run is already terminal (409).
            HuntApprovalConflict: A ``pending`` approval already exists (409).
        """
        if decider not in ACTING_APPROVAL_DECIDERS:
            raise ValueError(f"unknown approval decider: {decider!r}")
        sanitized_decider_reason = (
            sanitize_text(decider_reason) if decider_reason else None
        )
        cleaned_action = _clean_action(action)
        sweep_events = await self._sweep_stale_runs()
        async with self._factory() as session:
            run = await self._get_run_row(session, run_id)
            if run.status in TERMINAL_STATES:
                raise HuntRunTerminal(RUN_TERMINAL_DETAIL)
            existing = await session.scalar(
                select(HuntApprovalORM.id).where(
                    HuntApprovalORM.run_id == run_id, HuntApprovalORM.status == "pending"
                )
            )
            if existing is not None:
                raise HuntApprovalConflict(APPROVAL_ALREADY_PENDING_DETAIL)
            now = utc_now_iso()
            row = HuntApprovalORM(
                run_id=run_id,
                action=_dumps(cleaned_action),
                status="pending",
                requested_at=now,
                decided_at=None,
                decider=decider,
                decider_reason=sanitized_decider_reason,
                decided_by=None,
                decision_reason=None,
            )
            session.add(row)
            try:
                await session.flush()
            except IntegrityError:
                await session.rollback()
                raise HuntApprovalConflict(APPROVAL_ALREADY_PENDING_DETAIL) from None
            if HuntStatus(run.status) is not HuntStatus.PAUSED:
                # A paused run stays paused: an approval created while paused
                # does not take it out of the pause (pwnagent-autonomy,
                # hunt-session-tracking spec: "A awaiting_approval SHALL
                # entrarse al crear una petición de aprobación"; paused is
                # left only by resume).
                run.status = transition(
                    HuntStatus(run.status), HuntStatus.AWAITING_APPROVAL
                ).value
            event_row = await self._insert_system_event(
                session,
                run_id=run_id,
                event_type="awaiting_approval",
                payload={"approval_id": row.id, "run_id": run_id},
            )
            await session.commit()
        approval = _approval_item(row)
        event = _event_item(event_row)
        return HuntChange(item=approval, events=(event, *sweep_events))

    async def list_approvals(self, run_id: str) -> HuntChange:
        """Approval requests of one run (D7 ``GET /runs/{run_id}/approvals``)."""
        sweep_events = await self._sweep_stale_runs()
        async with self._factory() as session:
            await self._get_run_row(session, run_id)
            result = await session.execute(
                select(HuntApprovalORM)
                .where(HuntApprovalORM.run_id == run_id)
                .order_by(HuntApprovalORM.id.asc())
            )
            rows = list(result.scalars().all())
        envelope = {"approvals": [_approval_item(row) for row in rows]}
        return HuntChange(item=envelope, events=sweep_events)

    async def decide_approval(
        self,
        approval_id: int,
        *,
        decision: str,
        decided_by: str,
        decision_reason: str | None = None,
    ) -> HuntChange:
        """Approve or reject a pending request; the run returns to ``running`` (D4, D7).

        "Quien pide no decide": the REST route restricts this to
        ``Depends(require_scope("full"))`` — ``decided_by`` is the caller's
        token scope, never a user id (pwnproxy is local, single-operator).

        Only the decider the request names may decide it: a person
        (``decided_by="person"``) cannot decide a request handed to the
        orchestrator, and the orchestrator cannot decide one waiting for a
        person. The check is re-stated in the conditional ``UPDATE``'s WHERE
        (``decider == expected``) so a hand-over landing between the read and
        the write cannot slip through. A request that is no longer ``pending``
        answers ``Approval is not pending`` before the decider check.

        Race-free like :meth:`pwnproxy.services.cartographer.discard_store.DiscardStore.decide`:
        a conditional ``UPDATE ... WHERE id = ? AND status = 'pending'`` and a
        rowcount check — two concurrent decisions leave exactly one and the
        loser gets :class:`HuntApprovalConflict`.

        Raises:
            ValueError: ``decided_by`` (normalised) is not a decider that may
                decide (e.g. ``self_cleanup``).
            HuntApprovalNotFound: Unknown id in this session (404).
            HuntApprovalConflict: Not pending, or not this caller's to decide (409).
        """
        if decided_by == APPROVAL_DECIDER_SELF_CLEANUP:
            # Reserved for an automatic path that does not exist yet; it is
            # refused before normalisation (which would read it as a person).
            raise ValueError(f"not a deciding actor: {decided_by!r}")
        actor = _normalize_decided_by(decided_by)
        if actor not in ACTING_APPROVAL_DECIDERS:
            raise ValueError(f"not a deciding actor: {decided_by!r}")
        sanitized_reason = sanitize_text(decision_reason) if decision_reason else None
        sweep_events = await self._sweep_stale_runs()
        async with self._factory() as session:
            row = await session.get(HuntApprovalORM, approval_id)
            if row is None:
                raise HuntApprovalNotFound(APPROVAL_NOT_FOUND_DETAIL)
            # "Not pending" answers first: a request already decided (by
            # whoever) is not someone else's to wait for.
            if row.status != "pending":
                raise HuntApprovalConflict(APPROVAL_NOT_PENDING_DETAIL)
            # The stored value may be legacy (an old ``decided_by``); the
            # normalised form is what the compare-and-set below keys on.
            decider = _normalize_decider(row.decider)
            if decider is None or actor != decider:
                raise HuntApprovalConflict(_decider_conflict_detail(decider, actor))
            run_id = row.run_id
            result = await session.execute(
                update(HuntApprovalORM)
                .where(
                    HuntApprovalORM.id == approval_id,
                    HuntApprovalORM.status == "pending",
                    HuntApprovalORM.decider == decider,
                )
                .values(
                    status=decision,
                    decided_at=utc_now_iso(),
                    decided_by=actor,
                    decision_reason=sanitized_reason,
                )
            )
            if _rowcount(result) == 0:
                await session.rollback()
                raise HuntApprovalConflict(APPROVAL_NOT_PENDING_DETAIL)
            run = await self._get_run_row(session, run_id)
            if HuntStatus(run.status) is not HuntStatus.PAUSED:
                # Deciding an approval returns the run to running, unless the
                # run is paused (hunt-session-tracking spec: "decidirla SHALL
                # volver a running, salvo que la corrida esté pausada").
                run.status = transition(HuntStatus(run.status), HuntStatus.RUNNING).value
            event_row = await self._insert_system_event(
                session,
                run_id=run_id,
                event_type="approval_decided",
                payload={"approval_id": approval_id, "status": decision},
            )
            await session.commit()
        # The bulk UPDATE above does not refresh the ORM instance already
        # loaded in ``row``: re-read it fresh, like
        # ``DiscardStore.decide``/``DiscardStore._change`` do after a commit.
        async with self._factory() as session:
            fresh = await session.get(HuntApprovalORM, approval_id)
            assert fresh is not None  # the row we just updated cannot vanish
            approval = _approval_item(fresh)
        event = _event_item(event_row)
        return HuntChange(item=approval, events=(event, *sweep_events))

    async def hand_over_approval(self, approval_id: int, *, reason: str | None) -> HuntChange:
        """Hand a request the orchestrator was deciding back to a person.

        Race-free like :meth:`decide_approval`: a conditional ``UPDATE`` of a
        ``pending`` row whose ``decider`` is ``orchestrator``, with the
        sanitised reason, and a rowcount check. The run status is untouched —
        only who decides changes. A system event ``approval_handed_over``
        records it (D5: same transaction as the write).

        Raises:
            HuntApprovalNotFound: Unknown id in this session (404).
            HuntApprovalConflict: Not pending, or not the orchestrator's to
                hand over (already a person's) (409).
        """
        sanitized_reason = sanitize_text(reason) if reason else None
        sweep_events = await self._sweep_stale_runs()
        async with self._factory() as session:
            row = await session.get(HuntApprovalORM, approval_id)
            if row is None:
                raise HuntApprovalNotFound(APPROVAL_NOT_FOUND_DETAIL)
            run_id = row.run_id
            result = await session.execute(
                update(HuntApprovalORM)
                .where(
                    HuntApprovalORM.id == approval_id,
                    HuntApprovalORM.status == "pending",
                    HuntApprovalORM.decider == APPROVAL_DECIDER_ORCHESTRATOR,
                )
                .values(
                    decider=APPROVAL_DECIDER_PERSON,
                    decider_reason=sanitized_reason,
                )
            )
            if _rowcount(result) == 0:
                await session.rollback()
                raise HuntApprovalConflict(APPROVAL_HANDOVER_NOT_ALLOWED_DETAIL)
            event_row = await self._insert_system_event(
                session,
                run_id=run_id,
                event_type="approval_handed_over",
                payload={
                    "approval_id": approval_id,
                    "decider": APPROVAL_DECIDER_PERSON,
                    "decider_reason": sanitized_reason,
                },
            )
            await session.commit()
        # The bulk UPDATE does not refresh the ORM instance loaded in ``row``.
        async with self._factory() as session:
            fresh = await session.get(HuntApprovalORM, approval_id)
            assert fresh is not None  # the row we just updated cannot vanish
            approval = _approval_item(fresh)
        event = _event_item(event_row)
        return HuntChange(item=approval, events=(event, *sweep_events))
