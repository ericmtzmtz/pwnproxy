"""REST surface of hunt run tracking (D1-D12): external agent clients' runs.

Fourteen routes under ``/api/v1/hunt``, the full D7 contract, over the active
session's ``hunt.db`` (:class:`~pwnproxy.services.hunt.service.HuntService`
is the single mutation point; this module never touches the database
directly):

- ``POST /runs`` / ``GET /runs`` / ``GET /runs/{run_id}``: open, list and read
  a run.
- ``POST /runs/{run_id}/events``: append one CLIENT event — a pure log entry,
  never a state transition (D2/D3).
- ``GET /events?after_id=&run_id=&limit=``: the SESSION-WIDE event cursor
  (D5) — the only events listing route; there is no per-run version.
- ``POST``/``GET``/``PATCH`` under ``.../candidates``: propose, list and
  transition chain-building candidates; ``PATCH .../candidates/{id}/triage``
  records the D18 triage annotation (no status change).
- ``POST``/``GET`` under ``.../approvals`` and
  ``POST /approvals/{approval_id}/decision``: request and decide a sensitive
  action (D4 — "quien pide no decide": deciding needs the ``full`` token
  scope via :func:`~pwnproxy.transport.rest.auth.require_scope`).
- ``GET /runs/{run_id}/budget``: declared-not-measured per-host spend (D6).
- ``POST /runs/{run_id}/close``: terminate a run (``completed`` / ``failed`` /
  ``stopped_on_proof``); ``summary`` is written here and only here.

Error order, same as the sibling cartographer-discards routes
(``cartographer_discards.py:129-139``): body ``422`` -> session/engine
``409``/``503`` -> scope ``403`` -> not-found ``404`` -> conflict ``409``. The
D8 byte-size caps are enforced by a dependency that re-parses the raw body
(:func:`_validate_field_sizes`), so they run BEFORE a sibling
``Depends(require_scope(...))`` even on the one route that has one — a check
made from inside the handler body cannot do that, since FastAPI resolves
every ``Depends`` before the handler runs (D7, task 2.1).

Every mutating route publishes each ``hunt_events`` row its call produced —
including any ``run_abandoned`` row the lazy abandonment sweep (D3.1)
produced as a side effect of an otherwise unrelated read — on the
``hunt.event`` bus topic, tagged with ``session_id`` (D5, task 2.3); a
failing bus is logged and the already committed request still answers
normally.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from email.message import Message
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncEngine, async_sessionmaker

from pwnproxy.services.hunt.contracts import InvalidCandidateTransition
from pwnproxy.services.hunt.sanitize import FieldTooLarge, check_field_size
from pwnproxy.services.hunt.service import (
    END_REASON_CLOSED_BY_PERSON,
    CandidateConfirmationBlocked,
    HuntApprovalConflict,
    HuntApprovalNotFound,
    HuntCandidateNotFound,
    HuntRunNotFound,
    HuntRunTerminal,
    HuntService,
    can_decide_approval,
)
from pwnproxy.services.pwnagent.events_bus import publish_hunt_events
from pwnproxy.shared.api_token import SCOPE_AGENT
from pwnproxy.shared.db import FlowRecord
from pwnproxy.shared.findings.storage import FindingStorage
from pwnproxy.transport.rest.auth import require_scope
from pwnproxy.transport.rest.cartographer import _resolve_session

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1/hunt", tags=["hunt"])

_NO_ENGINE_DETAIL = "Hunt storage engine not available"


# ── Request bodies (D7) ──────────────────────────────────────────────────────


class EndpointRefModel(BaseModel):
    """One ``{method, host, route_template}`` reference (D7 candidate sub-shape)."""

    model_config = ConfigDict(extra="forbid")

    method: str = Field(min_length=1)
    host: str = Field(min_length=1)
    route_template: str = Field(min_length=1)


class ApprovalActionModel(BaseModel):
    """``action`` of an approval request: an endpoint reference plus why (D7)."""

    model_config = ConfigDict(extra="forbid")

    method: str = Field(min_length=1)
    host: str = Field(min_length=1)
    route_template: str = Field(min_length=1)
    reason: str = Field(min_length=1)


class RunCreateRequest(BaseModel):
    """Body of ``POST /runs`` (D7)."""

    model_config = ConfigDict(extra="forbid")

    model_policy: dict[str, Any] | None = None
    host_request_budget: int | None = Field(default=None, ge=0, le=1_000_000_000)


class EventCreateRequest(BaseModel):
    """Body of ``POST /runs/{run_id}/events`` (D2, D6, D7).

    ``role``/``event_type`` are the CLIENT vocabularies of
    :mod:`pwnproxy.services.hunt.contracts` — a reserved server event type or
    the ``system`` role is already outside both ``Literal``\\ s, so FastAPI's
    own shape validation answers ``422`` for them (D5, task 2.5) with no
    extra code needed here.
    """

    model_config = ConfigDict(extra="forbid")

    role: Literal[
        "orchestrator",
        "discovery",
        "checker",
        "scorer",
        "chain_builder",
        "impact",
        "reporter",
    ]
    event_type: Literal[
        "started",
        "progress",
        "budget_spent",
        "finding_candidate",
        "discarded",
        "stopped_on_proof",
        "error",
    ]
    target_host: str | None = None
    payload: dict[str, Any] | None = None
    model_used: str | None = None
    request_count: int = Field(default=0, ge=0, le=100_000)

    @model_validator(mode="after")
    def _check_budget_needs_host(self) -> EventCreateRequest:
        """D6: ``request_count > 0`` requires ``target_host``, else ``422``."""
        if self.request_count > 0 and not self.target_host:
            raise ValueError("target_host is required when request_count > 0")
        return self


class CandidateCreateRequest(BaseModel):
    """Body of ``POST /runs/{run_id}/candidates`` (D7)."""

    model_config = ConfigDict(extra="forbid")

    shared_key: str = Field(min_length=1)
    write_endpoint: EndpointRefModel
    read_endpoint: EndpointRefModel
    hypothesis: str = Field(min_length=1)
    evidence_flow_ids: list[int] = Field(default_factory=list)


class CandidateUpdateRequest(BaseModel):
    """Body of ``PATCH /runs/{run_id}/candidates/{candidate_id}`` (D7).

    ``status`` is checked here only for VOCABULARY membership (all four
    :data:`~pwnproxy.services.hunt.contracts.CANDIDATE_STATUSES`); whether it
    is a legal next state for the candidate's CURRENT status is the
    service's job (:class:`~pwnproxy.services.hunt.contracts.InvalidCandidateTransition`,
    ``409``) — the division of labor documented at the top of ``service.py``.
    """

    model_config = ConfigDict(extra="forbid")

    status: Literal["proposed", "testing", "confirmed", "rejected"]
    outcome_finding_id: str | None = None


class CandidateTriageRequest(BaseModel):
    """Body of ``PATCH /runs/{run_id}/candidates/{candidate_id}/triage`` (D18).

    An annotation, not a transition: records the triage verdict (and optional
    free-text note) the confirmation gate requires. Vocabulary membership is
    checked here (``422``), mirroring :class:`CandidateUpdateRequest`.
    """

    model_config = ConfigDict(extra="forbid")

    verdict: Literal["will_pay", "gray_area", "likely_na"]
    note: str | None = Field(default=None, max_length=4096)


class ApprovalCreateRequest(BaseModel):
    """Body of ``POST /runs/{run_id}/approvals`` (D4, D7)."""

    model_config = ConfigDict(extra="forbid")

    action: ApprovalActionModel


class ApprovalDecisionRequest(BaseModel):
    """Body of ``POST /approvals/{approval_id}/decision`` (D4, D7; ``full`` token only)."""

    model_config = ConfigDict(extra="forbid")

    decision: Literal["approved", "rejected"]
    decision_reason: str | None = None


class RunCloseRequest(BaseModel):
    """Body of ``POST /runs/{run_id}/close`` (D3, D7). ``summary`` is written here only."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["completed", "failed", "stopped_on_proof"]
    summary: str | None = None


# ── Shared dependencies (mirrors cartographer_discards.py:107-215) ──────────


@dataclass(frozen=True)
class _HuntContext:
    """Resolved service of one hunt request (session/engine gate passed)."""

    service: HuntService
    session_name: str


def _resolve_hunt_context(request: Request) -> _HuntContext:
    """Dependency/gate: active session + engine (``409``/``503``) and the service.

    Mirrors
    :func:`pwnproxy.transport.rest.cartographer._resolve_cartographer_storage`:
    session-scoped engine first, ``app.state.hunt_engine`` as a fallback that
    is dead in the real server (``app.state.cartographer_engine`` is never
    set there either) but lets a route-level unit test build a minimal
    app/request without a full ``SessionManager``.

    The session's ``hunt.db`` schema already exists on disk — created once,
    on session create/load, by ``SessionManager._point_engines`` (D9) — so,
    unlike the cartographer discard store, no ``create_table()`` call is
    needed on every request.

    Raises:
        HTTPException: ``409`` with no active session; ``503`` when the hunt
            engine is missing.
    """
    mgr, session_name = _resolve_session(request)
    get_engine = getattr(mgr, "get_hunt_engine", None)
    engine: Any = (
        get_engine()
        if callable(get_engine)
        else getattr(request.app.state, "hunt_engine", None)
    )
    if engine is None:
        raise HTTPException(status_code=503, detail=_NO_ENGINE_DETAIL)
    return _HuntContext(
        service=HuntService(
            engine,
            flow_exists=_flow_exists_for(mgr),
            finding_cvss_is_set=_finding_cvss_is_set_for(mgr),
        ),
        session_name=session_name,
    )


def _flow_exists_for(mgr: Any) -> Callable[[int], Awaitable[bool]] | None:
    """D18 evidence gate: existence check against THIS session's traffic store.

    Returns ``None`` when the session manager exposes no real traffic engine
    (route-level tests with a stub manager): the service then enforces the
    non-empty half of the gate only. A stub returning a non-engine (e.g. a
    ``MagicMock`` attribute) is treated exactly like a missing one.
    """
    get_traffic_engine = getattr(mgr, "get_traffic_engine", None)
    if not callable(get_traffic_engine):
        return None
    traffic_engine = get_traffic_engine()
    if not isinstance(traffic_engine, AsyncEngine):
        return None
    factory = async_sessionmaker(traffic_engine, expire_on_commit=False)

    async def _exists(flow_id: int) -> bool:
        async with factory() as session:
            found = await session.scalar(
                select(FlowRecord.id).where(FlowRecord.id == flow_id)
            )
            return found is not None

    return _exists


def _finding_cvss_is_set_for(mgr: Any) -> Callable[[str], Awaitable[bool | None]] | None:
    """D20 finding gate: CVSS state of a finding id in THIS session's findings.

    Symmetric to :func:`_flow_exists_for`: returns ``None`` when the session
    manager exposes no real scanner (findings) engine (route-level tests with
    a stub manager), so the service enforces only that an outcome finding id
    IS linked. Otherwise the checker answers ``True`` when the finding
    exists with ``cvss_score`` already assigned, ``False`` when it exists
    without one, and ``None`` when no finding has that id — an id that does
    not parse as an integer finding id resolves to ``None`` too.
    """
    get_scanner_engine = getattr(mgr, "get_scanner_engine", None)
    if not callable(get_scanner_engine):
        return None
    scanner_engine = get_scanner_engine()
    if not isinstance(scanner_engine, AsyncEngine):
        return None
    storage = FindingStorage(scanner_engine)

    async def _is_set(finding_id: str) -> bool | None:
        try:
            parsed_id = int(finding_id)
        except (TypeError, ValueError):
            return None
        finding = await storage.get(parsed_id)
        if finding is None:
            return None
        return finding.get("cvss_score") is not None

    return _is_set


def _scope_of(request: Request) -> str | None:
    """Token scope published by the auth middleware (``None`` fails closed)."""
    return getattr(request.state, "scope", None)


def _is_person(request: Request) -> bool:
    """Whether the caller is a person (a ``full`` token), not an agent's.

    The agent scope is the MCP's token; every other authenticated caller
    counts as a person. Fail closed: no scope at all (auth middleware not
    run) is not a person.
    """
    scope = _scope_of(request)
    return scope is not None and scope != SCOPE_AGENT


def _publish_approvals(item: Any, *, is_person: bool) -> Any:
    """Stamp ``can_decide`` on an approval item, or on an ``{approvals}`` envelope."""
    if not isinstance(item, dict):
        return item
    if isinstance(item.get("approvals"), list):
        for row in item["approvals"]:
            if isinstance(row, dict):
                row["can_decide"] = can_decide_approval(row, is_person=is_person)
        return item
    item["can_decide"] = can_decide_approval(item, is_person=is_person)
    return item


def _invalid_body_error(payload: Any) -> dict[str, Any]:
    """FastAPI's ``model_attributes_type`` error for a non-object body."""
    return {
        "type": "model_attributes_type",
        "loc": ("body",),
        "msg": "Input should be a valid dictionary or object to extract fields from",
        "input": payload,
    }


def _is_json_content_type(content_type: str | None) -> bool:
    """Whether FastAPI would parse this body as JSON (same test it uses)."""
    if not content_type:
        return True
    message = Message()
    message["content-type"] = content_type
    if message.get_content_maintype() != "application":
        return False
    subtype = message.get_content_subtype()
    return subtype == "json" or subtype.endswith("+json")


def _prevalidated_body(model: type[BaseModel]):
    """Dependency: FastAPI's body ``422`` BEFORE the other dependencies run.

    Mirrors
    :func:`pwnproxy.transport.rest.cartographer_discards._prevalidated_body`
    (copied rather than imported — a private helper of a sibling route
    module is not part of any module's public contract): FastAPI validates
    the real ``body: Model`` parameter AFTER solving every ``Depends``, so
    without this a ``Depends(require_scope("full"))`` would answer ``403``
    for an agent token before a malformed body's ``422``. Going first in the
    dependency chain and validating the same model produces the exact same
    standard FastAPI errors, so the contract order
    «body (422) -> session/engine (409/503) -> scope (403)» holds.
    """

    async def dependency(request: Request) -> None:
        raw = await request.body()
        if not raw:
            raise RequestValidationError(
                [
                    {
                        "type": "missing",
                        "loc": ("body",),
                        "msg": "Field required",
                        "input": None,
                    }
                ]
            )
        if not _is_json_content_type(request.headers.get("content-type")):
            raise RequestValidationError([_invalid_body_error(raw)])
        try:
            data = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError):
            return  # FastAPI already answered 422 (json_invalid)
        if not isinstance(data, dict):
            raise RequestValidationError([_invalid_body_error(data)])
        try:
            model.model_validate(data)
        except ValidationError as exc:
            raise RequestValidationError(
                [
                    {**error, "loc": ("body", *error["loc"])}
                    for error in exc.errors(include_url=False)
                ]
            ) from None

    return dependency


def _validate_field_sizes(*fields: str):
    """Dependency: ``422`` (fixed message) when a D8 byte cap is exceeded.

    Re-parses the raw body defensively, the same way :func:`_prevalidated_body`
    does, so this can sit BEFORE a ``Depends(require_scope(...))`` in the
    dependency chain (D7 error order: body ``422`` before scope ``403``) — a
    check made from inside the handler body cannot do that, since every
    ``Depends`` resolves before the handler runs, no matter how early in the
    function body the check sits.

    Args:
        *fields: Body key names, each also its own
            :data:`~pwnproxy.services.hunt.sanitize.FIELD_LIMITS` name (the
            two always match in this module). A field absent from the body
            (left at its default) is skipped.
    """

    async def dependency(request: Request) -> None:
        raw = await request.body()
        if not raw or not _is_json_content_type(request.headers.get("content-type")):
            return  # missing/invalid JSON already answered 422 by _prevalidated_body
        try:
            data = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError):
            return
        if not isinstance(data, dict):
            return
        for field in fields:
            if field not in data:
                continue
            try:
                check_field_size(field, data[field])
            except FieldTooLarge as exc:
                raise HTTPException(status_code=422, detail=str(exc)) from None

    return dependency


def _publish_hunt_events(
    request: Request, *, session_id: str, events: tuple[dict[str, Any], ...]
) -> None:
    """Publish every ``hunt_events`` row of a service call on ``hunt.event`` (D5).

    One call commonly carries more than one event: the lazy abandonment
    sweep (D3.1) can abandon OTHER stale runs of the session as a side
    effect of an otherwise unrelated read, and every one of those
    ``run_abandoned`` rows needs to reach the live room too. Payload is
    ``{session_id, **event}`` — the event's own ``id`` (never ``event_id``,
    D5) is what the client's gap detection keys on. Delegates to
    :func:`~pwnproxy.services.pwnagent.events_bus.publish_hunt_events`
    (best effort: a bus failure is logged and the already committed request
    still answers normally).
    """
    bus = getattr(request.app.state, "hook_bus", None)
    if bus is None:
        return
    publish_hunt_events(bus, session_id=session_id, events=events)


# ── Runs ─────────────────────────────────────────────────────────────────────


@router.post("/runs", status_code=201)
async def create_run(
    request: Request,
    body: RunCreateRequest,
    _shape: None = Depends(_prevalidated_body(RunCreateRequest)),
    _sizes: None = Depends(_validate_field_sizes("model_policy")),
):
    """Open a new hunt run, ``status: running`` (D7).

    Body: ``model_policy?`` object <= 4 KB (default ``{}``);
    ``host_request_budget?`` int 0..1e9 or null.
    """
    context = _resolve_hunt_context(request)
    change = await context.service.create_run(
        model_policy=body.model_policy, host_request_budget=body.host_request_budget
    )
    _publish_hunt_events(request, session_id=context.session_name, events=change.events)
    return change.item


@router.get("/runs")
async def list_runs(
    request: Request,
    status: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
):
    """List the session's hunt runs, newest first (D7). Envelope: ``{runs, total}``."""
    context = _resolve_hunt_context(request)
    change = await context.service.list_runs(status=status, limit=limit, offset=offset)
    _publish_hunt_events(request, session_id=context.session_name, events=change.events)
    return change.item


@router.get("/runs/{run_id}")
async def get_run(request: Request, run_id: str):
    """One hunt run by id (D7); ``404`` if unknown in the active session."""
    context = _resolve_hunt_context(request)
    try:
        change = await context.service.get_run(run_id)
    except HuntRunNotFound as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    _publish_hunt_events(request, session_id=context.session_name, events=change.events)
    return change.item


@router.post("/runs/{run_id}/close")
async def close_run(
    request: Request,
    run_id: str,
    body: RunCloseRequest,
    _shape: None = Depends(_prevalidated_body(RunCloseRequest)),
    _sizes: None = Depends(_validate_field_sizes("summary")),
):
    """Terminate a run: ``completed`` / ``failed`` / ``stopped_on_proof`` (D3, D7).

    ``summary`` is written here and ONLY here. Cancels the run's pending
    approval, if any, in the same transaction as the close.

    ``end_reason`` records who closed it: a ``full`` token (a person's own
    action) writes ``closed_by_person``; the ``agent`` token (an external
    agent closing its own run) leaves it ``null``.
    """
    context = _resolve_hunt_context(request)
    end_reason = (
        None
        if _scope_of(request) == SCOPE_AGENT
        else END_REASON_CLOSED_BY_PERSON
    )
    try:
        change = await context.service.close_run(
            run_id, status=body.status, summary=body.summary, end_reason=end_reason
        )
    except HuntRunNotFound as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except HuntRunTerminal as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    _publish_hunt_events(request, session_id=context.session_name, events=change.events)
    return change.item


# ── Client events (D2, D3: a pure log — never a state transition) ───────────


@router.post("/runs/{run_id}/events", status_code=201)
async def add_client_event(
    request: Request,
    run_id: str,
    body: EventCreateRequest,
    _shape: None = Depends(_prevalidated_body(EventCreateRequest)),
    _sizes: None = Depends(
        _validate_field_sizes("payload", "model_used", "target_host")
    ),
):
    """Append one CLIENT event to a run; never transitions its status (D3, D7)."""
    context = _resolve_hunt_context(request)
    try:
        change = await context.service.add_client_event(
            run_id,
            role=body.role,
            event_type=body.event_type,
            target_host=body.target_host,
            payload=body.payload,
            model_used=body.model_used,
            request_count=body.request_count,
        )
    except HuntRunNotFound as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except HuntRunTerminal as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    _publish_hunt_events(request, session_id=context.session_name, events=change.events)
    return change.item


@router.get("/events")
async def list_events(
    request: Request,
    after_id: int = Query(default=0, ge=0),
    run_id: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
):
    """Session-wide event cursor (D5, D7); ``run_id`` optional, ids ascending.

    The ONLY events listing route — it replaces a possible per-run version
    so a client following several runs at once can still detect gaps with
    one monotonic cursor. ``404`` when ``run_id`` is given and does not
    belong to the active session.
    """
    context = _resolve_hunt_context(request)
    try:
        change = await context.service.list_events(
            after_id=after_id, run_id=run_id, limit=limit
        )
    except HuntRunNotFound as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    _publish_hunt_events(request, session_id=context.session_name, events=change.events)
    return change.item


# ── Chain candidates ─────────────────────────────────────────────────────────


@router.post("/runs/{run_id}/candidates", status_code=201)
async def create_candidate(
    request: Request,
    run_id: str,
    body: CandidateCreateRequest,
    _shape: None = Depends(_prevalidated_body(CandidateCreateRequest)),
    _sizes: None = Depends(
        _validate_field_sizes(
            "shared_key", "write_endpoint", "read_endpoint", "hypothesis"
        )
    ),
):
    """Propose a chain-building candidate, ``status: proposed`` (D7)."""
    context = _resolve_hunt_context(request)
    try:
        change = await context.service.create_candidate(
            run_id,
            shared_key=body.shared_key,
            write_endpoint=body.write_endpoint.model_dump(),
            read_endpoint=body.read_endpoint.model_dump(),
            hypothesis=body.hypothesis,
            evidence_flow_ids=body.evidence_flow_ids,
        )
    except HuntRunNotFound as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except HuntRunTerminal as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    _publish_hunt_events(request, session_id=context.session_name, events=change.events)
    return change.item


@router.get("/runs/{run_id}/candidates")
async def list_candidates(
    request: Request, run_id: str, status: str | None = Query(default=None)
):
    """Chain candidates of one run (D7). Envelope: ``{candidates}``."""
    context = _resolve_hunt_context(request)
    try:
        change = await context.service.list_candidates(run_id, status=status)
    except HuntRunNotFound as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    _publish_hunt_events(request, session_id=context.session_name, events=change.events)
    return change.item


@router.patch("/runs/{run_id}/candidates/{candidate_id}")
async def update_candidate(
    request: Request,
    run_id: str,
    candidate_id: int,
    body: CandidateUpdateRequest,
    _shape: None = Depends(_prevalidated_body(CandidateUpdateRequest)),
):
    """Transition a chain candidate (D7).

    Confirming is gated (D18 + D20): the stored evidence flows must exist
    in this session, the triage verdict must be ``will_pay``/``gray_area``,
    and the effective ``outcome_finding_id`` (this call's when sent, else
    the stored one) must reference a finding of this session whose CVSS
    has already been assigned — otherwise ``409`` naming the missing piece.
    """
    context = _resolve_hunt_context(request)
    try:
        change = await context.service.update_candidate(
            run_id,
            candidate_id,
            status=body.status,
            outcome_finding_id=body.outcome_finding_id,
        )
    except (HuntRunNotFound, HuntCandidateNotFound) as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except (HuntRunTerminal, InvalidCandidateTransition, CandidateConfirmationBlocked) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    _publish_hunt_events(request, session_id=context.session_name, events=change.events)
    return change.item


@router.patch("/runs/{run_id}/candidates/{candidate_id}/triage")
async def triage_candidate(
    request: Request,
    run_id: str,
    candidate_id: int,
    body: CandidateTriageRequest,
    _shape: None = Depends(_prevalidated_body(CandidateTriageRequest)),
):
    """Record the triage annotation of a chain candidate (D18).

    Sets ``triage_verdict``/``triage_note`` only — ``status`` never changes
    here. In the agent flow only the ``triage-finder`` role holds the
    matching tool; the route itself follows the same session/scope rules as
    the other candidate routes.
    """
    context = _resolve_hunt_context(request)
    try:
        change = await context.service.triage_candidate(
            run_id,
            candidate_id,
            verdict=body.verdict,
            note=body.note,
        )
    except (HuntRunNotFound, HuntCandidateNotFound) as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except HuntRunTerminal as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    _publish_hunt_events(request, session_id=context.session_name, events=change.events)
    return change.item


# ── Approvals (D4: quien pide no decide) ─────────────────────────────────────


@router.post("/runs/{run_id}/approvals", status_code=201)
async def create_approval(
    request: Request,
    run_id: str,
    body: ApprovalCreateRequest,
    _shape: None = Depends(_prevalidated_body(ApprovalCreateRequest)),
    _sizes: None = Depends(_validate_field_sizes("action")),
):
    """Request a human decision before a sensitive action (D4, D7).

    Any token scope may create one — only *deciding* is restricted (D4).
    """
    context = _resolve_hunt_context(request)
    try:
        change = await context.service.create_approval(
            run_id, action=body.action.model_dump()
        )
    except HuntRunNotFound as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except (HuntRunTerminal, HuntApprovalConflict) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    _publish_hunt_events(request, session_id=context.session_name, events=change.events)
    return _publish_approvals(change.item, is_person=_is_person(request))


@router.get("/runs/{run_id}/approvals")
async def list_approvals(request: Request, run_id: str):
    """Approval requests of one run (D7). Envelope: ``{approvals}``."""
    context = _resolve_hunt_context(request)
    try:
        change = await context.service.list_approvals(run_id)
    except HuntRunNotFound as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    _publish_hunt_events(request, session_id=context.session_name, events=change.events)
    return _publish_approvals(change.item, is_person=_is_person(request))


@router.post("/approvals/{approval_id}/decision")
async def decide_approval(
    request: Request,
    approval_id: int,
    body: ApprovalDecisionRequest,
    _shape: None = Depends(_prevalidated_body(ApprovalDecisionRequest)),
    _sizes: None = Depends(_validate_field_sizes("decision_reason")),
    context: _HuntContext = Depends(_resolve_hunt_context),
    _full: None = Depends(require_scope("full")),
):
    """Approve or reject a pending request (``full`` token only — D4, D7).

    "Quien pide no decide": an ``agent`` token (the MCP's) gets ``403`` with
    a message that never names the scope (D4, ``auth.py``). The run returns
    to ``running`` either way (D3 table) — approving and rejecting are both
    just a decision, never a veto that keeps the run paused.
    """
    try:
        change = await context.service.decide_approval(
            approval_id,
            decision=body.decision,
            decided_by=_scope_of(request) or "full",
            decision_reason=body.decision_reason,
        )
    except HuntApprovalNotFound as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except HuntApprovalConflict as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    _publish_hunt_events(request, session_id=context.session_name, events=change.events)
    return _publish_approvals(change.item, is_person=_is_person(request))


# ── Budget (D6: declared, not measured or enforced) ─────────────────────────


@router.get("/runs/{run_id}/budget")
async def hunt_budget(request: Request, run_id: str):
    """Declared-not-measured per-host spend of one run (D6, D7)."""
    context = _resolve_hunt_context(request)
    try:
        change = await context.service.hunt_budget(run_id)
    except HuntRunNotFound as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    _publish_hunt_events(request, session_id=context.session_name, events=change.events)
    return change.item
