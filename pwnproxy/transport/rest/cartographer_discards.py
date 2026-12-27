"""REST surface of the branch discards (D19, J2b).

Four routes over the ``cartographer_discards`` table of the active session,
under the same session/engine gates as ``/map`` and ``/tree``:

- ``GET /api/v1/cartographer/discards?status=&limit=&offset=``: the audit rows
  with today's counts, the published reasons and the four-status tally. No
  ``status`` returns all (proposed -> active -> closed, newest first).
- ``POST /api/v1/cartographer/discards`` (``201``): create a discard from the
  opaque tree ``node``. An ``agent`` token creates a ``proposed`` row (it
  hides nothing until a person confirms); a ``full`` token creates an
  ``active`` one.
- ``POST /api/v1/cartographer/discards/{id}/decision``: confirm or reject a
  proposal. Restricted to the ``full`` token through
  ``Depends(require_scope("full"))`` — the first route to use it.
- ``POST /api/v1/cartographer/discards/{id}/revoke``: withdraw a live discard
  (``full``: any live row; ``agent``: only its own proposal).

Error order (D19, «Aclaraciones para J2b»): body (422) -> session/engine
(409/503) -> token scope (403) -> ``node`` (400) -> branch without rows (404)
-> conflicts (409). Conflicts carry ``detail = {reason, message, discard_id}``
with a fixed English ``message`` the client shows verbatim. No error echoes
what the client sent.

Success is never silent: every committed mutation publishes
``cartographer.discards_changed`` on the hook bus (once per decision, after
the commit; a failing bus is logged and the request still answers).
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from datetime import UTC, datetime
from email.message import Message
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from pwnproxy.services.cartographer.discard_store import (
    DiscardChange,
    DiscardConflict,
    DiscardForbidden,
    DiscardNotFound,
    DiscardStore,
)
from pwnproxy.services.cartographer.discards import (
    DISCARD_STATUSES,
    InvalidDiscardDetail,
    InvalidDiscardNode,
    UnknownDiscardReason,
    discard_key_from_node,
    prepare_discard_detail,
)
from pwnproxy.services.cartographer.tree import InvalidNodeId
from pwnproxy.shared.bus.topics import CARTOGRAPHER_DISCARDS_CHANGED
from pwnproxy.transport.rest.auth import (
    FORBIDDEN_SCOPE_DETAIL,
    WWW_AUTHENTICATE,
    require_scope,
)
from pwnproxy.transport.rest.cartographer import _resolve_cartographer_storage

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1/cartographer/discards", tags=["cartographer"])

#: Maximum length of the opaque ``node`` accepted in a body.
MAX_NODE_LENGTH = 4096


class DiscardCreateRequest(BaseModel):
    """Body of ``POST /api/v1/cartographer/discards`` (strict: extra fields 422).

    ``reason`` and ``detail`` are plain strings here on purpose: their content
    is validated by :func:`_validate_discard_content` with fixed messages that
    never echo the input (``reason`` vocabulary, raw/clean ``detail`` limits,
    ``other`` requiring a detail), while shape errors stay FastAPI's standard.
    """

    model_config = ConfigDict(extra="forbid")

    node: str = Field(min_length=1, max_length=MAX_NODE_LENGTH)
    reason: str
    detail: str | None = None


class DiscardDecisionRequest(BaseModel):
    """Body of ``POST /api/v1/cartographer/discards/{id}/decision`` (strict)."""

    model_config = ConfigDict(extra="forbid")

    decision: Literal["confirm", "reject"]


@dataclass(frozen=True)
class _DiscardRequestContext:
    """Resolved storage of one discard request (session/engine gate passed)."""

    store: DiscardStore
    session_name: str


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
    """Dependency: FastAPI's body 422 BEFORE the other dependencies run.

    FastAPI validates body parameters AFTER solving dependencies, so a
    ``Depends(require_scope("full"))`` would otherwise answer 403 for an agent
    token before a malformed body's 422. This dependency goes first in the
    chain and validates the same model, producing the same standard FastAPI
    errors FastAPI itself would produce (same type/loc/msg/input/ctx shape),
    so the D19 order «body (422) -> session/engine (409/503) -> scope (403)»
    holds. Invalid JSON is already answered 422 by FastAPI before any
    dependency runs.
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


async def _validate_discard_content(request: Request) -> None:
    """Dependency: 422 (fixed text, never echoing) for ``reason``/``detail``.

    Runs after :func:`_prevalidated_body` (shape already standard 422) and
    before the session/engine gate, so an out-of-vocabulary reason, a detail
    over the raw/clean cap or an ``other`` without detail is always a 422
    first (D19 error order). Wrong types are left to FastAPI's standard 422.
    """
    raw = await request.body()
    if not raw or not _is_json_content_type(request.headers.get("content-type")):
        return  # missing/invalid JSON was already answered 422 by _prevalidated_body
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError):
        return
    if not isinstance(data, dict):
        return
    reason = data.get("reason")
    detail = data.get("detail")
    if not isinstance(reason, str) or not (detail is None or isinstance(detail, str)):
        return  # wrong type: FastAPI's own standard 422
    try:
        prepare_discard_detail(reason, detail)
    except (UnknownDiscardReason, InvalidDiscardDetail) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None


async def _resolve_discard_context(request: Request) -> _DiscardRequestContext:
    """Dependency/session gate: active session + engine (409/503) and the store.

    Reuses :func:`_resolve_cartographer_storage` (the same gate as ``/map``
    and ``/tree``) and makes sure the discard table exists (idempotent) before
    any read or write.
    """
    storage, session_name = _resolve_cartographer_storage(request)
    await storage.create_table()
    return _DiscardRequestContext(
        store=DiscardStore(storage, session_id=session_name),
        session_name=session_name,
    )


def _publish_discards_changed(
    request: Request,
    *,
    session_id: str,
    change: DiscardChange,
) -> None:
    """Publish ``cartographer.discards_changed`` after the commit (D19, J2b).

    Payload is exactly ``{session_id, id, status, counts, timestamp}`` — no
    host, path, reason or detail (it is relayed by ``/ws/events`` and fanned
    out to the session room). Delivery is best effort: a bus failure is logged
    and the already committed request still answers normally.
    """
    bus = getattr(request.app.state, "hook_bus", None)
    if bus is None:
        return
    payload = {
        "session_id": session_id,
        "id": change.item["id"],
        "status": change.item["status"],
        "counts": change.counts,
        "timestamp": datetime.now(UTC).isoformat(),
    }
    try:
        bus.publish(CARTOGRAPHER_DISCARDS_CHANGED, payload)
    except Exception:
        logger.warning(
            "cartographer.discards_changed event could not be published",
            exc_info=True,
        )


def _scope_of(request: Request) -> str | None:
    """Token scope published by the auth middleware (``None`` fails closed)."""
    return getattr(request.state, "scope", None)


@router.get("")
async def list_discards(
    request: Request,
    status: str | None = Query(default=None),
    limit: int = Query(default=200, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
):
    """List the session's branch discards with today's counts (D19, J2b).

    Envelope: ``{reasons: [{key, label, requires_detail}], counts, total,
    items}``. Each item carries ``node``, ``endpoint_count``, ``shared_count``,
    ``risk_counts`` and ``new_since_count`` computed today over every category
    the key covers, plus ``can_confirm``/``can_reject``/``can_revoke`` from the
    same rule the routes enforce. ``counts`` is the four-status tally of the
    whole session (``status`` not applied); ``total`` is how many rows pass
    ``status`` before pagination. Without ``status`` every row is returned:
    proposed first, then active, then closed, newest (``id`` descending)
    first inside each group. An unknown ``status`` answers ``400`` with the
    valid values; an empty session (no runs) answers items with zero counts
    and ``node: null``.
    """
    if status is not None and status not in DISCARD_STATUSES:
        raise HTTPException(
            status_code=400,
            detail=f"status must be one of: {', '.join(DISCARD_STATUSES)}",
        )
    context = await _resolve_discard_context(request)
    return await context.store.list(
        status=status,
        limit=limit,
        offset=offset,
        scope=_scope_of(request),
    )


@router.post("", status_code=201)
async def create_discard(
    request: Request,
    body: DiscardCreateRequest,
    _shape: None = Depends(_prevalidated_body(DiscardCreateRequest)),
    _content: None = Depends(_validate_discard_content),
):
    """Create a discard for a tree branch (``201`` with the published item).

    Body: ``{node, reason, detail?}``. The key (host + canonical path prefix)
    is derived from the opaque tree ``node``; a category node, the whole
    hostless node and a malformed id are ``400``. An ``agent`` token creates a
    ``proposed`` discard with all decision fields ``null``; a ``full`` token
    creates an ``active`` one with ``decided_by="user"``, ``decided_run_id``
    and ``rows_at_decision``. ``404`` when no row of any category belongs to
    the branch; ``409`` when the key is already live, an active ancestor covers
    it, a person rejected or revoked it (agent only) or a cap (100 pending
    proposals, 500 live discards) is reached. Publishes
    ``cartographer.discards_changed`` after the commit.
    """
    context = await _resolve_discard_context(request)
    scope = _scope_of(request)
    try:
        host, path_prefix = discard_key_from_node(body.node)
    except (InvalidNodeId, InvalidDiscardNode) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    try:
        detail = prepare_discard_detail(body.reason, body.detail)
    except (UnknownDiscardReason, InvalidDiscardDetail) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    try:
        change = await context.store.create(
            host=host,
            path_prefix=path_prefix,
            reason=body.reason,
            detail=detail,
            scope=scope,
        )
    except DiscardNotFound as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except DiscardConflict as exc:
        raise HTTPException(status_code=409, detail=exc.detail()) from exc
    _publish_discards_changed(
        request, session_id=context.session_name, change=change
    )
    return change.item


@router.post("/{discard_id}/decision")
async def decide_discard(
    request: Request,
    discard_id: int,
    body: DiscardDecisionRequest,
    _shape: None = Depends(_prevalidated_body(DiscardDecisionRequest)),
    context: _DiscardRequestContext = Depends(_resolve_discard_context),
    _full: None = Depends(require_scope("full")),
):
    """Confirm or reject a proposed discard (``full`` token only).

    Body: ``{decision: "confirm" | "reject"}``. Confirming turns the row
    ``active`` (it hides from then on); rejecting leaves it ``rejected``. Both
    write ``decided_by="user"``, ``decided_at``, ``decided_run_id`` (newest
    run) and ``rows_at_decision``. Error order: body ``422`` -> session/engine
    ``409``/``503`` -> scope ``403`` -> unknown id ``404`` -> ``409``
    ``not_proposed`` when the row is no longer waiting. Publishes
    ``cartographer.discards_changed`` after the commit.
    """
    try:
        change = await context.store.decide(
            discard_id=discard_id,
            decision=body.decision,
            scope=_scope_of(request),
        )
    except DiscardNotFound as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except DiscardConflict as exc:
        raise HTTPException(status_code=409, detail=exc.detail()) from exc
    except DiscardForbidden as exc:
        raise HTTPException(
            status_code=403,
            detail=FORBIDDEN_SCOPE_DETAIL,
            headers={"WWW-Authenticate": WWW_AUTHENTICATE},
        ) from exc
    _publish_discards_changed(
        request, session_id=context.session_name, change=change
    )
    return change.item


@router.post("/{discard_id}/revoke")
async def revoke_discard(request: Request, discard_id: int):
    """Revoke a live discard (``full``: any live row; ``agent``: own proposal).

    Writes only ``decided_by`` and ``decided_at``: the ``decided_run_id`` and
    ``rows_at_decision`` of the confirmation are preserved. ``404`` for an
    unknown id; ``409`` ``not_live`` when the row is already closed (even for
    an agent); ``403`` when the caller's token may not touch this live row
    (an agent withdrawing someone else's proposal or any active discard).
    Publishes ``cartographer.discards_changed`` after the commit.
    """
    context = await _resolve_discard_context(request)
    try:
        change = await context.store.revoke(
            discard_id=discard_id,
            scope=_scope_of(request),
        )
    except DiscardNotFound as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except DiscardConflict as exc:
        raise HTTPException(status_code=409, detail=exc.detail()) from exc
    except DiscardForbidden as exc:
        raise HTTPException(
            status_code=403,
            detail=FORBIDDEN_SCOPE_DETAIL,
            headers={"WWW-Authenticate": WWW_AUTHENTICATE},
        ) from exc
    _publish_discards_changed(
        request, session_id=context.session_name, change=change
    )
    return change.item
