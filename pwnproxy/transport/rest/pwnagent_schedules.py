"""REST surface of ``hunt_schedules`` and external messages (D9/D11, lot 6).

Five routes under ``/api/v1/pwnagent``:

- ``GET /schedules``, ``POST /schedules``, ``PATCH /schedules/{id}``,
  ``DELETE /schedules/{id}`` -- create, edit and delete a schedule needs the
  ``full`` token (spec: ``agent-schedules``); reads accept any token.
- ``POST /external/messages`` -- the machine client's entry point, the ONLY
  route here that accepts the ``agent`` token (D11: the MCP
  ``pwnagent_post_message`` tool holds an ``agent`` token). It never
  impersonates a person: ``author_kind`` is set by the server to
  ``external``, it cannot answer questions/approvals/brakes, its text is
  untrusted data in the digest, and it is size- and rate-limited.

Error order mirrors the rest of the pwnagent routes: body ``422`` ->
session/engine ``409``/``503`` -> token scope ``403`` -> not-found ``404``
-> conflict ``409`` -> the external route's own ``429``.

A schedule only runs while the app is on AND the session is active: the clock
lives in the lifespan wiring (``apps/api/server.py``,
``install_pwnagent_worker_wiring``), built per session and cancelled on a
session switch along with the rest of the ``TaskStore``.
"""

from __future__ import annotations

import json
import logging
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from pwnproxy.services.hunt.service import HuntRunNotFound
from pwnproxy.services.pwnagent.external_messages import (
    EXTERNAL_RATE_LIMITED_DETAIL,
    ExternalMessageRateLimited,
    ExternalMessageTooLarge,
    post_external_message,
)
from pwnproxy.services.pwnagent.schedule_calc import ScheduleSpecError
from pwnproxy.services.pwnagent.schedule_service import (
    PwnAgentScheduleNotFound,
    PwnAgentScheduleService,
)
from pwnproxy.services.pwnagent.service import (
    PwnAgentMessageNotFound,
    PwnAgentRunTerminal,
)
from pwnproxy.transport.rest.auth import require_scope
from pwnproxy.transport.rest.pwnagent import (
    _invalid_body_error,
    _is_json_content_type,
    _publish_hunt_events,
    _resolve_pwnagent_context,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1/pwnagent", tags=["pwnagent"])

_NO_ENGINE_DETAIL = "Pwnagent storage engine not available"
_EXTERNAL_NO_RUN_DETAIL = "No active pwnagent run — kick one first"
_ACTIVE_RUN_STATUSES = ("running", "awaiting_approval")


# ── Request bodies ───────────────────────────────────────────────────────────


class ScheduleCreateRequest(BaseModel):
    """Body of ``POST /schedules`` (D9).

    ``spec`` is validated by :func:`parse_spec` (kind-specific), so it stays a
    free object here; ``tz`` is resolved with :mod:`zoneinfo` (an unknown or
    unresolvable zone is a ``422``, see ``schedule_calc``).
    """

    model_config = ConfigDict(extra="forbid")

    kind: str = Field(min_length=1, max_length=16)
    spec: dict[str, Any]
    tz: str = Field(min_length=1, max_length=64)
    action: str = Field(min_length=1, max_length=20)
    enabled: bool = True


class SchedulePatchRequest(BaseModel):
    """Body of ``PATCH /schedules/{id}``: every field optional."""

    model_config = ConfigDict(extra="forbid")

    kind: str | None = Field(default=None, min_length=1, max_length=16)
    spec: dict[str, Any] | None = None
    tz: str | None = Field(default=None, min_length=1, max_length=64)
    action: str | None = Field(default=None, min_length=1, max_length=20)
    enabled: bool | None = None


class ExternalMessageRequest(BaseModel):
    """Body of ``POST /external/messages`` (D11).

    There is NO author-kind field: the server decides it
    (:data:`~pwnproxy.services.pwnagent.external_messages.
    EXTERNAL_AUTHOR_KIND`). ``author`` is only a display name.
    """

    model_config = ConfigDict(extra="forbid")

    text: str = Field(min_length=1)
    run_id: str | None = Field(default=None, min_length=1)
    author: str | None = Field(default=None, max_length=64)


# ── Shared helpers ───────────────────────────────────────────────────────────


def _validate_model(data: Any, model: type[BaseModel]) -> None:
    """Raise ``RequestValidationError`` unless *data* validates as *model*."""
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


def _prevalidated_body(model: type[BaseModel]):
    """Dependency: FastAPI's body ``422`` BEFORE the other dependencies run.

    Mirrors ``pwnagent.py``'s helper of the same name: without this, a
    ``Depends(require_scope("full"))`` would answer ``403`` for an agent
    token before a malformed body's ``422``.
    """

    async def dependency(request: Request) -> None:
        raw = await request.body()
        if not raw:
            raise RequestValidationError(
                [{"type": "missing", "loc": ("body",), "msg": "Field required", "input": None}]
            )
        if not _is_json_content_type(request.headers.get("content-type")):
            raise RequestValidationError([_invalid_body_error(raw)])
        try:
            data = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError):
            return  # FastAPI already answered 422 (json_invalid)
        _validate_model(data, model)

    return dependency


def _schedule_service(request: Request) -> PwnAgentScheduleService:
    """The schedule service of the active session's ``hunt.db`` (503 if none)."""
    context = _resolve_pwnagent_context(request)
    if context.engine is None:  # pragma: no cover - context already 503s
        raise HTTPException(status_code=503, detail=_NO_ENGINE_DETAIL)
    return PwnAgentScheduleService(context.engine)


# ── Schedules (D9) ───────────────────────────────────────────────────────────


@router.get("/schedules")
async def list_schedules(request: Request):
    """Every schedule of the active session (any token)."""
    service = _schedule_service(request)
    change = await service.list()
    return {"data": change.item["schedules"]}


@router.post("/schedules", status_code=201)
async def create_schedule(
    request: Request,
    body: ScheduleCreateRequest,
    _shape: None = Depends(_prevalidated_body(ScheduleCreateRequest)),
    _full: None = Depends(require_scope("full")),
):
    """Create a schedule (``full`` token only).

    ``422`` for an invalid kind/spec/tz/action (an interval under 15 minutes
    included); an ``agent`` token gets ``403``. An ``enabled: false`` body
    creates the row already off (its ``next_run_at`` is ``None``).
    """
    service = _schedule_service(request)
    try:
        change = await service.create(
            kind=body.kind, spec=body.spec, tz=body.tz, action=body.action
        )
        if not body.enabled:
            change = await service.patch(change.item["id"], enabled=False)
    except ScheduleSpecError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except PwnAgentScheduleNotFound as exc:  # pragma: no cover - just created
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return change.item


@router.patch("/schedules/{schedule_id}")
async def patch_schedule(
    request: Request,
    schedule_id: str,
    body: SchedulePatchRequest,
    _shape: None = Depends(_prevalidated_body(SchedulePatchRequest)),
    _full: None = Depends(require_scope("full")),
):
    """Edit a schedule (``full`` token only): ``404`` unknown id, ``422`` bad
    definition, the timing fields recompute ``next_run_at``."""
    service = _schedule_service(request)
    try:
        change = await service.patch(
            schedule_id,
            kind=body.kind,
            spec=body.spec,
            tz=body.tz,
            action=body.action,
            enabled=body.enabled,
        )
    except PwnAgentScheduleNotFound as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ScheduleSpecError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return change.item


@router.delete("/schedules/{schedule_id}", status_code=204)
async def delete_schedule(
    request: Request,
    schedule_id: str,
    _full: None = Depends(require_scope("full")),
):
    """Delete a schedule (``full`` token only): ``404`` unknown id."""
    service = _schedule_service(request)
    try:
        await service.delete(schedule_id)
    except PwnAgentScheduleNotFound as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return None


# ── External messages (D11) ──────────────────────────────────────────────────


@router.post("/external/messages", status_code=201)
async def post_external_message_route(
    request: Request,
    body: ExternalMessageRequest,
    _shape: None = Depends(_prevalidated_body(ExternalMessageRequest)),
):
    """A machine client posts into the chat (``agent`` or ``full`` token).

    Deliberately NOT gated by ``require_scope("full")``: D11 says the MCP
    tool ``pwnagent_post_message`` posts with an ``agent`` token. What it may
    do is bounded in :mod:`pwnproxy.services.pwnagent.external_messages`:
    ``author_kind`` is fixed to ``external`` by the server, the body is
    capped at 2 KB, the rate is limited **per session across every author**,
    and the message never answers a question, an approval or a brake; the
    turn it raises uses the automatic ``external_message`` trigger. The
    message is stored and published even when the run is braked, in which
    case ``turn`` is ``null`` (no queued turn from a machine client).

    - ``422``: empty text, body over the cap.
    - ``409``: no active run (when ``run_id`` is omitted) or a terminal run.
    - ``404``: unknown ``run_id``.
    - ``429``: too many external messages in the window (``Retry-After``).
    """
    context = _resolve_pwnagent_context(request)
    run_id = body.run_id
    run_events: tuple[dict[str, Any], ...] = ()
    if run_id is None:
        listing = await context.hunt.list_runs(limit=100)
        run_id = next(
            (
                str(run["id"])
                for run in listing.item["runs"]
                if run["status"] in _ACTIVE_RUN_STATUSES
            ),
            None,
        )
        if run_id is None:
            raise HTTPException(status_code=409, detail=_EXTERNAL_NO_RUN_DETAIL)
    else:
        try:
            run_events = (await context.hunt.get_run(run_id)).events
        except HuntRunNotFound as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
    try:
        result = await post_external_message(
            service=context.service, run_id=run_id, text=body.text, author=body.author
        )
    except ExternalMessageTooLarge as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except ExternalMessageRateLimited as exc:
        raise HTTPException(
            status_code=429,
            detail=EXTERNAL_RATE_LIMITED_DETAIL,
            headers={"Retry-After": str(exc.retry_after_s)},
        ) from exc
    except HuntRunNotFound as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PwnAgentMessageNotFound as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PwnAgentRunTerminal as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    _publish_hunt_events(
        request,
        session_id=context.session_name,
        events=(*run_events, *result.events),
    )
    return {"message": result.message, "turn": result.turn}


__all__ = [
    "ExternalMessageRequest",
    "ScheduleCreateRequest",
    "SchedulePatchRequest",
    "router",
]
