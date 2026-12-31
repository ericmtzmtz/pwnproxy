"""REST surface of the lesson memory (D7, task 4.4): ``/api/v1/pwnagent/lessons``.

Eight routes over the GLOBAL ``memory.db`` (never per session):
:class:`~pwnproxy.services.pwnagent.memory.LessonService` over
:func:`~pwnproxy.services.pwnagent.memory.default_memory_engine`, cached on
``app.state.lesson_service``/``app.state.lesson_storage`` at first use (same
pattern as the agents catalog: ``_resolve_lesson_service`` builds it once per
app).

* ``GET /`` -- list with filters (``status``, ``kind``, ``host``, ``query``).
  Every row carries ``source_run``/``source_task`` and ``use_count`` and its
  ``uses`` list (spec: "de qué corrida y tarea salió y cuántas veces se usó").
* ``GET /recall`` -- active lessons for a query (at most 10), recording the
  use against the caller's run/task.
* ``GET /{id}`` -- one lesson plus its uses; ``404`` when unknown.
* ``POST /`` -- propose a lesson (always born ``proposed``).
* ``PATCH /{id}`` -- edit ``text``/``tags``/``kind``/``host``.
* ``POST /{id}/activate`` -- a person approves a lesson (``full``).
* ``POST /{id}/archive`` -- archive (``full``); never recalled again.
* ``DELETE /{id}`` -- delete the row and its uses.

Scope and session rules:

* Reads accept any token and writes need ``full``: the only two scopes
  pwnproxy has are ``agent`` and ``full``, so "any token" is "either of the
  two" -- there is no third, lesser scope a route could be closed to.
* The **session is always the active one** of the ``SessionManager``: it is
  never read from the request body or the query. A ``target_fact`` is written
  into the active session and a recall without an active session returns no
  ``target_fact`` at all (a token cannot read another engagement's facts).
* An ``agent`` token sees only the lessons it could receive: ``active`` rows
  visible in the active session. ``GET /`` filters to those and ``GET /{id}``
  answers ``404`` for anything else (a proposed lesson must not leak to the
  MCP agents through the listing). A ``full`` token (a person) sees every
  status and every session.

Error order mirrors the siblings: body ``422`` -> scope ``403`` -> ``404`` ->
``422`` from the service (a refusal is ``422`` with its reason). The lesson
routes are NOT gated on an active session (``memory.db`` is account-wide);
without one, a ``target_fact`` is refused and recall hides the ``target_fact``
rows.
"""

from __future__ import annotations

import logging
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, Field

from pwnproxy.services.pwnagent.memory import (
    MAX_TAGS,
    MAX_TEXT_CHARS,
    LessonNotFound,
    LessonService,
    LessonStorage,
    LessonValidationError,
    default_memory_engine,
    lesson_from_row,
)
from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.transport.rest.agents import _prevalidated_body
from pwnproxy.transport.rest.auth import require_scope

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1/pwnagent/lessons", tags=["pwnagent"])

#: The one scope that may write: pwnproxy has only ``agent`` and ``full``, so
#: "writes need full" is a real gate and reads/writes-by-agent (propose,
#: recall) simply carry no scope dependency beyond the auth middleware.
_FULL = "full"


# ── Request bodies ───────────────────────────────────────────────────────────


class LessonEditRequest(BaseModel):
    """Body of ``PATCH /{id}``: every field optional (at least one required)."""

    model_config = ConfigDict(extra="forbid")

    text: str | None = Field(default=None, min_length=1, max_length=MAX_TEXT_CHARS)
    tags: list[str] | None = Field(default=None, max_length=MAX_TAGS)
    kind: Literal["technique", "false_positive", "target_fact", "preference"] | None = None
    host: str | None = Field(default=None, max_length=253)

    def has_field(self) -> bool:
        return bool(self.model_fields_set & {"text", "tags", "kind", "host"})


class LessonProposeRequest(BaseModel):
    """Body of ``POST /``: the lesson a specialist proposes (D7).

    Authorship (``author``, ``source_run``, ``source_task``) comes from the
    caller (the loop's own context), never from the model. The **session is
    never in the body**: a ``target_fact`` is written into the active session
    the server knows about. The route always creates a ``proposed`` lesson --
    the agent cannot activate.
    """

    model_config = ConfigDict(extra="forbid")

    kind: Literal["technique", "false_positive", "target_fact", "preference"]
    text: str = Field(min_length=1, max_length=MAX_TEXT_CHARS)
    tags: list[str] = Field(default_factory=list, max_length=MAX_TAGS)
    host: str | None = Field(default=None, max_length=253)
    author: str = Field(default="", max_length=64)
    source_run: str | None = Field(default=None, max_length=64)
    source_task: str | None = Field(default=None, max_length=64)


# ── Shared dependencies ──────────────────────────────────────────────────────


def _resolve_lesson_service(request: Request) -> LessonService:
    """The global lesson store: ``app.state`` first, else build+cached."""
    service = getattr(request.app.state, "lesson_service", None)
    if service is None:
        storage = getattr(request.app.state, "lesson_storage", None)
        if storage is None:
            storage = LessonStorage(default_memory_engine())
            request.app.state.lesson_storage = storage
        service = LessonService(
            storage,
            get_session_name=lambda app=request.app: _active_session(app.state),
        )
        request.app.state.lesson_service = service
    return service


def _current_scope(request: Request) -> ScopeConfig | None:
    """The active session's live scope, or ``None`` when there is none.

    The lesson validation uses it to refuse a technique that names a host of
    the scope; without a session there is no scope to protect and ``None``
    skips that check (the secret check still runs).
    """
    manager = getattr(request.app.state, "session_manager", None)
    scope = getattr(manager, "scope", None) if manager is not None else None
    return scope if isinstance(scope, ScopeConfig) else None


def _active_session(state_or_request: Any) -> str | None:
    """The active session name the ``SessionManager`` holds, or ``None``.

    Accepts a ``Request`` or its ``app.state``. This is the ONLY source of
    the session for a lesson: a ``target_fact`` is bound to the engagement
    the server is in, never to a body/query field.
    """
    state = getattr(state_or_request, "app", state_or_request)
    state = getattr(state, "state", state)
    manager = getattr(state, "session_manager", None)
    name = getattr(manager, "active_name", None) if manager is not None else None
    return name if isinstance(name, str) and name else None


def _is_full(request: Request) -> bool:
    """Whether this token is a ``full`` one (a person, not the MCP agent)."""
    return getattr(request.state, "scope", None) == _FULL


def _refusal(exc: LessonValidationError) -> HTTPException:
    """A :class:`LessonValidationError` as the ``422`` the caller sees."""
    return HTTPException(status_code=422, detail=exc.refusal.detail)


# ── Routes ───────────────────────────────────────────────────────────────────


@router.get("")
async def list_lessons(
    request: Request,
    status: Literal["proposed", "active", "archived"] | None = Query(default=None),
    kind: Literal["technique", "false_positive", "target_fact", "preference"] | None = Query(default=None),
    host: str | None = Query(default=None, max_length=253),
    query: str | None = Query(default=None, max_length=512),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    """List lessons with filters (all statuses and sessions for ``full``).

    An ``agent`` token sees only ``active`` lessons visible in the active
    session (the same set it could recall); everything else stays hidden.
    """
    service = _resolve_lesson_service(request)
    if _is_full(request):
        items = await service.list(
            status=status, kind=kind, host=host, query=query, limit=limit, offset=offset
        )
        return {"data": items}
    session = _active_session(request)
    allowed = await service.list(
        status="active", kind=kind, host=host, query=query, limit=500, offset=0
    )
    visible = [
        item
        for item in allowed
        if item["kind"] != "target_fact" or (session is not None and item["session"] == session)
    ]
    return {"data": visible[offset : offset + limit]}


@router.get("/recall")
async def recall_lessons(
    request: Request,
    query: str = Query(default="", max_length=512),
    run_id: str | None = Query(default=None, max_length=64),
    task_id: str | None = Query(default=None, max_length=64),
    limit: int = Query(default=10, ge=1, le=10),
) -> dict[str, Any]:
    """Active lessons visible to the active session for *query* (at most 10).

    The session comes from the ``SessionManager``, never from the query: with
    no active session, a ``target_fact`` is never returned. Records the use
    against ``run_id``/``task_id`` (the spec's "registrar qué lecciones usó la
    tarea").
    """
    service = _resolve_lesson_service(request)
    items = await service.recall(
        query=query,
        session=_active_session(request),
        run_id=run_id,
        task_id=task_id,
        limit=limit,
        record=True,
    )
    return {"data": items}


@router.post("", status_code=201)
async def propose_lesson(
    request: Request,
    body: LessonProposeRequest,
    _shape: None = Depends(_prevalidated_body(LessonProposeRequest)),
) -> dict[str, Any]:
    """Propose a lesson: always born ``proposed`` (D7).

    The agent scope can propose (it is how the agent remembers), a person
    with ``full`` approves through ``POST /{id}/activate``. The refusal
    (secret, hidden characters, in-scope host, ``target_fact`` without
    host/session) is the service's ``422``. The session of a ``target_fact``
    is the active one, never a body field.
    """
    service = _resolve_lesson_service(request)
    try:
        row = await service.propose(
            kind=body.kind,
            text=body.text,
            tags=" ".join(body.tags),
            host=body.host,
            session=_active_session(request),
            source_run=body.source_run,
            source_task=body.source_task,
            author=body.author,
            scope=_current_scope(request),
        )
    except LessonValidationError as exc:
        raise _refusal(exc) from None
    return lesson_from_row(row)


@router.get("/{lesson_id}")
async def get_lesson(request: Request, lesson_id: int) -> dict[str, Any]:
    """One lesson plus its uses (``404`` when unknown or not visible to ``agent``)."""
    service = _resolve_lesson_service(request)
    try:
        item = await service.get(lesson_id)
    except LessonNotFound as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    if not _is_full(request):
        session = _active_session(request)
        visible = item["status"] == "active" and (
            item["kind"] != "target_fact" or (session is not None and item["session"] == session)
        )
        if not visible:
            raise HTTPException(status_code=404, detail="Lesson not found")
    return item


@router.patch("/{lesson_id}")
async def edit_lesson(
    request: Request,
    lesson_id: int,
    body: LessonEditRequest,
    _shape: None = Depends(_prevalidated_body(LessonEditRequest)),
    _full: None = Depends(require_scope(_FULL)),
) -> dict[str, Any]:
    """Edit a lesson's text/tags/kind/host; re-validated before writing."""
    if not body.has_field():
        raise HTTPException(status_code=422, detail="No editable field in the request body")
    service = _resolve_lesson_service(request)
    tags = " ".join(body.tags) if body.tags is not None else None
    try:
        return await service.edit(
            lesson_id,
            text=body.text,
            tags=tags,
            kind=body.kind,
            host=body.host,
            session=_active_session(request),
            scope=_current_scope(request),
        )
    except LessonNotFound as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except LessonValidationError as exc:
        raise _refusal(exc) from None


@router.post("/{lesson_id}/activate")
async def activate_lesson(
    request: Request,
    lesson_id: int,
    _full: None = Depends(require_scope(_FULL)),
) -> dict[str, Any]:
    """Approve a ``proposed`` lesson (D7: only a ``full`` token reaches here)."""
    service = _resolve_lesson_service(request)
    try:
        return await service.activate(lesson_id, scope=_current_scope(request))
    except LessonNotFound as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except LessonValidationError as exc:
        raise _refusal(exc) from None


@router.post("/{lesson_id}/archive")
async def archive_lesson(
    request: Request,
    lesson_id: int,
    _full: None = Depends(require_scope(_FULL)),
) -> dict[str, Any]:
    """Archive a lesson: it leaves recall and the digest for good."""
    service = _resolve_lesson_service(request)
    try:
        return await service.archive(lesson_id)
    except LessonNotFound as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.delete("/{lesson_id}", status_code=204)
async def delete_lesson(
    request: Request,
    lesson_id: int,
    _full: None = Depends(require_scope(_FULL)),
) -> Response:
    """Delete a lesson and its uses (``204``, or ``404`` if unknown)."""
    service = _resolve_lesson_service(request)
    try:
        await service.delete(lesson_id)
    except LessonNotFound as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return Response(status_code=204)
