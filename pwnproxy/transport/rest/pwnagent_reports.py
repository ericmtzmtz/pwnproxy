"""REST surface of the saved reports (D13 "Informes guardados", contract v1).

Four routes under ``/api/v1/pwnagent/reports`` over the ACTIVE session's
``hunt.db`` (the same database as the work board and the pwnagent service
already use, D1):

* ``POST /`` -- ``201 {id, version, series_id}``: the ``save_report`` tool's
  write route (required ``run_id``, ``task_id``, ``agent``).
* ``GET /`` -- ``{"items": [Resumen], "total": n}``, newest first, only the
  latest version of each series. ``limit`` 1..200 (default 50), ``offset`` >= 0.
* ``GET /{id}`` -- the Resumen plus ``markdown`` and
  ``versions: [{id, version, created_at}]``.
* ``GET /{id}/download`` -- the raw Markdown as an attachment named
  ``pwnagent-report-<id>.md`` (``text/markdown; charset=utf-8``, nosniff).

Scope and session rules (same as the siblings ``pwnagent_lessons`` and
``pwnagent``):

* Reads accept any token: the only two scopes pwnproxy has are ``agent`` and
  ``full``, so "any token" is "either of the two".
* The session is always the ACTIVE one of the ``SessionManager``, never a
  request field; without one the routes answer ``409``; a report that does not
  exist in the active session is ``404``.
"""

from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, Field

from pwnproxy.services.pwnagent.reports import (
    ReportNotFound,
    ReportRefusal,
    ReportService,
    ReportVersionExists,
)
from pwnproxy.shared.findings.storage import FindingStorage
from pwnproxy.transport.rest.agents import _prevalidated_body
from pwnproxy.transport.rest.cartographer import _resolve_session

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1/pwnagent/reports", tags=["pwnagent"])

_NO_ENGINE_DETAIL = "Pwnagent storage engine not available"

#: The download's media type and attachment name template (contract v1).
MARKDOWN_MEDIA_TYPE = "text/markdown; charset=utf-8"
DOWNLOAD_FILENAME = "pwnagent-report-{report_id}.md"


class ReportCreateRequest(BaseModel):
    """Body of ``POST /`` (the ``save_report`` tool's write route).

    Authorship (``run_id``, ``task_id``, ``agent``) is the loop's own context,
    never a model field: the tool fills it from ``ToolContext``. The session is
    the active one the server knows about, never a body field.
    """

    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=1, max_length=512)
    # No ``max_length`` here: the cap is measured in UTF-8 BYTES and refused
    # by the service with its own message (a character cap would let 2-byte
    # text through and answer the wrong error).
    markdown: str = Field(min_length=1)
    finding_ids: list[int] = Field(default_factory=list, max_length=500)
    replaces_report_id: int | None = Field(default=None, ge=1)
    # Authorship is required and non-empty: the service checks it against the
    # real task of the active session (no taskless save).
    run_id: str = Field(min_length=1, max_length=64)
    task_id: str = Field(min_length=1, max_length=64)
    agent: str = Field(min_length=1, max_length=64)


def _resolve_report_service(request: Request) -> ReportService:
    """The report service over the active session's ``hunt.db`` engine.

    Mirrors :func:`pwnproxy.transport.rest.pwnagent._resolve_pwnagent_context`:
    the session's ``hunt.db`` engine first, ``app.state.hunt_engine`` as the
    no-manager fallback for route-level tests. The findings store (the
    session's scanner DB) is passed when the app exposes one so ``validation``
    is computed from the real triage state of the cited findings.

    Raises:
        HTTPException: ``409`` with no active session; ``503`` when the hunt
            engine is missing.
    """
    mgr, _session_name = _resolve_session(request)
    get_engine = getattr(mgr, "get_hunt_engine", None) if mgr is not None else None
    engine: Any = (
        get_engine()
        if callable(get_engine)
        else getattr(request.app.state, "hunt_engine", None)
    )
    if engine is None:
        raise HTTPException(status_code=503, detail=_NO_ENGINE_DETAIL)
    get_scanner = getattr(mgr, "get_scanner_engine", None) if mgr is not None else None
    scanner_engine: Any = None
    if callable(get_scanner):
        try:
            scanner_engine = get_scanner()
        except Exception:  # pragma: no cover - defensive: a broken scanner engine
            logger.warning("could not resolve the scanner engine for report validation", exc_info=True)
    findings = FindingStorage(scanner_engine) if scanner_engine is not None else None
    return ReportService(engine, findings_store=findings)


@router.post("", status_code=201)
async def save_report(
    request: Request,
    body: ReportCreateRequest,
    _shape: None = Depends(_prevalidated_body(ReportCreateRequest)),
) -> dict[str, Any]:
    """Save one report version (``save_report`` tool's write route, D13).

    Either token may save: ``agent`` is the specialist loop itself (the tool's
    caller) and ``full`` is a person. ``run_id``/``task_id``/``agent`` are
    validated by the service against the real task of the active session (a
    task that does not exist, belongs to another run, or whose role does not
    match is refused ``422``); the body cannot carry ``validation`` or secrets
    (``extra="forbid"``) and redaction always happens server-side. The refusal
    is the service's ``422`` (empty/over-cap body, unknown or cross-run
    ``replaces_report_id``, author mismatch, cited finding that does not
    exist); a concurrent save of the same series version is ``409``.
    """
    service = _resolve_report_service(request)
    await service.storage.create_table()
    try:
        saved = await service.save(
            title=body.title,
            markdown=body.markdown,
            finding_ids=body.finding_ids or None,
            replaces_report_id=body.replaces_report_id,
            run_id=body.run_id,
            task_id=body.task_id,
            agent=body.agent,
        )
    except ReportRefusal as exc:
        raise HTTPException(status_code=422, detail=exc.detail) from None
    except ReportNotFound as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ReportVersionExists as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return {
        "id": saved["id"],
        "version": saved["version"],
        "series_id": saved["series_id"],
    }


@router.get("")
async def list_reports(
    request: Request,
    run_id: str | None = Query(default=None, max_length=64),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    """List the latest version of every report of the active session."""
    service = _resolve_report_service(request)
    await service.prepare()
    return await service.list_latest(run_id=run_id, limit=limit, offset=offset)


@router.get("/{report_id}")
async def get_report(request: Request, report_id: int) -> dict[str, Any]:
    """One report (summary, full Markdown and its versions); ``404`` when unknown."""
    service = _resolve_report_service(request)
    await service.storage.create_table()
    try:
        return await service.get(report_id)
    except ReportNotFound as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/{report_id}/download")
async def download_report(request: Request, report_id: int) -> Response:
    """The report body as a Markdown attachment (``nosniff``, no HTML sniffing)."""
    service = _resolve_report_service(request)
    await service.storage.create_table()
    try:
        record = await service.download(report_id)
    except ReportNotFound as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return Response(
        content=record.markdown,
        media_type=MARKDOWN_MEDIA_TYPE,
        headers={
            "Content-Disposition": (
                f'attachment; filename="{DOWNLOAD_FILENAME.format(report_id=record.id)}"'
            ),
            "X-Content-Type-Options": "nosniff",
        },
    )


__all__ = ["DOWNLOAD_FILENAME", "MARKDOWN_MEDIA_TYPE", "router"]
