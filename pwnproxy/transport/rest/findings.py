import json
import logging
import re
from datetime import UTC, datetime
from typing import Any, Literal
from urllib.parse import urlsplit

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker
from sqlalchemy.orm import sessionmaker

from pwnproxy.shared.findings.events import PWNAGENT_FINDING_SOURCE, publish_stored_finding
from pwnproxy.shared.findings.storage import FindingORM, public_row_dict

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1", tags=["findings"])

VALID_TRIAGE_VERDICTS = ("true_positive", "false_positive")

#: Same vocabulary the scanners use; anything else is a client bug, not a finding.
SEVERITIES = ("low", "medium", "high", "critical")
CONFIDENCES = ("tentative", "inferred", "confirmed")
#: Anti-garbage caps (D9): a local process must not be able to inflate the
#: session database with one request.
MAX_EVIDENCE_CHARS = 65_536
MAX_JSON_BYTES = 65_536
MAX_URL_CHARS = 8_192


def _severity_clause(severity: str | None) -> list:
    if not severity:
        return []
    return [s.strip() for s in severity.split(",") if s.strip()]


def _apply_filters(query, scanner: str | None = None, severity: str | None = None,
                   verdict: str | None = None):
    if scanner:
        query = query.where(FindingORM.scanner == scanner)
    levels = _severity_clause(severity)
    if levels:
        query = query.where(FindingORM.severity.in_(levels))
    if verdict:
        query = query.where(FindingORM.triage_verdict == verdict)
    return query


class TriageFeedback(BaseModel):
    verdict: str
    reason: str | None = None


class FindingsListResponse(BaseModel):
    model_config = ConfigDict(extra="allow")

    items: list[dict[str, Any]] = Field(default_factory=list)
    total: int = 0
    page: int = 1
    per_page: int = 20


class TriageFeedbackResponse(BaseModel):
    model_config = ConfigDict(extra="allow")

    ok: bool = True
    finding: dict[str, Any] = Field(default_factory=dict)


class FindingCvssUpdate(BaseModel):
    """Body of ``PATCH /findings/{finding_id}/cvss`` (D18).

    The score is NOT recomputed from the vector: the vector must carry a
    ``CVSS:3.x/`` prefix and the score must lie in ``[0.0, 10.0]``; both are
    stored exactly as sent and severity is derived from the score.
    """

    model_config = ConfigDict(extra="forbid")

    cvss_vector: str = Field(min_length=1, max_length=512)
    cvss_score: float = Field(ge=0.0, le=10.0)

    @field_validator("cvss_vector")
    @classmethod
    def _valid_vector(cls, value: str) -> str:
        """Reject anything that is not a CVSS v3 vector string (``422``)."""
        if not re.match(r"^CVSS:3\.[01]/", value):
            raise ValueError("cvss_vector must start with 'CVSS:3.0/' or 'CVSS:3.1/'")
        return value


class FindingCvssResponse(BaseModel):
    model_config = ConfigDict(extra="allow")

    ok: bool = True
    finding: dict[str, Any] = Field(default_factory=dict)


def cvss_severity_for_score(score: float) -> str:
    """CVSS 3.x qualitative rating band for a base score (D18).

    Standard bands: ``0.0`` → ``none``, ``0.1-3.9`` → ``low``,
    ``4.0-6.9`` → ``medium``, ``7.0-8.9`` → ``high``, ``9.0-10.0`` →
    ``critical``. Range comparisons only — no CVSS formula is evaluated.
    """
    if score == 0.0:
        return "none"
    if score < 4.0:
        return "low"
    if score < 7.0:
        return "medium"
    if score < 9.0:
        return "high"
    return "critical"


class FindingCreate(BaseModel):
    """A finding published by an external producer (a plugin, the premium UI).

    The ten obligatory fields are exactly the ones ``Finding`` has no default
    for; ``timestamp``, ``extra``, ``request_data`` and ``response_data`` are
    optional (the finding's triggering request and the bounded response that
    evidenced it). Unknown fields are rejected (``extra="forbid"``) so a typo
    cannot slip into the session database as a silently ignored column.
    """

    model_config = ConfigDict(extra="forbid")

    scanner: str = Field(min_length=1, max_length=255)
    url: str = Field(min_length=1, max_length=MAX_URL_CHARS)
    method: str = Field(min_length=1, max_length=10)
    param_name: str = Field(min_length=1, max_length=255)
    param_location: str = Field(min_length=1, max_length=50)
    technique: str
    severity: Literal["low", "medium", "high", "critical"]
    confidence: Literal["tentative", "inferred", "confirmed"]
    payload: str = Field(max_length=MAX_EVIDENCE_CHARS)
    evidence: str = Field(max_length=MAX_EVIDENCE_CHARS)
    timestamp: datetime | None = None
    extra: dict[str, Any] = Field(default_factory=dict)
    request_data: dict[str, Any] | None = None
    response_data: dict[str, Any] | None = None

    @field_validator("method")
    @classmethod
    def _upper_method(cls, value: str) -> str:
        """Normalise the HTTP method: ``get`` and ``GET`` are the same finding."""
        return value.upper()

    @field_validator("extra", "request_data", "response_data")
    @classmethod
    def _bounded_json(cls, value: dict[str, Any] | None) -> dict[str, Any] | None:
        """Reject oversized JSON blobs (serialised size, not character count)."""
        if value is None:
            return value
        size = len(json.dumps(value, default=str, ensure_ascii=False).encode("utf-8"))
        if size > MAX_JSON_BYTES:
            raise ValueError(f"serialised JSON is {size} bytes (max {MAX_JSON_BYTES})")
        return value


class FindingCreateResponse(BaseModel):
    model_config = ConfigDict(extra="allow")

    id: int
    scanner: str
    session_id: str


def _known_scanner_names(request: Request) -> set[str]:
    """Names ``scanner`` may carry: the plugin catalog plus the reserved agent name.

    ``scanner`` is the key the UI and the reports filter and group by, so an
    unknown name would create a column nobody can filter (D9). The live loader
    is preferred; a fresh catalog covers the endpoint being hit before the
    loader has discovered anything and the tests that run without one.

    ``pwnagent`` (:data:`PWNAGENT_FINDING_SOURCE`) is accepted as well and is
    **not** a plugin: a PwnAgent specialist that confirmed a finding is not in
    the catalog, and refusing its findings lost them. The model's own scanner
    name rides in ``extra["reported_scanner"]`` and the role in
    ``extra["reported_by"]`` (the agent tool sets both, server-side).
    """
    loader = getattr(request.app.state, "plugin_loader", None)
    names = {record.name for record in loader.catalog()} if loader is not None else set()
    if not names:
        from pwnproxy.plugins.core.catalog import discover_plugins

        names = {record.name for record in discover_plugins()}
    return names | {PWNAGENT_FINDING_SOURCE}


@router.post(
    "/findings",
    response_model=FindingCreateResponse,
    status_code=201,
    summary="Publish a finding from an external producer",
    responses={
        200: {"description": "The finding already existed: merged (equal-or-weaker repeat) or upgraded (stronger repeat). Body is the stored row plus 'duplicate': true; no event is published on a plain merge."},
        409: {"description": "No active session"},
        422: {"description": "Invalid body, or scanner not in the plugin catalog (or 'pwnagent')"},
        500: {"description": "The finding could not be stored; the body is the fixed detail 'could not save finding' (nothing is published)"},
    },
)
async def create_finding(payload: FindingCreate, request: Request):
    """Publish a finding from an external producer.

    Same path as an internal scanner finding: ``FindingStorage.save_or_merge``
    persists the row (deduplicated by fingerprint, which fires the triage
    callback only for ``created``/``upgraded``) and only **after** a successful
    save the row is announced on the ``finding.stored`` channel — the one
    ``/ws/findings`` and ``/ws/events`` forward — and, for plugins that declare
    ``consumes=["finding"]``, on the raw ``finding`` channel as before.

    A new logical finding answers ``201 {"id", "scanner", "session_id"}`` (the
    historical shape) and publishes both channels. An **equal-or-weaker repeat**
    merges into the existing row: ``200`` with the stored row plus
    ``"duplicate": true`` and **no event at all** (repeats must not flood the
    UI). A **stronger repeat** upgrades the row in place and answers ``200``
    with the row, ``"duplicate": true`` and the events carry the same id
    tagged ``"updated": true`` so clients replace instead of append.

    ``scanner`` must be a name in the plugin catalog or the reserved
    :data:`PWNAGENT_FINDING_SOURCE` used by PwnAgent specialists (``422``
    otherwise, with a pointer to ``GET /api/v1/plugins``); no active session is a ``409`` (writing
    into the default ``~/.pwnproxy/scanner_results.db`` would leave a file with
    no owner); a storage failure is a ``500`` with a fixed message (the
    exception goes to the log only) and publishes nothing.

    A finding saved for the first time (``outcome == "created"``) by
    :data:`PWNAGENT_FINDING_SOURCE` also records one ``finding_created``
    notification row in the session's ``hunt.db`` outbox (severity, host and
    technique only; never the URL, payload or evidence); the worker's delivery
    sweep sends it. A notice failure is logged and never breaks the answer.

    Security: the whole API has no authentication. It binds to ``127.0.0.1`` by
    default; exposing it outside the machine turns this endpoint into a way to
    inject findings. Body and catalog validation reduce garbage, they are not
    access control.
    """
    session_manager = getattr(request.app.state, "session_manager", None)
    session_id = getattr(session_manager, "active_name", None) if session_manager is not None else None
    if not session_id:
        raise HTTPException(status_code=409, detail="no active session")

    if payload.scanner not in _known_scanner_names(request):
        raise HTTPException(
            status_code=422,
            detail=(
                f"unknown scanner '{payload.scanner}': it is not in the plugin catalog "
                "(see GET /api/v1/plugins)"
            ),
        )

    from pwnproxy.plugins.core.base import Finding
    from pwnproxy.shared.findings.storage import FindingStorage

    finding = Finding(
        scanner=payload.scanner,
        url=payload.url,
        method=payload.method,
        param_name=payload.param_name,
        param_location=payload.param_location,
        technique=payload.technique,
        severity=payload.severity,
        confidence=payload.confidence,
        payload=payload.payload,
        evidence=payload.evidence,
        timestamp=payload.timestamp or datetime.now(UTC),
        extra=dict(payload.extra or {}),
        request_data=payload.request_data,
        response_data=payload.response_data,
    )

    storage = FindingStorage(session_manager.get_scanner_engine())
    try:
        result = await storage.save_or_merge(finding)
    except Exception as exc:  # storage is the boundary: no row, no event, 500
        logger.warning("could not persist finding from '%s': %s", payload.scanner, exc)
        raise HTTPException(status_code=500, detail="could not save finding") from exc

    duplicate = result.outcome != "created"
    if result.outcome == "merged":
        # Equal-or-weaker repeat: counters moved, the UI already has this row.
        return JSONResponse(
            status_code=200,
            content=await _duplicate_body(storage, result.id, payload.scanner, session_id),
        )

    row = await storage.get(result.id)
    if row is None:  # saved but unreadable: announce what we know, never fail
        logger.warning("saved finding %s could not be re-read; announcing a partial row", result.id)
        row = {"id": result.id, "scanner": finding.scanner, "url": finding.url}

    hook_bus = getattr(request.app.state, "hook_bus", None)
    if hook_bus is not None:
        # Raw channel (historical contract): plugins with ``consumes=["finding"]``
        # receive the stored row, and the loader's storage consumer skips it
        # because it already carries ``id`` (no second row).
        try:
            hook_bus.publish("finding", {**row, "session_id": session_id})
        except Exception:  # a dead subscriber must not fail a persisted finding
            logger.debug("could not publish the finding event", exc_info=True)
    # Stored channel: the only one the WebSocket relays read, so the UI gets the
    # row exactly once even when no plugin consumes findings. Upgrades reuse the
    # same id tagged ``updated`` so clients replace the row they already show.
    publish_stored_finding(
        hook_bus, row, session_id, updated=result.outcome == "upgraded",
    )

    if duplicate:
        return JSONResponse(
            status_code=200,
            content=await _duplicate_body(storage, result.id, payload.scanner, session_id, outcome=result.outcome),
        )

    if payload.scanner == PWNAGENT_FINDING_SOURCE and result.outcome == "created":
        await _notice_new_finding(
            request,
            finding_id=result.id,
            severity=payload.severity,
            url=finding.url,
            technique=payload.technique,
        )

    return {"id": result.id, "scanner": payload.scanner, "session_id": session_id}


async def _notice_new_finding(
    request: Request, *, finding_id: int, severity: str, url: str, technique: str
) -> None:
    """Record one ``finding_created`` outbox row in the session's ``hunt.db``.

    The outbox lives in ``hunt.db`` (not ``scanner_results.db``): the row is
    inserted in a session of the hunt engine and committed here, and the
    worker's delivery sweep sends it later. Only the host goes out (never the
    full URL). Best effort: any failure is logged and never breaks the 201.
    """
    from pwnproxy.services.pwnagent.notifications import notify_finding_created

    try:
        session_manager = getattr(request.app.state, "session_manager", None)
        get_engine = getattr(session_manager, "get_hunt_engine", None) if session_manager is not None else None
        engine: Any = get_engine() if callable(get_engine) else getattr(request.app.state, "hunt_engine", None)
        if not isinstance(engine, AsyncEngine):
            return
        host = urlsplit(url).hostname or ""
        factory = async_sessionmaker(engine, expire_on_commit=False)
        async with factory() as session:
            await notify_finding_created(
                session,
                finding_id=finding_id,
                severity=severity,
                host=host,
                technique=technique,
            )
            await session.commit()
    except Exception as exc:  # a notice must never break a persisted finding
        logger.warning("could not record the finding_created notification: %s", exc)


async def _duplicate_body(storage, finding_id: int, scanner: str, session_id: str, outcome: str = "merged") -> dict:
    """Build the ``200`` body for a repeated finding: the stored row + flags.

    Datetime columns are rendered as ISO-8601 strings (the same shape
    ``GET /findings`` serialises through its response model).
    """
    row = await storage.get(finding_id) or {}
    body: dict[str, Any] = {
        **row,
        "id": finding_id,
        "scanner": scanner,
        "session_id": session_id,
        "duplicate": True,
        "outcome": outcome,
    }
    return {key: value.isoformat() if isinstance(value, datetime) else value for key, value in body.items()}


@router.patch("/findings/{finding_id}/feedback", response_model=TriageFeedbackResponse)
async def triage_feedback(finding_id: int, payload: TriageFeedback, request: Request):
    """Human triage verdict: overwrites any automatic one (method=human) + history row."""
    if payload.verdict not in VALID_TRIAGE_VERDICTS:
        raise HTTPException(status_code=422, detail=f"verdict must be one of {VALID_TRIAGE_VERDICTS}")
    pipeline = getattr(request.app.state, "triage_pipeline", None)
    try:
        if pipeline is not None:
            updated = await pipeline.handle_human_feedback(finding_id, payload.verdict, payload.reason)
        else:
            from pwnproxy.shared.findings.storage import FindingStorage
            updated = await FindingStorage(request.app.state.session_manager.get_scanner_engine()).set_triage(
                finding_id, verdict=payload.verdict, method="human",
                score=None, reason=payload.reason or "human_review",
            )
    except Exception as exc:
        logger.warning("triage feedback failed: %s", exc)
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    if updated is None:
        raise HTTPException(status_code=404, detail="Finding not found")
    # Publish only when no pipeline handled it: TriagePipeline._set already
    # emits triage.updated on the same hook_bus (avoid duplicate WS events).
    if pipeline is None or getattr(pipeline, "hook_bus", None) is None:
        hook_bus = request.app.state.hook_bus
        if hook_bus:
            try:
                triage_payload: dict = {
                    "finding_id": finding_id,
                    "verdict": payload.verdict,
                    "method": "human",
                    "score": updated.get("triage_score"),
                    "reason": updated.get("triage_reason"),
                }
                sm = getattr(request.app.state, "session_manager", None)
                sid = getattr(sm, "active_name", None) if sm else None
                if sid:
                    triage_payload["session_id"] = sid
                hook_bus.publish("triage.updated", triage_payload)
            except Exception:
                logger.debug("could not publish triage.updated", exc_info=True)
    return {"ok": True, "finding": updated}


@router.patch("/findings/{finding_id}/cvss", response_model=FindingCvssResponse)
async def set_finding_cvss(finding_id: int, payload: FindingCvssUpdate, request: Request):
    """Record the CVSS assessment of one finding (D18).

    Body ``{"cvss_vector": str, "cvss_score": float}``: the vector must match
    ``^CVSS:3\\.[01]/`` and the score must lie in ``[0.0, 10.0]`` (``422``
    otherwise); both are stored as sent and ``cvss_severity`` is derived from
    the score by :func:`cvss_severity_for_score`. ``404`` when the finding
    does not exist. Mirrors ``/findings/{id}/feedback`` (same storage, same
    ``{"ok", "finding"}`` response shape).
    """
    from pwnproxy.shared.findings.storage import FindingStorage

    storage = FindingStorage(request.app.state.session_manager.get_scanner_engine())
    updated = await storage.set_cvss(
        finding_id,
        cvss_vector=payload.cvss_vector,
        cvss_score=payload.cvss_score,
        cvss_severity=cvss_severity_for_score(payload.cvss_score),
    )
    if updated is None:
        raise HTTPException(status_code=404, detail="Finding not found")
    return {"ok": True, "finding": updated}


async def _export_lines(storage):
    async for row in storage.iter_all():
        features = {}
        extra = row.get("extra") or {}
        if isinstance(extra, dict):
            features = extra.get("triage_features") or {}
        yield json.dumps({
            "id": row.get("id"),
            "scanner": row.get("scanner"),
            "url": row.get("url"),
            "method": row.get("method"),
            "param_name": row.get("param_name"),
            "param_location": row.get("param_location"),
            "technique": row.get("technique"),
            "severity": row.get("severity"),
            "confidence": row.get("confidence"),
            "payload": row.get("payload"),
            "evidence": row.get("evidence"),
            "occurrences": row.get("occurrences", 1),
            "last_seen": row.get("last_seen"),
            "triage_score": row.get("triage_score"),
            "triage_verdict": row.get("triage_verdict"),
            "triage_method": row.get("triage_method"),
            "triage_reason": row.get("triage_reason"),
            "ground_truth": row.get("triage_verdict") if row.get("triage_method") == "human" else None,
            "features": features,
        }, default=str) + "\n"


@router.get("/findings/export-triage")
async def export_triage(request: Request, format: str = Query("jsonl", description="Export format (jsonl)")):
    """Stream every finding + full triage state as JSONL (training dataset)."""
    if format != "jsonl":
        raise HTTPException(status_code=422, detail="unsupported format (only 'jsonl')")
    from pwnproxy.shared.findings.storage import FindingStorage
    storage = FindingStorage(request.app.state.session_manager.get_scanner_engine())
    return StreamingResponse(
        _export_lines(storage),
        media_type="application/x-ndjson",
        headers={"Content-Disposition": 'attachment; filename="triage-dataset.jsonl"'},
    )


@router.get("/findings/{scanner_name}", response_model=FindingsListResponse)
async def get_findings(
    scanner_name: str,
    request: Request,
    page: int = Query(1, ge=1),
    per_page: int = Query(20, ge=1, le=500),
    severity: str | None = Query(None, description="Comma-separated severity levels"),
    verdict: str | None = Query(None, description="Triage verdict filter (true_positive|false_positive|uncertain)"),
):
    offset = (page - 1) * per_page
    engine = request.app.state.session_manager.get_scanner_engine()
    factory = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with factory() as session:
        try:
            count_q = _apply_filters(select(func.count(FindingORM.id)), scanner_name, severity, verdict)
            total = (await session.execute(count_q)).scalar() or 0

            sel_q = _apply_filters(select(FindingORM), scanner_name, severity, verdict)
            sel_q = sel_q.order_by(FindingORM.id.desc()).limit(per_page).offset(offset)
            result = await session.execute(sel_q)
            rows = result.scalars().all()
            items = [public_row_dict(r) for r in rows]
            return {"items": items, "total": total, "page": page, "per_page": per_page}
        except Exception as exc:
            logger.warning(f"Could not query findings: {exc}")
            return {"items": [], "total": 0, "page": page, "per_page": per_page}


@router.get("/findings", response_model=FindingsListResponse)
async def list_all_findings(
    request: Request,
    page: int = Query(1, ge=1),
    per_page: int = Query(20, ge=1, le=500),
    severity: str | None = Query(None, description="Comma-separated severity levels"),
    verdict: str | None = Query(None, description="Triage verdict filter (true_positive|false_positive|uncertain)"),
):
    offset = (page - 1) * per_page
    engine = request.app.state.session_manager.get_scanner_engine()
    factory = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with factory() as session:
        try:
            count_q = _apply_filters(select(func.count(FindingORM.id)), severity=severity, verdict=verdict)
            total = (await session.execute(count_q)).scalar() or 0

            sel_q = _apply_filters(select(FindingORM), severity=severity, verdict=verdict)
            sel_q = sel_q.order_by(FindingORM.id.desc()).limit(per_page).offset(offset)
            result = await session.execute(sel_q)
            rows = result.scalars().all()
            items = [public_row_dict(r) for r in rows]
            return {"items": items, "total": total, "page": page, "per_page": per_page}
        except Exception as exc:
            logger.warning(f"Could not query findings: {exc}")
            return {"items": [], "total": 0, "page": page, "per_page": per_page}


@router.delete("/findings", status_code=204)
async def delete_all_findings(request: Request, ids: str = Query(None, description="Comma-separated finding IDs to delete (batch); empty deletes all")):
    engine = request.app.state.session_manager.get_scanner_engine()
    factory = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with factory() as session:
        try:
            if ids:
                id_list = [int(x.strip()) for x in ids.split(",") if x.strip()]
                if id_list:
                    await session.execute(FindingORM.__table__.delete().where(FindingORM.id.in_(id_list)))
            else:
                await session.execute(FindingORM.__table__.delete())
            await session.commit()
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=f"Invalid ids: {exc}") from exc
        except Exception as exc:
            logger.warning(f"Could not delete findings: {exc}")


@router.delete("/findings/{finding_id}", status_code=204)
async def delete_finding(finding_id: int, request: Request):
    engine = request.app.state.session_manager.get_scanner_engine()
    factory = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with factory() as session:
        try:
            result = await session.execute(select(FindingORM).where(FindingORM.id == finding_id))
            record = result.scalar_one_or_none()
            if not record:
                raise HTTPException(status_code=404, detail="Finding not found")
            await session.delete(record)
            await session.commit()
        except HTTPException:
            raise
        except Exception as exc:
            logger.warning(f"Could not delete finding: {exc}")
            raise HTTPException(status_code=500, detail=str(exc)) from exc
