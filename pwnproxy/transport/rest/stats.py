"""Counts for the dashboard, read from the session databases.

``GET /api/v1/stats/summary`` is the one place the Dashboard takes its
numbers from. Every figure is a real ``COUNT(*)`` over the whole session:
before this endpoint the cards were fed by the length of a page capped at
200 flows and 500 findings, so a session with more rows showed a ceiling,
and a breakdown filtered in the browser counted only that page.

A database failure is a ``503`` with a fixed detail. The exception text
stays in the server log: it can carry SQL, file paths and column names
that mean nothing to a person and must never reach the browser.
"""

import logging

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from pwnproxy.shared.db import FlowRecord
from pwnproxy.shared.findings.storage import FindingORM

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1", tags=["stats"])

#: Body of the ``503``: nothing about the failed query leaves the server.
STATS_UNAVAILABLE_DETAIL = "Stats are unavailable"

#: Order the severity breakdown is served in: the five levels the UI knows,
#: then any other stored value alphabetically (``none`` from a CVSS score of
#: 0.0, ``unknown`` for a NULL severity). A value the code has never seen is
#: counted under its own name, never dropped: the parts always add up to the
#: total.
KNOWN_SEVERITIES = ("critical", "high", "medium", "low", "info")

#: Key for rows whose severity is NULL or empty (legacy databases).
UNKNOWN_SEVERITY = "unknown"


class ScannerFindings(BaseModel):
    """Findings produced by one scanner."""

    scanner: str
    count: int


class StatsSummaryResponse(BaseModel):
    flow_count: int = 0
    finding_count: int = 0
    findings_by_severity: dict[str, int] = Field(default_factory=dict)
    #: Ordered: most findings first, then scanner name ascending, so ties
    #: always come out in the same order.
    findings_by_scanner: list[ScannerFindings] = Field(default_factory=list)


def _severity_key(value: object) -> str:
    return value if isinstance(value, str) and value else UNKNOWN_SEVERITY


def _severity_sort_key(value: str) -> tuple[int, str]:
    try:
        return (KNOWN_SEVERITIES.index(value), "")
    except ValueError:
        return (len(KNOWN_SEVERITIES), value)


@router.get("/stats/summary", response_model=StatsSummaryResponse)
async def get_stats_summary(request: Request) -> StatsSummaryResponse:
    """Whole-session counts: flows, findings, and findings split two ways."""
    try:
        manager = request.app.state.session_manager
        traffic_factory = async_sessionmaker(
            manager.get_traffic_engine(), class_=AsyncSession, expire_on_commit=False
        )
        scanner_factory = async_sessionmaker(
            manager.get_scanner_engine(), class_=AsyncSession, expire_on_commit=False
        )
        async with traffic_factory() as session:
            flow_count = int(
                (await session.execute(select(func.count(FlowRecord.id)))).scalar() or 0
            )
        async with scanner_factory() as session:
            finding_count = int(
                (await session.execute(select(func.count(FindingORM.id)))).scalar() or 0
            )
            severity_rows = (
                await session.execute(
                    select(FindingORM.severity, func.count(FindingORM.id)).group_by(
                        FindingORM.severity
                    )
                )
            ).all()
            scanner_rows = (
                await session.execute(
                    select(FindingORM.scanner, func.count(FindingORM.id))
                    .group_by(FindingORM.scanner)
                    .order_by(func.count(FindingORM.id).desc(), FindingORM.scanner.asc())
                )
            ).all()
    except Exception:
        logger.exception("Could not read the session counts")
        raise HTTPException(status_code=503, detail=STATS_UNAVAILABLE_DETAIL) from None

    by_severity: dict[str, int] = {}
    for severity, count in severity_rows:
        key = _severity_key(severity)
        by_severity[key] = by_severity.get(key, 0) + int(count)

    ordered_severity = dict(
        sorted(by_severity.items(), key=lambda item: _severity_sort_key(item[0]))
    )
    return StatsSummaryResponse(
        flow_count=flow_count,
        finding_count=finding_count,
        findings_by_severity=ordered_severity,
        findings_by_scanner=[
            ScannerFindings(scanner=str(scanner), count=int(count))
            for scanner, count in scanner_rows
        ],
    )
