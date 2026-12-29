"""HTTP routes that trigger a scan on one flow.

Both routes run the requested scanners **on the live plugin loader** through
``PluginLoader.trigger_flow`` (in ``pwnproxy.plugins.core.loader``): the scan
runs in a tracked background task and the response returns immediately. The
flow is never published on the shared queue, so only the requested scanners
run and nothing else consumes the flow by accident. The exact wording of the
skipped/scanner contract lives in ``openspec/specs/scanner-filter``.
"""

import logging
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import sessionmaker

from pwnproxy.plugins.core.loader import (
    NoRunnableScannerError,
    UnknownScannersError,
)
from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.services.session.target_policy import (
    TARGET_SCOPE_OFF,
    build_target_blocked_message,
)
from pwnproxy.shared.db import FlowRecord
from pwnproxy.transport.rest.crawler import TargetBlockedDetail

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1", tags=["scanners"])


def _enforce_scan_target_gate(request: Request, url: str) -> None:
    """Refuse a trigger whose flow URL violates the scope policy (``409``).

    This is the target gate a scan runs before touching a target: the scope
    must be on with at least one include rule and the URL must be in scope.
    Unlike the crawler gate (which answers ``422`` for an out-of-scope seed)
    both refusals answer ``409`` with the structured :class:`TargetBlockedDetail`
    because a scan trigger has no seed list to correct: either the scope is
    closed or this flow is not allowed. Nothing has been launched when this
    raises.

    Args:
        request: FastAPI request, reads the live ``session_manager`` scope.
        url: URL the flow targets.

    Raises:
        HTTPException: ``409`` with ``{"reason", "message", "urls"}``.
    """
    sm = getattr(request.app.state, "session_manager", None)
    scope = getattr(sm, "scope", None) if sm is not None else None
    if not isinstance(scope, ScopeConfig):
        # Fail closed: an unreadable scope must not let a scan run.
        reason, blocked = TARGET_SCOPE_OFF, []
    else:
        reason, blocked = scope.targets_blocked([url])
    if reason is None:
        return
    message = build_target_blocked_message(reason, job="Scan", urls=blocked)
    raise HTTPException(
        status_code=409,
        detail=TargetBlockedDetail(
            reason=reason, message=message, urls=blocked
        ).model_dump(),
    )


class TriggerRequest(BaseModel):
    budget_ms: int | None = None
    flow_id: int
    scanners: list[str] = Field(
        default_factory=list,
        description=(
            "Scanner names to run. Empty means every enabled healthy scanner. "
            "Names accept case-insensitive input and '_' in place of '-'."
        ),
    )


class FlowTriggerRequest(BaseModel):
    budget_ms: int | None = None
    id: str
    method: str
    url: str
    request_headers: dict[str, str] = {}
    request_body: str | None = None
    status_code: int | None = None
    response_headers: dict[str, str] = {}
    response_body: str | None = None


class TriggerResponse(BaseModel):
    model_config = ConfigDict(extra="allow")

    status: str | None = None
    flow_id: Any = None
    scanners: list[str] = Field(
        default_factory=list,
        description="Canonical names of the scanners launched for this flow.",
    )
    skipped: dict[str, str] = Field(
        default_factory=dict,
        description="Requested scanners that did not run, mapped to the reason.",
    )


async def _launch(
    request: Request, flow, scanners: list[str] | None
):
    """Trigger ``scanners`` on the live loader or translate its errors."""
    loader = getattr(request.app.state, "plugin_loader", None)
    if loader is None:
        raise HTTPException(status_code=503, detail="Plugin loader not available")
    try:
        return await loader.trigger_flow(flow, scanners)
    except UnknownScannersError as exc:
        raise HTTPException(
            status_code=400,
            detail=f"Unknown scanner(s): {exc.unknown}. Available: {exc.available}",
        ) from exc
    except NoRunnableScannerError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.post("/scanners/trigger-flow", response_model=TriggerResponse)
async def trigger_scanners_for_flow(request: Request, body: FlowTriggerRequest):
    """Scan a flow supplied inline with every enabled healthy scanner.

    The response keeps ``status: "scanning"``; ``scanners`` lists what was
    launched and ``skipped`` explains the off/broken ones. Refuses with
    ``409`` before launching when the target gate rejects ``body.url`` or when
    no scanner can run.
    """
    hook_bus = request.app.state.hook_bus
    if hook_bus is None:
        raise HTTPException(status_code=503, detail="HookBus not available")
    _enforce_scan_target_gate(request, body.url)
    from pwnproxy.shared.models import Flow as FlowModel

    f = FlowModel(
        id=body.id,
        method=body.method,
        url=body.url,
        request_headers=body.request_headers,
        request_body=body.request_body.encode("utf-8") if body.request_body else None,
        status_code=body.status_code,
        response_headers=body.response_headers,
        response_body=body.response_body.encode("utf-8") if body.response_body else None,
    )
    outcome = await _launch(request, f, None)
    return {
        "status": "scanning",
        "flow_id": body.id,
        "scanners": outcome.scanners,
        "skipped": outcome.skipped,
    }


@router.post("/scanners/trigger", response_model=TriggerResponse)
async def trigger_scanners(request: Request, body: TriggerRequest):
    """Scan a captured flow with the requested scanners only.

    ``scanners`` empty/absent means every enabled healthy scanner. Unknown
    names answer ``400``, an out-of-scope flow or a request where no scanner
    can run answers ``409`` — all before anything is launched. See
    ``openspec/specs/scanner-filter``.
    """
    traffic_engine = request.app.state.session_manager.get_traffic_engine()
    traffic_factory = sessionmaker(traffic_engine, class_=AsyncSession, expire_on_commit=False)

    async with traffic_factory() as session:
        result = await session.execute(
            select(FlowRecord).where(FlowRecord.id == body.flow_id)
        )
        flow = result.scalar_one_or_none()

    if flow is None:
        raise HTTPException(status_code=404, detail=f"Flow {body.flow_id} not found")

    _enforce_scan_target_gate(request, flow.url)

    from pwnproxy.shared.models import Flow as FlowModel

    f = FlowModel(
        id=str(flow.id),
        method=flow.method,
        url=flow.url,
        request_headers=flow.request_headers or {},
        request_body=flow.request_body,
        status_code=flow.status_code,
        response_headers=flow.response_headers or {},
        response_body=flow.response_body,
    )
    outcome = await _launch(request, f, body.scanners)
    return {
        "status": "triggered",
        "flow_id": body.flow_id,
        "scanners": outcome.scanners,
        "skipped": outcome.skipped,
    }
