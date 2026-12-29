"""Worker status aggregation: what is actively working right now.

Answers "which workers (scanners, crawler, proxy, auto-scan) are running and
what have they done recently" — a single endpoint for the UI status strip.
"""

import logging
from typing import Any

from fastapi import APIRouter, Request
from pydantic import BaseModel, ConfigDict, Field

from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.services.session.target_policy import (
    TARGET_SCOPE_OFF,
    build_target_blocked_message,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1", tags=["workers"])


class ActiveTask(BaseModel):
    model_config = ConfigDict(extra="allow")

    id: str = ""
    type: str = ""
    status: str = ""
    progress: int = 0
    total: int = 0
    created_at: str | None = None


class CrawlerJob(BaseModel):
    model_config = ConfigDict(extra="allow")

    id: Any = None
    type: str = ""
    status: str = ""
    created_at: str | None = None


class AutoScanBatchOut(BaseModel):
    model_config = ConfigDict(extra="allow")

    batch_id: str | None = None
    flows: int = 0
    findings: int = 0
    duration_ms: float = 0.0


class AutoScanStatus(BaseModel):
    model_config = ConfigDict(extra="allow")

    running: bool = False
    active: AutoScanBatchOut | None = None
    last: AutoScanBatchOut | None = None


class ProxyStatus(BaseModel):
    model_config = ConfigDict(extra="allow")

    running: bool = False
    port: int | None = None
    capture_enabled: bool = False


class WorkersResponse(BaseModel):
    model_config = ConfigDict(extra="allow")

    tasks: list[ActiveTask] = Field(default_factory=list)
    crawler_jobs: list[CrawlerJob] = Field(default_factory=list)
    autoscan: AutoScanStatus = Field(default_factory=AutoScanStatus)
    proxy: ProxyStatus = Field(default_factory=ProxyStatus)
    #: Cumulative flows that never reached a scanner because its bounded
    #: ``flow`` queue was full, per scanner (``{scanner: count}``). A scanner
    #: absent from the map has dropped none since the process started.
    dropped_flows: dict[str, int] = Field(
        default_factory=dict,
        description=(
            "Cumulative flows dropped before reaching a scanner because its "
            "queue was full (scanner name -> dropped flow deliveries). A "
            "scanner not listed has dropped none."
        ),
    )
    #: Same verdict (and same sentence) as ``GET /sessions/scope``: the strip
    #: shows the auto-scan as paused with this reason instead of "idle".
    active_scan_allowed: bool = Field(
        default=True,
        description=(
            "Whether automatically captured traffic is delivered to the active "
            "scanners. Same verdict as GET /sessions/scope."
        ),
    )
    active_scan_blocked_reason: str | None = Field(
        default=None,
        description="Why the auto-scan is paused, ready to display; null when allowed.",
    )
    #: Target policy for anything that generates traffic on its own (crawler,
    #: bruteforce). Same gate the two start endpoints enforce before creating
    #: a job; the Web UI disables «Start» and shows ``crawl_blocked_reason``.
    crawl_allowed: bool = Field(
        default=True,
        description=(
            "Whether crawl/bruteforce jobs may start at all: the scope must "
            "be on with at least one include rule. Per-URL checks still "
            "happen at request time (422 lists the offending URLs)."
        ),
    )
    crawl_blocked_reason: str | None = Field(
        default=None,
        description="Why crawl/bruteforce cannot start, ready to display; null when allowed.",
    )


def _active_scan_status(session_manager) -> tuple[bool, str | None]:
    """Return ``(allowed, reason)`` for the auto-scan from the session scope.

    Defensive on purpose (API edge): an app with no session manager or one
    wired to a stand-in must not turn into a 500 on a status endpoint. When the
    scope cannot be read, nothing is claimed to be blocked.
    """
    scope = getattr(session_manager, "scope", None)
    if not isinstance(scope, ScopeConfig):
        # No manager, no scope, or a stand-in: claim nothing rather than ship
        # mock values through Pydantic (that used to 500 this endpoint).
        return True, None
    try:
        return bool(scope.active_scan_allowed()), scope.active_scan_blocked_reason()
    except (AttributeError, TypeError) as exc:
        logger.warning("workers: could not read the scope: %s", exc)
        return True, None


def _crawl_policy_status(session_manager) -> tuple[bool, str | None]:
    """Return ``(allowed, reason)`` for starting crawl/bruteforce jobs.

    The global gate of the target policy (:meth:`ScopeConfig.target_gate_code`)
    plus its generic sentence; per-URL verdicts belong to the request itself
    (the start endpoints answer 422 with the offending URLs).

    Fail-closed where the gate is: no session manager at all claims nothing
    is blocked (same defensive edge as :func:`_active_scan_status`; the start
    endpoints fail earlier on storage), but a scope present yet not a real
    ``ScopeConfig`` cannot be asked for a verdict — the start endpoints
    refuse those with ``409``, so the status refuses too instead of showing
    an enabled «Start» that always errors.
    """
    scope = getattr(session_manager, "scope", None)
    if session_manager is None or scope is None:
        return True, None
    if not isinstance(scope, ScopeConfig):
        logger.warning("workers: scope is not a ScopeConfig; refusing crawl")
        return False, build_target_blocked_message(TARGET_SCOPE_OFF)
    code = scope.target_gate_code()
    if code is None:
        return True, None
    return False, build_target_blocked_message(code)


def _active_task_store(request: Request, session_manager) -> Any:
    """Task store of the session that is active now.

    ``SessionManager`` replaces ``task_store`` on every session switch; the one
    captured on ``app.state`` at startup belongs to the session the process
    booted with and is only a fallback when there is no session manager.
    """
    if session_manager is not None:
        return getattr(session_manager, "task_store", None)
    return getattr(request.app.state, "task_store", None)


@router.get("/workers", response_model=WorkersResponse)
async def workers_status(request: Request):
    tasks: list[ActiveTask] = []
    sm = getattr(request.app.state, "session_manager", None)
    store = _active_task_store(request, sm)
    if store is not None:
        try:
            session_name = getattr(sm, "active_name", None) or ""
            rows = await store.list(task_type=None, limit=50, session_name=session_name)
            for t in rows:
                if t.get("status") in ("running", "queued"):
                    tasks.append(ActiveTask(**{k: t.get(k) for k in ActiveTask.model_fields if k in t}))
        except Exception as exc:
            logger.warning("workers: task listing failed: %s", exc)

    crawler_jobs: list[CrawlerJob] = []
    crawler = getattr(request.app.state, "crawler_process", None)
    if crawler is not None:
        try:
            if sm is not None:
                engine = sm.get_crawler_engine() if hasattr(sm, "get_crawler_engine") else None
                if engine is not None:
                    from pwnproxy.services.crawler.storage import JobStorage

                    storage = JobStorage(engine)
                    active = await storage.list_active()
                    for j in active:
                        crawler_jobs.append(CrawlerJob(**{k: j.get(k) for k in CrawlerJob.model_fields if k in j}))
        except Exception as exc:
            logger.warning("workers: crawler job listing failed: %s", exc)

    autoscan = AutoScanStatus()
    tracker = getattr(request.app.state, "autoscan_tracker", None)
    if tracker is not None:
        try:
            st = tracker.status()
            autoscan = AutoScanStatus(
                running=bool(st.get("running")),
                active=AutoScanBatchOut(**st["active"]) if st.get("active") else None,
                last=AutoScanBatchOut(**st["last"]) if st.get("last") else None,
            )
        except Exception as exc:
            logger.warning("workers: autoscan status failed: %s", exc)

    proxy = ProxyStatus()
    if sm is not None:
        pe = sm.get_proxy_engine()
        if pe is not None:
            proxy = ProxyStatus(
                running=bool(getattr(pe, "running", False)),
                port=getattr(sm.proxy_config, "port", None),
                capture_enabled=bool(getattr(sm.proxy_config, "capture_enabled", False)),
            )

    dropped_flows: dict[str, int] = {}
    loader = getattr(request.app.state, "plugin_loader", None)
    if loader is not None:
        try:
            counts_by_scanner = loader.dropped_flows_by_scanner()
            if isinstance(counts_by_scanner, dict):
                dropped_flows = {
                    str(name): int(count)
                    for name, count in counts_by_scanner.items()
                    if int(count) > 0
                }
        except Exception as exc:
            logger.warning("workers: dropped flow counters failed: %s", exc)

    active_scan_allowed, active_scan_blocked_reason = _active_scan_status(sm)
    crawl_allowed, crawl_blocked_reason = _crawl_policy_status(sm)

    return WorkersResponse(
        tasks=tasks,
        crawler_jobs=crawler_jobs,
        autoscan=autoscan,
        proxy=proxy,
        dropped_flows=dropped_flows,
        active_scan_allowed=active_scan_allowed,
        active_scan_blocked_reason=active_scan_blocked_reason,
        crawl_allowed=crawl_allowed,
        crawl_blocked_reason=crawl_blocked_reason,
    )
