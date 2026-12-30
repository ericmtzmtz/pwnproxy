import logging
from typing import Any

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field

from pwnproxy.services.crawler.storage import ActiveJobConflict, JobStorage
from pwnproxy.services.crawler.wordlist import builtin_sizes, resolve_wordlist
from pwnproxy.services.jobs.lifecycle import JobLifecycle
from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.services.session.target_policy import (
    TARGET_JOB_LABELS,
    TARGET_OUT_OF_SCOPE,
    TARGET_SCOPE_OFF,
    build_target_blocked_message,
)
from pwnproxy.shared.bus.topics import CRAWL_BLOCKED

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1", tags=["crawler"])


class TargetBlockedDetail(BaseModel):
    """Structured ``detail`` of a target-policy rejection (``409``/``422``).

    Published by ``POST /crawler/start`` and ``POST /bruteforce/start`` and
    mirrored by the ``crawl.blocked`` bus event, so every client shows the
    same sentence and no client maps ``reason`` codes to words itself.
    """

    model_config = ConfigDict(extra="allow")

    reason: str = Field(
        description="Machine code: 'scope_off', 'scope_no_rules' or 'out_of_scope'.",
    )
    message: str = Field(
        description="Display-ready sentence; clients show it verbatim.",
    )
    urls: list[str] = Field(
        default_factory=list,
        description="Offending URLs (only with 'out_of_scope'); empty otherwise.",
    )


class CrawlerUrlsResponse(BaseModel):
    model_config = ConfigDict(extra="allow")

    items: list[dict[str, Any]] = Field(default_factory=list)
    total: int = 0
    page: int = 1
    per_page: int = 20


class CrawlStartResponse(BaseModel):
    model_config = ConfigDict(extra="allow")

    job_id: Any = None
    status: str | None = None


class CrawlStopResponse(BaseModel):
    model_config = ConfigDict(extra="allow")

    stopped: bool = True
    detail: str | None = None
    accepted: bool | None = None
    job_id: Any = None
    state: str | None = None


class BruteforceStartResponse(BaseModel):
    model_config = ConfigDict(extra="allow")

    job_id: Any = None
    status: str | None = None
    total_estimated: int | None = None


class WordlistsResponse(BaseModel):
    model_config = ConfigDict(extra="allow")

    wordlists: list[dict[str, Any]] = Field(default_factory=list)


class CrawlerStatusResponse(BaseModel):
    model_config = ConfigDict(extra="allow")

    running: bool = False
    active_jobs: list[dict[str, Any]] = Field(default_factory=list)


# ── Helpers ──────────────────────────────────────────────────────────────


async def _get_job_storage(request: Request) -> JobStorage | None:
    sm = getattr(request.app.state, "session_manager", None)
    engine = sm.get_crawler_engine() if sm and hasattr(sm, "get_crawler_engine") else None
    if engine is None:
        return None
    return JobStorage(engine)


async def _get_discovered_storage(request: Request):
    sm = getattr(request.app.state, "session_manager", None)
    engine = sm.get_crawler_engine() if sm and hasattr(sm, "get_crawler_engine") else None
    if engine is None:
        return None
    from pwnproxy.services.crawler.storage import DiscoveredURLStorage
    return DiscoveredURLStorage(engine)


def _target_policy_scope(request: Request) -> ScopeConfig | None:
    """The live session scope, or ``None`` when it cannot be read.

    ``isinstance`` on purpose: a stand-in without a real ``ScopeConfig`` must
    not be asked for a verdict (its attributes would answer truthy to
    everything), so the caller fails closed instead of guessing.
    """
    sm = getattr(request.app.state, "session_manager", None)
    scope = getattr(sm, "scope", None) if sm is not None else None
    return scope if isinstance(scope, ScopeConfig) else None


def _publish_blocked_event(
    request: Request,
    job_type: str,
    reason: str,
    message: str,
    urls: list[str],
) -> None:
    """Publish ``crawl.blocked`` so every consumer hears the refusal.

    The same topic the crawler worker publishes for its own rejections; the
    Web UI turns it into a warning toast on ``/ws/events`` no matter which
    channel (Web UI, CLI, MCP) originated the request. A notification failure
    must never turn the rejection itself into a 500 — transport edge, logged.
    """
    hook_bus = getattr(request.app.state, "hook_bus", None)
    if hook_bus is None:
        return
    payload: dict[str, Any] = {
        "job_type": job_type,
        "reason": reason,
        "message": message,
        "urls": urls,
    }
    sm = getattr(request.app.state, "session_manager", None)
    sid = getattr(sm, "active_name", None) if sm is not None else None
    if isinstance(sid, str) and sid:
        payload["session_id"] = sid
    try:
        hook_bus.publish(CRAWL_BLOCKED, payload)
    except Exception:
        logger.warning("could not publish crawl.blocked event", exc_info=True)


def _enforce_target_policy(request: Request, urls: list[str], job_type: str) -> None:
    """Refuse a start whose targets violate the scope policy, or return.

    **The** API-side gate of the target policy (Eric, 10-dic-2026): nothing
    that generates traffic on its own starts without the scope on and at
    least one include rule, and every URL must be in scope. Runs *before* the
    busy-slot check and before the job row exists, so a rejection leaves no
    trace in the jobs table. The worker re-checks with its own scope copy and
    the engine re-checks per seed: this is the first of three layers, not the
    only one.

    Args:
        request: FastAPI request (reads ``session_manager`` / ``hook_bus``).
        urls: Seeds (crawl) or base URLs (bruteforce) about to be touched.
        job_type: ``"crawl"`` or ``"bruteforce"`` — picks the display label.

    Raises:
        HTTPException: ``409`` with the structured detail when the global gate
            is closed (scope off / no rules), ``422`` when some URLs are out
            of scope (the detail lists exactly those URLs).
    """
    scope = _target_policy_scope(request)
    if scope is None:
        # Fail closed: an app whose scope cannot be read must not start
        # self-generated traffic. Production always carries a real
        # ScopeConfig; this is the defensive edge.
        logger.warning("start refused: session scope unavailable")
        reason, blocked = TARGET_SCOPE_OFF, []
    else:
        reason, blocked = scope.targets_blocked(urls)
    if reason is None:
        return
    _raise_target_blocked(request, job_type, reason, blocked)


def _raise_target_blocked(
    request: Request, job_type: str, reason: str, blocked: list[str]
) -> None:
    """Publish the refusal and raise its ``409``/``422`` HTTPException."""
    message = build_target_blocked_message(
        reason, job=TARGET_JOB_LABELS[job_type], urls=blocked
    )
    _publish_blocked_event(request, job_type, reason, message, blocked)
    status_code = 422 if reason == TARGET_OUT_OF_SCOPE else 409
    raise HTTPException(
        status_code=status_code,
        detail=TargetBlockedDetail(
            reason=reason, message=message, urls=blocked
        ).model_dump(),
    )


def enforce_single_target_policy(request: Request, url: str, job_type: str) -> None:
    """Refuse a single target that violates the scope policy, or return.

    Same gate, detail and ``crawl.blocked`` event as
    :func:`_enforce_target_policy`, reduced to one URL through
    ``ScopeConfig.target_blocked_reason``: ``409`` when the global gate is
    closed (scope off / no include rules, or the live scope cannot be read),
    ``422`` when *url* matches no include rule. Callers run it before any
    task row exists, any wordlist is read or any socket opens, so a refusal
    leaves no trace beyond the published event.

    Args:
        request: FastAPI request (reads ``session_manager`` / ``hook_bus``).
        url: The exact URL about to be touched.
        job_type: Label key in ``TARGET_JOB_LABELS`` (``"repeater"``,
            ``"intruder"``, ``"replay"``, ...).

    Raises:
        HTTPException: ``409``/``422`` with the structured detail.
    """
    scope = _target_policy_scope(request)
    if scope is None:
        logger.warning("start refused: session scope unavailable")
        _raise_target_blocked(request, job_type, TARGET_SCOPE_OFF, [])
        return  # unreachable at runtime (the helper always raises)
    reason = scope.target_blocked_reason(url)
    if reason is None:
        return
    blocked = [url] if reason == TARGET_OUT_OF_SCOPE else []
    _raise_target_blocked(request, job_type, reason, blocked)


# ── Discovered URLs ──────────────────────────────────────────────────────


@router.get("/crawler/urls", response_model=CrawlerUrlsResponse)
async def list_crawler_urls(
    request: Request,
    page: int = Query(1, ge=1),
    per_page: int = Query(20, ge=1, le=500),
    source: str | None = Query(None, description="Filter by source (a, form, script, js, img, location)"),
):
    storage = await _get_discovered_storage(request)
    if storage is None:
        return {"items": [], "total": 0, "page": page, "per_page": per_page}
    try:
        total = await storage.count(source=source)
        items = await storage.list(source=source, limit=per_page, offset=(page - 1) * per_page)
        return {"items": items, "total": total, "page": page, "per_page": per_page}
    except Exception as exc:
        logger.warning("Could not query crawler URLs: %s", exc)
        return {"items": [], "total": 0, "page": page, "per_page": per_page}


# ── Active crawl control ─────────────────────────────────────────────────


class CrawlStartRequest(BaseModel):
    seeds: list[str] = Field(..., min_length=1)
    depth: int = Field(3, ge=1, le=10)
    rate_limit: float = Field(10.0, gt=0, le=100)
    concurrency: int = Field(5, ge=1, le=50)
    max_urls: int = Field(1000, ge=1, le=50000)
    respect_robots: bool = False
    include_discovered: bool = False
    scan_while_crawl: bool = False


@router.post("/crawler/start", response_model=CrawlStartResponse)
async def start_crawl(request: Request, body: CrawlStartRequest):
    """Create a crawl job and start the worker.

    Refuses with ``409`` (scope off / no include rules) or ``422`` (some seed
    out of scope, listed in ``detail.urls``) before creating any job row; each
    refusal publishes ``crawl.blocked`` on the event bus. See
    :class:`TargetBlockedDetail`.

    The busy slot is also refused with ``409`` when a concurrent start wins
    the race between the ``list_active()`` check and the insert: the storage
    layer's single-active index raises ``ActiveJobConflict`` for the loser
    (leaving no job row), mapped here to the same 409.
    """
    job_storage = await _get_job_storage(request)
    if job_storage is None:
        raise HTTPException(status_code=503, detail="Crawler storage unavailable")

    # Target policy first: a refusal must not leave a job row behind, and
    # "nothing starts without scope" outranks the busy-slot check.
    _enforce_target_policy(request, body.seeds, "crawl")

    # Only one active job at a time. Fast path only — the atomic guarantee
    # is the storage index on create() below.
    active = await job_storage.list_active()
    if active:
        raise HTTPException(status_code=409, detail="A crawl job is already running")

    config = {
        "seeds": body.seeds,
        "depth": body.depth,
        "rate_limit": body.rate_limit,
        "concurrency": body.concurrency,
        "max_urls": body.max_urls,
        "respect_robots": body.respect_robots,
        "include_discovered": body.include_discovered,
        "scan_while_crawl": body.scan_while_crawl,
    }
    try:
        job_id = await job_storage.create(job_type="active", config=config)
    except ActiveJobConflict:
        raise HTTPException(
            status_code=409, detail="A crawl job is already running"
        ) from None
    await job_storage.update_status(job_id, "running")

    crawler = getattr(request.app.state, "crawler_process", None)
    if crawler is None or not getattr(crawler, "running", False):
        await job_storage.update_status(job_id, "failed", error="Crawler process not running")
        raise HTTPException(status_code=503, detail="Crawler process not running")

    sent = crawler.send_to_worker("crawl.start", {"job_id": job_id, "config": config})
    if not sent:
        await job_storage.update_status(job_id, "failed", error="Could not reach crawler worker")
        raise HTTPException(status_code=503, detail="Could not reach crawler worker")

    return {"job_id": job_id, "status": "running"}


@router.post("/crawler/stop", response_model=CrawlStopResponse, response_model_exclude_none=True)
async def stop_crawl(request: Request):
    """Stop the active crawl job (idempotent).

    Ownership rule: the crawler worker owns the job lifecycle. When the
    worker is alive the API only sends the stop intent and the worker
    persists RUNNING→STOPPING→CANCELLED. When the worker is dead the API
    acts as executor of last resort so the job never stays RUNNING forever.
    """
    job_storage = await _get_job_storage(request)
    if job_storage is None:
        raise HTTPException(status_code=503, detail="Crawler storage unavailable")

    active = await job_storage.list_active()
    job = next((j for j in active if j.get("type") == "active"), None)
    if job is None:
        return {"stopped": True, "detail": "No active crawl job"}

    crawler = getattr(request.app.state, "crawler_process", None)
    worker_alive = bool(crawler and getattr(crawler, "running", False))
    if worker_alive:
        crawler.send_to_worker("crawl.stop", {"job_id": job["id"]})
        # Intent only: the API does not invent a state it has not persisted.
        return {"stopped": True, "accepted": True, "job_id": job["id"]}

    try:
        await JobLifecycle(job_storage).request_stop(job["id"])
    except Exception:
        logger.exception("Crawl stop: state machine transition failed for job %s", job["id"])
    return {"stopped": True, "accepted": False, "job_id": job["id"], "state": "cancelled"}


# ── Bruteforce control ───────────────────────────────────────────────────


class BruteforceStartRequest(BaseModel):
    base_urls: list[str] = Field(..., min_length=1)
    wordlist: str | list[str] = Field("medium")
    extensions: list[str] = Field(default_factory=list)
    status_filter: list[int] = Field(default=[200, 204, 301, 302, 307, 401, 403])
    rate_limit: float = Field(20.0, gt=0, le=200)
    concurrency: int = Field(10, ge=1, le=100)
    max_requests: int = Field(100_000, ge=1, le=2_000_000)
    detect_soft404: bool = Field(True)


@router.post("/bruteforce/start", response_model=BruteforceStartResponse)
async def start_bruteforce(request: Request, body: BruteforceStartRequest):
    """Probe base URLs against wordlists to find hidden paths.

    Refuses with ``409`` (scope off / no include rules) or ``422`` (some base
    URL out of scope, listed in ``detail.urls``) before creating any job row;
    each refusal publishes ``crawl.blocked`` on the event bus. See
    :class:`TargetBlockedDetail`.

    Shares the crawl busy slot, race included: a concurrent winner surfaces
    here as the same ``409`` via the storage layer's ``ActiveJobConflict``.
    """
    job_storage = await _get_job_storage(request)
    if job_storage is None:
        raise HTTPException(status_code=503, detail="Crawler storage unavailable")

    # Target policy first (same rule and contract as the crawl start).
    _enforce_target_policy(request, body.base_urls, "bruteforce")

    # Only one active job at a time (shared slot with crawl). Fast path
    # only — the atomic guarantee is the storage index on create() below.
    active = await job_storage.list_active()
    if active:
        raise HTTPException(status_code=409, detail="A crawler job is already running")

    # Resolve wordlist
    try:
        resolved_words = resolve_wordlist(body.wordlist)
    except (ValueError, TypeError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    if len(resolved_words) < 1:
        raise HTTPException(status_code=422, detail="Wordlist resolved to 0 entries")

    config = {
        "base_urls": body.base_urls,
        "wordlist": resolved_words,
        "extensions": body.extensions,
        "status_filter": body.status_filter,
        "rate_limit": body.rate_limit,
        "concurrency": body.concurrency,
        "max_requests": body.max_requests,
        "detect_soft404": body.detect_soft404,
    }
    try:
        job_id = await job_storage.create(job_type="bruteforce", config=config)
    except ActiveJobConflict:
        raise HTTPException(
            status_code=409, detail="A crawler job is already running"
        ) from None
    await job_storage.update_status(job_id, "running")

    crawler = getattr(request.app.state, "crawler_process", None)
    if crawler is None or not getattr(crawler, "running", False):
        await job_storage.update_status(job_id, "failed", error="Crawler process not running")
        raise HTTPException(status_code=503, detail="Crawler process not running")

    sent = crawler.send_to_worker("bruteforce.start", {"job_id": job_id, "config": config})
    if not sent:
        await job_storage.update_status(job_id, "failed", error="Could not reach crawler worker")
        raise HTTPException(status_code=503, detail="Could not reach crawler worker")

    total_est = len(resolved_words) * (1 + len(body.extensions)) * len(body.base_urls)
    return {"job_id": job_id, "status": "running", "total_estimated": total_est}


@router.post("/bruteforce/stop", response_model=CrawlStopResponse, response_model_exclude_none=True)
async def stop_bruteforce(request: Request):
    """Stop the active bruteforce job (idempotent). Ownership: see stop_crawl."""
    job_storage = await _get_job_storage(request)
    if job_storage is None:
        raise HTTPException(status_code=503, detail="Crawler storage unavailable")

    active = await job_storage.list_active()
    job = next((j for j in active if j.get("type") == "bruteforce"), None)
    if job is None:
        return {"stopped": True, "detail": "No active bruteforce job"}

    crawler = getattr(request.app.state, "crawler_process", None)
    worker_alive = bool(crawler and getattr(crawler, "running", False))
    if worker_alive:
        crawler.send_to_worker("bruteforce.stop", {"job_id": job["id"]})
        return {"stopped": True, "accepted": True, "job_id": job["id"]}

    try:
        await JobLifecycle(job_storage).request_stop(job["id"])
    except Exception:
        logger.exception("Bruteforce stop: state machine transition failed for job %s", job["id"])
    return {"stopped": True, "accepted": False, "job_id": job["id"], "state": "cancelled"}


@router.get("/bruteforce/wordlists", response_model=WordlistsResponse)
async def list_wordlists():
    return {"wordlists": [{"name": k, "entries": v} for k, v in builtin_sizes().items()]}


# ── Status ───────────────────────────────────────────────────────────────


@router.get("/crawler/status", response_model=CrawlerStatusResponse)
async def crawler_status(request: Request):
    crawler = getattr(request.app.state, "crawler_process", None)
    process_status = crawler.status() if crawler else {"running": False}

    job_storage = await _get_job_storage(request)
    jobs = []
    if job_storage:
        try:
            active = await job_storage.list_active()
            # Validate through the canonical Job contract
            from pwnproxy.shared.contracts.job import Job
            for raw in active:
                try:
                    job = Job.model_validate(raw)
                    jobs.append(job.model_dump(mode="json"))
                except Exception:
                    jobs.append(raw)  # fallback: raw dict if validation fails
        except Exception:
            pass

    return {
        **process_status,
        "active_jobs": jobs,
    }