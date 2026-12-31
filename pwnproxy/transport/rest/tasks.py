import asyncio
import contextlib
import logging
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, HTTPException, Query, Request

from pwnproxy.services.session.store import TaskStore
from pwnproxy.shared.schemas import (
    TaskCreateRequest,
    TaskCreateResponse,
    TaskDetailSummary,
    TaskListResponse,
    TaskStatusResponse,
    TaskSummary,
)
from pwnproxy.transport.rest.scope_gate import SCOPE_GATE_RESPONSES

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/v1", tags=["tasks"])

#: Minimum time between two progress writes of the same phase (seconds). The
#: first report of a phase, the last (``progress >= 100``) and every phase
#: change are written regardless of this interval.
PROGRESS_WRITE_INTERVAL_S = 0.5

def _get_store(request: Request) -> TaskStore:
    return get_task_store(request)


def get_task_store(request: Request) -> TaskStore:
    """Get the session-scoped task store.

    The session manager is the ONLY authority when it is mounted: it replaces
    ``task_store`` on every session switch, and the one captured on
    ``app.state`` at startup belongs to the session the process booted with —
    after a rename/delete of the active session it would point at a closed
    engine and its folder. So with a manager the answer is its store (or
    ``503`` when there is none); the ``app.state`` fallback only serves a
    process without a session manager.
    """
    mgr = getattr(request.app.state, "session_manager", None)
    if mgr is not None:
        store: TaskStore | None = mgr.task_store
        if store is None:
            raise HTTPException(status_code=503, detail="Task store not available")
        return store
    store = getattr(request.app.state, "task_store", None)
    if store is None:
        raise HTTPException(status_code=503, detail="Task store not available")
    return store


@router.post(
    "/tasks",
    response_model=TaskCreateResponse,
    status_code=201,
    responses=SCOPE_GATE_RESPONSES,
)
async def create_task(request: Request, body: TaskCreateRequest):
    """Create a task row and launch its runner.

    An ``intruder`` task passes the same strict scope gate as
    ``POST /intruder/run`` (same shared function, same ``409``/``422``
    verdict) before the row exists, and a ``scan`` task passes the one of
    ``POST /scan`` (target and ``Host`` of ``config["headers"]``); other types
    keep their behaviour.

    A ``scan`` task gets the ``enforce_scope`` mark the runner reads to judge
    every redirect hop: ``True`` with an ``agent`` token, absent otherwise.
    Whatever the client sent under that key is discarded first (any value,
    any token) and the config is copied, never mutated — the stored row
    carries exactly what the server decided.
    """
    config = dict(body.config)
    if body.type == "scan":
        from pwnproxy.transport.rest.plugins import enforce_scan_scope, is_agent_scope

        # The mark belongs to the server: a client value is dropped before the
        # scope decision so it can neither disable the gate (agent + False)
        # nor enable it on a full token (full + True).
        config.pop("enforce_scope", None)
        headers = config.get("headers")
        enforce_scan_scope(
            request,
            str(config.get("url", "")),
            headers if isinstance(headers, dict) else None,
        )
        if is_agent_scope(request):
            config["enforce_scope"] = True
    if body.type == "intruder":
        from pwnproxy.services.intruder.generator import (
            WordlistPathError,
            resolve_wordlist_path,
        )
        from pwnproxy.transport.rest.intruder import enforce_intruder_scope

        enforce_intruder_scope(request, str(config.get("raw_request", "")))
        try:
            resolve_wordlist_path(str(config.get("wordlist_path", "")))
        except WordlistPathError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    store = _get_store(request)
    session_mgr = getattr(request.app.state, "session_manager", None)
    session_name = session_mgr.active_name if session_mgr else ""

    task_id = await store.create(body.type, config, session_name=session_name)

    coro = _launch_task_runner(body.type, config, task_id, store, request)
    store.track(task_id, coro)

    return TaskCreateResponse(task_id=task_id)


async def _launch_task_runner(
    task_type: str,
    config: dict,
    task_id: str,
    store: TaskStore,
    request: Request,
) -> None:
    try:
        if task_type == "scan":
            await _run_scan(config, task_id, store, request)
        elif task_type == "intruder":
            await _run_intruder(config, task_id, store, request)
        elif task_type == "cartographer":
            await _run_cartographer(config, task_id, store, request)
        else:
            await store.update(task_id, status="failed", error=f"Unknown task type: {task_type}")
    except asyncio.CancelledError:
        await store.update(task_id, status="cancelled")
    except Exception as e:
        logger.exception("Task %s failed", task_id)
        await store.update(task_id, status="failed", error=str(e))


def _scan_scope_judge(
    request: Request,
) -> Callable[[str, str | None], Awaitable[str | None]]:
    """The per-hop scope verdict of a server-marked scan (task 0.2).

    Reads the live scope on every call (turning the scope off or editing it
    between the task row and its runner blocks the next hop), and refuses a
    hop whose URL is link-local — the literal-IP or DNS-resolved range where
    cloud metadata services live, the same check the pre-launch guard runs on
    the initial URL. A redirect used to be the way around that guard: a scan
    marked ``enforce_scope`` reuses :func:`_target_is_link_local` (blocking
    DNS, moved off the event loop) with the reason ``link_local``.

    Without a session manager carrying a real ``ScopeConfig`` the verdict
    fails closed (``scope_off``), like the pre-launch gate.
    """
    from pwnproxy.services.session.host_judgment import judge_host_header
    from pwnproxy.services.session.manager import ScopeConfig
    from pwnproxy.transport.rest.plugins import _dns_domain

    def _judge_target(url: str, host_header: str | None) -> str | None:
        sm = getattr(request.app.state, "session_manager", None)
        scope = getattr(sm, "scope", None) if sm is not None else None
        if not isinstance(scope, ScopeConfig):
            return "scope_off"
        return judge_host_header(scope, url, host_header, _dns_domain())

    async def _target_blocked(url: str, host_header: str | None) -> str | None:
        # Blocking DNS belongs in a thread, never on the event loop.
        from pwnproxy.transport.rest.plugins import _target_is_link_local

        if await asyncio.to_thread(_target_is_link_local, url):
            return "link_local"
        return _judge_target(url, host_header)

    return _target_blocked


async def _run_scan(config: dict, task_id: str, store: TaskStore, request: Request) -> None:
    from pwnproxy.plugins.core.catalog import build_scan_loader, scan_config
    from pwnproxy.services.cartographer.route_tests import flush_pending_route_tests
    from pwnproxy.services.findings.engine import ExportEngine
    from pwnproxy.services.scan.runner import scan_target

    # The scope gate of one hop for scans the server marked ``enforce_scope``
    # (``agent`` token, task 0.2). Built only with the mark; without it the
    # runner keeps the historical ``follow_redirects=True`` behaviour.
    enforce_scope = config.get("enforce_scope") is True
    scan_target_blocked = _scan_scope_judge(request) if enforce_scope else None
    # Same mark: plugins get a read-only session window so their own traffic
    # (refresh recipes, replayed flows) is judged by the live scope (task 0.4).
    # A marked scan with no session manager still gets a reader, which answers
    # ``scope_off`` and fails closed instead of running without a judge.
    scan_session_reader: Any = None
    if enforce_scope:
        from pwnproxy.plugins.core.session_reader import SessionReader

        scan_session_reader = SessionReader(getattr(request.app.state, "session_manager", None))

    main_loader = getattr(request.app.state, "plugin_loader", None)
    scanners = config.get("scanners")
    if scanners is not None:
        # ensure it's a set of strings
        if isinstance(scanners, str):
            scanners = set([s.strip() for s in scanners.split(",") if s.strip()])
        elif isinstance(scanners, list):
            scanners = set(scanners)
        else:
            scanners = None
    # The live loader knows the effective activation state (config file plus
    # runtime toggles). Without it, ``build_scan_loader`` reads the config itself.
    disabled = main_loader.disabled_names() if main_loader is not None else None
    detection_depth = config.get("detection_depth", "fast")
    evasion_level = config.get("evasion_level", "none")

    # The OOB callback address lives in the process-global HTTPCallbackServer
    # (``pwnproxy start --oob-public-host`` and friends); the stages ask it for
    # their URLs, so the scan config carries no callback values.
    scanner_cfg = scan_config(detection_depth, evasion_level)
    loader = await build_scan_loader(
        scanners,
        disabled_plugins=disabled,
        config=scanner_cfg,
        session_reader=scan_session_reader,
    )

    await store.update(task_id, status="running", total=1)
    url = config.get("url", "")
    method = config.get("method", "GET")
    body = config.get("body") or None
    extra_headers: dict[str, str] = {}
    cookies = config.get("cookies")
    if cookies:
        extra_headers["cookie"] = cookies
    raw_headers = config.get("headers")
    if raw_headers and isinstance(raw_headers, dict):
        extra_headers.update(raw_headers)
    content_type = config.get("content_type")
    if content_type:
        extra_headers["Content-Type"] = content_type
    if body and method.upper() in ("GET", "HEAD"):
        # Paridad con el CLI: un cuerpo no tiene sentido en GET/HEAD.
        logger.warning("Scan %s: body ignored for method %s", task_id, method.upper())
        body = None
    # Tag findings with the scan's session (for WS rooms, prefer task session over global active)
    scan_session = config.get("session_name")
    if scan_session:
        with contextlib.suppress(Exception):
            loader._current_scan_session = scan_session
    # The scan_log rows land in the same database the TUI reads: the live
    # scanner engine of the session that is active NOW (the session manager
    # repoints it on a switch), else the engine the API captured at startup,
    # else the ScanLogStore default (PWNPROXY_CONFIG_DIR / ~/.pwnproxy).
    scanner_engine: Any = None
    sm_engine = getattr(request.app.state, "session_manager", None)
    get_scanner_engine = getattr(sm_engine, "get_scanner_engine", None)
    if callable(get_scanner_engine):
        scanner_engine = get_scanner_engine()
    if scanner_engine is None:
        scanner_engine = getattr(request.app.state, "scanner_engine", None)
    log_db_path = None
    if scanner_engine is not None:
        try:
            log_db_path = scanner_engine.url.database
        except Exception:
            log_db_path = None
    # Per-scanner coverage, filled in place by scan_target (read + reset of
    # the loaders' accumulators happens exactly once per scan).
    coverage: dict[str, dict] = {}
    # Filled in place when the scope gate refused a redirect hop (only with
    # the server's ``enforce_scope`` mark): ``{"url", "reason"}``.
    blocked_redirect: dict[str, str] = {}
    try:
        findings = await scan_target(
            loader, url, 60,
            extra_headers=extra_headers or None,
            method=method,
            body=body,
            coverage_out=coverage,
            db_path=log_db_path,
            target_blocked=scan_target_blocked,
            blocked_redirect_out=blocked_redirect,
        )
    finally:
        try:
            if hasattr(loader, "_current_scan_session"):
                delattr(loader, "_current_scan_session")
        except Exception:
            pass

    # Persist findings to the active session so they show up in /findings
    # and the web UI (not just in the task result). Repeats of an existing
    # logical finding merge into its row instead of piling up duplicates.
    try:
        from pwnproxy.shared.findings.storage import FindingStorage
        sm = getattr(request.app.state, "session_manager", None)
        if sm is not None:
            storage = FindingStorage(sm.get_scanner_engine())
            merged = 0
            for f in findings:
                # Tag the originating scan so the triage LLM budget is per-scan.
                extra = dict(f.extra or {})
                extra["scan_id"] = task_id
                f.extra = extra
                result = await storage.save_or_merge(f)
                if result.outcome == "merged":
                    merged += 1
            logger.info(
                "Persisted %d finding(s) from scan %s (%d merged as repeats)",
                len(findings) - merged, task_id, merged,
            )
    except Exception as e:
        logger.warning("Could not persist findings to session: %s", e)

    result_data = ExportEngine(findings).to_dicts() if findings else []
    # A scan must not read completed before its own probes are stored:
    # clients reload the map on the terminal event. The flush never raises —
    # a database that refuses a write keeps its annotations for the next one.
    await flush_pending_route_tests()
    result_summary: dict[str, Any] = {
        "findings": result_data,
        "count": len(result_data),
        "coverage": coverage,
    }
    # Only present when a redirect hop was refused; the result of every
    # other scan is unchanged.
    if blocked_redirect:
        result_summary["blocked_redirect"] = blocked_redirect
    await store.update(
        task_id,
        status="completed" if not any(f.get("severity") == "error" for f in result_data) else "failed",
        progress=1,
        result=result_summary,
    )
    hook_bus = request.app.state.hook_bus
    if hook_bus:
        # Calculate duration
        task = await store.get(task_id)
        duration_ms = 0
        if task and task.get("completed_at") and task.get("created_at"):
            try:
                completed_at = datetime.fromisoformat(task["completed_at"])
                created_at = datetime.fromisoformat(task["created_at"])
                duration_ms = int((completed_at - created_at).total_seconds() * 1000)
            except (ValueError, TypeError):
                logger.warning(f"Could not calculate duration for task {task_id}")

        mgr = getattr(request.app.state, "session_manager", None)
        session_name = config.get("session_name") or (mgr.active_name if mgr else "")
        # Coverage travels right before the terminal event: same task/session
        # tags so RoomDispatcher routes it to ``job:<task_id>`` (and falls
        # back to the session room through ``session_id``).
        hook_bus.publish("scan.coverage", {
            "task_id": task_id,
            "session_id": session_name,
            "scanners": coverage,
            "timestamp": datetime.now(UTC).isoformat(),
        })
        hook_bus.publish("scan.completed", {
            "task_id": task_id,
            "findings_count": len(result_data) if result_data else 0,
            "duration_ms": duration_ms,
            "session_id": session_name,
            "timestamp": datetime.now(UTC).isoformat(),
        })


async def _run_intruder(config: dict, task_id: str, store: TaskStore, request: Request) -> None:
    from pwnproxy.services.intruder.generator import (
        ClusterBombGenerator,
        SniperGenerator,
        WordlistPathError,
        read_wordlist,
        resolve_wordlist_path,
    )
    from pwnproxy.services.intruder.parser import parse_markers
    from pwnproxy.services.session.host_judgment import judge_host_header
    from pwnproxy.services.session.manager import ScopeConfig
    from pwnproxy.transport.rest.plugins import _dns_domain

    def _target_allowed(url: str, host_header: str | None = None) -> bool:
        """Live-scope verdict for one rendered payload, read at send time.

        The session manager and its scope are re-read on every payload, so
        turning the scope off, editing it or switching sessions mid-attack
        blocks whatever is still pending. Both the rendered URL and the
        literal ``Host`` header of that payload go through
        :func:`~pwnproxy.services.session.host_judgment.judge_host_header`
        (a live OOB DNS canary ``Host`` is allowed). Without a manager
        carrying a real ``ScopeConfig`` nothing is allowed.
        """
        sm = getattr(request.app.state, "session_manager", None)
        scope = getattr(sm, "scope", None) if sm is not None else None
        if not isinstance(scope, ScopeConfig):
            return False
        return judge_host_header(scope, url, host_header, _dns_domain()) is None

    engine = getattr(request.app.state, "intruder_engine", None)
    if engine is None:
        await store.update(task_id, status="failed", error="Intruder engine not available")
        return

    raw_request = config.get("raw_request", "")
    mode = config.get("mode", "sniper")
    wordlist_path = config.get("wordlist_path", "")
    concurrency = config.get("concurrency", 10)

    template, markers = parse_markers(raw_request)
    try:
        resolved_wordlist = resolve_wordlist_path(wordlist_path)
    except WordlistPathError as exc:
        await store.update(task_id, status="failed", error=str(exc))
        return
    if not resolved_wordlist.is_file():
        await store.update(
            task_id, status="failed", error=f"Wordlist not found: {wordlist_path}"
        )
        return
    wordlist = [w async for w in read_wordlist(str(resolved_wordlist))]
    if mode == "cluster_bomb":
        wordlists = [wordlist] * len(markers)
        gen = ClusterBombGenerator(template, markers, wordlists)
    else:
        gen = SniperGenerator(template, markers, wordlist)

    total = gen.total_requests
    engine._concurrency = concurrency
    await store.update(task_id, status="running", total=total)

    results: list[dict] = []
    # The marked request (with its §markers§) is the route identity of the
    # whole attack: the engine records ONE route-test annotation from it.
    async for result in engine.execute(
        gen, total, marked_request=raw_request, target_allowed=_target_allowed
    ):
        results.append({
            "request_id": result.request_id,
            "payload": result.payload,
            "status_code": result.status_code,
            "response_length": result.response_length,
            "timing_ms": result.timing_ms,
            "response_headers": result.response_headers,
            "response_body": result.response_body,
            "error": result.error,
            "raw_request": result.raw_request,
        })
        await store.update(task_id, progress=len(results))

    await store.update(task_id, status="completed", progress=total, result={"results": results})


async def _run_cartographer(config: dict, task_id: str, store: TaskStore, request: Request) -> None:
    """Run one JS-application-cartographer pass over the session's traffic.

    Progress is reported through the same ``TaskStore.update`` path as the
    other task types; cooperative cancellation polls the task row so a
    ``DELETE /api/v1/tasks/{id}`` (which also drops the row) stops the run
    between bundles instead of only relying on the asyncio task cancel.
    """
    from pwnproxy.services.cartographer.service import (
        CartographerRunConfig,
        CartographerService,
    )
    from pwnproxy.services.cartographer.storage import CartographerStorage

    mgr = getattr(request.app.state, "session_manager", None)
    traffic_engine = None
    if mgr is not None:
        traffic_engine = mgr.get_traffic_engine()
    if traffic_engine is None:
        traffic_engine = getattr(request.app.state, "traffic_engine", None)
    if traffic_engine is None:
        await store.update(task_id, status="failed", error="Traffic engine not available")
        return

    cartographer_engine = None
    if mgr is not None:
        cartographer_engine = mgr.get_cartographer_engine()
    if cartographer_engine is None:
        cartographer_engine = getattr(request.app.state, "cartographer_engine", None)
    if cartographer_engine is None:
        await store.update(task_id, status="failed", error="Cartographer engine not available")
        return

    scope = mgr.scope if mgr is not None else None
    session_id = (mgr.active_name if mgr is not None else None) or config.get("session_name") or "default"
    session_path = mgr.active_path if mgr is not None else None
    llm_client = getattr(request.app.state, "llm_client", None)
    hook_bus = getattr(request.app.state, "hook_bus", None)

    def _live_scope() -> Any:
        """The scope of the session manager right now (task 0.6).

        Re-read on every asset of a strict run, so excluding a host or
        turning the scope off mid-run stops the remaining downloads. A
        manager that is gone (session switch/close) or carries something
        that is not a ``ScopeConfig`` reads as ``None`` — the strict fetcher
        fails closed with ``scope_off``.
        """
        from pwnproxy.services.session.manager import ScopeConfig

        current = getattr(request.app.state, "session_manager", None)
        live = getattr(current, "scope", None) if current is not None else None
        return live if isinstance(live, ScopeConfig) else None

    run_config = CartographerRunConfig(
        fetch_static_assets=bool(config.get("fetch_static_assets", False)),
        use_llm=bool(config.get("use_llm", False)),
        max_llm_slices=int(config.get("max_llm_slices", 40)),
        max_static_requests=int(config.get("max_static_requests", 35)),
        extension_dir=config.get("extension_dir"),
        # Only the server's mark (``is True``) turns on the strict harvest:
        # a truthy leftover (``1``, ``"yes"``) does not.
        enforce_scope=config.get("enforce_scope") is True,
    )

    service = CartographerService(
        traffic_engine,
        CartographerStorage(cartographer_engine),
        session_id,
        session_path=session_path,
        scope=scope,
        scope_provider=_live_scope,
        llm_client=llm_client,
        hook_bus=hook_bus,
    )

    # Live progress report: ``progress_detail`` is updated in memory on EVERY
    # callback (cheap), while the DATABASE write is throttled — one write per
    # bundle would be hundreds in a real session. Written always: the first
    # report, the last (``progress >= 100``) and any phase change. Within one
    # phase, a changed bar position is written at most once per
    # ``PROGRESS_WRITE_INTERVAL_S`` (so the 30 → 70 slicing never hammers the
    # DB, and the bar still moves at ~2 Hz).
    last_write = {"monotonic": float("-inf"), "progress": -1, "phase": ""}

    async def _report_progress(
        progress: int,
        total: int,
        phase: str,
        current: int | None = None,
        total_items: int | None = None,
        cached: int | None = None,
    ) -> None:
        store.set_progress_detail(task_id, phase, current, total_items, cached)
        now = asyncio.get_running_loop().time()
        first = last_write["progress"] < 0
        final = progress >= 100
        phase_changed = phase != last_write["phase"]
        due = now - last_write["monotonic"] >= PROGRESS_WRITE_INTERVAL_S
        position_changed = progress != last_write["progress"]
        if not (first or final or phase_changed or (position_changed and due)):
            return
        last_write["monotonic"] = now
        last_write["progress"] = progress
        last_write["phase"] = phase
        await store.update(task_id, status="running", progress=progress, total=total)

    # Cooperative cancellation: the asyncio-level cancel (``store.cancel``)
    # interrupts at the next await, but a DELETE that drops the row leaves no
    # task to cancel — this poller notices the missing/cancelled row and the
    # service raises ``CancelledError`` at its next bundle checkpoint.
    cancel_flag = {"value": False}

    async def _poll_cancellation() -> None:
        while not cancel_flag["value"]:
            await asyncio.sleep(0.5)
            try:
                record = await store.get(task_id)
            except Exception:
                return
            if record is None or record.get("status") in ("cancelled", "failed"):
                cancel_flag["value"] = True
                return

    poller = asyncio.create_task(_poll_cancellation())
    try:
        await store.update(task_id, status="running", total=100)
        summary = await service.run(
            run_config,
            task_id=task_id,
            progress_cb=_report_progress,
            is_cancelled=lambda: cancel_flag["value"],
        )
    finally:
        poller.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await poller

    await store.update(
        task_id,
        status="completed",
        progress=100,
        total=100,
        result=summary.to_dict(),
    )


@router.get("/tasks", response_model=TaskListResponse)
async def list_tasks(
    request: Request,
    type: str = Query(None, alias="type"),
    limit: int = Query(50, ge=1, le=200),
    detail: bool = Query(False),
):
    """List the active session's tasks.

    ``detail=true`` inlines each task's ``config`` and ``result`` (same payload
    as ``GET /tasks/{id}``); without it the items are plain summaries.
    """
    store = _get_store(request)
    session_mgr = getattr(request.app.state, "session_manager", None)
    session_name = session_mgr.active_name if session_mgr else ""

    tasks = await store.list(task_type=type, limit=limit, session_name=session_name)
    total = await store.count(task_type=type, session_name=session_name)
    model = TaskDetailSummary if detail else TaskSummary
    summaries = [model(**{k: t[k] for k in model.model_fields if k in t}) for t in tasks]
    return TaskListResponse(tasks=summaries, total=total)


@router.get("/tasks/{task_id}", response_model=TaskStatusResponse)
async def get_task(task_id: str, request: Request):
    store = _get_store(request)
    task = await store.get(task_id)
    if task is None:
        raise HTTPException(status_code=404, detail="Task not found")
    return TaskStatusResponse(**task)


@router.post("/tasks/{task_id}/cancel", response_model=TaskStatusResponse)
async def cancel_task(task_id: str, request: Request):
    store = _get_store(request)
    ok = await store.cancel(task_id)
    if not ok:
        raise HTTPException(status_code=404, detail="Task not found")
    task = await store.get(task_id)
    return TaskStatusResponse(**task)

@router.delete("/tasks/{task_id}", status_code=204)
async def delete_task(task_id: str, request: Request):
    store = _get_store(request)
    ok = await store.delete(task_id)
    if not ok:
        raise HTTPException(status_code=404, detail="Task not found")
