"""REST surface of the JS-application cartographer (Lote 3A).

Two endpoints, the contract frozen with the MCP server and the CLI (D11):

- ``POST /api/v1/cartographer/run`` (``202``): validates the request in a
  strict order — token scope for ``extension_dir`` (``403``), active session
  (``409``) and storage engines (``503``), extension-directory containment
  (``422``), the target gate for ``fetch_static_assets`` (``409``) and a
  duplicate active run (``409``) — then creates a ``cartographer`` task in
  the :class:`~pwnproxy.services.session.store.TaskStore` and dispatches the
  shared task runner.
- ``GET /api/v1/cartographer/map`` (``200``): the persisted map of the latest
  run of the active session (or an explicit ``run_id``), with section, risk,
  host and pagination filters. Before any run it answers ``200`` with
  ``has_run: false`` and empty lists — never an error.

The auth middleware protects both routes; ``extension_dir`` additionally
requires the ``full`` token scope (an ``agent`` token — the MCP's — may not
point the server at arbitrary filesystem paths).
"""

from __future__ import annotations

from typing import Literal, get_args

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, Field

from pwnproxy.services.cartographer.extension_scanner import (
    ExtensionScanError,
    validate_extension_dir,
)
from pwnproxy.services.cartographer.schemas import EndpointCategory
from pwnproxy.services.cartographer.storage import CartographerStorage
from pwnproxy.services.session.target_policy import (
    TARGET_SCOPE_OFF,
    build_target_blocked_message,
)
from pwnproxy.transport.rest.auth import FORBIDDEN_SCOPE_DETAIL, WWW_AUTHENTICATE
from pwnproxy.transport.rest.crawler import TargetBlockedDetail
from pwnproxy.transport.rest.tasks import _launch_task_runner, get_task_store

router = APIRouter(prefix="/api/v1/cartographer", tags=["cartographer"])

#: Statuses that block a second concurrent run in the same session.
_ACTIVE_TASK_STATUSES = ("queued", "running")

_NO_SESSION_DETAIL = "No active session — select or create a session first"
_NO_ENGINE_DETAIL = "Cartographer storage engine not available"
_DUPLICATE_RUN_DETAIL = "A cartographer run is already active in this session"

#: The seven view categories accepted by the ``category`` query parameter.
_VALID_CATEGORIES: tuple[str, ...] = tuple(get_args(EndpointCategory))


class CartographerRunRequest(BaseModel):
    """Body of ``POST /api/v1/cartographer/run`` (every knob opt-in)."""

    fetch_static_assets: bool = False
    use_llm: bool = False
    max_llm_slices: int = Field(default=40, ge=1, le=200)
    max_static_requests: int = Field(default=35, ge=1, le=100)
    extension_dir: str | None = None


def _resolve_session(request: Request) -> tuple[object, str]:
    """Return ``(session_manager, session_name)`` after the active-session gate.

    Raises:
        HTTPException: ``409`` when a session manager exists but has no
            active session (the cartographer reads/writes the session's
            databases, so there is nothing to map without one).
    """
    mgr = getattr(request.app.state, "session_manager", None)
    if mgr is not None and not mgr.has_active_session:
        raise HTTPException(status_code=409, detail=_NO_SESSION_DETAIL)
    session_name = (mgr.active_name or "") if mgr is not None else ""
    return mgr, session_name


def _resolve_engines(request: Request, mgr: object) -> tuple[object | None, object | None]:
    """Return ``(cartographer_engine, traffic_engine)``, session-scoped first.

    Raises:
        HTTPException: ``503`` when either engine is missing — the run (or
            the map read) has no storage to work against.
    """
    cartographer_engine = (
        mgr.get_cartographer_engine()
        if mgr is not None
        else getattr(request.app.state, "cartographer_engine", None)
    )
    traffic_engine = (
        mgr.get_traffic_engine()
        if mgr is not None
        else getattr(request.app.state, "traffic_engine", None)
    )
    if cartographer_engine is None or traffic_engine is None:
        raise HTTPException(status_code=503, detail=_NO_ENGINE_DETAIL)
    return cartographer_engine, traffic_engine


@router.post("/run", status_code=202)
async def start_cartographer_run(request: Request, body: CartographerRunRequest):
    """Create a cartographer task for the active session and dispatch it.

    Validation order (each refusal leaves no task row behind):

    1. ``extension_dir`` requires the ``full`` token scope (``403``).
    2. Active session (``409``) and storage engines (``503``).
    3. ``extension_dir`` containment, validated without slicing (``422``).
    4. ``fetch_static_assets`` requires the target gate open (``409``):
       fetching static assets is self-generated traffic.
    5. One run at a time per session (``409``).

    Returns:
        ``{"task_id": ..., "status": "queued"}`` (``202``); progress and the
        run summary arrive through ``GET /api/v1/tasks/{task_id}`` and the
        ``cartographer.completed`` bus event.
    """
    # 1. The extension directory is a filesystem path: only the full-scope
    # token may point the server at one (an agent token never may).
    if body.extension_dir is not None and getattr(request.state, "scope", None) != "full":
        raise HTTPException(
            status_code=403,
            detail=FORBIDDEN_SCOPE_DETAIL,
            headers={"WWW-Authenticate": WWW_AUTHENTICATE},
        )

    # 2. Session + engines + task store.
    mgr, session_name = _resolve_session(request)
    _resolve_engines(request, mgr)
    store = get_task_store(request)

    # 3. Containment pre-check: instant (no slicers), fails closed.
    if body.extension_dir is not None:
        if not body.extension_dir:
            raise HTTPException(status_code=422, detail="extension_dir must not be empty")
        try:
            validate_extension_dir(body.extension_dir)
        except ExtensionScanError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    # 4. fetch_static_assets generates traffic: the target policy gates it
    # exactly like the crawler/bruteforce starts (same vocabulary, same
    # structured detail).
    if body.fetch_static_assets:
        scope = mgr.scope if mgr is not None else getattr(request.app.state, "scope", None)
        code = TARGET_SCOPE_OFF if scope is None else scope.target_gate_code()
        if code is not None:
            raise HTTPException(
                status_code=409,
                detail=TargetBlockedDetail(
                    reason=code,
                    message=build_target_blocked_message(code, job="Cartographer"),
                    urls=[],
                ).model_dump(),
            )

    # 5. One run at a time per session.
    existing = await store.list(
        task_type="cartographer", limit=20, session_name=session_name
    )
    if any(task.get("status") in _ACTIVE_TASK_STATUSES for task in existing):
        raise HTTPException(status_code=409, detail=_DUPLICATE_RUN_DETAIL)

    # 6. Create the task row and dispatch the shared runner.
    config_dict = body.model_dump()
    task_id = await store.create("cartographer", config_dict, session_name=session_name)
    store.track(
        task_id,
        _launch_task_runner("cartographer", config_dict, task_id, store, request),
    )

    return {"task_id": task_id, "status": "queued"}


@router.get("/map")
async def get_cartographer_map(
    request: Request,
    section: Literal[
        "all", "summary", "endpoints", "ghost_fields", "chunks", "websockets", "boundaries"
    ] = Query(default="all"),
    risk: Literal["high", "medium", "low"] | None = Query(default=None),
    host: str | None = Query(default=None),
    category: str | None = Query(default=None),
    include_hidden: bool = Query(default=False),
    limit: int = Query(default=100, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    run_id: str | None = Query(default=None),
):
    """Return the persisted map of the active session's latest cartographer run.

    Before any run (or for an unknown ``run_id``) this answers ``200`` with
    ``has_run: false``, ``run_id: null``, ``summary: null`` and empty lists —
    an empty map is a valid state, not an error. ``section`` picks one
    projection (or ``all``); ``risk``/``host`` filter the matching sections;
    ``limit``/``offset`` paginate each list section.

    ``category`` (one of the seven view categories) and ``include_hidden``
    (boolean, default ``false``) filter the endpoint section exactly as the
    storage contract defines: an explicit ``category`` wins over
    ``include_hidden``; hidden categories are excluded by default and counted
    in the envelope's ``category_counts``. An unknown ``category`` answers
    ``400`` with the list of valid values instead of a ``500`` or a silent
    empty map. The ``host`` filter is delegated to storage (it matches the
    row's ``host`` or any of its ``candidate_hosts``).
    """
    if category is not None and category not in _VALID_CATEGORIES:
        raise HTTPException(
            status_code=400,
            detail=f"category must be one of: {', '.join(_VALID_CATEGORIES)}",
        )
    mgr, session_name = _resolve_session(request)
    cartographer_engine = (
        mgr.get_cartographer_engine()
        if mgr is not None
        else getattr(request.app.state, "cartographer_engine", None)
    )
    if cartographer_engine is None:
        raise HTTPException(status_code=503, detail=_NO_ENGINE_DETAIL)

    storage = CartographerStorage(cartographer_engine)
    await storage.create_table()
    return await storage.get_map(
        section=section,
        risk=risk,
        host=host,
        category=category,
        include_hidden=include_hidden,
        limit=limit,
        offset=offset,
        run_id=run_id,
        session_id=session_name,
    )