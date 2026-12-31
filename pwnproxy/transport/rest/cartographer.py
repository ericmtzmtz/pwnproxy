"""REST surface of the JS-application cartographer.

Two endpoints, the contract frozen with the MCP server and the CLI:

- ``POST /api/v1/cartographer/run`` (``202``): validates the request in a
  strict order — token scope for ``extension_dir`` (``403``), active session
  (``409``) and storage engines (``503``), extension-directory containment
  (``422``), the target gate for ``fetch_static_assets`` (``409``) and a
  duplicate active run (``409``) — then creates a ``cartographer`` task in
  the :class:`~pwnproxy.services.session.store.TaskStore` and dispatches the
  shared task runner. A token that is not ``full`` gets the server-set
  ``enforce_scope`` mark on the task config (:func:`mark_cartographer_config`):
  the static-asset harvest of that run then downloads only URLs the live
  scope admits (task 0.6 of ``pwnagent-framework-gaps``).
- ``GET /api/v1/cartographer/map`` (``200``): the persisted map of the latest
  run of the active session (or an explicit ``run_id``), with section, risk,
  host and pagination filters. Before any run it answers ``200`` with
  ``has_run: false`` and empty lists — never an error.
- ``GET /api/v1/cartographer/tree`` (``200``): ONE level of the endpoint
  tree over the same view as ``/map`` (``node`` is an opaque id, absent for
  the root). A malformed ``node`` is ``400``; a well-formed ``node`` with no
  rows under the request filters is ``404``.

The auth middleware protects every route; ``extension_dir`` additionally
requires the ``full`` token scope (an ``agent`` token — the MCP's — may not
point the server at arbitrary filesystem paths).
"""

from __future__ import annotations

from typing import Any, Literal, get_args

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, Field

from pwnproxy.services.cartographer.extension_scanner import (
    ExtensionScanError,
    validate_extension_dir,
)
from pwnproxy.services.cartographer.schemas import EndpointCategory, EndpointKind
from pwnproxy.services.cartographer.storage import CartographerStorage
from pwnproxy.services.cartographer.tree import InvalidNodeId, NodeNotFound
from pwnproxy.services.session.target_policy import (
    TARGET_SCOPE_OFF,
    build_target_blocked_message,
)
from pwnproxy.transport.rest.auth import FORBIDDEN_SCOPE_DETAIL, WWW_AUTHENTICATE
from pwnproxy.transport.rest.crawler import TargetBlockedDetail
from pwnproxy.transport.rest.plugins import is_agent_scope
from pwnproxy.transport.rest.tasks import _launch_task_runner, get_task_store

router = APIRouter(prefix="/api/v1/cartographer", tags=["cartographer"])

#: Statuses that block a second concurrent run in the same session.
_ACTIVE_TASK_STATUSES = ("queued", "running")

_NO_SESSION_DETAIL = "No active session — select or create a session first"
_NO_ENGINE_DETAIL = "Cartographer storage engine not available"
_DUPLICATE_RUN_DETAIL = "A cartographer run is already active in this session"

#: The eight view categories accepted by the ``category`` query parameter.
_VALID_CATEGORIES: tuple[str, ...] = tuple(get_args(EndpointCategory))

#: The view kinds accepted by the ``kind`` query parameter.
_VALID_KINDS: tuple[str, ...] = tuple(get_args(EndpointKind))


def _require_kind(kind: str | None) -> None:
    """Reject an unknown ``kind`` with ``400`` and the list of valid values."""
    if kind is not None and kind not in _VALID_KINDS:
        raise HTTPException(
            status_code=400,
            detail=f"kind must be one of: {', '.join(_VALID_KINDS)}",
        )


class CartographerRunRequest(BaseModel):
    """Body of ``POST /api/v1/cartographer/run`` (every knob opt-in)."""

    fetch_static_assets: bool = False
    use_llm: bool = False
    max_llm_slices: int = Field(default=40, ge=1, le=200)
    max_static_requests: int = Field(default=35, ge=1, le=100)
    extension_dir: str | None = None


def mark_cartographer_config(request: Request, config: dict[str, Any]) -> None:
    """Stamp the server-owned ``enforce_scope`` mark on a cartographer config.

    Task 0.6 of ``pwnagent-framework-gaps``: a run requested with a token
    that is not ``full`` (``is_agent_scope``) downloads static assets only
    from URLs the live scope admits, so the server sets ``enforce_scope``
    to ``True``. Whatever the client sent under that key is dropped first
    (any value, any token) — the mark can neither be disabled by an
    ``agent`` nor enabled by a ``full`` token. *config* must be the server's
    own copy, never the client's mapping.
    """
    config.pop("enforce_scope", None)
    if is_agent_scope(request):
        config["enforce_scope"] = True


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


def _resolve_cartographer_storage(
    request: Request,
) -> tuple[CartographerStorage, str]:
    """Cartographer storage of the active session plus its name.

    ONE helper for ``GET /map`` and ``GET /tree``: session-scoped
    engine first, ``app.state.cartographer_engine`` when there is no session
    manager.

    Raises:
        HTTPException: ``409`` when there is no active session; ``503`` when
            the cartographer engine is missing.
    """
    mgr, session_name = _resolve_session(request)
    get_engine = getattr(mgr, "get_cartographer_engine", None)
    engine: Any = (
        get_engine()
        if callable(get_engine)
        else getattr(request.app.state, "cartographer_engine", None)
    )
    if engine is None:
        raise HTTPException(status_code=503, detail=_NO_ENGINE_DETAIL)
    return CartographerStorage(engine), session_name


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

    The config stored with the task is the server's own copy, and a token
    that is not ``full`` gets the server-set ``enforce_scope`` mark
    (:func:`mark_cartographer_config`): its static-asset harvest is then
    limited to URLs the live scope admits (task 0.6 of
    ``pwnagent-framework-gaps``).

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
    mark_cartographer_config(request, config_dict)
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
    kind: str | None = Query(default=None),
    host: str | None = Query(default=None),
    category: str | None = Query(default=None),
    include_hidden: bool = Query(default=False),
    include_discarded: bool = Query(default=False),
    limit: int = Query(default=100, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    run_id: str | None = Query(default=None),
    tested: bool | None = Query(default=None),
):
    """Return the persisted map of the active session's latest cartographer run.

    Before any run (or for an unknown ``run_id``) this answers ``200`` with
    ``has_run: false``, ``run_id: null``, ``summary: null`` and empty lists —
    an empty map is a valid state, not an error. ``section`` picks one
    projection (or ``all``); ``risk``/``host`` filter the matching sections;
    ``limit``/``offset`` paginate each list section.

    ``category`` (one of the eight view categories) and ``include_hidden``
    (boolean, default ``false``) filter the endpoint section exactly as the
    storage contract defines: an explicit ``category`` wins over
    ``include_hidden``; hidden categories (``unconfirmed`` included) are
    excluded by default and counted in the envelope's ``category_counts``.
    An unknown ``category`` answers ``400`` with the list of valid values
    instead of a ``500`` or a silent empty map. ``kind`` (``shadow`` or
    ``blocked``; anything else answers ``400`` with the list) filters the
    endpoint rows; the envelope's ``kind_counts`` is the same request without
    ``kind`` (``null`` when the read has no endpoints section). The ``host``
    filter is delegated to storage (it matches the row's ``host`` or any of
    its ``candidate_hosts``). ``include_discarded`` (boolean, default
    ``false``) shows the rows and ghost fields covered by an active discard;
    placement never changes between the two modes.

    Every endpoint row carries ``tested``: ``null`` when no answered probe
    matched it, otherwise ``{tools, count, last_status, last_at}`` (the
    session's route-test record paired with the row — probes never change
    ``evidence``/``kind``). ``tested=true|false`` filters the rows by that
    signal like any other filter (an invalid value is ``422``); the envelope
    carries ``tested_count`` (the request WITHOUT the filter), ``tested_since``
    and ``tested_truncated`` — ``null`` trio when the read has no endpoints
    section, and present even with an explicit ``run_id`` (what was tested
    belongs to the session). A session database without the route-test tables
    answers ``null`` rows and a zero count — never an error.
    """
    if category is not None and category not in _VALID_CATEGORIES:
        raise HTTPException(
            status_code=400,
            detail=f"category must be one of: {', '.join(_VALID_CATEGORIES)}",
        )
    _require_kind(kind)
    storage, session_name = _resolve_cartographer_storage(request)
    await storage.create_table()
    return await storage.get_map(
        section=section,
        risk=risk,
        kind=kind,
        host=host,
        category=category,
        include_hidden=include_hidden,
        include_discarded=include_discarded,
        limit=limit,
        offset=offset,
        run_id=run_id,
        session_id=session_name,
        tested=tested,
    )


@router.get("/tree")
async def get_cartographer_tree(
    request: Request,
    node: str | None = Query(default=None),
    category: str | None = Query(default=None),
    include_hidden: bool = Query(default=False),
    include_discarded: bool = Query(default=False),
    risk: Literal["high", "medium", "low"] | None = Query(default=None),
    kind: str | None = Query(default=None),
    host: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    run_id: str | None = Query(default=None),
    full: bool = Query(default=False),
    tested: bool | None = Query(default=None),
):
    """Return ONE level of the endpoint tree over the same view as ``/map``.

    ``node`` is the opaque id returned by a previous call (absent = root).
    The tree runs over the exact pipeline of ``/map``: merge, inferred-host
    grouping, ``can_target`` and the same filters, so the sum of the root's
    ``endpoint_count`` equals the total rows of ``/map?section=endpoints``.
    Opening a hidden-category node is the explicit request: it reads the same
    rows as ``include_hidden=true``; the other filters still apply and an
    explicit ``category`` that differs from the node's is ``404``. No run (or
    an unknown ``run_id``) is ``200`` with ``has_run: false`` and empty lists
    — never an error. An unknown ``category`` or a malformed ``node``
    (including a path prefix deeper than 32 segments) is ``400``; a
    well-formed ``node`` with no row under these filters is ``404`` unless it
    exists in the discard-free view (then it is ``200`` with empty lists
    and its ``discarded_count``). ``include_discarded`` (default ``false``)
    shows rows covered by an active discard; a node wholly covered by one
    opens as if it were ``true``. ``kind`` (``shadow`` or ``blocked``) filters
    the rows of the level; ``kind_counts`` on the envelope is the whole
    request without ``kind`` (like ``category_counts``). An unknown ``kind``
    is ``400`` with the list of valid values.

    The envelope carries ``trail``: the ordered node ids from the category
    down to the requested node (this one included; ``[]`` at the root) — the
    ids ``children`` returns when the tree is opened one level at a time with
    the same filters. Each side of the connection ``entities`` and each
    ``shared_id_keys`` outside route carries the trail of the deepest node
    holding that route in the filtered view, or ``null`` when the route is
    not in the view. ``full=true`` (default ``false``) exposes the endpoint
    rows of the page complete (the ``/map`` row shape plus ``discard`` and
    ``node``); the snippet is resolved for the page rows only.

    The published route-test signal works exactly as in ``/map``: every
    endpoint row carries ``tested`` (or ``null``) and each node carries its
    OWN ``tested_count`` — the same request WITHOUT the ``tested`` filter, so
    a wholly probed branch keeps counting in its mother under ``tested=false``.
    The envelope adds ``tested_since``/``tested_truncated`` and describes the
    WHOLE request even with a ``node``. ``tested=true|false`` filters the rows
    — the node and tree shape are decided over the ALREADY filtered rows, so
    with ``tested=false`` a wholly tested branch disappears and opening its
    ``node`` is ``404`` like any empty branch. An invalid ``tested`` value is
    ``422``.

    Each node also carries ``llm_label``: the cached LLM name of the branch,
    next to the syntactic ``label`` (which it never replaces), or ``null``
    until an LLM run labels it.
    """
    if category is not None and category not in _VALID_CATEGORIES:
        raise HTTPException(
            status_code=400,
            detail=f"category must be one of: {', '.join(_VALID_CATEGORIES)}",
        )
    _require_kind(kind)
    storage, session_name = _resolve_cartographer_storage(request)
    await storage.create_table()
    try:
        return await storage.get_tree(
            node=node,
            risk=risk,
            kind=kind,
            host=host,
            category=category,
            include_hidden=include_hidden,
            include_discarded=include_discarded,
            limit=limit,
            offset=offset,
            run_id=run_id,
            session_id=session_name,
            full=full,
            tested=tested,
        )
    except InvalidNodeId as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except NodeNotFound as exc:
        raise HTTPException(status_code=404, detail="node not found") from exc