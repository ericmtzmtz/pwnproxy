import weakref
from typing import Annotated, Any
from urllib.parse import urlparse

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import delete as sa_delete
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import defer, sessionmaker

from pwnproxy.services.pwnagent.session_identity import flow_identity
from pwnproxy.shared.db import FlowCommentORM, FlowRecord
from pwnproxy.transport.rest.flow_filters import (
    STATUS_CLASSES,
    build_flow_filters,
    host_matches,
)

router = APIRouter(prefix="/api/v1", tags=["traffic"])


class FlowOut(BaseModel):
    model_config = ConfigDict(extra="allow")

    id: int | None = None
    method: str | None = None
    url: str | None = None
    request_headers: dict[str, Any] | None = None
    request_body: str | None = None
    request_body_truncated: bool | None = None
    status_code: int | None = None
    response_headers: dict[str, Any] | None = None
    response_body: str | None = None
    response_body_truncated: bool | None = None
    timestamp: str | None = None
    duration_ms: float | None = None
    error: str | None = None
    tls: bool | None = None
    comment_count: int | None = None
    #: Additive (session identity, 31-dic-2026): a label decoded from a
    #: JWT-shaped session value of the request headers -- never a credential.
    session_identity: dict[str, Any] | None = None


class OutscopeResponse(BaseModel):
    model_config = ConfigDict(extra="allow")

    status: str | None = None
    message: str | None = None
    out_of_scope: list[str] = Field(default_factory=list)


class CommentCreate(BaseModel):
    body: str = Field(..., min_length=1)
    kind: str = Field(default="note")
    resolved: bool = False
    author: str | None = None


class CommentUpdate(BaseModel):
    body: str | None = None
    kind: str | None = None
    resolved: bool | None = None


class CommentOut(BaseModel):
    model_config = ConfigDict(extra="allow")

    id: int
    flow_id: int
    body: str
    kind: str
    resolved: bool
    author: str | None = None
    created_at: str | None = None
    updated_at: str | None = None


def _flow_to_dict(f: FlowRecord, comment_count: int = 0, include_bodies: bool = True) -> dict:
    """Convert FlowRecord to JSON-safe dict, encoding binary fields.

    With ``include_bodies=False`` the payload columns were deferred in the
    query (``_flow_select(False)``) and never read: they are reported as
    ``null`` — "not loaded", a different answer from "empty". Touching the
    deferred attributes here would fire a lazy load, which on this async
    session raises.
    """
    payload = include_bodies
    return {
        "id": f.id,
        "method": f.method,
        "url": f.url,
        "request_headers": f.request_headers if payload else None,
        "request_body": (
            f.request_body.decode("utf-8", errors="replace") if payload and f.request_body else None
        ),
        "request_body_truncated": f.request_body_truncated,
        "status_code": f.status_code,
        "response_headers": f.response_headers if payload else None,
        "response_body": (
            f.response_body.decode("utf-8", errors="replace") if payload and f.response_body else None
        ),
        "response_body_truncated": f.response_body_truncated,
        "timestamp": f.timestamp.isoformat() if f.timestamp else None,
        "duration_ms": f.duration_ms,
        "error": f.error,
        "tls": f.tls,
        "comment_count": comment_count,
        # Additive (session identity): a label, not a credential; None when the
        # headers were not loaded (include_bodies=False) or the session is opaque.
        "session_identity": flow_identity(f) if payload else None,
    }


#: Columns the list endpoint leaves out of the SELECT when the bodies and
#: headers are not asked for. Deferring them keeps the ORM entity (one type of
#: row in every branch) while the payload never travels from the database: a
#: 100-flow page of 125 KB bodies is 13 MB even before JSON encoding.
_FLOW_PAYLOAD_COLUMNS = (
    FlowRecord.request_headers,
    FlowRecord.request_body,
    FlowRecord.response_headers,
    FlowRecord.response_body,
)


def _flow_select(include_bodies: bool) -> Any:
    """``select(FlowRecord)``, with the payload columns deferred unless asked."""
    stmt = select(FlowRecord)
    if not include_bodies:
        stmt = stmt.options(*(defer(column) for column in _FLOW_PAYLOAD_COLUMNS))
    return stmt


def _comment_to_dict(c: dict) -> dict:
    d = dict(c)
    if d.get("created_at") is not None and hasattr(d["created_at"], "isoformat"):
        d["created_at"] = d["created_at"].isoformat()
    if d.get("updated_at") is not None and hasattr(d["updated_at"], "isoformat"):
        d["updated_at"] = d["updated_at"].isoformat()
    return d


#: Engines whose ``flow_comments`` table was already ensured in this process.
#: ``create_all`` is idempotent but still opens a write transaction and a
#: reflection query on every request; once per engine is enough.
_COMMENT_TABLE_ENSURED: "weakref.WeakSet[Any]" = weakref.WeakSet()


async def _ensure_comment_table(engine) -> None:
    """Ensure flow_comments table exists (create_all is idempotent)."""
    if engine in _COMMENT_TABLE_ENSURED:
        return
    from pwnproxy.shared.db import Base

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    _COMMENT_TABLE_ENSURED.add(engine)


@router.get("/flows", response_model=list[FlowOut])
async def list_flows(
    request: Request,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    since_id: int | None = Query(None, ge=0, description="Return only flows with id > since_id"),
    host: str | None = Query(None, description="Case-insensitive hostname substring (e.g. studio.arc.io)"),
    path_contains: str | None = Query(None, description="Case-insensitive path/query substring (e.g. /api/sandbox)"),
    method: str | None = Query(None, description="Exact HTTP method, case-insensitive (e.g. POST)"),
    status_code: int | None = Query(None, description="Exact response status code (e.g. 401)"),
    q: str | None = Query(
        None, description="Case-insensitive substring of the whole URL (host, path or query)"
    ),
    status_class: Annotated[
        int | None, Query(description="Status band: 2, 3, 4 or 5 (hundreds digit)")
    ] = None,
    before_id: int | None = Query(
        None, ge=0, description="Return only flows with id < before_id (older page)"
    ),
    include_bodies: bool = Query(
        True,
        description=(
            "Include request/response headers and bodies. Pass false for list views: "
            "the payload columns are not read from the database and come back as null."
        ),
    ),
):
    if status_class is not None and status_class not in STATUS_CLASSES:
        raise HTTPException(status_code=422, detail="status_class must be 2, 3, 4 or 5")
    if since_id is not None and before_id is not None:
        raise HTTPException(
            status_code=422, detail="since_id and before_id cannot be combined"
        )
    engine = request.app.state.session_manager.get_traffic_engine()
    factory = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with factory() as session:
        stmt = _flow_select(include_bodies)
        filters = build_flow_filters(
            host=host,
            path_contains=path_contains,
            method=method,
            status_code=status_code,
            q=q,
            status_class=status_class,
        )
        if filters:
            stmt = stmt.where(*filters)
        # One entity in every branch, with the payload columns deferred when
        # the caller did not ask for them: `_flow_to_dict` never touches a
        # deferred attribute when `include_bodies` is False (a lazy load on
        # this async session would raise).
        if host and since_id is None:
            # The SQL ILIKE can still match through the path, so the hostname
            # is confirmed in Python — but paging must never build a giant
            # IN (...) (SQLite caps IN at 32,766 parameters and 42M-flow
            # sessions must not load the table into RAM). Page by cursor
            # (id < last_id) over bounded batches until offset+limit
            # hostname-verified survivors are collected. ``before_id`` starts
            # the same walk below an id, so "older" pages stay contiguous.
            batch_size = max((offset + limit) * 3, 250)
            survivors: list[FlowRecord] = []
            last_id: int | None = None
            while len(survivors) < offset + limit:
                page = stmt
                cursor = last_id if last_id is not None else before_id
                if cursor is not None:
                    page = page.where(FlowRecord.id < cursor)
                batch = (
                    await session.execute(page.order_by(FlowRecord.id.desc()).limit(batch_size))
                ).scalars().all()
                if not batch:
                    break
                survivors.extend(f for f in batch if host_matches(f.url, host))
                last_id = batch[-1].id
                if len(batch) < batch_size:
                    break
            flows = survivors[offset : offset + limit]
        elif since_id is not None:
            result = await session.execute(
                stmt.where(FlowRecord.id > since_id).order_by(FlowRecord.id.asc())
            )
            flows = result.scalars().all()
            if host:
                flows = [f for f in flows if host_matches(f.url, host)]
        else:
            page_stmt = stmt
            if before_id is not None:
                page_stmt = page_stmt.where(FlowRecord.id < before_id)
            result = await session.execute(
                page_stmt.order_by(FlowRecord.id.desc()).limit(limit).offset(offset)
            )
            flows = result.scalars().all()
        if not flows:
            return []
        # Batch comment counts with one grouped query
        await _ensure_comment_table(engine)
        flow_ids = [f.id for f in flows]
        cnt_result = await session.execute(
            select(FlowCommentORM.flow_id, func.count(FlowCommentORM.id))
            .where(FlowCommentORM.flow_id.in_(flow_ids))
            .group_by(FlowCommentORM.flow_id)
        )
        counts = dict(cnt_result.all())
        return [
            _flow_to_dict(f, comment_count=counts.get(f.id, 0), include_bodies=include_bodies)
            for f in flows
        ]


@router.get("/flows/{flow_id}", response_model=FlowOut)
async def get_flow(request: Request, flow_id: int):
    engine = request.app.state.session_manager.get_traffic_engine()
    factory = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with factory() as session:
        result = await session.execute(select(FlowRecord).where(FlowRecord.id == flow_id))
        flow = result.scalar_one_or_none()
        if not flow:
            raise HTTPException(status_code=404, detail="Flow not found")
        # comment count
        await _ensure_comment_table(engine)
        cnt_result = await session.execute(
            select(func.count(FlowCommentORM.id)).where(FlowCommentORM.flow_id == flow_id)
        )
        cnt = cnt_result.scalar() or 0
        return _flow_to_dict(flow, comment_count=cnt)


@router.delete("/flows/{flow_id}", status_code=204)
async def delete_flow(request: Request, flow_id: int):
    engine = request.app.state.session_manager.get_traffic_engine()
    factory = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with factory() as session:
        # Cascade delete comments first
        await _ensure_comment_table(engine)
        await session.execute(sa_delete(FlowCommentORM).where(FlowCommentORM.flow_id == flow_id))
        result = await session.execute(sa_delete(FlowRecord).where(FlowRecord.id == flow_id))
        await session.commit()
        if result.rowcount == 0:
            raise HTTPException(status_code=404, detail="Flow not found")


@router.delete("/flows", status_code=204)
async def clear_flows(request: Request):
    engine = request.app.state.session_manager.get_traffic_engine()
    factory = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with factory() as session:
        await _ensure_comment_table(engine)
        await session.execute(sa_delete(FlowCommentORM))
        await session.execute(sa_delete(FlowRecord))
        await session.commit()


@router.post("/flows/{flow_id}/outscope", status_code=200, response_model=OutscopeResponse)
async def outscope_flow(request: Request, flow_id: int):
    engine = request.app.state.session_manager.get_traffic_engine()
    factory = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with factory() as session:
        result = await session.execute(select(FlowRecord).where(FlowRecord.id == flow_id))
        flow = result.scalar_one_or_none()
        if not flow:
            raise HTTPException(status_code=404, detail="Flow not found")

    parsed = urlparse(flow.url)
    host = parsed.hostname or ""
    if not host:
        raise HTTPException(status_code=400, detail="Could not parse host from flow URL")

    manager = request.app.state.session_manager
    patterns = [host, f"*.{host}"]
    added = []
    for p in patterns:
        if p not in manager.scope.out_of_scope:
            manager.scope.out_of_scope.append(p)
            added.append(p)

    if added:
        manager.mark_unsaved()

    return {"status": "ok", "message": f"Added {', '.join(added)} to out-of-scope", "out_of_scope": manager.scope.out_of_scope}


# ── Comment CRUD ──────────────────────────────────────────────────


@router.get("/flows/{flow_id}/comments", response_model=list[CommentOut])
async def list_flow_comments(flow_id: int, request: Request):
    engine = request.app.state.session_manager.get_traffic_engine()
    factory = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with factory() as session:
        flow_res = await session.execute(select(FlowRecord).where(FlowRecord.id == flow_id))
        if flow_res.scalar_one_or_none() is None:
            raise HTTPException(status_code=404, detail="Flow not found")
    await _ensure_comment_table(engine)
    from pwnproxy.shared.comments.storage import FlowCommentStorage

    storage = FlowCommentStorage(engine)
    rows = await storage.list_by_flow(flow_id)
    return [_comment_to_dict(r) for r in rows]


@router.post("/flows/{flow_id}/comments", response_model=CommentOut, status_code=201)
async def create_flow_comment(flow_id: int, payload: CommentCreate, request: Request):
    if payload.kind.lower() not in ("note", "flag", "todo"):
        raise HTTPException(status_code=422, detail="Invalid kind: must be note, flag, or todo")
    engine = request.app.state.session_manager.get_traffic_engine()
    factory = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with factory() as session:
        flow_res = await session.execute(select(FlowRecord).where(FlowRecord.id == flow_id))
        if flow_res.scalar_one_or_none() is None:
            raise HTTPException(status_code=404, detail="Flow not found")
    await _ensure_comment_table(engine)
    from pwnproxy.shared.comments.storage import FlowCommentStorage

    storage = FlowCommentStorage(engine)
    row = await storage.create(
        flow_id, body=payload.body, kind=payload.kind, resolved=payload.resolved, author=payload.author
    )
    hook_bus = getattr(request.app.state, "hook_bus", None)
    if hook_bus:
        try:
            sid = getattr(request.app.state.session_manager, "active_name", None) or ""
            evt = {"flow_id": flow_id, "comment_id": row["id"], **row}
            if sid:
                evt["session_id"] = sid
            hook_bus.publish("comment.created", evt)
        except Exception:
            pass
    return _comment_to_dict(row)


@router.patch("/flows/{flow_id}/comments/{comment_id}", response_model=CommentOut)
async def update_flow_comment(flow_id: int, comment_id: int, payload: CommentUpdate, request: Request):
    if payload.kind is not None and payload.kind.lower() not in ("note", "flag", "todo"):
        raise HTTPException(status_code=422, detail="Invalid kind: must be note, flag, or todo")
    engine = request.app.state.session_manager.get_traffic_engine()
    factory = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with factory() as session:
        flow_res = await session.execute(select(FlowRecord).where(FlowRecord.id == flow_id))
        if flow_res.scalar_one_or_none() is None:
            raise HTTPException(status_code=404, detail="Flow not found")
    await _ensure_comment_table(engine)
    from pwnproxy.shared.comments.storage import FlowCommentStorage

    storage = FlowCommentStorage(engine)
    # verify comment belongs to flow
    existing = await storage.get(comment_id)
    if not existing or existing["flow_id"] != flow_id:
        raise HTTPException(status_code=404, detail="Comment not found")
    updated = await storage.update(comment_id, body=payload.body, kind=payload.kind, resolved=payload.resolved)
    if not updated:
        raise HTTPException(status_code=404, detail="Comment not found")
    hook_bus = getattr(request.app.state, "hook_bus", None)
    if hook_bus:
        try:
            sid = getattr(request.app.state.session_manager, "active_name", None) or ""
            evt = {"flow_id": flow_id, "comment_id": comment_id, **updated}
            if sid:
                evt["session_id"] = sid
            hook_bus.publish("comment.updated", evt)
        except Exception:
            pass
    return _comment_to_dict(updated)


@router.delete("/flows/{flow_id}/comments/{comment_id}", status_code=204)
async def delete_flow_comment(flow_id: int, comment_id: int, request: Request):
    engine = request.app.state.session_manager.get_traffic_engine()
    factory = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with factory() as session:
        flow_res = await session.execute(select(FlowRecord).where(FlowRecord.id == flow_id))
        if flow_res.scalar_one_or_none() is None:
            raise HTTPException(status_code=404, detail="Flow not found")
    await _ensure_comment_table(engine)
    from pwnproxy.shared.comments.storage import FlowCommentStorage

    storage = FlowCommentStorage(engine)
    existing = await storage.get(comment_id)
    if not existing or existing["flow_id"] != flow_id:
        raise HTTPException(status_code=404, detail="Comment not found")
    await storage.delete(comment_id)
    hook_bus = getattr(request.app.state, "hook_bus", None)
    if hook_bus:
        try:
            sid = getattr(request.app.state.session_manager, "active_name", None) or ""
            evt = {"flow_id": flow_id, "comment_id": comment_id}
            if sid:
                evt["session_id"] = sid
            hook_bus.publish("comment.deleted", evt)
        except Exception:
            pass
