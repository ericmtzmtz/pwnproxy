"""Surgical replay of a captured flow: ``POST /api/v1/repeater/replay-flow``.

The pain this solves: an agent exploiting IDOR/BFLA/mass-assignment has to
rebuild a raw HTTP request from scratch and loses the session cookies, the
CSRF headers or ``Content-Length``. Here the flow is re-sent **as captured**
and only the pieces the agent explicitly overrides are mutated — the request
secrets (``Cookie``/``Authorization``) are re-used server-side and never
appear in the answer.

Lives in a sibling module on purpose: ``repeater.py`` is already over the
file-size budget, and this endpoint needs its own request model and its own
mutation pipeline.
"""

import json
import time
from datetime import datetime
from typing import Any
from urllib.parse import urlparse, urlunparse

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import sessionmaker

from pwnproxy.services.repeater.engine import RepeaterEngine
from pwnproxy.services.repeater.integration import (
    BINARY_BODY_BASE64_HEADER,
    raw_request_body_text,
)
from pwnproxy.shared.db import FlowRecord
from pwnproxy.transport.rest.crawler import enforce_single_target_policy
from pwnproxy.transport.rest.repeater import (
    _get_session_name,
    _load_tabs,
    _next_tab_id,
    _save_tabs,
)
from pwnproxy.transport.rest.scope_gate import SCOPE_GATE_RESPONSES

router = APIRouter(prefix="/api/v1", tags=["repeater"])

#: Response body cap (8 KB): enough to prove impact, small enough for an
#: agent's context window. ``body_truncated`` says when it bit.
MAX_RESPONSE_BODY = 8192

#: Headers httpx must derive itself from the URL and the body.
_RECOMPUTED_HEADERS = ("host", "content-length")

class ReplayFlowRequest(BaseModel):
    """Surgical mutations applied on top of a captured flow."""

    flow_id: int
    method: str | None = None
    url: str | None = None
    path: str | None = None
    header_overrides: dict[str, str | None] | None = None
    json_patch: dict[str, Any] | None = None
    body: str | None = None
    save_tab: bool = False
    tab_name: str | None = None
    #: Additive flag (change ``raw-wire-transport``): ``True`` lets the
    #: declared ``Content-Length`` travel as written; the default ``False``
    #: keeps today's behaviour of dropping it so httpx recomputes it.
    keep_content_length: bool = False


class ReplayFlowResponse(BaseModel):
    task_id: str
    status_code: int
    headers: dict
    body: str
    body_truncated: bool
    elapsed_ms: float
    url_sent: str
    method_sent: str


def _resolve_url(flow_url: str, url: str | None, path: str | None) -> str:
    """Resolve the URL to send: full override, path-only override, or original."""
    if url is not None and path is not None:
        raise HTTPException(status_code=422, detail="url and path are mutually exclusive")
    if url is not None:
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise HTTPException(status_code=422, detail="url must be an absolute http(s) URL")
        return url
    if path is not None:
        base = urlparse(flow_url)
        if not base.scheme or not base.netloc:
            raise HTTPException(status_code=422, detail="cannot resolve path: flow URL is not absolute")
        override = urlparse(path if path.startswith("/") else f"/{path}")
        return urlunparse((base.scheme, base.netloc, override.path, "", override.query, ""))
    return flow_url


def _apply_json_patch(original_body: str | None, patch: dict[str, Any]) -> str:
    """Clone the captured JSON object and apply the patch keys.

    Dotted keys (``"data.urlId"``) create/update nested dicts, so an agent can
    reach a ghost field without resending the whole body.
    """
    if not original_body or not original_body.strip():
        raise HTTPException(status_code=422, detail="json_patch needs the original flow to have a body")
    try:
        data = json.loads(original_body)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail="json_patch needs the original body to be valid JSON") from exc
    if not isinstance(data, dict):
        raise HTTPException(status_code=422, detail="json_patch needs the original body to be a JSON object")
    patched = json.loads(json.dumps(data))
    for key, value in patch.items():
        if "." in key:
            node = patched
            parts = key.split(".")
            for part in parts[:-1]:
                if not isinstance(node.get(part), dict):
                    node[part] = {}
                node = node[part]
            node[parts[-1]] = value
        else:
            patched[key] = value
    return json.dumps(patched)


def _build_headers(
    flow: FlowRecord,
    overrides: dict[str, str | None] | None,
    keep_content_length: bool = False,
) -> dict[str, str]:
    """Clone the captured request headers, apply overrides, drop Host/Content-Length.

    Overrides are case-insensitive: a ``str`` value adds or replaces the
    header, a ``None`` value removes it (auth bypass: ``{"Authorization": None}``).
    ``keep_content_length`` (additive flag, change ``raw-wire-transport``)
    keeps the captured ``Content-Length`` so httpx/h11 send it as written; the
    default drops it so httpx recomputes it from the final body.
    """
    headers = dict(flow.request_headers or {})
    for name, value in (overrides or {}).items():
        existing = next((k for k in headers if k.lower() == name.lower()), None)
        if value is None:
            if existing is not None:
                del headers[existing]
        elif existing is not None:
            headers[existing] = value
        else:
            headers[name] = value
    recomputed = ("host",) if keep_content_length else _RECOMPUTED_HEADERS
    for special in recomputed:
        for key in [k for k in headers if k.lower() == special]:
            del headers[key]
    return headers


def _set_header(headers: dict[str, str], name: str, value: str) -> None:
    existing = next((k for k in headers if k.lower() == name.lower()), None)
    if existing is not None:
        headers[existing] = value
    else:
        headers[name] = value


def _resolve_body(
    payload: ReplayFlowRequest, original_body: bytes | None
) -> tuple[str | bytes, bool]:
    """Return ``(body, json_patched)`` for the body to send.

    An untouched body that is valid UTF-8 stays text (the engine keeps its
    multipart framing normalization); a body that is not valid UTF-8 is
    returned as the captured **bytes**, so the engine resends them byte for
    byte instead of a lossy ``errors="replace"`` decode. A ``json_patch``
    needs JSON text: a binary original is refused with the same ``422`` as
    invalid JSON.
    """
    if payload.json_patch is not None and payload.body is not None:
        raise HTTPException(status_code=422, detail="json_patch and body are mutually exclusive")
    if payload.json_patch is not None:
        try:
            original = original_body.decode("utf-8") if original_body else None
        except UnicodeDecodeError as exc:
            raise HTTPException(
                status_code=422, detail="json_patch needs the original body to be valid JSON"
            ) from exc
        return _apply_json_patch(original, payload.json_patch), True
    if payload.body is not None:
        return payload.body, False
    if not original_body:
        return "", False
    try:
        return original_body.decode("utf-8"), False
    except UnicodeDecodeError:
        return original_body, False


def _build_raw_request(
    method: str, url: str, headers: dict[str, str], body: str | bytes
) -> str:
    """Serialize the sent request to raw HTTP (what a Repeater tab stores).

    Absolute-form target: the tab must keep the scheme of the URL that was
    replayed, otherwise re-sending it from the Repeater would fall back to
    http and get a 301 from the https origin.

    A body that is not valid UTF-8 cannot be stored as text losslessly: it is
    published base64-encoded behind the ``X-Pwnproxy-Body-Base64`` marker
    header (see ``services.repeater.integration.raw_request_body_text``), so
    the tab shows the encoding explicitly instead of replacement characters.
    """
    parsed = urlparse(url)
    lines = [f"{method} {url} HTTP/1.1"]
    has_host = False
    for name, value in headers.items():
        if name.lower() == "host":
            has_host = True
        lines.append(f"{name}: {value}")
    if not has_host:
        lines.append(f"Host: {parsed.netloc}")
    body_text, is_base64 = (
        raw_request_body_text(body) if isinstance(body, bytes) else (body, False)
    )
    if is_base64:
        lines.append(f"{BINARY_BODY_BASE64_HEADER}: true")
    lines.append("")
    if body_text:
        lines.append(body_text)
    return "\r\n".join(lines)


@router.post(
    "/repeater/replay-flow",
    response_model=ReplayFlowResponse,
    responses=SCOPE_GATE_RESPONSES,
)
async def replay_flow(request: Request, payload: ReplayFlowRequest):
    """Re-send a captured flow with surgical mutations (see ``ReplayFlowRequest``).

    The request secrets of the captured flow (cookies, Authorization) are
    reused server-side and never echoed back: the answer carries only the
    server's response plus ``url_sent``/``method_sent``.

    The final URL must pass the strict target-policy gate for every token
    (session scope on, at least one include rule, URL in scope); the refusal
    (``409``/``422``, see ``TargetBlockedDetail``) runs before the captured
    headers are assembled, before any task row or tab is created, and
    before anything is sent.
    """
    from pwnproxy.transport.rest.tasks import get_task_store

    store = get_task_store(request)

    traffic_engine = request.app.state.session_manager.get_traffic_engine()
    factory = sessionmaker(traffic_engine, class_=AsyncSession, expire_on_commit=False)
    async with factory() as session:
        result = await session.execute(select(FlowRecord).where(FlowRecord.id == payload.flow_id))
        flow = result.scalar_one_or_none()
    if flow is None:
        raise HTTPException(status_code=404, detail="Flow not found")

    url_sent = _resolve_url(flow.url, payload.url, payload.path)
    # Strict gate on the final URL, for every token, before the captured
    # credentials are assembled into headers or anything is persisted/sent.
    enforce_single_target_policy(request, url_sent, "replay")
    method_sent = (payload.method or flow.method or "GET").upper()
    headers = _build_headers(flow, payload.header_overrides, payload.keep_content_length)
    body_text, json_patched = _resolve_body(payload, flow.request_body)
    if json_patched:
        _set_header(headers, "Content-Type", "application/json")

    session_mgr = getattr(request.app.state, "session_manager", None)
    session_name = session_mgr.active_name if session_mgr else ""
    task_id = await store.create(
        "repeater", {"source": "replay_flow", "flow_id": payload.flow_id}, session_name=session_name
    )

    if payload.save_tab:
        tab_session = _get_session_name(request)
        tabs = _load_tabs(tab_session)
        tid = _next_tab_id(tab_session)
        now = datetime.now().isoformat()
        tabs[tid] = {
            "id": tid,
            "name": payload.tab_name or f"replay-flow-{payload.flow_id}",
            "raw_request": _build_raw_request(method_sent, url_sent, headers, body_text),
            "created_at": now,
            "updated_at": now,
        }
        _save_tabs(tab_session, tabs)

    await store.update(task_id, status="running", total=1)
    start = time.monotonic()
    engine = RepeaterEngine()
    try:
        # Default path keeps the pre-change call shape exactly (the flag is
        # only forwarded when opted into; ``test_flow_search_and_replay.py``
        # pins the single-argument ``engine.send`` signature).
        send_kwargs = {"keep_content_length": True} if payload.keep_content_length else {}
        resp = await engine.send(
            {
                "method": method_sent,
                "url": url_sent,
                "path": urlparse(url_sent).path or "/",
                "headers": headers,
                "body": body_text,
            },
            **send_kwargs,
        )
        elapsed = (time.monotonic() - start) * 1000
        resp_text = resp.text or ""
        result_dict = {
            "status_code": resp.status_code,
            "headers": dict(resp.headers),
            "body": resp_text[:MAX_RESPONSE_BODY],
            "duration_ms": round(elapsed, 1),
        }
        await store.update(task_id, status="completed", progress=1, result=result_dict)
        return ReplayFlowResponse(
            task_id=task_id,
            status_code=resp.status_code,
            headers=dict(resp.headers),
            body=resp_text[:MAX_RESPONSE_BODY],
            body_truncated=len(resp_text) > MAX_RESPONSE_BODY,
            elapsed_ms=round(elapsed, 1),
            url_sent=url_sent,
            method_sent=method_sent,
        )
    except Exception as e:
        elapsed = (time.monotonic() - start) * 1000
        error_result = {
            "status_code": 0,
            "headers": {},
            "body": "",
            "duration_ms": round(elapsed, 1),
            "error": str(e),
        }
        await store.update(task_id, status="completed", progress=1, result=error_result)
        raise HTTPException(status_code=500, detail=str(e)) from e
    finally:
        await engine.close()