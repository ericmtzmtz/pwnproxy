import json
import time
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from pwnproxy.services.repeater.engine import RepeaterEngine
from pwnproxy.services.repeater.parser import parse_raw_request, resolve_request_url
from pwnproxy.services.repeater.raw_transport import (
    RepeaterSendRequest,
    RepeaterSendResponse,
    dry_run_plan,
    failed_evidence,
    raw_response_fields,
    redacted_request_text,
    session_scope_checker,
    validate_raw_payload,
)
from pwnproxy.services.session.host_judgment import judge_host_header
from pwnproxy.services.session.target_policy import (
    TARGET_OUT_OF_SCOPE,
    build_target_blocked_message,
)
from pwnproxy.shared.api_token import SCOPE_FULL
from pwnproxy.shared.wire import ScopeViolationError
from pwnproxy.transport.rest.auth import WWW_AUTHENTICATE
from pwnproxy.transport.rest.crawler import TargetBlockedDetail, enforce_single_target_policy
from pwnproxy.transport.rest.plugin_config import _scope
from pwnproxy.transport.rest.scope_gate import SCOPE_GATE_RESPONSES

router = APIRouter(prefix="/api/v1", tags=["repeater"])

#: The ``403`` of the raw-sending token gate (design D7 parity): real raw
#: sending needs a ``full`` token; ``dry_run`` is open to ``agent`` tokens too.
RAW_SEND_SCOPE_REQUIRED_DETAIL = (
    "Real raw sending requires a token of scope 'full'; "
    "dry_run=true returns the validated plan without sending anything."
)

# --- Tab models ---

class RepeaterTabCreate(BaseModel):
    name: str | None = None
    raw_request: str = ""


class RepeaterTabUpdate(BaseModel):
    name: str | None = None
    raw_request: str | None = None
    last_task_id: str | None = None


class RepeaterTabOut(BaseModel):
    id: int
    name: str
    raw_request: str
    last_task_id: str | None = None
    created_at: str
    updated_at: str


# --- In-memory tab store per session ---
# _tab_store[ session_name ] = { id: tab_dict, ... }
_tab_store: dict[str, dict[int, dict]] = {}
_next_ids: dict[str, int] = {}


def _tabs_path(session_name: str) -> Path:
    # The manager owns the sessions root (SESSIONS_ROOT, derived from
    # config_dir()); read it at call time so patches and PWNPROXY_CONFIG_DIR
    # are honoured instead of a second hand-built path.
    from pwnproxy.services.session import manager as session_manager_module

    return Path(session_manager_module.SESSIONS_ROOT) / session_name / "tabs.json"


def _load_tabs(session_name: str) -> dict[int, dict]:
    if session_name in _tab_store:
        return _tab_store[session_name]
    path = _tabs_path(session_name)
    tabs: dict[int, dict] = {}
    max_id = 0
    if path.exists():
        raw = json.loads(path.read_text())
        for t in raw:
            tid = t["id"]
            tabs[tid] = t
            max_id = max(max_id, tid)
    _next_ids[session_name] = max_id + 1
    _tab_store[session_name] = tabs
    return tabs


def _save_tabs(session_name: str, tabs: dict[int, dict]) -> None:
    path = _tabs_path(session_name)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(list(tabs.values()), indent=2))
    _tab_store[session_name] = tabs


def _next_tab_id(session_name: str) -> int:
    nid = _next_ids.get(session_name, 1)
    _next_ids[session_name] = nid + 1
    return nid


def _get_session_name(request: Request) -> str:
    mgr = getattr(request.app.state, "session_manager", None)
    return mgr.active_name if mgr and mgr.active_name else "default"


# --- Tab CRUD endpoints ---

@router.get("/repeater/tabs", response_model=list[RepeaterTabOut])
async def list_tabs(request: Request):
    session = _get_session_name(request)
    tabs = _load_tabs(session)
    return [RepeaterTabOut(**t) for t in sorted(tabs.values(), key=lambda x: x["id"])]


@router.post("/repeater/tabs", response_model=RepeaterTabOut, status_code=201)
async def create_tab(request: Request, body: RepeaterTabCreate):
    session = _get_session_name(request)
    tabs = _load_tabs(session)
    tid = _next_tab_id(session)
    now = datetime.now().isoformat()
    tab = {
        "id": tid,
        "name": body.name or str(tid),
        "raw_request": body.raw_request,
        "created_at": now,
        "updated_at": now,
    }
    tabs[tid] = tab
    _save_tabs(session, tabs)
    return RepeaterTabOut(**tab)


@router.put("/repeater/tabs/{tab_id}", response_model=RepeaterTabOut)
async def update_tab(request: Request, tab_id: int, body: RepeaterTabUpdate):
    session = _get_session_name(request)
    tabs = _load_tabs(session)
    if tab_id not in tabs:
        raise HTTPException(status_code=404, detail=f"Tab {tab_id} not found")
    tab = tabs[tab_id]
    if body.name is not None:
        tab["name"] = body.name
    if body.raw_request is not None:
        tab["raw_request"] = body.raw_request
    tab["updated_at"] = datetime.now().isoformat()
    tabs[tab_id] = tab
    _save_tabs(session, tabs)
    return RepeaterTabOut(**tab)


@router.delete("/repeater/tabs/{tab_id}", status_code=204)
async def delete_tab(request: Request, tab_id: int):
    session = _get_session_name(request)
    tabs = _load_tabs(session)
    if tab_id not in tabs:
        raise HTTPException(status_code=404, detail=f"Tab {tab_id} not found")
    del tabs[tab_id]
    _save_tabs(session, tabs)


# --- Send endpoint ---
# (The request/response models live in services/repeater/raw_transport.py.)

def _target_blocked_detail(url: str) -> dict:
    """The structured ``409`` detail, verbatim same format as ``/crawler/start``."""
    message = build_target_blocked_message(TARGET_OUT_OF_SCOPE, urls=[url])
    return TargetBlockedDetail(
        reason=TARGET_OUT_OF_SCOPE, message=message, urls=[url]
    ).model_dump()


def _host_header_values(headers: object) -> tuple[str, ...]:
    """Every ``Host`` value of a parsed header dict, whatever its casing.

    ``parse_raw_request`` keys headers by the literal name written in the
    request, so ``Host``, ``host`` and ``HOST`` are distinct keys and each one
    is a value the request carries (httpx sends both ``Host`` and ``host``
    when both are present). Blank values name no host and are kept out.
    """
    if not isinstance(headers, dict):
        return ()
    return tuple(
        str(value).strip()
        for key, value in headers.items()
        if isinstance(key, str) and key.lower() == "host" and str(value).strip()
    )


def _raw_host_header(raw_request: str) -> str | None:
    """The literal ``Host`` value of a raw request, or ``None``.

    Read from ``parse_raw_request``'s own header dict (case-insensitive lookup)
    so the gate judges the same value the bytes will carry; an unparseable
    request answers ``None`` here (the 400 came from ``validate_raw_payload``
    before reaching this gate).
    """
    try:
        parsed = parse_raw_request(raw_request)
    except ValueError:
        return None
    for key, value in (parsed.get("headers") or {}).items():
        if key.lower() == "host":
            return str(value)
    return None


def _enforce_host_header(request: Request, url: str, host_header: str | None) -> None:
    """Refuse a raw send whose ``Host`` header violates the scope, or return.

    Companion of :func:`enforce_single_target_policy` for non-``full`` tokens:
    the target URL verdict already ran; this adds the ``Host`` verdict of
    :func:`~pwnproxy.services.session.host_judgment.judge_host_header` on the
    literal header value (a live OOB DNS canary ``Host`` is allowed). Same
    ``409``/``422`` with ``TargetBlockedDetail``; nothing to do when the
    ``Host`` matches the URL host or there is no header.
    """
    from pwnproxy.services.session.target_policy import TARGET_SCOPE_OFF
    from pwnproxy.transport.rest.crawler import (
        _raise_target_blocked,
        _target_policy_scope,
    )
    from pwnproxy.transport.rest.plugins import _dns_domain

    if not host_header or not host_header.strip():
        return
    scope = _target_policy_scope(request)
    if scope is None:
        _raise_target_blocked(request, "repeater", TARGET_SCOPE_OFF, [])
        return
    reason = judge_host_header(scope, url, host_header, _dns_domain())
    if reason is None:
        return
    blocked: list[str] = []
    if reason == TARGET_OUT_OF_SCOPE:
        blocked = [f"{urlparse(url).scheme}://{host_header.strip()}{urlparse(url).path}"]
    _raise_target_blocked(request, "repeater", reason, blocked)


async def _send_raw(
    request: Request,
    body: RepeaterSendRequest,
    store,
    session_name: str,
) -> RepeaterSendResponse:
    """Handle ``wire_mode="raw_http1"`` (change ``raw-wire-transport``, lote C).

    Gates, all before any socket opens: token scope (``403``), payload/target
    validation (``400``), session scope (``409``, checked for ``dry_run`` too);
    ``dry_run=True`` stops at the validated plan.
    """
    if not body.dry_run and _scope(request) != SCOPE_FULL:
        raise HTTPException(
            status_code=403,
            detail=RAW_SEND_SCOPE_REQUIRED_DETAIL,
            headers={"WWW-Authenticate": WWW_AUTHENTICATE},
        )
    try:
        target, first, follow_up = validate_raw_payload(
            body.raw_request,
            body.follow_up_raw_request,
            body.url,
            pause_offset=body.pause_offset,
            pause_ms=body.pause_ms,
            detect_early_response=body.detect_early_response,
            abort_on_early_response=body.abort_on_early_response,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    # Session scope gate (design D3/D7): the verdict runs BEFORE any socket opens.
    # A ``full`` token keeps the historical verdict exactly (``is_in_scope``,
    # ``409``); any other token — ``agent`` or unknown — gets the strict
    # target-policy gate on the same resolved target URL, plus the ``Host``
    # verdict: the raw bytes travel verbatim (design D6), so the ``Host``
    # header may name a host other than the one the socket connects to.
    session_mgr = getattr(request.app.state, "session_manager", None)
    scope_checker = session_scope_checker(getattr(session_mgr, "scope", None))
    if _scope(request) != SCOPE_FULL:
        enforce_single_target_policy(request, target.url, "repeater")
        _enforce_host_header(request, target.url, _raw_host_header(body.raw_request))
    elif not scope_checker(target.url):
        raise HTTPException(status_code=409, detail=_target_blocked_detail(target.url))

    if body.dry_run:
        return RepeaterSendResponse(
            wire_mode="raw_http1", dry_run=True, **dry_run_plan(target, first, follow_up)
        )

    task_id = await store.create(
        "repeater",
        {"raw_request": redacted_request_text(first, limit=4000), "wire_mode": "raw_http1"},
        session_name=session_name,
    )
    if body.tab_id is not None:
        session = _get_session_name(request)
        tabs = _load_tabs(session)
        if body.tab_id in tabs:
            tabs[body.tab_id]["last_task_id"] = task_id
            tabs[body.tab_id]["updated_at"] = datetime.now().isoformat()
            _save_tabs(session, tabs)

    await store.update(task_id, status="running", total=1)
    engine = RepeaterEngine()
    try:
        evidence = await engine.send_raw(
            target, first, follow_up=follow_up, scope_checker=scope_checker
        )
    except Exception as exc:
        await store.update(task_id, status="completed", progress=1, result=failed_evidence(str(exc)))
        if isinstance(exc, ScopeViolationError):
            # The client's own gate fired (defence in depth): same 409 wording.
            raise HTTPException(status_code=409, detail=_target_blocked_detail(exc.target_url)) from exc
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    finally:
        await engine.close()

    await store.update(task_id, status="completed", progress=1, result=evidence)
    return RepeaterSendResponse(task_id=task_id, **raw_response_fields(evidence))


@router.post(
    "/repeater/send", response_model=RepeaterSendResponse, responses=SCOPE_GATE_RESPONSES
)
async def repeater_send(request: Request, body: RepeaterSendRequest):
    """Send a raw request through the standard (httpx) or raw wire mode.

    A ``full`` token keeps the historical behaviour in both modes. Any other
    token (``agent``, or a scope the server cannot classify as ``full``) is
    refused by the strict target-policy gate — session scope on, at least
    one include rule, resolved target URL in scope — before any task row is
    created or any connection opens (``409``/``422``, see
    :class:`TargetBlockedDetail`).
    """
    from pwnproxy.transport.rest.tasks import get_task_store
    store = get_task_store(request)

    session_mgr = getattr(request.app.state, "session_manager", None)
    session_name = session_mgr.active_name if session_mgr else ""

    if body.wire_mode == "raw_http1":
        return await _send_raw(request, body, store, session_name)

    if _scope(request) != SCOPE_FULL:
        try:
            parsed_for_gate = parse_raw_request(body.raw_request)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        url = resolve_request_url(parsed_for_gate)
        enforce_single_target_policy(request, url, "repeater")
        # The URL verdict alone is not the whole story in this mode: with an
        # absolute-form request target (``GET http://allowed/a HTTP/1.1``) the
        # URL says one host while a ``Host`` header says another, and httpx
        # sends the header value as written. Every ``Host`` header of the
        # parsed request (any casing; ``Host`` and ``host`` can come together
        # and httpx sends both) is judged too, same ``409``/``422`` as raw.
        for header_value in _host_header_values(parsed_for_gate.get("headers")):
            _enforce_host_header(request, url, header_value)

    config = {"raw_request": body.raw_request}
    task_id = await store.create("repeater", config, session_name=session_name)

    if body.tab_id is not None:
        session = _get_session_name(request)
        tabs = _load_tabs(session)
        if body.tab_id in tabs:
            tabs[body.tab_id]["last_task_id"] = task_id
            tabs[body.tab_id]["updated_at"] = datetime.now().isoformat()
            _save_tabs(session, tabs)

    await store.update(task_id, status="running", total=1)
    start = time.monotonic()
    engine = RepeaterEngine()
    try:
        parsed = parse_raw_request(body.raw_request)
        resp = await engine.send(parsed, keep_content_length=body.keep_content_length)
        elapsed = (time.monotonic() - start) * 1000
        result = {
            "status_code": resp.status_code,
            "headers": dict(resp.headers),
            "body": resp.text,
            "duration_ms": round(elapsed, 1),
        }
        await store.update(task_id, status="completed", progress=1, result=result)

        body_text = resp.text or ""
        body_preview = body_text[:500] + ("..." if len(body_text) > 500 else "")
        return RepeaterSendResponse(
            task_id=task_id,
            status_code=resp.status_code,
            headers=dict(resp.headers),
            body_preview=body_preview,
            timing_ms=round(elapsed, 1),
        )
    except Exception as e:
        elapsed = (time.monotonic() - start) * 1000
        error_result = {"status_code": 0, "headers": {}, "body": "", "duration_ms": round(elapsed, 1), "error": str(e)}
        await store.update(task_id, status="completed", progress=1, result=error_result)
        raise HTTPException(status_code=500, detail=str(e)) from e
    finally:
        await engine.close()
