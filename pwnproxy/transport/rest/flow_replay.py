"""Surgical replay of a captured flow: ``POST /api/v1/repeater/replay-flow``.

The pain this solves: an agent exploiting IDOR/BFLA/mass-assignment has to
rebuild a raw HTTP request from scratch and loses the session cookies, the
CSRF headers or ``Content-Length``. Here the flow is re-sent **as captured**
and only the pieces the agent explicitly overrides are mutated — the request
secrets (``Cookie``/``Authorization``) are re-used server-side and never
appear in the answer.

Two additions on top (F9/F10, 31-dic-2026):

- **F9**: the ``repeater`` task the replay creates records what was actually
  sent (``method_sent``, ``url_sent`` without its query, ``session_flow_id``)
  next to the template ``flow_id``, so a replay can be cited by ``task_id``
  (``get_task``) instead of confusing it with the template flow.
- **F10**: ``session_flow_id`` sends the template's request with the session
  headers of another flow of the same origin, without ever showing the
  values to the model.

**Session identity** (31-dic-2026): the template and the flow whose session is
actually sent are labelled from their request headers (``template_identity``,
``used_identity``, ``same_identity``; labels only, never a credential).
``same_identity`` is only meaningful when the template was sent unchanged: a
replay that changed the URL/path/query or the body reports ``target_changed``
true and ``same_identity`` ``None`` (the owner of the new target is unknown;
a changed path with the owner's own session is a valid cross-user test). When
the template sends ``Authorization`` and the chosen ``session_flow_id`` does not
(a login request: its token lives in the response body), the route answers
``422`` before sending and names the later same-origin flow that carries that
token, if one exists. The token is never extracted from the login body and sent.

**Anonymous control** (31-dic-2026): ``without_session`` removes
``Authorization``, ``Proxy-Authorization`` and ``Cookie``; the task result
carries ``session_sent``, the canonical ``body_sha256`` of the full response
body and ``request_sha256`` (method + full URL + body, never a header).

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
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import sessionmaker

from pwnproxy.services.pwnagent.anonymous_control import body_sha256, request_sha256
from pwnproxy.services.pwnagent.session_identity import (
    flow_carries_token,
    flow_identity,
    has_authorization,
    response_token_subjects,
    same_identity,
)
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

#: Request headers whose value is a session credential (F10): the only ones
#: ``session_flow_id`` borrows from the other flow, compared case-insensitively.
_SESSION_HEADERS = ("cookie", "authorization")

#: Headers removed by ``without_session`` (anonymous control, 31-dic-2026):
#: the two of :data:`_SESSION_HEADERS` plus the proxy credential, which also
#: identifies a user upstream. Lower case, compared case-insensitively.
_ANONYMOUS_REMOVED_HEADERS = ("cookie", "authorization", "proxy-authorization")

#: Characters of ``url_sent`` kept in the replay task's params (F9): the URL
#: is stored without its query string (never a secret) and cut to this length.
_URL_SENT_MAX_CHARS = 2048

class ReplayFlowRequest(BaseModel):
    """Surgical mutations applied on top of a captured flow.

    ``flow_id`` is the **template**: its destination, method, body and
    headers are the starting point, and its request secrets
    (``Cookie``/``Authorization``) are re-sent server-side unless
    ``session_flow_id`` names another flow to take them from instead. F10:
    ``session_flow_id`` sends this template's request with the session of
    another flow of the same origin (scheme, host and port); the template's
    own ``Cookie`` and ``Authorization`` are dropped and the other flow's
    are put in their place, never shown to the caller. ``header_overrides``
    is applied after that swap.
    """

    flow_id: int
    method: str | None = None
    url: str | None = None
    path: str | None = None
    header_overrides: dict[str, str | None] | None = None
    json_patch: dict[str, Any] | None = None
    body: str | None = None
    save_tab: bool = False
    tab_name: str | None = None
    #: F10: send ``flow_id``'s request with the session (``Cookie`` and
    #: ``Authorization``) of this other flow. It must exist (``404``) and
    #: belong to the same origin as the final URL (``422`` otherwise), and it
    #: must carry at least one of the two headers (``422`` otherwise).
    session_flow_id: int | None = Field(default=None, ge=1)
    #: Additive flag (change ``raw-wire-transport``): ``True`` lets the
    #: declared ``Content-Length`` travel as written; the default ``False``
    #: keeps today's behaviour of dropping it so httpx recomputes it.
    keep_content_length: bool = False
    #: Anonymous control (31-dic-2026): send the template with **no** session
    #: -- ``Authorization``, ``Proxy-Authorization`` and ``Cookie`` are removed
    #: -- so a validator can compare the same request with and without a
    #: session. Mutually exclusive with ``session_flow_id`` and with a
    #: ``header_overrides`` entry supplying any of those three headers (``422``
    #: before sending). Scope, Host and approval rules run first, unchanged.
    without_session: bool = False


class ReplayFlowResponse(BaseModel):
    task_id: str
    status_code: int
    headers: dict
    body: str
    body_truncated: bool
    elapsed_ms: float
    url_sent: str
    method_sent: str
    #: F9: id of the flow whose request secrets were sent (the template
    #: ``flow_id``, or ``session_flow_id`` when that was given). A flow id,
    #: never a secret value.
    session_flow_id: int
    #: Session identity (label only) of the template flow and of the flow whose
    #: session was actually sent; both ``None`` for an opaque session.
    template_identity: dict[str, Any] | None = None
    used_identity: dict[str, Any] | None = None
    #: ``True``/``False`` when both labels name a user and the template was
    #: sent **unchanged** (``target_changed`` false), ``None`` when unknown or
    #: when the target changed. ``True`` means the owner's own session was sent
    #: to the owner's own resource, so the answer proves nothing about another
    #: user's access. With a changed URL/path/query or a replaced/patched body
    #: the target is not the template's resource: the template identity says
    #: nothing about who owns it, so the answer is ``None`` (an IDOR that
    #: overrides the path to the other user's object while keeping the owner's
    #: own session is a valid cross-user test).
    same_identity: bool | None = None
    #: Whether the request really went out with a session (an ``Authorization``
    #: or ``Cookie`` header present in the headers actually sent). A replay
    #: with ``without_session`` answers ``False``; its identity labels are
    #: ``None`` and ``same_identity`` is ``None``.
    session_sent: bool = True
    #: Whether the replay changed what it targets: the final URL (query
    #: included) differs from the template's, or the body was replaced or
    #: patched. ``same_identity`` is only meaningful when this is ``False``.
    target_changed: bool = False
    #: SHA-256 of the **full** response body before truncation, over a
    #: canonical form when it is valid JSON (sorted keys, no extra whitespace),
    #: so two replays of the same answer compare equal regardless of key order
    #: or truncation. ``None`` when the body could not be hashed.
    body_sha256: str | None = None
    #: SHA-256 of the request actually sent: method + full final URL + body,
    #: never a header. The access and anonymous replays of one finding must
    #: carry the same hash (same method, full URL query included, same body),
    #: so comparing ``url_sent`` (query stripped) alone can never let two
    #: different ``?id=`` replays pass as one request.
    request_sha256: str | None = None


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


def _url_without_secrets(url: str, max_chars: int = _URL_SENT_MAX_CHARS) -> str:
    """Stored/citable form of a URL: userinfo, query and fragment removed.

    A URL's userinfo (``user:pass@host``), query string and fragment are where
    credentials ride (``?password=``, ``?code=``, ``//token@``); what a person
    or a validator needs to cite is the resource. Cut to *max_chars*.
    """
    stripped = url.strip()
    try:
        parsed = urlparse(stripped)
    except ValueError:
        return stripped[:max_chars]
    if parsed.scheme and parsed.netloc and "@" in parsed.netloc:
        host = parsed.netloc.rsplit("@", 1)[1]
        parsed = parsed._replace(netloc=host)
    clean = urlunparse(parsed._replace(query="", fragment=""))
    return clean[:max_chars]


def _origin_key(url: str) -> tuple[str, str, int] | None:
    """``(scheme, host, port)`` of an absolute URL, or ``None`` if it is not one.

    The port is filled from the scheme's default when the URL names none, so
    ``http://h`` and ``http://h:80`` are the same origin and a URL naming
    another port is not.
    """
    try:
        parsed = urlparse(url)
        port = parsed.port
    except ValueError:
        # An invalid port (``http://h:notaport`` or out of range) makes
        # ``urlparse(...).port`` raise; the URL is not a usable origin, so
        # the caller answers 422 instead of crashing.
        return None
    host = (parsed.hostname or "").lower()
    if port is None:
        port = 443 if parsed.scheme == "https" else 80 if parsed.scheme == "http" else 0
    if parsed.scheme not in ("http", "https") or not host or not port:
        return None
    return (parsed.scheme, host, port)


def _session_headers_of(flow: FlowRecord) -> dict[str, str]:
    """The ``Cookie``/``Authorization`` values of a flow, keyed as captured."""
    return {
        str(name): str(value)
        for name, value in (flow.request_headers or {}).items()
        if str(name).lower() in _SESSION_HEADERS and value is not None
    }


#: Sentence of the 422 refusal when the template carries ``Authorization`` and
#: the chosen ``session_flow_id`` does not (a login request: its token is in
#: the response body). The actionable half is appended by the caller.
_LOGIN_SESSION_REFUSAL = (
    "session_flow_id {session_id} has no Authorization header: flow {session_id} is "
    "not a usable session for a template that sends Authorization. If it is a login "
    "request, its token is in the response body, not in the request; use a later "
    "flow of that user as session_flow_id (a flow that really carries the session)"
)


def _looks_like_login(flow: FlowRecord) -> bool:
    """Whether *flow* is a login request (its response body carries a JWT).

    A login carries no ``Authorization`` in its request -- the token it grants
    is in the response body. That is what makes the login-specific refusal
    actionable ("its token is in the response body; use a later flow"); a flow
    that is simply public (no credentials anywhere, no token in its response)
    keeps the generic "carries no Cookie or Authorization" message.
    """
    return bool(response_token_subjects(flow.response_body))


def _login_refusal_detail(
    *, session_flow_id: int, session_flow: FlowRecord, later_flow_id: int | None
) -> str:
    """Actionable 422 text, naming the next flow by id; never a token."""
    text_value = _LOGIN_SESSION_REFUSAL.format(session_id=session_flow_id)
    if later_flow_id is not None:
        text_value += (
            f" (a later flow of that user exists on the same origin: flow "
            f"{later_flow_id})"
        )
    return text_value


async def _next_session_flow_id(
    session: AsyncSession,
    *,
    login_flow: FlowRecord,
    now: float | None = None,
) -> int | None:
    """Id of the newest same-origin flow that carries the login's token.

    Reads the login RESPONSE body (where the token is), then scans the same
    origin's flows above the login's id for a request whose ``Authorization``
    holds exactly that token. Returns the id only: the token is never returned
    to the caller and never echoed.
    """
    tokens = response_token_subjects(login_flow.response_body, now=now)
    if not tokens:
        return None
    login_url = login_flow.url or ""
    # Column-only: only the three fields needed to test the token (never the
    # bodies, which can be megabytes each on a 500-row scan).
    candidates = await session.execute(
        select(FlowRecord.id, FlowRecord.url, FlowRecord.request_headers)
        .where(FlowRecord.id > login_flow.id)
        .order_by(FlowRecord.id.desc())
        .limit(500)
    )
    login_origin = _origin_key(login_url)
    for row_id, row_url, headers in candidates.all():
        if _origin_key(row_url or "") != login_origin:
            continue
        for _key, token in tokens:
            if flow_carries_token(headers or {}, token):
                return int(row_id)
    return None


def _replace_session_headers(headers: dict[str, str], source: FlowRecord) -> None:
    """Drop the template's ``Cookie``/``Authorization`` and put *source*'s in.

    Case-insensitive removal (any casing of ``cookie``/``authorization``), then
    the borrowed values are added under the names *source* captured them.
    """
    for name in [key for key in headers if key.lower() in _SESSION_HEADERS]:
        del headers[name]
    headers.update(_session_headers_of(source))


def _template_body_text(original_body: bytes | None) -> str | None:
    """The template's request body as UTF-8 text, or ``None`` when absent/binary.

    Used only to tell whether a replay replaced the body: a binary template
    body that cannot be decoded to the text the caller sent is treated as
    changed (a replacement was supplied) rather than compared lossily.
    """
    if not original_body:
        return None
    try:
        return original_body.decode("utf-8")
    except UnicodeDecodeError:
        return None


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

    F9: the ``repeater`` task the replay creates stores, next to the template
    ``flow_id``, what was actually sent (``method_sent``, ``url_sent`` without
    its query) and which flow supplied the session (``session_flow_id``), so
    the replay can be cited by ``task_id`` and verified. No cookie,
    ``Authorization``, header or body value is ever stored there.

    F10: with ``session_flow_id`` the request of ``flow_id`` (the template) is
    sent with the session of that other flow. It must exist (``404``), be of
    the same origin as the final URL (``422``) and carry a ``Cookie`` or
    ``Authorization`` (``422``); the session values never reach the answer,
    the params, the logs or an error message.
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

    # F10: the session flow is read only after the gate above (the scope
    # verdict runs before any credential is touched) and its values stay in
    # ``headers``: they are never echoed, logged or put in the task params.
    session_source = flow
    override_session_headers = [
        name
        for name, value in (payload.header_overrides or {}).items()
        if name.lower() in _ANONYMOUS_REMOVED_HEADERS and value is not None
    ]
    # Anonymous control (31-dic-2026): ``without_session`` removes every
    # session credential from the template. It cannot be combined with a flow
    # that supplies one or with an override that puts one back: the request
    # would carry a session while the caller believes it is anonymous, which is
    # exactly the comparison this flag exists to make honest. Refused before
    # anything is created or sent, and after the scope/Host gate above (an
    # out-of-scope URL still gets its own refusal first).
    if payload.without_session:
        if payload.session_flow_id is not None:
            raise HTTPException(
                status_code=422,
                detail=(
                    "without_session cannot be combined with session_flow_id: an "
                    "anonymous control must not borrow a session"
                ),
            )
        if override_session_headers:
            raise HTTPException(
                status_code=422,
                detail=(
                    "without_session cannot be combined with a header_overrides entry "
                    f"for {', '.join(sorted(override_session_headers))}: the anonymous "
                    "control must not send a session"
                ),
            )
    if payload.session_flow_id is not None and payload.session_flow_id != payload.flow_id:
        async with factory() as session:  # type: ignore[union-attr]
            other = await session.execute(
                select(FlowRecord).where(FlowRecord.id == payload.session_flow_id)
            )
            session_source = other.scalar_one_or_none()
        if session_source is None:
            raise HTTPException(status_code=404, detail="Session flow not found")
        final_origin = _origin_key(url_sent)
        if final_origin is None or final_origin != _origin_key(session_source.url):
            raise HTTPException(
                status_code=422,
                detail=(
                    "session_flow_id must belong to the same origin (scheme, host and port) "
                    "as the URL being sent"
                ),
            )
        # Session identity (31-dic-2026): the template sends Authorization and
        # the chosen session flow carries none (a login request: its token is
        # in the response body). Sending it would swap the template's session
        # for cookies only and read the resulting 401 as an expired session, so
        # it is refused before anything is created or sent -- unless
        # header_overrides supplies an Authorization itself. Checked before the
        # generic "no Cookie or Authorization" refusal so the actionable
        # message (and the later flow of that user, when one exists) is what
        # the model reads.
        override_supplies_auth = any(
            name.lower() == "authorization" and value is not None
            for name, value in (payload.header_overrides or {}).items()
        )
        if (
            not override_supplies_auth
            and has_authorization(flow.request_headers)
            and not has_authorization(session_source.request_headers)
            and _looks_like_login(session_source)
        ):
            async with factory() as session:  # type: ignore[union-attr]
                later_id = await _next_session_flow_id(session, login_flow=session_source)
            raise HTTPException(
                status_code=422,
                detail=_login_refusal_detail(
                    session_flow_id=int(payload.session_flow_id or 0),
                    session_flow=session_source,
                    later_flow_id=later_id,
                ),
            )
        if not _session_headers_of(session_source) and not override_supplies_auth:
            raise HTTPException(
                status_code=422,
                detail="session_flow_id flow carries no Cookie or Authorization to send",
            )

    headers = _build_headers(flow, payload.header_overrides, payload.keep_content_length)
    if session_source is not flow:
        # The template's own Cookie/Authorization are dropped first, the
        # borrowed session goes in, and header_overrides is applied after.
        _replace_session_headers(headers, session_source)
        for name, value in (payload.header_overrides or {}).items():
            if name.lower() in _SESSION_HEADERS:
                if value is None:
                    for key in [k for k in headers if k.lower() == name.lower()]:
                        del headers[key]
                else:
                    _set_header(headers, name, value)
    if payload.without_session:
        # Anonymous control: every session credential leaves the template, in
        # any casing (a proxy credential too, which also identifies a user).
        for name in [key for key in headers if key.lower() in _ANONYMOUS_REMOVED_HEADERS]:
            del headers[name]
    body_text, json_patched = _resolve_body(payload, flow.request_body)
    if json_patched:
        _set_header(headers, "Content-Type", "application/json")

    # ``target_changed``: did the replay change what it targets? A changed final
    # URL (query included) or a replaced/patched body means the template's
    # session identity says nothing about who owns that resource -- an IDOR that
    # overrides the path to the other user's object keeps the owner's own
    # session and is still a valid cross-user test.
    target_changed = (
        url_sent != flow.url
        or payload.json_patch is not None
        or (payload.body is not None and payload.body != _template_body_text(flow.request_body))
    )

    # Labels only (never a secret): they make a cross-user test done with the
    # owner's own session visible in the answer and in the task result. An
    # anonymous control sent no session at all, so its ``used_identity`` and
    # ``same_identity`` are ``None`` (there is no identity to compare against).
    # With a changed target the same comparison is meaningless too: the owner
    # of the new target is unknown, so ``same_identity`` is ``None``.
    template_identity = flow_identity(flow)
    if payload.without_session:
        used_identity = None
        identities_same: bool | None = None
    else:
        used_identity = (
            flow_identity(session_source) if session_source is not flow else template_identity
        )
        identities_same = None if target_changed else same_identity(template_identity, used_identity)
    # ``session_sent`` is read from the headers really sent, never assumed: an
    # anonymous control is False even if the template had a Cookie removed; a
    # normal replay is True when an ``Authorization`` or ``Cookie`` survived
    # (an override that deleted them makes it False).
    session_sent = any(key.lower() in _SESSION_HEADERS for key in headers)
    # Anonymous control: hash of the request actually sent (method + full URL
    # + body, never a header), so the access and anonymous replays of one
    # finding can be proven to be the same request server-side.
    request_hash = request_sha256(method_sent, url_sent, body_text)

    session_mgr = getattr(request.app.state, "session_manager", None)
    session_name = session_mgr.active_name if session_mgr else ""
    task_params = {
        "source": "replay_flow",
        "flow_id": payload.flow_id,
        "method_sent": method_sent,
        "url_sent": _url_without_secrets(url_sent),
        "session_flow_id": payload.session_flow_id if payload.session_flow_id is not None else payload.flow_id,
    }
    task_id = await store.create(
        "repeater", task_params, session_name=session_name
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
        # Anonymous control (31-dic-2026): hash of the FULL body before
        # truncation, canonical for JSON, so the access and anonymous replays
        # can be compared server-side.
        response_hash = body_sha256(resp_text)
        result_dict = {
            "status_code": resp.status_code,
            "headers": dict(resp.headers),
            "body": resp_text[:MAX_RESPONSE_BODY],
            "duration_ms": round(elapsed, 1),
            # Labels only: a cross-user test sent with the owner's own session
            # shows up here (same_identity true) instead of reading as access.
            "template_identity": template_identity,
            "used_identity": used_identity,
            "same_identity": identities_same,
            "session_sent": session_sent,
            "target_changed": target_changed,
            "body_sha256": response_hash,
            "request_sha256": request_hash,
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
            session_flow_id=int(task_params["session_flow_id"]),
            template_identity=template_identity,
            used_identity=used_identity,
            same_identity=identities_same,
            session_sent=session_sent,
            target_changed=target_changed,
            body_sha256=response_hash,
            request_sha256=request_hash,
        )
    except Exception as e:
        elapsed = (time.monotonic() - start) * 1000
        error_result = {
            "status_code": 0,
            "headers": {},
            "body": "",
            "duration_ms": round(elapsed, 1),
            "error": str(e),
            "template_identity": template_identity,
            "used_identity": used_identity,
            "same_identity": identities_same,
            "session_sent": session_sent,
            "target_changed": target_changed,
            "body_sha256": None,
            "request_sha256": request_hash,
        }
        await store.update(task_id, status="completed", progress=1, result=error_result)
        raise HTTPException(status_code=500, detail=str(e)) from e
    finally:
        await engine.close()