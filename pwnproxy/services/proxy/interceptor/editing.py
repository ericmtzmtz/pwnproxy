"""Read and edit an intercepted mitmproxy flow before it is resumed.

The Interceptor keeps the real ``mitmproxy.http.HTTPFlow`` (the object
mitmproxy calls ``request()`` / ``response()`` on) from the moment it is held
until the user decides. :func:`describe_flow` renders what the editor shows;
:func:`validate` and :func:`apply` write the user's changes back onto it.
Nothing here touches the network or a database: every check runs before the
caller resumes the flow, so a rejected edit leaves the flow held and intact.

Header names travel as a **list of pairs** read from mitmproxy's own
``Headers`` (``items(multi=True)``), never from the simplified ``dict`` of
``pwnproxy.shared.models.Flow``: that dict merges repeated fields, which would
turn two ``Set-Cookie`` lines into one comma-joined value.

Bodies travel as text. A phase's body is ``body_editable`` only when it can
round-trip without loss: UTF-8 text of at most :data:`BODY_LIMIT` bytes after
the content-encoding and charset layers are decoded, and not a partial
message (``raw_content is None`` means mitmproxy has no complete body).
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import cast
from urllib.parse import urlsplit

import mitmproxy.http
from mitmproxy.net.http import url as mitm_url

#: Largest editable body, in text bytes (UTF-8). Above this the editor shows
#: the size and no input; the server refuses any body field for that phase.
BODY_LIMIT = 1024 * 1024

#: Methods the method field accepts. RFC 9110 allows any token; a bounded
#: list keeps a typo from becoming a request line nobody expects.
ALLOWED_METHODS = (
    "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE", "CONNECT",
)

#: Header-name characters of RFC 9110 (token).
_TOKEN_CHARS = frozenset(
    "!#$%&'*+-.^_`|~0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
)

#: Characters a header value may not carry in a single header line.
_FORBIDDEN_VALUE_CHARS = frozenset("\r\n\0")


class Phase:
    REQUEST = "request"
    RESPONSE = "response"


class EditError(ValueError):
    """A rejected edit. The API layer turns it into a ``422`` detail."""


@dataclass
class EditPayload:
    """What the client sent for one phase. Absent field (``None``) = untouched."""

    method: str | None = None
    url: str | None = None
    request_headers: list[list[str]] | None = None
    request_body: str | None = None
    status_code: int | None = None
    response_headers: list[list[str]] | None = None
    response_body: str | None = None

    def names(self) -> list[str]:
        return [
            name for name in (
                "method", "url", "request_headers", "request_body",
                "status_code", "response_headers", "response_body",
            )
            if getattr(self, name) is not None
        ]


@dataclass
class MessageText:
    """What the editor shows for one message (request or response)."""

    headers: list[list[str]] = field(default_factory=list)
    text: str | None = None
    editable: bool = False
    size: int = 0
    truncated: bool = False


def phase_of(flow: mitmproxy.http.HTTPFlow) -> str:
    """``response`` once mitmproxy has a response to hold, ``request`` before.

    mitmproxy sets ``flow.response`` before calling the addon's ``response()``
    hook, so the presence of a real ``Response`` is the same moment the
    addon decided which phase it was holding.
    """
    if isinstance(getattr(flow, "response", None), mitmproxy.http.Response):
        return Phase.RESPONSE
    return Phase.REQUEST


def _header_pairs(headers: mitmproxy.http.Headers) -> list[list[str]]:
    """Every header line as ``[name, value]``, in wire order and original case."""
    return [[name, value] for name, value in headers.items(multi=True)]


def _copy_message(message: mitmproxy.http.Message) -> mitmproxy.http.Message:
    """A throwaway copy of one message for a loss trial (never touches the flow).

    ``Message.data`` exposes the live ``Headers`` object (the same instance the
    held message uses), so the copy gets a fresh ``Headers`` built from the
    pairs: a trial that rewrites ``Content-Type`` or the body cannot change
    the held flow's headers.
    """
    headers = mitmproxy.http.Headers(
        (k.encode("latin-1"), v.encode("latin-1")) for k, v in message.headers.items(multi=True)
    )
    if isinstance(message, mitmproxy.http.Request):
        req = cast(mitmproxy.http.RequestData, message.data)
        return mitmproxy.http.Request(
            host=req.host, port=req.port, method=req.method, scheme=req.scheme,
            authority=req.authority, path=req.path, http_version=req.http_version,
            headers=headers, content=req.content, trailers=None,
            timestamp_start=req.timestamp_start, timestamp_end=req.timestamp_end,
        )
    res = cast(mitmproxy.http.ResponseData, message.data)
    return mitmproxy.http.Response(
        http_version=res.http_version, status_code=res.status_code, reason=res.reason,
        headers=headers, content=res.content, trailers=None,
        timestamp_start=res.timestamp_start, timestamp_end=res.timestamp_end,
    )


def _text_of(message: mitmproxy.http.Message) -> MessageText:
    """Decode one message's body the way mitmproxy will re-encode it.

    ``get_text(strict=False)`` decodes for the ``Content-Encoding`` and the
    charset ``Content-Type`` declares. The body is editable only when the
    decoded text encodes back to those exact bytes **and** a copy of the
    message set from that text reads back the same text again through
    mitmproxy's own write path (``content`` re-encodes for the
    content-encoding, drops an invalid one, recomputes or drops
    ``Content-Length``). Binary data, invalid UTF-8, a charset mismatch, an
    unknown charset or a chunked/streaming body (``raw_content is None``) all
    report ``editable = False``.
    """
    headers = _header_pairs(message.headers)
    try:
        raw = message.raw_content
        decoded = message.get_content(strict=False)
    except ValueError:
        raw = None
        decoded = None
    if not isinstance(decoded, (bytes, bytearray)):
        decoded = None
    # Size as the body measures once decoded (what the editor shows as bytes):
    # a gzip body is shown by its decoded size, which is also the limit.
    out = MessageText(headers=headers, size=len(decoded) if decoded is not None else 0)
    if raw is None or decoded is None:
        return out
    if len(decoded) > BODY_LIMIT:
        out.truncated = True
        return out
    try:
        text = message.get_text(strict=False)
    except ValueError:
        return out
    if text is None:
        return out
    try:
        if text.encode("utf-8") != decoded:
            return out
        trial = _copy_message(message)
        trial.text = text
        if trial.get_text(strict=True) != text:
            return out
    except ValueError:
        return out
    out.text = text
    out.editable = True
    return out


def describe_flow(flow: mitmproxy.http.HTTPFlow) -> dict:
    """The full detail the editor shows for one held flow.

    The body is the current phase's body, decoded for its content encoding.
    The other phase's headers and body are included when it exists so the
    response view can show the request read-only. Never raises on a
    half-received flow.
    """
    request = flow.request
    response = flow.response if isinstance(flow.response, mitmproxy.http.Response) else None
    req = _text_of(request)
    res = _text_of(response) if response is not None else None
    current = res if res is not None else req
    return {
        "id": flow.id,
        "phase": Phase.RESPONSE if response is not None else Phase.REQUEST,
        "method": request.method,
        "url": request.pretty_url,
        "status_code": response.status_code if response is not None else None,
        "request_headers": req.headers,
        "request_body": req.text,
        "response_headers": res.headers if res is not None else None,
        "response_body": res.text if res is not None else None,
        "body_editable": current.editable,
        "body_size": current.size,
        "body_truncated": current.truncated,
    }


def _current_message(flow: mitmproxy.http.HTTPFlow) -> mitmproxy.http.Message | None:
    if phase_of(flow) == Phase.REQUEST:
        return flow.request
    return flow.response  # type: ignore[return-value]


# --- validation -----------------------------------------------------------

def _check_method(method: str) -> None:
    if method not in ALLOWED_METHODS:
        raise EditError(
            f"Invalid method {method!r}: expected one of {', '.join(ALLOWED_METHODS)}"
        )


def _check_unicode(value: str, field_name: str) -> None:
    """Refuse text that cannot be encoded as UTF-8 (a lone surrogate).

    A JSON string may carry an unpaired UTF-16 surrogate (``"\\ud800"``).
    Python holds it, but mitmproxy writes headers, URLs and bodies as UTF-8
    bytes and raises ``UnicodeEncodeError`` midway through ``apply``: a 500
    with the flow half-edited. Checking it here turns that into a 422 before
    anything is touched.
    """
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise EditError(
            f"{field_name} contains characters that cannot be encoded as UTF-8 "
            "(unpaired surrogate)"
        ) from exc


def check_url(url: str) -> None:
    """Validate an edited request URL with mitmproxy's own parser.

    The editor replaces the whole URL, so it must be absolute. The host may
    not be empty and the port must be in range: mitmproxy refuses both when
    the flow is resumed, and this must fail before resuming instead.
    """
    if url == "":
        raise EditError("URL must not be empty")
    if any(ch in url for ch in "\r\n\0 \t") or not url.isprintable():
        raise EditError("URL must not contain spaces or control characters")
    split = urlsplit(url)
    if split.scheme not in ("http", "https"):
        raise EditError("URL must start with http:// or https://")
    if not split.netloc:
        raise EditError("Invalid URL: No hostname given")
    try:
        _scheme, host, port, _path = mitm_url.parse(url)
    except ValueError as exc:
        raise EditError(f"Invalid URL: {exc}") from exc
    if not host:
        raise EditError("Invalid URL: No hostname given")
    if not (0 < port < 65536):
        raise EditError("Invalid URL: Port out of range 0-65535")


def _check_status_code(status: int) -> None:
    if not (100 <= status <= 599):
        raise EditError("Status code must be between 100 and 599")


def _check_headers(headers: Sequence[Sequence[str]]) -> None:
    """Validate ``[[name, value], ...]`` pairs: RFC 9110 token names, no CR/LF/NUL.

    A newline in either side would turn mitmproxy's serialised header block
    into an extra header line (request smuggling), so it is refused before
    anything is written. Duplicates are kept as given. Text that cannot be
    encoded as UTF-8 (a lone surrogate) is refused too: mitmproxy would raise
    while writing, halfway through the edit.
    """
    for item in headers:
        if not isinstance(item, Sequence) or isinstance(item, (str, bytes)) or len(item) != 2:
            raise EditError("Each header must be a [name, value] pair")
        name, value = item[0], item[1]
        _check_unicode(name, "Header name")
        _check_unicode(value, f"Header {name} value")
        if not name or any(ch not in _TOKEN_CHARS for ch in name):
            raise EditError(f"Invalid header name {name!r}")
        if any(ch in _FORBIDDEN_VALUE_CHARS for ch in value):
            raise EditError(f"Header {name} value must not contain CR, LF or NUL")


def _check_body(text: str, editable: bool) -> None:
    if not editable:
        raise EditError(
            "This body is binary, incomplete or larger than 1 MiB; it cannot be edited."
        )
    _check_unicode(text, "Body")
    if len(text.encode("utf-8")) > BODY_LIMIT:
        raise EditError("The edited body is larger than 1 MiB.")


def validate(flow: mitmproxy.http.HTTPFlow, phase: str, payload: EditPayload) -> None:
    """Run every check the payload needs for *phase*; raise on the first failure.

    Only the current phase's fields are inspected (the API layer refuses
    fields of the other phase before calling this). Nothing is mutated, so a
    refused payload leaves the flow exactly as it was.
    """
    if phase == Phase.REQUEST:
        if payload.method is not None:
            _check_unicode(payload.method, "method")
            _check_method(payload.method)
        if payload.url is not None:
            _check_unicode(payload.url, "url")
            check_url(payload.url)
        if payload.request_headers is not None:
            _check_headers(payload.request_headers)
        if payload.request_body is not None:
            _check_body(payload.request_body, _text_of(flow.request).editable)
        return
    if flow.response is None:
        raise EditError("The flow has no response to edit")
    if payload.status_code is not None:
        _check_status_code(payload.status_code)
    if payload.response_headers is not None:
        _check_headers(payload.response_headers)
    if payload.response_body is not None:
        _check_body(payload.response_body, _text_of(flow.response).editable)


# --- edits ----------------------------------------------------------------

def _set_headers(message: mitmproxy.http.Message, pairs: Sequence[Sequence[str]]) -> None:
    """Replace the message's headers with *pairs*, keeping order, case and duplicates."""
    message.headers.clear()
    for name, value in pairs:
        message.headers.add(name, value)


def _set_body(message: mitmproxy.http.Message, text: str) -> None:
    """Write *text* as the message body, preserving the user's ``Content-Type``.

    ``Message.text = ...`` infers the charset from ``Content-Type`` and, when
    mitmproxy cannot encode with it, silently rewrites the header to UTF-8.
    The body here is always UTF-8 from the editor; the header the user sent
    is restored after the write. ``Message.content`` takes care of the
    ``Content-Encoding`` (re-encoding for it, or removing it when invalid) and
    of ``Content-Length`` (recomputed, or removed when the message is
    chunked). An empty string becomes an empty body (``b""``), not ``None``.
    """
    sent_type = _header_le(message.headers, "content-type")
    message.content = text.encode("utf-8")
    if sent_type is not None and _header_le(message.headers, "content-type") != sent_type:
        message.headers["content-type"] = sent_type


@dataclass
class _MessageState:
    """Everything :func:`apply` can write on a message, for a rollback.

    The raw content as-is (not decoded, so a rollback does not re-encode),
    the header lines in wire order (duplicates and original case included),
    the method and URL of a request and the status code of a response.
    """

    raw: bytes
    headers: list[tuple[str, str]]
    method: str | None = None
    url: str | None = None
    status_code: int | None = None


def _message_state(message: mitmproxy.http.Message) -> _MessageState:
    state = _MessageState(raw=bytes(message.raw_content or b""),
                          headers=list(message.headers.items(multi=True)))
    if isinstance(message, mitmproxy.http.Request):
        state.method = message.method
        state.url = message.url
    elif isinstance(message, mitmproxy.http.Response):
        state.status_code = message.status_code
    return state


def _restore_message(message: mitmproxy.http.Message, state: _MessageState) -> None:
    """Put *message* back to *state* (raw content first: no re-encoding)."""
    message.raw_content = state.raw
    _set_headers(message, state.headers)
    if isinstance(message, mitmproxy.http.Request):
        if state.method is not None:
            message.method = state.method
        if state.url is not None:
            message.url = state.url
    elif isinstance(message, mitmproxy.http.Response):
        if state.status_code is not None:
            message.status_code = state.status_code


def apply(flow: mitmproxy.http.HTTPFlow, phase: str, payload: EditPayload) -> None:
    """Apply a validated payload onto the flow's real mitmproxy message.

    Request: method, URL (mitmproxy rewrites the ``Host`` header when the URL
    names another host), headers and body. Response: status, headers, body.
    A payload field of the phase that is not current is ignored (the API
    refused it already).

    All or nothing: the message is snapshotted before the first write and
    restored if any write raises, so a failure midway (a character mitmproxy
    cannot encode, an unexpected error in its setters) leaves the held flow
    exactly as it was for a retry.
    """
    if phase == Phase.REQUEST:
        request = flow.request
        before = _message_state(request)
        try:
            if payload.method is not None:
                request.method = payload.method
            if payload.url is not None:
                request.url = payload.url
            if payload.request_headers is not None:
                _set_headers(request, payload.request_headers)
            if payload.request_body is not None:
                _set_body(request, payload.request_body)
        except BaseException:
            _restore_message(request, before)
            raise
        return
    response = flow.response
    if response is None:
        return
    before = _message_state(response)
    try:
        if payload.status_code is not None:
            response.status_code = payload.status_code
        if payload.response_headers is not None:
            _set_headers(response, payload.response_headers)
        if payload.response_body is not None:
            _set_body(response, payload.response_body)
    except BaseException:
        _restore_message(response, before)
        raise


def _header_le(headers: mitmproxy.http.Headers, name: str) -> str | None:
    """First value of *name* (case-insensitive), or ``None``."""
    for key, value in headers.items(multi=True):
        if key.lower() == name:
            return value
    return None


# --- payload parsing ------------------------------------------------------

def field_of_other_phase(phase: str, payload: EditPayload) -> str | None:
    """First payload field that belongs to the phase that is not current, or ``None``."""
    if phase == Phase.REQUEST:
        other = ("status_code", "response_headers", "response_body")
    else:
        other = ("method", "url", "request_headers", "request_body")
    for name in other:
        if getattr(payload, name) is not None:
            return name
    return None


def payload_from(data: Mapping[str, object]) -> EditPayload:
    """Build an :class:`EditPayload` from the request JSON, refusing wrong types.

    ``method``, ``url`` and the bodies must be strings; ``status_code`` a real
    integer (JSON ``true`` is not one); the header lists a list of
    two-string lists. A wrong type is a 422, never silently dropped.
    """
    payload = EditPayload()
    for name in ("method", "url", "request_body", "response_body"):
        value = data.get(name)
        if value is None:
            continue
        if not isinstance(value, str):
            raise EditError(f"{name} must be a string")
        setattr(payload, name, value)
    if "status_code" in data and data["status_code"] is not None:
        status = data["status_code"]
        if isinstance(status, bool) or not isinstance(status, int):
            raise EditError("status_code must be an integer")
        payload.status_code = status
    for name in ("request_headers", "response_headers"):
        value = data.get(name)
        if value is None:
            continue
        if not isinstance(value, list):
            raise EditError(f"{name} must be a list of [name, value] pairs")
        pairs: list[list[str]] = []
        for item in value:
            if (
                not isinstance(item, (list, tuple))
                or len(item) != 2
                or not isinstance(item[0], str)
                or not isinstance(item[1], str)
            ):
                raise EditError(f"{name} must be a list of [name, value] pairs")
            pairs.append([item[0], item[1]])
        setattr(payload, name, pairs)
    return payload
