"""Where a JWT rides in a captured flow, and what makes a string a JWT.

One pass per flow collects the token **slots**, in this order of preference: the
``authorization`` header (``header``), any cookie whose value is a JWT (``cookie``),
any string of a JSON body up to :data:`MAX_BODY_DEPTH` deep (``body``) and any query
parameter whose value is a JWT (``query``).

**What counts as a JWT**: three segments separated by ``.``, the first two base64url
that decode to JSON, and the first one a JSON object holding ``alg`` plus at least
one more field (``typ`` or any other claim). An ``a.b.c`` string without that shape
is **not** a token: without this check every dotted string would fire replays.

**One value, one slot**: the same token in two places is tested once, in the first
slot of that order. A flow without tokens yields ``[]`` and costs no request.
Testing once is not substituting once: the replayer drops or replaces **every**
copy of the value (see :mod:`pwnproxy.plugins.scanners.jwt.replayer`), so no
leftover copy can answer a control or a probe.
Percent-decoding is done by hand because the network guard forbids ``urllib``.
"""

from __future__ import annotations

import base64
import binascii
import json
from dataclasses import dataclass, field
from typing import Any

from pwnproxy.shared.models import Flow
from pwnproxy.shared.scan import urls

#: How deep the JSON-body scan goes into nested objects and arrays.
MAX_BODY_DEPTH = 4

#: Content types whose body carries the JSON fields a token can sit in.
JSON_CONTENT_TYPE = "application/json"

#: Headers scanned for a bearer token (the ``header`` slot).
TOKEN_HEADERS = ("authorization",)


@dataclass(frozen=True)
class DecodedToken:
    """A validated JWT, split into the pieces the mutations need.

    Attributes:
        token: The captured value, verbatim.
        header_b64: Base64url of the first segment, as it arrived.
        payload_b64: Base64url of the second segment, as it arrived.
        signature_b64: Base64url of the third segment (``""`` for an ``alg=none``
            capture that ends in a bare ``.``).
        header: The decoded first segment (a JSON object with ``alg``).
        payload: The decoded second segment (any JSON value).
    """

    token: str
    header_b64: str
    payload_b64: str
    signature_b64: str
    header: dict[str, Any]
    payload: Any

    @property
    def alg(self) -> str:
        """The ``alg`` claim of the header (always present: validation checked it)."""
        return str(self.header.get("alg", ""))

    @property
    def signing_input(self) -> bytes:
        """The exact bytes an HMAC/RSA signature covers: ``header.payload``."""
        return f"{self.header_b64}.{self.payload_b64}".encode("ascii")

    @property
    def signature(self) -> bytes | None:
        """The decoded signature, or ``None`` when the token carries no signature."""
        if not self.signature_b64:
            return None
        return b64url_decode(self.signature_b64)


@dataclass(frozen=True)
class TokenSlot:
    """One place a token was found in the captured flow.

    Attributes:
        location: ``header``, ``cookie``, ``body`` or ``query``.
        name: What the finding names: the header/cookie/parameter name, or the last
            segment of the JSON path of a body slot.
        value: The captured value of the slot (whole header value, cookie pair's
            value, JSON string or query value).
        token: The JWT inside ``value``.
        wire_name: The name exactly as it travels (percent-encoded form); ``""``
            when there is nothing to encode.
        json_path: The segments of a body slot (``("user", "token")``), empty elsewhere.
    """

    location: str
    name: str
    value: str
    token: str
    wire_name: str = ""
    json_path: tuple[Any, ...] = field(default_factory=tuple)


def b64url_decode(segment: str) -> bytes | None:
    """Decode one base64url segment, tolerating the missing padding.

    Returns:
        The bytes, or ``None`` when the segment is not decodable.
    """
    padded = segment + "=" * (-len(segment) % 4)
    try:
        return base64.urlsafe_b64decode(padded.encode("ascii"))
    except (binascii.Error, ValueError, UnicodeEncodeError):
        return None


def b64url_encode(raw: bytes) -> str:
    """Encode ``raw`` as unpadded base64url (the JWT segment form)."""
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def decode_token(token: str) -> DecodedToken | None:
    """Validate and split ``token``; ``None`` when it is not a JWT.

    The three rules: three segments, the first two decoding to JSON, and a header
    object with ``alg`` plus at least one more field.
    """
    segments = token.split(".")
    if len(segments) != 3:
        return None
    header_b64, payload_b64, signature_b64 = segments
    header_raw = b64url_decode(header_b64)
    payload_raw = b64url_decode(payload_b64)
    if header_raw is None or payload_raw is None:
        return None
    try:
        header = json.loads(header_raw)
        payload = json.loads(payload_raw)
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(header, dict) or "alg" not in header or len(header) < 2:
        return None
    if signature_b64 and b64url_decode(signature_b64) is None:
        # A non-empty third segment must decode too: garbage there is not a token.
        return None
    return DecodedToken(
        token=token,
        header_b64=header_b64,
        payload_b64=payload_b64,
        signature_b64=signature_b64,
        header=header,
        payload=payload,
    )


def find_slots(flow: Flow) -> list[TokenSlot]:
    """Collect the token slots of ``flow`` in one pass, deduplicated.

    The preference order is fixed - header, cookie, body, query - and a token already
    offered from an earlier slot is skipped, so the same value is tested once.
    """
    slots: list[TokenSlot] = []
    seen: set[str] = set()

    def offer(slot: TokenSlot) -> None:
        if slot.token not in seen:
            seen.add(slot.token)
            slots.append(slot)

    for slot in _header_slots(flow):
        offer(slot)
    for slot in _cookie_slots(flow):
        offer(slot)
    for slot in _body_slots(flow):
        offer(slot)
    for slot in _query_slots(flow):
        offer(slot)
    return slots


def _header_slots(flow: Flow) -> list[TokenSlot]:
    """The ``authorization`` slot: the token is the last space-separated chunk."""
    for name, value in flow.request_headers.items():
        if name.lower() not in TOKEN_HEADERS:
            continue
        stripped = value.strip()
        for chunk in reversed(stripped.split()):
            if decode_token(chunk) is not None:
                return [TokenSlot(location="header", name=name.lower(), value=stripped, token=chunk)]
        if decode_token(stripped) is not None:
            return [TokenSlot(location="header", name=name.lower(), value=stripped, token=stripped)]
    return []


def _cookie_slots(flow: Flow) -> list[TokenSlot]:
    """Every cookie whose value is a JWT, in wire order."""
    for name, value in flow.request_headers.items():
        if name.lower() != "cookie":
            continue
        slots: list[TokenSlot] = []
        for pair in value.split(";"):
            cookie_name, _, cookie_value = pair.partition("=")
            cookie_name = cookie_name.strip()
            cookie_value = cookie_value.strip()
            if cookie_name and decode_token(cookie_value) is not None:
                slots.append(
                    TokenSlot(location="cookie", name=cookie_name, value=cookie_value, token=cookie_value)
                )
        return slots
    return []


def _body_slots(flow: Flow) -> list[TokenSlot]:
    """Every string of a JSON body (depth <= :data:`MAX_BODY_DEPTH`) that is a JWT."""
    if flow.request_body is None or JSON_CONTENT_TYPE not in _header_of(flow, "content-type"):
        return []
    try:
        document = json.loads(flow.request_body.decode("utf-8", "replace"))
    except (ValueError, UnicodeDecodeError):
        return []
    slots: list[TokenSlot] = []
    _walk_json(document, 0, (), slots)
    return slots


def _walk_json(node: Any, depth: int, path: tuple[Any, ...], slots: list[TokenSlot]) -> None:
    """Depth-limited walk of a JSON body collecting the JWT strings."""
    if depth >= MAX_BODY_DEPTH:
        return
    if isinstance(node, dict):
        for key, value in node.items():
            _visit(str(key), (*path, key), value, depth + 1, slots)
    elif isinstance(node, list):
        for index, value in enumerate(node):
            _visit(str(index), (*path, index), value, depth + 1, slots)


def _visit(name: str, path: tuple[Any, ...], value: Any, depth: int, slots: list[TokenSlot]) -> None:
    """Offer one JSON value: descend when it is a container, test it when a string."""
    if isinstance(value, dict | list):
        _walk_json(value, depth, path, slots)
        return
    if isinstance(value, str) and decode_token(value) is not None:
        slots.append(TokenSlot(location="body", name=name, value=value, token=value, json_path=path))


def _query_slots(flow: Flow) -> list[TokenSlot]:
    """Every query parameter whose value is a JWT, in wire order."""
    parsed = urls.parse(flow.url)
    if parsed is None:
        return []
    query = parsed.query.decode("ascii", "replace") if isinstance(parsed.query, bytes) else str(parsed.query)
    slots: list[TokenSlot] = []
    for chunk in query.split("&"):
        if not chunk:
            continue
        wire_name, separator, wire_value = chunk.partition("=")
        if not separator:
            continue
        value = _percent_decode(wire_value)
        if decode_token(value) is not None:
            slots.append(
                TokenSlot(
                    location="query",
                    name=_percent_decode(wire_name),
                    value=value,
                    token=value,
                    wire_name=wire_name,
                )
            )
    return slots


def _header_of(flow: Flow, name: str) -> str:
    """Case-insensitive header lookup (HTTP header names are case-insensitive)."""
    for key, value in flow.request_headers.items():
        if key.lower() == name.lower():
            return value or ""
    return ""


def _percent_decode(text: str) -> str:
    """Decode the ``%XX`` escapes of one query component (``urllib`` is forbidden)."""
    out = bytearray()
    index = 0
    while index < len(text):
        char = text[index]
        if char == "%" and _is_hex(text[index + 1 : index + 3]):
            out.append(int(text[index + 1 : index + 3], 16))
            index += 3
        else:
            out.extend(char.encode("utf-8"))
            index += 1
    return out.decode("utf-8", "replace")


def _is_hex(text: str) -> bool:
    """Whether ``text`` is exactly two hexadecimal digits."""
    return len(text) == 2 and all(char in "0123456789abcdefABCDEF" for char in text)
