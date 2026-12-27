"""Mandatory redaction at the wire boundary (design D5).

Every function that serializes, dumps or persists a raw request or response
(API payloads, MCP results, persisted evidence) passes it through
:func:`redact_wire`. The in-memory ``RawWireResponse`` an operator reads during
a probe is NOT redacted — only what leaves the process.

Masked with ``[redacted]``: the values of ``Cookie``, ``Set-Cookie``,
``Authorization`` and ``Proxy-Authorization`` (auth schemes such as ``Bearer``
or ``Basic`` stay visible) and any mapping key that looks token-like
(``token``, ``api_key``, ``secret``, ``password``, ``session``, ``sid``).
Same criterion as the report-redaction exports, applied at the wire frontier.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import replace
from typing import Any

from pwnproxy.shared.wire.models import RawWireRequest, RawWireResponse

#: The mask every secret value is replaced with.
REDACTED = "[redacted]"

#: Headers whose whole value is secret material (case-insensitive).
SENSITIVE_HEADERS = frozenset(
    {"cookie", "set-cookie", "authorization", "proxy-authorization"}
)

#: Substrings that mark a mapping key as token-like (case-insensitive).
TOKEN_KEY_MARKERS = ("token", "api_key", "secret", "password", "session", "sid")

#: ``Scheme credential`` shapes whose scheme survives redaction.
_AUTH_SCHEME = re.compile(r"^(Bearer|Basic|Digest|Negotiate|Token)\s+\S.*$", re.IGNORECASE)


def _mask_header_value(name: str, value: str) -> str:
    """Return *value* masked when *name* is sensitive, keeping auth schemes."""
    if name.lower() not in SENSITIVE_HEADERS:
        return value
    stripped = value.strip()
    match = _AUTH_SCHEME.match(stripped)
    if match:
        return f"{match.group(1)} {REDACTED}"
    return REDACTED


def _is_token_like_key(key: str) -> bool:
    lowered = key.lower()
    return any(marker in lowered for marker in TOKEN_KEY_MARKERS)


def redact_headers(
    headers: Iterable[tuple[str, str]] | Mapping[str, str],
) -> list[tuple[str, str]] | dict[str, str]:
    """Mask sensitive header values, preserving names, order and duplicates."""
    if isinstance(headers, Mapping):
        return {name: _mask_header_value(name, str(value)) for name, value in headers.items()}
    return [(name, _mask_header_value(name, value)) for name, value in headers]


def _redact_request_bytes(raw: bytes) -> bytes:
    """Mask the header section of a raw request, keeping the body untouched.

    Only the head (bytes before the first blank line) is rewritten; the request
    line and the body pass through byte for byte so the evidence still shows
    what was probed. A request without any head terminator is returned as-is:
    there is no header section to mask.
    """
    for crlf in (True, False):
        separator = b"\r\n\r\n" if crlf else b"\n\n"
        head, found, tail = raw.partition(separator)
        if not found:
            continue
        line_break = b"\r\n" if crlf else b"\n"
        lines = head.split(line_break)
        masked: list[bytes] = [lines[0]]
        for line in lines[1:]:
            name, colon, value = line.partition(b":")
            header_name = name.decode("latin-1").strip().lower()
            if colon and header_name in SENSITIVE_HEADERS:
                original = value.decode("latin-1")
                replacement = _mask_header_value(header_name, original).encode("latin-1")
                masked.append(name + b": " + replacement)
            else:
                masked.append(line)
        return line_break.join(masked) + separator + tail
    return raw


def redact_wire(payload: Any) -> Any:
    """Return a copy of *payload* with every secret value masked.

    Dispatches on the payload kind:

    - :class:`~pwnproxy.shared.wire.models.RawWireResponse`: header pairs
      masked, body kept as received (bodies are opaque evidence; token-like
      masking applies to structured payloads below).
    - :class:`~pwnproxy.shared.wire.models.RawWireRequest`: the header section
      of ``raw_bytes`` masked, body kept.
    - ``dict``/``Mapping``: token-like keys collapse to ``[redacted]``, other
      values recurse.
    - ``list``/``tuple``: elements recurse, container type preserved.
    - anything else: returned unchanged.

    The input object is never mutated: callers keep reading live values while
    the serialized/persisted copy carries the mask.
    """
    if isinstance(payload, RawWireResponse):
        return replace(payload, raw_headers=redact_headers(payload.raw_headers))  # type: ignore[arg-type]
    if isinstance(payload, RawWireRequest):
        return replace(payload, raw_bytes=_redact_request_bytes(payload.raw_bytes))
    if isinstance(payload, Mapping):
        return {
            key: REDACTED if _is_token_like_key(str(key)) else redact_wire(value)
            for key, value in payload.items()
        }
    if isinstance(payload, list):
        return [redact_wire(item) for item in payload]
    if isinstance(payload, tuple):
        return tuple(redact_wire(item) for item in payload)
    return payload
