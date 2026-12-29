"""Permissive HTTP/1.1 response reading for the raw wire clients.

The whole point of ``pwnproxy.shared.wire`` is to observe what servers
*actually* answer to bytes no normal client library would send — including
answers whose framing contradicts their headers. Everything here therefore
parses permissively: it never raises on malformed input, it reports what it
got plus whether the read was cut short (EOF) or ran out of time.

Two distinct outcomes are tracked separately:

- ``complete=False`` with ``timed_out=False``: the peer closed the connection
  mid-message (real server behaviour, valuable evidence).
- ``timed_out=True``: our deadline expired while reading (reported to the
  caller as ``timed_out_stage="read"``).
"""

from __future__ import annotations

import asyncio
import re
import time
from dataclasses import dataclass

_LINE_BREAK = re.compile(rb"\r?\n")


@dataclass
class ResponseHead:
    """Status line + header pairs of one response, decoded latin-1."""

    status_code: int | None
    headers: list[tuple[str, str]]
    complete: bool  # False when the peer closed before the head ended
    timed_out: bool  # True when our deadline expired mid-head


@dataclass
class ResponseRead:
    """Whole response as read: head + framed body + how the read ended."""

    status_code: int | None
    headers: list[tuple[str, str]]
    body: bytes
    ttfb_ms: float
    total_ms: float
    timed_out: bool


def parse_head_lines(status_line: bytes, header_block: bytes) -> tuple[int | None, list[tuple[str, str]]]:
    """Split a raw head into status code + ordered header pairs.

    Tolerant by design: a status line that does not look like ``HTTP/x.y NNN``
    yields ``None`` (the anomaly is kept as evidence, headers still parsed).
    Header names keep their exact bytes-as-text casing; duplicates survive.
    """
    status_code: int | None = None
    pieces = status_line.split(b" ", 2)
    if len(pieces) >= 2 and pieces[0].upper().startswith(b"HTTP/") and pieces[1].isdigit():
        status_code = int(pieces[1])
    headers: list[tuple[str, str]] = []
    for raw_line in _LINE_BREAK.split(header_block):
        line = raw_line.rstrip(b"\r")
        if not line:
            continue
        name, colon, value = line.partition(b":")
        if not colon:
            continue  # junk line: skipped, the head stays what it is
        headers.append((name.decode("latin-1"), value.decode("latin-1").lstrip(" \t")))
    return status_code, headers


def content_length(headers: list[tuple[str, str]]) -> int | None:
    """Unambiguous ``Content-Length`` of a head, or ``None``.

    Duplicate headers agreeing on one number resolve to it; conflicting
    duplicates are ambiguous and yield ``None`` (the body then falls through
    to close-delimited reading — exactly what a desync probe wants to see).
    """
    values = [value for name, value in headers if name.lower() == "content-length"]
    if not values:
        return None
    try:
        lengths = {int(value.strip()) for value in values}
    except ValueError:
        return None
    return lengths.pop() if len(lengths) == 1 else None


def wants_chunked(headers: list[tuple[str, str]]) -> bool:
    """Whether any ``Transfer-Encoding`` names the ``chunked`` coding."""
    return any(
        "chunked" in value.lower()
        for name, value in headers
        if name.lower() == "transfer-encoding"
    )


async def _read_exactly(reader: asyncio.StreamReader, count: int, deadline: float) -> bytes:
    """Read exactly *count* bytes before *deadline*; short reads mean EOF."""
    buffer = bytearray()
    while len(buffer) < count:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        try:
            chunk = await asyncio.wait_for(reader.read(count - len(buffer)), remaining)
        except ConnectionError:
            break  # peer reset mid-body: keep what arrived
        if not chunk:
            break  # EOF: whatever arrived is all there is
        buffer += chunk
    return bytes(buffer)


async def read_head(reader: asyncio.StreamReader, deadline: float) -> ResponseHead:
    """Read up to the blank line ending the response head.

    EOF before the terminator yields ``complete=False`` with the partial head
    (parse what arrived); a deadline expiry yields ``timed_out=True``.
    """
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return ResponseHead(None, [], False, True)
    try:
        raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), remaining)
        head_bytes, complete = raw, True
    except asyncio.IncompleteReadError as incomplete:
        head_bytes, complete = incomplete.partial, False
    except ConnectionError:
        # Peer reset mid-head: the connection died, report what we know.
        return ResponseHead(None, [], False, False)
    except asyncio.LimitOverrunError:
        head_bytes, complete = b"", False  # head bigger than the buffer limit
    except TimeoutError:
        return ResponseHead(None, [], False, True)
    # ``readuntil`` INCLUDES the terminator: peel it first, then split the
    # status line from the header block.
    content = head_bytes
    if content.endswith(b"\r\n\r\n"):
        content = content[: -len(b"\r\n\r\n")]
    first_nl = content.find(b"\n")
    if first_nl == -1:
        status_line, header_block = content, b""
    else:
        status_line = content[:first_nl].rstrip(b"\r")
        header_block = content[first_nl + 1 :]
    status_code, headers = parse_head_lines(status_line, header_block)
    return ResponseHead(status_code, headers, complete, False)


async def _read_chunked_body(reader: asyncio.StreamReader, deadline: float) -> tuple[bytes, bool, bool]:
    """Decode a chunked body permissively; returns ``(body, complete, timed_out)``.

    Chunk sizes may carry extensions (``5;key=value``); a malformed size stops
    the decode with what arrived rather than raising. Trailers after the
    terminating chunk are consumed best-effort and dropped.
    """
    body = bytearray()
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return bytes(body), False, True
        try:
            size_line = await asyncio.wait_for(reader.readuntil(b"\r\n"), remaining)
        except asyncio.IncompleteReadError as incomplete:
            return bytes(body + incomplete.partial), False, False
        except ConnectionError:
            return bytes(body), False, False  # peer reset mid-body
        except TimeoutError:
            return bytes(body), False, True
        size_text = size_line.split(b";", 1)[0].strip()
        try:
            size = int(size_text, 16)
        except ValueError:
            return bytes(body), False, False  # malformed size: stop, keep evidence
        if size == 0:
            await _skip_trailers(reader, deadline)
            return bytes(body), True, False
        try:
            chunk = await _read_exactly(reader, size, deadline)
            await _read_exactly(reader, 2, deadline)  # chunk-extending CRLF, ignored
        except TimeoutError:
            return bytes(body), False, True
        body += chunk
        if len(chunk) < size:
            return bytes(body), False, False  # EOF mid-chunk


async def _skip_trailers(reader: asyncio.StreamReader, deadline: float) -> None:
    """Best-effort consumption of trailer lines up to the blank line."""
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return
        try:
            line = await asyncio.wait_for(reader.readuntil(b"\r\n"), remaining)
        except (TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
            return
        if line in (b"\r\n", b"\n"):
            return


async def _read_close_delimited(reader: asyncio.StreamReader, deadline: float) -> tuple[bytes, bool, bool]:
    """Read until the peer closes; returns ``(body, complete, timed_out)``."""
    body = bytearray()
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return bytes(body), False, True
        try:
            chunk = await asyncio.wait_for(reader.read(65_536), remaining)
        except ConnectionError:
            return bytes(body), False, False  # peer reset mid-body
        except TimeoutError:
            return bytes(body), False, True
        if not chunk:
            return bytes(body), True, False
        body += chunk


async def read_body(
    reader: asyncio.StreamReader, headers: list[tuple[str, str]], deadline: float
) -> tuple[bytes, bool, bool]:
    """Read the response body following the head's framing; ``(body, complete, timed_out)``.

    ``Transfer-Encoding: chunked`` wins when present; else an unambiguous
    ``Content-Length``; else read-until-close.
    """
    if wants_chunked(headers):
        return await _read_chunked_body(reader, deadline)
    length = content_length(headers)
    if length is not None:
        try:
            body = await _read_exactly(reader, length, deadline)
        except TimeoutError:
            return b"", False, True
        return body, len(body) == length, False
    return await _read_close_delimited(reader, deadline)


async def read_response(
    reader: asyncio.StreamReader, deadline: float, t_first_write: float
) -> ResponseRead:
    """Orchestrate head + body reads under one deadline; timings from *t_first_write*.

    ``ttfb_ms`` anchors at the first response byte having been *fully* received
    as a head (the head is small; anchoring at its completion keeps the
    measurement independent of socket buffering quirks).
    """
    head = await read_head(reader, deadline)
    ttfb_ms = (time.monotonic() - t_first_write) * 1000.0
    if head.timed_out:
        return ResponseRead(None, [], b"", ttfb_ms, ttfb_ms, True)
    body, _complete, timed_out = await read_body(reader, head.headers, deadline)
    total_ms = (time.monotonic() - t_first_write) * 1000.0
    return ResponseRead(head.status_code, head.headers, body, ttfb_ms, total_ms, timed_out)
