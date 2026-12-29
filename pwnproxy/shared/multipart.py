"""CRLF normalization for ``multipart/*`` HTTP bodies.

RFC 2046 multipart framing is CRLF-delimited: every delimiter line, the
per-part header lines, the blank line that ends them and the CRLF right before
each delimiter must be CRLF. Textareas, editors and raw captured bodies often
carry LF instead, and strict servers reject such a body.

Only the *structure* is rewritten. Part content is never touched: a LF file
upload stays LF, a CRLF file stays CRLF, and a payload with newlines arrives
verbatim. Any non-multipart body, a missing/quoted-unparseable boundary or a
body that never mentions its boundary is returned unchanged, so every other
request stays byte-for-byte what it was.

The scan only looks for the delimiter token (``str.find`` on ``--boundary``):
part content is skipped without splitting it into lines, so a 1 MB multipart
body costs a handful of C-level searches. Each caller normalizes a request
once per path (the parser or the engine, never both).

This module is pure and lives in ``pwnproxy.shared`` (no plugin imports) so the
Repeater and the Intruder share the one implementation.
"""

from __future__ import annotations

import re
from collections.abc import Mapping

#: The body starts after the first blank line of the request (mixed line endings
#: allowed: two consecutive CRLF-or-LF sequences).
_BLANK_LINE_RE = re.compile(r"(?:\r?\n){2}")

#: ``boundary=`` parameter of a Content-Type, quoted or bare, case-insensitive.
_BOUNDARY_RE = re.compile(
    r'(?:^|;)\s*boundary\s*=\s*(?:"((?:[^"\\]|\\.)*)"|([^;\s]*))', re.IGNORECASE
)


def _is_delimiter(line: str, boundary: str) -> bool:
    """Whether a line (ending stripped) is ``--boundary`` or ``--boundary--``.

    RFC 2046 allows transport padding (spaces/tabs) after the delimiter.
    """
    if not line.startswith(f"--{boundary}"):
        return False
    rest = line[2 + len(boundary) :]
    if rest.startswith("--"):
        rest = rest[2:]
    return rest.strip(" \t") == ""


def _content_type(headers: Mapping[str, str]) -> str | None:
    for key, value in headers.items():
        if key.lower() == "content-type":
            return value
    return None


def _boundary(content_type: str | None) -> str | None:
    if not content_type:
        return None
    media_type = content_type.split(";", 1)[0].strip().lower()
    if not media_type.startswith("multipart/"):
        return None
    match = _BOUNDARY_RE.search(content_type)
    if match is None:
        return None
    if match.group(1) is not None:
        return re.sub(r"\\(.)", r"\1", match.group(1)) or None
    return match.group(2) or None


def multipart_boundary(headers: Mapping[str, str]) -> str | None:
    """Return the boundary of a ``multipart/*`` Content-Type, if parseable.

    Case-insensitive on the header name and media type; accepts the quoted and
    bare ``boundary=`` forms. ``None`` when the Content-Type is not multipart
    or carries no boundary.
    """
    return _boundary(_content_type(headers))


def _line_end(body: str, line_start: int) -> tuple[int, int]:
    """Return ``(content_end, next_start)`` for the line starting at ``line_start``.

    ``content`` is ``body[line_start:content_end]``; a CRLF counts as the line
    ending (both characters excluded from the content), a lone LF as well, and
    a last line without a line break has ``next_start == content_end == len``.
    """
    newline = body.find("\n", line_start)
    if newline == -1:
        return len(body), len(body)
    if newline > line_start and body[newline - 1] == "\r":
        return newline - 1, newline + 1
    return newline, newline + 1


def _find_delimiter(
    body: str, needle: str, boundary: str, start: int
) -> tuple[int, int, str, int] | None:
    """Find the first delimiter line starting at or after ``start``.

    Returns ``(line_start, content_end, content, next_start)`` or ``None``.
    """
    pos = start
    while True:
        hit = body.find(needle, pos)
        if hit == -1:
            return None
        if hit == 0 or body[hit - 1] == "\n":
            content_end, next_start = _line_end(body, hit)
            content = body[hit:content_end]
            if _is_delimiter(content, boundary):
                return hit, content_end, content, next_start
        pos = hit + 1


def _mark_ending(body: str, content_end: int, next_start: int, edits: set[int]) -> None:
    """Record the lone LF at the end of a line that must become CRLF."""
    if next_start > content_end and next_start != content_end + 2:
        # A single LF sits at ``content_end`` (CRLF already ends with two chars).
        edits.add(content_end)


def _mark_previous_line(body: str, line_start: int, edits: set[int]) -> None:
    """Record the line ending right before a delimiter (the CRLF before it)."""
    if line_start == 0:
        return
    if line_start < 2 or body[line_start - 2] != "\r":
        edits.add(line_start - 1)


def _normalize_body(boundary: str, body: str) -> str:
    """Rewrite multipart framing line breaks of ``body`` to CRLF.

    Only the delimiter lines and the header blocks right after them are
    inspected; part content is skipped with ``str.find`` and never touched.
    """
    if "\n" in boundary or "\r" in boundary:
        # A boundary with a line break can never match a delimiter line.
        return body
    if boundary not in body:
        return body
    needle = f"--{boundary}"
    delimiter = _find_delimiter(body, needle, boundary, 0)
    if delimiter is None:
        return body

    edits: set[int] = set()
    in_headers = False
    pos = 0
    while True:
        if in_headers:
            if pos >= len(body):
                break
            content_end, next_start = _line_end(body, pos)
            content = body[pos:content_end]
            if _is_delimiter(content, boundary):
                delimiter = (pos, content_end, content, next_start)
                in_headers = False
                continue
            _mark_ending(body, content_end, next_start, edits)
            if content == "":
                # Blank line ends the part headers; skip the content to the
                # next delimiter with a C-level search.
                in_headers = False
                delimiter = _find_delimiter(body, needle, boundary, next_start)
                if delimiter is None:
                    break
                continue
            pos = next_start
            continue
        if delimiter is None:
            break
        dstart, content_end, content, next_start = delimiter
        delimiter = None
        _mark_ending(body, content_end, next_start, edits)
        _mark_previous_line(body, dstart, edits)
        if content.rstrip().endswith("--"):
            break  # closing delimiter: anything after it is epilogue
        pos = next_start
        in_headers = True

    if not edits:
        return body
    out: list[str] = []
    previous = 0
    for position in sorted(edits):
        out.append(body[previous:position])
        out.append("\r\n")
        previous = position + 1
    out.append(body[previous:])
    return "".join(out)


def normalize_multipart_body(headers: Mapping[str, str], body: str) -> str:
    """Return ``body`` with multipart structure line breaks set to CRLF.

    Args:
        headers: Request headers (Content-Type is matched case-insensitively).
        body: Request body as text.

    Returns:
        The body with CRLF framing when it is a multipart body naming a boundary
        present in ``body``; ``body`` untouched otherwise.
    """
    boundary = _boundary(_content_type(headers))
    if boundary is None:
        return body
    return _normalize_body(boundary, body)


def normalize_multipart_request(raw: str) -> str:
    """Normalize the multipart body of a raw HTTP request, headers untouched.

    Args:
        raw: Raw HTTP/1.x request text.

    Returns:
        ``raw`` with the body's multipart framing converted to CRLF, or ``raw``
        unchanged when there is no header/body separator, no multipart
        Content-Type, no parseable boundary, or the boundary is not in the body.
    """
    match = _BLANK_LINE_RE.search(raw)
    if match is None:
        return raw
    head = raw[: match.start()]
    lines = head.splitlines()
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            key, _, value = line.partition(":")
            headers[key.strip()] = value.strip()
    boundary = _boundary(_content_type(headers))
    if boundary is None:
        return raw
    body = raw[match.end() :]
    normalized = _normalize_body(boundary, body)
    if normalized == body:
        return raw
    return raw[: match.end()] + normalized
