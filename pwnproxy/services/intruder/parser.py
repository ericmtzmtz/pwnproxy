import re
from dataclasses import dataclass
from urllib.parse import urlsplit

Marker = tuple[int, str]  # (position_index, base_value)

_FIELD_RE = re.compile(r"\{\d+\}")
_MARKER_RE = re.compile(r"§(.*?)§")

#: Sentinel every complete ``§marker§`` is replaced with BEFORE any
#: splitting: it carries no separator (?, /, ., :, space), so a base value
#: containing them cannot cut a path segment or a host label in half. It
#: cannot occur in legal HTTP text.
_SENTINEL = "\x00"


def fuzzes_content_length(template: str) -> bool:
    """True when a marker slot sits in a Content-Length HEADER of *template*.

    Header block only (up to the first empty line): a body may carry its own
    ``Content-Length:`` lines (multipart/batch parts) and those are payload
    text, not header fuzzing. Escaped braces (``{{``/``}}``) are skipped so a
    literal ``{0}`` in a header value does not read as a slot.
    """
    for line in template.splitlines():
        if not line.strip():
            break  # empty line ends the header block
        name, sep, value = line.partition(":")
        if sep and name.strip().lower() == "content-length" and _has_slot(value):
            return True
    return False


def _has_slot(text: str) -> bool:
    """Escape-aware scan for an unescaped ``{pos}`` field in *text*."""
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch in "{}" and i + 1 < n and text[i + 1] == ch:
            i += 2  # escaped literal brace
        elif ch == "{" and _FIELD_RE.match(text, i):
            return True
        else:
            i += 1
    return False


def parse_markers(raw: str) -> tuple[str, list[Marker]]:
    """Parse raw HTTP request and extract § delimited markers.

    Returns (template_str, list_of_markers) where template_str has § removed.

    Braces in the fixed text are doubled so the generators' ``str.format``
    renders them literally: JSON/GraphQL bodies, paths and headers carry
    ``{``/``}`` of their own (e.g. ``{"user": ...}``) which used to be read
    as format fields and raise ``KeyError`` before anything was sent. The
    marker slots stay ``{pos}``, and marker values / payloads travel as
    format arguments, so they are never reinterpreted (``{0}``, ``{}``,
    ``%s`` arrive verbatim). A request without braces keeps its template
    byte for byte.
    """
    markers: list[Marker] = []
    template_parts: list[str] = []

    pattern = re.compile(r"§(.*?)§")

    cursor = 0
    for pos, match in enumerate(pattern.finditer(raw)):
        start, end = match.start(), match.end()
        template_parts.append(_escape_braces(raw[cursor:start]))
        base_value = match.group(1)
        markers.append((pos, base_value))
        template_parts.append(f"{{{pos}}}")
        cursor = end

    template_parts.append(_escape_braces(raw[cursor:]))
    template = "".join(template_parts)

    return template, markers


def _escape_braces(text: str) -> str:
    """Double literal braces so ``str.format`` leaves them alone."""
    return text.replace("{", "{{").replace("}", "}}")


@dataclass(frozen=True)
class MarkedRequestTarget:
    """Where a ``§marker§``-marked request points, for route-test recording.

    Attributes:
        method: upper-cased request method, or ``UNKNOWN`` when the method
            itself carries a marker (a fuzzed method is not a method).
        url: ``scheme://authority`` + path template with the marker segments
            and host labels replaced by ``{param}``, so the annotation names
            the route family instead of one payload.
        body: the request body with every marker replaced by its base value
            (with a marker set in it the body is not readable JSON): used
            ONLY to derive the operation key, never stored.
    """

    method: str
    url: str
    body: str | None


def describe_marked_request(raw: str) -> MarkedRequestTarget | None:
    """Describe where a ``§marker§``-marked request points.

    Built for route-test recording: ONE annotation per attack, derived from
    the marked request itself — never from the rendered ``{0}`` template,
    whose slots would name the wrong route. The rules:

    - a segment carrying a marker becomes ``{param}`` whole, in the request
      line path and in the ``Host`` header (per label: ``§sub§.api.test``
      becomes ``{param}.api.test``);
    - the body carries the base values, so the operation key can be derived
      from it;
    - a marker in the method leaves the method ``UNKNOWN``;
    - the scheme mirrors the engine's own request building
      (``X-Forwarded-Proto``, ``https`` otherwise) so the default-port
      removal matches what was actually sent.

    Returns ``None`` when the request line cannot be read or no host can be
    determined (neither an absolute-form target nor a ``Host`` header): an
    annotation without a host names no route, so nothing is recorded.

    Every complete marker is replaced by a separator-free sentinel BEFORE
    the request line, path and host are split, so a base value carrying
    ``?``, ``/``, ``.``, ``:`` or a space (``/f/§a/b/c§/x``,
    ``Host: §www.api.test§``, ``§a b§``) names ONE param instead of cutting
    the route in half. A marker fuzzing the PORT drops the port (a fuzzed
    port names no port); if nothing readable of the host remains, nothing
    is recorded.
    """
    head, body = _split_head_body(raw)
    head = _MARKER_RE.sub(_SENTINEL, head)
    lines = head.splitlines()
    if not lines:
        return None
    parts = lines[0].split(" ", 2)
    if len(parts) < 2 or not parts[1]:
        return None
    raw_method, raw_target = parts[0], parts[1]
    method = "UNKNOWN" if _SENTINEL in raw_method else raw_method.upper()

    if raw_target.lower().startswith(("http://", "https://")):
        try:
            parsed = urlsplit(raw_target)
        except ValueError:
            return None
        if not parsed.hostname:
            return None
        scheme = (parsed.scheme or "https").lower()
        authority = _mark_labels(parsed.netloc)
        path = _mark_segments(parsed.path or "/")
    else:
        if not raw_target.startswith("/"):
            return None
        host_header = _header_value(lines[1:], "host")
        if not host_header:
            return None
        scheme = _header_value(lines[1:], "x-forwarded-proto").lower()
        if scheme not in ("http", "https"):
            scheme = "https"
        authority = _mark_labels(host_header)
        path = _mark_segments(raw_target.split("?", 1)[0])
    if not authority:
        return None
    base_body = _MARKER_RE.sub(r"\1", body) if body else ""
    return MarkedRequestTarget(
        method=method,
        url=f"{scheme}://{authority}{path}",
        body=base_body or None,
    )


def _split_head_body(raw: str) -> tuple[str, str]:
    """``(header block, body)`` split at the first blank line (CRLF or LF)."""
    for separator in ("\r\n\r\n", "\n\n"):
        head, found, body = raw.partition(separator)
        if found:
            return head, body
    return raw, ""


def _header_value(lines: list[str], name: str) -> str:
    """Case-insensitive header lookup over raw header lines."""
    target = name.lower()
    for line in lines:
        header, sep, value = line.partition(":")
        if sep and header.strip().lower() == target:
            return value.strip()
    return ""


def _mark_segments(target: str) -> str:
    """Path segments carrying the sentinel become ``{param}`` whole."""
    return "/".join(
        "{param}" if _SENTINEL in segment else segment for segment in target.split("/")
    )


def _mark_labels(authority: str) -> str:
    """Host labels carrying the sentinel become ``{param}``; the port stays.

    ``§sub§.api.test`` becomes ``{param}.api.test``: a marker fuzzes ONE
    label of the host, not the whole authority. A marker on the PORT fuzzes
    the port itself: the port is dropped (a fuzzed port names no port) and
    the readable host stands alone.
    """
    host_part, colon, port = authority.rpartition(":")
    if not colon:
        host_part, port = authority, ""
    if _SENTINEL in port:
        return _mark_host(host_part)
    marked = _mark_host(host_part)
    return f"{marked}:{port}" if colon else marked


def _mark_host(host: str) -> str:
    """Label-by-label marking of a host: each label with the sentinel →
    ``{param}``."""
    return ".".join(
        "{param}" if _SENTINEL in label else label for label in host.split(".")
    )
