
import re
from urllib.parse import urlsplit

from pwnproxy.shared.multipart import multipart_boundary, normalize_multipart_body

#: The body begins after the first blank line (mixed CRLF/LF endings accepted).
_BLANK_LINE_RE = re.compile(r"(?:\r?\n){2}")


def parse_raw_request(raw: str) -> dict:
    """Parse a raw HTTP request string into its components.

    Returns dict with keys: method, path, http_version, headers, body.
    When the request target uses absolute-form (``GET https://host/path``)
    the full URL is returned under ``url`` and ``path`` is normalized to the
    origin-form path plus query, so the scheme survives the round-trip.

    A ``multipart/*`` body with a parseable boundary has its framing line
    breaks (delimiters, part headers, blank line and the CRLF before a
    delimiter) normalized to CRLF while part content keeps its own line endings
    (see :mod:`pwnproxy.shared.multipart`). Any other body keeps the historical
    LF-joined form. Only the header block is split into lines, so a large body
    is never walked line by line here.

    When the multipart body was normalized, ``parsed["_multipart_normalized"]``
    is set so :meth:`RepeaterEngine.send` does not normalize the same request
    a second time.
    """
    if not raw or not raw.strip():
        raise ValueError("Empty raw request")

    # Split on the first blank line only: the request line and headers are
    # small, the body can be megabytes.
    match = _BLANK_LINE_RE.search(raw)
    if match is None:
        head, raw_body = raw, ""
    else:
        head, raw_body = raw[: match.start()], raw[match.end() :]

    lines = head.splitlines()
    if not lines:
        raise ValueError("Empty raw request")

    request_line = lines[0].strip()
    parts = request_line.split(" ", 2)
    if len(parts) < 2:
        raise ValueError(f"Invalid request line: {request_line}")

    method = parts[0]
    target = parts[1]
    http_version = parts[2] if len(parts) > 2 else "HTTP/1.1"

    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            key, _, value = line.partition(":")
            headers[key.strip()] = value.strip()

    boundary = multipart_boundary(headers)
    multipart_normalized = False
    if raw_body and boundary is not None and boundary in raw_body:
        body = normalize_multipart_body(headers, raw_body)
        multipart_normalized = True
    else:
        body = "\n".join(raw_body.splitlines()) if raw_body else ""

    parsed = {
        "method": method,
        "path": target,
        "http_version": http_version,
        "headers": headers,
        "body": body,
    }
    if multipart_normalized:
        parsed["_multipart_normalized"] = True

    # Absolute-form request target (RFC 9112 3.2.2): `GET https://host/p HTTP/1.1`.
    # Keep the scheme the tab was created with instead of re-deriving it.
    if target.lower().startswith(("http://", "https://")):
        split = urlsplit(target)
        parsed["url"] = target
        parsed["path"] = (split.path or "/") + (f"?{split.query}" if split.query else "")

    return parsed


def _header(headers: dict, name: str) -> str:
    """Case-insensitive header lookup (HTTP header names are case-insensitive)."""
    for key, val in headers.items():
        if key.lower() == name.lower():
            return val or ""
    return ""


def resolve_request_url(parsed: dict, default_scheme: str = "http") -> str:
    """Resolve the absolute URL a parsed request will actually be sent to.

    Priority, exactly as the sending engines derive it: the ``url`` key
    verbatim when present; then an absolute-form ``path``; then
    ``<scheme>://<host><path>`` where the host is the case-insensitive
    ``Host`` header (``localhost`` when absent) and the scheme is the
    case-insensitive ``X-Forwarded-Proto`` header (``default_scheme`` when
    absent). Keeping this derivation in one place means a caller that checks
    the URL before sending (the scope gate) inspects the very string the
    HTTP client will connect to.

    Args:
        parsed: A request dict as built by :func:`parse_raw_request` (or an
            equivalent mapping with ``path``/``headers`` and optionally
            ``url``).
        default_scheme: Scheme used when no ``X-Forwarded-Proto`` header is
            present. The Repeater defaults to ``http``; the Intruder engine
            historically defaults to ``https``.

    Returns:
        The absolute URL string for the request.
    """
    url = parsed.get("url")
    if url:
        return str(url)
    path = parsed.get("path") or "/"
    if isinstance(path, str) and path.lower().startswith(("http://", "https://")):
        return path
    headers = parsed.get("headers") or {}
    host = _header(headers, "host") or "localhost"
    scheme = _header(headers, "x-forwarded-proto") or default_scheme
    return f"{scheme}://{host}{path}"
