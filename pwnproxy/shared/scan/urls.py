"""What a scanner needs to know about a URL: origin, netloc and path.

Only **parsing** happens here. Nothing is built or sent: the HTTP client belongs
to :class:`pwnproxy.shared.scan.replayer.RequestReplayer`, so this module never
creates a connection.

``httpx.URL`` is the parser on purpose: it is the type the core's documented hook
returns, so it already arrives as part of the dependency, and writing a second
URL parser would be a source of subtle bugs for no gain.
"""

from __future__ import annotations

import re

import httpx

#: A path segment that identifies an object (BOLA): a number or a UUID.
_IDENTIFIER = re.compile(
    r"^(?:\d+|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})$"
)

#: A long hexadecimal segment (object keys, hashes) is an identifier too.
_HEX = re.compile(r"^[0-9a-fA-F]{16,}$")

#: Placeholder written into an endpoint pattern where an identifier was.
ID_PLACEHOLDER = "{id}"


def parse(url: str) -> httpx.URL | None:
    """Parse ``url``, returning ``None`` when it is not a usable absolute URL."""
    try:
        parsed = httpx.URL(url)
    except (httpx.InvalidURL, TypeError, ValueError):
        return None
    if not parsed.scheme or not parsed.netloc:
        return None
    return parsed


def netloc_of(url: str) -> str:
    """``host:port`` of ``url`` (the key the core's per-host rate limit uses)."""
    parsed = parse(url)
    if parsed is None:
        return ""
    # ``httpx.URL.netloc`` is the RFC 3986 *bytes* form; hosts are IDNA/ASCII there.
    return parsed.netloc.decode("ascii", "replace")


def path_of(url: str) -> str:
    """Path of ``url``; a bare path is accepted too, ``"/"`` when there is none."""
    parsed = parse(url)
    if parsed is not None:
        return parsed.path or "/"
    without_query = url.split("?", 1)[0].split("#", 1)[0]
    return without_query if without_query.startswith("/") else "/"


def is_identifier(segment: str) -> bool:
    """Whether a path segment looks like an object identifier rather than a verb."""
    return bool(_IDENTIFIER.match(segment) or _HEX.match(segment))


def object_identifier(path: str) -> str | None:
    """Return the object identifier of ``path`` (its last identifying segment).

    ``/api/orders/8812/items`` has none (the last segment is a verb); the matrix
    only treats a flow as object-level when the *last* segment identifies an
    object, which is the shape ``/api/orders/8812`` of design D7.
    """
    segments = [segment for segment in path.split("/") if segment]
    if not segments:
        return None
    last = segments[-1]
    return last if is_identifier(last) else None


def endpoint_pattern(url: str) -> str:
    """Normalised endpoint of ``url``: the path with identifiers templated.

    The query string is dropped on purpose: an endpoint is a resource, and the
    counts this module feeds are per resource.
    """
    segments = [segment for segment in path_of(url).split("/") if segment]
    if not segments:
        return "/"
    normalised = [ID_PLACEHOLDER if is_identifier(segment) else segment for segment in segments]
    return "/" + "/".join(normalised)


def static_extension(path: str) -> str:
    """Lower-cased extension of the last path segment (``""`` when there is none)."""
    last = path.rsplit("/", 1)[-1]
    _, dot, extension = last.rpartition(".")
    return f".{extension.lower()}" if dot and extension else ""
