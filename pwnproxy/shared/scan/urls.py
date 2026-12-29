"""What a scanner needs to know about a URL: origin, netloc and path.

Only **parsing** happens here. Nothing is built or sent: the HTTP client belongs
to :class:`pwnproxy.shared.scan.replayer.RequestReplayer`, so this module never
creates a connection.

``httpx.URL`` is the parser on purpose: it is the type the core's documented hook
returns, so it already arrives as part of the dependency, and writing a second
URL parser would be a source of subtle bugs for no gain.
"""

from __future__ import annotations

import httpx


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
