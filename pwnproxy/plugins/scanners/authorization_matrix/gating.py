"""Which requests the live matrix sends, which it refuses, and how it counts them.

The live matrix runs inside the proxy, where there is no complete plan and no
console to confirm one. So the rule is hard and has no flag: **only ``GET``, ``HEAD``
and ``OPTIONS`` are replayed.** Everything that could create, change or delete data
in the customer's application is counted per endpoint and logged, and never leaves
the machine.

This module holds that rule plus the two filters that keep the work bounded: static
resources are not replayed (an image cannot leak another tenant's record), and the
endpoint pattern is what the operator sees in the log and the summary.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from pwnproxy.shared.scan import urls

#: Methods that cannot change state; the only ones the live matrix replays.
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

#: Extensions of resources that carry no per-identity data worth replaying.
STATIC_EXTENSIONS = frozenset(
    {
        ".css",
        ".eot",
        ".gif",
        ".ico",
        ".jpeg",
        ".jpg",
        ".js",
        ".map",
        ".mjs",
        ".otf",
        ".png",
        ".svg",
        ".ttf",
        ".webp",
        ".woff",
        ".woff2",
    }
)

#: Content types of static resources (prefixes and exact values).
STATIC_CONTENT_TYPE_PREFIXES = ("image/", "font/")
STATIC_CONTENT_TYPES = frozenset(
    {"text/css", "text/javascript", "application/javascript", "application/x-javascript"}
)


def is_safe_method(method: str) -> bool:
    """Whether ``method`` may be replayed without risking the client's data."""
    return method.upper() in SAFE_METHODS


def is_static_resource(url: str, response_headers: Mapping[str, str] | None = None) -> bool:
    """Whether ``url`` points at a static resource (by extension or content type).

    Args:
        url: The captured request URL.
        response_headers: The captured response headers; the ``Content-Type`` is
            checked when the extension is inconclusive.

    Returns:
        ``True`` for images, stylesheets, scripts and fonts.
    """
    if urls.static_extension(urls.path_of(url)) in STATIC_EXTENSIONS:
        return True
    content_type = ""
    for name, value in dict(response_headers or {}).items():
        if name.lower() == "content-type":
            content_type = str(value).split(";")[0].strip().lower()
            break
    if not content_type:
        return False
    if content_type in STATIC_CONTENT_TYPES:
        return True
    return any(content_type.startswith(prefix) for prefix in STATIC_CONTENT_TYPE_PREFIXES)


class MethodGate:
    """Counts, per endpoint, the requests the live matrix refused to send.

    One ``observe`` call per captured request is all the caller needs: the return
    value says whether this is the **first** time that ``(method, endpoint)`` was
    seen, and the caller logs the refusal only then. That keeps the log an aggregate
    ("this endpoint was refused, method X") instead of a line per request, while the
    totals stay available in :meth:`summary`.
    """

    def __init__(self) -> None:
        self._counts: dict[tuple[str, str], int] = {}

    def observe(self, method: str, url: str) -> bool:
        """Count one refused request and report whether it opens a new endpoint.

        Args:
            method: HTTP method of the captured request.
            url: Full URL of the captured request.

        Returns:
            ``True`` the first time ``(method, endpoint)`` is seen.
        """
        key = (method.upper(), urls.endpoint_pattern(url))
        first = key not in self._counts
        self._counts[key] = self._counts.get(key, 0) + 1
        return first

    @property
    def total(self) -> int:
        """How many requests were refused in this plugin session."""
        return sum(self._counts.values())

    def summary(self) -> dict[str, Any]:
        """Aggregate ``{total, endpoints}``, sorted for a stable log and test."""
        endpoints = [
            {"method": method, "endpoint": endpoint, "count": count}
            for (method, endpoint), count in sorted(self._counts.items())
        ]
        return {"total": self.total, "endpoints": endpoints}
