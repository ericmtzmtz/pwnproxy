"""What the CORS scanner never sends: the method and the resource rules.

Two omissions keep the scan polite and safe, and both live here so the detector
stays about the techniques:

* only ``GET``/``HEAD`` are ever replayed - a captured ``OPTIONS`` is a preflight
  (or the double of one the browser already sent) and contradicts "no preflight",
  and the mutating methods are not replayed either;
* static resources (image, font, style, script or source map) have no CORS story
  worth a replay.

The detector's ``skip_reason`` reads these and the plugin reports the skip reason
as the glass-box coverage's; nothing here touches the replayer or the network.
"""

from __future__ import annotations

#: HTTP methods a CORS flow may be replayed with.
SAFE_METHODS = frozenset({"GET", "HEAD"})

#: Path extensions whose CORS nobody cares about: image, font, style, script or
#: source map. Compared lower-cased against the last path segment.
STATIC_EXTENSIONS = frozenset({
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico",
    ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".css", ".js", ".map",
})


def is_static_resource(path: str) -> bool:
    """Whether the path ends in a static resource extension."""
    last = path.rsplit("/", 1)[-1]
    _, dot, extension = last.rpartition(".")
    return bool(dot and extension) and f".{extension.lower()}" in STATIC_EXTENSIONS
