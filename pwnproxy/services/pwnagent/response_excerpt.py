"""A small, safe excerpt of a finding's HTTP response for the model.

The run-1 defect (F3): ``list_findings`` and ``get_scan_results`` published
only the finding's own ``evidence`` word -- for a SQL injection that was the
word ``SQLITE_ERROR`` -- so an exploit validator could not see the 500 status
and the database error in the body that proved the finding real.

This module projects the finding's stored ``response_data`` (the
``serialize_response`` shape: ``{"status", "headers", "body",
"body_truncated", "length"}``) into ``{"status": int | None, "excerpt": str}``:

- ``status``: the response status code (``None`` when it is not an int).
- ``excerpt``: at most ``MAX_EXCERPT_CHARS`` characters of the body. When the
  finding's ``evidence`` appears in the body, the window is centered on that
  first occurrence so the proving text is always inside; otherwise the
  excerpt starts at the beginning. ``body_truncated`` / ``length`` are kept
  out on purpose: they are about the stored copy, not the finding.

Headers, cookies and request data are never published: the excerpt is body
text only, and the caller's ``_render`` runs the whole payload through
``sanitize_value`` as every other tool answer.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

#: Maximum characters kept in ``response.excerpt``.
MAX_EXCERPT_CHARS = 400


def response_excerpt(
    response_data: Any, evidence: Any = None, *, max_chars: int = MAX_EXCERPT_CHARS
) -> dict[str, Any] | None:
    """Project ``response_data`` into ``{"status", "excerpt"}``, or ``None``.

    ``None`` when there is no usable ``response_data`` (``None``, not a
    mapping, or neither a status code nor a non-empty body). ``max_chars``
    bounds the excerpt; the default is ``MAX_EXCERPT_CHARS``.
    """
    if not isinstance(response_data, Mapping):
        return None
    raw_status = response_data.get("status")
    status: int | None = (
        raw_status if isinstance(raw_status, int) and not isinstance(raw_status, bool) else None
    )
    body = response_data.get("body")
    body_text = body if isinstance(body, str) else ""
    excerpt = _body_window(body_text, evidence, max_chars=max_chars)
    if status is None and not excerpt:
        return None
    return {"status": status, "excerpt": excerpt}


def _body_window(body: str, evidence: Any, *, max_chars: int) -> str:
    """At most ``max_chars`` of *body*, centered on *evidence* when present."""
    if not body:
        return ""
    if len(body) <= max_chars:
        return body
    needle = evidence if isinstance(evidence, str) and evidence.strip() else ""
    start = 0
    if needle:
        hit = body.find(needle)
        if hit != -1:
            # Center the window on the evidence; clamp to the body.
            start = max(0, hit - (max_chars - len(needle)) // 2)
    if start + max_chars > len(body):
        start = max(0, len(body) - max_chars)
    window = body[start : start + max_chars]
    prefix = "..." if start > 0 else ""
    suffix = "..." if start + max_chars < len(body) else ""
    return f"{prefix}{window}{suffix}"


__all__ = ["MAX_EXCERPT_CHARS", "response_excerpt"]
