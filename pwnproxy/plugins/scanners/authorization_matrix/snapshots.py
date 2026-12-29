"""What the matrix keeps of a response: status, body and content type.

Two sources feed the comparison and both are normalised here, so the verdict rule
(:mod:`pwnproxy.plugins.scanners.authorization_matrix.verdicts`) never has to know
whether the response came from the proxy capture (a ``Flow``) or from the core's
client (an ``httpx.Response``).
"""

from __future__ import annotations

from collections.abc import Mapping

import httpx

from pwnproxy.plugins.scanners.authorization_matrix.verdicts import ResponseSnapshot
from pwnproxy.shared.models import Flow


def captured_snapshot(flow: Flow) -> ResponseSnapshot | None:
    """Snapshot of the response captured with the origin identity.

    Args:
        flow: Flow delivered by the core.

    Returns:
        The snapshot, or ``None`` when the flow carries no status (the capture
        failed or the request never got an answer).
    """
    if flow.status_code is None:
        return None
    return ResponseSnapshot(
        status=int(flow.status_code),
        body=flow.response_body or b"",
        content_type=content_type_of(flow.response_headers),
    )


def response_snapshot(response: httpx.Response) -> ResponseSnapshot:
    """Snapshot of a response returned by the core's client."""
    return ResponseSnapshot(
        status=int(response.status_code),
        body=response.content or b"",
        content_type=content_type_of(response.headers),
    )


def content_type_of(headers: Mapping[str, str] | None) -> str:
    """Lower-cased media type of ``headers`` (parameters dropped)."""
    for name, value in dict(headers or {}).items():
        if str(name).lower() == "content-type":
            return str(value).split(";")[0].strip().lower()
    return ""
