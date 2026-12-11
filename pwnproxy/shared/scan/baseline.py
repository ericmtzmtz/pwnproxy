"""Response-baseline fetch shared by text-evidence scan stages.

A stage that confirms by *adding* content to a response (command output,
included file contents, SQL errors) needs the same request **without** the
payload: the baseline. The body captured by the proxy is free when the flow
carries it complete; otherwise exactly **one** clean request per injection
point is sent and reused for every payload of that point.

Shared by :mod:`pwnproxy.shared.scan.stages.command_injection_stages` and
:mod:`pwnproxy.shared.scan.stages.lfi_stages` so both enforce the same rule
from ``docs/plugin-architecture.md`` §7 ("Text evidence and baseline"). There
is deliberately a single baseline mechanism — do not add another one.
"""

from __future__ import annotations

from pwnproxy.shared.models import Flow
from pwnproxy.shared.scan.content_types import (
    header_value,
    is_textual,
    response_is_textual,
)
from pwnproxy.shared.scan.params import InjectionPoint
from pwnproxy.shared.scan.replayer import RequestReplayer


async def fetch_response_baseline(
    replayer: RequestReplayer,
    flow: Flow,
    point: InjectionPoint,
) -> tuple[str, bool] | None:
    """Return ``(text, is_textual)`` for the response without a payload.

    Uses the body captured by the proxy when it is available and complete
    (cost: zero requests); otherwise sends **one** clean request for the
    point — the caller must reuse the result for every payload.

    Args:
        replayer: HTTP replayer used for the clean request.
        flow: Captured flow; its response body (when present and not
            truncated) is the preferred baseline.
        point: Injection point whose clean response is the baseline.

    Returns:
        ``(text, is_textual)``, or ``None`` when no baseline could be
        obtained — callers MUST then skip the point (fail closed: without a
        baseline, new content cannot be attributed to the payload).
    """
    if flow.response_body and not flow.response_body_truncated:
        content_type = header_value(flow.response_headers, "content-type")
        raw = flow.response_body
        text = (
            raw.decode("utf-8", "replace")
            if isinstance(raw, (bytes, bytearray))
            else str(raw)
        )
        return text, is_textual(content_type, raw)
    resp = await replayer.send_clean(point, timeout=10.0)
    if resp is None:
        return None
    return resp.text or "", response_is_textual(resp)


__all__ = ["fetch_response_baseline"]
