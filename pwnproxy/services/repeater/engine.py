
from __future__ import annotations

from collections.abc import Callable

import httpx

from pwnproxy.services.repeater.raw_transport import pair_evidence, single_evidence
from pwnproxy.shared.multipart import normalize_multipart_body
from pwnproxy.shared.wire import RawHttp1Client, RawWireRequest, RawWireTarget


class RepeaterEngine:
    """Replays parsed HTTP requests using httpx (standard mode) or exact raw
    bytes over a dedicated socket (``raw_http1`` mode, change ``raw-wire-transport``).
    """

    def __init__(self) -> None:
        self._client: httpx.AsyncClient | None = None

    async def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(verify=False, timeout=30.0)
        return self._client

    async def send(self, parsed: dict, *, keep_content_length: bool = False) -> httpx.Response:
        """Send a parsed request and return the response.

        Args:
            parsed: dict with keys method, path, headers, body.
                    The Host header determines the base URL. A ``url`` key,
                    when present, is used verbatim instead (flow replay knows
                    the exact scheme://netloc and must not re-derive it from
                    headers). An absolute-form ``path`` (``https://host/p``)
                    carries the same information as ``url``.
            keep_content_length: additive opt-in (change ``raw-wire-transport``).
                Default ``False`` keeps today's behaviour byte for byte: the
                stale captured ``Content-Length`` is dropped so httpx recomputes
                it (``8a1d503``). With ``True`` the operator's declared
                ``Content-Length`` travels as written; httpx/h11 still enforce
                body coherence, so a deliberately mismatched length must use
                ``wire_mode="raw_http1"`` instead.
        """
        client = await self._get_client()
        headers = parsed.get("headers", {})
        host = _header(headers, "host") or "localhost"
        path = parsed.get("path", "/")
        url = parsed.get("url")
        if not url and path.lower().startswith(("http://", "https://")):
            url = path
        if not url:
            scheme = _header(headers, "x-forwarded-proto") or "http"
            url = f"{scheme}://{host}{path}"
        method = parsed.get("method", "GET")
        body = parsed.get("body", "")
        if isinstance(body, str) and not parsed.get("_multipart_normalized"):
            # Multipart framing must be CRLF on the wire. ``parse_raw_request``
            # already normalized and marks the dict, so this only runs for a
            # caller that builds the dict itself (``replay-flow``): one pass
            # per request, either way. Part content is untouched.
            body = normalize_multipart_body(headers, body)

        # Drop any stale Content-Length: the body may have been edited (or
        # patched) after capture, and a declared length shorter than the real
        # body makes h11 fail with "Too much data for declared Content-Length".
        # Let httpx recompute it from the final bytes instead. With
        # keep_content_length the declared value survives on purpose.
        if keep_content_length:
            send_headers = dict(headers)
        else:
            send_headers = {k: v for k, v in headers.items() if k.lower() != "content-length"}

        response = await client.request(
            method=method,
            url=url,
            headers=send_headers,
            content=body.encode("utf-8") if body else None,
        )
        return response

    async def send_raw(
        self,
        target: RawWireTarget,
        request: RawWireRequest,
        *,
        follow_up: RawWireRequest | None = None,
        scope_checker: Callable[[str], bool],
    ) -> dict:
        """Send exact raw bytes (``wire_mode="raw_http1"``) and return redacted evidence.

        The client owns a dedicated socket per probe and never returns it to a
        pool (design D1); its scope gate runs before any socket opens
        (design D3). With *follow_up* the pair travels over ONE socket
        (keep-alive, ``send_pair``). The returned dict is what the API answers
        and what the TaskStore persists: both already passed through
        ``redact_wire`` (design D5), so no Cookie/Authorization survives it.

        Raises:
            ScopeViolationError: the target is outside the session scope; no
                socket was opened. The REST layer maps it to the structured
                ``409`` target-blocked detail.
        """
        # ssl_insecure mirrors the standard path's httpx verify=False: the
        # operator's lab targets routinely carry self-signed certificates.
        client = RawHttp1Client(scope_checker, ssl_insecure=True)
        if follow_up is not None:
            pair = await client.send_pair(target, request, follow_up, pause_ms=request.pause_ms)
            return pair_evidence(pair)
        return single_evidence(await client.send_single(target, request))

    async def close(self) -> None:
        if self._client:
            await self._client.aclose()
            self._client = None


def _header(headers: dict, name: str) -> str:
    """Case-insensitive header lookup (HTTP header names are case-insensitive)."""
    for key, val in headers.items():
        if key.lower() == name.lower():
            return val or ""
    return ""
