
from __future__ import annotations

from collections.abc import Callable
from urllib.parse import urlsplit

import httpx

from pwnproxy.services.repeater.parser import resolve_request_url
from pwnproxy.services.repeater.raw_transport import pair_evidence, single_evidence
from pwnproxy.shared.multipart import normalize_multipart_body
from pwnproxy.shared.session_headers import add_session_headers
from pwnproxy.shared.tested_routes import record_tested
from pwnproxy.shared.wire import (
    RawHttp1Client,
    RawWireRequest,
    RawWireResponse,
    RawWireTarget,
)


class RepeaterEngine:
    """Replays parsed HTTP requests using httpx (standard mode) or exact raw
    bytes over a dedicated socket (``raw_http1`` mode, change ``raw-wire-transport``).
    """

    def __init__(self) -> None:
        self._client: httpx.AsyncClient | None = None

    async def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(
                verify=False,
                timeout=30.0,
                event_hooks={"request": [add_session_headers]},
            )
        return self._client

    async def send(self, parsed: dict, *, keep_content_length: bool = False) -> httpx.Response:
        """Send a parsed request and return the response.

        Args:
            parsed: dict with keys method, path, headers, body. The body may
                    be ``str`` (encoded UTF-8, multipart-normalized) or
                    ``bytes`` (sent byte for byte, untouched: a binary captured
                    body flow replay must not lossily decode).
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
        url = resolve_request_url(parsed, default_scheme="http")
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

        content = (body or None) if isinstance(body, bytes) else (body.encode("utf-8") if body else None)
        response = await client.request(
            method=method,
            url=url,
            headers=send_headers,
            content=content,
        )
        # An answered send from the Repeater tested the route: the URL is the
        # one httpx was given (flow replay knows it verbatim; the standard
        # path derives it from Host/scheme exactly as it travels). The body
        # feeds the operation key only, never the record.
        record_tested("repeater", method, url, response.status_code, body=body)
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
            # Only the FIRST request of a pair is a test of its own route:
            # the follow-up travels on the same socket as a framing probe.
            _record_raw_probe(target, request, pair.first)
            return pair_evidence(pair)
        response = await client.send_single(target, request)
        _record_raw_probe(target, request, response)
        return single_evidence(response)

    async def close(self) -> None:
        if self._client:
            await self._client.aclose()
            self._client = None


def _record_raw_probe(
    target: RawWireTarget, request: RawWireRequest, response: RawWireResponse
) -> None:
    """Note that a raw probe tested its route; never raises.

    The host comes from ``target.url`` — where the socket actually connected,
    because the ``Host`` header may be spoofed on purpose — while the method,
    path and body come from the exact bytes sent. Without an HTTP status line
    there was no response, so nothing was tested.
    """
    if response.status_code is None:
        return
    shape = _raw_request_shape(request)
    if shape is None:
        return
    method, path, body = shape
    record_tested("repeater", method, f"{target.url}{path}", response.status_code, body=body)


def _raw_request_shape(request: RawWireRequest) -> tuple[str, str, str | None] | None:
    """``(method, path, body)`` from the exact bytes sent, or ``None``.

    The path is the request target's path — origin-form, or the path
    component of an absolute-form target (the host of that URL is ignored:
    the connection target is the one that counts). A target that is not a
    path (``*``, empty, malformed) names no route.
    """
    text = request.raw_bytes.decode("utf-8", "replace")
    head = text
    body: str | None = None
    for separator in ("\r\n\r\n", "\n\n"):
        head, found, rest = text.partition(separator)
        if found:
            body = rest
            break
    lines = head.splitlines()
    if not lines:
        return None
    parts = lines[0].split(" ", 2)
    if len(parts) < 2 or not parts[1]:
        return None
    method = parts[0].upper()
    raw_target = parts[1]
    if raw_target.lower().startswith(("http://", "https://")):
        try:
            path = urlsplit(raw_target).path or "/"
        except ValueError:
            return None
    elif raw_target.startswith("/"):
        path = raw_target
    else:
        return None
    return method, path, body or None
