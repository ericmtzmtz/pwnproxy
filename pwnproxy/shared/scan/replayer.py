import asyncio
import json
import logging
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

import httpx

from pwnproxy.shared.scan.evasion import EvasionLevel, apply_evasion
from pwnproxy.shared.scan.params import (
    InjectionPoint,
    _delete_header,
    _header,
    _is_form_content_type,
    _is_json_content_type,
    _set_header,
)
from pwnproxy.shared.send_gate import on_request
from pwnproxy.shared.session_headers import add_session_headers
from pwnproxy.shared.tested_routes import record_tested

logger = logging.getLogger(__name__)


def _build_httpx_request(
    method: str,
    url: str,
    headers: dict[str, str],
    body: bytes | None,
) -> httpx.Request:
    """Build an ``httpx.Request`` with Content-Length matching *body*.

    The captured Content-Length is stale whenever the body changes size (or
    was re-encoded after a lossy decode), and httpx keeps an explicit header as
    given. Content-Length is therefore recomputed from ``len(body)``; when the
    captured request is ``Transfer-Encoding: chunked`` no Content-Length may go
    out (httpx would otherwise add one automatically for bytes content).
    """
    chunked = "chunked" in _header(headers, "transfer-encoding").lower()
    if chunked or body is None:
        _delete_header(headers, "content-length")
    else:
        _set_header(headers, "Content-Length", str(len(body)))
    request = httpx.Request(method, url, headers=headers, content=body)
    if chunked:
        # httpx still adds Content-Length for a bytes content; drop it after
        # construction so the wire carries only Transfer-Encoding: chunked.
        request.headers.pop("content-length", None)
    return request


class RequestReplayer:
    def __init__(self):
        self._client = httpx.AsyncClient(
            verify=False,
            follow_redirects=False,
            timeout=httpx.Timeout(30.0),
            event_hooks={"request": [on_request, add_session_headers]},
        )
        self._global_semaphore = asyncio.Semaphore(5)
        self._host_semaphores: dict[str, asyncio.Semaphore] = {}
        self._host_lock = asyncio.Lock()
        #: HTTP requests sent since the last :meth:`take_requests_sent` (glass-box
        #: coverage: the scan report says how much work each scanner did).
        self._requests_sent: int = 0
        #: Requests that got no response since the last
        #: :meth:`take_requests_failed`: network errors, timeouts and requests
        #: that could not be built. Kept apart from ``requests_sent`` so the
        #: coverage report can tell a clean scan from one whose requests never
        #: reached a server (and never claim "tested and clean" for the latter).
        self._requests_failed: int = 0
        #: Requests that got an HTTP response since the last
        #: :meth:`take_requests_answered`. Needed for the coverage message's
        #: total (answered + failed), because ``requests_sent`` includes
        #: network failures and excludes unbuildable requests.
        self._requests_answered: int = 0
        #: Exception *type* of the last failed request (e.g. ``"ReadTimeout"``).
        #: Never the exception text: it can carry the URL or secrets.
        self._last_failure_type: str | None = None

    @property
    def requests_sent(self) -> int:
        """HTTP requests sent so far (payload replays + clean baselines)."""
        return self._requests_sent

    @property
    def requests_failed(self) -> int:
        """Requests that got no response so far."""
        return self._requests_failed

    @property
    def requests_answered(self) -> int:
        """Requests that got an HTTP response so far."""
        return self._requests_answered

    @property
    def last_failure_type(self) -> str | None:
        """Type name of the last failed request, or ``None``."""
        return self._last_failure_type

    def take_requests_sent(self) -> int:
        """Return the requests-sent counter and reset it to zero.

        Read + reset so the coverage accumulator sees each request exactly
        once per scan: the scanner plugin calls this when it records the
        flow's coverage.
        """
        taken = self._requests_sent
        self._requests_sent = 0
        return taken

    def take_requests_failed(self) -> int:
        """Return the failed-requests counter and reset it to zero."""
        taken = self._requests_failed
        self._requests_failed = 0
        return taken

    def take_requests_answered(self) -> int:
        """Return the answered-requests counter and reset it to zero."""
        taken = self._requests_answered
        self._requests_answered = 0
        return taken

    def take_last_failure_type(self) -> str | None:
        """Return the last failure type name and clear it."""
        taken = self._last_failure_type
        self._last_failure_type = None
        return taken

    def _record_failure(self, exc: BaseException) -> None:
        """Count a request that got no response, keeping only the error type."""
        self._requests_failed += 1
        self._last_failure_type = type(exc).__name__

    def _build_request(
        self,
        point: InjectionPoint,
        payload: str,
        evasion_level: str = "none",
    ) -> httpx.Request:
        """Build an HTTP request with the payload injected.

        Protected hook — subclasses override this for specialised mutation
        (e.g. ``XxeReplayer`` mutates the XML body instead of parameters).

        Base implementation: apply evasion, then inject the payload at
        ``point.location`` using the module-level ``_inject_*`` helpers.
        """
        method = point.method.upper()
        headers = dict(point.original_headers)
        evaded = apply_evasion(payload, EvasionLevel(evasion_level) if isinstance(evasion_level, str) else evasion_level)
        if point.location == "query":
            url = _inject_query(point.url, point.name, evaded)
            body = point.original_body.encode() if point.original_body else None
            return _build_httpx_request(method, url, headers, body)
        elif point.location == "body":
            ct = _header(headers, "content-type")
            if _is_form_content_type(ct):
                body = _inject_form_body(point.original_body or "", point.name, evaded)
            elif _is_json_content_type(ct):
                body = _inject_json_body(
                    point.original_body or "",
                    point.name,
                    evaded,
                    json_path=point.json_path,
                )
            else:
                body = point.original_body.encode() if point.original_body else None
            return _build_httpx_request(method, point.url, headers, body)
        elif point.location == "cookie":
            cookies = _inject_cookie(_header(headers, "cookie"), point.name, evaded)
            _set_header(headers, "Cookie", cookies)
            body = point.original_body.encode() if point.original_body else None
            return _build_httpx_request(method, point.url, headers, body)
        elif point.location == "header":
            _set_header(headers, point.name, evaded)
            body = point.original_body.encode() if point.original_body else None
            return _build_httpx_request(method, point.url, headers, body)
        else:
            raise ValueError(f"Unsupported injection location: {point.location}")

    async def replay(
        self,
        point: InjectionPoint,
        payload: str,
        timeout: float = 5.0,
        evasion_level: str | EvasionLevel = EvasionLevel.NONE,
    ) -> httpx.Response | None:
        """Send the request with the injection payload.

        Uses ``self._build_request()`` so subclasses can override
        request construction without touching the send logic.
        """
        return await self._send(
            point,
            payload,
            timeout=timeout,
            evasion_level=evasion_level,
        )

    def build_payload_request(
        self,
        point: InjectionPoint,
        payload: str,
        evasion_level: str | EvasionLevel = EvasionLevel.NONE,
    ) -> httpx.Request:
        """Build (but do not send) the payload request — same as replay sends.

        Lets callers serialize the exact request that triggered a finding
        (method, injected URL, headers, body) for persistence/validation.
        """
        return self._build_request(point, payload, evasion_level)

    async def send_clean(self, point: InjectionPoint, timeout: float = 10.0) -> httpx.Response | None:
        """Send a request without a payload; ``None`` when it got no response.

        A request that cannot be built counts as failed and not as sent; a
        sent request that raises counts in both, and only the exception type
        is kept (see :meth:`_record_failure`). ``CancelledError`` is not an
        ``Exception`` and therefore propagates without being counted.
        """
        headers = dict(point.original_headers)
        body = point.original_body.encode() if point.original_body else None
        try:
            request = _build_httpx_request(point.method.upper(), point.url, headers, body)
            request.extensions["timeout"] = httpx.Timeout(timeout).as_dict()
        except Exception as e:
            self._record_failure(e)
            logger.debug(f"Clean request failed: {e}")
            return None
        self._requests_sent += 1
        try:
            resp = await self._client.send(request)
        except Exception as e:
            self._record_failure(e)
            logger.debug(f"Clean request failed: {e}")
            return None
        self._requests_answered += 1
        return resp

    async def _send(
        self,
        point: InjectionPoint,
        payload: str,
        timeout: float,
        evasion_level: str = "none",
    ) -> httpx.Response | None:
        """Build and send the request with rate limiting, returning response or None on failure.

        The per-request ``timeout`` is applied through the request ``timeout``
        extension: ``httpx.AsyncClient.send()`` takes no ``timeout`` keyword, so
        without the extension httpx would fall back to the client default (30 s).

        Requests that got no response are counted in ``requests_failed`` (with
        the exception type kept as ``last_failure_type``) separately from
        ``requests_sent``: an unbuildable request is failed and not sent, while
        a sent request that times out or errors is both. A cancellation is
        never counted and propagates.
        """
        async with self._global_semaphore:
            async with self._host_lock:
                if point.host not in self._host_semaphores:
                    self._host_semaphores[point.host] = asyncio.Semaphore(2)
            async with self._host_semaphores[point.host]:
                await asyncio.sleep(0.1)  # inter-request delay
                try:
                    request = self._build_request(point, payload, evasion_level)
                    request.extensions["timeout"] = httpx.Timeout(timeout).as_dict()
                except Exception as exc:
                    self._record_failure(exc)
                    logger.debug("Replayer error for %s: %s", point.key, exc)
                    return None
                self._requests_sent += 1
                try:
                    resp = await self._client.send(request)
                except Exception as exc:
                    self._record_failure(exc)
                    logger.debug("Replayer error for %s: %s", point.key, exc)
                    return None
                self._requests_answered += 1
                # The payload replay got an HTTP response (any status): the
                # route was tested. What is recorded is the ROUTE, not the
                # load: the point's original URL (the payload lives inside
                # it, the route identity does not) and the original body —
                # read only for the GraphQL/RPC operation key, never stored.
                # A send without a response (the branch above) is not a test.
                record_tested(
                    "scan",
                    point.method.upper(),
                    point.url,
                    resp.status_code,
                    body=point.original_body,
                )
                return resp

    async def close(self) -> None:
        await self._client.aclose()


def _inject_query(url: str, param: str, payload: str) -> str:
    parsed = urlparse(url)
    params = parse_qs(parsed.query, keep_blank_values=True)
    params[param] = [payload]
    new_query = urlencode(params, doseq=True)
    return urlunparse(parsed._replace(query=new_query))


def _inject_form_body(body: str, param: str, payload: str) -> bytes:
    params = parse_qs(body, keep_blank_values=True)
    params[param] = [payload]
    new_body = urlencode(params, doseq=True)
    return new_body.encode()


def _json_step_exists(container, step: str | int) -> bool:
    """True when *step* addresses an existing key or index in *container*."""
    if isinstance(container, dict):
        return isinstance(step, str) and step in container
    return (
        isinstance(container, list)
        and isinstance(step, int)
        and not isinstance(step, bool)
        and 0 <= step < len(container)
    )


def _inject_json_body(
    body: str,
    param: str,
    payload: str,
    json_path: tuple[str | int, ...] | None = None,
) -> bytes:
    """Inject *payload* at the exact JSON path, raising when it does not exist.

    ``json_path`` carries the exact keys/indices from extraction; points built
    without it (external plugins) fall back to splitting the legacy ``name`` on
    dots. Sending the unchanged body as if the payload had been tested is a
    false negative, so a missing path raises ``ValueError``.
    """
    data = json.loads(body)
    path = json_path if json_path is not None else tuple(param.split("."))
    if not path:
        raise ValueError("JSON path is empty")
    current = data
    for step in path[:-1]:
        if not _json_step_exists(current, step):
            raise ValueError(f"JSON path {path!r} not found in body")
        current = current[step]
    last = path[-1]
    if not _json_step_exists(current, last):
        raise ValueError(f"JSON path {path!r} not found in body")
    current[last] = _coerce_type(payload, current[last])
    return json.dumps(data).encode()


def _coerce_type(payload: str, original) -> object:
    if isinstance(original, bool):
        return payload.lower() in ("true", "false", "1", "0")
    if isinstance(original, int):
        try:
            return int(payload)
        except ValueError:
            return payload
    if isinstance(original, float):
        try:
            return float(payload)
        except ValueError:
            return payload
    return payload


def _inject_cookie(cookie_header: str, param: str, payload: str) -> str:
    parts = []
    for pair in cookie_header.split(";"):
        pair = pair.strip()
        if "=" in pair:
            name, _, val = pair.partition("=")
            if name.strip() == param:
                parts.append(f"{name.strip()}={payload}")
            else:
                parts.append(pair)
        else:
            parts.append(pair)
    return "; ".join(parts)
def _serialize_request(req: httpx.Request) -> dict:
    """Serialize an httpx.Request into the finding request_data shape.

    Absolute URL with payload injected, headers as sent, body as str or None.
    """
    headers = dict(req.headers)
    body = req.content.decode("utf-8", "replace") if req.content else None
    return {
        "method": req.method.upper(),
        "url": str(req.url),
        "headers": headers,
        "body": body,
    }


#: Maximum number of characters kept in ``response_data["body"]``.
MAX_RESPONSE_BODY_CHARS = 8192


def serialize_response(resp: httpx.Response) -> dict:
    """Serialize an httpx.Response into the finding response_data shape.

    The body is decoded as UTF-8 with replacement characters and truncated to
    :data:`MAX_RESPONSE_BODY_CHARS` characters; ``length`` always reports the
    real byte size of the response before truncation. ``headers`` is
    ``dict(resp.headers)``: httpx lowercases header names and joins repeated
    headers with ``", "``.

    Args:
        resp: The HTTP response that evidenced the finding.

    Returns:
        ``{"status", "headers", "body", "body_truncated", "length"}`` where
        ``body`` is ``None`` when the response body is empty.
    """
    content = resp.content
    text = content.decode("utf-8", "replace") if content else ""
    return {
        "status": int(resp.status_code),
        "headers": dict(resp.headers),
        "body": text[:MAX_RESPONSE_BODY_CHARS] if text else None,
        "body_truncated": len(text) > MAX_RESPONSE_BODY_CHARS,
        "length": len(content),
    }
