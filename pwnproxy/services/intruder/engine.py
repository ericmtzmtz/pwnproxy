import asyncio
import re
import time
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass, field

import httpx

from pwnproxy.services.intruder.parser import describe_marked_request
from pwnproxy.shared.multipart import multipart_boundary, normalize_multipart_request
from pwnproxy.shared.session_headers import add_session_headers
from pwnproxy.shared.tested_routes import record_tested


@dataclass
class IntruderResult:
    request_id: int
    payload: str
    status_code: int
    response_length: int
    timing_ms: float
    response_headers: dict[str, str] = field(default_factory=dict)
    response_body: str = ""
    error: str | None = None
    # The exact HTTP request sent for this payload (markers already replaced,
    # Content-Length recomputed when it was dropped as stale), so callers can
    # replay it verbatim (e.g. "Send to Repeater").
    raw_request: str = ""


class IntruderEngine:
    """Executes fuzzing requests with concurrency control."""

    def __init__(self, concurrency: int = 10):
        self._concurrency = concurrency
        self._semaphore = asyncio.Semaphore(concurrency)
        self._client: httpx.AsyncClient | None = None
        self._request_id = 0

    async def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(
                verify=False,
                timeout=30.0,
                event_hooks={"request": [add_session_headers]},
            )
        return self._client

    async def execute(
        self,
        request_generator: AsyncIterator[tuple[str, str]],
        total: int,
        marked_request: str | None = None,
        target_allowed: Callable[[str, str | None], bool] | None = None,
    ) -> AsyncIterator[IntruderResult]:
        """Execute fuzzing requests, yielding results as they complete.

        Args:
            request_generator: yields ``(payload, raw_request)`` per payload.
            total: how many payloads the attack declares.
            marked_request: the ORIGINAL request with its ``§marker§`` marks,
                when the caller has it. ONE route-test annotation is recorded
                for the whole attack from it (never per payload, and never
                from the rendered ``{0}`` template, whose slots would name
                the wrong route), when the attack ends — also when it is
                cancelled midway — and only if at least one payload got a
                response; the recorded status is the last one that arrived.
                Without it nothing is recorded.
            target_allowed: optional per-payload gate. When given, it is
                called immediately before that send with the exact URL
                string about to be handed to the HTTP client and the literal
                ``Host`` header of that rendered request (``None`` when the
                request carries none). A ``False`` verdict (or an exception)
                skips the network for that payload: the result carries
                ``status_code=0`` and the blocked-target error, counts as no
                answer for route-test recording, and does not stop the
                remaining payloads. ``None`` disables the check (library use
                without a session scope).
        """
        self._request_id = 0
        # Generators built by parse_markers publish whether a §marker§ fuzzes
        # the Content-Length header itself (template-derived). Foreign
        # iterators default to False: their declared lengths are treated as
        # captured staleness and recomputed.
        content_length_fuzzed = bool(getattr(request_generator, "fuzzes_content_length", False))
        client = await self._get_client()

        # Route identity of the attack, derived ONCE from the marked request.
        # ``None`` when the caller did not provide it or the request carries
        # no readable host: an attack without one is not recorded.
        target = describe_marked_request(marked_request) if marked_request else None
        answered = 0
        last_status: int | None = None

        async def _send_one(payload: str, raw_request: str) -> IntruderResult:
            async with self._semaphore:
                self._request_id += 1
                rid = self._request_id
                start = time.monotonic()
                # Tracked before any I/O so the failure branch reports the
                # request that was actually ATTEMPTED (recomputed
                # Content-Length included), not the pre-render original.
                # Multipart framing is normalized to CRLF here — the one pass
                # per rendered request — before it is parsed, sent or reported;
                # ``_parse_raw_from_template`` does not normalize again.
                sent_raw = normalize_multipart_request(raw_request)
                try:
                    parsed = _parse_raw_from_template(sent_raw)
                    send_headers, sent_raw, chunked = _prepare_send(
                        sent_raw, parsed, content_length_fuzzed=content_length_fuzzed
                    )
                    if target_allowed is not None:
                        # The gate sees the very URL string the client is
                        # about to receive and the Host header of the rendered
                        # request: a payload that rewrote the host (injected
                        # header, absolute-form target, ...) is judged on
                        # where the request would really go and on the host
                        # it claims.
                        try:
                            allowed = bool(
                                target_allowed(parsed["url"], _host_header(parsed))
                            )
                        except Exception:
                            allowed = False
                        if not allowed:
                            elapsed = (time.monotonic() - start) * 1000
                            return IntruderResult(
                                request_id=rid,
                                payload=payload,
                                status_code=0,
                                response_length=0,
                                timing_ms=round(elapsed, 1),
                                error="Blocked: target outside the session scope",
                                raw_request=sent_raw,
                            )
                    content = parsed["body"]
                    if chunked and content:
                        # httpx stamps Content-Length onto byte content; an
                        # unknown-length stream keeps it off so the body
                        # travels as the chunked framing the request declares
                        # (chunked never carries Content-Length).
                        content = _single_chunk(content)
                    response = await client.request(
                        method=parsed["method"],
                        url=parsed["url"],
                        headers=send_headers,
                        content=content,
                    )
                    elapsed = (time.monotonic() - start) * 1000
                    body = response.text[:5000]
                    return IntruderResult(
                        request_id=rid,
                        payload=payload,
                        status_code=response.status_code,
                        response_length=len(response.content),
                        timing_ms=round(elapsed, 1),
                        response_headers=dict(response.headers),
                        response_body=body,
                        raw_request=sent_raw,
                    )
                except Exception as exc:
                    elapsed = (time.monotonic() - start) * 1000
                    return IntruderResult(
                        request_id=rid,
                        payload=payload,
                        status_code=0,
                        response_length=0,
                        timing_ms=round(elapsed, 1),
                        error=str(exc),
                        raw_request=sent_raw,
                    )

        tasks = []
        async for payload, raw_request in request_generator:
            tasks.append(asyncio.create_task(_send_one(payload, raw_request)))

        try:
            for task in asyncio.as_completed(tasks):
                result = await task
                if result.error is None:
                    # An answered send: the attack tested the route, and the
                    # status of the LAST arrival is the one that counts.
                    answered += 1
                    last_status = result.status_code
                yield result
        finally:
            # Recorded even when the attack is cancelled midway: what
            # arrived by then is what was tested. ``record_tested`` never
            # raises, so this is safe inside a closing generator.
            if target is not None and answered > 0 and last_status is not None:
                record_tested(
                    "intruder",
                    target.method,
                    target.url,
                    last_status,
                    body=target.body,
                )

    async def close(self) -> None:
        if self._client:
            await self._client.aclose()
            self._client = None


_CL_LINE_RE = re.compile(r"(?i)^([ \t]*content-length[ \t]*:[ \t]*)[^\r\n]*")


async def _single_chunk(data: bytes):
    """Yield *data* once — an unknown-length stream for ``AsyncClient``."""
    yield data


def _prepare_send(
    raw_request: str, parsed: dict, *, content_length_fuzzed: bool
) -> tuple[dict[str, str], str, bool]:
    """Decide which ``Content-Length`` travels and what raw_request reports.

    Returns ``(send_headers, sent_raw_request, chunked)``.

    The captured request carries the ``Content-Length`` of its *original*
    body; once a payload changes the body size, httpx refuses to send it
    (``Too much/little data for declared Content-Length``). Following
    ``RepeaterEngine.send``, the stale header(s) are dropped so httpx
    recomputes the length from the final bytes — except in two cases:

    - ``Transfer-Encoding: chunked`` (returned as ``chunked=True``): no
      ``Content-Length`` is added (the caller streams the body so h11 frames
      it as chunks); coexisting captured headers are dropped.
    - ``content_length_fuzzed`` (derived from the TEMPLATE by the generators'
      ``fuzzes_content_length`` attribute: a marker slot sits in the header):
      the header travels exactly as written. httpx/h11 still enforce
      coherence, so a mismatched length surfaces as this request's error
      instead of being silently rewritten. Payload equality is NOT the test:
      a numeric wordlist over a body id always contains a payload equal to
      the captured length, and cluster-bomb payloads are joined labels.

    When the header(s) were present and dropped, ``raw_request`` reports the
    length really sent (the operator replays it in the Repeater). A request
    without ``Content-Length`` is left untouched.
    """
    headers = dict(parsed["headers"])
    cl_keys = [k for k in headers if k.lower() == "content-length"]
    chunked = any(
        k.lower() == "transfer-encoding" and "chunked" in v.lower() for k, v in headers.items()
    )
    if chunked:
        for key in cl_keys:
            del headers[key]
        return headers, raw_request, True
    if content_length_fuzzed or not cl_keys:
        return headers, raw_request, False
    # Every spelling goes: keeping one would let a stale value travel.
    for key in cl_keys:
        del headers[key]
    body = parsed["body"] or b""
    return headers, _rewrite_content_length(raw_request, len(body)), False


def _rewrite_content_length(raw: str, length: int) -> str:
    """Replace every Content-Length VALUE in the HEADER BLOCK of *raw*.

    Stops at the first empty line: bodies (multipart/batch) carry their own
    part-level ``Content-Length:`` lines which must survive verbatim — the
    reported request has to stay replayable byte-for-byte.
    """
    out: list[str] = []
    in_headers = True
    for line in raw.splitlines(keepends=True):
        if in_headers:
            if not line.strip("\r\n"):
                in_headers = False  # empty line ends the headers; body untouched
            else:
                line = _CL_LINE_RE.sub(lambda m: f"{m.group(1)}{length}", line, count=1)
        out.append(line)
    return "".join(out)


_BLANK_LINE_RE = re.compile(r"(?:\r?\n){2}")


def _host_header(parsed: dict) -> str | None:
    """The literal ``Host`` value of a parsed request, or ``None``.

    Case-insensitive lookup (HTTP header names are): the engine's parser
    keeps the key as written, and a payload may well have injected
    ``host:`` in lower case. The value is returned verbatim for the scope
    gate to judge.
    """
    headers = parsed.get("headers") or {}
    for key, value in headers.items():
        if key.lower() == "host":
            return str(value)
    return None


def _parse_raw_from_template(raw: str) -> dict:
    """Minimal parser to extract method, URL, headers, body from template.

    ``raw`` must already carry CRLF multipart framing: the engine normalizes
    each rendered request once with ``normalize_multipart_request`` before it
    gets here, and this function never normalizes again. A ``multipart/*``
    body with a parseable boundary then keeps its raw line endings verbatim;
    any other body keeps the historical LF-joined form. Only the header block
    is split into lines, so a large body is never walked line by line.
    """
    match = _BLANK_LINE_RE.search(raw)
    if match is None:
        head, raw_body = raw, ""
    else:
        head, raw_body = raw[: match.start()], raw[match.end() :]
    lines = head.splitlines()
    if not lines:
        raise ValueError("Empty request")

    request_line = lines[0].strip()
    parts = request_line.split(" ", 2)
    method = parts[0]
    path = parts[1] if len(parts) > 1 else "/"

    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, _, v = line.partition(":")
            headers[k.strip()] = v.strip()

    host = headers.get("Host", "localhost")
    if path.lower().startswith(("http://", "https://")):
        # Absolute-form target (tabs coming from the Repeater keep the scheme there).
        url = path
    else:
        scheme = headers.get("X-Forwarded-Proto", "https")
        url = f"{scheme}://{host}{path}"
    boundary = multipart_boundary(headers)
    if raw_body and boundary is not None and boundary in raw_body:
        body = raw_body
    else:
        body = "\n".join(raw_body.splitlines()) if raw_body else ""

    return {
        "method": method,
        "url": url,
        "headers": headers,
        "body": body.encode("utf-8") if body else None,
    }
