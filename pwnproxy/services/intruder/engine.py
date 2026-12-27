import asyncio
import re
import time
from collections.abc import AsyncIterator
from dataclasses import dataclass, field

import httpx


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
            self._client = httpx.AsyncClient(verify=False, timeout=30.0)
        return self._client

    async def execute(
        self,
        request_generator: AsyncIterator[tuple[str, str]],
        total: int,
    ) -> AsyncIterator[IntruderResult]:
        """Execute fuzzing requests, yielding results as they complete."""
        self._request_id = 0
        # Generators built by parse_markers publish whether a §marker§ fuzzes
        # the Content-Length header itself (template-derived). Foreign
        # iterators default to False: their declared lengths are treated as
        # captured staleness and recomputed.
        content_length_fuzzed = bool(getattr(request_generator, "fuzzes_content_length", False))
        client = await self._get_client()

        async def _send_one(payload: str, raw_request: str) -> IntruderResult:
            async with self._semaphore:
                self._request_id += 1
                rid = self._request_id
                start = time.monotonic()
                # Tracked before any I/O so the failure branch reports the
                # request that was actually ATTEMPTED (recomputed
                # Content-Length included), not the pre-render original.
                sent_raw = raw_request
                try:
                    parsed = _parse_raw_from_template(raw_request)
                    send_headers, sent_raw, chunked = _prepare_send(
                        raw_request, parsed, content_length_fuzzed=content_length_fuzzed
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

        for task in asyncio.as_completed(tasks):
            yield await task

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


def _parse_raw_from_template(raw: str) -> dict:
    """Minimal parser to extract method, URL, headers, body from template."""
    lines = raw.splitlines()
    if not lines:
        raise ValueError("Empty request")

    request_line = lines[0].strip()
    parts = request_line.split(" ", 2)
    method = parts[0]
    path = parts[1] if len(parts) > 1 else "/"

    headers: dict[str, str] = {}
    body_lines: list[str] = []
    in_body = False
    for line in lines[1:]:
        if not in_body:
            if line == "" or line == "\r":
                in_body = True
                continue
            if ":" in line:
                k, _, v = line.partition(":")
                headers[k.strip()] = v.strip()
        else:
            body_lines.append(line)

    host = headers.get("Host", "localhost")
    if path.lower().startswith(("http://", "https://")):
        # Absolute-form target (tabs coming from the Repeater keep the scheme there).
        url = path
    else:
        scheme = headers.get("X-Forwarded-Proto", "https")
        url = f"{scheme}://{host}{path}"
    body = "\n".join(body_lines) if body_lines else ""

    return {
        "method": method,
        "url": url,
        "headers": headers,
        "body": body.encode("utf-8") if body else None,
    }
