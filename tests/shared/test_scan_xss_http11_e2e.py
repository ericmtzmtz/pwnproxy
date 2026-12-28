"""End-to-end XSS scan over HTTP/1.1-cased headers against a local vulnerable page.

The real ``XSSScanner`` must find the reflection in a form body and in a
cookie when the captured flow carries HTTP/1.1 header names
(``Content-Type``, ``Content-Length``, ``Cookie``), not only the lowercase
names of HTTP/2. Before the case-insensitive header handling the body replay
was cut by the stale Content-Length and the cookie extraction found nothing,
so the scan reported coverage with zero findings (false negative).
"""

from __future__ import annotations

import asyncio
from urllib.parse import parse_qs

from pwnproxy.plugins.scanners.xss.scanner import XSSScanner
from pwnproxy.shared.models import Flow
from pwnproxy.shared.scan.params import extract
from pwnproxy.shared.scan.replayer import RequestReplayer

from ._recording_http_server import RecordingHTTPServer


def _vulnerable_page(request):
    parsed = parse_qs(request.body.decode("utf-8", "replace"), keep_blank_values=True)
    q_value = parsed.get("q", [""])[0]
    session = ""
    for pair in (request.header("cookie") or "").split(";"):
        name, sep, value = pair.strip().partition("=")
        if sep and name.strip() == "session":
            session = value.strip()
    html = (
        "<html><head><title>vuln</title></head><body>"
        f"<div id=\"form\">{q_value}</div>"
        f"<div id=\"cookie\">{session}</div>"
        "</body></html>"
    )
    return 200, {"Content-Type": "text/html; charset=utf-8"}, html.encode()


def test_xss_scanner_finds_body_and_cookie_findings_with_http11_headers():
    async def scenario():
        async with RecordingHTTPServer(responder=_vulnerable_page) as server:
            body = b"q=hello"
            flow = Flow(
                id="flow-1",
                method="POST",
                url=f"{server.base_url}/search",
                request_headers={
                    "Host": f"127.0.0.1:{server.port}",
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Content-Length": str(len(body)),
                    "Cookie": "session=hello",
                },
                request_body=body,
            )
            points = extract(flow)
            assert {(p.name, p.location) for p in points} == {
                ("q", "body"),
                ("session", "cookie"),
            }
            replayer = RequestReplayer()
            scanner = XSSScanner(replayer, depth="fast", evasion="none")
            try:
                findings = [f async for f in scanner.scan_flow(flow, points)]
            finally:
                await replayer.close()

            triples = {(f.param_name, f.param_location, f.technique) for f in findings}
            assert triples == {
                ("q", "body", "reflected-xss"),
                ("session", "cookie", "reflected-xss"),
            }

    asyncio.run(scenario())
