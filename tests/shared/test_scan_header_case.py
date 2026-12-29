"""Scanner replay must work with HTTP/1.1 header casing and real Content-Length.

HTTP/2 delivers header names lowercase (``content-length``); HTTP/1.1 delivers
them with capitals (``Content-Length``). Header lookup, removal and replacement
are case-insensitive everywhere in the scan layer and the header spelling is
preserved (never two ``Cookie`` or two ``Content-Length``). Content-Length is
always recomputed from the bytes actually sent, and a captured
``Transfer-Encoding: chunked`` never goes out together with Content-Length.

Every assertion here reads what arrives at a real local HTTP server.
"""

from __future__ import annotations

import asyncio
import json
from urllib.parse import parse_qs

import pytest

from pwnproxy.shared.models import Flow
from pwnproxy.shared.scan.params import (
    InjectionPoint,
    _delete_header,
    _set_header,
    extract,
)
from pwnproxy.shared.scan.replayer import RequestReplayer

from ._recording_http_server import RecordingHTTPServer


def _style(name: str, style: str) -> str:
    if style == "http2":
        return name.lower()
    if style == "http11":
        return "-".join(part.capitalize() for part in name.split("-"))
    if style == "mixed":
        # A real mix: Content-Type and Cookie capitalised, content-length and
        # the rest lowercase (what an HTTP/1.1 capture with odd casing looks like).
        if name in {"Content-Type", "Cookie"}:
            return name
        return name.lower()
    raise ValueError(style)


def _headers(values: dict[str, str], style: str) -> dict[str, str]:
    return {_style(name, style): value for name, value in values.items()}


def _case_insensitive(headers: list[tuple[str, str]], name: str) -> list[str]:
    wanted = name.lower()
    return [value for key, value in headers if key.lower() == wanted]


def _point(
    *,
    name: str,
    location: str,
    url: str,
    headers: dict[str, str],
    body: str | None,
) -> InjectionPoint:
    return InjectionPoint(
        name=name,
        value="1",
        location=location,
        flow_id="f1",
        method="POST",
        url=url,
        host=url.split("/")[2],
        path="/" + url.split("/", 3)[3] if url.count("/") >= 3 else "/",
        original_headers=headers,
        original_body=body,
    )


async def _replay(server: RecordingHTTPServer, point: InjectionPoint, payload: str):
    replayer = RequestReplayer()
    try:
        resp = await replayer.replay(point, payload, timeout=5.0)
    finally:
        await replayer.close()
    return resp


class TestHeaderCaseAcrossLocations:
    """Parametrised over HTTP/2, HTTP/1.1 and mixed casing and every location."""

    @pytest.mark.parametrize("style", ["http2", "http11", "mixed"])
    @pytest.mark.parametrize("location", ["query", "form", "json", "cookie", "header"])
    def test_injected_request_reaches_server_with_correct_framing(self, location, style):
        async def scenario():
            async with RecordingHTTPServer() as server:
                payload = "P"
                stale_body = "a=1&b=2"
                base = server.base_url
                if location == "query":
                    headers = _headers(
                        {
                            "Content-Type": "application/x-www-form-urlencoded",
                            "Content-Length": "1",
                            "Cookie": "session=abc",
                        },
                        style,
                    )
                    point = _point(
                        name="q",
                        location="query",
                        url=f"{base}/q?q=1",
                        headers=headers,
                        body=stale_body,
                    )
                    resp = await _replay(server, point, payload)
                    expected = {
                        "target": "/q?q=P",
                        "body": b"a=1&b=2",
                        "content_length": str(len(b"a=1&b=2")),
                    }
                elif location == "form":
                    headers = _headers(
                        {
                            "Content-Type": "application/x-www-form-urlencoded",
                            "Content-Length": "1",
                            "Cookie": "session=abc",
                        },
                        style,
                    )
                    point = _point(
                        name="q",
                        location="body",
                        url=f"{base}/form",
                        headers=headers,
                        body="q=1&lang=en",
                    )
                    resp = await _replay(server, point, payload)
                    expected = {
                        "target": "/form",
                        "body": b"q=P&lang=en",
                        "content_length": str(len(b"q=P&lang=en")),
                    }
                elif location == "json":
                    headers = _headers(
                        {
                            "Content-Type": "application/json",
                            "Content-Length": "1",
                            "Cookie": "session=abc",
                        },
                        style,
                    )
                    point = _point(
                        name="q",
                        location="body",
                        url=f"{base}/json",
                        headers=headers,
                        body='{"q":"1","other":2}',
                    )
                    resp = await _replay(server, point, payload)
                    sent = b'{"q": "P", "other": 2}'
                    expected = {
                        "target": "/json",
                        "body": sent,
                        "content_length": str(len(sent)),
                    }
                elif location == "cookie":
                    headers = _headers(
                        {
                            "Content-Type": "application/x-www-form-urlencoded",
                            "Content-Length": "1",
                            "Cookie": "session=abc; lang=en",
                        },
                        style,
                    )
                    point = _point(
                        name="session",
                        location="cookie",
                        url=f"{base}/cookie",
                        headers=headers,
                        body=stale_body,
                    )
                    resp = await _replay(server, point, payload)
                    expected = {
                        "target": "/cookie",
                        "body": b"a=1&b=2",
                        "content_length": str(len(b"a=1&b=2")),
                    }
                else:  # header
                    styled_ua = _style("User-Agent", style)
                    headers = _headers(
                        {
                            "Content-Type": "application/x-www-form-urlencoded",
                            "Content-Length": "1",
                            "Cookie": "session=abc",
                            "User-Agent": "orig",
                        },
                        style,
                    )
                    point = _point(
                        name=styled_ua,
                        location="header",
                        url=f"{base}/header",
                        headers=headers,
                        body=stale_body,
                    )
                    resp = await _replay(server, point, payload)
                    expected = {
                        "target": "/header",
                        "body": b"a=1&b=2",
                        "content_length": str(len(b"a=1&b=2")),
                    }

                assert resp is not None
                assert len(server.requests) == 1
                got = server.requests[0]
                assert (got.method, got.target, got.body) == ("POST", expected["target"], expected["body"])
                assert _case_insensitive(got.headers, "content-length") == [expected["content_length"]]
                if location == "cookie":
                    assert _case_insensitive(got.headers, "cookie") == ["session=P; lang=en"]
                if location == "header":
                    assert _case_insensitive(got.headers, "user-agent") == [payload]

        asyncio.run(scenario())


class TestHeaderNamesAreNotDuplicated:
    @pytest.mark.parametrize("style", ["http2", "http11", "mixed"])
    def test_cookie_and_content_length_single_header_each(self, style):
        async def scenario():
            async with RecordingHTTPServer() as server:
                headers = _headers(
                    {
                        "Content-Type": "application/x-www-form-urlencoded",
                        "Content-Length": "1",
                        "Cookie": "session=abc; lang=en",
                    },
                    style,
                )
                point = _point(
                    name="session",
                    location="cookie",
                    url=f"{server.base_url}/c",
                    headers=headers,
                    body="a=1&b=2",
                )
                resp = await _replay(server, point, "X")
                assert resp is not None
                got = server.requests[0]
                assert len(_case_insensitive(got.headers, "cookie")) == 1
                assert len(_case_insensitive(got.headers, "content-length")) == 1
                assert len(_case_insensitive(got.headers, "content-type")) == 1

        asyncio.run(scenario())

    @pytest.mark.parametrize("style", ["http2", "http11", "mixed"])
    def test_header_replace_keeps_spelling_and_removes_duplicates(self, style):
        headers = _headers(
            {
                "Content-Type": "application/x-www-form-urlencoded",
                "Content-Length": "1",
                "Cookie": "session=abc",
            },
            style,
        )
        # Simulate a mixed capture that carried two spellings of the same header.
        original_cookie_name = next(key for key in headers if key.lower() == "cookie")
        headers["COOKIE"] = "duplicate=1"
        _set_header(headers, "Cookie", "session=X")
        assert [key for key in headers if key.lower() == "cookie"] == [original_cookie_name]
        assert headers[original_cookie_name] == "session=X"
        assert "COOKIE" not in headers

        _delete_header(headers, "content-length")
        assert [key for key in headers if key.lower() == "content-length"] == []


class TestContentTypeValueCase:
    @pytest.mark.parametrize(
        "content_type",
        [
            "Application/JSON; Charset=UTF-8",
            "application/problem+json",
            "APPLICATION/VND.API+JSON; charset=utf-8",
        ],
    )
    def test_json_extraction_accepts_case_and_plus_json(self, content_type):
        flow = Flow(
            id="f1",
            method="POST",
            url="http://t.local/api",
            request_headers={"Content-Type": content_type},
            request_body=b'{"name":"admin","id":5}',
        )
        points = extract(flow)
        assert {(p.name, p.value) for p in points if p.location == "body"} == {
            ("name", "admin"),
            ("id", "5"),
        }

    @pytest.mark.parametrize(
        "content_type",
        [
            "Application/X-WWW-Form-Urlencoded; Charset=UTF-8",
        ],
    )
    def test_form_extraction_accepts_case(self, content_type):
        flow = Flow(
            id="f1",
            method="POST",
            url="http://t.local/form",
            request_headers={"Content-Type": content_type},
            request_body=b"q=1&lang=en",
        )
        points = extract(flow)
        assert {(p.name, p.value) for p in points if p.location == "body"} == {
            ("q", "1"),
            ("lang", "en"),
        }

    @pytest.mark.parametrize(
        "content_type",
        [
            "Application/JSON; Charset=UTF-8",
            "application/problem+json",
            "APPLICATION/VND.API+JSON; charset=utf-8",
        ],
    )
    def test_json_injection_accepts_case_and_plus_json(self, content_type):
        async def scenario():
            async with RecordingHTTPServer() as server:
                headers = {
                    "Content-Type": content_type,
                    "Content-Length": "1",
                }
                point = _point(
                    name="name",
                    location="body",
                    url=f"{server.base_url}/api",
                    headers=headers,
                    body='{"name":"admin","id":5}',
                )
                resp = await _replay(server, point, "P")
                assert resp is not None
                got = server.requests[0]
                assert json.loads(got.body.decode()) == {"name": "P", "id": 5}
                assert _case_insensitive(got.headers, "content-length") == [str(len(got.body))]

        asyncio.run(scenario())

    def test_form_injection_accepts_uppercase_content_type_value(self):
        async def scenario():
            async with RecordingHTTPServer() as server:
                headers = {
                    "Content-Type": "Application/X-WWW-Form-Urlencoded",
                    "Content-Length": "1",
                }
                point = _point(
                    name="q",
                    location="body",
                    url=f"{server.base_url}/form",
                    headers=headers,
                    body="q=1&lang=en",
                )
                resp = await _replay(server, point, "P")
                assert resp is not None
                got = server.requests[0]
                assert parse_qs(got.body.decode()) == {"q": ["P"], "lang": ["en"]}

        asyncio.run(scenario())

    @pytest.mark.parametrize("header_name", ["Cookie", "cookie"])
    def test_cookie_extraction_is_case_insensitive(self, header_name):
        flow = Flow(
            id="f1",
            method="GET",
            url="http://t.local/",
            request_headers={header_name: "session=abc123; lang=en"},
        )
        points = extract(flow)
        assert {(p.name, p.value) for p in points if p.location == "cookie"} == {
            ("session", "abc123"),
            ("lang", "en"),
        }

    def test_uppercase_binary_content_type_is_skipped(self):
        flow = Flow(
            id="f1",
            method="POST",
            url="http://t.local/upload",
            request_headers={"Content-Type": "Application/Octet-Stream"},
            request_body=b"\x00\x01\x02",
        )
        points = extract(flow)
        assert [p for p in points if p.location == "body"] == []


class TestSendCleanContentLength:
    @pytest.mark.parametrize("style", ["http2", "http11", "mixed"])
    def test_send_clean_recomputes_content_length_from_reencoded_body(self, style):
        # original_body was decoded with "replace": U+FFFD re-encodes to 3
        # bytes, so the re-encoded body is 5 bytes while the captured
        # Content-Length said 3.
        recovered = "\ufffd"
        original = f"a{recovered}b"  # 'a' + 3-byte replacement + 'b' == 5 bytes
        body_len = len(original.encode())

        async def scenario():
            async with RecordingHTTPServer() as server:
                headers = _headers(
                    {
                        "Content-Type": "text/plain; charset=utf-8",
                        "Content-Length": "3",
                    },
                    style,
                )
                point = _point(
                    name="body",
                    location="body",
                    url=f"{server.base_url}/clean",
                    headers=headers,
                    body=original,
                )
                replayer = RequestReplayer()
                try:
                    resp = await replayer.send_clean(point, timeout=5.0)
                finally:
                    await replayer.close()
                assert resp is not None
                assert resp.status_code == 200
                got = server.requests[0]
                assert got.body == original.encode()
                assert _case_insensitive(got.headers, "content-length") == [str(body_len)]

        asyncio.run(scenario())


class TestChunkedTransferEncoding:
    @pytest.mark.parametrize("style", ["http2", "http11", "mixed"])
    def test_chunked_request_never_leaves_with_content_length(self, style):
        async def scenario():
            async with RecordingHTTPServer() as server:
                headers = _headers(
                    {
                        "Content-Type": "application/x-www-form-urlencoded",
                        "Transfer-Encoding": "chunked",
                    },
                    style,
                )
                point = _point(
                    name="q",
                    location="body",
                    url=f"{server.base_url}/form",
                    headers=headers,
                    body="q=1&lang=en",
                )
                resp = await _replay(server, point, "P")
                assert resp is not None
                got = server.requests[0]
                assert _case_insensitive(got.headers, "content-length") == []
                assert len(_case_insensitive(got.headers, "transfer-encoding")) == 1
                assert parse_qs(got.body.decode()) == {"q": ["P"], "lang": ["en"]}

        asyncio.run(scenario())
