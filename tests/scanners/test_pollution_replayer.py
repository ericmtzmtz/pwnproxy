"""The JSON transform of a replay and the point it is applied to.

The core declares ``_build_request`` as the only hook a subclass may override; these
tests pin that the subclass overrides **that and nothing else**, that the transform is a
duplicated parameter or header and that the rest of the captured request goes out
untouched - including the ``Content-Length`` the server actually reads (the stale
captured length goes in any capitalisation, so the body arrives whole).
"""

from __future__ import annotations

import asyncio

import pytest

from pwnproxy.shared.models import Flow
from pwnproxy.shared.scan.pollution.transforms import (
    PollutionPayloadError,
    duplicate_header_payload,
    duplicate_param_payload,
    parse_payload,
    unchanged_payload,
)
from pwnproxy.shared.scan.replayer import RequestReplayer
from pwnproxy.shared.scan.replayers.pollution import PollutionReplayer, point_for_flow

FORM = {"content-type": "application/x-www-form-urlencoded"}


def _flow(url: str = "https://lab.test/search?q=7&page=2", **overrides) -> Flow:
    values: dict = {"id": "flow-1", "method": "GET", "url": url, "request_headers": {"accept": "text/html"}}
    values.update(overrides)
    return Flow(**values)


@pytest.mark.asyncio
async def test_a_query_parameter_is_sent_twice_in_place():
    point = point_for_flow(_flow(), "q", "7", "query")
    replayer = PollutionReplayer()

    request = replayer._build_request(point, duplicate_param_payload("q", "7", "7pp3f9a1c2d"))
    await replayer.close()

    assert (str(request.url), request.method, request.content) == (
        "https://lab.test/search?q=7&q=7pp3f9a1c2d&page=2",
        "GET",
        b"",
    )


@pytest.mark.asyncio
async def test_a_form_parameter_is_sent_twice_in_the_body():
    flow = _flow(
        "https://lab.test/login",
        method="POST",
        request_headers={**FORM, "content-length": "999"},
        request_body=b"user=ana&next=%2Fhome",
    )
    point = point_for_flow(flow, "user", "ana", "body")
    replayer = PollutionReplayer()

    request = replayer._build_request(point, duplicate_param_payload("user", "ana", "anapp1"))
    await replayer.close()

    expected = b"user=ana&user=anapp1&next=%2Fhome"
    assert (request.content, request.headers["content-length"]) == (expected, str(len(expected)))


@pytest.mark.asyncio
async def test_every_other_byte_of_the_captured_request_is_kept():
    flow = _flow(
        "https://lab.test/search?q=7&flag&page=2",
        method="GET",
        request_headers={"accept": "text/html", "x-trace": "abc"},
    )
    point = point_for_flow(flow, "q", "7", "query")
    replayer = PollutionReplayer()

    request = replayer._build_request(point, duplicate_param_payload("q", "7", "7pp1"))
    await replayer.close()

    assert (str(request.url), request.headers["x-trace"], request.headers["accept"]) == (
        "https://lab.test/search?q=7&q=7pp1&flag&page=2",
        "abc",
        "text/html",
    )


@pytest.mark.asyncio
async def test_a_parameter_that_appeared_twice_in_the_capture_is_sent_exactly_twice():
    point = point_for_flow(_flow("https://lab.test/search?id=1&id=2&page=3"), "id", "1", "query")
    replayer = PollutionReplayer()

    request = replayer._build_request(point, duplicate_param_payload("id", "1", "1pp1"))
    await replayer.close()

    assert str(request.url) == "https://lab.test/search?id=1&id=1pp1&page=3"


@pytest.mark.asyncio
async def test_the_values_are_percent_encoded_as_a_form():
    point = point_for_flow(_flow("https://lab.test/search?q=a%20b"), "q", "a b", "query")
    replayer = PollutionReplayer()

    request = replayer._build_request(point, duplicate_param_payload("q", "a b", "a b&c"))
    await replayer.close()

    assert str(request.url) == "https://lab.test/search?q=a+b&q=a+b%26c"


def test_a_transform_this_build_does_not_implement_is_refused():
    for payload in (
        '{"kind": "duplicate-cookie", "name": "session", "first": "a", "second": "b"}',
        '{"kind": "duplicate-param"}',
        '{"kind": "duplicate-header"}',
        '{"kind": "duplicate-param", "name": "q", "first": 1, "second": 2}',
        '{"kind": "duplicate-header", "name": "Host", "first": null, "second": "b"}',
        "not json",
        '["duplicate-param"]',
    ):
        with pytest.raises(PollutionPayloadError):
            parse_payload(payload)


@pytest.mark.asyncio
async def test_a_location_without_parameters_is_refused():
    point = point_for_flow(_flow(request_headers={"cookie": "session=abc"}), "session", "abc", "cookie")
    replayer = PollutionReplayer()

    with pytest.raises(PollutionPayloadError):
        replayer._build_request(point, duplicate_param_payload("session", "abc", "abcpp1"))
    await replayer.close()


def test_the_point_copies_the_captured_request():
    flow = _flow(method="POST", request_body=b"q=7", request_headers={"accept": "text/html"})

    point = point_for_flow(flow, "q", "7", "query")

    assert (
        point.method,
        point.url,
        point.host,
        point.path,
        point.original_body,
        point.location,
        point.flow_id,
    ) == ("POST", "https://lab.test/search?q=7&page=2", "lab.test", "/search", "q=7", "query", "flow-1")
    point.original_headers["accept"] = "application/json"
    assert flow.request_headers == {"accept": "text/html"}


def test_the_replayer_overrides_the_documented_hook_and_nothing_else():
    assert (
        PollutionReplayer.replay is RequestReplayer.replay,
        PollutionReplayer.send_clean is RequestReplayer.send_clean,
        PollutionReplayer._build_request is not RequestReplayer._build_request,
    ) == (True, True, True)


@pytest.mark.asyncio
async def test_a_header_is_sent_twice_in_place_and_the_rest_is_kept():
    flow = _flow(
        "https://lab.test/search?q=7",
        request_headers={"host": "lab.test", "x-forwarded-host": "a.test", "accept": "text/html"},
    )
    point = point_for_flow(flow, "X-Forwarded-Host", "a.test", "header")
    replayer = PollutionReplayer()

    request = replayer._build_request(
        point, duplicate_header_payload("X-Forwarded-Host", "a.test", "a.testhp1")
    )
    await replayer.close()

    assert (
        str(request.url),
        request.method,
        request.headers.get_list("x-forwarded-host"),
        request.headers["accept"],
        request.headers["host"],
        request.content,
    ) == (
        "https://lab.test/search?q=7",
        "GET",
        ["a.test", "a.testhp1"],
        "text/html",
        "lab.test",
        b"",
    )


@pytest.mark.asyncio
async def test_a_candidate_header_absent_from_the_capture_is_appended_twice():
    point = point_for_flow(
        _flow(method="POST", request_body=b"q=7"), "X-Forwarded-For", "", "header"
    )
    replayer = PollutionReplayer()

    request = replayer._build_request(
        point, duplicate_header_payload("X-Forwarded-For", "a.test", "a.testhp1")
    )
    await replayer.close()

    assert (
        request.headers.get_list("x-forwarded-for"),
        request.headers["content-length"],
        request.content,
    ) == (["a.test", "a.testhp1"], "3", b"q=7")


@pytest.mark.asyncio
async def test_a_duplicated_header_keeps_the_captured_body_and_its_length():
    flow = _flow(
        "https://lab.test/api",
        method="POST",
        request_headers={"host": "lab.test", "content-length": "7", "content-type": "text/plain"},
        request_body=b"payload",
    )
    point = point_for_flow(flow, "Host", "lab.test", "header")
    replayer = PollutionReplayer()

    request = replayer._build_request(point, duplicate_header_payload("Host", "a.test", "a.testhp1"))
    await replayer.close()

    assert (request.content, request.headers["content-length"], request.headers["content-type"]) == (
        b"payload",
        "7",
        "text/plain",
    )


@pytest.mark.asyncio
async def test_an_unchanged_replay_sends_the_captured_request_as_it_was():
    flow = _flow(
        "https://lab.test/report?page=2",
        method="POST",
        request_headers={"host": "lab.test", "accept": "text/html", "cookie": "session=abc"},
        request_body=b"page=2",
    )
    point = point_for_flow(flow, "", "", "header")
    replayer = PollutionReplayer()

    request = replayer._build_request(point, unchanged_payload())
    await replayer.close()

    assert (
        str(request.url),
        request.method,
        list(request.headers.multi_items()),
        request.content,
    ) == (
        "https://lab.test/report?page=2",
        "POST",
        [
            ("host", "lab.test"),
            ("accept", "text/html"),
            ("cookie", "session=abc"),
            ("content-length", "6"),
        ],
        b"page=2",
    )


@pytest.mark.asyncio
async def test_the_replayed_body_arrives_whole_when_the_capture_spelled_content_length_in_caps():
    # The capture carries the stale Content-Length of the ORIGINAL body, written
    # with capitals. Duplicating a form field makes the body longer, so the header
    # goes and the client recomputes it: a server that reads exactly Content-Length
    # bytes must receive the FULL duplicated body. With the lowercase-only removal
    # this server would read 7 bytes and the assertion below fails.
    captured_body = b"user=ana"
    duplicated = b"user=ana&user=anapp1"
    received: list[bytes] = []

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        head = await reader.readuntil(b"\r\n\r\n")
        headers: dict[str, str] = {}
        for line in head.decode("latin-1").split("\r\n")[1:]:
            name, sep, value = line.partition(":")
            if sep:
                headers[name.strip().lower()] = value.strip()
        length = headers.get("content-length")
        received.append(await reader.readexactly(int(length)) if length is not None else b"")
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        flow = _flow(
            f"http://127.0.0.1:{port}/login",
            method="POST",
            request_headers={
                "Content-Length": str(len(captured_body)),
                "content-type": "application/x-www-form-urlencoded",
            },
            request_body=captured_body,
        )
        point = point_for_flow(flow, "user", "ana", "body")
        replayer = PollutionReplayer()
        response = await replayer.replay(point, duplicate_param_payload("user", "ana", "anapp1"))
        await replayer.close()
    finally:
        server.close()
        await server.wait_closed()

    assert response is not None
    assert received == [duplicated]
