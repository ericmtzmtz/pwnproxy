"""The CORS replayer: one header fixed or removed, everything else captured.

The core declares ``_build_request`` as the only hook a subclass may override; these
tests pin that the subclass overrides **that and nothing else**, that the ``Origin``
replacement never sends the header twice (whatever its captured casing), that the
method, the URL and the body are the ones captured, that an unknown plan produces no
request at all, and that the private-data control drops the whole credential set in
the one request that fixes the canary origin.
"""

from __future__ import annotations

import pytest

from pwnproxy.plugins.scanners.cors.plan import (
    CorsPlanError,
    DropHeader,
    SetHeader,
    drop_header_payload,
    parse_payload,
    plan_payload,
    set_header_payload,
    unchanged_payload,
)
from pwnproxy.plugins.scanners.cors.replayer import (
    CREDENTIAL_STRIP_HEADERS,
    CorsReplayer,
    point_for_flow,
)
from pwnproxy.shared.models import Flow
from pwnproxy.shared.scan.replayer import RequestReplayer

CANARY = "https://canario-3f2a9b1c.test"


def _flow(url: str = "https://app.lab.test/api/me", **overrides) -> Flow:
    values: dict = {
        "id": "flow-1",
        "method": "GET",
        "url": url,
        "request_headers": {"host": "app.lab.test", "accept": "text/html"},
    }
    values.update(overrides)
    return Flow(**values)


def test_the_replayer_overrides_the_documented_hook_and_nothing_else():
    assert (
        CorsReplayer.replay is RequestReplayer.replay,
        CorsReplayer.send_clean is RequestReplayer.send_clean,
        CorsReplayer._build_request is not RequestReplayer._build_request,
    ) == (True, True, True)


def test_the_point_copies_the_captured_request():
    flow = _flow(method="POST", request_body=b"page=2", request_headers={"accept": "text/html"})

    point = point_for_flow(flow, CANARY)

    assert (
        point.name,
        point.value,
        point.location,
        point.method,
        point.url,
        point.host,
        point.path,
        point.original_body,
        point.flow_id,
    ) == (
        "Origin",
        CANARY,
        "header",
        "POST",
        "https://app.lab.test/api/me",
        "app.lab.test",
        "/api/me",
        "page=2",
        "flow-1",
    )
    point.original_headers["accept"] = "application/json"
    assert flow.request_headers == {"accept": "text/html"}


@pytest.mark.asyncio
async def test_an_existing_origin_is_replaced_and_never_sent_twice():
    flow = _flow(request_headers={
        "host": "app.lab.test",
        "origin": "https://app.lab.test",
        "accept": "text/html",
    })
    replayer = CorsReplayer()

    request = replayer._build_request(point_for_flow(flow, CANARY), set_header_payload("Origin", CANARY))
    await replayer.close()

    assert request.headers.get_list("origin") == [CANARY]


@pytest.mark.asyncio
async def test_the_replacement_is_case_insensitive():
    flow = _flow(request_headers={
        "host": "app.lab.test",
        "ORIGIN": "https://old.lab.test",
        "accept": "text/html",
    })
    replayer = CorsReplayer()

    request = replayer._build_request(point_for_flow(flow), set_header_payload("Origin", CANARY))
    await replayer.close()

    assert request.headers.get_list("origin") == [CANARY]


@pytest.mark.asyncio
async def test_a_capture_without_origin_gets_one():
    replayer = CorsReplayer()

    request = replayer._build_request(point_for_flow(_flow()), set_header_payload("Origin", CANARY))
    await replayer.close()

    assert (request.headers.get_list("origin"), request.headers["accept"]) == ([CANARY], "text/html")


@pytest.mark.asyncio
async def test_the_method_the_url_and_the_body_are_the_ones_captured():
    flow = _flow(
        "https://app.lab.test/login?next=%2Fhome",
        method="POST",
        request_headers={
            "host": "app.lab.test",
            "content-type": "application/x-www-form-urlencoded",
            "content-length": "6",
        },
        request_body=b"page=2",
    )
    replayer = CorsReplayer()

    request = replayer._build_request(point_for_flow(flow), set_header_payload("Origin", CANARY))
    await replayer.close()

    assert (
        request.method,
        str(request.url),
        request.content,
        request.headers["content-length"],
        request.headers["content-type"],
    ) == (
        "POST",
        "https://app.lab.test/login?next=%2Fhome",
        b"page=2",
        "6",
        "application/x-www-form-urlencoded",
    )


@pytest.mark.asyncio
async def test_an_unchanged_plan_sends_the_captured_request_as_it_was():
    flow = _flow(
        "https://app.lab.test/report?page=2",
        method="POST",
        request_headers={
            "host": "app.lab.test",
            "accept": "text/html",
            "cookie": "session=abc",
            "content-length": "6",
        },
        request_body=b"page=2",
    )
    replayer = CorsReplayer()

    request = replayer._build_request(point_for_flow(flow), unchanged_payload())
    await replayer.close()

    assert (
        str(request.url),
        request.method,
        list(request.headers.multi_items()),
        request.content,
    ) == (
        "https://app.lab.test/report?page=2",
        "POST",
        [
            ("host", "app.lab.test"),
            ("accept", "text/html"),
            ("cookie", "session=abc"),
            ("content-length", "6"),
        ],
        b"page=2",
    )


def test_the_private_control_set_is_the_six_names_of_the_design():
    # The identity credentials (with their own guard in the model) plus the four
    # non-standard names; the list is exact, an extra or a missing name changes it.
    assert CREDENTIAL_STRIP_HEADERS == (
        "Cookie",
        "Authorization",
        "Proxy-Authorization",
        "X-API-Key",
        "X-Auth-Token",
        "X-Access-Token",
    )


@pytest.mark.asyncio
async def test_the_private_control_drops_the_whole_credential_set_in_one_request():
    # The array payload: the control fixes the canary origin and removes all six
    # credential headers whatever their captured casing, keeping everything else.
    flow = _flow(
        method="POST",
        request_body=b"page=2",
        request_headers={
            "host": "app.lab.test",
            "content-length": "6",
            "cookie": "session=SECRET-COOKIE",
            "authorization": "Bearer SECRET-TOKEN",
            "Proxy-Authorization": "Basic ZGVtbw==",
            "x-api-key": "SECRET-KEY",
            "X-Auth-Token": "SECRET-AUTH",
            "x-access-token": "SECRET-ACCESS",
            "origin": "https://app.lab.test",
            "accept": "text/html",
        },
    )
    replayer = CorsReplayer()
    plans = [SetHeader(name="Origin", value=CANARY)]
    plans += [DropHeader(name=name) for name in CREDENTIAL_STRIP_HEADERS]

    request = replayer._build_request(point_for_flow(flow), plan_payload(plans))
    await replayer.close()

    assert (
        request.headers.get_list("origin"),
        [request.headers.get(name.lower()) for name in CREDENTIAL_STRIP_HEADERS],
        request.headers["accept"],
        request.headers["host"],
        request.content,
    ) == (
        [CANARY],
        [None] * len(CREDENTIAL_STRIP_HEADERS),
        "text/html",
        "app.lab.test",
        b"page=2",
    )


@pytest.mark.asyncio
async def test_a_single_drop_header_removes_only_its_name():
    flow = _flow(request_headers={
        "host": "app.lab.test",
        "cookie": "session=abc",
        "authorization": "Bearer tok",
        "accept": "text/html",
    })
    replayer = CorsReplayer()

    request = replayer._build_request(point_for_flow(flow), drop_header_payload("Cookie"))
    await replayer.close()

    assert (
        request.headers.get("cookie"),
        request.headers.get("authorization"),
        request.headers["accept"],
    ) == (None, "Bearer tok", "text/html")


@pytest.mark.asyncio
async def test_an_unknown_plan_produces_no_request():
    point = point_for_flow(_flow())
    replayer = CorsReplayer()

    with pytest.raises(CorsPlanError):
        replayer._build_request(point, '{"kind": "drop-cookie", "name": "cookie"}')
    await replayer.close()


@pytest.mark.asyncio
async def test_an_unknown_plan_never_reaches_the_wire():
    # The core's send loop turns the refusal into "nothing was sent" (``None``): the
    # malformed plan cannot become a request even through ``replay``.
    replayer = CorsReplayer()

    assert await replayer.replay(point_for_flow(_flow()), '{"kind": "set-header", "name": "Origin"}') is None
    await replayer.close()


def test_the_array_payload_is_applied_in_order():
    # A later plan wins over an earlier one on the same header: order is the contract.
    plans = parse_payload(
        plan_payload([SetHeader(name="Origin", value="https://first.test"),
                      SetHeader(name="Origin", value=CANARY)])
    )
    assert plans == [SetHeader(name="Origin", value="https://first.test"),
                     SetHeader(name="Origin", value=CANARY)]
