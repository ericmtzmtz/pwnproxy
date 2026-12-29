"""The credential swap happens in one place and changes one thing.

The core declares ``RequestReplayer._build_request`` as the only hook a subclass may
override. These tests pin that: the subclass overrides **that** and nothing else, the
request keeps the captured method, URL, body and every non-credential header, and the
only headers that change are ``Cookie``/``Authorization``.
"""

from __future__ import annotations

from dataclasses import replace

import httpx
import pytest

from pwnproxy.plugins.scanners.authorization_matrix.errors import HostNotPermittedError
from pwnproxy.plugins.scanners.authorization_matrix.identities.models import TestIdentity, anonymous_identity
from pwnproxy.plugins.scanners.authorization_matrix.replay.identity_replayer import (
    IdentityReplayer,
    point_for_flow,
    with_credentials,
    without_credentials,
)
from pwnproxy.shared.models import Flow
from pwnproxy.shared.scan.params import InjectionPoint
from pwnproxy.shared.scan.replayer import RequestReplayer

BIA = TestIdentity(
    label="bia",
    credential_headers={"Cookie": "session=bia-token", "Authorization": "Bearer bia"},
    hosts=("lab.test",),
)

#: Same identity, declared for another site: its credentials may not go to lab.test.
FOREIGN = TestIdentity(
    label="bia",
    credential_headers={"Cookie": "session=bia-token"},
    hosts=("other.test",),
)


def plain_point() -> InjectionPoint:
    """A point that was not built by :func:`point_for_flow` (no identity bound)."""
    return InjectionPoint(
        name="8812",
        value="8812",
        location="path",
        flow_id="flow-1",
        method="GET",
        url="https://lab.test/api/orders/8812",
        host="lab.test",
        path="/api/orders/8812",
        original_headers={"accept": "application/json"},
        original_body=None,
    )


def _flow() -> Flow:
    body = b'{"page": 1}'
    return Flow(
        id="flow-1",
        method="GET",
        url="https://lab.test/api/orders/8812?expand=items",
        request_headers={
            "cookie": "session=ana-token; theme=dark",
            "authorization": "Bearer ana",
            "content-length": str(len(body)),
            "accept": "application/json",
        },
        request_body=body,
        status_code=200,
        response_headers={"content-type": "application/json"},
        response_body=b'{"owner":"ana"}',
    )


@pytest.mark.asyncio
async def test_only_the_build_request_hook_is_overridden():
    replayer = IdentityReplayer()
    try:
        overridden = sorted(
            name for name, value in IdentityReplayer.__dict__.items() if callable(value) and not name.startswith("__")
        )
        inherited = (RequestReplayer.replay is IdentityReplayer.replay, RequestReplayer._send is IdentityReplayer._send)
    finally:
        await replayer.close()

    assert (overridden, inherited) == (["_build_request"], (True, True))


@pytest.mark.asyncio
async def test_the_replay_swaps_only_the_credential_headers():
    replayer = IdentityReplayer()
    point = point_for_flow(_flow(), BIA)
    try:
        request = replayer._build_request(point, "", "none")
    finally:
        await replayer.close()
    sent_headers = {name: value for name, value in request.headers.items() if name != "host"}

    assert (isinstance(request, httpx.Request), request.method, str(request.url), request.content, sent_headers) == (
        True,
        "GET",
        "https://lab.test/api/orders/8812?expand=items",
        b'{"page": 1}',
        {
            "accept": "application/json",
            "cookie": "session=bia-token",
            "authorization": "Bearer bia",
            # The captured length header is dropped and httpx recomputes it from the
            # body that is actually sent (a truncated capture cannot break the replay).
            "content-length": "11",
        },
    )


def test_the_anonymous_identity_sends_no_credential_at_all():
    assert with_credentials(dict(_flow().request_headers), anonymous_identity()) == {
        "accept": "application/json"
    }


def test_the_point_carries_the_origin_object_and_the_captured_url():
    point = point_for_flow(_flow(), BIA)

    assert (
        point.method,
        point.url,
        point.name,
        point.value,
        point.location,
        point.host,
        point.path,
        point.original_body,
    ) == (
        "GET",
        "https://lab.test/api/orders/8812?expand=items",
        "8812",
        "8812",
        "path",
        "lab.test",
        "/api/orders/8812",
        '{"page": 1}',
    )


def test_the_length_header_is_not_copied_and_credentials_are_case_insensitive():
    captured = {"Cookie": "a=1", "AUTHORIZATION": "Bearer x", "Content-Length": "9", "accept": "*/*"}

    assert without_credentials(captured) == {"accept": "*/*"}


def test_the_swapped_headers_are_a_copy_of_the_captured_ones():
    flow = _flow()

    point = point_for_flow(flow, BIA)

    assert (point.original_headers is flow.request_headers, "cookie" in flow.request_headers) == (False, True)


@pytest.mark.asyncio
async def test_the_replayer_refuses_any_request_towards_a_host_the_identity_never_declared():
    """Three ways in, one answer: no request is built.

    The matrix filters by host before it gets here, so this is defence in depth: a
    point built for a foreign host, a point with no identity bound to it, and a point
    whose identity was swapped after the fact are all refused with a
    ``HostNotPermittedError`` (the cell records it as inconclusive; nothing is ever
    sent).
    """
    replayer = IdentityReplayer()
    messages: list[str] = []
    try:
        for call in (
            lambda: point_for_flow(_flow(), FOREIGN),
            lambda: replayer._build_request(plain_point(), "", "none"),
            lambda: replayer._build_request(replace(point_for_flow(_flow(), BIA), identity=FOREIGN), "", "none"),
        ):
            with pytest.raises(HostNotPermittedError) as error:
                call()
            messages.append(str(error.value))
    finally:
        await replayer.close()

    assert messages == [
        "Identity 'bia' does not declare 'lab.test', so its credentials were not sent and the request was "
        "not built. The matrix only replays towards the hosts an identity declares (see "
        "'pwnproxy identity list').",
        "Identity '<unbound>' does not declare 'lab.test', so its credentials were not sent and the request "
        "was not built. The matrix only replays towards the hosts an identity declares (see "
        "'pwnproxy identity list').",
        "Identity 'bia' does not declare 'lab.test', so its credentials were not sent and the request was "
        "not built. The matrix only replays towards the hosts an identity declares (see "
        "'pwnproxy identity list').",
    ]
