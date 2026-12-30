"""The JWT replayer: a round transforms **every copy** of the token, not one slot.

``find_slots`` tests a duplicated token value once (first slot by preference:
header, cookie, body, query), but the replay it leaves in the replayer must
still change every place that value rides: a server that accepts the token
from either the ``Authorization`` header or a cookie would read the leftover
copy as a valid session, the without-token control would come back accepted
and the slot would be skipped as if the endpoint answered without any token
at all - a false negative. The same goes for the substitution rounds: a
forged token that only replaces the header while the cookie keeps the
original would be accepted for the wrong reason.

The expectations here come from that contract, spelled out as whole requests
(headers, URL, body): the without-token control carries no copy of the
captured token anywhere, and a replacement round carries the forged token in
every place the captured one rode; the captured ``content-length`` never
survives a body change (the client recomputes the length of what goes out).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from typing import Any

import httpx
import pytest

from pwnproxy.plugins.scanners.jwt.config import JwtConfig
from pwnproxy.plugins.scanners.jwt.detector import JwtDetector
from pwnproxy.plugins.scanners.jwt.forge import (
    broken_signature_token,
    replace_plan,
    unsigned_token,
    without_token_plan,
)
from pwnproxy.plugins.scanners.jwt.replayer import JwtReplayer, probe_payload
from pwnproxy.plugins.scanners.jwt.tokens import TokenSlot, decode_token, find_slots
from pwnproxy.shared.models import Flow
from pwnproxy.shared.scan.replayers.pollution import point_for_flow


def b64url(raw: bytes) -> str:
    """Unpadded base64url, the JWT segment form."""
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def make_token() -> str:
    """A real HS256 token for the tests (never captured from anywhere)."""
    head = b64url(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    body = b64url(json.dumps({"sub": "1234", "name": "Ana"}, separators=(",", ":")).encode())
    signature = hmac.new(b"unit-test-secret", f"{head}.{body}".encode(), hashlib.sha256).digest()
    return f"{head}.{body}.{b64url(signature)}"


def _multi_copy_flow(token: str) -> Flow:
    """One token riding in the header, a cookie, the query and the JSON body."""
    body = json.dumps(
        {"auth": token, "nested": {"copy": token}, "other": "keep"}, separators=(",", ":")
    ).encode()
    return Flow(
        id="flow-1",
        method="GET",
        url=f"https://app.test/api/me?token={token}&other=1",
        request_headers={
            "Authorization": f"Bearer {token}",
            "Cookie": f"session={token}; theme=dark",
            "Content-Type": "application/json",
            "Content-Length": str(len(body)),
        },
        request_body=body,
    )


def _first_slot(flow: Flow) -> TokenSlot:
    """The slot the detector would test: the first of the preference order."""
    return find_slots(flow)[0]


def _built(flow: Flow, plan: Any) -> httpx.Request:
    """The request the real replayer puts on the wire for ``plan``."""
    slot = _first_slot(flow)
    point = point_for_flow(flow, slot.name, slot.value, slot.location)
    replayer = JwtReplayer()
    replayer.forge(plan)
    return replayer._build_request(point, probe_payload(plan.technique))


def _whole(request: httpx.Request) -> tuple[dict[str, str], str, bytes]:
    """The whole wire request as one comparable object."""
    return (dict(request.headers), str(request.url), request.content)


@pytest.mark.asyncio
async def test_the_without_token_control_drops_every_copy_of_the_token():
    token = make_token()
    flow = _multi_copy_flow(token)
    dropped_body = b'{"auth":"","nested":{"copy":""},"other":"keep"}'

    request = _built(flow, without_token_plan(_first_slot(flow)))

    assert _whole(request) == (
        {
            "host": "app.test",
            "cookie": "theme=dark",
            "content-type": "application/json",
            # httpx recomputes the length of the body that actually goes out.
            "content-length": str(len(dropped_body)),
        },
        "https://app.test/api/me?token=&other=1",
        dropped_body,
    )


@pytest.mark.asyncio
async def test_a_forged_probe_replaces_every_copy_of_the_token():
    token = make_token()
    flow = _multi_copy_flow(token)
    decoded = decode_token(token)
    assert decoded is not None
    forged = broken_signature_token(decoded)
    assert forged is not None
    forged_body = f'{{"auth":"{forged}","nested":{{"copy":"{forged}"}},"other":"keep"}}'.encode()

    request = _built(flow, replace_plan(_first_slot(flow), "jwt-signature-not-verified", forged))

    assert _whole(request) == (
        {
            "host": "app.test",
            "authorization": f"Bearer {forged}",
            "cookie": f"session={forged}; theme=dark",
            "content-type": "application/json",
            "content-length": str(len(forged_body)),
        },
        f"https://app.test/api/me?token={forged}&other=1",
        forged_body,
    )


@pytest.mark.asyncio
async def test_a_body_slot_round_also_transforms_the_query_copy():
    """The tested slot is a body field; the query copy changes with it too."""
    token = make_token()
    decoded = decode_token(token)
    assert decoded is not None
    forged = broken_signature_token(decoded)
    assert forged is not None
    body = json.dumps(
        {"auth": token, "nested": {"copy": token}, "other": "keep"}, separators=(",", ":")
    ).encode()
    flow = Flow(
        id="flow-1",
        method="GET",
        url=f"https://app.test/api/me?token={token}&other=1",
        request_headers={"Content-Type": "application/json"},
        request_body=body,
    )
    slot = _first_slot(flow)
    assert (slot.location, slot.json_path) == ("body", ("auth",))
    dropped_body = b'{"auth":"","nested":{"copy":""},"other":"keep"}'
    forged_body = f'{{"auth":"{forged}","nested":{{"copy":"{forged}"}},"other":"keep"}}'.encode()

    dropped = _built(flow, without_token_plan(slot))
    replaced = _built(flow, replace_plan(slot, "jwt-signature-not-verified", forged))

    assert (_whole(dropped), _whole(replaced)) == (
        (
            {
                "host": "app.test",
                "content-type": "application/json",
                "content-length": str(len(dropped_body)),
            },
            "https://app.test/api/me?token=&other=1",
            dropped_body,
        ),
        (
            {
                "host": "app.test",
                "content-type": "application/json",
                "content-length": str(len(forged_body)),
            },
            f"https://app.test/api/me?token={forged}&other=1",
            forged_body,
        ),
    )


@pytest.mark.asyncio
async def test_a_single_copy_round_behaves_as_before():
    """One copy only: drop removes the header, replace rewrites it, nothing else moves."""
    token = make_token()
    decoded = decode_token(token)
    assert decoded is not None
    forged = unsigned_token(decoded)
    flow = Flow(
        id="flow-1",
        method="GET",
        url="https://app.test/api/me?other=1",
        request_headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
    )
    slot = _first_slot(flow)

    dropped = _built(flow, without_token_plan(slot))
    replaced = _built(flow, replace_plan(slot, "jwt-unsigned", forged))

    assert (_whole(dropped), _whole(replaced)) == (
        (
            {"host": "app.test", "accept": "application/json"},
            "https://app.test/api/me?other=1",
            b"",
        ),
        (
            {
                "host": "app.test",
                "authorization": f"Bearer {forged}",
                "accept": "application/json",
            },
            "https://app.test/api/me?other=1",
            b"",
        ),
    )


@pytest.mark.asyncio
async def test_the_detector_round_sees_no_leftover_copy_to_answer_with():
    """The false-negative scenario end to end, over a target that accepts either copy.

    The target answers 200 when the presented token (header **or** cookie) is
    the captured one and 401 otherwise. With every copy transformed, the
    without-token control is rejected, the round runs to its probe (four
    sends, nothing skipped) and publishes nothing: a well-behaved server.
    """
    token = make_token()
    decoded = decode_token(token)
    assert decoded is not None
    broken = broken_signature_token(decoded)
    unsigned = unsigned_token(decoded)
    assert broken is not None
    flow = Flow(
        id="flow-1",
        method="GET",
        url="https://app.test/api/me",
        request_headers={
            "Authorization": f"Bearer {token}",
            "Cookie": f"session={token}; theme=dark",
        },
    )
    seen: list[dict[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(
            {
                "authorization": request.headers.get("authorization", ""),
                "cookie": request.headers.get("cookie", ""),
            }
        )
        valid = token in request.headers.get("authorization", "") or (
            f"session={token}" in request.headers.get("cookie", "")
        )
        return httpx.Response(200 if valid else 401, text="me" if valid else "no")

    replayer = JwtReplayer()
    replayer._client = httpx.AsyncClient(transport=httpx.MockTransport(handler), verify=False)
    detector = JwtDetector(replayer, config=JwtConfig(max_requests_per_flow=16))
    try:
        findings = [finding async for finding in detector.scan(flow)]
    finally:
        await replayer.close()

    assert (findings, detector.untested_reasons, seen) == (
        [],
        [],
        [
            {
                "authorization": f"Bearer {token}",
                "cookie": f"session={token}; theme=dark",
            },
            {"authorization": "", "cookie": "theme=dark"},
            {
                "authorization": f"Bearer {broken}",
                "cookie": f"session={broken}; theme=dark",
            },
            {
                "authorization": f"Bearer {unsigned}",
                "cookie": f"session={unsigned}; theme=dark",
            },
        ],
    )
