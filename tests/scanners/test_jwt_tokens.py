"""Token discovery: the four slots, dedup and the JWT shape check.

The tokens here are real HS256 tokens built by the test itself with :func:`make_token`
(a stdlib HMAC), never captured from anywhere: what is under test is the discovery and
the validation, not any target.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json

import pytest

from pwnproxy.plugins.scanners.jwt import tokens as jwt_tokens
from pwnproxy.shared.models import Flow

TOKEN_HEADERS = jwt_tokens.TOKEN_HEADERS


def b64url(raw: bytes) -> str:
    """Unpadded base64url, the JWT segment form."""
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def make_token(
    header: dict | None = None,
    payload: dict | None = None,
    secret: bytes = b"unit-test-secret",
    signature: bytes | None = None,
) -> str:
    """Build a real signed JWT for the tests (HS256 unless told otherwise)."""
    header = header if header is not None else {"alg": "HS256", "typ": "JWT"}
    payload = payload if payload is not None else {"sub": "1234", "name": "Ana"}
    head = b64url(json.dumps(header, separators=(",", ":")).encode())
    body = b64url(json.dumps(payload, separators=(",", ":")).encode())
    if signature is None:
        signature = hmac.new(secret, f"{head}.{body}".encode(), hashlib.sha256).digest()
    return f"{head}.{body}.{b64url(signature)}"


def flow(url: str = "https://app.example.test/api/me", headers: dict | None = None, body: bytes | None = None) -> Flow:
    """A minimal captured flow for the discovery tests."""
    return Flow(id="flow-1", method="GET", url=url, request_headers=headers or {}, request_body=body)


# --- The four slots -------------------------------------------------------------


def test_the_authorization_header_slot_is_found():
    token = make_token()
    found = jwt_tokens.find_slots(flow(headers={"Authorization": f"Bearer {token}"}))

    assert [(slot.location, slot.name, slot.token) for slot in found] == [("header", "authorization", token)]
    assert found[0].value == f"Bearer {token}"


def test_the_cookie_slot_is_found_by_its_name():
    token = make_token()
    found = jwt_tokens.find_slots(flow(headers={"Cookie": f"session=abc; auth={token}"}))

    assert [(slot.location, slot.name, slot.token) for slot in found] == [("cookie", "auth", token)]


def test_the_json_body_slot_records_its_path():
    token = make_token()
    body = json.dumps({"user": {"token": token}, "page": 2}).encode()
    found = jwt_tokens.find_slots(
        flow(url="https://app.example.test/api/login", headers={"Content-Type": "application/json"}, body=body)
    )

    assert [(slot.location, slot.name, slot.json_path) for slot in found] == [("body", "token", ("user", "token"))]


def test_the_query_slot_is_found_by_its_parameter():
    token = make_token()
    found = jwt_tokens.find_slots(flow(url=f"https://app.example.test/api/me?access_token={token}&page=2"))

    assert [(slot.location, slot.name, slot.wire_name) for slot in found] == [
        ("query", "access_token", "access_token")
    ]


# --- Dedup and preference --------------------------------------------------


def test_the_same_token_in_two_places_is_tested_once():
    token = make_token()
    found = jwt_tokens.find_slots(
        flow(headers={"Authorization": f"Bearer {token}", "Cookie": f"auth={token}"})
    )

    assert len(found) == 1
    assert found[0].location == "header"


def test_slots_come_in_the_preference_order():
    header_token = make_token(payload={"sub": "h"})
    cookie_token = make_token(payload={"sub": "c"})
    body_token = make_token(payload={"sub": "b"})
    query_token = make_token(payload={"sub": "q"})
    body = json.dumps({"token": body_token}).encode()
    found = jwt_tokens.find_slots(
        flow(
            url=f"https://app.example.test/api/me?tok={query_token}",
            headers={
                "Authorization": f"Bearer {header_token}",
                "Cookie": f"auth={cookie_token}",
                "Content-Type": "application/json",
            },
            body=body,
        )
    )

    assert [slot.location for slot in found] == ["header", "cookie", "body", "query"]


# --- What is **not** a token -----------------------------------------------


def test_a_dotted_string_that_is_not_a_jwt_is_discarded():
    found = jwt_tokens.find_slots(
        flow(
            url="https://app.example.test/api/me?ref=a.b.c&v=eyJhbGciOiJub25lIn0.x",
            headers={"Authorization": "Bearer a.b.c"},
        )
    )

    assert found == []


@pytest.mark.parametrize(
    "value",
    [
        make_token(header={"typ": "JWT", "kid": "k1"}),  # no ``alg``
        b64url(json.dumps({"alg": "HS256"}).encode()) + ".e30.",  # ``alg`` alone: no second field
        "!!.%%.^^",  # segments that do not decode
        b64url(b"not json") + "." + b64url(b"{}"),  # only two segments
        "a.b.c.d",  # four segments
    ],
)
def test_shapes_that_are_not_jwt_are_refused(value: str):
    assert jwt_tokens.decode_token(value) is None


def test_an_alg_none_capture_with_an_empty_signature_is_still_a_token():
    head = b64url(json.dumps({"alg": "none", "typ": "JWT"}, separators=(",", ":")).encode())
    body = b64url(json.dumps({"sub": "1"}, separators=(",", ":")).encode())

    decoded = jwt_tokens.decode_token(f"{head}.{body}.")

    assert decoded is not None
    assert decoded.alg == "none"
    assert decoded.signature is None


def test_a_non_object_header_is_refused():
    head = b64url(json.dumps(["alg", "none"]).encode())
    body = b64url(json.dumps({"sub": "1"}).encode())

    assert jwt_tokens.decode_token(f"{head}.{body}.") is None


def test_a_garbage_signature_segment_is_refused():
    good = make_token()
    head, body, _ = good.split(".")

    assert jwt_tokens.decode_token(f"{head}.{body}.!!!not-base64url!!!") is None


# --- Flows without tokens and body limits ----------------------------------


def test_a_flow_without_tokens_costs_nothing_and_yields_no_slots():
    found = jwt_tokens.find_slots(flow(headers={"Accept": "application/json"}))

    assert found == []


def test_body_strings_deeper_than_the_limit_are_not_offered():
    inner = {"token": make_token(payload={"sub": "deep"})}
    for _ in range(6):
        inner = {"nested": inner}
    body = json.dumps(inner).encode()

    found = jwt_tokens.find_slots(
        flow(headers={"Content-Type": "application/json"}, body=body)
    )

    assert found == []


def test_a_non_json_content_type_never_opens_the_body():
    token = make_token()
    body = json.dumps({"token": token}).encode()

    found = jwt_tokens.find_slots(flow(headers={"Content-Type": "text/plain"}, body=body))

    assert found == []
