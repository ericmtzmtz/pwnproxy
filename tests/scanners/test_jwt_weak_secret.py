"""The embedded weak-secret check: exact reproduction, zero requests.

These tests drive the real detector again: the tokens are built here with the
product's own signer over secrets chosen by the test (one **in** the embedded list,
one deliberately far from it), and the fake replayer watches every send - so both
halves of the rule are observable: a matching signature is published with **no
request at all**, and a non-matching one leaves the normal round untouched.
"""

from __future__ import annotations

import base64
import json
import logging
from typing import Any

import pytest

from pwnproxy.plugins.scanners.jwt import weak_secrets
from pwnproxy.plugins.scanners.jwt.config import JwtConfig
from pwnproxy.plugins.scanners.jwt.detector import JwtDetector
from pwnproxy.plugins.scanners.jwt.forge import HMAC_HASHES, sign_hmac
from pwnproxy.shared.models import Flow

from ._fake_replayer import FakeReplayer, response


def b64url(raw: bytes) -> str:
    """Unpadded base64url, the JWT segment form."""
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def make_token(alg: str = "HS256", secret: bytes = b"changeme", payload: dict | None = None) -> str:
    """Build a token signed under ``alg`` with ``secret`` (garbage bytes when not ``HS*``)."""
    payload = payload if payload is not None else {"sub": "1234", "name": "Ana"}
    head = b64url(json.dumps({"alg": alg, "typ": "JWT"}, separators=(",", ":")).encode())
    body = b64url(json.dumps(payload, separators=(",", ":")).encode())
    signature = sign_hmac(f"{head}.{body}".encode(), secret, alg) if alg in HMAC_HASHES else b"\xde\xad\xbe\xef"
    return f"{head}.{body}.{b64url(signature)}"


def _bearer_flow(token: str, url: str = "https://app.test/api/me") -> Flow:
    return Flow(
        id="flow-1",
        method="GET",
        url=url,
        request_headers={"Authorization": f"Bearer {token}"},
    )


def _run(**statuses: int) -> tuple[JwtDetector, FakeReplayer]:
    """A detector wired to a scripted target that answers per round leg."""

    def responder(sent: Any) -> Any:
        plan = sent.plan
        if plan.action == "baseline":
            leg = "baseline"
        elif plan.action == "drop":
            leg = "without_token"
        else:
            leg = "probe" if plan.technique else "sig_control"
        return response(statuses[leg])

    replayer = FakeReplayer(responder)
    return JwtDetector(replayer, config=JwtConfig()), replayer


@pytest.mark.asyncio
@pytest.mark.parametrize("alg", ["HS256", "HS384", "HS512"])
async def test_a_signature_matching_an_entry_is_published_with_zero_requests(alg: str):
    secret = "changeme"  # an entry of the embedded list, picked by this test
    expected_position = weak_secrets.WEAK_SECRETS.index(secret) + 1
    total = len(weak_secrets.WEAK_SECRETS)
    detector, replayer = _run(baseline=200, without_token=200, sig_control=200, probe=200)

    findings = [f async for f in detector.scan(_bearer_flow(make_token(alg=alg, secret=secret.encode())))]

    assert [(f.technique, f.severity, f.confidence) for f in findings] == [
        ("jwt-weak-hmac-secret", "high", "confirmed")
    ]
    assert f"entry {expected_position} of {total}" in findings[0].evidence
    assert findings[0].param_name == "authorization"
    assert findings[0].param_location == "header"
    # Zero requests: the reproduction IS the verdict, no controls or probes follow.
    assert (replayer.calls, detector.requests_sent) == ([], 0)


@pytest.mark.asyncio
async def test_a_secret_outside_the_list_is_not_reported_and_the_round_continues():
    foreign = b"a-long-secret-this-test-made-up-not-in-any-list"
    assert foreign.decode() not in weak_secrets.WEAK_SECRETS
    detector, replayer = _run(baseline=200, without_token=401, sig_control=403, probe=403)

    findings = [f async for f in detector.scan(_bearer_flow(make_token(secret=foreign)))]

    # A dictionary miss says nothing about the server: no finding, and the normal
    # three-controls-plus-probe round ran exactly as it would without the check.
    assert findings == []
    assert len(replayer.calls) == 4


@pytest.mark.asyncio
async def test_a_non_hmac_token_never_walks_the_list(monkeypatch):
    def forbidden(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("the embedded list was walked for a non-HMAC token")

    monkeypatch.setattr(weak_secrets, "sign_hmac", forbidden)
    detector, replayer = _run(baseline=200, without_token=401, sig_control=403, probe=403)
    token = make_token(alg="ES256")

    findings = [f async for f in detector.scan(_bearer_flow(token))]

    # No walk (the patched signer would have raised), no weak finding, and the round
    # itself went ahead: only the HMAC family is out of scope, not the whole slot.
    assert findings == []
    assert len(replayer.calls) == 4


@pytest.mark.asyncio
async def test_the_secret_never_appears_in_the_finding_or_the_log(caplog):
    caplog.set_level(logging.DEBUG, logger="pwnproxy.plugins.scanners.jwt")
    secret = "zaq12wsx"  # a distinctive entry: if it leaks, this test sees it
    token = make_token(secret=secret.encode())
    detector, _replayer = _run()

    findings = [f async for f in detector.scan(_bearer_flow(token))]

    assert len(findings) == 1
    surfaces = " ".join(str(value) for value in vars(findings[0]).values()) + caplog.text
    signature_segment = token.split(".")[2]
    for forbidden in (secret, token, signature_segment):
        assert forbidden not in surfaces
    # What the evidence does say: the position of the entry, nothing else.
    assert "entry" in findings[0].evidence and "of" in findings[0].evidence
