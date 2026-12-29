"""The RS256-to-HS256 confusion search: same origin, closed routes, cached.

The RSA key here is a **fixed synthetic key embedded as data** (generated once,
thrown into the test file, never shipped anywhere and never a real key). The
scripted server re-implements the buggy verifier independently: it accepts an
``HS256`` probe only when its signature matches the HMAC computed over the
canonical encodings of the embedded public key - the PEM text and the raw DER
constants - so the product's hand-rolled ASN.1/PEM derivation is checked against
second-implementation constants instead of against itself. The captured RS256
tokens carry synthetic signature bytes: the detector never verifies a signature,
it only mutates and replays.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from typing import Any

import pytest

from pwnproxy.plugins.scanners.jwt.config import JwtConfig
from pwnproxy.plugins.scanners.jwt.detector import JwtDetector
from pwnproxy.plugins.scanners.jwt.jwks import extract_material
from pwnproxy.shared.models import Flow

from ._fake_replayer import FakeReplayer, response

BASE = "https://app.test"

ROUTE_JWKS = "/.well-known/jwks.json"
ROUTE_PLAIN = "/jwks.json"
ROUTE_OPENID = "/.well-known/openid-configuration"

#: The fixed synthetic 1024-bit RSA public key (DATA, generated once for these tests).
FIXED_N_B64URL = (
    "mKQau1qfel5POWVuB_5OmH91IDoIBVGAP6YqRS0LQD8sJKsdOD6eIErhv11km2QAwMeFm0ybA6mToGjrw-"
    "exy229ACmxkPk06zh7ZRDqOBhKQwWU_x2z_ZnRkJdcN7T9kJKHBZojh_GTRkzU7LpMno9_NIZ-fPZ1aZQhWDTfGK8"
)
FIXED_E_B64URL = "AQAB"
FIXED_DER = base64.b64decode(
    "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCYpBq7Wp96Xk85ZW4H/k6Yf3UgOggFUYA/pipFLQtAPy"
    "wkqx04Pp4gSuG/XWSbZADAx4WbTJsDqZOgaOvD57HLbb0AKbGQ+TTrOHtlEOo4GEpDBZT/HbP9mdGQl1w3"
    "tP2QkocFmiOH8ZNGTNTsukyej380hn589nVplCFYNN8YrwIDAQAB"
)
FIXED_PEM = (
    b"-----BEGIN PUBLIC KEY-----\n"
    b"MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCYpBq7Wp96Xk85ZW4H/k6Yf3Ug\n"
    b"OggFUYA/pipFLQtAPywkqx04Pp4gSuG/XWSbZADAx4WbTJsDqZOgaOvD57HLbb0A\n"
    b"KbGQ+TTrOHtlEOo4GEpDBZT/HbP9mdGQl1w3tP2QkocFmiOH8ZNGTNTsukyej380\n"
    b"hn589nVplCFYNN8YrwIDAQAB\n"
    b"-----END PUBLIC KEY-----\n"
)
JWKS_BODY = json.dumps(
    {"keys": [{"kty": "RSA", "use": "sig", "alg": "RS256", "n": FIXED_N_B64URL, "e": FIXED_E_B64URL}]}
)

#: Synthetic signature bytes for the captured RS256 tokens (never a real signature).
CAPTURED_SIGNATURE = bytes(range(128))


def b64url(raw: bytes) -> str:
    """Unpadded base64url, the JWT/JWKS segment form."""
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def rs256_token(subject: str = "1234") -> str:
    """A capture-shaped RS256 token: real header/payload, synthetic signature bytes."""
    head = b64url(json.dumps({"alg": "RS256", "typ": "JWT"}, separators=(",", ":")).encode())
    body = b64url(json.dumps({"sub": subject}, separators=(",", ":")).encode())
    return f"{head}.{body}.{b64url(CAPTURED_SIGNATURE)}"


def leg_of(plan: Any) -> str:
    """Which leg of the round a plan belongs to (same rule as the detector tests)."""
    if plan.action == "baseline":
        return "baseline"
    if plan.action == "drop":
        return "without_token"
    return "probe" if plan.technique else "sig_control"


class ConfusionTarget:
    """The same-origin server of these tests: publishes JWKS, answers the round.

    Attributes:
        accept_form: Which encoding of the embedded public key the buggy verifier
            accepts as an HMAC secret (``"pem"``/``"der"``); ``None`` rejects every
            forgery.
        routes: Scripted ``(status, body)`` per discovery route; anything else 404s.
        hits: Every discovery URL asked for, in order.
    """

    def __init__(
        self,
        *,
        accept_form: str | None = None,
        routes: dict[str, tuple[int, str]] | None = None,
    ) -> None:
        self.forms = {"pem": FIXED_PEM, "der": FIXED_DER}
        self.accept_form = accept_form
        self.routes = routes if routes is not None else {ROUTE_JWKS: (200, JWKS_BODY)}
        self.hits: list[str] = []

    def __call__(self, sent: Any) -> Any:
        payload = sent.payload
        if payload.get("kind") == "jwks":
            return self._answer_discovery(str(payload["route"]))
        plan = sent.plan
        leg = leg_of(plan)
        if leg == "baseline":
            return response(200)
        if leg == "without_token":
            return response(401)
        if leg == "sig_control":
            return response(403)
        return self._answer_probe(str(plan.token))

    def _answer_discovery(self, url: str) -> Any:
        self.hits.append(url)
        if not url.startswith(BASE):
            raise AssertionError(f"the product asked {url} - outside the flow's origin")
        route = url[len(BASE) :]
        status, body = self.routes.get(route, (404, ""))
        return response(status, body)

    def _answer_probe(self, token: str) -> Any:
        header_b64, body_b64, signature_b64 = token.split(".")
        if self.accept_form is None:
            return response(403)
        secret = self.forms[self.accept_form]
        digest = hmac.new(secret, f"{header_b64}.{body_b64}".encode(), hashlib.sha256).digest()
        return response(200 if hmac.compare_digest(signature_b64, b64url(digest)) else 403)


def _flow(path: str, token: str) -> Flow:
    return Flow(
        id=f"flow-{path}",
        method="GET",
        url=f"{BASE}{path}",
        request_headers={"Authorization": f"Bearer {token}"},
    )


def _run(target: ConfusionTarget, *, depth: str = "standard") -> tuple[JwtDetector, FakeReplayer]:
    replayer = FakeReplayer(target)
    detector = JwtDetector(replayer, config=JwtConfig.from_plugin_config({"depth": depth}))
    return detector, replayer


def test_the_embedded_key_derives_the_exact_pem_and_der_forms():
    """The hand-rolled ASN.1 must land on the second-implementation constants.

    A JWKS ``n``/``e`` pair becomes PEM and DER byte-identical to the embedded
    key's canonical encodings - otherwise the confusion probes below would only
    pass against the product's own derivation.
    """
    material = extract_material(JWKS_BODY, f"{BASE}{ROUTE_JWKS}")

    assert material is not None
    assert material.source_url == f"{BASE}{ROUTE_JWKS}"
    assert material.forms == (("pem", FIXED_PEM), ("der", FIXED_DER))


@pytest.mark.asyncio
async def test_the_same_origin_key_allows_forging_the_token():
    target = ConfusionTarget(accept_form="pem")
    detector, replayer = _run(target)

    findings = [f async for f in detector.scan(_flow("/api/me", rs256_token()))]

    assert [(f.technique, f.severity, f.confidence) for f in findings] == [
        ("jwt-algorithm-confusion", "high", "inferred")
    ]
    # The evidence says where the key came from - the one URL it may name.
    assert f"the public key came from {BASE}{ROUTE_JWKS}" in findings[0].evidence
    assert "alg switched from RS256 to HS256" in findings[0].payload
    # The 4th leg is the alg=none probe (rejected); the discovery GET is recognised
    # by its payload, and the PEM form was accepted before the DER ran.
    legs = ["jwks" if call.payload.get("kind") == "jwks" else leg_of(call.plan) for call in replayer.calls]
    assert legs == ["baseline", "without_token", "sig_control", "probe", "jwks", "probe"]
    assert target.hits == [f"{BASE}{ROUTE_JWKS}"]


@pytest.mark.asyncio
@pytest.mark.parametrize("variant", ["foreign-host", "foreign-port", "no-key-anywhere"])
async def test_nothing_is_requested_outside_the_routes_or_the_origin(variant: str):
    routes: dict[str, tuple[int, str]] = {ROUTE_JWKS: (404, ""), ROUTE_PLAIN: (404, "")}
    if variant == "foreign-host":
        routes[ROUTE_OPENID] = (200, json.dumps({"jwks_uri": "https://evil.test/jwks.json"}))
    elif variant == "foreign-port":
        routes[ROUTE_OPENID] = (200, json.dumps({"jwks_uri": "https://app.test:8443/jwks.json"}))
    else:
        routes[ROUTE_OPENID] = (404, "")
    target = ConfusionTarget(accept_form="pem", routes=routes)
    detector, replayer = _run(target)

    findings = [f async for f in detector.scan(_flow("/api/me", rs256_token()))]

    # Only the three closed routes of the flow's origin were asked for; a foreign
    # ``jwks_uri`` (host **or** port) is dropped, and no key means no finding.
    assert findings == []
    assert target.hits == [f"{BASE}{route}" for route in (ROUTE_JWKS, ROUTE_PLAIN, ROUTE_OPENID)]
    probes = [call for call in replayer.calls if call.plan and call.plan.technique == "jwt-algorithm-confusion"]
    assert probes == []


@pytest.mark.asyncio
async def test_the_key_is_fetched_once_per_origin_and_reused_by_the_second_flow():
    target = ConfusionTarget(accept_form=None)  # rejects every forgery: full rounds
    detector, replayer = _run(target)

    first = [f async for f in detector.scan(_flow("/api/me", rs256_token("first")))]
    second = [f async for f in detector.scan(_flow("/api/orders", rs256_token("second")))]

    assert (first, second) == ([], [])
    discoveries = [call for call in replayer.calls if call.payload.get("kind") == "jwks"]
    assert len(discoveries) == 1  # the cache answers the second flow...
    # ...which still ran its own probes off the cached key: two forms per flow.
    probes = [call for call in replayer.calls if call.plan and call.plan.technique == "jwt-algorithm-confusion"]
    assert len(probes) == 4


@pytest.mark.asyncio
async def test_a_server_that_rejects_the_hs256_forgery_publishes_nothing():
    target = ConfusionTarget(accept_form=None)
    detector, replayer = _run(target)

    findings = [f async for f in detector.scan(_flow("/api/me", rs256_token()))]

    assert findings == []
    # Both encodings were tried (PEM and DER) and both were rejected.
    probes = [call for call in replayer.calls if call.plan and call.plan.technique == "jwt-algorithm-confusion"]
    assert len(probes) == 2
    assert probes[0].plan.token != probes[1].plan.token


@pytest.mark.asyncio
async def test_depth_fast_skips_the_discovery_and_the_forgery():
    """``fast`` omits the confusion technique **and** its JWKS discovery.

    This pins the behaviour the published help text promises, so ``depth=fast``
    cannot drift back into walking the closed route list of an RS* token.
    """
    target = ConfusionTarget(accept_form="pem")  # would accept every forgery...
    replayer = FakeReplayer(target)
    detector = JwtDetector(replayer, config=JwtConfig(depth="fast"))

    findings = [f async for f in detector.scan(_flow("/api/me", rs256_token()))]

    assert findings == []
    assert target.hits == []  # ...but fast never asks: no discovery URL was touched
    legs = ["jwks" if call.payload.get("kind") == "jwks" else leg_of(call.plan) for call in replayer.calls]
    assert legs == ["baseline", "without_token", "sig_control", "probe"]  # controls + alg=none only


@pytest.mark.asyncio
async def test_depth_deep_keeps_the_discovery_and_the_forgery():
    """``deep`` is a declared depth and runs as ``standard``: technique D still happens.

    The mirror of the ``fast`` test above.
    """
    target = ConfusionTarget(accept_form="pem")  # would accept every forgery...
    detector, replayer = _run(target, depth="deep")

    findings = [f async for f in detector.scan(_flow("/api/me", rs256_token()))]

    legs = ["jwks" if call.payload.get("kind") == "jwks" else leg_of(call.plan) for call in replayer.calls]
    assert (
        [(finding.technique, finding.severity) for finding in findings],
        target.hits,
        legs,
    ) == (
        [("jwt-algorithm-confusion", "high")],
        [f"{BASE}{ROUTE_JWKS}"],
        ["baseline", "without_token", "sig_control", "probe", "jwks", "probe"],
    )
