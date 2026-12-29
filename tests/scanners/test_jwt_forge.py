"""The token mutations as pure functions: what each one produces, byte for byte.

The forged signatures here are synthetic bytes chosen by the test - the mutations
never verify anything, they only rebuild segments - and the RS256/ES256 tokens carry
arbitrary signature bytes: what this file pins is the *shape* of the mutation, never
a real signature.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json

import pytest

from pwnproxy.plugins.scanners.jwt import forge
from pwnproxy.plugins.scanners.jwt.tokens import DecodedToken, TokenSlot, b64url_decode, decode_token

#: A synthetic 256-byte "signature" (RS256/ES256-shaped, never a real one).
FAKE_SIGNATURE = bytes(range(256))


def b64url(raw: bytes) -> str:
    """Unpadded base64url, the JWT segment form."""
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def token_with(alg: str, signature: bytes) -> DecodedToken:
    """A decoded token carrying ``signature`` verbatim under ``alg``."""
    head = b64url(json.dumps({"alg": alg, "typ": "JWT"}, separators=(",", ":")).encode())
    body = b64url(json.dumps({"sub": "1234"}, separators=(",", ":")).encode())
    raw = f"{head}.{body}.{b64url(signature)}"
    decoded = decode_token(raw)
    assert decoded is not None
    return decoded


def slot_of() -> TokenSlot:
    """A minimal slot for the plan builders."""
    return TokenSlot(location="header", name="authorization", value="Bearer x", token="x")


# --- The altered signature really changes the signature BYTES -----------------


@pytest.mark.parametrize("alg", ["HS256", "RS256", "ES256"])
def test_the_altered_signature_really_differs_in_bytes(alg: str):
    """The control must send an altered signature, whatever the algorithm.

    Base64url encoding is injective on byte values, so flipping the last byte
    before re-encoding can never land on the captured segment: the decoded
    signature of the altered token differs from the captured one, byte for byte.
    """
    decoded = token_with(alg, FAKE_SIGNATURE)

    altered = forge.broken_signature_token(decoded)

    assert altered is not None
    altered_signature = b64url_decode(altered.split(".")[2])
    assert altered_signature is not None
    assert altered_signature != decoded.signature
    # Only the last byte changed: the flip is the whole mutation.
    assert altered_signature[:-1] == FAKE_SIGNATURE[:-1]
    assert altered_signature[-1] == (FAKE_SIGNATURE[-1] ^ 0xFF)


def test_an_alg_none_capture_has_no_signature_to_alter():
    head = b64url(json.dumps({"alg": "none", "typ": "JWT"}, separators=(",", ":")).encode())
    body = b64url(json.dumps({"sub": "1"}, separators=(",", ":")).encode())
    decoded = decode_token(f"{head}.{body}.")
    assert decoded is not None

    assert forge.broken_signature_token(decoded) is None
    assert forge.signature_control_plan(slot_of(), decoded) is None


# --- The other three mutations ------------------------------------------------


def test_the_unsigned_token_carries_alg_none_and_an_empty_signature():
    decoded = token_with("HS256", FAKE_SIGNATURE)

    unsigned = forge.unsigned_token(decoded)

    header, body, signature = unsigned.split(".")
    forged_header = b64url_decode(header)
    assert forged_header is not None
    assert json.loads(forged_header) == {"alg": "none", "typ": "JWT"}
    assert body == decoded.payload_b64  # the captured payload rides along untouched
    assert signature == ""


def test_hmac_with_key_recomputes_the_signature_under_the_tokens_own_alg():
    decoded = token_with("HS256", FAKE_SIGNATURE)

    resign = forge.hmac_with_key_token(decoded, b"the-secret")

    assert resign is not None
    expected = hmac.new(b"the-secret", decoded.signing_input, hashlib.sha256).digest()
    assert b64url_decode(resign.split(".")[2]) == expected


def test_hmac_with_key_refuses_a_non_hmac_algorithm():
    decoded = token_with("RS256", FAKE_SIGNATURE)

    assert forge.hmac_with_key_token(decoded, b"the-secret") is None


def test_confusion_resigns_an_rs_token_as_hs256_over_the_new_header():
    decoded = token_with("RS256", FAKE_SIGNATURE)

    forged = forge.confusion_token(decoded, b"the-public-key-bytes")

    assert forged is not None
    header, body, signature = forged.split(".")
    new_header = b64url_decode(header)
    assert new_header is not None
    assert json.loads(new_header) == {"alg": "HS256", "typ": "JWT"}
    assert body == decoded.payload_b64
    expected = hmac.new(b"the-public-key-bytes", f"{header}.{body}".encode(), hashlib.sha256).digest()
    assert b64url_decode(signature) == expected


def test_confusion_refuses_a_non_rs_algorithm():
    decoded = token_with("HS256", FAKE_SIGNATURE)

    assert forge.confusion_token(decoded, b"the-public-key-bytes") is None
