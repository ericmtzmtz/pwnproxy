"""Redaction at the wire boundary (task A.2).

Covers «Mandatory redaction at the wire boundary» — both scenarios: persisted
evidence carries no secrets, and the live in-memory probe output stays
readable (redaction never mutates what the operator is reading).
"""

from __future__ import annotations

from pwnproxy.shared.wire import RawWireRequest, RawWireResponse, redact_headers, redact_wire

LIVE_RESPONSE = RawWireResponse(
    200,
    [
        ("Set-Cookie", "session=abc123; Path=/"),
        ("Authorization", "Bearer xyz"),
        ("Content-Type", "text/plain"),
    ],
    b"ok",
    1.0,
    2.0,
)


class TestPersistedEvidenceCarriesNoSecrets:
    # @escenario raw-wire-transport/redaccion-en-la-frontera/la-evidencia-persistida-no-lleva-secretos
    def test_cookie_and_bearer_values_are_masked_names_and_scheme_survive(self):
        redacted = redact_wire(LIVE_RESPONSE)
        assert redacted.raw_headers == [
            ("Set-Cookie", "[redacted]"),
            ("Authorization", "Bearer [redacted]"),
            ("Content-Type", "text/plain"),
        ]

    def test_all_sensitive_headers_and_schemes_are_masked(self):
        response = RawWireResponse(
            200,
            [
                ("Cookie", "a=1; b=2"),
                ("Proxy-Authorization", "Basic dXNlcjpwYXNz"),
                ("Authorization", "Bearer tok"),
                ("X-Other", "keep"),
            ],
            b"",
            0.0,
            0.0,
        )
        assert redact_headers(response.raw_headers) == [
            ("Cookie", "[redacted]"),
            ("Proxy-Authorization", "Basic [redacted]"),
            ("Authorization", "Bearer [redacted]"),
            ("X-Other", "keep"),
        ]

    def test_token_like_keys_are_masked_recursively(self):
        payload = {
            "token": "t-1",
            "nested": {"api_key": "k-1", "safe": 1, "items": [{"password": "p"}, {"sid": "s"}]},
            "session_id": "v",  # contains "session"
        }
        assert redact_wire(payload) == {
            "token": "[redacted]",
            "nested": {"api_key": "[redacted]", "safe": 1, "items": [
                {"password": "[redacted]"}, {"sid": "[redacted]"}]},
            "session_id": "[redacted]",
        }

    def test_request_head_is_masked_body_is_kept(self):
        request = RawWireRequest(
            b"POST /x HTTP/1.1\r\nHost: h\r\nCookie: a=1\r\nAuthorization: Bearer xyz\r\n\r\nbody=1"
        )
        redacted = redact_wire(request)
        assert redacted.raw_bytes == (
            b"POST /x HTTP/1.1\r\nHost: h\r\nCookie: [redacted]\r\n"
            b"Authorization: Bearer [redacted]\r\n\r\nbody=1"
        )


class TestLiveProbeOutputStaysReadable:
    # @escenario raw-wire-transport/redaccion-en-la-frontera/la-salida-en-vivo-queda-ilegible-no
    def test_redacting_does_not_mutate_the_original(self):
        redacted = redact_wire(LIVE_RESPONSE)
        assert LIVE_RESPONSE.raw_headers[0] == ("Set-Cookie", "session=abc123; Path=/")
        assert LIVE_RESPONSE.raw_headers[1] == ("Authorization", "Bearer xyz")
        # The redacted copy is a distinct object; the live one is untouched.
        assert redacted is not LIVE_RESPONSE
        assert redacted.body == LIVE_RESPONSE.body == b"ok"

    def test_unsensitive_payloads_pass_through_unchanged(self):
        assert redact_wire({"plain": [1, 2]}) == {"plain": [1, 2]}
        assert redact_wire(42) == 42
