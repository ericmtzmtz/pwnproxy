"""Contract shape of the public raw-wire models (task A.1).

Covers: «Public raw HTTP/1.1 client over dedicated sockets» (forma del
contrato) — the dataclasses are the contract the Lotes B–D build on, so their
fields and defaults are pinned here.
"""

from __future__ import annotations

from pwnproxy.shared.wire import (
    FramingComparisonResult,
    RawWirePairResult,
    RawWireRequest,
    RawWireResponse,
    RawWireTarget,
    ScopeViolationError,
)


class TestScopeViolationError:
    def test_carries_target_url_and_reason(self):
        error = ScopeViolationError("http://evil.example/x", reason="out_of_scope")
        assert (error.target_url, error.reason) == ("http://evil.example/x", "out_of_scope")
        assert "evil.example" in str(error)

    def test_reason_defaults_to_out_of_scope(self):
        assert ScopeViolationError("http://x/").reason == "out_of_scope"


class TestRawWireTarget:
    def test_url_keeps_non_default_port(self):
        assert RawWireTarget("http", "127.0.0.1", 9090).url == "http://127.0.0.1:9090"

    def test_url_drops_default_port(self):
        assert RawWireTarget("https", "example.com", 443).url == "https://example.com"
        assert RawWireTarget("http", "example.com", 80).url == "http://example.com"


class TestRawWireRequest:
    def test_defaults_match_the_frozen_contract(self):
        request = RawWireRequest(b"GET / HTTP/1.1\r\n\r\n")
        assert request == RawWireRequest(
            raw_bytes=b"GET / HTTP/1.1\r\n\r\n",
            pause_offset=None,
            pause_ms=0,
            detect_early_response=False,
            abort_on_early_response=True,
            filler_bytes=b"",
            read_timeout_s=5.0,
            connect_timeout_s=5.0,
        )


class TestRawWireResponse:
    def test_defaults_match_the_frozen_contract(self):
        response = RawWireResponse(200, [("Content-Length", "2")], b"ok", 1.5, 9.25)
        assert (
            response.early_response_detected,
            response.timed_out_stage,
            response.protocol,
            response.bytes_written,
        ) == (False, None, "http/1.1", 0)


class TestPairAndFramingResults:
    def test_pair_result_shape(self):
        first = RawWireResponse(200, [], b"", 1.0, 2.0)
        second = RawWireResponse(200, [], b"", 1.0, 3.0)
        pair = RawWirePairResult(first, second, True)
        assert (pair.first, pair.second, pair.connection_reused) == (first, second, True)

    def test_framing_result_shape(self):
        one = RawWireResponse(200, [], b"", 1.0, 2.0)
        result = FramingComparisonResult(one, one, divergent=False)
        assert (result.obfuscated, result.control, result.divergent) == (one, one, False)
