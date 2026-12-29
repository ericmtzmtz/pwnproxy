"""The mandatory scope gate (task A.3/A.4): refusal BEFORE any socket opens.

Covers «Public raw HTTP/1.1 client over dedicated sockets» (gate scenario) and
«HTTP/2 raw frame client» (same rule): an out-of-scope target raises
``ScopeViolationError`` carrying the target URL and reason, and the network is
never touched — the decoy server records zero connections.
"""

from __future__ import annotations

import pytest

from pwnproxy.shared.wire import (
    RawH2Client,
    RawHttp1Client,
    RawWireRequest,
    RawWireTarget,
    ScopeViolationError,
)

from ._wire_servers import RecordingServer


def _allow_everything(url: str) -> bool:
    return True


class TestHttp1ScopeGate:
    @pytest.mark.asyncio
    async def test_out_of_scope_raises_without_touching_the_network(self):
        server = RecordingServer("fixed")
        await server.start()
        try:
            checked: list[str] = []

            def only_allowed(url: str) -> bool:
                checked.append(url)
                return url.startswith("http://allowed.test")

            client = RawHttp1Client(only_allowed)
            target = RawWireTarget("http", "127.0.0.1", server.port)
            request = RawWireRequest(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            with pytest.raises(ScopeViolationError) as excinfo:
                await client.send_single(target, request)
            assert excinfo.value.target_url == f"http://127.0.0.1:{server.port}"
            assert excinfo.value.reason == "out_of_scope"
            # The gate ran with the target URL string (is_in_scope contract).
            assert checked == [f"http://127.0.0.1:{server.port}"]
            # No socket: the decoy server never saw a connection.
            assert server.connection_count == 0
        finally:
            await server.stop()

    @pytest.mark.asyncio
    async def test_in_scope_target_passes_the_gate(self):
        server = RecordingServer("fixed")
        await server.start()
        try:
            client = RawHttp1Client(_allow_everything)
            target = RawWireTarget("http", "127.0.0.1", server.port)
            response = await client.send_single(
                target, RawWireRequest(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            )
            assert response.status_code == 200
            assert server.connection_count == 1
        finally:
            await server.stop()

    @pytest.mark.asyncio
    async def test_send_pair_also_passes_through_the_gate(self):
        server = RecordingServer("fixed")
        await server.start()
        try:
            client = RawHttp1Client(lambda url: False)
            target = RawWireTarget("http", "127.0.0.1", server.port)
            request = RawWireRequest(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            with pytest.raises(ScopeViolationError):
                await client.send_pair(target, request, request)
            assert server.connection_count == 0
        finally:
            await server.stop()


class TestH2ScopeGate:
    @pytest.mark.asyncio
    async def test_out_of_scope_probe_raises_without_a_socket(self):
        server = RecordingServer("fixed")
        await server.start()
        try:
            client = RawH2Client(lambda url: False)
            target = RawWireTarget("https", "127.0.0.1", server.port)
            headers = [
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "127.0.0.1"),
                (":path", "/"),
            ]
            with pytest.raises(ScopeViolationError) as excinfo:
                await client.send_probe(target, headers)
            assert excinfo.value.reason == "out_of_scope"
            assert server.connection_count == 0
        finally:
            await server.stop()