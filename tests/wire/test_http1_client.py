"""Raw HTTP/1.1 client wire fidelity, timeouts, TLS and CONNECT tunnel (task A.3).

Covers «Public raw HTTP/1.1 client over dedicated sockets»: the exact bytes
reach the wire (no rewriting, discordant ``Content-Length`` included), the two
timeout stages are reported instead of raised, TLS honours ``ssl_insecure``,
and https targets travel through a ``CONNECT`` tunnel when an upstream proxy
is configured. The scope gate lives in ``test_scope_gate.py``.
"""

from __future__ import annotations

import ssl

import pytest

from pwnproxy.shared.wire import RawHttp1Client, RawWireRequest, RawWireTarget

from ._wire_proxies import ConnectProxyMock, HoldServer
from ._wire_servers import RecordingServer
from ._wire_tls import build_server_tls_context

pytestmark = pytest.mark.asyncio


def _allow(url: str) -> bool:
    return True


class TestWireFidelity:
    async def test_exact_bytes_reach_the_wire_with_discordant_content_length(self):
        server = RecordingServer("fixed")
        await server.start()
        try:
            # Head declares 999 bytes; only 3 ride along. Nothing may rewrite.
            raw = (
                b"POST /submit HTTP/1.1\r\n"
                b"Host: 127.0.0.1\r\n"
                b"Content-Type: application/x-www-form-urlencoded\r\n"
                b"Content-Length: 999\r\n"
                b"\r\n"
                b"abc"
            )
            client = RawHttp1Client(_allow)
            target = RawWireTarget("http", "127.0.0.1", server.port)
            response = await client.send_single(target, RawWireRequest(raw))
            assert response.status_code == 200
            assert response.body == b"ok"
            await server.wait_for_connections(1)
            assert bytes(server.records[0].data) == raw
        finally:
            await server.stop()

    async def test_each_probe_gets_its_own_socket(self):
        server = RecordingServer("fixed")
        await server.start()
        try:
            client = RawHttp1Client(_allow)
            target = RawWireTarget("http", "127.0.0.1", server.port)
            request = RawWireRequest(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            await client.send_single(target, request)
            await client.send_single(target, request)
            await server.wait_for_connections(2)
            # Dedicated sockets: never a pool, never reuse.
            assert server.connection_count == 2
        finally:
            await server.stop()


class TestTimeoutStages:
    async def test_silent_server_reports_read_stage(self):
        server = RecordingServer("silent")
        await server.start()
        try:
            client = RawHttp1Client(_allow)
            target = RawWireTarget("http", "127.0.0.1", server.port)
            request = RawWireRequest(
                b"GET / HTTP/1.1\r\nHost: x\r\n\r\n", read_timeout_s=0.3
            )
            response = await client.send_single(target, request)
            assert response.timed_out_stage == "read"
            assert response.status_code is None
        finally:
            await server.stop()

    async def test_stalled_tls_handshake_reports_connect_stage(self):
        hold = HoldServer()
        await hold.start()
        try:
            client = RawHttp1Client(_allow, ssl_insecure=True)
            target = RawWireTarget("https", "127.0.0.1", hold.port)
            request = RawWireRequest(
                b"GET / HTTP/1.1\r\nHost: x\r\n\r\n", connect_timeout_s=0.3
            )
            response = await client.send_single(target, request)
            assert response.timed_out_stage == "connect"
            assert response.status_code is None
        finally:
            await hold.stop()


class TestTls:
    async def test_ssl_insecure_accepts_self_signed_cert(self, wire_tls_cert):
        cert, key = wire_tls_cert
        context = build_server_tls_context(cert, key, ("http/1.1",))
        server = RecordingServer("fixed", ssl_context=context)
        await server.start()
        try:
            client = RawHttp1Client(_allow, ssl_insecure=True)
            target = RawWireTarget("https", "127.0.0.1", server.port)
            response = await client.send_single(
                target, RawWireRequest(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            )
            assert response.status_code == 200
            assert response.body == b"ok"
        finally:
            await server.stop()

    async def test_self_signed_cert_rejected_without_ssl_insecure(self, wire_tls_cert):
        cert, key = wire_tls_cert
        context = build_server_tls_context(cert, key, ("http/1.1",))
        server = RecordingServer("fixed", ssl_context=context)
        await server.start()
        try:
            client = RawHttp1Client(_allow)  # ssl_insecure=False: verify ON
            target = RawWireTarget("https", "127.0.0.1", server.port)
            with pytest.raises(ssl.SSLCertVerificationError):
                await client.send_single(
                    target, RawWireRequest(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
                )
        finally:
            await server.stop()


class TestConnectTunnel:
    async def test_https_target_travels_through_upstream_proxy(self, wire_tls_cert):
        cert, key = wire_tls_cert
        origin_context = build_server_tls_context(cert, key, ("http/1.1",))
        origin = RecordingServer("fixed", ssl_context=origin_context)
        await origin.start()
        proxy = ConnectProxyMock()
        await proxy.start()
        try:
            client = RawHttp1Client(
                _allow, ssl_insecure=True, upstream_proxy=f"127.0.0.1:{proxy.port}"
            )
            target = RawWireTarget("https", "127.0.0.1", origin.port)
            response = await client.send_single(
                target, RawWireRequest(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            )
            assert response.status_code == 200
            assert response.body == b"ok"
            # The tunnel named the real origin, not the proxy.
            assert proxy.tunnels == [f"127.0.0.1:{origin.port}"]
        finally:
            await origin.stop()
            await proxy.stop()

    async def test_proxy_refusal_surfaces_as_connection_error(self):
        proxy = ConnectProxyMock(refuse_status=403)
        await proxy.start()
        try:
            client = RawHttp1Client(_allow, upstream_proxy=f"127.0.0.1:{proxy.port}")
            target = RawWireTarget("https", "127.0.0.1", 443)
            with pytest.raises(ConnectionError, match="refused CONNECT"):
                await client.send_single(
                    target, RawWireRequest(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
                )
        finally:
            await proxy.stop()