"""Raw HTTP/2 frame client (task A.4, design D8).

Covers «HTTP/2 raw frame client»: ``H2.CL`` (content-length vs DATA) and
``H2.TE`` (transfer-coding) probes reach the server VERBATIM — the capture
server decodes HPACK and records DATA frames, proving no normalization — each
probe closes with GOAWAY + socket, and a server refusing ALPN ``h2`` downgrades
to ``protocol="http/1.1"`` without an uncontrolled error.
"""

from __future__ import annotations

import pytest

from pwnproxy.shared.wire import RawH2Client, RawWireTarget

from ._h2_mock import RawH2CaptureServer
from ._wire_servers import RecordingServer
from ._wire_tls import build_server_tls_context

pytestmark = pytest.mark.asyncio


def _allow(url: str) -> bool:
    return True


def _header(request: list[tuple[str, str]], name: str) -> str | None:
    for header_name, value in request:
        if header_name.lower() == name:
            return value
    return None


def _probe_headers(port: int, *extra: tuple[str, str]) -> list[tuple[str, str]]:
    return [
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", f"127.0.0.1:{port}"),
        (":path", "/"),
        *extra,
    ]


class TestH2ProbesRideVerbatim:
    async def test_h2_cl_probe_carries_discordant_content_length(self, wire_tls_cert):
        cert, key = wire_tls_cert
        context = build_server_tls_context(cert, key, ("h2",))
        server = RawH2CaptureServer(ssl_context=context)
        await server.start()
        try:
            client = RawH2Client(_allow, ssl_insecure=True)
            target = RawWireTarget("https", "127.0.0.1", server.port)
            headers = _probe_headers(server.port, ("content-length", "999"))
            response = await client.send_probe(target, headers, data=b"hello")
            assert response.status_code == 200
            assert response.protocol == "h2"
            assert response.body == b"ok"
            await server.wait_for_connections(1)
            record = server.records[0]
            assert record.preface_seen and record.settings_seen
            # The declared length reached the server untouched...
            assert _header(record.requests[0], "content-length") == "999"
            # ...while the DATA frame carries 5 bytes: the discrepancy is real.
            assert record.bodies == [b"hello"]
            assert record.goaway_seen  # every probe closes with GOAWAY
        finally:
            await server.stop()

    async def test_h2_te_probe_carries_transfer_encoding_verbatim(self, wire_tls_cert):
        cert, key = wire_tls_cert
        context = build_server_tls_context(cert, key, ("h2",))
        server = RawH2CaptureServer(ssl_context=context)
        await server.start()
        try:
            client = RawH2Client(_allow, ssl_insecure=True)
            target = RawWireTarget("https", "127.0.0.1", server.port)
            headers = _probe_headers(server.port, ("transfer-encoding", "chunked"))
            response = await client.send_probe(target, headers, data=b"hello")
            assert response.status_code == 200
            assert response.protocol == "h2"
            await server.wait_for_connections(1)
            record = server.records[0]
            assert _header(record.requests[0], "transfer-encoding") == "chunked"
            assert record.bodies == [b"hello"]
            assert record.goaway_seen
        finally:
            await server.stop()

    async def test_h2_te_probe_without_data_ends_stream_on_headers(self, wire_tls_cert):
        cert, key = wire_tls_cert
        context = build_server_tls_context(cert, key, ("h2",))
        server = RawH2CaptureServer(ssl_context=context)
        await server.start()
        try:
            client = RawH2Client(_allow, ssl_insecure=True)
            target = RawWireTarget("https", "127.0.0.1", server.port)
            headers = _probe_headers(server.port, ("transfer-encoding", "chunked"))
            response = await client.send_probe(target, headers)  # no data
            assert response.status_code == 200
            assert response.protocol == "h2"
            assert response.body == b"ok"
            await server.wait_for_connections(1)
            record = server.records[0]
            assert _header(record.requests[0], "transfer-encoding") == "chunked"
            # No DATA frame: END_STREAM rode the HEADERS frame itself.
            assert record.bodies == []
            assert record.goaway_seen
        finally:
            await server.stop()

    async def test_each_probe_gets_its_own_connection(self, wire_tls_cert):
        cert, key = wire_tls_cert
        context = build_server_tls_context(cert, key, ("h2",))
        server = RawH2CaptureServer(ssl_context=context)
        await server.start()
        try:
            client = RawH2Client(_allow, ssl_insecure=True)
            target = RawWireTarget("https", "127.0.0.1", server.port)
            headers = _probe_headers(server.port)
            await client.send_probe(target, headers, data=b"a")
            await client.send_probe(target, headers, data=b"b")
            await server.wait_for_connections(2)
            assert server.connection_count == 2
        finally:
            await server.stop()


class TestAlpnDowngrade:
    async def test_server_without_h2_alpn_reports_http1_without_error(
        self, wire_tls_cert
    ):
        cert, key = wire_tls_cert
        context = build_server_tls_context(cert, key, ("http/1.1",))
        server = RecordingServer("fixed", ssl_context=context)
        await server.start()
        try:
            client = RawH2Client(_allow, ssl_insecure=True)
            target = RawWireTarget("https", "127.0.0.1", server.port)
            headers = [
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", f"127.0.0.1:{server.port}"),
                (":path", "/"),
            ]
            response = await client.send_probe(target, headers)
            # The downgrade itself is fingerprint data, not a crash.
            assert response.protocol == "http/1.1"
            assert response.status_code == 200
            assert response.body == b"ok"
            await server.wait_for_connections(1)
            sent = bytes(server.records[0].data)
            assert sent.startswith(b"GET / HTTP/1.1\r\n")
            assert sent.endswith(b"\r\n\r\n")  # no data: honest head-only probe
        finally:
            await server.stop()