"""Early-response CL.0 canary and keep-alive pairs (tasks A.3, design D4/D1).

Covers «Early-response CL.0 canary»: a server answering before the body was
sent flags ``early_response_detected`` and the client aborts with ZERO extra
bytes after the head; a server waiting for the body receives exactly the
withheld (or filler) bytes and a clean close. Covers «Keep-alive pairs»: two
requests over ONE dedicated socket report ``connection_reused`` correctly and
the fd is never handed to another probe afterwards.
"""

from __future__ import annotations

import pytest

from pwnproxy.shared.wire import RawHttp1Client, RawWireRequest, RawWireTarget

from ._wire_servers import RecordingServer

pytestmark = pytest.mark.asyncio

HEAD = b"POST /submit HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\n"
BODY = b"HELLO"
RAW = HEAD + BODY


def _allow(url: str) -> bool:
    return True


def _target(server: RecordingServer) -> RawWireTarget:
    return RawWireTarget("http", "127.0.0.1", server.port)


class TestEarlyResponseCanary:
    async def test_early_response_flags_and_aborts_with_zero_extra_bytes(self):
        # "fixed" server answers as soon as the head lands: the classic CL.0.
        server = RecordingServer("fixed")
        await server.start()
        try:
            client = RawHttp1Client(_allow)
            request = RawWireRequest(
                RAW,
                pause_offset=len(HEAD),
                pause_ms=400,
                detect_early_response=True,
                abort_on_early_response=True,
            )
            response = await client.send_single(_target(server), request)
            assert response.early_response_detected is True
            assert response.bytes_written == 0  # orphan-byte counter: zero
            assert response.status_code == 200
            await server.wait_for_connections(1)
            # The body never left the client: head only on the wire.
            assert bytes(server.records[0].data) == HEAD
        finally:
            await server.stop()

    async def test_server_waiting_for_body_gets_exactly_the_withheld_bytes(self):
        # "after_body" server waits for 5 bytes past the head: no early answer.
        server = RecordingServer("after_body", body_bytes=5)
        await server.start()
        try:
            client = RawHttp1Client(_allow)
            request = RawWireRequest(
                RAW,
                pause_offset=len(HEAD),
                pause_ms=400,
                detect_early_response=True,
                abort_on_early_response=True,
            )
            response = await client.send_single(_target(server), request)
            assert response.early_response_detected is False
            assert response.bytes_written == 5  # exactly the withheld remainder
            assert response.status_code == 200
            await server.wait_for_connections(1)
            assert bytes(server.records[0].data) == RAW
        finally:
            await server.stop()

    async def test_filler_bytes_replace_the_withheld_body(self):
        server = RecordingServer("after_body", body_bytes=5)
        await server.start()
        try:
            client = RawHttp1Client(_allow)
            request = RawWireRequest(
                RAW,
                pause_offset=len(HEAD),
                pause_ms=400,
                detect_early_response=True,
                filler_bytes=b"aaaaa",
            )
            response = await client.send_single(_target(server), request)
            assert response.early_response_detected is False
            assert response.bytes_written == 5
            await server.wait_for_connections(1)
            # Benign padding rides instead of the original body — same length.
            assert bytes(server.records[0].data) == HEAD + b"aaaaa"
        finally:
            await server.stop()


class TestKeepAlivePairs:
    async def test_pair_shares_one_socket_and_reuses_it(self):
        server = RecordingServer("pair")
        await server.start()
        try:
            client = RawHttp1Client(_allow)
            first = RawWireRequest(b"GET /a HTTP/1.1\r\nHost: x\r\n\r\n")
            second = RawWireRequest(b"GET /b HTTP/1.1\r\nHost: x\r\n\r\n")
            pair = await client.send_pair(_target(server), first, second, pause_ms=50)
            assert pair.connection_reused is True
            assert pair.first.status_code == 200
            assert pair.second.status_code == 200
            assert pair.first.body == b"ok"
            assert pair.second.body == b"ok"
            # ONE dedicated socket carried both requests.
            assert server.connection_count == 1
            await server.wait_for_connections(1)
        finally:
            await server.stop()

    async def test_socket_is_never_reused_after_the_pair(self):
        server = RecordingServer("pair")
        await server.start()
        try:
            client = RawHttp1Client(_allow)
            request = RawWireRequest(b"GET /a HTTP/1.1\r\nHost: x\r\n\r\n")
            await client.send_pair(_target(server), request, request)
            await server.wait_for_connections(1)
            # A following probe must open a brand-new socket: no fd reuse.
            await client.send_single(_target(server), request)
            await server.wait_for_connections(2)
            assert server.connection_count == 2
        finally:
            await server.stop()

    async def test_server_closing_after_first_reports_mismatch_not_exception(self):
        server = RecordingServer("close_after_first")
        await server.start()
        try:
            client = RawHttp1Client(_allow)
            first = RawWireRequest(b"GET /a HTTP/1.1\r\nHost: x\r\n\r\n")
            second = RawWireRequest(
                b"GET /b HTTP/1.1\r\nHost: x\r\n\r\n", read_timeout_s=1.0
            )
            pair = await client.send_pair(_target(server), first, second)
            # The split pair is EVIDENCE, never a crash.
            assert pair.first.status_code == 200
            assert pair.second.status_code is None
            assert pair.connection_reused is False
        finally:
            await server.stop()