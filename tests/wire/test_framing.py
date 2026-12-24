"""Benign framing-acceptance comparison (task A.5, design D4).

Covers «Benign framing-acceptance comparison»: the obfuscated and the control
``Transfer-Encoding`` variants are both fully terminated chunked entities
(``0\\r\\n\\r\\n`` with ZERO bytes behind), divergent servers record both
results, and neither branch leaves a single byte after the terminator.
"""

from __future__ import annotations

import pytest

from pwnproxy.shared.wire import (
    CHUNK_TERMINATOR,
    OBFUSCATED_TE_LINE,
    RawHttp1Client,
    RawWireTarget,
    build_chunked_request,
    check_benign_framing_acceptance,
)

from ._wire_servers import DEFAULT_RESPONSE, REJECTION_RESPONSE, RecordingServer


def _allow(url: str) -> bool:
    return True


class TestBuildChunkedRequest:
    def test_request_is_fully_terminated_chunked(self):
        raw = build_chunked_request("example.com", te_line="Transfer-Encoding: chunked")
        assert raw == (
            b"POST / HTTP/1.1\r\n"
            b"Host: example.com\r\n"
            b"Content-Type: application/x-www-form-urlencoded\r\n"
            b"Transfer-Encoding: chunked\r\n"
            b"\r\n" + CHUNK_TERMINATOR
        )
        # Nothing follows the terminator: the check can never smuggle.
        assert raw.endswith(b"0\r\n\r\n")
        assert raw.count(b"0\r\n\r\n") == 1


class TestFramingAcceptance:
    @pytest.mark.asyncio
    async def test_divergent_server_records_both_results(self):
        # Permissive on the obfuscation, strict on the identical control.
        def keyed(head: bytes) -> bytes | None:
            if OBFUSCATED_TE_LINE.encode("latin-1") in head:
                return DEFAULT_RESPONSE  # accepts the obfuscated variant
            return REJECTION_RESPONSE  # rejects the control

        server = RecordingServer("keyed", keyed=keyed)
        await server.start()
        try:
            client = RawHttp1Client(_allow)
            target = RawWireTarget("http", "127.0.0.1", server.port)
            result = await check_benign_framing_acceptance(client, target)
            assert result.divergent is True
            # BOTH reactions are recorded, not just the divergent one.
            assert result.obfuscated.status_code == 200
            assert result.control.status_code == 400
            await server.wait_for_connections(2)
        finally:
            await server.stop()

    @pytest.mark.asyncio
    async def test_identical_reactions_are_not_divergent(self):
        def keyed(head: bytes) -> bytes | None:
            return DEFAULT_RESPONSE  # treats both variants the same

        server = RecordingServer("keyed", keyed=keyed)
        await server.start()
        try:
            client = RawHttp1Client(_allow)
            target = RawWireTarget("http", "127.0.0.1", server.port)
            result = await check_benign_framing_acceptance(client, target)
            assert result.divergent is False
            assert result.obfuscated.status_code == 200
            assert result.control.status_code == 200
        finally:
            await server.stop()

    @pytest.mark.asyncio
    async def test_zero_bytes_after_terminator_on_both_branches(self):
        def keyed(head: bytes) -> bytes | None:
            if OBFUSCATED_TE_LINE.encode("latin-1") in head:
                return DEFAULT_RESPONSE
            return DEFAULT_RESPONSE

        server = RecordingServer("keyed", keyed=keyed)
        await server.start()
        try:
            client = RawHttp1Client(_allow)
            target = RawWireTarget("http", "127.0.0.1", server.port)
            await check_benign_framing_acceptance(client, target)
            await server.wait_for_connections(2)
            authority = f"127.0.0.1:{server.port}"
            expected_obfuscated = build_chunked_request(
                authority, te_line=OBFUSCATED_TE_LINE
            )
            expected_control = build_chunked_request(
                authority, te_line="Transfer-Encoding: chunked"
            )
            # records arrive in send order: obfuscated first, control second.
            assert bytes(server.records[0].data) == expected_obfuscated
            assert bytes(server.records[1].data) == expected_control
            for record in server.records:
                data = bytes(record.data)
                assert data.endswith(CHUNK_TERMINATOR)
                # Exactly the terminator at the end: no orphan byte behind it.
                assert data.rindex(CHUNK_TERMINATOR) == len(data) - len(CHUNK_TERMINATOR)
        finally:
            await server.stop()