"""Fully manual HTTP/2 conversation for probes ``h2`` would normalize (D8).

``h2`` 4.4 strips connection-specific fields — ``transfer-encoding`` among
them (``h2.utilities.CONNECTION_HEADERS``, RFC 9113 §8.1.2.2) — from outbound
HEADERS without raising, and raises ``ProtocolError`` on responses for streams
it did not open. An H2.TE probe therefore cannot ride the ``h2`` state
machine: this module builds the whole conversation with ``hyperframe`` frames
and raw ``hpack`` instead, so the HEADERS block reaches the server VERBATIM.

Scope is deliberately narrow — one stream, one probe, one answer: the preface,
SETTINGS and closing GOAWAY are sent; no flow-control WINDOW_UPDATEs go out
(probe answers fit the initial window); SETTINGS/PING/WINDOW_UPDATE frames
from the peer are ignored. A malformed or hostile answer is evidence, not a
crash: the walk keeps what arrived and ends on the deadline or EOF.
"""

from __future__ import annotations

import asyncio
import contextlib
import time
from collections.abc import Sequence
from dataclasses import dataclass, field

import hpack
from hyperframe.frame import DataFrame, GoAwayFrame, HeadersFrame, SettingsFrame

#: HTTP/2 connection preface every client must send first.
PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

#: Largest DATA payload per frame; longer probes are fragmented.
MAX_FRAME_BYTES = 16_384

#: The single stream a probe owns.
_STREAM_ID = 1

# Frame types this walker reacts to (RFC 9113 §6); everything else is ignored.
_FRAME_DATA = 0x0
_FRAME_HEADERS = 0x1
_FRAME_RST_STREAM = 0x3
_FRAME_GOAWAY = 0x7
_FRAME_CONTINUATION = 0x9

_FLAG_END_STREAM = 0x1
_FLAG_END_HEADERS = 0x4


@dataclass
class ManualH2Exchange:
    """What one manual conversation observed on the wire."""

    status_code: int | None = None
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: bytearray = field(default_factory=bytearray)
    ttfb_ms: float = 0.0
    timed_out: bool = False


def build_request_frames(headers: Sequence[tuple[str, str]], data: bytes) -> bytes:
    """Preface + SETTINGS + HEADERS(+DATA) as one blob, headers verbatim.

    No library touches the header names/values between here and the wire: the
    HPACK block encodes exactly what the caller passed. Without ``data`` the
    HEADERS frame carries END_STREAM (an honest head-only probe).
    """
    block = hpack.Encoder().encode(list(headers))
    head_frame = HeadersFrame(_STREAM_ID, block)
    head_frame.flags.add("END_HEADERS")
    out = bytearray(PREFACE)
    out += SettingsFrame().serialize()
    if not data:
        head_frame.flags.add("END_STREAM")
    out += head_frame.serialize()
    for index in range(0, len(data), MAX_FRAME_BYTES):
        fragment = data[index : index + MAX_FRAME_BYTES]
        data_frame = DataFrame(_STREAM_ID, fragment)
        if index + MAX_FRAME_BYTES >= len(data):
            data_frame.flags.add("END_STREAM")
        out += data_frame.serialize()
    return bytes(out)


async def run_conversation(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    headers: Sequence[tuple[str, str]],
    data: bytes,
    *,
    started: float,
    read_timeout_s: float,
) -> ManualH2Exchange:
    """Send the verbatim request, walk the answer frames, close with GOAWAY."""
    writer.write(build_request_frames(headers, data))
    await writer.drain()
    exchange = ManualH2Exchange()
    decoder = hpack.Decoder()
    buffer = bytearray()
    pending_block = bytearray()
    finished = False
    deadline = time.monotonic() + read_timeout_s
    try:
        while not finished:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                exchange.timed_out = True
                break
            try:
                chunk = await asyncio.wait_for(reader.read(65_536), remaining)
            except TimeoutError:
                exchange.timed_out = True
                break
            if not chunk:
                break  # peer closed: keep what arrived
            buffer.extend(chunk)
            while len(buffer) >= 9:
                length = int.from_bytes(buffer[0:3], "big")
                frame_type = buffer[3]
                flags = buffer[4]
                stream_id = int.from_bytes(buffer[5:9], "big") & 0x7FFFFFFF
                if len(buffer) < 9 + length:
                    break  # incomplete frame: wait for more bytes
                payload = bytes(buffer[9 : 9 + length])
                del buffer[: 9 + length]
                if stream_id != _STREAM_ID:
                    continue  # not our stream: evidence, not ours to walk
                if frame_type in (_FRAME_HEADERS, _FRAME_CONTINUATION):
                    pending_block.extend(payload)
                    if flags & _FLAG_END_HEADERS:
                        _absorb_header_block(decoder, pending_block, exchange)
                        pending_block = bytearray()
                    if flags & _FLAG_END_STREAM:
                        finished = True  # empty-bodied answer ended on HEADERS
                elif frame_type == _FRAME_DATA:
                    if not exchange.ttfb_ms:
                        exchange.ttfb_ms = (time.monotonic() - started) * 1000.0
                    exchange.body.extend(payload)
                    if flags & _FLAG_END_STREAM:
                        finished = True
                elif frame_type in (_FRAME_GOAWAY, _FRAME_RST_STREAM):
                    finished = True  # stream/connection dead: keep what arrived
                # SETTINGS/PING/WINDOW_UPDATE frames carry nothing a probe needs.
    finally:
        # Closing with GOAWAY belongs to every probe (D8); the socket close
        # is the caller's job (``RawH2Client.send_probe`` finally-block).
        with contextlib.suppress(Exception):
            goaway = GoAwayFrame(last_stream_id=_STREAM_ID, error_code=0)
            writer.write(goaway.serialize())
            await writer.drain()
    return exchange


def _absorb_header_block(
    decoder: hpack.Decoder, block: bytearray, exchange: ManualH2Exchange
) -> None:
    """Decode one complete HPACK block; a broken block is evidence, not a crash."""
    try:
        decoded = decoder.decode(bytes(block))
    except Exception:
        # Hostile or malformed HPACK: keep the probe alive, status stays None.
        return
    exchange.headers = decoded
    raw_status = dict(decoded).get(":status", "")
    if raw_status.isdigit():
        exchange.status_code = int(raw_status)