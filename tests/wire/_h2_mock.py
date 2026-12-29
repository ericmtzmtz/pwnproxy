"""Raw HTTP/2 capture server for the h2 client tests.

Deliberately NOT an ``h2.connection.H2Connection`` on the server side: a
standards-compliant state machine rejects (``InvalidBodyLengthError``) exactly
the discrepant ``H2.CL``/``H2.TE`` probes this package exists to send. Frames
are walked manually here and the HPACK blocks decoded for assertions, so the
test proves the client's frames reached the server *verbatim*.
"""

from __future__ import annotations

import asyncio
import contextlib
import ssl
import time
from dataclasses import dataclass, field

import hpack
from hyperframe.frame import DataFrame, HeadersFrame, SettingsFrame

#: HTTP/2 connection preface every client must send first.
PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

_FRAME_TYPES = {0x0: "DATA", 0x1: "HEADERS", 0x4: "SETTINGS", 0x7: "GOAWAY", 0x9: "CONTINUATION"}


@dataclass
class H2ConnectionRecord:
    """What one connection sent: raw bytes, decoded requests, lifecycle flags."""

    raw: bytearray = field(default_factory=bytearray)
    preface_seen: bool = False
    requests: list[list[tuple[str, str]]] = field(default_factory=list)
    bodies: list[bytes] = field(default_factory=list)
    goaway_seen: bool = False
    settings_seen: bool = False
    closed: bool = False


class RawH2CaptureServer:
    """TLS server (ALPN configurable) that captures h2 probes verbatim.

    Answers every complete request with ``status``/``body`` built through
    ``hyperframe`` + ``hpack`` — the same low-level stack the client uses, so
    the exchange is real HTTP/2 without any normalization on either side.
    """

    def __init__(
        self,
        *,
        status: str = "200",
        body: bytes = b"ok",
        alpn: tuple[str, ...] = ("h2",),
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        self.status = status
        self.body = body
        self.alpn = alpn
        self._ssl_context = ssl_context
        self.records: list[H2ConnectionRecord] = []
        self._server: asyncio.AbstractServer | None = None

    @property
    def port(self) -> int:
        assert self._server is not None, "server not started"
        return self._server.sockets[0].getsockname()[1]

    @property
    def connection_count(self) -> int:
        return len(self.records)

    async def start(self) -> None:
        self._server = await asyncio.start_server(
            self._handle, "127.0.0.1", 0, ssl=self._ssl_context
        )

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()

    async def wait_for_connections(self, count: int, timeout: float = 5.0) -> None:
        deadline = time.monotonic() + timeout
        while True:
            records = self.records[:count]
            if len(records) == count and all(record.closed for record in records):
                return
            if time.monotonic() > deadline:
                raise TimeoutError(f"h2 server did not settle in {timeout}s")
            await asyncio.sleep(0.01)

    def _response_frames(self, stream_id: int) -> bytes:
        block = hpack.Encoder().encode(
            [(":status", self.status), ("content-type", "text/plain")]
        )
        headers = HeadersFrame(stream_id, block)
        headers.flags.add("END_HEADERS")
        data = DataFrame(stream_id, self.body)
        data.flags.add("END_STREAM")
        return headers.serialize() + data.serialize()

    async def _handle(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        record = H2ConnectionRecord()
        self.records.append(record)
        writer.write(SettingsFrame().serialize())
        await writer.drain()
        decoder = hpack.Decoder()
        buffer = bytearray()
        pending_block: bytearray | None = None
        answered = False
        try:
            while True:
                chunk = await reader.read(65_536)
                if not chunk:
                    break
                record.raw.extend(chunk)
                if not record.preface_seen and bytes(buffer + chunk).startswith(PREFACE):
                    record.preface_seen = True
                    combined = bytes(buffer) + chunk
                    buffer = bytearray(combined[len(PREFACE):])
                    chunk = b""
                else:
                    buffer.extend(chunk)
                while len(buffer) >= 9:
                    length = int.from_bytes(buffer[0:3], "big")
                    frame_type = buffer[3]
                    flags = buffer[4]
                    stream_id = int.from_bytes(buffer[5:9], "big") & 0x7FFFFFFF
                    if len(buffer) < 9 + length:
                        break
                    payload = bytes(buffer[9 : 9 + length])
                    del buffer[: 9 + length]
                    end_stream = bool(flags & 0x1)
                    end_headers = bool(flags & 0x4)
                    if frame_type == 0x4:  # SETTINGS
                        record.settings_seen = True
                    elif frame_type in (0x1, 0x9):  # HEADERS / CONTINUATION
                        if pending_block is None:
                            pending_block = bytearray()
                        pending_block.extend(payload)
                        if end_headers:
                            record.requests.append(decoder.decode(bytes(pending_block)))
                            pending_block = None
                    elif frame_type == 0x0:  # DATA
                        record.bodies.append(payload)
                    elif frame_type == 0x7:  # GOAWAY
                        record.goaway_seen = True
                    if not answered and frame_type in (0x0, 0x1) and end_stream:
                        # Request complete (END_STREAM on HEADERS or DATA):
                        # answer once, after the full request arrived.
                        writer.write(self._response_frames(stream_id))
                        await writer.drain()
                        answered = True
        except (ConnectionError, OSError, asyncio.IncompleteReadError):
            pass
        finally:
            record.closed = True
            with contextlib.suppress(Exception):
                writer.close()
