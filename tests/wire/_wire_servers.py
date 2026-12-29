"""Loopback recording server for the raw-wire tests.

Records the exact bytes each connection sent, so tests can assert what reached
the wire — the whole point of a raw transport. Deliberately plain ``asyncio``:
no framework in the path between the client under test and the socket.
"""

from __future__ import annotations

import asyncio
import contextlib
import ssl
import time
from collections.abc import Callable
from dataclasses import dataclass, field

#: Canned response used by most servers; carries a live Set-Cookie so tests can
#: prove in-memory responses are NOT redacted.
DEFAULT_RESPONSE = (
    b"HTTP/1.1 200 OK\r\n"
    b"Content-Type: text/plain\r\n"
    b"Set-Cookie: session=live-cookie-value; Path=/\r\n"
    b"Content-Length: 2\r\n"
    b"\r\n"
    b"ok"
)

#: Bad-request response for keyed (framing) servers.
REJECTION_RESPONSE = (
    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
)


@dataclass
class ConnectionRecord:
    """Everything one connection sent to the server, plus its fate."""

    data: bytearray = field(default_factory=bytearray)
    closed: bool = False


def head_content_length(head: bytes) -> int:
    """Content-Length declared in a request head, 0 when absent/unparseable."""
    for line in head.split(b"\r\n")[1:]:
        name, _, value = line.partition(b":")
        if name.strip().lower() == b"content-length":
            try:
                return int(value.strip())
            except ValueError:
                return 0
    return 0


class RecordingServer:
    """Plain/TLS loopback server recording every byte per connection.

    ``mode`` decides when it answers:

    - ``"fixed"``: answers as soon as the request head arrives, never waiting
      for a body (the early-response side of a CL.0 canary).
    - ``"after_body"``: waits for ``body_bytes`` past the head (or EOF), then
      answers (the server-waiting-for-the-body side).
    - ``"silent"``: never answers; records until EOF (read-timeout tests).
    - ``"pair"``: answers every Content-Length-framed request on the
      connection until EOF (``send_pair`` tests).
    - ``"close_after_first"``: answers the first complete request then closes
      (pair-mismatch tests).
    - ``"keyed"``: ``keyed(head) -> bytes | None`` decides the answer (framing
      acceptance tests).
    """

    def __init__(
        self,
        mode: str = "fixed",
        *,
        response: bytes = DEFAULT_RESPONSE,
        body_bytes: int = 0,
        keyed: Callable[[bytes], bytes | None] | None = None,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        self.mode = mode
        self.response = response
        self.body_bytes = body_bytes
        self.keyed = keyed
        self.ssl_context = ssl_context
        self.records: list[ConnectionRecord] = []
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
            self._handle, "127.0.0.1", 0, ssl=self.ssl_context
        )

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()

    async def wait_for_connections(self, count: int, timeout: float = 5.0) -> None:
        """Wait until *count* connections exist and all of them closed."""
        deadline = time.monotonic() + timeout
        while True:
            records = self.records[:count]
            if len(records) == count and all(record.closed for record in records):
                return
            if time.monotonic() > deadline:
                raise TimeoutError(
                    f"server did not settle {count} connection(s) in {timeout}s"
                )
            await asyncio.sleep(0.01)

    async def _handle(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        record = ConnectionRecord()
        self.records.append(record)
        try:
            head = await reader.readuntil(b"\r\n\r\n")
            record.data.extend(head)
            if self.mode == "fixed":
                writer.write(self.response)
                await writer.drain()
            elif self.mode == "after_body":
                await self._drain_until(reader, record, self.body_bytes)
                writer.write(self.response)
                await writer.drain()
            elif self.mode == "silent":
                pass
            elif self.mode == "keyed" and self.keyed is not None:
                answer = self.keyed(head)
                if answer is not None:
                    writer.write(answer)
                    await writer.drain()
            elif self.mode == "pair":
                await self._serve_pairs(reader, writer, record, head)
            elif self.mode == "close_after_first":
                await self._drain_until(reader, record, head_content_length(head))
                writer.write(self.response)
                await writer.drain()
                return  # close: a second request on this socket finds a dead peer
            # Record everything the peer still writes until it closes.
            await self._drain_until(reader, record)
        except (ConnectionError, OSError, asyncio.IncompleteReadError):
            pass
        finally:
            record.closed = True
            with contextlib.suppress(Exception):
                writer.close()

    async def _drain_until(
        self,
        reader: asyncio.StreamReader,
        record: ConnectionRecord,
        limit: int | None = None,
    ) -> None:
        """Record bytes until EOF, or until *limit* bytes arrived (None: EOF)."""
        received = 0
        while limit is None or received < limit:
            chunk = await reader.read(65_536)
            if not chunk:
                return
            record.data.extend(chunk)
            received += len(chunk)

    async def _serve_pairs(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        record: ConnectionRecord,
        first_head: bytes,
    ) -> None:
        head = first_head
        while True:
            await self._drain_until(reader, record, head_content_length(head))
            writer.write(self.response)
            await writer.drain()
            try:
                head = await reader.readuntil(b"\r\n\r\n")
            except asyncio.IncompleteReadError:
                return  # peer closed: pair done
            record.data.extend(head)