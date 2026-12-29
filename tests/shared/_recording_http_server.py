"""Minimal raw HTTP/1.1 server that records exactly what arrives on the wire.

Used by scan replayer tests: they assert on the request that reaches a real
server (headers as sent, duplicates included, body bytes), not only on the
``httpx.Request`` object built locally.

The server binds ``127.0.0.1`` on an ephemeral port (``0``), answers one
request per connection and closes it, so httpx opens a fresh connection for
each replay.
"""

from __future__ import annotations

import asyncio
import contextlib
from dataclasses import dataclass, field


@dataclass
class RecordedRequest:
    """One request as received by the raw server."""

    method: str
    target: str
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: bytes = b""

    def header_values(self, name: str) -> list[str]:
        """Values of every header whose name matches *name* case-insensitively."""
        lowered = name.lower()
        return [value for key, value in self.headers if key.lower() == lowered]

    def header(self, name: str) -> str | None:
        """First value of *name* (case-insensitive), or ``None`` when absent."""
        values = self.header_values(name)
        return values[0] if values else None


def _default_response(_request: RecordedRequest) -> tuple[int, dict[str, str], bytes]:
    return 200, {"Content-Type": "text/plain; charset=utf-8"}, b"ok"


async def _read_chunked(reader: asyncio.StreamReader) -> bytes:
    chunks: list[bytes] = []
    while True:
        size_line = await reader.readuntil(b"\r\n")
        size = int(size_line.strip().split(b";", 1)[0], 16)
        if size == 0:
            # Consume the trailing CRLF that ends the chunked body.
            await reader.readuntil(b"\r\n")
            break
        chunks.append(await reader.readexactly(size))
        await reader.readexactly(2)  # CRLF after chunk data
    return b"".join(chunks)


class RecordingHTTPServer:
    """Async local server recording raw requests."""

    def __init__(self, responder=None) -> None:
        self.requests: list[RecordedRequest] = []
        self._responder = responder or _default_response
        self._server: asyncio.AbstractServer | None = None
        self._tasks: set[asyncio.Task] = set()
        self.port: int = 0

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    async def start(self) -> RecordingHTTPServer:
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self._server.sockets[0].getsockname()[1]
        return self

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
        for task in list(self._tasks):
            task.cancel()
        if self._tasks:
            await asyncio.gather(*list(self._tasks), return_exceptions=True)
        self._tasks.clear()

    async def __aenter__(self) -> RecordingHTTPServer:
        return await self.start()

    async def __aexit__(self, *_exc) -> None:
        await self.stop()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.current_task()
        if task is not None:
            self._tasks.add(task)
        try:
            await self._serve_connection(reader, writer)
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            if task is not None:
                self._tasks.discard(task)
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()

    async def _serve_connection(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        head = await reader.readuntil(b"\r\n\r\n")
        lines = head[:-4].decode("latin-1").split("\r\n")
        request_line = lines[0].split(" ")
        method = request_line[0]
        target = request_line[1] if len(request_line) > 1 else ""
        headers: list[tuple[str, str]] = []
        for line in lines[1:]:
            name, sep, value = line.partition(":")
            if sep:
                headers.append((name.strip(), value.strip()))

        def _lookup(name: str) -> str | None:
            wanted = name.lower()
            for key, value in headers:
                if key.lower() == wanted:
                    return value
            return None

        transfer_encoding = (_lookup("transfer-encoding") or "").lower()
        if "chunked" in transfer_encoding:
            body = await _read_chunked(reader)
        else:
            length = _lookup("content-length")
            body = await reader.readexactly(int(length)) if length is not None else b""

        request = RecordedRequest(method=method, target=target, headers=headers, body=body)
        self.requests.append(request)

        status, response_headers, response_body = self._responder(request)
        response_headers = dict(response_headers)
        response_headers["Content-Length"] = str(len(response_body))
        response_headers["Connection"] = "close"
        reason = {200: "OK", 404: "Not Found"}.get(status, "OK")
        head_bytes = f"HTTP/1.1 {status} {reason}\r\n".encode("latin-1")
        for key, value in response_headers.items():
            head_bytes += f"{key}: {value}\r\n".encode("latin-1")
        writer.write(head_bytes + b"\r\n" + response_body)
        await writer.drain()
