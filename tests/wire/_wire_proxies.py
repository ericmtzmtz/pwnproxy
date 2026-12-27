"""Proxy mocks for the raw-wire tests: CONNECT tunnel and silent holder."""

from __future__ import annotations

import asyncio
import contextlib


class HoldServer:
    """Accepts TCP connections and never speaks: TLS handshakes hang on it.

    Used for connect-timeout probes: the client's TLS ClientHello gets no
    ServerHello, so establishment runs until ``connect_timeout_s`` expires.
    """

    def __init__(self) -> None:
        self.connections = 0
        self._server: asyncio.AbstractServer | None = None
        self._hold = asyncio.Event()

    @property
    def port(self) -> int:
        assert self._server is not None, "server not started"
        return self._server.sockets[0].getsockname()[1]

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0)

    async def stop(self) -> None:
        self._hold.set()
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()

    async def _handle(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        self.connections += 1
        await self._hold.wait()
        with contextlib.suppress(Exception):
            writer.close()


class ConnectProxyMock:
    """Minimal CONNECT proxy: answers 200 (or refuses), then splices both ways."""

    def __init__(self, *, refuse_status: int | None = None) -> None:
        self.refuse_status = refuse_status
        self.tunnels: list[str] = []
        self._server: asyncio.AbstractServer | None = None

    @property
    def port(self) -> int:
        assert self._server is not None, "proxy not started"
        return self._server.sockets[0].getsockname()[1]

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0)

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()

    async def _handle(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            head = await reader.readuntil(b"\r\n\r\n")
        except (asyncio.IncompleteReadError, ConnectionError, OSError):
            with contextlib.suppress(Exception):
                writer.close()
            return
        first_line = head.split(b"\r\n", 1)[0].decode("latin-1")
        pieces = first_line.split()
        authority = pieces[1] if len(pieces) > 1 and pieces[0].upper() == "CONNECT" else ""
        self.tunnels.append(authority)
        if self.refuse_status is not None:
            writer.write(f"HTTP/1.1 {self.refuse_status} Refused\r\n\r\n".encode())
            await writer.drain()
            writer.close()
            return
        writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
        await writer.drain()
        host, _, port_text = authority.rpartition(":")
        try:
            up_reader, up_writer = await asyncio.open_connection(host, int(port_text))
        except (OSError, ValueError):
            writer.close()
            return
        await asyncio.gather(
            self._pump(reader, up_writer), self._pump(up_reader, writer)
        )
        with contextlib.suppress(Exception):
            writer.close()

    @staticmethod
    async def _pump(
        source: asyncio.StreamReader, sink: asyncio.StreamWriter
    ) -> None:
        try:
            while True:
                chunk = await source.read(65_536)
                if not chunk:
                    break
                sink.write(chunk)
                await sink.drain()
        except (ConnectionError, OSError):
            pass
        finally:
            with contextlib.suppress(Exception):
                sink.close()