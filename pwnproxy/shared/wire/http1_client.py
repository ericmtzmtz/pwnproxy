"""Raw HTTP/1.1 client over dedicated asyncio sockets (design D1, D3, D4).

Zero ``httpx``/``h11``: every byte of ``RawWireRequest.raw_bytes`` reaches the
socket untouched, and every response is parsed permissively so the operator
sees what the server *actually* answered — including answers whose framing
contradicts their headers. Every call opens its own socket and closes it in
``finally``; sockets never return to any pool and are never reused afterwards.

The scope gate runs BEFORE any socket opens: an out-of-scope target raises
:class:`~pwnproxy.shared.wire.models.ScopeViolationError` without touching the
network. API/MCP layers translate it into their structured ``409`` verbatim.
"""

from __future__ import annotations

import asyncio
import contextlib
import time
from collections.abc import Callable

from pwnproxy.shared.wire._connections import open_connection_for_target
from pwnproxy.shared.wire._http1_parser import read_response
from pwnproxy.shared.wire.models import (
    REASON_OUT_OF_SCOPE,
    RawWirePairResult,
    RawWireRequest,
    RawWireResponse,
    RawWireTarget,
    ScopeViolationError,
)

#: ALPN offered by this client: it speaks HTTP/1.1 only, so pinning it keeps a
#: dual-capable server from answering ``h2`` on a connection we cannot frame.
ALPN = ("http/1.1",)

ScopeChecker = Callable[[str], bool]


def _elapsed_ms(started: float) -> float:
    return (time.monotonic() - started) * 1000.0


async def _close_writer(writer: asyncio.StreamWriter) -> None:
    """Close the dedicated socket, swallowing shutdown quirks (never reuse)."""
    writer.close()
    with contextlib.suppress(Exception):
        await writer.wait_closed()


class RawHttp1Client:
    """Sends exact raw bytes over one dedicated TCP/TLS socket per probe."""

    def __init__(
        self,
        scope_checker: ScopeChecker,
        *,
        ssl_insecure: bool = False,
        upstream_proxy: str | None = None,
    ) -> None:
        """Args:
            scope_checker: ``url -> bool``, compatible with
                ``ScopeConfig.is_in_scope`` (``pwnproxy/services/session``).
                Mandatory: there is no way to construct a client without it.
            ssl_insecure: disables TLS verification (same semantics as the
                proxy's ``--ssl-insecure``).
            upstream_proxy: ``host:port`` of a forwarding proxy; https targets
                then travel through a CONNECT tunnel with TLS inside it.
        """
        self._scope_checker = scope_checker
        self._ssl_insecure = ssl_insecure
        self._upstream_proxy = upstream_proxy

    # -- public API ---------------------------------------------------------

    async def send_single(
        self, target: RawWireTarget, request: RawWireRequest
    ) -> RawWireResponse:
        """One request, one dedicated socket: connect, probe, close."""
        self._enforce_scope(target)
        started = time.monotonic()
        try:
            reader, writer = await self._open(target, request.connect_timeout_s)
        except TimeoutError:
            return RawWireResponse(
                None, [], b"", 0.0, _elapsed_ms(started), timed_out_stage="connect"
            )
        try:
            return await self._exchange(reader, writer, request, started)
        finally:
            await _close_writer(writer)

    async def send_pair(
        self,
        target: RawWireTarget,
        first: RawWireRequest,
        second: RawWireRequest,
        pause_ms: int = 0,
    ) -> RawWirePairResult:
        """Two requests over ONE dedicated socket (keep-alive pair, design D1).

        A, optional pause, B burst. ``connection_reused`` is true when both
        responses were captured in order on that socket; a server that splits
        or mis-sequences the pair shows up as mismatching responses, never as
        an exception. The socket is closed when the pair finishes and never
        handed to another probe.
        """
        self._enforce_scope(target)
        started = time.monotonic()
        try:
            reader, writer = await self._open(target, first.connect_timeout_s)
        except TimeoutError:
            empty = RawWireResponse(
                None, [], b"", 0.0, _elapsed_ms(started), timed_out_stage="connect"
            )
            return RawWirePairResult(empty, empty, False)
        try:
            writer.write(first.raw_bytes)
            await writer.drain()
            t_first_write = time.monotonic()
            first_response = await read_response(
                reader, t_first_write + first.read_timeout_s, t_first_write
            )
            if pause_ms > 0:
                await asyncio.sleep(pause_ms / 1000.0)
            second_response = self._empty_response(started)
            connection_reused = False
            try:
                writer.write(second.raw_bytes)
                await writer.drain()
            except (ConnectionError, OSError):
                pass  # peer refused to keep the socket: reported, not raised
            else:
                t_second_write = time.monotonic()
                second_read = await read_response(
                    reader, t_second_write + second.read_timeout_s, t_second_write
                )
                second_response = self._to_response(second_read, started)
                connection_reused = (
                    first_response.status_code is not None
                    and second_response.status_code is not None
                )
            return RawWirePairResult(
                self._to_response(first_response, started),
                second_response,
                connection_reused,
            )
        finally:
            await _close_writer(writer)

    # -- internals ------------------------------------------------------------

    def _enforce_scope(self, target: RawWireTarget) -> None:
        """The mandatory gate (D3): runs before ANY socket is opened."""
        url = target.url
        if not self._scope_checker(url):
            raise ScopeViolationError(target_url=url, reason=REASON_OUT_OF_SCOPE)

    async def _open(
        self, target: RawWireTarget, connect_timeout_s: float
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        return await open_connection_for_target(
            target,
            ssl_insecure=self._ssl_insecure,
            alpn=ALPN,
            upstream_proxy=self._upstream_proxy,
            connect_timeout_s=connect_timeout_s,
        )

    @staticmethod
    def _empty_response(started: float) -> RawWireResponse:
        return RawWireResponse(None, [], b"", 0.0, _elapsed_ms(started))

    @staticmethod
    def _to_response(
        read_result,
        started: float,
        *,
        early_response_detected: bool = False,
        bytes_written: int = 0,
    ) -> RawWireResponse:
        return RawWireResponse(
            read_result.status_code,
            read_result.headers,
            read_result.body,
            read_result.ttfb_ms,
            _elapsed_ms(started),
            early_response_detected=early_response_detected,
            timed_out_stage="read" if read_result.timed_out else None,
            bytes_written=bytes_written,
        )

    async def _exchange(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        request: RawWireRequest,
        started: float,
    ) -> RawWireResponse:
        """Write phase (with the CL.0 canary when asked) + read phase."""
        raw = request.raw_bytes
        canary = (
            request.detect_early_response
            and request.pause_offset is not None
            and request.pause_ms > 0
        )
        if not canary:
            writer.write(raw)
            await writer.drain()
            t_write = time.monotonic()
            read = await read_response(reader, t_write + request.read_timeout_s, t_write)
            return self._to_response(read, started)

        offset = max(0, min(request.pause_offset or 0, len(raw)))
        prefix = raw[:offset]
        withheld = raw[offset:]
        writer.write(prefix)
        await writer.drain()
        t_write = time.monotonic()

        # Watch for an answer while the body stays withheld (CL.0 canary).
        read_task = asyncio.ensure_future(
            read_response(reader, t_write + request.read_timeout_s, t_write)
        )
        pause_task = asyncio.ensure_future(asyncio.sleep(request.pause_ms / 1000.0))
        done, _ = await asyncio.wait(
            {read_task, pause_task},
            timeout=request.pause_ms / 1000.0,
            return_when=asyncio.FIRST_COMPLETED,
        )
        # The pause is over either way: drop the sleeper, keep the read alive.
        pause_task.cancel()
        early = read_task in done and not read_task.cancelled() and read_task.exception() is None

        extra_written = 0
        if not (early and request.abort_on_early_response):
            tail = request.filler_bytes if request.filler_bytes else withheld
            if tail:
                writer.write(tail)
                await writer.drain()
                extra_written = len(tail)
        read_result = await read_task
        return self._to_response(
            read_result,
            started,
            early_response_detected=early,
            bytes_written=extra_written,
        )
