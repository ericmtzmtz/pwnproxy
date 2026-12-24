"""Raw HTTP/2 frame client over dedicated TLS connections (design D8).

Negotiates TLS ALPN ``["h2", "http/1.1"]`` and builds HEADERS/DATA frames so
``H2.CL`` (wrong content-length vs DATA) and ``H2.TE`` (transfer-coding for
downgrade) discrepancies reach the server verbatim — no ``httpx``, no
normalization. Headers ``h2`` would silently strip (connection-specific ones,
``transfer-encoding`` among them) ride a manual ``hyperframe``+``hpack``
conversation instead (design D8 fallback). Each probe owns its connection and
stream and closes with GOAWAY + socket close. When the server does not
negotiate ``h2``, the probe completes over the negotiated protocol and reports
``protocol="http/1.1"``: the downgrade itself is fingerprint data, not an error.

The scope gate runs BEFORE any socket opens (same rule as the HTTP/1.1 client).
"""

from __future__ import annotations

import asyncio
import contextlib
import time
from collections.abc import Callable, Sequence

import h2.config
import h2.connection
import h2.events
from h2.utilities import CONNECTION_HEADERS

from pwnproxy.shared.wire._connections import open_connection_for_target
from pwnproxy.shared.wire._h2_manual import MAX_FRAME_BYTES, run_conversation
from pwnproxy.shared.wire._http1_parser import read_response
from pwnproxy.shared.wire.models import (
    DEFAULT_PORTS,
    REASON_OUT_OF_SCOPE,
    RawWireResponse,
    RawWireTarget,
    ScopeViolationError,
)

#: ALPN offered by this client, in preference order.
ALPN = ("h2", "http/1.1")

ScopeChecker = Callable[[str], bool]


def _elapsed_ms(started: float) -> float:
    return (time.monotonic() - started) * 1000.0


def build_http1_request(target: RawWireTarget, headers: Sequence[tuple[str, str]], data: bytes) -> bytes:
    """Best-effort HTTP/1.1 completion of a probe when ALPN refused ``h2``.

    Pseudo-headers become the request line and ``Host``; regular headers pass
    through verbatim; ``data`` rides along with an honest ``Content-Length``.
    The discrepancy experiments live on the ``h2`` path — this fallback exists
    to *complete* the probe on the negotiated protocol and report the downgrade.
    """
    pseudo = dict(headers)
    method = pseudo.get(":method", "GET").upper()
    path = pseudo.get(":path", "/")
    authority = pseudo.get(":authority")
    if not authority:
        authority = target.host
        if target.port != DEFAULT_PORTS.get(target.scheme):
            authority = f"{authority}:{target.port}"
    lines = [f"{method} {path} HTTP/1.1", f"Host: {authority}"]
    lines += [f"{name}: {value}" for name, value in headers if not name.startswith(":")]
    if data:
        lines.append(f"Content-Length: {len(data)}")
    head = "\r\n".join(lines) + "\r\n\r\n"
    return head.encode("latin-1") + data


def _h2_strips_headers(headers: Sequence[tuple[str, str]]) -> bool:
    """True when ``h2`` would drop a header before it reaches the wire.

    ``h2`` 4.4 strips connection-specific fields (RFC 9113 §8.1.2.2 —
    ``transfer-encoding`` among them) from outbound HEADERS *without raising*
    (verified on 4.4.1: the HEADERS frame leaves without the field), and it
    refuses responses for streams it did not open — so an H2.TE probe takes
    the manual ``hyperframe``+``hpack`` conversation instead (design D8).
    """
    return any(
        name.lower().encode("latin-1") in CONNECTION_HEADERS for name, _ in headers
    )


async def _close_writer(writer: asyncio.StreamWriter) -> None:
    writer.close()
    with contextlib.suppress(Exception):
        await writer.wait_closed()


class RawH2Client:
    """Sends one raw HTTP/2 probe per dedicated TLS connection."""

    def __init__(
        self,
        scope_checker: ScopeChecker,
        *,
        ssl_insecure: bool = False,
        upstream_proxy: str | None = None,
    ) -> None:
        """Args mirror :class:`~pwnproxy.shared.wire.http1_client.RawHttp1Client`:
        mandatory scope checker, ``ssl_insecure`` from proxy config, optional
        ``host:port`` upstream proxy (CONNECT tunnel for https targets).
        """
        self._scope_checker = scope_checker
        self._ssl_insecure = ssl_insecure
        self._upstream_proxy = upstream_proxy

    async def send_probe(
        self,
        target: RawWireTarget,
        headers: Sequence[tuple[str, str]],
        data: bytes = b"",
        *,
        read_timeout_s: float = 5.0,
        connect_timeout_s: float = 5.0,
    ) -> RawWireResponse:
        """One H2.CL/H2.TE-style probe on its own connection and stream.

        ``headers`` carries the pseudo-headers (``:method``, ``:scheme``,
        ``:authority``, ``:path``) plus whatever discrepant regular headers the
        probe wants to test; ``data`` is the request body. The returned
        ``RawWireResponse`` reports ``protocol="h2"`` normally, or
        ``protocol="http/1.1"`` when the server refused ALPN ``h2``.
        """
        url = target.url
        if not self._scope_checker(url):
            raise ScopeViolationError(target_url=url, reason=REASON_OUT_OF_SCOPE)
        started = time.monotonic()
        try:
            reader, writer = await open_connection_for_target(
                target,
                ssl_insecure=self._ssl_insecure,
                alpn=ALPN,
                upstream_proxy=self._upstream_proxy,
                connect_timeout_s=connect_timeout_s,
            )
        except TimeoutError:
            return RawWireResponse(
                None, [], b"", 0.0, _elapsed_ms(started), timed_out_stage="connect"
            )
        try:
            ssl_object = writer.get_extra_info("ssl_object")
            negotiated = ssl_object.selected_alpn_protocol() if ssl_object else None
            if negotiated != "h2":
                return await self._probe_http1_fallback(
                    reader, writer, target, headers, data, started, read_timeout_s
                )
            return await self._probe_h2(reader, writer, headers, data, started, read_timeout_s)
        finally:
            await _close_writer(writer)

    # -- internals ------------------------------------------------------------

    async def _probe_http1_fallback(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        target: RawWireTarget,
        headers: Sequence[tuple[str, str]],
        data: bytes,
        started: float,
        read_timeout_s: float,
    ) -> RawWireResponse:
        request_bytes = build_http1_request(target, headers, data)
        writer.write(request_bytes)
        await writer.drain()
        t_write = time.monotonic()
        read = await read_response(reader, t_write + read_timeout_s, t_write)
        return RawWireResponse(
            read.status_code,
            read.headers,
            read.body,
            read.ttfb_ms,
            _elapsed_ms(started),
            timed_out_stage="read" if read.timed_out else None,
            protocol="http/1.1",
        )

    async def _probe_h2(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        headers: Sequence[tuple[str, str]],
        data: bytes,
        started: float,
        read_timeout_s: float,
    ) -> RawWireResponse:
        if _h2_strips_headers(headers):
            # H2.TE-style probe: h2 would silently strip the payload, so the
            # whole conversation rides hyperframe+hpack with zero normalization.
            exchange = await run_conversation(
                reader,
                writer,
                headers,
                data,
                started=started,
                read_timeout_s=read_timeout_s,
            )
            return RawWireResponse(
                exchange.status_code,
                exchange.headers,
                bytes(exchange.body),
                exchange.ttfb_ms,
                _elapsed_ms(started),
                timed_out_stage="read" if exchange.timed_out else None,
                protocol="h2",
            )
        connection = h2.connection.H2Connection(config=h2.config.H2Configuration(client_side=True))
        connection.initiate_connection()
        await self._flush(writer, connection.data_to_send())
        stream_id = 1
        connection.send_headers(stream_id, list(headers), end_stream=not data)
        for index in range(0, len(data), MAX_FRAME_BYTES):
            fragment = data[index : index + MAX_FRAME_BYTES]
            connection.send_data(
                stream_id, fragment, end_stream=index + MAX_FRAME_BYTES >= len(data)
            )
        await self._flush(writer, connection.data_to_send())

        status_code: int | None = None
        response_headers: list[tuple[str, str]] = []
        body = bytearray()
        ttfb_ms = 0.0
        finished = False
        timed_out = False
        deadline = time.monotonic() + read_timeout_s
        while not finished:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                break
            try:
                chunk = await asyncio.wait_for(reader.read(65_536), remaining)
            except TimeoutError:
                timed_out = True
                break
            if not chunk:
                break  # peer closed: keep what arrived
            if not ttfb_ms:
                ttfb_ms = _elapsed_ms(started)
            try:
                events = connection.receive_data(chunk)
            except Exception:
                # A hostile or malformed answer is evidence, not a crash: keep
                # what arrived and let the probe end on its deadline/EOF.
                events = []
            await self._flush(writer, connection.data_to_send())
            for event in events:
                if isinstance(event, h2.events.ResponseReceived):
                    # h2 emits header names/values as BYTES: decode per the
                    # latin-1 convention the HTTP/1.1 parser uses.
                    decoded = [
                        (name.decode("latin-1"), value.decode("latin-1"))
                        for name, value in event.headers
                    ]
                    received = dict(decoded)
                    raw_status = received.get(":status", "")
                    status_code = int(raw_status) if raw_status.isdigit() else None
                    response_headers = decoded
                elif isinstance(event, h2.events.DataReceived):
                    body += event.data
                    connection.acknowledge_received_data(
                        event.flow_controlled_length, event.stream_id
                    )
                elif isinstance(
                    event,
                    (
                        h2.events.StreamEnded,
                        h2.events.StreamReset,
                        h2.events.ConnectionTerminated,
                    ),
                ):
                    finished = True
        # Closing with GOAWAY + socket close belongs to every probe (D8).
        with contextlib.suppress(Exception):
            connection.close_connection()
            await self._flush(writer, connection.data_to_send())
        return RawWireResponse(
            status_code,
            response_headers,
            bytes(body),
            ttfb_ms,
            _elapsed_ms(started),
            timed_out_stage="read" if timed_out else None,
            protocol="h2",
        )

    @staticmethod
    async def _flush(writer: asyncio.StreamWriter, data: bytes) -> None:
        if data:
            writer.write(data)
            await writer.drain()
