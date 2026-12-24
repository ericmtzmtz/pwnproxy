"""Socket establishment helpers shared by the raw wire clients (design D1).

Every helper opens a brand-new dedicated connection and hands it to the caller,
which owns closing it; nothing here ever returns a socket to a pool. Kept out
of the client modules so both the HTTP/1.1 and the HTTP/2 client stay small.
"""

from __future__ import annotations

import asyncio
import socket
import ssl
from urllib.parse import urlsplit

from pwnproxy.shared.wire.models import RawWireTarget

#: Bytes buffered per read; generous for response heads, bounded for memory.
STREAM_LIMIT_BYTES = 262_144


def build_ssl_context(*, ssl_insecure: bool, alpn: tuple[str, ...]) -> ssl.SSLContext:
    """Client TLS context honouring ``ssl_insecure`` from the proxy config.

    ``ssl_insecure=True`` disables hostname/certificate verification (same
    semantics as the crawler's ``--ssl-insecure``); otherwise the default
    trust store verifies. ALPN is pinned to what the caller can speak.
    """
    if ssl_insecure:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    else:
        context = ssl.create_default_context()
    context.set_alpn_protocols(list(alpn))
    return context


def parse_upstream_proxy(upstream_proxy: str) -> tuple[str, int]:
    """Parse ``host:port`` (optionally ``scheme://[user:pass@]host:port``).

    Credentials are accepted and dropped: the CONNECT tunnel they would need
    is out of scope for this change, but the parse must not choke on them.
    """
    if "://" in upstream_proxy:
        parts = urlsplit(upstream_proxy)
        host = parts.hostname or ""
        port = parts.port or 0
    else:
        host, _, port_text = upstream_proxy.rpartition(":")
        try:
            port = int(port_text)
        except ValueError:
            host, port = "", 0
    if not host or not port:
        raise ValueError(f"upstream_proxy must be host:port, got {upstream_proxy!r}")
    return host, port


def _blocking_connect_exchange(
    proxy_host: str,
    proxy_port: int,
    target: RawWireTarget,
    timeout_s: float,
) -> socket.socket:
    """Open TCP to the proxy and run the CONNECT handshake (blocking, threaded).

    The exchange is tiny and bounded; running it in a worker thread keeps the
    event loop free of blocking I/O without dragging ``start_tls`` (and its
    SNI limitations) into the tunnel path. The returned socket is non-blocking
    and ready for ``asyncio.open_connection(sock=...)`` with proper SNI.

    Raises:
        ConnectionError: when the proxy closes mid-handshake or answers with
            anything other than a 2xx status.
    """
    sock = socket.create_connection((proxy_host, proxy_port), timeout=timeout_s)
    try:
        authority = f"{target.host}:{target.port}"
        sock.sendall(f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode("ascii"))
        buffer = b""
        while b"\r\n\r\n" not in buffer:
            chunk = sock.recv(1)
            if not chunk:
                raise ConnectionError("upstream proxy closed the connection during CONNECT")
            buffer += chunk
        status_line = buffer.split(b"\r\n", 1)[0].decode("latin-1")
        pieces = status_line.split()
        code = int(pieces[1]) if len(pieces) > 1 and pieces[1].isdigit() else 0
        if not 200 <= code < 300:
            raise ConnectionError(f"upstream proxy refused CONNECT: {status_line}")
    except BaseException:
        sock.close()
        raise
    sock.setblocking(False)
    return sock


async def open_connection_for_target(
    target: RawWireTarget,
    *,
    ssl_insecure: bool,
    alpn: tuple[str, ...],
    upstream_proxy: str | None,
    connect_timeout_s: float,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """Return ``(reader, writer)`` over a fresh dedicated connection.

    - ``https`` target with ``upstream_proxy``: CONNECT tunnel, TLS handshake
      inside it (SNI = target host).
    - ``https`` target direct: TLS with SNI.
    - ``http`` target: plain TCP — direct, or to the proxy when one is
      configured (the operator's request line must then be absolute-form,
      standard forwarding-proxy semantics).

    Raises whatever ``open_connection`` raises (refusals, DNS, certificate
    verification); timeouts surface as ``asyncio.TimeoutError`` for the caller
    to report as ``timed_out_stage="connect"``. The whole establishment (TCP,
    CONNECT, TLS handshake included) is bounded by ``connect_timeout_s``.
    """
    return await asyncio.wait_for(
        _open_connection_impl(
            target,
            ssl_insecure=ssl_insecure,
            alpn=alpn,
            upstream_proxy=upstream_proxy,
            connect_timeout_s=connect_timeout_s,
        ),
        connect_timeout_s,
    )


async def _open_connection_impl(
    target: RawWireTarget,
    *,
    ssl_insecure: bool,
    alpn: tuple[str, ...],
    upstream_proxy: str | None,
    connect_timeout_s: float,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    if upstream_proxy and target.scheme == "https":
        proxy_host, proxy_port = parse_upstream_proxy(upstream_proxy)
        sock = await asyncio.wait_for(
            asyncio.to_thread(
                _blocking_connect_exchange, proxy_host, proxy_port, target, connect_timeout_s
            ),
            connect_timeout_s,
        )
        context = build_ssl_context(ssl_insecure=ssl_insecure, alpn=alpn)
        return await asyncio.open_connection(
            sock=sock, ssl=context, server_hostname=target.host, limit=STREAM_LIMIT_BYTES
        )
    if target.scheme == "https":
        context = build_ssl_context(ssl_insecure=ssl_insecure, alpn=alpn)
        return await asyncio.open_connection(
            target.host,
            target.port,
            ssl=context,
            server_hostname=target.host,
            limit=STREAM_LIMIT_BYTES,
        )
    if upstream_proxy:
        host, port = parse_upstream_proxy(upstream_proxy)
    else:
        host, port = target.host, target.port
    return await asyncio.open_connection(host, port, limit=STREAM_LIMIT_BYTES)
