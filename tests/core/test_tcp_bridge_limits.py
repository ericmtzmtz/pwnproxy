"""Bridge limits: a large or broken event loses only itself."""

import asyncio
import contextlib
import json
import logging
import time

import pytest

from pwnproxy.shared.bus.transports.tcp_bridge import (
    BRIDGE_LINE_LIMIT,
    TcpBridgeClient,
    TcpBridgeServer,
)

_LOGGER_NAME = "pwnproxy.shared.bus.transports.tcp_bridge"


async def _wait_until(predicate, *, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        await asyncio.sleep(0.02)
    raise AssertionError("condition was not met within the timeout")


@pytest.mark.asyncio
async def test_event_with_two_escaped_1mib_bodies_arrives_intact(caplog):
    """Two 1 MiB bodies of NUL bytes expand to ~12.6 MB on the wire and must
    still arrive whole: the default 64 KiB readline limit would lose them."""
    received = []
    server = TcpBridgeServer()
    port = await server.start()
    client = TcpBridgeClient(
        host="127.0.0.1", port=port, on_event=lambda t, d: received.append((t, d))
    )
    try:
        with caplog.at_level(logging.WARNING, logger=_LOGGER_NAME):
            await client.start()
            await _wait_until(lambda: server.clients == 1)
            body = "\x00" * (1024 * 1024)
            data = {"request_body": body, "response_body": body}
            await server.publish("finding.created", data)
            await _wait_until(lambda: received, timeout=10)
    finally:
        await client.stop()
        await server.stop()

    assert received == [("finding.created", data)]


@pytest.mark.asyncio
async def test_bad_lines_lose_only_themselves_on_the_same_connection(caplog):
    """An over-limit line, a non-JSON line, a line without topic and a
    raising callback each lose only their own event, with a warning, and
    the next event arrives over the very same connection."""
    connections = 0
    writers = []

    async def handle(reader, writer):
        nonlocal connections
        connections += 1
        writers.append(writer)
        with contextlib.suppress(asyncio.CancelledError, Exception):
            await reader.read()
        writer.close()

    raw_server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = raw_server.sockets[0].getsockname()[1]

    received = []

    def on_event(topic, data):
        if topic == "bad.callback":
            raise RuntimeError("synthetic callback failure")
        received.append((topic, data))

    client = TcpBridgeClient(host="127.0.0.1", port=port, on_event=on_event)
    try:
        with caplog.at_level(logging.WARNING, logger=_LOGGER_NAME):
            await client.start()
            await _wait_until(lambda: writers)

            writer = writers[0]
            long_line = b"x" * (BRIDGE_LINE_LIMIT + 1024 * 1024) + b"\n"
            lines = [
                long_line,
                b"this is not json\n",
                (json.dumps({"data": {"x": 1}}) + "\n").encode(),
                (
                    json.dumps({"topic": "bad.callback", "data": {"x": 2}}) + "\n"
                ).encode(),
                (
                    json.dumps({"topic": "good.final", "data": {"ok": True}}) + "\n"
                ).encode(),
            ]
            for line in lines:
                writer.write(line)
                await asyncio.wait_for(writer.drain(), timeout=10)

            await _wait_until(lambda: received, timeout=10)
    finally:
        await client.stop()
        raw_server.close()
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(raw_server.wait_closed(), timeout=2)
        for writer in writers:
            with contextlib.suppress(Exception):
                writer.close()

    assert connections == 1
    assert received == [("good.final", {"ok": True})]

    warnings = [
        record.getMessage()
        for record in caplog.records
        if record.name == _LOGGER_NAME and record.levelno == logging.WARNING
    ]
    assert any("over the bridge limit" in message for message in warnings), warnings
    assert any("malformed event line" in message for message in warnings), warnings
    assert any("without topic and data" in message for message in warnings), warnings
    assert any("callback failed" in message for message in warnings), warnings


@pytest.mark.asyncio
async def test_server_stop_with_connected_client_ends_promptly():
    """stop() closes the client writers first, so it cannot hang waiting
    for a handler that is blocked reading from a connected client."""
    server = TcpBridgeServer()
    port = await server.start()
    client = TcpBridgeClient(host="127.0.0.1", port=port, on_event=lambda t, d: None)
    await client.start()
    try:
        await _wait_until(lambda: server.clients == 1)
        started = time.monotonic()
        await asyncio.wait_for(server.stop(), timeout=3)
        elapsed = time.monotonic() - started
    finally:
        await client.stop()
        with contextlib.suppress(Exception):
            await server.stop()

    assert elapsed < 2
