"""Plugin wire bridge gates (task B.1, «Plugin bridge with rate limiting and
scope enforcement»): scope refusal opens no socket and spends no quota; bursts
beyond the limit raise ``WireRateLimitError`` naming the limit; in-scope
requests within the limit deliver their exact bytes; ``send_pair``/``send_h2``/
``check_framing`` honour both gates; rejected requests never count as sent.
"""

from __future__ import annotations

import asyncio
import contextlib
from unittest.mock import MagicMock

import pytest
import pytest_asyncio

from pwnproxy.plugins.core.base import PluginContext, PluginMetadata, PwnPlugin
from pwnproxy.plugins.core.loader import PluginLoader
from pwnproxy.plugins.core.wire_bridge import PluginWireClient, WireRateLimitError
from pwnproxy.shared.hooks import HookBus
from pwnproxy.shared.wire import (
    OBFUSCATED_TE_LINE,
    RawWireRequest,
    RawWireResponse,
    RawWireTarget,
    ScopeViolationError,
)

pytestmark = pytest.mark.asyncio

OK_RESPONSE = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
REJECT_RESPONSE = b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"
GET_REQUEST = RawWireRequest(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")


class LoopbackServer:
    """Records each connection's bytes. ``keyed`` answers per request head;
    ``pair`` answers every Content-Length-framed request until EOF."""

    def __init__(self, mode: str = "fixed", keyed=None) -> None:
        self.mode = mode
        self.keyed = keyed
        self.records: list[bytearray] = []
        self._server: asyncio.AbstractServer | None = None

    @property
    def port(self) -> int:
        assert self._server is not None
        return self._server.sockets[0].getsockname()[1]

    @property
    def connection_count(self) -> int:
        return len(self.records)

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0)

    async def _handle(self, reader, writer) -> None:
        record = bytearray()
        self.records.append(record)
        try:
            head = await reader.readuntil(b"\r\n\r\n")
            record.extend(head)
            if self.mode == "fixed":
                writer.write(OK_RESPONSE)
                await writer.drain()
            elif self.mode == "keyed" and self.keyed is not None:
                answer = self.keyed(bytes(head))
                if answer is not None:
                    writer.write(answer)
                    await writer.drain()
            elif self.mode == "pair":
                while True:
                    await self._drain(reader, record, _content_length(head))
                    writer.write(OK_RESPONSE)
                    await writer.drain()
                    try:
                        head = await reader.readuntil(b"\r\n\r\n")
                    except asyncio.IncompleteReadError:
                        return
                    record.extend(head)
            await self._drain(reader, record)
        except (ConnectionError, OSError, asyncio.IncompleteReadError):
            pass
        finally:
            with contextlib.suppress(Exception):
                writer.close()

    async def _drain(self, reader, record, limit: int | None = None) -> None:
        received = 0
        while limit is None or received < limit:
            chunk = await reader.read(65_536)
            if not chunk:
                return
            record.extend(chunk)
            received += len(chunk)


@pytest_asyncio.fixture
async def make_server():
    made = []
    async def _make(mode: str = "fixed", keyed=None) -> LoopbackServer:
        server = LoopbackServer(mode, keyed=keyed)
        await server.start()
        made.append(server)
        return server

    yield _make
    for server in made:
        server._server.close()
        with contextlib.suppress(Exception):
            await server._server.wait_closed()


def _content_length(head: bytes) -> int:
    for line in head.split(b"\r\n")[1:]:
        name, _, value = line.partition(b":")
        if name.strip().lower() == b"content-length":
            with contextlib.suppress(ValueError):
                return int(value.strip())
    return 0


def _client(server, *, allow: bool = True, **kwargs) -> PluginWireClient:
    return PluginWireClient(
        (lambda url: True) if allow else (lambda url: False),
        plugin_name=kwargs.pop("plugin_name", "test-plugin"),
        **kwargs,
    )


def _target(server: LoopbackServer) -> RawWireTarget:
    return RawWireTarget("http", "127.0.0.1", server.port)


async def test_out_of_scope_raises_without_socket_and_without_quota(make_server):
    server = await make_server()
    client = _client(server, allow=False)
    with pytest.raises(ScopeViolationError):
        await client.send_single(_target(server), GET_REQUEST)
    assert server.connection_count == 0
    assert client.sent_count == 0


async def test_scope_rejection_does_not_consume_rate_quota(make_server):
    server = await make_server()
    allowed = {"value": False}
    client = PluginWireClient(
        lambda url: allowed["value"], plugin_name="quotay", max_requests=1
    )
    with pytest.raises(ScopeViolationError):
        await client.send_single(_target(server), GET_REQUEST)
    # The rejected attempt left the window empty: the allowed request still goes.
    allowed["value"] = True
    response = await client.send_single(_target(server), GET_REQUEST)
    assert response.status_code == 200
    assert client.sent_count == 1


async def test_burst_beyond_limit_raises_naming_the_limit(make_server):
    server = await make_server()
    client = _client(server, max_requests=3, plugin_name="bursty")
    for _ in range(3):
        await client.send_single(_target(server), GET_REQUEST)
    with pytest.raises(WireRateLimitError) as excinfo:
        await client.send_single(_target(server), GET_REQUEST)
    message = str(excinfo.value)
    assert "bursty" in message
    assert "3" in message
    assert client.sent_count == 3
    assert server.connection_count == 3


async def test_sliding_window_frees_quota_after_the_window(make_server):
    server = await make_server()
    client = _client(server, max_requests=1, window_seconds=0.2, plugin_name="windowy")
    await client.send_single(_target(server), GET_REQUEST)
    with pytest.raises(WireRateLimitError):
        await client.send_single(_target(server), GET_REQUEST)
    await asyncio.sleep(0.25)
    response = await client.send_single(_target(server), GET_REQUEST)
    assert response.status_code == 200
    assert client.sent_count == 2


async def test_in_scope_request_delivers_exact_bytes(make_server):
    server = await make_server()
    client = _client(server)
    raw = b"POST /submit HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 999\r\n\r\nabc"
    response = await client.send_single(_target(server), RawWireRequest(raw))
    assert response.status_code == 200
    assert response.body == b"ok"
    assert bytes(server.records[0]) == raw
    assert client.sent_count == 1


async def test_pair_gates_and_one_socket(make_server):
    server = await make_server("pair")
    denied = _client(server, allow=False)
    with pytest.raises(ScopeViolationError):
        await denied.send_pair(_target(server), GET_REQUEST, GET_REQUEST)
    assert server.connection_count == 0
    assert denied.sent_count == 0
    throttled = _client(server, max_requests=1)
    with pytest.raises(WireRateLimitError):
        await throttled.send_pair(_target(server), GET_REQUEST, GET_REQUEST)
    assert server.connection_count == 0
    assert throttled.sent_count == 0
    client = _client(server)
    result = await client.send_pair(_target(server), GET_REQUEST, GET_REQUEST)
    assert result.connection_reused is True
    assert result.first.status_code == 200
    assert result.second.status_code == 200
    assert client.sent_count == 2
    assert server.connection_count == 1


async def test_h2_respects_scope_gate():
    client = _client(None, allow=False)
    target = RawWireTarget("https", "outside.example", 443)
    with pytest.raises(ScopeViolationError):
        await client.send_h2(target, [(":method", "GET"), (":path", "/")])
    assert client.sent_count == 0


async def test_h2_burst_beyond_limit_is_rejected_before_connecting():
    client = _client(None, max_requests=1, plugin_name="h2y")
    attempts: list[str] = []

    async def fake_probe(target, headers, data=b"", **kwargs):
        attempts.append(target.url)
        return RawWireResponse(200, [], b"", 0.0, 0.0)

    client._h2.send_probe = fake_probe
    headers = [(":method", "GET"), (":path", "/")]
    target = RawWireTarget("https", "127.0.0.1", 8443)
    await client.send_h2(target, headers)
    with pytest.raises(WireRateLimitError):
        await client.send_h2(target, headers)
    assert attempts == ["https://127.0.0.1:8443"]
    assert client.sent_count == 1


async def test_framing_gates(make_server):
    server = await make_server()
    denied = _client(server, allow=False)
    with pytest.raises(ScopeViolationError):
        await denied.check_framing(_target(server))
    assert server.connection_count == 0
    assert denied.sent_count == 0
    throttled = _client(server, max_requests=1)
    with pytest.raises(WireRateLimitError):
        await throttled.check_framing(_target(server))
    assert server.connection_count == 0
    assert throttled.sent_count == 0


async def test_framing_records_divergent_acceptance_and_counts_two(make_server):
    def keyed(head: bytes):
        # Accept the obfuscated variant, reject the control: discrepant parser.
        if OBFUSCATED_TE_LINE.encode() in head:
            return OK_RESPONSE
        return REJECT_RESPONSE

    server = await make_server("keyed", keyed=keyed)
    client = _client(server)
    result = await client.check_framing(_target(server))
    assert result.divergent is True
    assert result.obfuscated.status_code == 200
    assert result.control.status_code == 400
    assert client.sent_count == 2
    assert server.connection_count == 2


async def test_context_defaults_keep_wire_client_none():
    assert PluginContext().wire_client is None


async def test_loader_injects_wire_client_from_session_manager():
    """load_builtin wires a PluginWireClient reading the live scope."""
    scope = MagicMock()
    scope.is_in_scope.return_value = True
    session_manager = MagicMock()
    session_manager.get_scope.return_value = scope
    session_manager.proxy_config.ssl_insecure = True
    session_manager.proxy_config.upstream = None

    loader = PluginLoader(hook_bus=HookBus())
    loader._session_manager = session_manager

    class SimplePlugin(PwnPlugin):
        pass

    plugin = SimplePlugin(metadata=PluginMetadata(name="wired-plugin", version="0.1.0"))
    await loader.load_builtin(plugin)
    wire = plugin.context.wire_client
    assert isinstance(wire, PluginWireClient)
    assert wire.plugin_name == "wired-plugin"
    assert wire._scope_checker("http://x/") is True
    scope.is_in_scope.assert_called_with("http://x/")