"""Requests that never got a response must not be reported as a clean scan.

End-to-end through real scanner plugins and local HTTP servers: a scanner whose
requests all fail (connection refused, connection cut before any response) is
reported ``status="failed"`` with the request count and last error *type*; a
scan where only some requests failed stays ``ran`` with ``requests_failed`` > 0
and an explanatory ``error``; HTTP 4xx/5xx answers are responses, not failures.
"""

from __future__ import annotations

import asyncio
import contextlib
from urllib.parse import parse_qs, urlparse

from pwnproxy.plugins.core.base import PluginContext
from pwnproxy.plugins.core.chain import chain_from_depth
from pwnproxy.plugins.scanners.command_injection.plugin import CommandInjectionScannerPlugin
from pwnproxy.plugins.scanners.sqli.payloads import get_time_payloads
from pwnproxy.plugins.scanners.sqli.plugin import SQLiScannerPlugin
from pwnproxy.plugins.scanners.sqli.scanner import SQLiScanner
from pwnproxy.plugins.scanners.xss.plugin import XSSScannerPlugin
from pwnproxy.shared.models import Flow
from pwnproxy.shared.scan.params import InjectionPoint
from pwnproxy.shared.scan.replayer import RequestReplayer
from pwnproxy.shared.scan.stages.sqli_stages import TimeBlindStage

from ._recording_http_server import RecordingHTTPServer


def _flow(url: str) -> Flow:
    return Flow(id="flow-1", method="GET", url=url, request_headers={}, request_body=None)


async def _xss_plugin() -> XSSScannerPlugin:
    plugin = XSSScannerPlugin()
    plugin.context = PluginContext(
        config={"depth": "fast", "evasion_level": "none", "manual_scan": False}
    )
    await plugin.on_load()
    return plugin


async def _command_injection_plugin() -> CommandInjectionScannerPlugin:
    plugin = CommandInjectionScannerPlugin()
    plugin.context = PluginContext(
        config={"depth": "fast", "evasion_level": "none", "manual_scan": False}
    )
    await plugin.on_load()
    return plugin


async def _drain(plugin, flow: Flow) -> list:
    findings = []
    async for finding in plugin.on_flow(flow):
        findings.append(finding)
    return findings


def _cut_responder(_request):
    raise ConnectionResetError("cut")


def test_closed_port_marks_scanner_failed():
    """A socket with nothing listening yields zero responses -> failed."""
    async def scenario():
        server = await RecordingHTTPServer().start()
        port = server.port
        await server.stop()
        plugin = await _command_injection_plugin()
        try:
            await _drain(plugin, _flow(f"http://127.0.0.1:{port}/search?q=1"))
            return plugin.take_coverage()
        finally:
            await plugin.on_unload()

    entry = asyncio.run(scenario())
    assert entry == {
        "scanner": "command-injection",
        "status": "failed",
        "points_total": 1,
        "points_truncated": 0,
        "requests_sent": 1,
        "requests_failed": 1,
        "points": [],
        "capped": False,
        "skip_reason": None,
        "error": "None of the 1 requests got a response (last error: ConnectError)",
    }


def test_server_that_always_cuts_the_connection_marks_scanner_failed():
    async def scenario():
        async with RecordingHTTPServer(responder=_cut_responder) as server:
            plugin = await _xss_plugin()
            try:
                await _drain(plugin, _flow(f"{server.base_url}/search?q=1"))
                return plugin.take_coverage()
            finally:
                await plugin.on_unload()

    entry = asyncio.run(scenario())
    assert entry == {
        "scanner": "xss",
        "status": "failed",
        "points_total": 1,
        "points_truncated": 0,
        "requests_sent": 2,
        "requests_failed": 2,
        "points": [],
        "capped": False,
        "skip_reason": None,
        "error": "None of the 2 requests got a response (last error: RemoteProtocolError)",
    }


def test_server_that_cuts_some_requests_stays_ran_with_exact_counts():
    calls: list = []

    def responder(request):
        calls.append(request)
        if len(calls) == 1:
            return 200, {"Content-Type": "text/plain; charset=utf-8"}, b"ok"
        raise ConnectionResetError("cut")

    async def scenario():
        async with RecordingHTTPServer(responder=responder) as server:
            plugin = await _xss_plugin()
            try:
                await _drain(plugin, _flow(f"{server.base_url}/search?q=1"))
                return plugin.take_coverage()
            finally:
                await plugin.on_unload()

    entry = asyncio.run(scenario())
    assert entry == {
        "scanner": "xss",
        "status": "ran",
        "points_total": 1,
        "points_truncated": 0,
        "requests_sent": 2,
        "requests_failed": 1,
        "points": [],
        "capped": False,
        "skip_reason": None,
        "error": "1 of 2 requests got no response (last error: RemoteProtocolError)",
    }
    assert len(calls) == 2


def test_500_responses_are_responses_not_failures():
    def responder(_request):
        return 500, {"Content-Type": "text/plain; charset=utf-8"}, b"server error"

    async def scenario():
        async with RecordingHTTPServer(responder=responder) as server:
            plugin = await _xss_plugin()
            try:
                await _drain(plugin, _flow(f"{server.base_url}/search?q=1"))
                return plugin.take_coverage()
            finally:
                await plugin.on_unload()

    entry = asyncio.run(scenario())
    assert entry == {
        "scanner": "xss",
        "status": "ran",
        "points_total": 1,
        "points_truncated": 0,
        "requests_sent": 2,
        "requests_failed": 0,
        "points": [],
        "capped": False,
        "skip_reason": None,
        "error": None,
    }


def test_two_flows_one_dead_one_healthy_stays_ran_with_scan_wide_counts():
    async def scenario():
        async with RecordingHTTPServer(responder=_cut_responder) as dead, \
                RecordingHTTPServer() as healthy:
            plugin = await _xss_plugin()
            try:
                await _drain(plugin, _flow(f"{dead.base_url}/search?q=1"))
                await _drain(plugin, _flow(f"{healthy.base_url}/search?q=1"))
                return plugin.take_coverage()
            finally:
                await plugin.on_unload()

    entry = asyncio.run(scenario())
    assert entry == {
        "scanner": "xss",
        "status": "ran",
        "points_total": 2,
        "points_truncated": 0,
        "requests_sent": 4,
        "requests_failed": 2,
        "points": [],
        "capped": False,
        "skip_reason": None,
        "error": "2 of 4 requests got no response (last error: RemoteProtocolError)",
    }


def test_unbuildable_request_counts_failed_not_sent():
    async def scenario():
        plugin = await _xss_plugin()
        try:
            point = InjectionPoint(
                name="missing",
                value="1",
                location="body",
                flow_id="flow-1",
                method="POST",
                url="http://127.0.0.1:1/search",
                host="127.0.0.1",
                path="/search",
                original_headers={"Content-Type": "application/json"},
                original_body='{"a": 1}',
                json_path=("missing",),
            )
            resp = await plugin._replayer.replay(point, "payload", timeout=1.0)
            assert resp is None
            plugin._accumulate_envelope_coverage([point])
            return plugin.take_coverage()
        finally:
            await plugin._replayer.close()

    entry = asyncio.run(scenario())
    assert entry == {
        "scanner": "xss",
        "status": "failed",
        "points_total": 1,
        "points_truncated": 0,
        "requests_sent": 0,
        "requests_failed": 1,
        "points": [],
        "capped": False,
        "skip_reason": None,
        "error": "None of the 1 requests got a response (last error: ValueError)",
    }


def test_a_new_scan_starts_clean_after_a_failed_one():
    cut = {"on": True}

    def responder(_request):
        if cut["on"]:
            raise ConnectionResetError("cut")
        return 200, {"Content-Type": "text/plain; charset=utf-8"}, b"ok"

    async def scenario():
        async with RecordingHTTPServer(responder=responder) as server:
            plugin = await _xss_plugin()
            try:
                flow = _flow(f"{server.base_url}/search?q=1")
                await _drain(plugin, flow)
                first = plugin.take_coverage()
                cut["on"] = False
                await _drain(plugin, flow)
                second = plugin.take_coverage()
                return first, second
            finally:
                await plugin.on_unload()

    first, second = asyncio.run(scenario())
    assert first == {
        "scanner": "xss",
        "status": "failed",
        "points_total": 1,
        "points_truncated": 0,
        "requests_sent": 2,
        "requests_failed": 2,
        "points": [],
        "capped": False,
        "skip_reason": None,
        "error": "None of the 2 requests got a response (last error: RemoteProtocolError)",
    }
    assert second == {
        "scanner": "xss",
        "status": "ran",
        "points_total": 1,
        "points_truncated": 0,
        "requests_sent": 2,
        "requests_failed": 0,
        "points": [],
        "capped": False,
        "skip_reason": None,
        "error": None,
    }


class _SlowSqliServer:
    """Local target that delays the time-based SQLi payloads like SLEEP would."""

    def __init__(self) -> None:
        self._server: asyncio.AbstractServer | None = None
        self.port = 0

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    async def __aenter__(self) -> _SlowSqliServer:
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self._server.sockets[0].getsockname()[1]
        return self

    async def __aexit__(self, *_exc) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()

    async def _handle(self, reader, writer) -> None:
        try:
            head = await reader.readuntil(b"\r\n\r\n")
            request_line = head.split(b"\r\n", 1)[0].decode("latin-1")
            target = request_line.split(" ")[1] if len(request_line.split(" ")) > 1 else ""
            values = " ".join(
                value
                for items in parse_qs(urlparse(target).query).values()
                for value in items
            )
            if "SLEEP(5)" in values:
                await asyncio.sleep(5.0)
            elif "SLEEP(3)" in values:
                await asyncio.sleep(3.0)
            body = b"ok"
            writer.write(
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: text/plain; charset=utf-8\r\n"
                b"Content-Length: 2\r\nConnection: close\r\n\r\n" + body
            )
            await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()


def test_time_based_scanner_keeps_the_finding_and_is_not_failed():
    """A slow-but-answering target is a useful scan, not a failed one."""
    async def scenario():
        async with _SlowSqliServer() as server:
            plugin = SQLiScannerPlugin()
            plugin._replayer = RequestReplayer()
            chain = chain_from_depth(
                [TimeBlindStage(plugin._replayer, get_time_payloads(), "none")],
                depth="standard",
            )
            plugin._scanner = SQLiScanner(chain, depth="standard")
            try:
                findings = await _drain(plugin, _flow(f"{server.base_url}/search?id=1"))
                return findings, plugin.take_coverage()
            finally:
                await plugin._replayer.close()

    findings, entry = asyncio.run(scenario())
    assert [(f.scanner, f.technique, f.confidence) for f in findings] == [
        ("sqli", "time-based-blind", "confirmed")
    ]
    assert entry == {
        "scanner": "sqli",
        "status": "ran",
        "points_total": 1,
        "points_truncated": 0,
        "requests_sent": 3,
        "requests_failed": 0,
        "points": [],
        "capped": False,
        "skip_reason": None,
        "error": None,
    }


def test_secret_in_the_url_never_reaches_the_error():
    secret = "TOPSECRET-TOKEN-123"

    async def scenario():
        async with RecordingHTTPServer(responder=_cut_responder) as server:
            plugin = await _xss_plugin()
            try:
                await _drain(plugin, _flow(f"{server.base_url}/search?token={secret}"))
                return plugin.take_coverage()
            finally:
                await plugin.on_unload()

    entry = asyncio.run(scenario())
    assert entry["error"] == (
        "None of the 2 requests got a response (last error: RemoteProtocolError)"
    )
    assert secret not in entry["error"]
