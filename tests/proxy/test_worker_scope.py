"""The worker scope arrives over the stdin control channel.

The first line (``scope.updated``) is read before anything opens, later
lines replace the scope on the live filter, and stdin ending before the
first line leaves the worker unannounced with the default scope.
"""

import argparse
import asyncio
import json
import os
import socket
import sys

import mitmproxy.connection as conn
import pytest
from mitmproxy import http

from pwnproxy.services.proxy.proxy_worker import BridgeRelay, ProxyWorker, _parse_args
from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.shared.flow_filter import FlowFilter
from pwnproxy.shared.parent_channel import ParentChannel


def _args(db_path: str) -> argparse.Namespace:
    ns = argparse.Namespace()
    ns.db_path = db_path
    ns.listen_host = "127.0.0.1"
    ns.listen_port = 0
    ns.ssl_insecure = True
    ns.upstream = None
    ns.capture_enabled = True
    ns.confdir = "~/.mitmproxy"
    return ns


def _scope_line(in_scope: list[str]) -> bytes:
    payload = {"topic": "scope.updated", "data": {"enabled": True, "in_scope": in_scope, "out_of_scope": []}}
    return (json.dumps(payload) + "\n").encode("utf-8")


def _pipe_with(lines: list[bytes]) -> tuple[int, int]:
    read_fd, write_fd = os.pipe()
    for line in lines:
        os.write(write_fd, line)
    return read_fd, write_fd


class TestWorkerScopeChannel:
    def test_default_scope_is_permissive(self):
        worker = ProxyWorker(_args("/nonexistent/traffic.db"))
        assert worker._flow_filter.allow("http://anything.com/x")

    @pytest.mark.asyncio
    async def test_initial_scope_arrives_as_first_channel_line(self):
        read_fd, write_fd = _pipe_with([_scope_line(["a.example.com"])])
        try:
            worker = ProxyWorker(_args("/nonexistent/traffic.db"))
            channel = ParentChannel(fd=read_fd)
            assert await worker.read_initial_scope(channel) is True
            assert worker._flow_filter.allow("http://a.example.com/x")
            assert not worker._flow_filter.allow("http://b.example.com/x")
        finally:
            os.close(write_fd)
            os.close(read_fd)

    @pytest.mark.asyncio
    async def test_stdin_ending_before_first_line_means_no_scope(self):
        read_fd, write_fd = _pipe_with([])
        os.close(write_fd)
        try:
            worker = ProxyWorker(_args("/nonexistent/traffic.db"))
            channel = ParentChannel(fd=read_fd)
            assert await worker.read_initial_scope(channel) is False
            assert worker._flow_filter.allow("http://anything.com/x")
        finally:
            os.close(read_fd)

    @pytest.mark.asyncio
    async def test_live_scope_lines_replace_the_filter_until_eof(self):
        read_fd, write_fd = _pipe_with(
            [_scope_line(["a.example.com"]), _scope_line(["b.example.com"])]
        )
        os.close(write_fd)
        try:
            worker = ProxyWorker(_args("/nonexistent/traffic.db"))
            channel = ParentChannel(fd=read_fd)
            await channel.run(worker._on_parent_message)
            assert not worker._flow_filter.allow("http://a.example.com/x")
            assert worker._flow_filter.allow("http://b.example.com/x")
        finally:
            os.close(read_fd)

    @pytest.mark.asyncio
    async def test_bridge_relay_publishes_once_per_request(self):
        """No ``request`` hook exists, so mitmproxy cannot double-publish:
        ``response`` and ``error`` are the only publications, one each."""

        class _RecordingBridge:
            def __init__(self):
                self.events: list[tuple[str, dict]] = []

            async def publish(self, topic, data):
                self.events.append((topic, data))

        bridge = _RecordingBridge()
        relay = BridgeRelay(bridge, FlowFilter(ScopeConfig()))
        assert not hasattr(relay, "request")

        client = conn.Client(peername=("127.0.0.1", 1234), sockname=("1.2.3.4", 5678))
        server = conn.Server(peername=("93.184.216.34", 443), address=("93.184.216.34", 443))
        flow = http.HTTPFlow(client, server)
        flow.request = http.Request.make("GET", "http://example.com/x")
        flow.response = http.Response.make(200, b"ok", {"content-type": "text/plain"})

        relay.response(flow)
        await asyncio.sleep(0)
        assert [topic for topic, _ in bridge.events] == ["proxy.flow"]
        assert bridge.events[0][1]["url"] == "http://example.com/x"

        relay.error(flow)
        await asyncio.sleep(0)
        assert [topic for topic, _ in bridge.events] == ["proxy.flow", "proxy.flow"]

    def test_failure_sentence_without_errno_probes_the_bind(self):
        """mitmproxy's listener can surface a bind error with errno None;
        the sentence then comes from a real bind attempt's errno."""
        blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        blocker.bind(("127.0.0.1", 0))
        blocker.listen(1)
        try:
            busy_port = blocker.getsockname()[1]
            ns = _args("/nonexistent/traffic.db")
            ns.listen_port = busy_port
            worker = ProxyWorker(ns)
            assert worker._failure_sentence(OSError("could not bind")) == (
                f"Port {busy_port} is already in use on 127.0.0.1. "
                "Close the program that uses it or choose another --proxy-port."
            )
        finally:
            blocker.close()

        ns = _args("/nonexistent/traffic.db")
        ns.listen_host = "10.9.9.9"
        worker = ProxyWorker(ns)
        assert worker._failure_sentence(OSError("could not bind")) == (
            "10.9.9.9 is not an address of this machine. Check --host."
        )

    def test_capture_flag_can_be_turned_off_from_the_cli(self, monkeypatch):
        """store_true with default=True could never turn capture off."""
        monkeypatch.setattr(sys, "argv", ["proxy_worker"])
        assert _parse_args().capture_enabled is True
        monkeypatch.setattr(sys, "argv", ["proxy_worker", "--capture-enabled"])
        assert _parse_args().capture_enabled is True
        monkeypatch.setattr(sys, "argv", ["proxy_worker", "--no-capture-enabled"])
        assert _parse_args().capture_enabled is False

    def test_auto_scan_flag_defaults_to_off(self, monkeypatch):
        monkeypatch.setattr(sys, "argv", ["proxy_worker"])
        assert _parse_args().auto_scan is False
        monkeypatch.setattr(sys, "argv", ["proxy_worker", "--auto-scan"])
        assert _parse_args().auto_scan is True
        monkeypatch.setattr(sys, "argv", ["proxy_worker", "--no-auto-scan"])
        assert _parse_args().auto_scan is False

    def test_auto_scan_arg_is_applied_to_the_filter_at_construction(self):
        ns = _args("/nonexistent/traffic.db")
        ns.auto_scan = True
        on = ProxyWorker(ns)
        off = ProxyWorker(_args("/nonexistent/traffic.db"))  # no attr -> off
        assert (on._flow_filter.auto_scan_enabled, off._flow_filter.auto_scan_enabled) == (
            True,
            False,
        )

    def test_auto_scan_updated_topic_toggles_the_live_filter(self):
        worker = ProxyWorker(_args("/nonexistent/traffic.db"))
        assert worker._flow_filter.auto_scan_enabled is False
        worker._on_parent_message("auto_scan.updated", {"enabled": True})
        assert worker._flow_filter.auto_scan_enabled is True
        worker._on_parent_message("auto_scan.updated", {"enabled": False})
        assert worker._flow_filter.auto_scan_enabled is False

    def test_capture_updated_topic_toggles_the_live_filter(self):
        worker = ProxyWorker(_args("/nonexistent/traffic.db"))
        assert worker._flow_filter.allow("http://anything.com/x")

        worker._on_parent_message("capture.updated", {"enabled": False})
        assert worker._flow_filter.allow("http://anything.com/x") is False

        worker._on_parent_message("capture.updated", {"enabled": True})
        assert worker._flow_filter.allow("http://anything.com/x")

    def test_worker_honours_capture_disabled_at_construction(self):
        ns = _args("/nonexistent/traffic.db")
        ns.capture_enabled = False
        worker = ProxyWorker(ns)
        assert worker._flow_filter.allow("http://anything.com/x") is False

    @pytest.mark.asyncio
    async def test_bridge_relay_publishes_nothing_while_capture_is_off(self):
        worker = ProxyWorker(_args("/nonexistent/traffic.db"))
        worker._on_parent_message("capture.updated", {"enabled": False})

        class _RecordingBridge:
            def __init__(self):
                self.events: list[tuple[str, dict]] = []

            async def publish(self, topic, data):
                self.events.append((topic, data))

        bridge = _RecordingBridge()
        relay = BridgeRelay(bridge, worker._flow_filter)
        client = conn.Client(peername=("127.0.0.1", 1234), sockname=("1.2.3.4", 5678))
        server = conn.Server(peername=("93.184.216.34", 443), address=("93.184.216.34", 443))
        flow = http.HTTPFlow(client, server)
        flow.request = http.Request.make("GET", "http://example.com/x")
        flow.response = http.Response.make(200, b"ok", {"content-type": "text/plain"})

        relay.response(flow)
        await asyncio.sleep(0)
        assert bridge.events == []

    def test_unknown_topic_leaves_the_filter_unchanged(self):
        worker = ProxyWorker(_args("/nonexistent/traffic.db"))
        worker._on_parent_message(
            "scope.updated",
            {"enabled": True, "in_scope": ["a.example.com"], "out_of_scope": []},
        )
        worker._on_parent_message(
            "something.else",
            {"enabled": True, "in_scope": ["b.example.com"], "out_of_scope": []},
        )
        assert worker._flow_filter.allow("http://a.example.com/x")
        assert not worker._flow_filter.allow("http://b.example.com/x")
