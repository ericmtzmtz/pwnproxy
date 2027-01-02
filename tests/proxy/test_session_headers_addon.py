"""The proxy worker's session identification headers addon.

Real ``mitmproxy.test.tflow`` flows, a real ``ScopeConfig`` wired through the
shared provider, and the real addon: no mock of the piece under test. The
provider is reset after every test.
"""

from __future__ import annotations

import argparse
import contextlib

import mitmproxy.connection as conn
import pytest
from mitmproxy import http
from mitmproxy.test import tflow

from pwnproxy.services.proxy.addons.session_headers import SessionHeadersAddon
from pwnproxy.services.proxy.proxy_worker import ProxyWorker
from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.shared.session_headers import set_session_headers_provider

HEADERS = {"X-Bugcrowd-Username": "me@bugcrowdninja.com"}


@pytest.fixture(autouse=True)
def _provider_reset():
    set_session_headers_provider(None)
    yield
    set_session_headers_provider(None)


def _scope(enabled: bool = True, in_scope: list[str] | None = None,
           headers: dict[str, str] | None = None) -> ScopeConfig:
    return ScopeConfig(
        {
            "enabled": enabled,
            "in_scope": ["*.example.test"] if in_scope is None else in_scope,
            "out_of_scope": [],
            "request_headers": dict(HEADERS if headers is None else headers),
        }
    )


def _flow(url: str = "https://app.example.test/x") -> http.HTTPFlow:
    """A real HTTPFlow whose connection host and Host header agree with *url*."""
    f = tflow.tflow()
    f.request.url = url
    host = url.split("://", 1)[1].split("/", 1)[0]
    f.request.headers["Host"] = host
    return f


class TestSessionHeadersAddon:
    def test_in_scope_sets_the_configured_headers(self):
        set_session_headers_provider(lambda: _scope())
        f = _flow()
        SessionHeadersAddon().request(f)
        assert f.request.headers["X-Bugcrowd-Username"] == HEADERS["X-Bugcrowd-Username"]

    def test_in_scope_replaces_an_existing_header_of_the_same_name(self):
        set_session_headers_provider(lambda: _scope())
        f = _flow()
        f.request.headers["x-bugcrowd-username"] = "someone-else"
        SessionHeadersAddon().request(f)
        pairs = [(k.lower(), v) for k, v in f.request.headers.items()
                 if k.lower() == "x-bugcrowd-username"]
        assert pairs == [("x-bugcrowd-username", HEADERS["X-Bugcrowd-Username"])]

    def test_out_of_scope_is_untouched(self):
        set_session_headers_provider(lambda: _scope())
        f = _flow("https://thirdparty.other.test/x")
        before = list(f.request.headers.items())
        SessionHeadersAddon().request(f)
        assert list(f.request.headers.items()) == before

    def test_host_spoof_in_scope_host_with_out_of_scope_destination(self):
        """Host says in scope but the connection goes to an out-of-scope host."""
        set_session_headers_provider(lambda: _scope())
        # Connection destination is out of scope (other.test), Host points at
        # the in-scope app.example.test.
        client = conn.Client(peername=("127.0.0.1", 1234), sockname=("1.2.3.4", 5678))
        server = conn.Server(peername=("93.184.216.34", 443), address=("93.184.216.34", 443))
        f = http.HTTPFlow(client, server)
        f.request = http.Request.make("GET", "https://other.test/x")
        f.request.headers["Host"] = "app.example.test"
        SessionHeadersAddon().request(f)
        assert f.request.headers.get("X-Bugcrowd-Username") is None

    def test_scope_disabled_is_untouched(self):
        set_session_headers_provider(lambda: _scope(enabled=False))
        f = _flow()
        before = list(f.request.headers.items())
        SessionHeadersAddon().request(f)
        assert list(f.request.headers.items()) == before


class TestProxyWorkerAddonOrder:
    """The worker's real ``start()`` must add the addon before relay/storage."""

    def _args(self, db_path: str) -> argparse.Namespace:
        ns = argparse.Namespace()
        ns.db_path = db_path
        ns.listen_host = "127.0.0.1"
        ns.listen_port = 0
        ns.ssl_insecure = True
        ns.upstream = None
        ns.capture_enabled = True
        ns.confdir = "~/.mitmproxy"
        return ns

    @pytest.mark.asyncio
    async def test_master_adds_session_headers_before_relay_and_storage(self, tmp_path):
        """The addon is added BEFORE BridgeRelay and StorageAddon, so the
        captured/stored flow shows the headers that were actually sent."""
        import mitmproxy

        from pwnproxy.services.proxy import proxy_worker as pw

        worker = ProxyWorker(self._args(str(tmp_path / "traffic.db")))
        orig_add = mitmproxy.addonmanager.AddonManager.add
        added: list[str] = []

        def _recording_add(self, *addons):
            for addon in addons:
                added.append(type(addon).__name__)
            return orig_add(self, *addons)

        # Seed the parent channel with a real first scope line and no live
        # reader, so start() builds the master and adds its addons without
        # touching stdin or running the proxy.
        async def _first(self):
            return ("scope.updated", {
                "enabled": True,
                "in_scope": ["*.example.test"],
                "out_of_scope": [],
            })

        async def _noop_run(self, _cb):
            return None

        orig_first = pw.ParentChannel.first
        orig_run = pw.ParentChannel.run
        pw.ParentChannel.first = _first
        pw.ParentChannel.run = _noop_run
        mitmproxy.addonmanager.AddonManager.add = _recording_add
        try:
            await worker.start()
        finally:
            mitmproxy.addonmanager.AddonManager.add = orig_add
            pw.ParentChannel.first = orig_first
            pw.ParentChannel.run = orig_run
            if worker._master is not None:
                with contextlib.suppress(Exception):
                    worker._master.shutdown()
            with contextlib.suppress(Exception):
                await worker._bridge.stop()

        assert added.index("SessionHeadersAddon") < added.index("BridgeRelay")
        assert added.index("SessionHeadersAddon") < added.index("StorageAddon")
