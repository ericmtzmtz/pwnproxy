"""Session identification headers in the crawler worker.

The crawler subprocess sends its own requests (``Fetcher`` and
``fetch_robots``) and must carry the session's configured identification
headers on every request to an in-scope host, and nothing to an out-of-scope
host. A live ``scope.updated`` replaces the headers at once.

Real local HTTP server for the wire truth (the header the server actually
received), real ``ScopeConfig``, real ``Fetcher`` — no mocks of the piece
under test. The provider is reset after every test.
"""

from __future__ import annotations

import asyncio

import pytest

from pwnproxy.services.crawler.crawler_worker import CrawlerWorker
from pwnproxy.services.crawler.fetcher import Fetcher, fetch_robots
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
            "in_scope": ["127.0.0.1:*"] if in_scope is None else in_scope,
            "out_of_scope": [],
            "request_headers": dict(HEADERS if headers is None else headers),
        }
    )


class _Server:
    """A tiny raw-socket HTTP server that records the request headers it sees."""

    def __init__(self) -> None:
        self.requests: list[dict[str, str]] = []
        self._server: asyncio.AbstractServer | None = None

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            data = await reader.readuntil(b"\r\n\r\n")
        except (asyncio.IncompleteReadError, ConnectionError):
            writer.close()
            return
        lines = data.decode("latin-1").split("\r\n")
        headers: dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                name, value = line.split(":", 1)
                headers[name.strip().lower()] = value.strip()
        self.requests.append(headers)
        body = b"User-agent: *\nDisallow: /admin\n" if lines[0].split(" ")[1] == "/robots.txt" else b"ok"
        writer.write(
            b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(body)).encode()
            + b"\r\nConnection: close\r\n\r\n" + body
        )
        await writer.drain()
        writer.close()

    async def start(self) -> int:
        self._server = await asyncio.start_server(self.handle, "127.0.0.1", 0)
        return int(self._server.sockets[0].getsockname()[1])

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()


@pytest.mark.asyncio
class TestFetcherSessionHeaders:
    async def test_fetch_sends_the_header_to_an_in_scope_host(self):
        server = _Server()
        port = await server.start()
        set_session_headers_provider(lambda: _scope())
        fetcher = Fetcher(rate_limit=100.0, verify=False)
        await fetcher.start()
        try:
            flow = await fetcher.fetch(f"http://127.0.0.1:{port}/page")
        finally:
            await fetcher.stop()
            await server.stop()

        assert flow is not None
        assert server.requests[0]["x-bugcrowd-username"] == HEADERS["X-Bugcrowd-Username"]

    async def test_probe_sends_the_header_to_an_in_scope_host(self):
        server = _Server()
        port = await server.start()
        set_session_headers_provider(lambda: _scope())
        fetcher = Fetcher(rate_limit=100.0, verify=False)
        await fetcher.start()
        try:
            result = await fetcher.probe(f"http://127.0.0.1:{port}/probe")
        finally:
            await fetcher.stop()
            await server.stop()

        assert result is not None and result[0] == 200
        assert server.requests[0]["x-bugcrowd-username"] == HEADERS["X-Bugcrowd-Username"]

    async def test_fetch_robots_sends_the_header_to_an_in_scope_host(self):
        server = _Server()
        port = await server.start()
        set_session_headers_provider(lambda: _scope())
        try:
            text = await fetch_robots(f"http://127.0.0.1:{port}/anything", verify=False)
        finally:
            await server.stop()

        assert text is not None and "Disallow: /admin" in text
        assert server.requests[0]["x-bugcrowd-username"] == HEADERS["X-Bugcrowd-Username"]

    async def test_out_of_scope_host_does_not_get_the_header(self):
        server = _Server()
        port = await server.start()
        # Scope only allows a different host, so 127.0.0.1 is out of scope.
        set_session_headers_provider(lambda: _scope(in_scope=["*.example.test"]))
        fetcher = Fetcher(rate_limit=100.0, verify=False)
        await fetcher.start()
        try:
            flow = await fetcher.fetch(f"http://127.0.0.1:{port}/page")
        finally:
            await fetcher.stop()
            await server.stop()

        assert flow is not None
        assert "x-bugcrowd-username" not in server.requests[0]

    async def test_live_scope_updated_changes_the_header(self):
        server = _Server()
        port = await server.start()
        scope = _scope()
        set_session_headers_provider(lambda: scope)
        fetcher = Fetcher(rate_limit=100.0, verify=False)
        await fetcher.start()
        try:
            await fetcher.fetch(f"http://127.0.0.1:{port}/one")
            # A live scope.updated replaces the live object's headers in place.
            scope.request_headers = {"X-Bugcrowd-Username": "second@bugcrowdninja.com"}
            await fetcher.fetch(f"http://127.0.0.1:{port}/two")
        finally:
            await fetcher.stop()
            await server.stop()

        assert server.requests[0]["x-bugcrowd-username"] == HEADERS["X-Bugcrowd-Username"]
        assert server.requests[1]["x-bugcrowd-username"] == "second@bugcrowdninja.com"


class TestCrawlerWorkerScopeUpdate:
    """``_on_parent_message`` must copy ``request_headers`` into the live scope."""

    def _worker(self) -> CrawlerWorker:
        import argparse

        ns = argparse.Namespace(db_path=":memory:", feed_port=0, ssl_insecure=True)
        worker = CrawlerWorker(ns)
        return worker

    def test_scope_updated_copies_request_headers(self):
        worker = self._worker()
        worker._scope = ScopeConfig({"enabled": True, "in_scope": ["*.example.test"], "request_headers": {}})
        worker._on_parent_message(
            "scope.updated",
            {
                "enabled": True,
                "in_scope": ["*.example.test"],
                "out_of_scope": [],
                "request_headers": dict(HEADERS),
            },
        )
        assert worker._scope.request_headers == HEADERS
