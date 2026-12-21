"""Per-request timeout enforcement in ``RequestReplayer``.

``httpx.AsyncClient.send()`` has no ``timeout`` keyword, so the replayer must
carry the timeout on the request's ``timeout`` extension; otherwise httpx
silently falls back to the client default (30 s) and a hung target holds the
stage way past its wave budget.
"""

import asyncio
import contextlib
import time

import httpx
import pytest

from pwnproxy.shared.scan.params import InjectionPoint
from pwnproxy.shared.scan.replayer import RequestReplayer


def _point(url: str = "http://t.com/page?q=1", host: str = "t.com") -> InjectionPoint:
    return InjectionPoint(
        name="q",
        value="1",
        location="query",
        flow_id="f1",
        method="GET",
        url=url,
        host=host,
        path="/page",
        original_headers={},
        original_body=None,
    )


def _replayer_with_transport(handler):
    """RequestReplayer whose AsyncClient uses ``handler`` (also returns the
    replaced client so the test can close it)."""
    replayer = RequestReplayer()
    replaced = replayer._client
    replayer._client = httpx.AsyncClient(
        verify=False,
        follow_redirects=False,
        timeout=httpx.Timeout(30.0),
        transport=httpx.MockTransport(handler),
    )
    return replayer, replaced


@pytest.mark.asyncio
async def test_replay_applies_timeout_as_request_extension():
    """``replay(point, payload, timeout=1.25)`` sets the timeout extension that
    httpx reads per request (all four phases 1.25 s, not the 30 s default)."""
    seen: list[object] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.extensions.get("timeout"))
        return httpx.Response(200, text="ok")

    replayer, replaced = _replayer_with_transport(handler)
    try:
        resp = await replayer.replay(_point(), "x", timeout=1.25)
    finally:
        await replayer.close()
        await replaced.aclose()

    assert resp is not None
    assert resp.status_code == 200
    assert seen == [{"connect": 1.25, "read": 1.25, "write": 1.25, "pool": 1.25}]


@pytest.mark.asyncio
async def test_replay_honours_short_timeout_against_slow_server():
    """A server that never answers within ``timeout=0.2`` yields ``None`` fast."""
    tasks: set[asyncio.Task] = set()

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.current_task()
        if task is not None:
            tasks.add(task)
        try:
            await reader.read(1024)
            await asyncio.sleep(1.5)
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            await writer.drain()
        except (ConnectionError, asyncio.CancelledError):
            pass
        finally:
            if task is not None:
                tasks.discard(task)
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    replayer = RequestReplayer()
    try:
        point = _point(url=f"http://127.0.0.1:{port}/page?q=1", host=f"127.0.0.1:{port}")
        start = time.monotonic()
        resp = await replayer.replay(point, "x", timeout=0.2)
        elapsed = time.monotonic() - start
    finally:
        await replayer.close()
        server.close()
        for task in list(tasks):
            task.cancel()
        if tasks:
            await asyncio.gather(*list(tasks), return_exceptions=True)

    assert resp is None
    assert elapsed < 1.0
