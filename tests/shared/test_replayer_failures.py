"""Failure accounting on :class:`RequestReplayer`.

Requests that got no response (network error, timeout, request that could not
be built) are counted apart from ``requests_sent``; an HTTP response of any
status is not a failure and a cancellation neither counts nor is swallowed.
Only the exception *type* is kept: exception messages may carry the URL or
secrets.
"""

from __future__ import annotations

import asyncio
import contextlib

import httpx
import pytest

from pwnproxy.shared.scan.params import InjectionPoint
from pwnproxy.shared.scan.replayer import RequestReplayer


def _point(**overrides) -> InjectionPoint:
    fields = dict(
        name="q", value="1", location="query", flow_id="f1", method="GET",
        url="http://127.0.0.1:9/page?q=1", host="127.0.0.1", path="/page",
        original_headers={}, original_body=None,
    )
    fields.update(overrides)
    return InjectionPoint(**fields)


def _replayer_with(transport) -> RequestReplayer:
    replayer = RequestReplayer()
    replayer._client = httpx.AsyncClient(transport=transport, verify=False)
    return replayer


class _DeadTransport(httpx.AsyncBaseTransport):
    def __init__(self, exc: Exception):
        self._exc = exc

    async def handle_async_request(self, request):
        raise self._exc


class _StatusTransport(httpx.AsyncBaseTransport):
    def __init__(self, status: int):
        self._status = status

    async def handle_async_request(self, request):
        return httpx.Response(self._status, text="error", request=request)


async def _wait_headers(reader, writer, ready: asyncio.Event) -> None:
    try:
        await reader.readuntil(b"\r\n\r\n")
        ready.set()
        await reader.read()
    except Exception:
        pass
    finally:
        writer.close()
        with contextlib.suppress(Exception):
            await writer.wait_closed()


def test_http_error_status_is_not_a_failure():
    replayer = _replayer_with(_StatusTransport(503))

    async def scenario():
        resp = await replayer.replay(_point(), "x", timeout=2.0)
        return resp.status_code, replayer.requests_sent, replayer.requests_failed, \
            replayer.last_failure_type

    assert asyncio.run(scenario()) == (503, 1, 0, None)


def test_network_failure_counts_sent_and_failed_with_the_exception_type():
    replayer = _replayer_with(_DeadTransport(httpx.ConnectError("secret-url")))

    async def scenario():
        resp = await replayer.replay(_point(), "x", timeout=2.0)
        return resp, replayer.requests_sent, replayer.requests_failed, \
            replayer.last_failure_type

    assert asyncio.run(scenario()) == (None, 1, 1, "ConnectError")


def test_timeout_counts_failed_and_keeps_only_the_type():
    async def scenario():
        ready = asyncio.Event()

        async def handle(reader, writer):
            await _wait_headers(reader, writer, ready)

        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        replayer = RequestReplayer()
        try:
            point = _point(url=f"http://127.0.0.1:{port}/page?q=1&token=TOPSECRET")
            resp = await replayer.replay(point, "x", timeout=0.2)
            await ready.wait()
            return (
                resp,
                replayer.requests_sent,
                replayer.requests_failed,
                replayer.requests_answered,
                replayer.last_failure_type,
            )
        finally:
            await replayer.close()
            server.close()
            await server.wait_closed()

    assert asyncio.run(scenario()) == (None, 1, 1, 0, "ReadTimeout")


def test_unbuildable_request_counts_failed_and_not_sent():
    replayer = _replayer_with(_StatusTransport(200))
    point = _point(
        location="body",
        method="POST",
        original_headers={"Content-Type": "application/json"},
        original_body='{"a": 1}',
        json_path=("missing",),
    )

    async def scenario():
        resp = await replayer.replay(point, "x", timeout=2.0)
        return resp, replayer.requests_sent, replayer.requests_failed, \
            replayer.requests_answered, replayer.last_failure_type

    assert asyncio.run(scenario()) == (None, 0, 1, 0, "ValueError")


def test_send_clean_failure_counts_failed():
    replayer = _replayer_with(_DeadTransport(httpx.ConnectError("refused")))

    async def scenario():
        resp = await replayer.send_clean(_point(), timeout=2.0)
        return resp, replayer.requests_sent, replayer.requests_failed, \
            replayer.last_failure_type

    assert asyncio.run(scenario()) == (None, 1, 1, "ConnectError")


def test_send_clean_unbuildable_request_is_failed_not_sent():
    replayer = _replayer_with(_StatusTransport(200))
    point = _point(url="http://[::1")

    async def scenario():
        resp = await replayer.send_clean(point, timeout=2.0)
        return resp, replayer.requests_sent, replayer.requests_failed, \
            replayer.last_failure_type

    assert asyncio.run(scenario()) == (None, 0, 1, "InvalidURL")


def test_send_clean_success_counts_answered():
    replayer = _replayer_with(_StatusTransport(200))

    async def scenario():
        resp = await replayer.send_clean(_point(), timeout=2.0)
        return resp.status_code, replayer.requests_sent, replayer.requests_failed, \
            replayer.requests_answered

    assert asyncio.run(scenario()) == (200, 1, 0, 1)


def test_take_reads_and_resets_the_failure_state():
    replayer = RequestReplayer()
    replayer._requests_failed = 2
    replayer._requests_answered = 3
    replayer._last_failure_type = "ReadTimeout"

    assert replayer.take_requests_failed() == 2
    assert replayer.take_requests_failed() == 0
    assert replayer.take_requests_answered() == 3
    assert replayer.take_requests_answered() == 0
    assert replayer.take_last_failure_type() == "ReadTimeout"
    assert replayer.take_last_failure_type() is None
    assert (replayer.requests_failed, replayer.last_failure_type) == (0, None)


def test_cancellation_is_not_counted_and_propagates():
    async def scenario():
        ready = asyncio.Event()

        async def handle(reader, writer):
            await _wait_headers(reader, writer, ready)

        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        replayer = RequestReplayer()
        try:
            point = _point(url=f"http://127.0.0.1:{port}/page?q=1")
            task = asyncio.create_task(replayer.replay(point, "x", timeout=10.0))
            await asyncio.wait_for(ready.wait(), timeout=2.0)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            return (
                replayer.requests_sent,
                replayer.requests_failed,
                replayer.last_failure_type,
                replayer.requests_answered,
            )
        finally:
            await replayer.close()
            server.close()
            await server.wait_closed()

    assert asyncio.run(scenario()) == (1, 0, None, 0)
