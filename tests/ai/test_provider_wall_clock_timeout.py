"""Wall-clock timeout for ``Provider._post`` (``providers/base.py``).

httpx resets its read timeout every time *any* byte arrives, including
keep-alive bytes that carry no progress. DeepSeek documents sending empty
keep-alive lines for up to 10 minutes during long inferences, so a plain
httpx ``timeout=`` never fires while those bytes keep dripping. ``_post``
must therefore enforce a real wall-clock deadline around the whole call
and surface it as the same ``LLMTimeout`` httpx timeouts already produce.
"""
import asyncio
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager

import httpx
import pytest

from pwnproxy.ai.llm.errors import LLMTimeout
from pwnproxy.ai.llm.models import LLMMessage, LLMRequest
from pwnproxy.ai.llm.providers.openai import OpenAIProvider

BODY = b'{"choices":[{"message":{"content":"ok"},"finish_reason":"stop"}],"usage":{}}'
TIMEOUT_S = 1.5
# The deadline is 1.5s; allow scheduling overhead but nowhere near the
# 12s the keep-alive drip would take to finish with the old httpx-only
# timeout.
MIN_ELAPSED_S = 1.4
MAX_ELAPSED_S = 2.5

Handler = Callable[[asyncio.StreamReader, asyncio.StreamWriter], Awaitable[None]]


async def _silent(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    """Accept the request, then never write a byte back."""
    try:
        await reader.readuntil(b"\r\n\r\n")
        await asyncio.sleep(30)
    except Exception:
        pass
    finally:
        writer.close()


async def _keepalive_drip(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    """Send one keep-alive chunk per second for 12s, then the real body."""
    try:
        await reader.readuntil(b"\r\n\r\n")
        writer.write(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
            b"Transfer-Encoding: chunked\r\n\r\n"
        )
        await writer.drain()
        for _ in range(12):
            await asyncio.sleep(1)
            writer.write(b"1\r\n\n\r\n")
            await writer.drain()
        writer.write(b"%x\r\n" % len(BODY) + BODY + b"\r\n0\r\n\r\n")
        await writer.drain()
    except Exception:
        pass
    finally:
        writer.close()


@asynccontextmanager
async def _local_server(handler: Handler) -> AsyncIterator[str]:
    """Serve *handler* on an ephemeral localhost port; yield its base URL."""
    tasks: set[asyncio.Task[None]] = set()

    async def tracked(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.current_task()
        assert task is not None
        tasks.add(task)
        try:
            await handler(reader, writer)
        finally:
            tasks.discard(task)

    server = await asyncio.start_server(tracked, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.close()
        for task in list(tasks):
            task.cancel()
        await server.wait_closed()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)


async def _generate_expecting_timeout(base_url: str) -> float:
    """POST one chat completion; return elapsed seconds when LLMTimeout fires."""
    provider = OpenAIProvider(base_url=base_url, timeout_s=TIMEOUT_S)
    request = LLMRequest(messages=[LLMMessage(role="user", content="hello")])
    start = time.monotonic()
    with pytest.raises(LLMTimeout):
        async with httpx.AsyncClient() as http:
            await provider.generate(request, http)
    return time.monotonic() - start


class TestWallClockTimeout:
    @pytest.mark.asyncio
    async def test_silent_server_times_out(self):
        async with _local_server(_silent) as base_url:
            elapsed = await _generate_expecting_timeout(base_url)
        assert MIN_ELAPSED_S <= elapsed < MAX_ELAPSED_S

    @pytest.mark.asyncio
    async def test_keepalive_drip_times_out_at_wall_clock_limit(self):
        # Regression: with only httpx's read timeout, each 1s keep-alive
        # byte resets the deadline and the call succeeds after ~12s
        # instead of raising LLMTimeout at ~1.5s.
        async with _local_server(_keepalive_drip) as base_url:
            elapsed = await _generate_expecting_timeout(base_url)
        assert MIN_ELAPSED_S <= elapsed < MAX_ELAPSED_S
