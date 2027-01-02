"""Per-request gate for an outgoing ``httpx`` send (context-scoped).

The PwnAgent per-host request limit (``requests_per_host``) used to count
only the two request tools that call back into the API for one replay. The
background tools (a scan, a cartographer run, a plugin action) send from
inside the API process, so the tool cannot reserve their requests one by one.

This module lets the tool put a **gate** on the current asyncio context and
have every send of that context ask it first. The tool calls the API in the
same process (``httpx.ASGITransport``) and the task the API tracks with
``asyncio.create_task`` copies the context, so the gate set by the tool is
still visible inside the background job when it really sends to the target.

Nothing travels over the wire: there is no header and no query parameter. A
send with no gate set (the CLI, manual API use, any unrelated client) is not
counted at all, which is exactly the behaviour before the gate existed.

The gate raises :class:`HostRequestLimitReached` to refuse a request. It
derives from :class:`httpx.RequestError` so the existing ``except
httpx.HTTPError`` handlers of a sender treat it as a request that got no
response, never as a crash.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar, Token

import httpx

#: The gate a send asks for permission: ``url -> None`` (refuses by raising).
SendGate = Callable[[str], Awaitable[None]]


class HostRequestLimitReached(httpx.RequestError):
    """The run has no request left for this host: the send must not happen."""


#: The gate of the current context, or ``None`` when nothing is counting.
_gate: ContextVar[SendGate | None] = ContextVar("pwnproxy_send_gate", default=None)


@contextmanager
def use_send_gate(gate: SendGate | None) -> Iterator[None]:
    """Install *gate* on the current context for the duration of the block."""
    token: Token[SendGate | None] = _gate.set(gate)
    try:
        yield
    finally:
        _gate.reset(token)


async def on_request(request: httpx.Request) -> None:
    """``httpx`` request event hook: ask the context's gate before sending."""
    gate = _gate.get()
    if gate is None:
        return
    await gate(str(request.url))


def current_send_gate() -> SendGate | None:
    """The gate installed on the current context, or ``None`` (tests)."""
    return _gate.get()


__all__ = [
    "HostRequestLimitReached",
    "SendGate",
    "current_send_gate",
    "on_request",
    "use_send_gate",
]
