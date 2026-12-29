"""In-process client for the local REST API, authenticated as ``agent``.

The specialist tools (``tools.py``) must go through the same REST routes as
the MCP server, because the scope and token gates live in the routers: a
``repeater_send`` or ``replay_flow`` against an out-of-scope host is refused
there, before any task row or connection exists. Calling a domain service
directly would skip that gate, so every tool calls the route instead — but
in memory, over ``httpx.ASGITransport``, because ``services/`` may not import
``transport/`` and the app therefore arrives as a parameter.

The token is the ``agent``-scoped one (``PWNPROXY_MCP_TOKEN`` or the
``mcp-token`` file), re-read on every call through
:mod:`pwnproxy.shared.api_token`. The ``full`` token is never used, not even
as a fallback: an agent that could act as ``full`` would bypass exactly the
gates this client exists to keep. When no agent token is configured the call
answers ``503`` with the command that creates one; the value itself never
appears in logs, ``repr``, errors or results.
"""

from __future__ import annotations

import os
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, Protocol

import httpx
from starlette.types import ASGIApp

from pwnproxy.shared.api_token import AGENT_TOKEN_ENV, SCOPE_AGENT, read_token

#: Fixed detail of the missing-agent-token answer (never carries the value).
MISSING_AGENT_TOKEN_DETAIL = (
    "No agent API token configured — create one with: pwnproxy api token --scope agent"
)

#: Base URL the ASGI transport dispatches against (never leaves the process).
_BASE_URL = "http://pwnproxy.local"


@dataclass(frozen=True)
class ApiReply:
    """One API answer: the HTTP status and the parsed body.

    ``data`` is the parsed JSON value when the body is JSON, the decoded text
    otherwise.
    """

    status: int
    data: Any


class AgentApi(Protocol):
    """The part of the local API the specialist tools may call."""

    async def call(
        self,
        method: str,
        path: str,
        *,
        params: Mapping[str, Any] | None = None,
        json: Any | None = None,
    ) -> ApiReply: ...


def _default_agent_token() -> str | None:
    """Return the configured agent token: env var first, then the token file.

    Mirrors the server side of :mod:`pwnproxy.shared.api_token`
    (``PWNPROXY_MCP_TOKEN`` is added as an ``agent`` token and never written
    to disk; otherwise the ``mcp-token`` file). The ``full`` token is never
    consulted.
    """
    env_token = (os.environ.get(AGENT_TOKEN_ENV) or "").strip()
    if env_token:
        return env_token
    return read_token(SCOPE_AGENT)


class InProcessAgentApi:
    """Calls the local API in memory with the agent-scoped token.

    Args:
        app: The FastAPI/Starlette application to dispatch against. It is a
            parameter (never imported from ``transport/``) so this layer
            stays free of the transport dependency.
        token: Callable returning the current agent token, consulted on
            every call so a rotation takes effect without rebuilding the
            client. Defaults to :func:`_default_agent_token`.
        timeout_s: Per-request timeout in seconds.
    """

    def __init__(
        self,
        app: ASGIApp,
        *,
        token: Callable[[], str | None] = _default_agent_token,
        timeout_s: float = 60.0,
    ) -> None:
        self._app = app
        self._token = token
        self._timeout_s = timeout_s
        self._client: httpx.AsyncClient | None = None

    def __repr__(self) -> str:
        # The token callable is deliberately not rendered: a caller-supplied
        # callable may close over the secret, and reprs end up in logs.
        return f"InProcessAgentApi(app={type(self._app).__name__}, timeout_s={self._timeout_s!r})"

    async def _get_client(self) -> httpx.AsyncClient:
        """Return the shared client, creating it inside the running loop."""
        if self._client is None:
            transport = httpx.ASGITransport(app=self._app, raise_app_exceptions=False)
            self._client = httpx.AsyncClient(
                transport=transport,
                base_url=_BASE_URL,
                timeout=self._timeout_s,
            )
        return self._client

    async def aclose(self) -> None:
        """Close the underlying client, if it was created."""
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    async def __aenter__(self) -> InProcessAgentApi:
        return self

    async def __aexit__(self, *exc_info: object) -> None:
        await self.aclose()

    async def call(
        self,
        method: str,
        path: str,
        *,
        params: Mapping[str, Any] | None = None,
        json: Any | None = None,
    ) -> ApiReply:
        """Send one request to the local API and return its parsed reply.

        ``path`` is used as given (the tools pass routes under ``/api/v1``).
        Without an agent token no request leaves the process: the reply is
        ``503`` with :data:`MISSING_AGENT_TOKEN_DETAIL`.
        """
        token = self._token()
        if not token:
            return ApiReply(status=503, data={"detail": MISSING_AGENT_TOKEN_DETAIL})
        client = await self._get_client()
        response = await client.request(
            method,
            path,
            params=dict(params) if params else None,
            json=json,
            headers={"Authorization": f"Bearer {token}"},
        )
        try:
            data: Any = response.json()
        except ValueError:
            data = response.text
        return ApiReply(status=response.status_code, data=data)


__all__ = [
    "MISSING_AGENT_TOKEN_DETAIL",
    "AgentApi",
    "ApiReply",
    "InProcessAgentApi",
]
