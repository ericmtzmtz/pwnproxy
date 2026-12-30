"""The API client seam of the MCP package: token, transport, singleton.

Split out of ``server.py`` (which only wires the tool families): everything
that talks to the REST API from here lives in this module. ``server.py``
re-exports these names and owns the ``_client`` global its ``configure``
tool and the test fixtures patch, so ``server.get_client`` wraps
:func:`get_client` here instead of the families importing this module's
singleton directly.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import httpx

# Default API location. This package is standalone (its only requirements are
# `mcp` and `httpx`), so it cannot import `pwnproxy.shared.ports`; keep these two
# numbers in sync with DEFAULT_API_PORT there. The guard
# `tests/architecture/test_ports.py` fails if the old ports come back.
DEFAULT_API_PORT = 17171
DEFAULT_API_BASE = f"http://127.0.0.1:{DEFAULT_API_PORT}/api/v1"

API_BASE = os.environ.get("PUBLIC_API_BASE", DEFAULT_API_BASE)
SESSION_NAME = os.environ.get("PWNPROXY_SESSION")
TIMEOUT = 30.0

#: File that holds the ``agent`` token (same name the server uses).
MCP_TOKEN_FILE = "mcp-token"

#: Environment variable that overrides the token from the file (CI): holds the
#: same ``agent`` token the server accepts as ``PWNPROXY_MCP_TOKEN``.
TOKEN_ENV = "PWNPROXY_MCP_TOKEN"

#: Environment variable the MCP never reads: it carries a ``full``-scope token.
#: Its presence only enriches the ``401`` explanation (it says it is ignored);
#: its value is never logged nor published.
FULL_TOKEN_ENV = "PWNPROXY_API_TOKEN"


def config_dir() -> Path:
    """Return the pwnproxy config dir: ``PWNPROXY_CONFIG_DIR`` or ``~/.pwnproxy``."""
    return Path(os.environ.get("PWNPROXY_CONFIG_DIR") or Path.home() / ".pwnproxy")


def token_file() -> Path:
    """Return the path of the agent token file (``<config_dir>/mcp-token``)."""
    return config_dir() / MCP_TOKEN_FILE


def read_agent_token() -> str | None:
    """Return the agent token: ``PWNPROXY_MCP_TOKEN`` if set, else the file, else ``None``.

    ``PWNPROXY_API_TOKEN`` (``full`` scope) is **never** read: when it is the only
    token present there is no agent token and the request goes out unauthenticated
    (``GET /api/v1/health`` still works; anything else answers ``401``/``503``).
    Read on every call (not at import) so ``configure`` and the tests see the
    current environment, and so a rotated file is picked up by the next client.
    An unreadable file counts as "no token": the API then answers ``503``/``401``
    and :func:`unauthorized_message` explains what to do.
    """
    env_token = (os.environ.get(TOKEN_ENV) or "").strip()
    if env_token:
        return env_token
    try:
        return token_file().read_text(encoding="utf-8").strip() or None
    except OSError:
        return None


def auth_headers() -> dict[str, str]:
    """Return ``{"Authorization": "Bearer <agent token>"}``, or ``{}`` without one."""
    token = read_agent_token()
    return {"Authorization": f"Bearer {token}"} if token else {}


def unauthorized_message() -> str:
    """Return the explanation of a ``401``, naming the file, the env var and the command.

    When ``PWNPROXY_API_TOKEN`` is defined the message also says the MCP ignores
    it (it carries a ``full``-scope token). No token value appears in the text.
    """
    message = (
        "401 Unauthorized — the API rejected the token. The MCP uses the agent token "
        f"in {token_file()}; run 'pwnproxy api token --scope agent' to see it (or set "
        f"{TOKEN_ENV} to provide it directly)."
    )
    if (os.environ.get(FULL_TOKEN_ENV) or "").strip():
        message += (
            f" Note: {FULL_TOKEN_ENV} is ignored by the MCP (full scope); set "
            f"{TOKEN_ENV} or use {token_file()} instead."
        )
    return message


class MCPApiClient:
    def __init__(self, base_url: str = API_BASE, session: str | None = SESSION_NAME):
        headers = auth_headers()
        if session:
            headers["X-Pwnproxy-Session"] = session
        self._client = httpx.AsyncClient(
            base_url=base_url,
            headers=headers,
            timeout=httpx.Timeout(TIMEOUT),
        )

    async def close(self):
        await self._client.aclose()

    def _refresh_agent_token(self) -> bool:
        """Re-read the agent token and adopt it if it changed.

        Returns ``True`` when a new token was installed in the client's default
        headers (the token was rotated after this client was built), ``False``
        when there is no token or it is the same one already in use.
        """
        token = read_agent_token()
        if not token:
            return False
        wanted = f"Bearer {token}"
        if self._client.headers.get("Authorization") == wanted:
            return False
        self._client.headers["Authorization"] = wanted
        return True

    async def _request(self, method: str, path: str, **kwargs) -> Any:
        try:
            resp = await self._client.request(method, path, **kwargs)
            if resp.status_code == 401 and self._refresh_agent_token():
                # The token was rotated after this client was built: retry ONCE
                # with the freshly read one. A second 401 falls through to the
                # usual explanation, so a bad token never loops.
                resp = await self._client.request(method, path, **kwargs)
            if resp.status_code == 204:
                return {"ok": True}
            if resp.status_code == 401:
                return {"error": unauthorized_message(), "status_code": 401}
            if resp.status_code >= 400:
                try:
                    detail = resp.json().get("detail", resp.text)
                except Exception:
                    detail = resp.text
                # A `422` is `{"field", "message"}`: publish it as JSON instead of
                # a Python repr, so the agent reads the server's own words.
                if not isinstance(detail, str):
                    detail = json.dumps(detail, default=str)
                return {"error": detail, "status_code": resp.status_code}
            return resp.json()
        except httpx.ConnectError:
            return {"error": "Connection refused — is pwnproxy API running?", "status_code": 0}
        except httpx.TimeoutException:
            return {"error": f"Request timed out after {TIMEOUT}s", "status_code": 0}
        except Exception as e:
            return {"error": str(e), "status_code": 0}

    def get(self, path: str, **kwargs):
        return self._request("GET", path, **kwargs)

    def post(self, path: str, **kwargs):
        return self._request("POST", path, **kwargs)

    def patch(self, path: str, **kwargs):
        """``PATCH``: the partial write of the plugin-configuration contract.

        Settings and collection items are written with ``PATCH`` on purpose
        (design D5): the missing keys are left untouched, so a client never has
        to resend —and therefore never has to be able to read— a secret.
        """
        return self._request("PATCH", path, **kwargs)

    def put(self, path: str, **kwargs):
        return self._request("PUT", path, **kwargs)

    def delete(self, path: str, **kwargs):
        return self._request("DELETE", path, **kwargs)


_client: MCPApiClient | None = None


def get_client() -> MCPApiClient:
    global _client
    if _client is None:
        _client = MCPApiClient()
    return _client


def _ok(data: Any) -> str:
    return json.dumps(data, indent=2, default=str)


def set_client(client: MCPApiClient | None) -> None:
    """Replace the module singleton (``server._handle_configure`` keeps both in sync)."""
    global _client
    _client = client
