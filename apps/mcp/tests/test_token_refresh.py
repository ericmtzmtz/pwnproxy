"""MCP client recovery after the agent token is rotated (bug 1.0 #5).

``MCPApiClient`` reads the agent token when it is built. If the token is rotated
afterwards (``pwnproxy api token --scope agent`` rewrites ``mcp-token``), a
``401`` must make the client re-read the token the same way it does at startup
(``PWNPROXY_MCP_TOKEN`` first, the ``mcp-token`` file second) and retry the
call **once** with the fresh one. A token that is still rejected after the
single retry returns the usual ``401`` message — never a retry loop.

The API is an ``httpx.MockTransport`` behind the real :class:`MCPApiClient`, so
the ``Authorization`` headers asserted here are the ones the server builds.
"""

import json
import sys
from pathlib import Path

import httpx
import pytest

_REPO_ROOT = Path(__file__).resolve().parent.parent.parent.parent
_MCP_SRC = _REPO_ROOT / "apps/mcp/src"
for _p in (_REPO_ROOT, _MCP_SRC):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

STALE_TOKEN = "agent-token-stale-1111"
FRESH_TOKEN = "agent-token-fresh-2222"


class FakeTokenApi:
    """API behind ``httpx.MockTransport`` that only accepts ``valid`` tokens."""

    def __init__(self, valid: set[str]) -> None:
        self.valid = valid
        self.seen: list[dict[str, object]] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content) if request.content else None
        self.seen.append(
            {
                "method": request.method,
                "path": request.url.path,
                "body": body,
                "authorization": request.headers.get("Authorization"),
            }
        )
        token = (request.headers.get("Authorization") or "").removeprefix("Bearer ")
        if token not in self.valid:
            return httpx.Response(
                401, json={"detail": "Missing or invalid API token"}, request=request
            )
        return httpx.Response(200, json={"recovered": True}, request=request)

    def calls(self) -> list[tuple[object, object, object]]:
        return [(r["method"], r["path"], r["authorization"]) for r in self.seen]


@pytest.fixture(autouse=True)
def isolated_config(tmp_path, monkeypatch):
    """A temporary config dir: the real ``~/.pwnproxy`` is never touched."""
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(tmp_path))
    monkeypatch.delenv("PWNPROXY_API_TOKEN", raising=False)
    monkeypatch.delenv("PWNPROXY_MCP_TOKEN", raising=False)
    return tmp_path


def make_client(api: FakeTokenApi):
    from pwnproxy_mcp import server

    client = server.MCPApiClient(base_url="http://api.test/api/v1", session=None)
    client._client._transport = httpx.MockTransport(api.handler)
    return client


class TestRotatedTokenRetry:
    @pytest.mark.asyncio
    async def test_401_rereads_the_rotated_file_and_retries_once(self, isolated_config):
        token_file = isolated_config / "mcp-token"
        token_file.write_text(STALE_TOKEN, encoding="utf-8")
        api = FakeTokenApi({FRESH_TOKEN})
        client = make_client(api)
        token_file.write_text(FRESH_TOKEN, encoding="utf-8")

        result = await client.get("/whoami")

        assert (
            result,
            api.calls(),
            client._client.headers.get("Authorization"),
        ) == (
            {"recovered": True},
            [
                ("GET", "/api/v1/whoami", f"Bearer {STALE_TOKEN}"),
                ("GET", "/api/v1/whoami", f"Bearer {FRESH_TOKEN}"),
            ],
            f"Bearer {FRESH_TOKEN}",
        )
        await client.close()

    @pytest.mark.asyncio
    async def test_retry_rereads_the_env_var_before_the_file(self, isolated_config, monkeypatch):
        """The refresh follows the startup precedence: ``PWNPROXY_MCP_TOKEN`` wins."""
        (isolated_config / "mcp-token").write_text(STALE_TOKEN, encoding="utf-8")
        api = FakeTokenApi({FRESH_TOKEN})
        client = make_client(api)
        (isolated_config / "mcp-token").write_text("agent-token-file-ignored", encoding="utf-8")
        monkeypatch.setenv("PWNPROXY_MCP_TOKEN", FRESH_TOKEN)

        result = await client.get("/whoami")

        assert (result, api.calls()) == (
            {"recovered": True},
            [
                ("GET", "/api/v1/whoami", f"Bearer {STALE_TOKEN}"),
                ("GET", "/api/v1/whoami", f"Bearer {FRESH_TOKEN}"),
            ],
        )
        await client.close()

    @pytest.mark.asyncio
    async def test_post_body_is_resent_on_the_single_retry(self, isolated_config):
        token_file = isolated_config / "mcp-token"
        token_file.write_text(STALE_TOKEN, encoding="utf-8")
        api = FakeTokenApi({FRESH_TOKEN})
        client = make_client(api)
        token_file.write_text(FRESH_TOKEN, encoding="utf-8")

        result = await client.post("/scan", json={"url": "http://t/"})

        assert (
            result,
            api.calls(),
            [r["body"] for r in api.seen],
        ) == (
            {"recovered": True},
            [
                ("POST", "/api/v1/scan", f"Bearer {STALE_TOKEN}"),
                ("POST", "/api/v1/scan", f"Bearer {FRESH_TOKEN}"),
            ],
            [{"url": "http://t/"}, {"url": "http://t/"}],
        )
        await client.close()

    @pytest.mark.asyncio
    async def test_client_built_without_a_token_recovers_when_the_file_appears(
        self, isolated_config
    ):
        api = FakeTokenApi({FRESH_TOKEN})
        client = make_client(api)
        (isolated_config / "mcp-token").write_text(FRESH_TOKEN, encoding="utf-8")

        result = await client.get("/whoami")

        assert (result, api.calls()) == (
            {"recovered": True},
            [
                ("GET", "/api/v1/whoami", None),
                ("GET", "/api/v1/whoami", f"Bearer {FRESH_TOKEN}"),
            ],
        )
        await client.close()


class TestNoRetryLoop:
    @pytest.mark.asyncio
    async def test_unchanged_token_is_not_retried(self, isolated_config):
        token_file = isolated_config / "mcp-token"
        token_file.write_text(STALE_TOKEN, encoding="utf-8")
        api = FakeTokenApi(set())
        client = make_client(api)
        expected_error = (
            "401 Unauthorized — the API rejected the token. The MCP uses the agent token "
            f"in {token_file}; run 'pwnproxy api token --scope agent' to see it (or set "
            "PWNPROXY_MCP_TOKEN to provide it directly)."
        )

        result = await client.get("/whoami")

        assert (result, api.calls()) == (
            {"error": expected_error, "status_code": 401},
            [("GET", "/api/v1/whoami", f"Bearer {STALE_TOKEN}")],
        )
        await client.close()

    @pytest.mark.asyncio
    async def test_rotated_token_that_is_also_invalid_retries_exactly_once(self, isolated_config):
        token_file = isolated_config / "mcp-token"
        token_file.write_text(STALE_TOKEN, encoding="utf-8")
        api = FakeTokenApi(set())
        client = make_client(api)
        token_file.write_text(FRESH_TOKEN, encoding="utf-8")
        expected_error = (
            "401 Unauthorized — the API rejected the token. The MCP uses the agent token "
            f"in {token_file}; run 'pwnproxy api token --scope agent' to see it (or set "
            "PWNPROXY_MCP_TOKEN to provide it directly)."
        )

        result = await client.get("/whoami")

        assert (result, api.calls()) == (
            {"error": expected_error, "status_code": 401},
            [
                ("GET", "/api/v1/whoami", f"Bearer {STALE_TOKEN}"),
                ("GET", "/api/v1/whoami", f"Bearer {FRESH_TOKEN}"),
            ],
        )
        await client.close()
