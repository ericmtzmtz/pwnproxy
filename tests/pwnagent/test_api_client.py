"""Tests for :class:`InProcessAgentApi` (Lote B2).

The contract under test: in-memory ASGI dispatch, the agent token re-read on
every call and sent as ``Authorization: Bearer``, JSON parsed (text when not
JSON), a clear ``503`` when no agent token exists, the ``full`` token never
used as a fallback, and the token value never visible in ``repr``.
"""

from __future__ import annotations

import pytest
from fastapi import FastAPI, Request
from fastapi.responses import PlainTextResponse

from pwnproxy.services.pwnagent.api_client import InProcessAgentApi
from pwnproxy.shared.api_token import AGENT_TOKEN_ENV, TOKEN_ENV

AGENT_TOKEN = "agent-token-for-tests-0123456789"


@pytest.fixture
def echo_app():
    """Minimal app: echoes the Authorization header and can answer text."""
    app = FastAPI()
    hits: list[str] = []

    @app.get("/api/v1/echo")
    async def echo(request: Request):
        hits.append(request.headers.get("authorization", ""))
        return {"authorization": request.headers.get("authorization")}

    @app.get("/api/v1/text")
    async def text():
        return PlainTextResponse("plain answer")

    return app, hits


class TestInProcessAgentApi:
    @pytest.mark.asyncio
    async def test_sends_agent_token_and_parses_json(self, echo_app):
        app, hits = echo_app
        api = InProcessAgentApi(app, token=lambda: AGENT_TOKEN)
        reply = await api.call("GET", "/api/v1/echo")
        assert reply.status == 200
        assert reply.data == {"authorization": f"Bearer {AGENT_TOKEN}"}
        assert hits == [f"Bearer {AGENT_TOKEN}"]
        await api.aclose()

    @pytest.mark.asyncio
    async def test_non_json_body_comes_back_as_text(self, echo_app):
        app, _hits = echo_app
        api = InProcessAgentApi(app, token=lambda: AGENT_TOKEN)
        reply = await api.call("GET", "/api/v1/text")
        assert reply.status == 200
        assert reply.data == "plain answer"
        await api.aclose()

    @pytest.mark.asyncio
    async def test_token_is_reread_on_every_call(self, echo_app):
        app, hits = echo_app
        current: list[str | None] = [None]
        api = InProcessAgentApi(app, token=lambda: current[0])

        missing = await api.call("GET", "/api/v1/echo")
        assert missing.status == 503
        assert hits == []  # nothing was dispatched without a token

        current[0] = AGENT_TOKEN
        present = await api.call("GET", "/api/v1/echo")
        assert present.status == 200
        assert hits == [f"Bearer {AGENT_TOKEN}"]
        await api.aclose()

    @pytest.mark.asyncio
    async def test_missing_agent_token_says_how_to_create_it(self, echo_app):
        app, _hits = echo_app
        api = InProcessAgentApi(app, token=lambda: None)
        reply = await api.call("GET", "/api/v1/echo")
        assert reply.status == 503
        assert "pwnproxy api token --scope agent" in reply.data["detail"]

    @pytest.mark.asyncio
    async def test_full_token_is_never_a_fallback(self, echo_app, tmp_path, monkeypatch):
        app, hits = echo_app
        # Only a full token exists (env) and the config dir has no agent file:
        # the default token reader must refuse instead of borrowing it.
        monkeypatch.setenv(TOKEN_ENV, "full-token-must-not-travel")
        monkeypatch.delenv(AGENT_TOKEN_ENV, raising=False)
        monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(tmp_path))
        api = InProcessAgentApi(app)
        reply = await api.call("GET", "/api/v1/echo")
        assert reply.status == 503
        assert hits == []
        assert "full-token-must-not-travel" not in repr(reply.data)
        await api.aclose()

    def test_repr_never_shows_the_token(self, echo_app):
        app, _hits = echo_app
        api = InProcessAgentApi(app, token=lambda: AGENT_TOKEN)
        assert AGENT_TOKEN not in repr(api)
