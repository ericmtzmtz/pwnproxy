"""HTTP contract of /api/v1/ai/agent-defaults (contract §4) and the role
``llm`` write validation (contract §0/§3).

Contract: ``openspec/changes/pwnagent-framework-gaps/contracts/role-models-api.md``
§0, §3 (rejections), §4. A config.toml is written to a temporary
``PWNPROXY_CONFIG_DIR`` (never the real one); the model list is served by a
``ModelCatalog`` with an ``httpx.MockTransport`` installed through
``app.state.model_catalog`` — no real network.
"""
from __future__ import annotations

import asyncio

import httpx
import pytest
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.ai.llm.model_catalog import ModelCatalog
from pwnproxy.services.agents.storage import AgentsStorage
from pwnproxy.shared.api_token import SCOPE_AGENT, write_token
from pwnproxy.transport.rest.app import app

OPENAI_KEY = "sk-or-secret-openai-1234567890"
ANTHROPIC_KEY = "sk-ant-secret-anthropic-1234567890"
AGENT_TOKEN = "test-agent-agent-defaults-token-0123456789"

FULL_CONFIG = f"""
[ai]
provider = "openai"

[ai.openai]
model = "qwen/qwen4-35b-a3b"
api_key = "{OPENAI_KEY}"
base_url = "https://openrouter.ai/api/v1"

[ai.anthropic]
model = "claude-x"
api_key = "{ANTHROPIC_KEY}"

[ai.ollama]
model = "llama3.2"
base_url = "http://127.0.0.1:11434"
"""

EMPTY_CONFIG = """
[ai]
provider = "openai"
"""


@pytest.fixture
def config_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(tmp_path))
    for var in (
        "PWNPROXY_AI_PROVIDER",
        "PWNPROXY_AI_FALLBACK_CHAIN",
        "PWNPROXY_AI_OPENAI_API_KEY",
        "PWNPROXY_AI_ANTHROPIC_API_KEY",
        "PWNPROXY_AI_OLLAMA_MODEL",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
    ):
        monkeypatch.delenv(var, raising=False)

    def write(content: str) -> str:
        (tmp_path / "config.toml").write_text(content, encoding="utf-8")
        return content

    return write


@pytest.fixture
def agent_headers(config_dir):
    write_token(SCOPE_AGENT, AGENT_TOKEN)
    return {"Authorization": f"Bearer {AGENT_TOKEN}"}


@pytest.fixture
def store(tmp_path):
    """A fresh ``agents.db`` behind ``app.state.agents_storage``."""
    engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'agents.db').as_posix()}")
    storage = AgentsStorage(engine)
    asyncio.run(storage.create_table())
    app.state.agents_storage = storage
    yield storage
    asyncio.run(engine.dispose())
    if hasattr(app.state, "agents_storage"):
        delattr(app.state, "agents_storage")


@pytest.fixture
def client(api_client, monkeypatch):
    def build(handler):
        monkeypatch.setattr(
            app.state,
            "model_catalog",
            ModelCatalog(transport=httpx.MockTransport(handler)),
            raising=False,
        )
        return api_client(app)

    return build


DEFAULTS = "/api/v1/ai/agent-defaults"


def _llm(provider=None, model=None, effort=None, thinking=None):
    return {"provider": provider, "model": model, "effort": effort, "thinking": thinking}


class TestAgentDefaultsRead:
    def test_defaults_with_nothing_saved_use_ai_config(self, config_dir, store, client):
        config_dir(FULL_CONFIG)
        with client(lambda r: httpx.Response(200, json={})) as c:
            response = c.get(DEFAULTS)
        assert (response.status_code, response.json()) == (
            200,
            {
                "llm": _llm(),
                "effective": _llm("openai", "qwen/qwen4-35b-a3b"),
                "sources": {
                    "model": "ai_config",
                    "effort": "none",
                    "thinking": "none",
                },
                "usable": True,
                "reason": None,
            },
        )

    def test_defaults_with_no_provider_configured_are_not_usable(
        self, config_dir, store, client
    ):
        config_dir(EMPTY_CONFIG)
        with client(lambda r: httpx.Response(200, json={})) as c:
            response = c.get(DEFAULTS)
        body = response.json()
        assert (body["llm"], body["usable"], body["reason"]) == (
            _llm(),
            False,
            "No API key configured",
        )

    def test_agent_token_may_read_defaults(self, config_dir, store, client, agent_headers):
        config_dir(FULL_CONFIG)
        with client(lambda r: httpx.Response(200, json={})) as c:
            response = c.get(DEFAULTS, headers=agent_headers)
        assert response.status_code == 200

    def test_effective_equals_the_model_route_of_an_all_default_role(
        self, config_dir, store, client
    ):
        """Contract §4: `effective` is what a role with everything on Default
        gets -- so it must match that role's `model_route` field by field."""
        config_dir(FULL_CONFIG.replace("base_url = \"https://openrouter.ai/api/v1\"",
                                        "base_url = \"https://openrouter.ai/api/v1\"\nreasoning_effort = \"low\""))
        with client(lambda r: httpx.Response(200, json={})) as c:
            defaults = c.get(DEFAULTS).json()
            created = c.post("/api/v1/agents", json={"key": "default-role", "name": "Default Role"})
            route = c.get("/api/v1/agents/default-role").json()["model_route"]
        assert created.status_code == 201
        assert (
            defaults["effective"],
            defaults["usable"],
            defaults["reason"],
            defaults["sources"],
        ) == (
            {
                "provider": route["provider"],
                "model": route["model"],
                "effort": route["effort"],
                "thinking": route["thinking"],
            },
            route["usable"],
            route["reason"],
            route["sources"],
        )
        assert defaults["effective"] == _llm("openai", "qwen/qwen4-35b-a3b", "low")

    def test_effective_equals_the_role_route_with_stored_defaults(
        self, config_dir, store, client
    ):
        config_dir(FULL_CONFIG)
        with client(lambda r: httpx.Response(200, json={})) as c:
            c.put(DEFAULTS, json=_llm("anthropic", "claude-x", "low", None))
            defaults = c.get(DEFAULTS).json()
            c.post("/api/v1/agents", json={"key": "default-role", "name": "Default Role"})
            route = c.get("/api/v1/agents/default-role").json()["model_route"]
        assert (defaults["effective"], defaults["sources"], defaults["usable"]) == (
            {
                "provider": route["provider"],
                "model": route["model"],
                "effort": route["effort"],
                "thinking": route["thinking"],
            },
            route["sources"],
            route["usable"],
        )
        assert defaults["effective"] == _llm("anthropic", "claude-x", "low")

    def test_effective_with_no_provider_configured_matches_the_role_route(
        self, config_dir, store, client
    ):
        config_dir(EMPTY_CONFIG)
        with client(lambda r: httpx.Response(200, json={})) as c:
            defaults = c.get(DEFAULTS).json()
            c.post("/api/v1/agents", json={"key": "default-role", "name": "Default Role"})
            route = c.get("/api/v1/agents/default-role").json()["model_route"]
        assert (
            defaults["usable"],
            defaults["reason"],
            route["usable"],
            route["reason"],
        ) == (False, route["reason"], False, "No API key configured")
        assert defaults["usable"] == route["usable"]
        assert defaults["reason"] == route["reason"]


class TestAgentDefaultsWrite:
    def test_put_saves_and_answers_the_get_shape(self, config_dir, store, client):
        config_dir(FULL_CONFIG)
        with client(lambda r: httpx.Response(200, json={})) as c:
            put = c.put(DEFAULTS, json=_llm("anthropic", "claude-x", "low", None))
            get = c.get(DEFAULTS)
        assert (put.status_code, put.json()) == (
            200,
            {
                "llm": _llm("anthropic", "claude-x", "low"),
                "effective": _llm("anthropic", "claude-x", "low"),
                "sources": {
                    "model": "agent_default",
                    "effort": "agent_default",
                    "thinking": "none",
                },
                "usable": True,
                "reason": None,
            },
        )
        assert get.json() == put.json()

    def test_put_all_null_clears_back_to_ai_config(self, config_dir, store, client):
        config_dir(FULL_CONFIG)
        with client(lambda r: httpx.Response(200, json={})) as c:
            c.put(DEFAULTS, json=_llm("anthropic", "claude-x", "low"))
            cleared = c.put(DEFAULTS, json=_llm())
        assert cleared.json()["llm"] == _llm()
        assert cleared.json()["effective"] == _llm("openai", "qwen/qwen4-35b-a3b")

    def test_put_needs_full_scope(self, config_dir, store, client, agent_headers):
        config_dir(FULL_CONFIG)
        with client(lambda r: httpx.Response(200, json={})) as c:
            response = c.put(DEFAULTS, json=_llm(), headers=agent_headers)
        assert (response.status_code, response.json()) == (
            403,
            {"detail": "This token does not grant access to this resource"},
        )

    def test_put_incomplete_model_is_contract_422(self, config_dir, store, client):
        config_dir(FULL_CONFIG)
        with client(lambda r: httpx.Response(200, json={})) as c:
            response = c.put(DEFAULTS, json=_llm(provider="openai"))
        assert response.status_code == 422
        assert response.json()["detail"]["reason"] == "incomplete_model"
        assert set(response.json()["detail"]) == {"reason", "field", "message"}

    def test_put_conflicting_reasoning_is_contract_422(self, config_dir, store, client):
        config_dir(FULL_CONFIG)
        with client(lambda r: httpx.Response(200, json={})) as c:
            response = c.put(
                DEFAULTS,
                json=_llm("anthropic", "claude-x", "high", "off"),
            )
        assert (response.status_code, response.json()["detail"]["reason"]) == (
            422,
            "conflicting_reasoning",
        )

    def test_put_unsupported_value_is_contract_422(self, config_dir, store, client):
        config_dir(FULL_CONFIG)

        def handler(request: httpx.Request) -> httpx.Response:
            # OpenRouter-shaped list: `supported_parameters` without
            # `reasoning_effort` publishes effort support "no".
            return httpx.Response(
                200,
                json={
                    "object": "list",
                    "data": [
                        {
                            "id": "vendor/model-a",
                            "name": "Model A",
                            "supported_parameters": ["tools"],
                        }
                    ],
                },
            )

        with client(handler) as c:
            warm = c.get("/api/v1/ai/providers/openai/models")  # warm the cache
            response = c.put(
                DEFAULTS, json=_llm("openai", "vendor/model-a", "high", None)
            )
        assert warm.status_code == 200, warm.text
        assert (response.status_code, response.json()["detail"]) == (
            422,
            {
                "reason": "unsupported_value",
                "field": "effort",
                "message": "This model does not support effort 'high'",
            },
        )

    def test_put_unknown_capability_does_not_block(self, config_dir, store, client):
        config_dir(FULL_CONFIG)
        with client(lambda r: httpx.Response(200, json={})) as c:
            response = c.put(DEFAULTS, json=_llm("anthropic", "claude-x", "high", "on"))
        assert response.status_code == 200

    def test_put_conflicting_fields_is_not_a_defaults_reason(self, config_dir, store, client):
        # The defaults route has no legacy `model` field; an extra field is
        # FastAPI's normal 422 list detail, never `conflicting_fields`.
        config_dir(FULL_CONFIG)
        with client(lambda r: httpx.Response(200, json={})) as c:
            response = c.put(DEFAULTS, json={**_llm(), "legacy_model": "x"})
        assert response.status_code == 422
        assert isinstance(response.json()["detail"], list)
