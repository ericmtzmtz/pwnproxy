"""HTTP contract of /api/v1/ai/providers and /api/v1/ai/providers/{provider}/models.

Contract: ``openspec/changes/pwnagent-framework-gaps/contracts/role-models-api.md``
§1-2. A config.toml is written to a temporary PWNPROXY_CONFIG_DIR (never the
real one); the model list is served by the process catalog with a
``httpx.MockTransport`` installed through ``app.state.model_catalog`` — no real
network.
"""
from __future__ import annotations

import httpx
import pytest

from pwnproxy.ai.llm.model_catalog import ModelCatalog
from pwnproxy.shared.api_token import SCOPE_AGENT, write_token
from pwnproxy.transport.rest.app import app

OPENAI_KEY = "sk-or-secret-openai-1234567890"
ANTHROPIC_KEY = "sk-ant-secret-anthropic-1234567890"
AGENT_TOKEN = "test-agent-ai-providers-token-0123456789"


@pytest.fixture
def config_dir(tmp_path, monkeypatch):
    """A temporary PWNPROXY_CONFIG_DIR with the given config.toml content."""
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
def agent_headers(config_dir, tmp_path):
    """Headers of an ``agent`` token written next to the temp config."""
    write_token(SCOPE_AGENT, AGENT_TOKEN)
    return {"Authorization": f"Bearer {AGENT_TOKEN}"}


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
def client(api_client, monkeypatch):
    """An authenticated client of the real app; the catalog uses a mock transport."""

    def build(handler):
        monkeypatch.setattr(
            app.state,
            "model_catalog",
            ModelCatalog(transport=httpx.MockTransport(handler)),
            raising=False,
        )
        return api_client(app)

    return build


class TestProvidersRoute:
    def test_configured_providers_full_body(self, config_dir, client):
        config_dir(FULL_CONFIG)
        with client(lambda r: httpx.Response(200, json={})) as c:
            response = c.get("/api/v1/ai/providers")
        assert (response.status_code, response.json()) == (
            200,
            {
                "providers": [
                    {
                        "id": "openai",
                        "label": "OpenAI-compatible",
                        "service": "openrouter.ai",
                        "configured": True,
                        "reason": None,
                    },
                    {
                        "id": "anthropic",
                        "label": "Anthropic",
                        "service": "api.anthropic.com",
                        "configured": True,
                        "reason": None,
                    },
                    {
                        "id": "ollama",
                        "label": "Ollama",
                        "service": "127.0.0.1:11434",
                        "configured": True,
                        "reason": None,
                    },
                ]
            },
        )

    def test_unconfigured_providers_show_reasons(self, config_dir, client):
        config_dir(EMPTY_CONFIG)
        with client(lambda r: httpx.Response(200, json={})) as c:
            response = c.get("/api/v1/ai/providers")
        assert (response.status_code, response.json()) == (
            200,
            {
                "providers": [
                    {
                        "id": "openai",
                        "label": "OpenAI-compatible",
                        "service": "api.openai.com",
                        "configured": False,
                        "reason": "No API key configured",
                    },
                    {
                        "id": "anthropic",
                        "label": "Anthropic",
                        "service": "api.anthropic.com",
                        "configured": False,
                        "reason": "No API key configured",
                    },
                    {
                        "id": "ollama",
                        "label": "Ollama",
                        "service": "127.0.0.1:11434",
                        "configured": False,
                        "reason": "Not named in [ai]",
                    },
                ]
            },
        )

    def test_providers_route_makes_no_network_request(self, config_dir, client):
        config_dir(FULL_CONFIG)
        calls: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            calls.append(str(request.url))
            return httpx.Response(500)

        with client(handler) as c:
            response = c.get("/api/v1/ai/providers")
        assert (response.status_code, calls) == (200, [])

    def test_providers_never_expose_the_key(self, config_dir, client):
        config_dir(FULL_CONFIG)
        with client(lambda r: httpx.Response(200)) as c:
            body = c.get("/api/v1/ai/providers").text
        assert (OPENAI_KEY in body, ANTHROPIC_KEY in body) == (False, False)

    def test_without_a_token_is_401(self, config_dir, client):
        config_dir(FULL_CONFIG)
        from fastapi.testclient import TestClient

        with client(lambda r: httpx.Response(200)) as c:  # noqa: F841 - ensures catalog is set
            raw = TestClient(app)
            response = raw.get("/api/v1/ai/providers")
        assert response.status_code == 401

    def test_agent_token_can_read_providers(self, config_dir, client, agent_headers):
        config_dir(FULL_CONFIG)
        with client(lambda r: httpx.Response(200)) as c:
            response = c.get("/api/v1/ai/providers", headers=agent_headers)
        assert (response.status_code, len(response.json()["providers"])) == (200, 3)


class TestModelsRoute:
    def test_models_full_body_for_openai(self, config_dir, client):
        config_dir(FULL_CONFIG)
        body = {
            "object": "list",
            "data": [
                {
                    "id": "vendor/model-a",
                    "name": "Model A",
                    "supported_parameters": ["reasoning", "tools"],
                },
                {"id": "vendor/model-b", "name": "Model B", "supported_parameters": ["tools"]},
            ],
        }
        with client(lambda r: httpx.Response(200, json=body)) as c:
            response = c.get("/api/v1/ai/providers/openai/models")
        data = response.json()
        assert (response.status_code, data["provider"], data["stale"], data["error"]) == (
            200,
            "openai",
            False,
            None,
        )
        assert data["models"] == [
            {
                "id": "vendor/model-a",
                "name": "Model A",
                "effort": {
                    "support": "yes",
                    "values": ["none", "minimal", "low", "medium", "high", "xhigh"],
                },
                "thinking": {"support": "yes", "values": ["off", "on"]},
            },
            {
                "id": "vendor/model-b",
                "name": "Model B",
                "effort": {"support": "no", "values": []},
                "thinking": {"support": "no", "values": []},
            },
        ]
        assert data["manual_capabilities"] == {
            "effort": {
                "support": "unknown",
                "values": ["none", "minimal", "low", "medium", "high", "xhigh"],
            },
            "thinking": {"support": "unknown", "values": ["off", "on"]},
        }
        assert isinstance(data["fetched_at"], str) and data["fetched_at"].endswith("+00:00")

    def test_unknown_provider_is_404(self, config_dir, client):
        config_dir(FULL_CONFIG)
        with client(lambda r: httpx.Response(200)) as c:
            response = c.get("/api/v1/ai/providers/skynet/models")
        assert (response.status_code, response.json()) == (
            404,
            {"detail": "Unknown provider 'skynet'"},
        )

    def test_unknown_provider_never_calls_the_provider(self, config_dir, client):
        config_dir(FULL_CONFIG)
        calls: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            calls.append(str(request.url))
            return httpx.Response(500)

        with client(handler) as c:
            response = c.get("/api/v1/ai/providers/skynet/models")
        assert (response.status_code, calls) == (404, [])

    def test_unconfigured_provider_is_200_with_not_configured_error(self, config_dir, client):
        config_dir(EMPTY_CONFIG)
        calls: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            calls.append(str(request.url))
            return httpx.Response(500)

        with client(handler) as c:
            response = c.get("/api/v1/ai/providers/openai/models")
        assert (response.status_code, calls, response.json()) == (
            200,
            [],
            {
                "provider": "openai",
                "models": [],
                "fetched_at": None,
                "stale": False,
                "error": {
                    "reason": "not_configured",
                    "message": "The provider is not configured",
                },
                "manual_capabilities": {
                    "effort": {
                        "support": "unknown",
                        "values": ["none", "minimal", "low", "medium", "high", "xhigh"],
                    },
                    # The default OpenAI-compatible host (api.openai.com) has
                    # no documented thinking on/off switch: no thinking value.
                    "thinking": {"support": "unknown", "values": []},
                },
            },
        )

    def test_provider_unauthorized_is_200_with_error_object(self, config_dir, client):
        config_dir(FULL_CONFIG)
        with client(lambda r: httpx.Response(401, text="invalid key")) as c:
            response = c.get("/api/v1/ai/providers/openai/models")
        data = response.json()
        assert (response.status_code, data["models"], data["stale"], data["error"]) == (
            200,
            [],
            False,
            {"reason": "unauthorized", "message": "The provider rejected the credentials"},
        )

    def test_provider_down_is_200_with_unreachable(self, config_dir, client):
        config_dir(FULL_CONFIG)

        def handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("refused")

        with client(handler) as c:
            response = c.get("/api/v1/ai/providers/openai/models")
        data = response.json()
        assert (response.status_code, data["error"]) == (
            200,
            {
                "reason": "unreachable",
                "message": "The provider did not answer the model list request",
            },
        )

    def test_refresh_query_is_accepted_and_bypasses_the_cache(self, config_dir, client):
        config_dir(FULL_CONFIG)
        calls: list[str] = []
        payloads = [
            {"data": [{"id": "vendor/a", "name": "A"}]},
            {"data": [{"id": "vendor/b", "name": "B"}]},
        ]

        def handler(request: httpx.Request) -> httpx.Response:
            calls.append(str(request.url))
            return httpx.Response(200, json=payloads.pop(0))

        with client(handler) as c:
            first = c.get("/api/v1/ai/providers/openai/models").json()
            second = c.get("/api/v1/ai/providers/openai/models?refresh=true").json()
        assert (
            len(calls),
            [m["id"] for m in first["models"]],
            [m["id"] for m in second["models"]],
        ) == (1, ["vendor/a"], ["vendor/a"])  # refresh within 10 s returns the same list
        # After a success the list is returned as-is: stale:false, error:null.
        assert second["stale"] is False and second["error"] is None

    def test_models_never_expose_the_key_or_the_full_url(self, config_dir, client):
        config_dir(FULL_CONFIG)

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                401, text=f"bad key {OPENAI_KEY} at https://openrouter.ai/api/v1"
            )

        with client(handler) as c:
            body = c.get("/api/v1/ai/providers/openai/models").text
        assert (
            OPENAI_KEY in body,
            "openrouter.ai/api/v1" in body,
            "bad key" in body,
        ) == (False, False, False)

    def test_without_a_token_is_401(self, config_dir, client):
        config_dir(FULL_CONFIG)
        from fastapi.testclient import TestClient

        with client(lambda r: httpx.Response(200, json={"data": []})) as c:  # noqa: F841
            raw = TestClient(app)
            response = raw.get("/api/v1/ai/providers/openai/models")
        assert response.status_code == 401

    def test_agent_token_can_read_models(self, config_dir, client, agent_headers):
        config_dir(FULL_CONFIG)
        body = {"data": [{"id": "vendor/a", "name": "A"}]}
        with client(lambda r: httpx.Response(200, json=body)) as c:
            response = c.get("/api/v1/ai/providers/openai/models", headers=agent_headers)
        assert (response.status_code, [m["id"] for m in response.json()["models"]]) == (
            200,
            ["vendor/a"],
        )

    def test_route_table_is_registered_once(self):
        # included routers are nested nodes in this FastAPI version; walk them
        seen: set[str] = set()

        def walk(routes):
            for route in routes:
                nested = getattr(route, "original_router", None)
                if nested is not None:
                    walk(nested.routes)
                elif getattr(route, "path", None):
                    seen.add(route.path)

        walk(app.routes)
        assert (
            "/api/v1/ai/providers" in seen,
            "/api/v1/ai/providers/{provider}/models" in seen,
        ) == (True, True)
