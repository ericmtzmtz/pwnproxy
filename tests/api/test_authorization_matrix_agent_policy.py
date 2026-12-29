"""The agent scope over the **real** API with the real plugin and its store.

The core's transport refuses a secret write from an ``agent`` token **before**
validating the body, and refuses the actions that require ``full``. What this file
proves is the half the plugin owes: it never returns a credential under a non-secret
key, nor in an action's result, and it does not need the scope to behave (the core
hands it nothing).

The setup is the real core app with a real ``PluginLoader`` over the real catalog, the
two scopes (``api-token`` written to the isolated config dir for ``full`` is the suite
env token; ``mcp-token`` is written by the helper for ``agent``). Two shapes are used:

* the plugin **not** loaded: the disposable instance the contract builds without
  ``on_load()`` answers the configuration routes;
* the plugin **loaded** (activated before discovery): the actions run, which is the
  only way to prove ``validate_identities`` answers the agent with ``200`` and
  ``identities_import`` with ``403``.

Every credential value here is a canary, and each test also checks what the store holds
afterwards, so a "no canary in the response" assertion cannot pass over an empty surface.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from pwnproxy.plugins.core.config import set_plugin_enabled
from pwnproxy.plugins.core.config_schema import SECRET_WRITE_REQUIRES_FULL_DETAIL
from pwnproxy.plugins.core.loader import PluginLoader
from pwnproxy.plugins.scanners.authorization_matrix import PLUGIN_NAME, messages_import
from pwnproxy.plugins.scanners.authorization_matrix.identities.store import (
    IdentityStore,
    identities_db_path,
)
from pwnproxy.shared.api_token import SCOPE_AGENT, write_token
from pwnproxy.shared.hooks import HookBus
from pwnproxy.transport.rest.app import app
from pwnproxy.transport.rest.auth import (
    FORBIDDEN_SCOPE_DETAIL,
    MISSING_TOKEN_DETAIL,
    NO_TOKEN_DETAIL,
    WWW_AUTHENTICATE,
)

BASE = f"/api/v1/plugins/{PLUGIN_NAME}"
COLLECTION = f"{BASE}/collections/identities"
AGENT_TOKEN = "agent-token-of-the-matrix-policy"

HOST = "app.client.test"
SECRET = "SECRET-CANARY-VALUE"
COOKIE = f"session={SECRET}"
OTHER_COOKIE = "session=SECRET-CANARY-REPLACED"
AUTHORIZATION = "Bearer SECRET-CANARY-JWT"
REFRESH_BODY = f"token={SECRET}"
CANARIES = (SECRET, COOKIE, OTHER_COOKIE, AUTHORIZATION, REFRESH_BODY)
REFRESH_URL = f"https://{HOST}/token"
ANA_ROW = ("ana", {"Cookie": COOKIE, "Authorization": AUTHORIZATION})


@pytest.fixture
def isolated_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Point the configuration directory (identity store included) at ``tmp_path``."""
    home = tmp_path / "pwnproxy-config"
    home.mkdir()
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(home))
    return home


@contextmanager
def _served(api_client, home: Path, *, load_plugin: bool = False) -> Iterator[SimpleNamespace]:
    """Mount the real catalog on the core app and yield a client per scope.

    Args:
        api_client: The suite's authenticated ``TestClient`` factory (env ``full`` token).
        home: Isolated config dir where the agent token is written.
        load_plugin: Activate ``authorization-matrix`` before discovery so its actions
            run (the action routes answer ``409`` while the plugin is disabled).
    """
    if load_plugin:
        set_plugin_enabled(PLUGIN_NAME, True)
    write_token(SCOPE_AGENT, AGENT_TOKEN)
    loader = PluginLoader(HookBus())
    asyncio.run(loader.refresh_catalog())
    app.state.plugin_loader = loader
    app.state.hook_bus = HookBus()
    full = api_client(app)
    agent = api_client(app, headers={"Authorization": f"Bearer {AGENT_TOKEN}"})
    anonymous = TestClient(app)
    full.__enter__()
    agent.__enter__()
    try:
        yield SimpleNamespace(full=full, agent=agent, anonymous=anonymous, loader=loader)
    finally:
        agent.__exit__(None, None, None)
        full.__exit__(None, None, None)
        asyncio.run(loader.shutdown())
        for attribute in ("plugin_loader", "hook_bus"):
            if hasattr(app.state, attribute):
                delattr(app.state, attribute)


def create_ana(api, **values):
    """Create ``ana`` as the operator does (scope ``full``) and return the response."""
    body = {
        "label": "ana",
        "hosts": [HOST],
        "cookie": COOKIE,
        "authorization": AUTHORIZATION,
        "refresh_url": REFRESH_URL,
        "refresh_extract": "token",
        "refresh_body": REFRESH_BODY,
    }
    body.update(values)
    return api.full.post(COLLECTION, json={"values": body})


def stored() -> list[tuple[str, dict[str, str]]]:
    """Label and credential headers of every row, read from the store behind the API."""
    store = IdentityStore()
    try:
        return [(identity.label, dict(identity.credential_headers)) for identity in store.list()]
    finally:
        store.close()


def answer(response) -> tuple[int, object]:
    """Status plus body of a response, the shape most of these assertions compare."""
    return response.status_code, response.json()


def test_the_tokens_of_the_suite_are_the_two_scopes(isolated_home, api_client):
    """The harness itself: each client authenticates as the scope the core assigns it."""
    with _served(api_client, isolated_home) as api:
        mine = api.full.get("/api/v1/auth/whoami")
        agent = api.agent.get("/api/v1/auth/whoami")
        none = api.anonymous.get("/api/v1/auth/whoami")

    assert (answer(mine), answer(agent), answer(none)) == (
        (200, {"scope": "full"}),
        (200, {"scope": "agent"}),
        (401, {"detail": MISSING_TOKEN_DETAIL}),
    )


def test_without_any_configured_token_the_api_answers_503(isolated_home, monkeypatch):
    """No token anywhere is ``503`` with the core's fixed body, and no store is opened."""
    monkeypatch.delenv("PWNPROXY_API_TOKEN", raising=False)
    anonymous = TestClient(app)
    try:
        read = anonymous.get(f"{BASE}/settings")
        written = anonymous.post(COLLECTION, json={"values": {"label": "ana", "hosts": [HOST]}})
    finally:
        anonymous.close()

    assert (
        answer(read),
        read.headers.get("www-authenticate"),
        answer(written),
        # A refused request never reaches the plugin, so not even the store file appears.
        identities_db_path().exists(),
    ) == (
        (503, {"detail": NO_TOKEN_DETAIL}),
        WWW_AUTHENTICATE,
        (503, {"detail": NO_TOKEN_DETAIL}),
        False,
    )


def test_the_agent_reads_the_configuration_and_never_a_credential(isolated_home, api_client):
    with _served(api_client, isolated_home) as api:
        created = create_ana(api)
        schema = api.agent.get(f"{BASE}/schema")
        settings = api.agent.get(f"{BASE}/settings")
        collection = api.agent.get(COLLECTION)

    assert (
        answer(created)[0],
        (
            answer(schema)[0],
            [collection_spec["name"] for collection_spec in schema.json()["collections"]],
            [spec["key"] for spec in schema.json()["settings"]],
            [action["name"] for action in schema.json()["actions"]],
        ),
        answer(settings),
        answer(collection),
        [canary for canary in CANARIES if canary in schema.text + settings.text + collection.text],
        stored(),
    ) == (
        201,
        (
            200,
            ["identities"],
            ["environment", "anonymous_identity"],
            [
                "validate_identities",
                "identities_import",
                "probe_shadow_routes",
                "probe_ghost_fields",
            ],
        ),
        (
            200,
            {
                "plugin": PLUGIN_NAME,
                "schema_version": 1,
                "values": {
                    "environment": {"value": "unknown"},
                    "anonymous_identity": {"value": "anonymous"},
                },
            },
        ),
        (
            200,
            {
                "plugin": PLUGIN_NAME,
                "collection": "identities",
                "schema_version": 1,
                "max_items": 4,
                "items": [
                    {
                        "id": "ana",
                        "values": {
                            "label": {"value": "ana"},
                            "role_note": {"value": ""},
                            "hosts": {"value": [HOST]},
                            "cookie": {"set": True},
                            "authorization": {"set": True},
                            "markers": {"value": []},
                            "refresh_url": {"value": REFRESH_URL},
                            "refresh_body": {"set": True},
                            "refresh_extract": {"value": "token"},
                            "state": {"value": "active"},
                        },
                    }
                ],
            },
        ),
        [],
        [("anonymous", {}), ANA_ROW],
    )


def test_the_agent_cannot_write_a_credential_and_the_403_comes_before_validating(
    isolated_home, api_client
):
    with _served(api_client, isolated_home) as api:
        created = create_ana(api)
        on_create = api.agent.post(
            COLLECTION,
            json={"values": {"label": "bia", "hosts": [HOST], "cookie": COOKIE, "cookee": SECRET}},
        )
        on_update = api.agent.patch(f"{COLLECTION}/ana", json={"values": {"cookie": OTHER_COOKIE}})
        invalid_twin = api.full.post(
            COLLECTION,
            json={"values": {"label": "bia", "hosts": [HOST], "cookie": COOKIE, "cookee": SECRET}},
        )

    assert (
        answer(created)[0],
        answer(on_create),
        answer(on_update),
        answer(invalid_twin),
        [canary for canary in CANARIES if canary in on_create.text + on_update.text],
        stored(),
    ) == (
        201,
        (403, {"detail": SECRET_WRITE_REQUIRES_FULL_DETAIL}),
        (403, {"detail": SECRET_WRITE_REQUIRES_FULL_DETAIL}),
        # The same body with the operator's token is a 422 about the typo: the 403 above
        # came from the scope, never from a validation that could describe the secret.
        (422, {"detail": {"field": "identities.cookee", "message": "unknown field"}}),
        [],
        [("anonymous", {}), ANA_ROW],
    )


def test_the_agent_can_write_the_environment_and_it_is_applied(isolated_home, api_client):
    with _served(api_client, isolated_home) as api:
        written = api.agent.patch(f"{BASE}/settings", json={"values": {"environment": "prod"}})
        read = api.agent.get(f"{BASE}/settings")

    store = IdentityStore()
    try:
        persisted = store.read_settings()
    finally:
        store.close()

    assert (answer(written), answer(read)[1]["values"]["environment"], persisted) == (
        (
            200,
            {
                "plugin": PLUGIN_NAME,
                "schema_version": 1,
                "values": {
                    "environment": {"value": "prod"},
                    "anonymous_identity": {"value": "anonymous"},
                },
            },
        ),
        {"value": "prod"},
        {"environment": "prod"},
    )


def test_the_agent_is_refused_the_mutating_stateful_probe(isolated_home, api_client):
    """``probe_ghost_fields`` writes (D23): the core's scope gate stops an agent token
    before the plugin ever runs, on the real loaded plugin and its real schema --
    not only on the generic fake-plugin mechanism proven in
    ``test_plugin_config.py::test_agent_cannot_run_an_action_that_requires_full``.
    """
    with _served(api_client, isolated_home, load_plugin=True) as api:
        refused = api.agent.post(
            f"{BASE}/actions/probe_ghost_fields", json={"parameters": {"dry_run": True}}
        )

    assert (
        refused.status_code,
        refused.json(),
        refused.headers.get("www-authenticate"),
    ) == (
        403,
        {"detail": FORBIDDEN_SCOPE_DETAIL},
        WWW_AUTHENTICATE,
    )


def test_the_agent_imports_nothing_and_validates(isolated_home, tmp_path, api_client):
    file = tmp_path / "identities.toml"
    file.write_text(
        '[[identity]]\nlabel = "bia"\nhosts = ["app.client.test"]\n'
        'cookie = "session=${BIA_COOKIE}"\n',
        encoding="utf-8",
    )

    with _served(api_client, isolated_home, load_plugin=True) as api:
        created = create_ana(api)
        imported = api.agent.post(
            f"{BASE}/actions/identities_import", json={"parameters": {"path": str(file)}}
        )
        validated = api.agent.post(f"{BASE}/actions/validate_identities", json={"parameters": {}})

    assert (
        answer(created)[0],
        answer(imported),
        imported.headers.get("www-authenticate"),
        answer(validated),
        [canary for canary in CANARIES if canary in imported.text + validated.text],
        stored(),
    ) == (
        201,
        (403, {"detail": FORBIDDEN_SCOPE_DETAIL}),
        WWW_AUTHENTICATE,
        (
            200,
            {
                "plugin": PLUGIN_NAME,
                "action": "validate_identities",
                "status": "completed",
                "result": {"ready": True, "identities": 2, "authenticated": 1, "reason": ""},
            },
        ),
        [],
        [("anonymous", {}), ANA_ROW],
    )


def test_the_import_with_the_operator_token_answers_with_names_only(
    isolated_home, tmp_path, monkeypatch, api_client
):
    monkeypatch.setenv("ANA_COOKIE", SECRET)
    file = tmp_path / "identities.toml"
    file.write_text(
        '[[identity]]\nlabel = "ana"\nhosts = ["app.client.test"]\n'
        'cookie = "session=${ANA_COOKIE}"\n',
        encoding="utf-8",
    )

    with _served(api_client, isolated_home, load_plugin=True) as api:
        imported = api.full.post(
            f"{BASE}/actions/identities_import",
            json={"parameters": {"path": str(file), "dry_run": False}},
        )

    assert (
        answer(imported),
        "task_id" in imported.json(),
        [canary for canary in CANARIES if canary in imported.text],
        stored(),
    ) == (
        (
            200,
            {
                "plugin": PLUGIN_NAME,
                "action": "identities_import",
                "status": "completed",
                "result": {
                    "dry_run": False,
                    "environment": None,
                    "identities": [
                        {
                            "label": "ana",
                            "action": "created",
                            "hosts": [HOST],
                            "variables": ["ANA_COOKIE"],
                        }
                    ],
                    "variables": ["ANA_COOKIE"],
                    "note": messages_import.file_api_process_environment(),
                },
            },
        ),
        # A short action answers inline (``200``): its summary *is* the result the MCP
        # reads, so nothing is handed to the task store.
        False,
        [],
        [("anonymous", {}), ("ana", {"Cookie": f"session={SECRET}"})],
    )
