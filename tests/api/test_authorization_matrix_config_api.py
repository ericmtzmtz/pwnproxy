"""The configuration over the **real** core API: routes, token, capacity and refusals.

Nothing here is mocked below the transport. The test mounts the core's own app
(``pwnproxy.transport.rest.app``) and its real ``PluginLoader`` over the real catalog —
the built-in ``authorization-matrix`` is discovered by ``refresh_catalog`` — and talks to
the eight routes as the Web UI and the CLI do. The plugin is **not** loaded: this is the
disposable-instance path of the contract, and the matrix never runs.

One scenario per test, plus its negative: no token, a missing item, the anonymous row, a
rule of the store, and the fifth identity.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from pwnproxy.plugins.core.config import set_plugin_enabled
from pwnproxy.plugins.core.loader import PluginLoader
from pwnproxy.plugins.scanners.authorization_matrix import (
    ENVIRONMENTS,
    PLUGIN_NAME,
    messages_import,
)
from pwnproxy.plugins.scanners.authorization_matrix import messages_identity as messages
from pwnproxy.plugins.scanners.authorization_matrix.identities.models import TestIdentity
from pwnproxy.plugins.scanners.authorization_matrix.identities.store import (
    IdentityStore,
    identities_db_path,
)
from pwnproxy.shared.hooks import HookBus
from pwnproxy.transport.rest.app import app

BASE = f"/api/v1/plugins/{PLUGIN_NAME}"
COLLECTION = f"{BASE}/collections/identities"
HOST = "app.client.test"
SECRET = "SECRET-CANARY-VALUE"
COOKIE = f"session={SECRET}"
OTHER_COOKIE = "session=SECRET-CANARY-REPLACED"
AUTHORIZATION = "Bearer SECRET-CANARY-JWT"
CANARIES = (SECRET, COOKIE, OTHER_COOKIE, AUTHORIZATION)
BIA_COOKIE = "session=fake-bia-cookie"
ENV_PASSWORD = "ANOTHER-CANARY-VALUE"

#: What the core answers to a partial write that carries an immutable field. Pinned
#: literally on purpose: it is the observable contract a client reads.
IMMUTABLE_LABEL_DETAIL = {
    "field": "identities.label",
    "message": "cannot change after the item is created",
}


@pytest.fixture
def isolated_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    """Point the configuration directory (identity store included) at ``tmp_path``."""
    home = tmp_path / "pwnproxy-config"
    home.mkdir()
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(home))
    yield home


@pytest.fixture
def http(isolated_home, api_client):
    """Serve the core API with the real catalog over the isolated config directory."""
    loader = PluginLoader(HookBus())
    asyncio.run(loader.refresh_catalog())
    app.state.plugin_loader = loader
    app.state.hook_bus = HookBus()
    with api_client(app) as client:
        try:
            yield client
        finally:
            asyncio.run(loader.shutdown())
            for attribute in ("plugin_loader", "hook_bus"):
                if hasattr(app.state, attribute):
                    delattr(app.state, attribute)


def create(http: TestClient, label: str, **values):
    """Create one authenticated identity through the API, with a cookie by default."""
    body = {"label": label, "hosts": [HOST], "cookie": COOKIE}
    body.update(values)
    return http.post(COLLECTION, json={"values": body})


def stored_labels() -> list[str]:
    """Labels of the store behind the API, anonymous first."""
    store = IdentityStore()
    try:
        return [identity.label for identity in store.list()]
    finally:
        store.close()


def test_the_configuration_is_read_and_written_through_the_contract(http, isolated_home):
    schema = http.get(f"{BASE}/schema")
    settings = http.get(f"{BASE}/settings")
    written = http.patch(f"{BASE}/settings", json={"values": {"environment": "prod"}})
    created = create(http, "ana", role_note="tenant-a user")
    listing = http.get(COLLECTION)
    changed = http.patch(f"{COLLECTION}/ana", json={"values": {"role_note": "tenant-a admin"}})
    deleted = http.delete(f"{COLLECTION}/ana")
    after = http.get(COLLECTION)

    assert (
        schema.status_code,
        [collection["name"] for collection in schema.json()["collections"]],
        [spec["key"] for spec in schema.json()["settings"]],
        [action["name"] for action in schema.json()["actions"]],
        settings.status_code,
        settings.json()["values"],
        written.status_code,
        written.json()["values"],
        created.status_code,
        created.json(),
        listing.json()["items"],
        changed.json()["values"]["role_note"],
        deleted.status_code,
        after.json()["items"],
        stored_labels(),
    ) == (
        200,
        ["identities"],
        ["environment", "anonymous_identity"],
        [
            "validate_identities",
            "identities_import",
            "probe_shadow_routes",
            "probe_ghost_fields",
        ],
        200,
        {"environment": {"value": "unknown"}, "anonymous_identity": {"value": "anonymous"}},
        200,
        {"environment": {"value": "prod"}, "anonymous_identity": {"value": "anonymous"}},
        201,
        {
            "id": "ana",
            "values": {
                "label": {"value": "ana"},
                "role_note": {"value": "tenant-a user"},
                "hosts": {"value": [HOST]},
                "cookie": {"set": True},
                "authorization": {"set": False},
                "markers": {"value": []},
                "refresh_body": {"set": False},
                "state": {"value": "active"},
            },
        },
        [
            {
                "id": "ana",
                "values": {
                    "label": {"value": "ana"},
                    "role_note": {"value": "tenant-a user"},
                    "hosts": {"value": [HOST]},
                    "cookie": {"set": True},
                    "authorization": {"set": False},
                    "markers": {"value": []},
                    "refresh_body": {"set": False},
                    "state": {"value": "active"},
                },
            }
        ],
        {"value": "tenant-a admin"},
        204,
        [],
        ["anonymous"],
    )


def test_the_local_store_is_the_source_of_truth_for_every_channel(http, isolated_home):
    created = create(http, "ana", markers=["qa+marker-1@example.test"])
    store = IdentityStore()
    try:
        store.add(
            TestIdentity(
                label="bia",
                credential_headers={"Cookie": BIA_COOKIE},
                hosts=(HOST,),
            )
        )
        rows = [
            (identity.label, dict(identity.credential_headers))
            for identity in store.list()
        ]
    finally:
        store.close()
    wrote = http.patch(f"{BASE}/settings", json={"values": {"environment": "prod"}})
    collection = http.get(COLLECTION).json()["items"]
    store = IdentityStore()
    try:
        persisted = store.read_settings()
    finally:
        store.close()

    assert (
        created.status_code,
        rows,
        wrote.status_code,
        persisted,
        [
            (item["id"], item["values"]["hosts"]["value"], item["values"]["cookie"]["set"])
            for item in collection
        ],
        SECRET in json.dumps(collection),
    ) == (
        201,
        [("anonymous", {}), ("ana", {"Cookie": COOKIE}), ("bia", {"Cookie": BIA_COOKIE})],
        200,
        {"environment": "prod"},
        [("ana", [HOST], True), ("bia", [HOST], True)],
        False,
    )


def test_without_a_token_nothing_is_published_and_nothing_is_written(isolated_home):
    loader = PluginLoader(HookBus())
    asyncio.run(loader.refresh_catalog())
    app.state.plugin_loader = loader
    anonymous = TestClient(app)
    try:
        read = anonymous.get(f"{BASE}/settings")
        written = anonymous.post(
            COLLECTION, json={"values": {"label": "ana", "hosts": [HOST], "cookie": COOKIE}}
        )
    finally:
        anonymous.close()
        delattr(app.state, "plugin_loader")

    assert (
        read.status_code,
        read.json(),
        written.status_code,
        written.json(),
        identities_db_path().exists(),
    ) == (
        401,
        {"detail": "Missing or invalid API token"},
        401,
        {"detail": "Missing or invalid API token"},
        False,
    )


def test_no_read_returns_a_credential_value(http, isolated_home):
    create(http, "ana", cookie=COOKIE, authorization=AUTHORIZATION, refresh_body=f"token={SECRET}")

    surfaces = {
        "settings": http.get(f"{BASE}/settings").text,
        "collection": http.get(COLLECTION).text,
        "item": http.patch(f"{COLLECTION}/ana", json={"values": {"role_note": "x"}}).text,
        "schema": http.get(f"{BASE}/schema").text,
        "validate": http.post(f"{BASE}/actions/validate_identities", json={"parameters": {}}).text,
    }

    assert {
        surface: [canary for canary in CANARIES if canary in body] for surface, body in surfaces.items()
    } == {surface: [] for surface in surfaces}
    assert json.loads(surfaces["collection"])["items"][0]["values"]["cookie"] == {"set": True}


def test_writing_a_credential_replaces_it_without_publishing_it(http, isolated_home):
    create(http, "ana", role_note="tenant-a user")

    replaced = http.patch(f"{COLLECTION}/ana", json={"values": {"cookie": OTHER_COOKIE}})
    store = IdentityStore()
    try:
        identity = store.get("ana")
        assert identity is not None
        kept = dict(identity.credential_headers)
    finally:
        store.close()

    assert (
        replaced.status_code,
        replaced.json()["values"]["cookie"],
        kept,
        [c for c in CANARIES if c in replaced.text],
    ) == (
        200,
        {"set": True},
        {"Cookie": OTHER_COOKIE},
        [],
    )
    assert replaced.json()["values"]["role_note"] == {"value": "tenant-a user"}


def test_an_empty_credential_removes_the_header(http):
    create(http, "ana", cookie=COOKIE, authorization=AUTHORIZATION)

    emptied = http.patch(f"{COLLECTION}/ana", json={"values": {"cookie": ""}})

    assert (emptied.status_code, emptied.json()["values"]["cookie"], emptied.json()["values"]["authorization"]) == (
        200,
        {"set": False},
        {"set": True},
    )


def test_an_identity_without_a_host_is_refused_by_the_api(http, isolated_home):
    create(http, "ana")
    without_host = http.post(COLLECTION, json={"values": {"label": "bia", "cookie": COOKIE}})
    empty_hosts = http.post(COLLECTION, json={"values": {"label": "bia", "hosts": [], "cookie": COOKIE}})

    assert (
        without_host.status_code,
        without_host.json(),
        empty_hosts.status_code,
        empty_hosts.json()["detail"]["field"],
        stored_labels(),
    ) == (
        422,
        {"detail": {"field": "identities.hosts", "message": "required field is missing"}},
        422,
        "identities.hosts",
        ["anonymous", "ana"],
    )


def test_a_recipe_towards_another_host_is_refused(http, isolated_home):
    create(http, "ana")

    refused = http.patch(
        f"{COLLECTION}/ana",
        json={
            "values": {
                "refresh_url": "https://other.client.test/token",
                "refresh_extract": "token",
                "role_note": "must not be stored either",
            }
        },
    )

    assert (refused.status_code, refused.json()) == (
        422,
        {
            "detail": {
                "field": "identities.refresh_url",
                "message": messages.refresh_host_refused("ana", "other.client.test"),
            }
        },
    )
    assert messages.refresh_host_refused("ana", "other.client.test") in refused.text
    assert (http.get(COLLECTION).json()["items"][0]["values"]["role_note"], stored_labels()) == (
        {"value": ""},
        ["anonymous", "ana"],
    )


def test_three_identities_fit_a_fourth_is_accepted_and_the_fifth_is_409(http, isolated_home):
    firsts = [create(http, label).status_code for label in ("ana", "bia", "caro")]
    fourth = create(http, "dora")
    fifth = create(http, "eve")

    assert (
        firsts,
        fourth.status_code,
        fourth.json()["id"],
        fifth.status_code,
        fifth.json(),
        stored_labels(),
    ) == (
        [201, 201, 201],
        201,
        "dora",
        409,
        {"detail": "collection 'identities' is full (max 4 items)"},
        ["anonymous", "ana", "bia", "caro", "dora"],
    )


def test_the_anonymous_identity_is_not_an_item(http, isolated_home):
    patched = http.patch(f"{COLLECTION}/anonymous", json={"values": {"role_note": "x"}})
    deleted = http.delete(f"{COLLECTION}/anonymous")
    missing = http.delete(f"{COLLECTION}/nobody")
    settings = http.get(f"{BASE}/settings").json()["values"]["anonymous_identity"]

    assert (
        patched.status_code,
        patched.json(),
        deleted.status_code,
        deleted.json(),
        missing.status_code,
        settings,
        stored_labels(),
    ) == (
        404,
        {"detail": f"plugin '{PLUGIN_NAME}' has no identities 'anonymous'"},
        404,
        {"detail": f"plugin '{PLUGIN_NAME}' has no identities 'anonymous'"},
        404,
        {"value": "anonymous"},
        ["anonymous"],
    )


def test_the_state_is_read_only_for_every_channel(http, isolated_home):
    create(http, "ana")

    on_create = http.post(
        COLLECTION, json={"values": {"label": "bia", "hosts": [HOST], "cookie": COOKIE, "state": "expired"}}
    )
    on_write = http.patch(f"{COLLECTION}/ana", json={"values": {"state": "expired"}})

    assert (
        on_create.status_code,
        on_create.json(),
        on_write.status_code,
        on_write.json(),
        http.get(COLLECTION).json()["items"][0]["values"]["state"],
        stored_labels(),
    ) == (
        422,
        {"detail": {"field": "identities.state", "message": "read-only field"}},
        422,
        {"detail": {"field": "identities.state", "message": "read-only field"}},
        {"value": "active"},
        ["anonymous", "ana"],
    )


def test_the_published_schema_declares_the_label_immutable(http):
    # The declaration is what makes the core refuse the write: the JSON a client reads
    # carries ``immutable`` on all eleven fields, ``true`` for the label only.
    item = http.get(f"{BASE}/schema").json()["collections"][0]["item"]

    assert {spec["key"]: spec["immutable"] for spec in item} == {
        "label": True,
        "role_note": False,
        "hosts": False,
        "cookie": False,
        "authorization": False,
        "markers": False,
        "refresh_method": False,
        "refresh_url": False,
        "refresh_body": False,
        "refresh_extract": False,
        "state": False,
    }


def test_the_label_of_an_identity_cannot_be_changed(http, isolated_home):
    create(http, "ana")

    renamed = http.patch(f"{COLLECTION}/ana", json={"values": {"label": "bia", "role_note": "x"}})
    same_label = http.patch(f"{COLLECTION}/ana", json={"values": {"label": "ana", "role_note": "x"}})

    # The refusal is the core's, from the published ``immutable`` declaration: it does not
    # know which label the row has, so it also refuses the value the item already carries.
    # Nothing of the write is applied (``role_note`` was sent with the label and did not
    # land) and nothing is renamed. The store's own guard still answers a write that does
    # not go through the core, with the plugin's message.
    assert (
        renamed.status_code,
        renamed.json(),
        same_label.status_code,
        same_label.json(),
        http.get(COLLECTION).json()["items"][0]["values"]["role_note"],
        stored_labels(),
    ) == (
        422,
        {"detail": IMMUTABLE_LABEL_DETAIL},
        422,
        {"detail": IMMUTABLE_LABEL_DETAIL},
        {"value": ""},
        ["anonymous", "ana"],
    )


def test_an_identity_without_a_credential_is_never_stored(http, isolated_home):
    without = http.post(COLLECTION, json={"values": {"label": "ana", "hosts": [HOST]}})
    create(http, "bia")
    emptied = http.patch(f"{COLLECTION}/bia", json={"values": {"cookie": ""}})

    assert (
        without.status_code,
        without.json(),
        emptied.status_code,
        emptied.json(),
        http.get(COLLECTION).json()["items"][0]["values"]["cookie"],
        stored_labels(),
    ) == (
        422,
        {"detail": {"field": "identities.cookie", "message": messages.identity_missing_credentials("ana")}},
        422,
        {"detail": {"field": "identities.cookie", "message": messages.identity_missing_credentials("bia")}},
        {"set": True},
        ["anonymous", "bia"],
    )


def test_the_configuration_is_read_and_written_while_the_plugin_stays_disabled(http, isolated_home):
    entry = next(
        plugin
        for plugin in http.get("/api/v1/plugins").json()["plugins"]
        if plugin["name"] == PLUGIN_NAME
    )

    read = http.get(f"{BASE}/settings")
    created = create(http, "ana")
    environment = http.patch(f"{BASE}/settings", json={"values": {"environment": ENVIRONMENTS[0]}})

    assert (
        (entry["enabled"], entry["loaded"], entry["error"]),
        created.status_code,
        read.status_code,
        environment.status_code,
        environment.json()["values"]["environment"],
        stored_labels(),
    ) == (
        (False, False, None),
        201,
        200,
        200,
        {"value": "prod"},
        ["anonymous", "ana"],
    )


def test_no_action_runs_while_the_plugin_is_disabled(http, isolated_home):
    create(http, "ana")

    validate = http.post(f"{BASE}/actions/validate_identities", json={"parameters": {}})

    assert (validate.status_code, validate.json()) == (
        409,
        {"detail": f"plugin '{PLUGIN_NAME}' is not loaded"},
    )


def test_the_action_imports_the_file_and_never_returns_a_resolved_value(
    isolated_home, tmp_path, monkeypatch, test_api_token
):
    """The loaded plugin answers with labels, hosts and variable names, never a value."""
    set_plugin_enabled(PLUGIN_NAME, True)
    monkeypatch.setenv("ANA_COOKIE", ENV_PASSWORD)
    path = tmp_path / "identities.toml"
    path.write_text(
        '[[identity]]\nlabel = "ana"\nhosts = ["app.client.test"]\n'
        'cookie = "session=${ANA_COOKIE}"\n',
        encoding="utf-8",
    )
    loader = PluginLoader(HookBus())
    asyncio.run(loader.refresh_catalog())
    app.state.plugin_loader = loader
    app.state.hook_bus = HookBus()
    try:
        with TestClient(
            app, headers={"Authorization": f"Bearer {test_api_token}"}
        ) as client:
            answer = client.post(
                f"{BASE}/actions/identities_import",
                json={"parameters": {"path": str(path), "dry_run": False}},
            )
    finally:
        asyncio.run(loader.shutdown())
        for attribute in ("plugin_loader", "hook_bus"):
            if hasattr(app.state, attribute):
                delattr(app.state, attribute)

    assert (
        answer.status_code,
        answer.json(),
        stored_labels(),
        [canary for canary in (*CANARIES, ENV_PASSWORD) if canary in answer.text],
    ) == (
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
        ["anonymous", "ana"],
        [],
    )
