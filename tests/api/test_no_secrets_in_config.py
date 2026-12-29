"""A credential written through the configuration never comes back out.

One canary per secret field — ``cookie``, ``authorization`` and ``refresh_body`` — is
written through the **real** API (``TestClient`` over ``pwnproxy.transport.rest.app``
with a real ``PluginLoader`` over the real catalog and the suite's ``api-token``, the
same harness as ``tests/api/test_authorization_matrix_config_api.py``), and then
searched on every channel the product has:

* every response of the configuration routes: schema, settings, collection, item,
  action results and the ``404``/``409``/``422`` refusals;
* the log (``caplog``), which the core writes to as well — the public equivalent of
  the private audit file is the core's audit line
  (``pwnproxy/plugins/core/config_service.py:_audit``: a bus event plus one log line
  carrying only the **names** of the changed keys and the scope, never a value); and
* the refusal bodies of bad writes.

The identity store is the **only** place the canaries may live, so the tests also
assert the write actually landed: a search over a response that never carried
anything, or over a log line that was never written, would prove nothing.

Refusals are included on purpose: the ``422`` of a bad write, the ``409`` of an
action on a plugin that is not loaded and the ``404`` of an unknown item are exactly
where a careless message would echo the value back.

The CLI is out of scope here: the ``pwnproxy identity`` commands (batch 4) are not
part of this branch yet.
"""

from __future__ import annotations

import asyncio
import logging
from pathlib import Path

import pytest

from pwnproxy.plugins.core.loader import PluginLoader
from pwnproxy.plugins.scanners.authorization_matrix import PLUGIN_NAME
from pwnproxy.plugins.scanners.authorization_matrix.identities.store import IdentityStore
from pwnproxy.shared.hooks import HookBus
from pwnproxy.transport.rest.app import app

BASE = f"/api/v1/plugins/{PLUGIN_NAME}"
COLLECTION = f"{BASE}/collections/identities"
HOST = "app.client.test"
COOKIE = "session=SECRET-CANARY-COOKIE-0a1b2c"
AUTHORIZATION = "Bearer SECRET-CANARY-AUTHORIZATION-3d4e5f"
REFRESH_BODY = "grant_type=refresh_token&refresh_token=SECRET-CANARY-REFRESH-6a7b8c"
#: The three secret fields of the schema, one value each. Nothing else may hold them.
CANARIES = (COOKIE, AUTHORIZATION, REFRESH_BODY)
#: Exact refusal the core answers when the plugin is not loaded (``PluginNotLoaded``).
NOT_LOADED_DETAIL = f"plugin '{PLUGIN_NAME}' is not loaded"
#: The core's audit line: the names of the changed keys, never their values.
AUDIT_PREFIX = "plugin config changed:"
CREATED = {
    "label": "ana",
    "hosts": [HOST],
    "cookie": COOKIE,
    "authorization": AUTHORIZATION,
    "refresh_method": "POST",
    "refresh_url": f"https://{HOST}/token",
    "refresh_body": REFRESH_BODY,
    "refresh_extract": "access_token",
}


@pytest.fixture
def isolated_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Point the configuration directory (identity store included) at ``tmp_path``."""
    home = tmp_path / "pwnproxy-config"
    home.mkdir()
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(home))
    return home


@pytest.fixture
def http(isolated_home: Path, api_client):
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


def stored_cookie(home: Path) -> str:
    """The cookie the store keeps for ``ana`` (the one place a value may live)."""
    store = IdentityStore(home / "identities.db")
    try:
        identity = store.get("ana")
        assert identity is not None
        return dict(identity.credential_headers).get("Cookie", "")
    finally:
        store.close()


def stored_labels(home: Path) -> list[str]:
    """Labels of the collection as it is stored, anonymous one included."""
    store = IdentityStore(home / "identities.db")
    try:
        return [identity.label for identity in store.list()]
    finally:
        store.close()


def leaked(text: str) -> list[str]:
    """Canaries present in ``text`` (an empty list is the only accepted answer)."""
    return [canary for canary in CANARIES if canary in text]


def audit_lines(records: list[logging.LogRecord]) -> list[str]:
    """The core's audit lines as they reached the log, in order."""
    return [
        record.getMessage()
        for record in records
        if record.getMessage().startswith(AUDIT_PREFIX)
    ]


def test_no_configuration_response_carries_a_canary(http, isolated_home):
    schema = http.get(f"{BASE}/schema")
    created = http.post(COLLECTION, json={"values": CREATED})
    settings = http.get(f"{BASE}/settings")
    written = http.patch(f"{BASE}/settings", json={"values": {"environment": "prod"}})
    listed = http.get(COLLECTION)
    patched = http.patch(f"{COLLECTION}/ana", json={"values": {"role_note": "tenant-a admin"}})
    # The plugin is not loaded on this path: the core refuses any action with 409
    # (``PluginNotLoaded``), before the plugin's own ``validate_identities`` runs.
    validate = http.post(f"{BASE}/actions/validate_identities", json={"parameters": {}})
    missing = http.delete(f"{COLLECTION}/nobody")
    kept = stored_cookie(isolated_home)
    deleted = http.delete(f"{COLLECTION}/ana")

    bodies = {
        "schema": schema,
        "created": created,
        "settings": settings,
        "settings-written": written,
        "listed": listed,
        "patched": patched,
        "validate": validate,
        "missing": missing,
        "deleted": deleted,
    }

    assert (
        schema.status_code,
        created.status_code,
        settings.status_code,
        listed.status_code,
        patched.status_code,
        validate.status_code,
        validate.json(),
        missing.status_code,
        deleted.status_code,
        kept,
        {name: leaked(response.text) for name, response in bodies.items()},
    ) == (
        200,
        201,
        200,
        200,
        200,
        409,
        {"detail": NOT_LOADED_DETAIL},
        404,
        204,
        COOKIE,
        {name: [] for name in bodies},
    )


def test_a_refused_api_write_echoes_no_canary(http, isolated_home):
    recipe_outside = http.post(
        COLLECTION,
        json={
            "values": {
                "label": "ana",
                "hosts": [HOST],
                "cookie": COOKIE,
                "refresh_url": "https://other.client.test/token",
                "refresh_extract": "token",
                "refresh_body": REFRESH_BODY,
            }
        },
    )
    too_long = http.post(
        COLLECTION,
        json={
            "values": {
                "label": "a" * 65,
                "hosts": [HOST],
                "cookie": COOKIE,
                "authorization": AUTHORIZATION,
            }
        },
    )
    state = http.post(
        COLLECTION,
        json={"values": {"label": "bia", "hosts": [HOST], "cookie": COOKIE, "state": "expired"}},
    )

    assert (
        recipe_outside.status_code,
        too_long.status_code,
        state.status_code,
        {
            "recipe": leaked(recipe_outside.text),
            "label": leaked(too_long.text),
            "state": leaked(state.text),
        },
        stored_labels(isolated_home),
    ) == (422, 422, 422, {"recipe": [], "label": [], "state": []}, ["anonymous"])


def test_neither_the_log_nor_the_audit_line_carries_a_canary(
    http, caplog, isolated_home
):
    caplog.set_level(logging.DEBUG)
    created = http.post(COLLECTION, json={"values": CREATED})
    patched = http.patch(f"{COLLECTION}/ana", json={"values": {"cookie": COOKIE}})
    settings = http.patch(f"{BASE}/settings", json={"values": {"environment": "prod"}})
    added = http.post(
        COLLECTION,
        json={
            "values": {
                "label": "bia",
                "hosts": [HOST],
                "cookie": COOKIE,
                "refresh_url": f"https://{HOST}/token",
                "refresh_extract": "access_token",
                "refresh_body": REFRESH_BODY,
            }
        },
    )
    removed = http.delete(f"{COLLECTION}/bia")
    deleted = http.delete(f"{COLLECTION}/ana")
    lines = audit_lines(list(caplog.records))

    assert (
        created.status_code,
        patched.status_code,
        settings.status_code,
        added.status_code,
        removed.status_code,
        deleted.status_code,
        bool(caplog.records),
        lines,
        leaked(caplog.text),
    ) == (
        201,
        200,
        200,
        201,
        204,
        204,
        True,
        [
            f"{AUDIT_PREFIX} plugin={PLUGIN_NAME} kind=collection target=identities "
            "item_id=ana changed=authorization,cookie,hosts,label,refresh_body,"
            "refresh_extract,refresh_method,refresh_url scope=full",
            f"{AUDIT_PREFIX} plugin={PLUGIN_NAME} kind=collection target=identities "
            "item_id=ana changed=cookie scope=full",
            f"{AUDIT_PREFIX} plugin={PLUGIN_NAME} kind=settings target=settings "
            "item_id=None changed=environment scope=full",
            f"{AUDIT_PREFIX} plugin={PLUGIN_NAME} kind=collection target=identities "
            "item_id=bia changed=cookie,hosts,label,refresh_body,refresh_extract,refresh_url scope=full",
            f"{AUDIT_PREFIX} plugin={PLUGIN_NAME} kind=collection target=identities "
            "item_id=bia changed= scope=full",
            f"{AUDIT_PREFIX} plugin={PLUGIN_NAME} kind=collection target=identities "
            "item_id=ana changed= scope=full",
        ],
        [],
    )


def test_the_audit_line_is_written_only_after_a_confirmed_write(http, caplog):
    """A refused write adds no audit line: the trail never announces a change that did not happen."""
    caplog.set_level(logging.INFO)
    before = audit_lines(list(caplog.records))
    refused = http.post(
        COLLECTION,
        json={"values": {"label": "ana", "hosts": [HOST], "cookie": COOKIE, "state": "expired"}},
    )
    after = audit_lines(list(caplog.records))

    assert (refused.status_code, before, after) == (422, [], [])
