"""The configuration seam, called the way the core calls it: direct, no HTTP.

The core answers a plugin that is **not** loaded with a *disposable* instance — built by
the catalog factory, ``on_load`` never called, no ``PluginContext`` — and asks it to read
and write the configuration (``config_service._instance``). That case is what this file
covers, one rule at a time: what a client gets, what the store keeps, and which field a
refusal names. The HTTP surface and the capacity of the collection are
``test_plugin_config_api.py``; the live application to a running matrix is
``test_plugin_config_live.py``.
"""

from __future__ import annotations

import json

import pytest

from pwnproxy.plugins.core.config_schema import PluginItemNotFound, PluginValidationError
from pwnproxy.plugins.scanners.authorization_matrix import messages_identity as messages
from pwnproxy.plugins.scanners.authorization_matrix import messages_import
from pwnproxy.plugins.scanners.authorization_matrix.config import ACTIONS
from pwnproxy.plugins.scanners.authorization_matrix.identities.models import TestIdentity
from pwnproxy.plugins.scanners.authorization_matrix.identities.store import (
    IdentityStore,
    identities_db_path,
)
from pwnproxy.plugins.scanners.authorization_matrix.liveness import IdentityLiveness
from pwnproxy.plugins.scanners.authorization_matrix.plugin import AuthorizationMatrixPlugin
from pwnproxy.plugins.scanners.authorization_matrix.plugin_config import PluginConfiguration
from pwnproxy.plugins.scanners.authorization_matrix.session import MatrixSession, MatrixSettings

HOST = "app.client.test"
COOKIE = "session=ana-FAKE-COOKIE"
AUTHORIZATION = "Bearer FAKE-TOKEN-TEST"
BIA_COOKIE = "session=bia-FAKE-COOKIE"
CANARIES = (COOKIE, AUTHORIZATION, BIA_COOKIE, "FAKE-COOKIE")
ACTION_NAMES = tuple(spec.name for spec in ACTIONS)


def ana(**overrides) -> TestIdentity:
    """An identity of the store with one cookie and one declared host."""
    values = {
        "label": "ana",
        "role_note": "tenant-a user",
        "credential_headers": {"Cookie": COOKIE},
        "hosts": (HOST,),
    }
    values.update(overrides)
    return TestIdentity(**values)


def store_with(*identities: TestIdentity) -> IdentityStore:
    """Open the global store of the isolated config dir and add ``identities`` to it."""
    store = IdentityStore()
    for identity in identities:
        store.add(identity)
    return store


def stored() -> list[TestIdentity]:
    """Every identity of the store, anonymous first."""
    store = IdentityStore()
    try:
        return store.list()
    finally:
        store.close()


def liveness_of(store: IdentityStore) -> IdentityLiveness:
    """Real liveness over ``store``, so the revive rule is exercised, not mocked."""
    return IdentityLiveness(store=store)


def fake_session(store: IdentityStore, environment: str = "unknown") -> MatrixSession:
    """The smallest session the seam needs: the settings in force and an open store."""
    return MatrixSession(settings=MatrixSettings(environment=environment), identities=store)


class TestDisposableInstance:
    """A plugin that is not loaded answers every method without side effects."""

    def test_creating_an_instance_touches_no_file(self, isolated_home):
        plugin = AuthorizationMatrixPlugin()

        assert (plugin.session, plugin.runner, isolated_home.exists()) == (None, None, True)

    def test_the_schema_needs_no_store(self, isolated_home):
        plugin = AuthorizationMatrixPlugin()
        schema = plugin.config_schema()

        assert (
            schema.plugin,
            [collection.name for collection in schema.collections],
            identities_db_path().exists(),
        ) == ("authorization-matrix", ["identities"], False)

    def test_reading_the_settings_creates_the_store_and_reports_the_defaults(self, isolated_home):
        plugin = AuthorizationMatrixPlugin()

        settings = plugin.config_read()

        assert (settings, identities_db_path().is_file()) == (
            {"environment": "unknown", "anonymous_identity": "anonymous"},
            True,
        )
        assert [identity.label for identity in stored()] == ["anonymous"]

    def test_writing_a_setting_is_persisted_and_read_back(self, isolated_home):
        plugin = AuthorizationMatrixPlugin()

        plugin.config_write({"environment": "prod"})
        first = plugin.config_read()
        store = IdentityStore()
        try:
            persisted = store.read_settings()
        finally:
            store.close()

        assert (first, plugin.config_read(), persisted) == (
            {"environment": "prod", "anonymous_identity": "anonymous"},
            {"environment": "prod", "anonymous_identity": "anonymous"},
            {"environment": "prod"},
        )

    def test_the_live_session_is_the_fallback_of_the_environment(self, isolated_home):
        store = IdentityStore()
        try:
            fallback = PluginConfiguration(
                session=fake_session(store, environment="staging")
            ).config_read()
            written = PluginConfiguration(session=fake_session(store, environment="staging"))
            written.config_write({"environment": "dev"})
            after = written.config_read()["environment"]
        finally:
            store.close()

        assert (fallback["environment"], after) == ("staging", "dev")

    def test_an_unknown_key_is_refused_with_its_own_message_and_nothing_is_written(self, isolated_home):
        configuration = PluginConfiguration()

        with pytest.raises(PluginValidationError) as raised:
            configuration.config_write({"environment": "prod", "env": "prod"})

        assert (raised.value.field, raised.value.message) == (
            "identities",
            messages.settings_unknown_key("env", ("environment",)),
        )
        assert configuration.config_read()["environment"] == "unknown"


class TestCollection:
    """The items of ``identities``: flat, without the anonymous row, never a secret."""

    def test_the_anonymous_row_is_not_an_item(self, isolated_home):
        store_with(ana()).close()

        items = PluginConfiguration().collection_list("identities")

        assert items == [
            {
                "id": "ana",
                "label": "ana",
                "role_note": "tenant-a user",
                "hosts": [HOST],
                "markers": [],
                "state": "active",
                "cookie__set": True,
                "authorization__set": False,
                "refresh_body__set": False,
            }
        ]

    def test_a_created_identity_is_flat_and_carries_no_secret(self, isolated_home):
        created = PluginConfiguration().collection_create(
            "identities", {"label": "ana", "hosts": [HOST], "cookie": COOKIE, "markers": ["m-1"]}
        )

        assert (created, [secret for secret in CANARIES if secret in json.dumps(created)]) == (
            {
                "id": "ana",
                "label": "ana",
                "role_note": "",
                "hosts": [HOST],
                "markers": ["m-1"],
                "state": "active",
                "cookie__set": True,
                "authorization__set": False,
                "refresh_body__set": False,
            },
            [],
        )
        assert [(identity.label, dict(identity.credential_headers)) for identity in stored()] == [
            ("anonymous", {}),
            ("ana", {"Cookie": COOKIE}),
        ]

    def test_a_recipe_is_reported_but_its_body_is_only_set_or_unset(self, isolated_home):
        created = PluginConfiguration().collection_create(
            "identities",
            {
                "label": "ana",
                "hosts": [HOST],
                "cookie": COOKIE,
                "refresh_method": "POST",
                "refresh_url": f"https://{HOST}/token",
                "refresh_body": f"refresh={COOKIE}",
                "refresh_extract": "data.token",
            },
        )

        assert (
            created["refresh_method"],
            created["refresh_url"],
            created["refresh_extract"],
            created["refresh_body__set"],
            [secret for secret in CANARIES if secret in json.dumps(created)],
        ) == ("POST", f"https://{HOST}/token", "data.token", True, [])

    def test_a_partial_write_changes_only_what_it_sends(self, isolated_home):
        store_with(ana()).close()

        updated = PluginConfiguration().collection_update(
            "identities", "ana", {"role_note": "tenant-a admin"}
        )

        assert (updated["role_note"], updated["hosts"], updated["cookie__set"]) == (
            "tenant-a admin",
            [HOST],
            True,
        )

    def test_an_empty_secret_removes_its_header(self, isolated_home):
        store_with(ana(credential_headers={"Cookie": COOKIE, "Authorization": AUTHORIZATION})).close()

        updated = PluginConfiguration().collection_update("identities", "ana", {"cookie": ""})

        assert (updated["cookie__set"], updated["authorization__set"]) == (False, True)
        assert dict(stored()[1].credential_headers) == {"Authorization": AUTHORIZATION}

    def test_removing_the_last_credential_is_refused_and_named(self, isolated_home):
        store_with(ana()).close()

        with pytest.raises(PluginValidationError) as raised:
            PluginConfiguration().collection_update("identities", "ana", {"cookie": ""})

        assert (raised.value.field, raised.value.message) == (
            "identities.cookie",
            messages.identity_missing_credentials("ana"),
        )
        assert dict(stored()[1].credential_headers) == {"Cookie": COOKIE}

    def test_a_deleted_identity_leaves_the_store_without_it(self, isolated_home):
        store_with(ana()).close()

        PluginConfiguration().collection_delete("identities", "ana")

        assert [identity.label for identity in stored()] == ["anonymous"]

    def test_an_unknown_item_is_the_404_of_the_contract(self, isolated_home):
        configuration = PluginConfiguration()

        with pytest.raises(PluginItemNotFound) as updated:
            configuration.collection_update("identities", "nobody", {"role_note": "x"})
        with pytest.raises(PluginItemNotFound) as deleted:
            configuration.collection_delete("identities", "nobody")

        assert (updated.value.collection, updated.value.item_id, deleted.value.item_id) == (
            "identities",
            "nobody",
            "nobody",
        )

    def test_the_anonymous_row_has_no_item_so_it_cannot_be_edited_or_deleted(self, isolated_home):
        configuration = PluginConfiguration()

        with pytest.raises(PluginItemNotFound):
            configuration.collection_update("identities", "anonymous", {"role_note": "x"})
        with pytest.raises(PluginItemNotFound):
            configuration.collection_delete("identities", "anonymous")

        assert [identity.label for identity in stored()] == ["anonymous"]

    def test_an_undeclared_collection_is_refused_by_name(self, isolated_home):
        with pytest.raises(PluginValidationError) as raised:
            PluginConfiguration().collection_list("webhooks")

        assert (raised.value.field, raised.value.message) == (
            "webhooks",
            messages.collection_unknown("webhooks", ("identities",)),
        )


class TestRefusalFields:
    """Every business rule of the store reaches the client with the field it is about."""

    @pytest.mark.parametrize(
        ("values", "field"),
        [
            ({"label": "ana", "cookie": COOKIE}, "identities.hosts"),
            ({"label": "ana", "hosts": [], "cookie": COOKIE}, "identities.hosts"),
            ({"label": "ana", "hosts": ["https://app.client.test"], "cookie": COOKIE}, "identities.hosts"),
            ({"label": "ana", "hosts": [HOST]}, "identities.cookie"),
            ({"label": "anonymous", "hosts": [HOST], "cookie": COOKIE}, "identities.label"),
            ({"label": "a" * 65, "hosts": [HOST], "cookie": COOKIE}, "identities.label"),
            ({"label": "ana", "hosts": [HOST], "cookie": COOKIE, "markers": ["m" * 257]}, "identities.markers"),
            (
                {
                    "label": "ana",
                    "hosts": [HOST],
                    "cookie": COOKIE,
                    "refresh_url": "https://other.client.test/token",
                    "refresh_extract": "token",
                },
                "identities.refresh_url",
            ),
            (
                {"label": "ana", "hosts": [HOST], "cookie": COOKIE, "refresh_url": f"https://{HOST}/token"},
                "identities.refresh_url",
            ),
        ],
    )
    def test_a_refused_create_names_its_field_and_writes_nothing(self, isolated_home, values, field):
        with pytest.raises(PluginValidationError) as raised:
            PluginConfiguration().collection_create("identities", values)

        assert (raised.value.field, [identity.label for identity in stored()]) == (
            field,
            ["anonymous"],
        )

    def test_a_repeated_label_is_named_as_the_label(self, isolated_home):
        store_with(ana()).close()

        with pytest.raises(PluginValidationError) as raised:
            PluginConfiguration().collection_create(
                "identities", {"label": "ana", "hosts": [HOST], "cookie": BIA_COOKIE}
            )

        assert (raised.value.field, raised.value.message) == (
            "identities.label",
            messages.identity_duplicate("ana"),
        )

    def test_renaming_is_refused_and_the_row_keeps_its_label(self, isolated_home):
        # The core never lets a `label` reach this method, so this call is exactly the
        # "another path" the store's guard is for: the plugin refuses on its own, with its
        # own message, and nothing is renamed.
        store_with(ana()).close()

        with pytest.raises(PluginValidationError) as raised:
            PluginConfiguration().collection_update("identities", "ana", {"label": "bia"})

        assert (raised.value.field, raised.value.message) == (
            "identities.label",
            messages.identity_field_immutable("ana"),
        )
        assert [identity.label for identity in stored()] == ["anonymous", "ana"]

    def test_writing_the_state_is_refused_as_a_read_only_field(self, isolated_home):
        store_with(ana()).close()

        with pytest.raises(PluginValidationError) as raised:
            PluginConfiguration().collection_update("identities", "ana", {"state": "expired"})

        assert (raised.value.field, raised.value.message) == (
            "identities.state",
            messages.identity_state_read_only(),
        )
        assert stored()[1].state == "active"


class TestLiveSession:
    """A write reaches a loaded plugin: the setting it applies and the identity it revives."""

    def test_a_new_environment_replaces_the_session_setting(self, isolated_home):
        store = IdentityStore()
        session = fake_session(store)
        try:
            PluginConfiguration(session=session).config_write({"environment": "dev"})
        finally:
            store.close()

        assert session.settings.environment == "dev"

    def test_a_new_credential_revives_an_expired_identity_for_the_matrix(self, isolated_home):
        store = store_with(ana())
        try:
            liveness = liveness_of(store)
            identity = store.get("ana")
            assert identity is not None
            liveness.expire(identity)
            configuration = PluginConfiguration(session=fake_session(store), liveness=liveness)

            updated = configuration.collection_update("identities", "ana", {"cookie": BIA_COOKIE})

            stored_identity = store.get("ana")
            assert stored_identity is not None
            assert (updated["state"], liveness.is_expired("ana"), stored_identity.state) == (
                "active",
                False,
                "active",
            )
        finally:
            store.close()

    def test_a_write_that_does_not_touch_the_credential_leaves_it_expired(self, isolated_home):
        store = store_with(ana())
        try:
            liveness = liveness_of(store)
            identity = store.get("ana")
            assert identity is not None
            liveness.expire(identity)
            configuration = PluginConfiguration(session=fake_session(store), liveness=liveness)

            updated = configuration.collection_update("identities", "ana", {"role_note": "still here"})

            assert (updated["state"], liveness.is_expired("ana")) == ("expired", True)
        finally:
            store.close()

    def test_the_session_store_is_the_one_written(self, isolated_home):
        store = IdentityStore()
        try:
            configuration = PluginConfiguration(session=fake_session(store))
            configuration.collection_create(
                "identities", {"label": "ana", "hosts": [HOST], "cookie": COOKIE}
            )
            in_session = [identity.label for identity in store.list()]
        finally:
            store.close()

        assert (in_session, [identity.label for identity in stored()]) == (
            ["anonymous", "ana"],
            ["anonymous", "ana"],
        )


class TestActions:
    """The two implemented actions read state only."""

    def test_validate_identities_reports_counts_and_the_reason(self, isolated_home):
        configuration = PluginConfiguration()

        not_ready = configuration.run_action("validate_identities", {})
        store_with(ana()).close()
        ready = configuration.run_action("validate_identities", {})

        assert (
            not_ready["ready"],
            not_ready["identities"],
            not_ready["authenticated"],
            not_ready["reason"],
        ) == (False, 1, 0, messages.identity_minimum(1))
        assert (ready, [secret for secret in CANARIES if secret in json.dumps(ready)]) == (
            {"ready": True, "identities": 2, "authenticated": 1, "reason": ""},
            [],
        )

    def test_identities_import_runs_the_ci_file_and_returns_its_summary(
        self, isolated_home, tmp_path, monkeypatch
    ):
        monkeypatch.setenv("ANA_COOKIE", "session=fake-import-value")
        path = tmp_path / "identities.toml"
        path.write_text(
            '[[identity]]\nlabel = "ana"\nhosts = ["app.client.test"]\n'
            'cookie = "session=${ANA_COOKIE}"\n',
            encoding="utf-8",
        )

        result = PluginConfiguration().run_action(
            "identities_import", {"path": str(path), "dry_run": False}
        )

        assert (
            result,
            [identity.label for identity in stored()],
        ) == (
            {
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
            ["anonymous", "ana"],
        )

    def test_identities_import_refuses_a_literal_credential_of_the_file(
        self, isolated_home, tmp_path
    ):
        path = tmp_path / "identities.toml"
        path.write_text(
            '[[identity]]\nlabel = "ana"\nhosts = ["app.client.test"]\n'
            'cookie = "session=FAKE-LITERAL-VALUE"\n',
            encoding="utf-8",
        )

        with pytest.raises(PluginValidationError) as raised:
            PluginConfiguration().run_action(
                "identities_import", {"path": str(path), "dry_run": False}
            )

        assert (raised.value.field, raised.value.message) == (
            "identities",
            messages_import.file_header_not_a_reference("ana", "cookie"),
        )
        assert [identity.label for identity in stored()] == ["anonymous"]

    def test_an_undeclared_action_is_refused_by_name(self, isolated_home):
        with pytest.raises(PluginValidationError) as raised:
            PluginConfiguration().run_action("send_test", {})

        assert (raised.value.field, raised.value.message) == (
            "identities",
            messages.action_unknown("send_test", ACTION_NAMES),
        )

    def test_the_declared_actions_are_the_four_of_the_schema(self):
        # The two identity actions this file covers, plus the two stateful probes
        # (dispatched in plugin.py, not here -- see test_plugin_stateful_dispatch.py).
        assert ACTION_NAMES == (
            "validate_identities",
            "identities_import",
            "probe_shadow_routes",
            "probe_ghost_fields",
        )
