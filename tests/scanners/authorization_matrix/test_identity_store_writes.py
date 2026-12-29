"""Partial writes to the identity store: merge, reactivation and refusals.

Three properties are what these tests protect, and each one is checked with its
negative:

* a write carries only the fields it names, so writing a role never rewrites a cookie;
* the whole identity is rebuilt and validated **before** the row is touched, so a
  refused write leaves the row byte for byte as it was (compared against the raw
  SQLite row, not against the model that produced it);
* a non-empty credential revives an ``expired`` identity; emptying the last credential
  is refused.

Every refusal is also a chance to leak: the canary test writes a credential value and
walks the refusal messages and the log looking for it.
"""

from __future__ import annotations

import logging
import sqlite3
from pathlib import Path

import pytest

from pwnproxy.plugins.scanners.authorization_matrix import messages_identity as messages
from pwnproxy.plugins.scanners.authorization_matrix.errors import IdentityConfigurationError
from pwnproxy.plugins.scanners.authorization_matrix.identities.models import ANONYMOUS_LABEL, TestIdentity
from pwnproxy.plugins.scanners.authorization_matrix.identities.store import IdentityStore

HOST = "app.client.test"
COOKIE = "session=8b0e1f6d4c2a-SECRET"
FRESH_COOKIE = "session=fresh-7c1d"
CANARY = "CANARY-value-must-never-be-printed"


def _recipe() -> dict[str, str]:
    """A complete refresh recipe towards :data:`HOST`."""
    return {"method": "POST", "url": f"https://{HOST}/token", "body": "", "extract": "access_token"}


def _seed(store: IdentityStore, label: str = "ana", **overrides) -> TestIdentity:
    """Store one authenticated identity and return it as it was created."""
    values: dict = {
        "label": label,
        "role_note": "tenant-a user",
        "credential_headers": {"Cookie": COOKIE},
        "hosts": (HOST,),
    }
    values.update(overrides)
    identity = TestIdentity(**values)
    store.add(identity)
    return identity


def _row(path: Path, label: str = "ana") -> tuple:
    """The raw row of ``label``, as SQLite has it (the bytes a write would change)."""
    connection = sqlite3.connect(str(path))
    try:
        row = connection.execute(
            "SELECT label, role_note, credential_headers, refresh_recipe, seeded_markers, state, "
            "is_anonymous, hosts FROM identities WHERE label = ?",
            (label,),
        ).fetchone()
    finally:
        connection.close()
    return tuple(row) if row is not None else ()


def test_a_partial_write_changes_only_the_fields_it_carries(tmp_path):
    path = tmp_path / "identities.db"
    store = IdentityStore(path)
    _seed(store, seeded_markers=("qa+marker-1@client.test",), refresh_recipe=_recipe())
    updated = store.update("ana", {"role_note": "tenant-b admin"})
    store.close()

    reopened = IdentityStore(path)
    try:
        stored = reopened.get("ana")
    finally:
        reopened.close()

    assert stored is not None
    assert {
        "returned role": updated.role_note,
        "stored": (
            stored.label,
            stored.role_note,
            dict(stored.credential_headers),
            dict(stored.refresh_recipe or {}),
            stored.seeded_markers,
            stored.state,
            stored.hosts,
        ),
    } == {
        "returned role": "tenant-b admin",
        "stored": (
            "ana",
            "tenant-b admin",
            {"Cookie": COOKIE},
            _recipe(),
            ("qa+marker-1@client.test",),
            "active",
            (HOST,),
        ),
    }


def test_a_written_credential_replaces_and_an_empty_one_deletes(tmp_path):
    store = IdentityStore(tmp_path / "identities.db")
    try:
        _seed(store, credential_headers={"Cookie": COOKIE, "Authorization": "Bearer old"})
        replaced = store.update("ana", {"authorization": "Bearer new"})
        emptied = store.update("ana", {"cookie": ""})
        stored = store.get("ana")
    finally:
        store.close()

    assert stored is not None
    assert (
        dict(replaced.credential_headers),
        dict(emptied.credential_headers),
        dict(stored.credential_headers),
        stored.has_credentials,
    ) == (
        {"Cookie": COOKIE, "Authorization": "Bearer new"},
        {"Authorization": "Bearer new"},
        {"Authorization": "Bearer new"},
        True,
    )


def test_removing_the_last_credential_is_refused_and_nothing_changes(tmp_path):
    path = tmp_path / "identities.db"
    store = IdentityStore(path)
    _seed(store)
    before = _row(path)
    try:
        with pytest.raises(IdentityConfigurationError) as error:
            store.update("ana", {"cookie": ""})
    finally:
        after = _row(path)
        store.close()

    assert (str(error.value), after) == (messages.identity_missing_credentials("ana"), before)


def test_the_label_cannot_be_renamed(tmp_path):
    # Defence in depth: the core refuses a write that carries the label long before this
    # point, but the store is the only guard on a write that arrives by another path
    # (the CI file), so it keeps its own refusal and its own message.
    path = tmp_path / "identities.db"
    store = IdentityStore(path)
    _seed(store)
    before = _row(path)
    try:
        with pytest.raises(IdentityConfigurationError) as error:
            store.update("ana", {"label": "bia", "role_note": "tenant-b admin"})
    finally:
        after = _row(path)
        store.close()

    assert (str(error.value), after) == (messages.identity_field_immutable("ana"), before)


def test_the_same_label_is_accepted_because_a_form_sends_it(tmp_path):
    store = IdentityStore(tmp_path / "identities.db")
    try:
        _seed(store)
        updated = store.update("ana", {"label": "ana", "role_note": "tenant-b admin"})
        present = store.get("ana")
    finally:
        store.close()

    assert present is not None
    assert (updated.label, updated.role_note, present.label) == ("ana", "tenant-b admin", "ana")


def test_an_unknown_label_is_refused(tmp_path):
    store = IdentityStore(tmp_path / "identities.db")
    try:
        _seed(store)
        with pytest.raises(IdentityConfigurationError) as error:
            store.update("nobody", {"role_note": "tenant-b admin"})
    finally:
        store.close()

    assert str(error.value) == messages.identity_unknown("nobody")


def test_the_anonymous_identity_is_not_written_through_an_update(tmp_path):
    path = tmp_path / "identities.db"
    store = IdentityStore(path)
    before = _row(path, ANONYMOUS_LABEL)
    try:
        errors = []
        for call in (
            lambda: store.update(ANONYMOUS_LABEL, {"role_note": "admin"}),
            lambda: store.revive(ANONYMOUS_LABEL),
        ):
            with pytest.raises(IdentityConfigurationError) as error:
                call()
            errors.append(str(error.value))
    finally:
        after = _row(path, ANONYMOUS_LABEL)
        store.close()

    assert (errors, after) == (
        [
            messages.identity_anonymous_not_editable(),
            messages.identity_anonymous_not_expirable(),
        ],
        before,
    )


@pytest.mark.parametrize(
    ("values", "expected"),
    [
        pytest.param(
            {"refresh_url": "https://other.test/token", "refresh_extract": "token"},
            lambda: messages.refresh_host_refused("ana", "other.test"),
            id="recipe-towards-a-foreign-host",
        ),
        pytest.param(
            {"role_note": "x" * 201},
            lambda: messages.identity_value_too_long("ana", "role_note", 200),
            id="value-above-its-limit",
        ),
        pytest.param(
            {"refresh_extract": ""},
            lambda: messages.refresh_recipe_incomplete("ana"),
            id="half-a-refresh-recipe",
        ),
        pytest.param(
            {"hosts": []},
            lambda: messages.identity_missing_hosts("ana"),
            id="hosts-emptied",
        ),
        pytest.param(
            {"hosts": 5},
            lambda: messages.identity_value_not_a_list("ana", "hosts"),
            id="hosts-not-a-list",
        ),
    ],
)
def test_an_invalid_write_leaves_the_store_as_it_was(tmp_path, values, expected):
    path = tmp_path / "identities.db"
    store = IdentityStore(path)
    _seed(store, seeded_markers=("qa+marker-1@client.test",), refresh_recipe=_recipe())
    before = _row(path)
    try:
        with pytest.raises(IdentityConfigurationError) as error:
            store.update("ana", values)
    finally:
        after = _row(path)
        store.close()

    assert (str(error.value), after) == (expected(), before)


def test_an_unknown_field_is_refused_by_name(tmp_path):
    path = tmp_path / "identities.db"
    store = IdentityStore(path)
    _seed(store)
    before = _row(path)
    try:
        with pytest.raises(IdentityConfigurationError) as error:
            store.update("ana", {"cookee": "session=x"})
    finally:
        after = _row(path)
        store.close()

    assert (str(error.value), after) == (messages.identity_field_unknown("cookee"), before)


def test_the_state_is_calculated_by_the_product_and_not_written(tmp_path):
    path = tmp_path / "identities.db"
    store = IdentityStore(path)
    _seed(store)
    before = _row(path)
    try:
        with pytest.raises(IdentityConfigurationError) as error:
            store.update("ana", {"state": "expired"})
    finally:
        after = _row(path)
        store.close()

    assert (str(error.value), after) == (messages.identity_state_read_only(), before)


def test_a_new_credential_returns_an_expired_identity_to_active(tmp_path):
    path = tmp_path / "identities.db"
    store = IdentityStore(path)
    _seed(store)
    store.mark_expired("ana")
    expired_identity = store.get("ana")
    assert expired_identity is not None
    expired = expired_identity.state
    updated = store.update("ana", {"cookie": FRESH_COOKIE})
    store.close()

    reopened = IdentityStore(path)
    try:
        stored = reopened.get("ana")
    finally:
        reopened.close()

    assert stored is not None
    assert (expired, updated.state, (stored.state, dict(stored.credential_headers))) == (
        "expired",
        "active",
        ("active", {"Cookie": FRESH_COOKIE}),
    )


def test_a_write_without_a_credential_keeps_the_identity_expired(tmp_path):
    path = tmp_path / "identities.db"
    store = IdentityStore(path)
    _seed(store)
    store.mark_expired("ana")
    store.update("ana", {"role_note": "still locked out"})
    store.close()

    reopened = IdentityStore(path)
    try:
        stored = reopened.get("ana")
    finally:
        reopened.close()

    assert stored is not None
    assert (stored.state, stored.role_note) == ("expired", "still locked out")


def test_revive_returns_an_expired_identity_to_active_and_keeps_its_data(tmp_path):
    path = tmp_path / "identities.db"
    store = IdentityStore(path)
    _seed(store, seeded_markers=("qa+marker-1@client.test",), refresh_recipe=_recipe())
    store.mark_expired("ana")
    revived = store.revive("ana")
    store.close()

    reopened = IdentityStore(path)
    try:
        stored = reopened.get("ana")
    finally:
        reopened.close()

    assert stored is not None
    assert (
        revived.state,
        stored.state,
        dict(stored.credential_headers),
        dict(stored.refresh_recipe or {}),
        stored.seeded_markers,
        stored.hosts,
    ) == (
        "active",
        "active",
        {"Cookie": COOKIE},
        _recipe(),
        ("qa+marker-1@client.test",),
        (HOST,),
    )


def test_reviving_an_unknown_label_is_refused(tmp_path):
    store = IdentityStore(tmp_path / "identities.db")
    try:
        _seed(store)
        with pytest.raises(IdentityConfigurationError) as error:
            store.revive("nobody")
    finally:
        store.close()

    assert str(error.value) == messages.identity_unknown("nobody")


def test_no_refusal_or_log_line_carries_a_credential(tmp_path, caplog):
    caplog.set_level(logging.DEBUG)
    store = IdentityStore(tmp_path / "identities.db")
    try:
        _seed(store, credential_headers={"Cookie": f"session={CANARY}"})
        refusals = []
        for values in (
            {"label": "bia"},
            {"cookie": ""},
            {"role_note": "x" * 201},
            {"state": "active"},
            {"cookee": CANARY},
        ):
            with pytest.raises(IdentityConfigurationError) as error:
                store.update("ana", values)
            refusals.append(str(error.value))
        identity = store.get("ana")
        assert identity is not None
        printed = repr(identity) + identity.summary().render_line()
    finally:
        store.close()

    assert (
        [text for text in refusals if CANARY in text],
        [record.getMessage() for record in caplog.records if CANARY in record.getMessage()],
        CANARY in printed,
    ) == ([], [], False)
