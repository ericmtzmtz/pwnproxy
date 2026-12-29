"""The identity store: the fixed anonymous row and the ceiling of four."""

from __future__ import annotations

import sqlite3

import pytest

from pwnproxy.plugins.scanners.authorization_matrix.errors import IdentityConfigurationError
from pwnproxy.plugins.scanners.authorization_matrix.identities.models import (
    ANONYMOUS_LABEL,
    MAX_AUTHENTICATED,
    TestIdentity,
)
from pwnproxy.plugins.scanners.authorization_matrix.identities.store import (
    IdentityStore,
    identities_db_path,
)

COOKIE_VALUE = "session=8b0e1f6d4c2a-SECRET"
HOST = "app.client.test"


def _store(tmp_path) -> IdentityStore:
    return IdentityStore(tmp_path / "identities.db")


def _identity(label: str, **overrides) -> TestIdentity:
    values = {
        "label": label,
        "role_note": "tenant-a user",
        "credential_headers": {"Cookie": COOKIE_VALUE},
        "hosts": (HOST,),
    }
    values.update(overrides)
    return TestIdentity(**values)


def test_the_store_lives_in_the_config_directory_and_uses_wal(tmp_path, monkeypatch):
    """D18: a global base at ``config_dir()/identities.db``, same engine pattern."""
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(tmp_path / "cfg"))
    path = identities_db_path()
    store = IdentityStore()
    opened = store.path
    store.close()
    connection = sqlite3.connect(str(path))
    try:
        journal = connection.execute("PRAGMA journal_mode").fetchone()[0]
    finally:
        connection.close()

    assert (opened, path, path.exists(), journal) == (
        tmp_path / "cfg" / "identities.db",
        tmp_path / "cfg" / "identities.db",
        True,
        "wal",
    )


def test_a_fresh_store_already_has_a_usable_anonymous_identity(tmp_path):
    store = _store(tmp_path)
    try:
        identities = store.list()
    finally:
        store.close()

    assert [(item.label, item.is_anonymous, item.has_credentials, item.state) for item in identities] == [
        (ANONYMOUS_LABEL, True, False, "active")
    ]
    assert identities[0].refresh_recipe is None


def test_the_anonymous_identity_cannot_be_recreated_removed_or_expired(tmp_path):
    store = _store(tmp_path)
    try:
        outcomes = []
        for call in (
            lambda: store.add(TestIdentity(label=ANONYMOUS_LABEL, credential_headers={"Cookie": "a=b"})),
            lambda: store.remove(ANONYMOUS_LABEL),
            lambda: store.mark_expired(ANONYMOUS_LABEL),
        ):
            with pytest.raises(IdentityConfigurationError) as error:
                call()
            outcomes.append(str(error.value))
    finally:
        store.close()

    assert outcomes == [
        "The anonymous identity is built in and cannot be created, replaced or removed.",
        "The anonymous identity is built in and cannot be created, replaced or removed.",
        "The anonymous identity cannot be marked expired: it carries no credentials.",
    ]


def test_four_authenticated_identities_are_accepted(tmp_path):
    store = _store(tmp_path)
    try:
        for label in ("ana", "bruno", "carla", "diego"):
            store.add(_identity(label))
        authenticated = store.count_authenticated()
        listed = [item.label for item in store.list()]
    finally:
        store.close()

    assert (authenticated, listed) == (MAX_AUTHENTICATED, [ANONYMOUS_LABEL, "ana", "bruno", "carla", "diego"])


def test_a_fifth_authenticated_identity_is_rejected_and_not_created(tmp_path):
    store = _store(tmp_path)
    try:
        for label in ("ana", "bruno", "carla", "diego"):
            store.add(_identity(label))

        with pytest.raises(IdentityConfigurationError) as error:
            store.add(_identity("elena"))

        remaining = store.count_authenticated()
        present = store.get("elena")
    finally:
        store.close()

    assert str(error.value) == (
        "pwnproxy v1 supports at most 4 authenticated identities plus the anonymous one; "
        "'elena' was not created. Remove one first with 'pwnproxy identity remove <label>'."
    )
    assert (remaining, present) == (4, None)


def test_a_duplicate_label_is_rejected(tmp_path):
    store = _store(tmp_path)
    try:
        store.add(_identity("ana"))
        with pytest.raises(IdentityConfigurationError) as error:
            store.add(_identity("ana", credential_headers={"Authorization": "Bearer other"}))
    finally:
        store.close()

    assert str(error.value) == "An identity labelled 'ana' already exists; remove it first or pick another label."


def test_an_identity_without_credentials_is_rejected(tmp_path):
    store = _store(tmp_path)
    try:
        with pytest.raises(IdentityConfigurationError) as error:
            store.add(TestIdentity(label="ana"))
    finally:
        store.close()

    assert "needs at least one credential header (--cookie or --authorization)" in str(error.value)


def test_credentials_survive_a_reopen_and_are_not_in_the_repr(tmp_path):
    store = _store(tmp_path)
    try:
        store.add(_identity("ana", seeded_markers=("qa+marker-7f3a@example.test",)))
    finally:
        store.close()
    reopened = _store(tmp_path)
    try:
        identity = reopened.get("ana")
    finally:
        reopened.close()

    assert identity is not None
    assert identity.credential_headers == {"Cookie": COOKIE_VALUE}
    assert identity.seeded_markers == ("qa+marker-7f3a@example.test",)
    assert COOKIE_VALUE not in repr(identity)
    assert "ana" in repr(identity)


def test_the_summary_carries_no_credential_value(tmp_path):
    store = _store(tmp_path)
    try:
        store.add(_identity("ana"))
        identity = store.get("ana")
    finally:
        store.close()

    assert identity is not None
    summary = identity.summary()
    assert (summary.has_credentials, summary.has_refresh_recipe, summary.seeded_marker_count) == (
        True,
        False,
        0,
    )
    assert COOKIE_VALUE not in summary.render_line()
    assert summary.render_line() == (
        f"ana\tstate=active\tcredentials=yes\trefresh=no\tmarkers=0\thosts={HOST}\trole=tenant-a user"
    )


def test_only_cookie_and_authorization_are_credential_headers():
    with pytest.raises(IdentityConfigurationError) as error:
        TestIdentity(label="ana", credential_headers={"X-Api-Key": "k"})

    assert str(error.value).startswith("'X-Api-Key' is not a credential header.")


def test_header_names_are_canonicalised():
    identity = TestIdentity(label="ana", credential_headers={"cookie": "a=b", "authorization": "Bearer t"})

    assert identity.credential_headers == {"Cookie": "a=b", "Authorization": "Bearer t"}


def test_refresh_recipe_and_expiry_are_stored(tmp_path):
    store = _store(tmp_path)
    recipe = {"method": "POST", "url": f"https://{HOST}/token", "body": "", "extract": "token"}
    try:
        store.add(_identity("ana", refresh_recipe=recipe))
        store.mark_expired("ana")
        identity = store.get("ana")
    finally:
        store.close()

    assert identity is not None
    assert identity.refresh_recipe is not None
    assert (identity.state, dict(identity.refresh_recipe)) == ("expired", recipe)


def test_removing_a_missing_label_says_so(tmp_path):
    store = _store(tmp_path)
    try:
        with pytest.raises(IdentityConfigurationError) as error:
            store.remove("nobody")
    finally:
        store.close()

    assert str(error.value) == "There is no identity labelled 'nobody'."


def test_the_store_refuses_an_authenticated_identity_without_hosts(tmp_path):
    """Last line of the host rule in the store itself (the CLI checks it first)."""
    store = _store(tmp_path)
    try:
        with pytest.raises(IdentityConfigurationError) as error:
            store.add(_identity("ana", hosts=()))
        present = store.get("ana")
    finally:
        store.close()

    assert (str(error.value), present) == (
        "Identity 'ana' declares no host, so its credentials would never be sent. Add at least one "
        "with --host <host> (host or host:port, no scheme, no wildcards): the matrix only replays "
        "towards the hosts an identity declares. No request was sent.",
        None,
    )


def test_declared_hosts_are_canonicalised_and_survive_a_reopen(tmp_path):
    store = _store(tmp_path)
    try:
        store.add(_identity("ana", hosts=("App.Client.Test:443", "app.client.test", "app.client.test:8443")))
    finally:
        store.close()
    reopened = _store(tmp_path)
    try:
        identity = reopened.get("ana")
    finally:
        reopened.close()

    assert identity is not None
    summary_line = identity.summary().render_line()
    assert (identity.hosts, summary_line) == (
        ("app.client.test", "app.client.test:8443"),
        "ana\tstate=active\tcredentials=yes\trefresh=no\tmarkers=0\t"
        "hosts=app.client.test, app.client.test:8443\trole=tenant-a user",
    )


def test_the_anonymous_identity_cannot_declare_hosts(tmp_path):
    store = _store(tmp_path)
    try:
        with pytest.raises(IdentityConfigurationError) as error:
            store.add_hosts(ANONYMOUS_LABEL, ["app.client.test"])
    finally:
        store.close()

    assert str(error.value) == (
        "The anonymous identity declares no hosts: it carries no credentials, so there is nothing to "
        "restrict. Declare hosts on the authenticated identities instead."
    )


def test_a_store_from_before_hosts_migrates_in_place_and_keeps_every_row(tmp_path):
    """The operator's existing ``identities.db`` must open, with its rows intact.

    Written with the pre-hosts schema on purpose: an upgrade that dropped the file (or
    refused to open it) would hide the whole configuration behind one new column.
    """
    path = tmp_path / "identities.db"
    connection = sqlite3.connect(str(path))
    connection.executescript(
        "CREATE TABLE identities (label TEXT PRIMARY KEY, role_note TEXT NOT NULL DEFAULT '',"
        " credential_headers TEXT NOT NULL DEFAULT '{}', refresh_recipe TEXT,"
        " seeded_markers TEXT NOT NULL DEFAULT '[]', state TEXT NOT NULL DEFAULT 'active',"
        " is_anonymous INTEGER NOT NULL DEFAULT 0);"
        "INSERT INTO identities (label, role_note, credential_headers, is_anonymous)"
        " VALUES ('anonymous', 'built in', '{}', 1);"
        f"INSERT INTO identities (label, role_note, credential_headers) VALUES ('ana', 'old row', "
        f"'{{\"Cookie\": \"{COOKIE_VALUE}\"}}');"
    )
    connection.commit()
    connection.close()

    store = _store(tmp_path)
    try:
        legacy = store.get("ana")
        anonymous = store.get(ANONYMOUS_LABEL)
        completed = store.add_hosts("ana", [HOST])
        usable = store.get("ana")
    finally:
        store.close()

    assert legacy is not None
    assert anonymous is not None
    assert usable is not None
    assert (legacy.credential_headers, legacy.hosts, anonymous.is_anonymous, completed, usable.hosts) == (
        {"Cookie": COOKIE_VALUE},
        (),
        True,
        (HOST,),
        (HOST,),
    )


def test_add_hosts_cannot_smuggle_a_refresh_recipe_onto_a_foreign_host(tmp_path):
    """Completing a legacy row revalidates its recipe against the new hosts."""
    path = tmp_path / "identities.db"
    connection = sqlite3.connect(str(path))
    connection.executescript(
        "CREATE TABLE identities (label TEXT PRIMARY KEY, role_note TEXT NOT NULL DEFAULT '',"
        " credential_headers TEXT NOT NULL DEFAULT '{}', refresh_recipe TEXT,"
        " seeded_markers TEXT NOT NULL DEFAULT '[]', state TEXT NOT NULL DEFAULT 'active',"
        " is_anonymous INTEGER NOT NULL DEFAULT 0);"
        "INSERT INTO identities (label, credential_headers, refresh_recipe) VALUES ('ana', "
        f"'{{\"Cookie\": \"{COOKIE_VALUE}\"}}', "
        "'{\"url\": \"https://other.test/token\", \"extract\": \"token\"}');"
    )
    connection.commit()
    connection.close()

    store = _store(tmp_path)
    try:
        with pytest.raises(IdentityConfigurationError) as error:
            store.add_hosts("ana", [HOST])
        stored = store.get("ana")
    finally:
        store.close()

    assert stored is not None
    assert (
        str(error.value).startswith("The refresh recipe of identity 'ana' points at 'other.test'"),
        stored.hosts,
    ) == (True, ())
