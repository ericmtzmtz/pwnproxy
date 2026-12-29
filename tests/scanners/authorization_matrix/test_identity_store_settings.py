"""The ``settings`` table of the identity store: migration and writes.

``environment`` lives in ``identities.db`` so a change is transactional with the
identity writes and the operator has one file to back up. The table was added after v1
shipped, so the migration is tested against a file written with the schema **as it was
released** — the DDL is copied here literally instead of imported from the product, or
the test would only prove that today's schema equals itself.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from pwnproxy.plugins.scanners.authorization_matrix import messages_identity as messages
from pwnproxy.plugins.scanners.authorization_matrix.errors import IdentityConfigurationError
from pwnproxy.plugins.scanners.authorization_matrix.identities.models import ANONYMOUS_LABEL
from pwnproxy.plugins.scanners.authorization_matrix.identities.store import IdentityStore

HOST = "app.client.test"
COOKIE = "session=8b0e1f6d4c2a-SECRET"
MARKER = "qa+marker-1@client.test"

#: ``identities`` as v1 shipped it: eight columns, no ``settings`` table.
_RELEASED_SCHEMA = """
CREATE TABLE identities (
    label               TEXT PRIMARY KEY,
    role_note           TEXT NOT NULL DEFAULT '',
    credential_headers  TEXT NOT NULL DEFAULT '{}',
    refresh_recipe      TEXT,
    seeded_markers      TEXT NOT NULL DEFAULT '[]',
    state               TEXT NOT NULL DEFAULT 'active',
    is_anonymous        INTEGER NOT NULL DEFAULT 0,
    hosts               TEXT NOT NULL DEFAULT '[]'
)
"""


def _released_store(path: Path) -> None:
    """Write an ``identities.db`` the way an older build left it, rows included."""
    connection = sqlite3.connect(str(path))
    try:
        connection.executescript(_RELEASED_SCHEMA)
        connection.execute(
            "INSERT INTO identities (label, role_note, credential_headers, state, is_anonymous) "
            "VALUES (?, ?, '{}', 'active', 1)",
            (ANONYMOUS_LABEL, "unauthenticated visitor"),
        )
        connection.execute(
            "INSERT INTO identities (label, role_note, credential_headers, seeded_markers, state, hosts) "
            "VALUES ('ana', 'tenant-a user', ?, ?, 'expired', ?)",
            ('{"Cookie": "' + COOKIE + '"}', '["' + MARKER + '"]', '["' + HOST + '"]'),
        )
        connection.commit()
    finally:
        connection.close()


def _tables(path: Path) -> list[str]:
    """Names of the tables in the file, sorted."""
    connection = sqlite3.connect(str(path))
    try:
        return [
            str(row[0])
            for row in connection.execute("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
        ]
    finally:
        connection.close()


def _setting_rows(path: Path) -> list[tuple]:
    """Raw ``settings`` rows, to prove a rewrite updates instead of adding one."""
    connection = sqlite3.connect(str(path))
    try:
        return [tuple(row) for row in connection.execute("SELECT key, value FROM settings ORDER BY key")]
    finally:
        connection.close()


def test_a_store_from_before_the_settings_table_gains_it_and_keeps_rows_and_credentials(tmp_path):
    path = tmp_path / "identities.db"
    _released_store(path)

    first = IdentityStore(path)
    try:
        migrated = first.list()
        settings = first.read_settings()
    finally:
        first.close()
    second = IdentityStore(path)
    try:
        again = second.list()
        tables = _tables(path)
    finally:
        second.close()

    assert {
        "rows": [
            (
                item.label,
                item.role_note,
                dict(item.credential_headers),
                item.seeded_markers,
                item.state,
                item.hosts,
                item.is_anonymous,
            )
            for item in migrated
        ],
        "identical after reopening": again == migrated,
        "settings": settings,
        "tables": tables,
    } == {
        "rows": [
            (ANONYMOUS_LABEL, "unauthenticated visitor", {}, (), "active", (), True),
            ("ana", "tenant-a user", {"Cookie": COOKIE}, (MARKER,), "expired", (HOST,), False),
        ],
        "identical after reopening": True,
        "settings": {},
        "tables": ["identities", "settings"],
    }


def test_settings_are_written_in_place_and_survive_a_reopen(tmp_path):
    path = tmp_path / "identities.db"
    store = IdentityStore(path)
    store.write_settings({"environment": "prod"})
    first = store.read_settings()
    identities_before = store.list()
    store.write_settings({"environment": "staging"})
    second = store.read_settings()
    identities_after = store.list()
    store.close()

    reopened = IdentityStore(path)
    try:
        stored = reopened.read_settings()
    finally:
        reopened.close()

    assert (first, second, stored, _setting_rows(path), identities_after == identities_before) == (
        {"environment": "prod"},
        {"environment": "staging"},
        {"environment": "staging"},
        [("environment", "staging")],
        True,
    )


def test_an_unknown_setting_is_refused_and_nothing_is_written(tmp_path):
    path = tmp_path / "identities.db"
    store = IdentityStore(path)
    try:
        with pytest.raises(IdentityConfigurationError) as error:
            store.write_settings({"environment": "prod", "environ": "CANARY-value"})
        stored = store.read_settings()
    finally:
        store.close()

    assert (str(error.value), stored, _setting_rows(path)) == (
        messages.settings_unknown_key("environ", ("environment",)),
        {},
        [],
    )


def test_a_fresh_store_declares_no_setting(tmp_path):
    store = IdentityStore(tmp_path / "identities.db")
    try:
        settings = store.read_settings()
    finally:
        store.close()

    assert settings == {}
