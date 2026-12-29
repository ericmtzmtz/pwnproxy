"""The ``settings`` table of the identity store: its schema and its two writes.

``environment`` lives in the same ``identities.db`` as the identities on purpose: one
file, one permission, one backup, and a CI import writes the environment and its
identities in **one** transaction.

Two entry points, one write: :func:`write_settings` is what every channel uses and
commits on its own; :func:`upsert_settings` is the same UPSERT **without** the commit, so
:mod:`pwnproxy.plugins.scanners.authorization_matrix.identities.store_import` reuses it
inside its single transaction.

A key the plugin does not declare is refused **before** any row is written — including
the valid keys of the same mapping — and the message lists what is accepted, so a client
that sends ``environ`` is told so instead of having the setting silently ignored.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Mapping
from pathlib import Path

from pwnproxy.plugins.scanners.authorization_matrix import messages_identity
from pwnproxy.plugins.scanners.authorization_matrix.errors import IdentityConfigurationError

#: Key/value table of the file. ``IF NOT EXISTS`` both ways: an ``identities.db`` created
#: by an older build gains it in ``_migrate``, with every row and every credential
#: untouched.
SETTINGS_TABLE = """
CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""

#: Settings the store accepts today. The plugin's published schema is what a channel
#: reads; this tuple is what the store accepts, so a write can never persist a key no
#: channel knows.
SETTINGS_KEYS: tuple[str, ...] = ("environment",)


def read_settings(connection: sqlite3.Connection) -> dict[str, str]:
    """Return the stored settings (``{}`` when none was ever written)."""
    rows = connection.execute("SELECT key, value FROM settings ORDER BY key").fetchall()
    return {str(row[0]): str(row[1]) for row in rows}


def write_settings(connection: sqlite3.Connection, path: Path, values: Mapping[str, str]) -> None:
    """Persist settings, refusing any key the plugin does not declare.

    A key that is not sent keeps its stored value, and writing the same key twice
    updates the row instead of adding a second one.

    Args:
        connection: Open connection to the identity store.
        path: File the store lives in (used for the error message only).
        values: Settings to write, by key (no value ever reaches a message or a log).

    Raises:
        IdentityConfigurationError: a key is unknown, or SQLite refuses the write.
    """
    try:
        upsert_settings(connection, values)
        connection.commit()
    except sqlite3.Error as exc:
        raise IdentityConfigurationError(
            messages_identity.identity_store_unavailable(str(path), str(exc))
        ) from exc


def upsert_settings(connection: sqlite3.Connection, values: Mapping[str, str]) -> None:
    """Write settings **without committing**: the caller owns the transaction.

    Exists so the CI file can write ``environment`` and its identities in one
    transaction (:mod:`pwnproxy.plugins.scanners.authorization_matrix.identities.store_import`);
    a single settings write goes through :func:`write_settings`, which commits.

    Raises:
        IdentityConfigurationError: a key the plugin does not declare.
    """
    unknown = sorted(key for key in values if key not in SETTINGS_KEYS)
    if unknown:
        raise IdentityConfigurationError(messages_identity.settings_unknown_key(unknown[0], SETTINGS_KEYS))
    connection.executemany(
        "INSERT INTO settings (key, value) VALUES (?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        [(key, str(values[key])) for key in values],
    )
