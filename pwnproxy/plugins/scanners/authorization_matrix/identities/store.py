"""Local SQLite store of test identities.

The store is a **global** base, not a session one: the identities belong to the team
and do not move with the session, like the plugin's settings and the activation table.
It lives at :func:`identities_db_path` (``config_dir()/identities.db``), with the same
engine pattern (plain SQLite file, ``WAL`` journal, owner-only permissions) as the
core's other global bases, and never leaves the machine. It is a plain SQLite file on
purpose: the operator can back it up or delete it, and no driver beyond the standard
library is involved.

The anonymous identity is seeded as a fixed row the moment the store is opened; its
:meth:`IdentityStore.add`, :meth:`IdentityStore.remove`,
:meth:`IdentityStore.mark_expired` and :meth:`IdentityStore.add_hosts` refuse to
touch it.

An identity row also carries the **hosts** its credentials may travel to. The column
was added after v1 shipped, so opening a store created by an older build migrates it
in place — adding the column and leaving every row, credential included, untouched.
A row with no hosts keeps loading and is simply not usable by the matrix until
:meth:`IdentityStore.add_hosts` completes it (the alternative, refusing to open the
store, would hide the operator's whole configuration behind one missing field).

The same file holds a ``settings`` table (one file, one permission, one backup) and an
identity can be written **partially** (:meth:`IdentityStore.update`, which rebuilds and
validates the whole identity before storing it) or revived
(:meth:`IdentityStore.revive`). The bodies live in the ``store_writes``, ``store_merge``
and ``store_settings`` siblings and the row layout in ``row_mapping``, inside this
package, to keep this module within the line budget.
"""

from __future__ import annotations

import contextlib
import json
import sqlite3
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from pwnproxy.plugins.scanners.authorization_matrix import messages_identity
from pwnproxy.plugins.scanners.authorization_matrix.errors import IdentityConfigurationError
from pwnproxy.plugins.scanners.authorization_matrix.hosts import hosts_for
from pwnproxy.plugins.scanners.authorization_matrix.identities.models import (
    ANONYMOUS_LABEL,
    MAX_AUTHENTICATED,
    TestIdentity,
    anonymous_identity,
)
from pwnproxy.plugins.scanners.authorization_matrix.identities.row_mapping import identity_from_row
from pwnproxy.plugins.scanners.authorization_matrix.identities.store_writes import (
    SETTINGS_TABLE,
    read_settings,
    revive_identity,
    update_identity,
    write_settings,
)
from pwnproxy.shared.config_dir import config_dir

#: File name of the global identity store inside ``config_dir()``.
IDENTITIES_DB_NAME = "identities.db"

_IDENTITIES_TABLE = """
CREATE TABLE IF NOT EXISTS identities (
    label               TEXT PRIMARY KEY,
    role_note           TEXT NOT NULL DEFAULT '',
    credential_headers  TEXT NOT NULL DEFAULT '{}',
    refresh_recipe      TEXT,
    seeded_markers      TEXT NOT NULL DEFAULT '[]',
    state               TEXT NOT NULL DEFAULT 'active',
    is_anonymous        INTEGER NOT NULL DEFAULT 0,
    hosts               TEXT NOT NULL DEFAULT '[]'
);
"""

#: The two tables of the file, each statement closed with ``;`` because
#: ``executescript`` runs them in one pass. ``settings`` is created again in
#: :meth:`IdentityStore._migrate`, so an ``identities.db`` from an older build gains it
#: with every row intact.
_SCHEMA = _IDENTITIES_TABLE + SETTINGS_TABLE

#: Column added after the first release; ``ALTER TABLE`` cannot carry it as
#: ``NOT NULL`` without a default, which is why the default is written here.
_HOSTS_COLUMN = ("hosts", "TEXT NOT NULL DEFAULT '[]'")


def identities_db_path() -> Path:
    """The global identity store: ``<config_dir>/identities.db``.

    The ONE definition of the path: derived from :func:`config_dir`, so
    ``PWNPROXY_CONFIG_DIR`` moves it with the rest of the data. Global and not per
    session on purpose - the identities belong to the team.
    """
    return config_dir() / IDENTITIES_DB_NAME


class IdentityStore:
    """Read/write access to the identity store."""

    def __init__(self, path: Path | None = None) -> None:
        self._path = identities_db_path() if path is None else Path(path)
        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            self._connection = sqlite3.connect(str(self._path), check_same_thread=False)
            self._connection.row_factory = sqlite3.Row
            self._connection.execute("PRAGMA journal_mode=WAL").fetchone()
            self._connection.executescript(_SCHEMA)
            self._migrate()
            self._seed_anonymous()
            self._connection.commit()
        except sqlite3.Error as exc:
            raise IdentityConfigurationError(
                messages_identity.identity_store_unavailable(str(self._path), str(exc))
            ) from exc
        _restrict(self._path)

    @property
    def path(self) -> Path:
        """File this store is written to."""
        return self._path

    def close(self) -> None:
        """Close the underlying connection (idempotent)."""
        with contextlib.suppress(sqlite3.Error):  # pragma: no cover - already closed
            self._connection.close()

    def list(self) -> list[TestIdentity]:
        """Return every identity, anonymous first, then by label."""
        rows = self._connection.execute(
            "SELECT * FROM identities ORDER BY is_anonymous DESC, label ASC"
        ).fetchall()
        return [identity_from_row(row) for row in rows]

    def get(self, label: str) -> TestIdentity | None:
        """Return the identity labelled ``label``, or ``None``."""
        row = self._connection.execute("SELECT * FROM identities WHERE label = ?", (label,)).fetchone()
        return identity_from_row(row) if row is not None else None

    def count_authenticated(self) -> int:
        """How many authenticated identities are stored (anonymous excluded)."""
        row = self._connection.execute(
            "SELECT COUNT(*) AS total FROM identities WHERE is_anonymous = 0"
        ).fetchone()
        return int(row["total"])

    def add(self, identity: TestIdentity) -> None:
        """Store a new authenticated identity.

        Raises:
            IdentityConfigurationError: the label is reserved or already taken, the
                identity carries no credential header, declares no host, or v1's
                four-authenticated ceiling would be exceeded.
        """
        if identity.is_anonymous or identity.label == ANONYMOUS_LABEL:
            raise IdentityConfigurationError(messages_identity.identity_anonymous_reserved())
        if not identity.has_credentials:
            raise IdentityConfigurationError(messages_identity.identity_missing_credentials(identity.label))
        if not identity.has_hosts:
            raise IdentityConfigurationError(messages_identity.identity_missing_hosts(identity.label))
        if self.get(identity.label) is not None:
            raise IdentityConfigurationError(messages_identity.identity_duplicate(identity.label))
        if self.count_authenticated() >= MAX_AUTHENTICATED:
            raise IdentityConfigurationError(
                messages_identity.identity_maximum(identity.label, MAX_AUTHENTICATED)
            )
        try:
            self._connection.execute(
                "INSERT INTO identities (label, role_note, credential_headers, refresh_recipe, "
                "seeded_markers, state, is_anonymous, hosts) VALUES (?, ?, ?, ?, ?, ?, 0, ?)",
                (
                    identity.label,
                    identity.role_note,
                    json.dumps(dict(identity.credential_headers), sort_keys=True),
                    json.dumps(dict(identity.refresh_recipe), sort_keys=True) if identity.refresh_recipe else None,
                    json.dumps(list(identity.seeded_markers)),
                    identity.state,
                    json.dumps(list(identity.hosts)),
                ),
            )
            self._connection.commit()
        except sqlite3.Error as exc:
            raise IdentityConfigurationError(
                messages_identity.identity_store_unavailable(str(self._path), str(exc))
            ) from exc

    def add_hosts(self, label: str, hosts: Sequence[str]) -> tuple[str, ...]:
        """Declare (or extend) the hosts of an existing identity.

        Args:
            label: Identity to complete.
            hosts: Hosts to add; ``host`` or ``host:port``, canonicalised here.

        Returns:
            The identity's hosts after the change.

        Raises:
            IdentityConfigurationError: the label is the anonymous identity, does not
                exist, no host was given or an entry is not usable.
        """
        if label == ANONYMOUS_LABEL:
            raise IdentityConfigurationError(messages_identity.identity_anonymous_hosts())
        identity = self.get(label)
        if identity is None:
            raise IdentityConfigurationError(messages_identity.identity_unknown(label))
        declared = hosts_for([*identity.hosts, *(hosts or ())])
        if not declared:
            raise IdentityConfigurationError(messages_identity.identity_missing_hosts(label))
        # Build the completed identity *before* writing: this validates the refresh
        # recipe against the new hosts, so a recipe pointing elsewhere is refused
        # instead of being stored and discovered at replay time.
        TestIdentity(
            label=identity.label,
            role_note=identity.role_note,
            credential_headers=identity.credential_headers,
            refresh_recipe=identity.refresh_recipe,
            seeded_markers=identity.seeded_markers,
            state=identity.state,
            hosts=declared,
        )
        try:
            self._connection.execute(
                "UPDATE identities SET hosts = ? WHERE label = ?", (json.dumps(list(declared)), label)
            )
            self._connection.commit()
        except sqlite3.Error as exc:
            raise IdentityConfigurationError(
                messages_identity.identity_store_unavailable(str(self._path), str(exc))
            ) from exc
        return declared

    def remove(self, label: str) -> None:
        """Delete the identity labelled ``label``.

        Raises:
            IdentityConfigurationError: the label is the anonymous identity or does
                not exist.
        """
        if label == ANONYMOUS_LABEL:
            raise IdentityConfigurationError(messages_identity.identity_anonymous_reserved())
        if self.get(label) is None:
            raise IdentityConfigurationError(messages_identity.identity_unknown(label))
        self._connection.execute("DELETE FROM identities WHERE label = ?", (label,))
        self._connection.commit()

    def mark_expired(self, label: str) -> None:
        """Mark ``label`` expired after a failed refresh.

        Raises:
            IdentityConfigurationError: the label is the anonymous identity (which
                has no credentials to expire) or does not exist.
        """
        if label == ANONYMOUS_LABEL:
            raise IdentityConfigurationError(messages_identity.identity_anonymous_not_expirable())
        if self.get(label) is None:
            raise IdentityConfigurationError(messages_identity.identity_unknown(label))
        self._connection.execute("UPDATE identities SET state = 'expired' WHERE label = ?", (label,))
        self._connection.commit()

    def update(self, label: str, values: Mapping[str, Any]) -> TestIdentity:
        """Merge ``values`` onto ``label`` and store the result.

        Only the keys sent are written, and the whole identity is rebuilt and validated
        *before* anything is stored, so a refused write leaves the row as it was.

        Returns:
            The identity as it is stored after the write.

        Raises:
            IdentityConfigurationError: the anonymous identity, an unknown label, an
                unknown key, a changed ``label``, a written ``state``, ``hosts``
                emptied, no credential left, or any refusal of the model.
        """
        return update_identity(self._connection, self._path, label, values)

    def revive(self, label: str) -> TestIdentity:
        """Return an ``expired`` identity to ``active``, keeping everything else.

        Raises:
            IdentityConfigurationError: the anonymous identity or an unknown label.
        """
        return revive_identity(self._connection, self._path, label)

    def read_settings(self) -> dict[str, str]:
        """Return the stored settings, by key (empty when none was written)."""
        return read_settings(self._connection)

    def write_settings(self, values: Mapping[str, str]) -> None:
        """Persist settings, refusing a key the plugin does not declare.

        Raises:
            IdentityConfigurationError: an unknown key, or the database refuses the
                write.
        """
        write_settings(self._connection, self._path, values)

    def _migrate(self) -> None:
        """Add the tables and columns introduced after the first release, keeping every row."""
        present = {row["name"] for row in self._connection.execute("PRAGMA table_info(identities)")}
        for column, ddl in (_HOSTS_COLUMN,):
            if column not in present:
                self._connection.execute(f"ALTER TABLE identities ADD COLUMN {column} {ddl}")
        self._connection.execute(SETTINGS_TABLE)

    def _seed_anonymous(self) -> None:
        """Insert the built-in anonymous row once."""
        identity = anonymous_identity()
        self._connection.execute(
            "INSERT OR IGNORE INTO identities (label, role_note, credential_headers, "
            "refresh_recipe, seeded_markers, state, is_anonymous, hosts) "
            "VALUES (?, ?, '{}', NULL, '[]', ?, 1, '[]')",
            (identity.label, identity.role_note, identity.state),
        )


def _restrict(path: Path) -> None:
    """Best-effort owner-only permissions on the database file."""
    with contextlib.suppress(OSError):  # pragma: no cover - filesystems without chmod semantics
        path.chmod(0o600)
