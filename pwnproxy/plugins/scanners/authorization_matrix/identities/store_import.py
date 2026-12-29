"""One transaction for a whole CI-file import.

:mod:`pwnproxy.plugins.scanners.authorization_matrix.identities.file_import` validates
the whole file and builds every identity **before** the first row is touched; this
module is the second half of that promise: the rows and the ``environment`` of the file
are written in **one** transaction, so an error while writing the third identity leaves
the store exactly as it was.

It is a sibling of ``store_writes`` (which owns the single-row writes and the settings
upsert) because the store is at the package's line budget and because a bulk write is
its own concern. Like that module it works on the connection of an already open store,
and it opens nothing: ``store.py`` stays the only file that touches the database file.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Sequence
from typing import TYPE_CHECKING

from pwnproxy.plugins.scanners.authorization_matrix import messages_identity
from pwnproxy.plugins.scanners.authorization_matrix.errors import IdentityConfigurationError
from pwnproxy.plugins.scanners.authorization_matrix.identities.models import TestIdentity
from pwnproxy.plugins.scanners.authorization_matrix.identities.row_mapping import stored_columns
from pwnproxy.plugins.scanners.authorization_matrix.identities.store_writes import upsert_settings

if TYPE_CHECKING:  # pragma: no cover - typing only
    from pwnproxy.plugins.scanners.authorization_matrix.identities.store import IdentityStore

#: Schema key of the setting a file may carry.
ENVIRONMENT = "environment"

_UPDATE = (
    "UPDATE identities SET role_note = ?, credential_headers = ?, refresh_recipe = ?, "
    "seeded_markers = ?, state = ?, hosts = ? WHERE label = ?"
)
_INSERT = (
    "INSERT INTO identities (label, role_note, credential_headers, refresh_recipe, "
    "seeded_markers, state, hosts) VALUES (?, ?, ?, ?, ?, ?, ?)"
)


def write_imported(
    store: IdentityStore,
    entries: Sequence[tuple[TestIdentity, bool]],
    environment: str | None = None,
) -> None:
    """Write every identity of an import and its setting, or none of them.

    Args:
        store: Open store of the plugin (or of this call); the write lands in its
            connection, so the matrix sees it on the next flow.
        entries: The identities to write, each with whether it already existed
            (``True`` updates the row, ``False`` inserts it). All of them are already
            validated by the model and by the store's merge.
        environment: Value of ``environment`` declared by the file, or ``None``.

    Raises:
        IdentityConfigurationError: SQLite refused the write; the transaction is rolled
            back and the store keeps the rows it had.
    """
    connection = store._connection  # noqa: SLF001 - sibling that owns the bulk write
    try:
        for identity, exists in entries:
            columns = stored_columns(identity)
            if exists:
                connection.execute(_UPDATE, (*columns, identity.label))
            else:
                connection.execute(_INSERT, (identity.label, *columns))
        if environment is not None:
            upsert_settings(connection, {ENVIRONMENT: environment})
    except sqlite3.Error as exc:
        connection.rollback()
        raise IdentityConfigurationError(
            messages_identity.identity_store_unavailable(str(store.path), str(exc))
        ) from exc
    except IdentityConfigurationError:
        connection.rollback()
        raise
    connection.commit()
