"""Writes to the identity store: partial updates and revival.

Everything here works on an already open :class:`sqlite3.Connection`; this module owns
no connection and opens nothing, so
:mod:`pwnproxy.plugins.scanners.authorization_matrix.identities.store` stays the only
file that touches the database file. It is a sibling module because the store is already
close to the package's line budget.

Three responsibilities, three files, all reachable from here so callers keep one import
site:

* **the merge rules** (:mod:`pwnproxy.plugins.scanners.authorization_matrix.identities.store_merge`):
  what a partial write means, validated before anything is stored;
* **the row write** (this module): :func:`update_identity`, :func:`revive_identity` and
  the single ``UPDATE`` they share;
* **the settings** (:mod:`pwnproxy.plugins.scanners.authorization_matrix.identities.store_settings`):
  the ``settings`` table with ``environment``, transactional with identity writes but a
  separate concern.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
from typing import Any

from pwnproxy.plugins.scanners.authorization_matrix import messages_identity
from pwnproxy.plugins.scanners.authorization_matrix.errors import IdentityConfigurationError
from pwnproxy.plugins.scanners.authorization_matrix.identities.models import ANONYMOUS_LABEL, TestIdentity
from pwnproxy.plugins.scanners.authorization_matrix.identities.row_mapping import (
    identity_from_row,
    stored_columns,
)
from pwnproxy.plugins.scanners.authorization_matrix.identities.store_merge import (  # noqa: F401 - re-exported for callers
    CREDENTIAL_FIELDS,
    RECIPE_FIELDS,
    WRITABLE_FIELDS,
    merged_identity,
)
from pwnproxy.plugins.scanners.authorization_matrix.identities.store_settings import (  # noqa: F401 - re-exported for callers
    SETTINGS_KEYS,
    SETTINGS_TABLE,
    read_settings,
    upsert_settings,
    write_settings,
)


def update_identity(
    connection: sqlite3.Connection, path: Path, label: str, values: Mapping[str, Any]
) -> TestIdentity:
    """Merge ``values`` onto the identity labelled ``label`` and store the result.

    Args:
        connection: Open connection to the identity store.
        path: File the store lives in (used for the error message only).
        label: Identity to write; it must already exist and is never renamed.
        values: Fields to write, by schema key; only the keys present are changed.

    Returns:
        The identity as it is stored after the write.

    Raises:
        IdentityConfigurationError: the label is the anonymous identity or does not
            exist, a key is unknown, the write changes ``label`` or writes ``state``,
            it empties ``hosts`` or leaves the identity without a credential, or the
            model refuses the result (a limit, half a recipe, a recipe towards a host
            the identity does not declare).
    """
    if label == ANONYMOUS_LABEL:
        raise IdentityConfigurationError(messages_identity.identity_anonymous_not_editable())
    row = connection.execute("SELECT * FROM identities WHERE label = ?", (label,)).fetchone()
    if row is None:
        raise IdentityConfigurationError(messages_identity.identity_unknown(label))
    return _store(connection, path, merged_identity(identity_from_row(row), values))


def revive_identity(connection: sqlite3.Connection, path: Path, label: str) -> TestIdentity:
    """Return an ``expired`` identity to ``active`` without changing anything else.

    Args:
        connection: Open connection to the identity store.
        path: File the store lives in (used for the error message only).
        label: Identity to revive.

    Returns:
        The identity as it is stored after the write, in state ``active``.

    Raises:
        IdentityConfigurationError: the anonymous identity (which never expires) or an
            unknown label.
    """
    if label == ANONYMOUS_LABEL:
        raise IdentityConfigurationError(messages_identity.identity_anonymous_not_expirable())
    row = connection.execute("SELECT * FROM identities WHERE label = ?", (label,)).fetchone()
    if row is None:
        raise IdentityConfigurationError(messages_identity.identity_unknown(label))
    # ``replace`` re-runs ``__post_init__``, so the revived identity is validated like
    # any other before it is written.
    return _store(connection, path, replace(identity_from_row(row), state="active"))


def _store(connection: sqlite3.Connection, path: Path, identity: TestIdentity) -> TestIdentity:
    """Overwrite the mutable columns of the row of ``identity`` (the label is not one)."""
    try:
        connection.execute(
            "UPDATE identities SET role_note = ?, credential_headers = ?, refresh_recipe = ?, "
            "seeded_markers = ?, state = ?, hosts = ? WHERE label = ?",
            (*stored_columns(identity), identity.label),
        )
        connection.commit()
    except sqlite3.Error as exc:
        raise IdentityConfigurationError(
            messages_identity.identity_store_unavailable(str(path), str(exc))
        ) from exc
    return identity
