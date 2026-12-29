"""Rows of ``identities.db`` and the identities they hold.

The store reads and writes plain SQLite rows; this module is the only place that knows
the column layout, so the JSON encoding of a credential, a recipe, a marker list and a
host list lives here once. Both directions are needed: a row becomes a
:class:`~pwnproxy.plugins.scanners.authorization_matrix.identities.models.TestIdentity`
(which validates it) and an identity is encoded back into the six mutable columns.

``state`` travels in both directions because the product owns it: the matrix marks an
identity expired, and a partial write may bring it back. ``label`` and ``is_anonymous``
are only read here — the label is immutable and the anonymous flag is written once,
when the row is seeded.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Mapping
from typing import Any

from pwnproxy.plugins.scanners.authorization_matrix.identities.models import TestIdentity


def identity_from_row(row: sqlite3.Row) -> TestIdentity:
    """Build a :class:`TestIdentity` from a database row.

    Args:
        row: Row of ``identities``; the columns of the current schema are present.

    Returns:
        The identity, canonicalised and validated by the model.
    """
    recipe: Mapping[str, Any] | None = json.loads(row["refresh_recipe"]) if row["refresh_recipe"] else None
    # ``sqlite3.Row`` has no ``get`` and its ``in`` looks at values, so the keys are
    # what has to be inspected: an old row has no ``hosts`` column until ``_migrate``
    # runs, and a missing column must read as "no host declared".
    raw_hosts = row["hosts"] if "hosts" in row.keys() else "[]"  # noqa: SIM118
    return TestIdentity(
        label=row["label"],
        role_note=row["role_note"],
        credential_headers=json.loads(row["credential_headers"]),
        refresh_recipe=recipe,
        seeded_markers=tuple(json.loads(row["seeded_markers"])),
        state=row["state"],
        is_anonymous=bool(row["is_anonymous"]),
        hosts=tuple(json.loads(raw_hosts or "[]")),
    )


def stored_columns(identity: TestIdentity) -> tuple[str, str, str | None, str, str, str]:
    """Encode the mutable columns of ``identity``, in table order.

    The order is ``role_note``, ``credential_headers``, ``refresh_recipe``,
    ``seeded_markers``, ``state``, ``hosts``: the columns an ``UPDATE`` writes and the
    ones an ``INSERT`` fills after ``label``. Keys are sorted so two writes of the same
    identity produce the same bytes.

    Args:
        identity: Identity to encode.

    Returns:
        The six values, ready to be bound to a statement.
    """
    return (
        identity.role_note,
        json.dumps(dict(identity.credential_headers), sort_keys=True),
        json.dumps(dict(identity.refresh_recipe), sort_keys=True) if identity.refresh_recipe else None,
        json.dumps(list(identity.seeded_markers)),
        identity.state,
        json.dumps(list(identity.hosts)),
    )
