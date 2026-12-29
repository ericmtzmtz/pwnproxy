"""How a partial write becomes a whole identity: merge the fields, then validate.

This module owns the rules a write of the plugin's configuration and the CI file must
obey, and it owns them **before** anything touches a row:

* **only the keys sent are written**: the rest of the identity is read from the row and
  left as it was, so writing ``role_note`` never rewrites a cookie, and an empty secret
  is the only way to remove one;
* **the whole identity is rebuilt and validated** — the same defence as the store's
  ``add_hosts``. A limit of the model, half a refresh recipe or a recipe pointing at a
  host the identity does not declare refuses the write, so the caller never stores an
  identity it could not have built;
* **a non-empty credential revives**: writing ``cookie`` or ``authorization`` on an
  ``expired`` identity returns it to ``active``. Emptying the last credential is
  refused, because an authenticated identity without one cannot act as an attacker and
  only pollutes the minimum a job needs.

``state`` is not a field a client writes: the product calculates it (the matrix expires
an identity whose credential the target rejects) and
:func:`pwnproxy.plugins.scanners.authorization_matrix.identities.store_writes.revive_identity`
is the explicit way back.

It is a sibling of ``store_writes`` (which owns the row write) to keep every module of
the package inside its line budget; the rules are the same as when both lived there.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from pwnproxy.plugins.scanners.authorization_matrix import messages_identity
from pwnproxy.plugins.scanners.authorization_matrix.errors import IdentityConfigurationError
from pwnproxy.plugins.scanners.authorization_matrix.identities.models import TestIdentity

#: Schema key → header name of the two credential fields.
CREDENTIAL_FIELDS: Mapping[str, str] = {"cookie": "Cookie", "authorization": "Authorization"}

#: Schema key of the refresh recipe → slot it writes inside the recipe.
RECIPE_FIELDS: Mapping[str, str] = {
    "refresh_method": "method",
    "refresh_url": "url",
    "refresh_body": "body",
    "refresh_extract": "extract",
}

#: Fields a partial write may carry. ``label`` is accepted only when it repeats the
#: current one and ``state`` only to refuse it with its own message.
WRITABLE_FIELDS: tuple[str, ...] = (
    "label",
    "role_note",
    "hosts",
    "markers",
    "state",
    *CREDENTIAL_FIELDS,
    *RECIPE_FIELDS,
)


def merged_identity(current: TestIdentity, values: Mapping[str, Any]) -> TestIdentity:
    """Merge the schema fields of one write onto ``current`` and validate the result.

    Args:
        current: The identity as it is stored (never the anonymous one).
        values: Fields to write, by schema key: ``role_note``, ``hosts``, ``markers``,
            ``cookie``, ``authorization``, ``refresh_method``, ``refresh_url``,
            ``refresh_body``, ``refresh_extract``, plus ``label`` when it repeats the
            current one.

    Returns:
        A new identity with only the keys of ``values`` changed. Its ``state`` is
        ``active`` when the write sets a credential and the identity was expired.

    Raises:
        IdentityConfigurationError: an unknown key, a changed ``label``, a written
            ``state``, ``hosts`` emptied by the write, no credential left, or any
            refusal of the model.
    """
    unknown = sorted(key for key in values if key not in WRITABLE_FIELDS)
    if unknown:
        raise IdentityConfigurationError(messages_identity.identity_field_unknown(unknown[0]))
    # The published schema declares ``label`` immutable, so the core refuses a write that
    # carries it *before* calling the plugin. This guard stays as defence in depth and is
    # not redundant: it is the only one on a write that reaches the store by another path
    # (the CI file, a future channel), and the only one that can compare against the
    # label the row already has — which is exactly the rule ("it is the reference of the
    # findings already emitted"), while the core can only see that the key came in a
    # partial write.
    if "label" in values and str(values["label"]) != current.label:
        raise IdentityConfigurationError(messages_identity.identity_field_immutable(current.label))
    if "state" in values:
        raise IdentityConfigurationError(messages_identity.identity_state_read_only())
    hosts = _entries(values["hosts"], current.label, "hosts") if "hosts" in values else current.hosts
    if not hosts:
        # A write that empties the hosts would leave an authenticated identity whose
        # credentials can never travel; a row from before hosts existed is completed
        # with ``add_hosts``, not by writing an empty list.
        raise IdentityConfigurationError(messages_identity.identity_missing_hosts(current.label))
    identity = TestIdentity(
        label=current.label,
        role_note=str(values.get("role_note", current.role_note)),
        credential_headers=_merged_headers(current, values),
        refresh_recipe=_merged_recipe(current, values),
        seeded_markers=(
            _entries(values["markers"], current.label, "markers") if "markers" in values else current.seeded_markers
        ),
        state="active" if _writes_credential(values) else current.state,
        hosts=hosts,
    )
    if not identity.has_credentials:
        raise IdentityConfigurationError(messages_identity.identity_missing_credentials(current.label))
    return identity


def _merged_headers(current: TestIdentity, values: Mapping[str, Any]) -> dict[str, str]:
    """Credential headers after the write (an empty value removes its header)."""
    headers = dict(current.credential_headers)
    for key, header in CREDENTIAL_FIELDS.items():
        if key in values:
            value = "" if values[key] is None else str(values[key])
            if value:
                headers[header] = value
            else:
                headers.pop(header, None)
    return headers


def _merged_recipe(current: TestIdentity, values: Mapping[str, Any]) -> Mapping[str, Any] | None:
    """Refresh recipe after the write, or ``None`` when it keeps neither URL nor extractor."""
    recipe: dict[str, Any] = dict(current.refresh_recipe or {})
    for key, slot in RECIPE_FIELDS.items():
        if key in values:
            value = "" if values[key] is None else str(values[key]).strip()
            if value:
                recipe[slot] = value
            else:
                recipe.pop(slot, None)
    if not recipe.get("url") and not recipe.get("extract"):
        return None
    return recipe


def _writes_credential(values: Mapping[str, Any]) -> bool:
    """Whether the write sets a credential header to a non-empty value."""
    return any(key in values and _credential(values[key]) for key in CREDENTIAL_FIELDS)


def _credential(value: Any) -> str:
    """A credential value as written; only an empty one deletes its header."""
    return "" if value is None else str(value)


def _entries(value: Any, label: str, field: str) -> tuple[str, ...]:
    """A written list as a tuple of text (``None`` and ``""`` read as "nothing").

    Raises:
        IdentityConfigurationError: ``value`` is not a list of values.
    """
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,) if value else ()
    if isinstance(value, (bytes, bytearray)) or not isinstance(value, Sequence):
        raise IdentityConfigurationError(messages_identity.identity_value_not_a_list(label, field))
    return tuple(str(item) for item in value)
