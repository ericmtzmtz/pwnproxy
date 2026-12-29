"""The published item of the ``identities`` collection: in, out and what a refusal names.

:mod:`pwnproxy.plugins.scanners.authorization_matrix.plugin_config` is the seam the core
calls; this module is the glue between the **published shape** of an identity and the
store, kept apart because it is pure data mapping and the seam is behaviour. Three jobs,
all of them in one direction each:

* **values -> identity**: the flat mapping a ``POST`` carries becomes a
  :class:`~pwnproxy.plugins.scanners.authorization_matrix.identities.models.TestIdentity`.
  It does *not* validate: the model and the store do, so the CLI, the API and the CI
  file all share one rule and a refusal never depends on which channel asked.
* **identity -> item**: an identity becomes a **flat** item - ``{"id": "ana", "label":
  "ana", "hosts": [...], "cookie__set": True}`` - with no credential value in it. The id
  *is* the label; the core wraps the mapping in ``values`` and filters it against the
  schema, so a key the schema does not declare never reaches a client.
* **refusal -> field**: the store raises one exception type whose text says the rule and
  never the field (``messages_identity`` is the single source of the text). The client,
  however, expects the qualified field the core uses for its own violations
  (``identities.hosts``), so this module recovers it by rebuilding the messages the
  plugin can produce for that label. A rule whose field cannot be told apart falls back
  to the bare collection name, with the message intact: a client with a form is told
  which collection to point at, never a wrong field.

A refusal never carries a value: the text of
:mod:`pwnproxy.plugins.scanners.authorization_matrix.messages_identity` only names
labels, fields, hosts and numbers.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from pwnproxy.plugins.core.config_schema import PluginValidationError
from pwnproxy.plugins.scanners.authorization_matrix import messages_identity
from pwnproxy.plugins.scanners.authorization_matrix.config import IDENTITIES_COLLECTION
from pwnproxy.plugins.scanners.authorization_matrix.errors import IdentityConfigurationError
from pwnproxy.plugins.scanners.authorization_matrix.identities.models import (
    MAX_AUTHENTICATED,
    MAX_CREDENTIAL_LENGTH,
    MAX_HOSTS,
    MAX_LABEL_LENGTH,
    MAX_MARKER_LENGTH,
    MAX_MARKERS,
    MAX_REFRESH_EXTRACT_LENGTH,
    MAX_REFRESH_URL_LENGTH,
    MAX_ROLE_NOTE_LENGTH,
    TestIdentity,
)
from pwnproxy.plugins.scanners.authorization_matrix.identities.store_merge import (
    CREDENTIAL_FIELDS,
    RECIPE_FIELDS,
)

#: Fields the plugin reports when they carry something (a recipe that does not exist
#: publishes none of its two keys, so a client can tell "no recipe" from "empty").
RECIPE_KEYS = ("refresh_method", "refresh_url", "refresh_extract")

#: Everything a "not a usable host" refusal says after the quoted value, taken from the
#: message module so the text lives in one place only.
_AFTER_QUOTED_VALUE = messages_identity.identity_invalid_host("").partition("''")[2]

#: Every ``max_length``/``max_items`` of the schema, with the field it caps. Used to name
#: the field of a "too long" refusal and as the second copy of the numbers in tests.
LIMITS: tuple[tuple[str, int], ...] = (
    ("label", MAX_LABEL_LENGTH),
    ("role_note", MAX_ROLE_NOTE_LENGTH),
    ("cookie", MAX_CREDENTIAL_LENGTH),
    ("authorization", MAX_CREDENTIAL_LENGTH),
    ("refresh_url", MAX_REFRESH_URL_LENGTH),
    ("refresh_extract", MAX_REFRESH_EXTRACT_LENGTH),
    ("markers", MAX_MARKER_LENGTH),
    ("markers", MAX_MARKERS),
    ("hosts", MAX_HOSTS),
)


def identity_from_values(values: Mapping[str, Any]) -> TestIdentity:
    """Build the identity a create carries, without validating it.

    Args:
        values: Flat mapping validated by the core against the published schema, so a
            ``hosts``/``markers`` list is a list of strings and no secret is ``null``.

    Returns:
        The identity; the model and the store apply every business rule (hosts
        required and canonical, limits, complete recipe, one credential at least).
    """
    return TestIdentity(
        label=str(values.get("label") or ""),
        role_note=str(values.get("role_note") or ""),
        credential_headers={
            header: str(values[key])
            for key, header in CREDENTIAL_FIELDS.items()
            if values.get(key)
        },
        refresh_recipe=_recipe(values),
        seeded_markers=tuple(values.get("markers") or ()),
        hosts=tuple(values.get("hosts") or ()),
    )


def _recipe(values: Mapping[str, Any]) -> dict[str, str] | None:
    """The refresh recipe a create carries, or ``None`` when it has neither URL nor extractor.

    The same rule the store applies to a partial write: a recipe that keeps neither
    its URL nor its extractor does not exist, so writing only ``refresh_method`` does
    not invent one.
    """
    recipe = {
        slot: str(values[key]).strip() for key, slot in RECIPE_FIELDS.items() if values.get(key)
    }
    return dict(recipe) if recipe.get("url") or recipe.get("extract") else None


def item_of(identity: TestIdentity) -> dict[str, Any]:
    """Render one identity as the flat item the contract publishes.

    The label is reported twice on purpose: ``id`` is what a client addresses and
    ``label`` is the field of the schema (immutable, so the two always agree).

    Args:
        identity: Identity to render; never the anonymous one.

    Returns:
        A flat mapping with the id, the declared values and ``"<key>__set"`` for each
        secret. No credential value appears, under any key.
    """
    recipe = dict(identity.refresh_recipe or {})
    item: dict[str, Any] = {
        "id": identity.label,
        "label": identity.label,
        "role_note": identity.role_note,
        "hosts": list(identity.hosts),
        "markers": list(identity.seeded_markers),
        "state": identity.state,
    }
    for key in RECIPE_KEYS:
        value = recipe.get(RECIPE_FIELDS[key])
        if value:
            item[key] = str(value)
    for key, header in CREDENTIAL_FIELDS.items():
        item[f"{key}__set"] = header in identity.credential_headers
    item["refresh_body__set"] = bool(recipe.get("body"))
    return item


def refusal(error: IdentityConfigurationError, label: str) -> PluginValidationError:
    """Translate a store refusal into the ``422`` the contract publishes.

    Args:
        error: What the store or the model raised.
        label: Label of the identity being written (``""`` when it had none).

    Returns:
        The plugin's own refusal, with the **store's message untouched** and the field
        qualified the way the core qualifies its own violations.
    """
    message = str(error)
    field = _field_of(message, label)
    qualified = f"{IDENTITIES_COLLECTION}.{field}" if field else IDENTITIES_COLLECTION
    return PluginValidationError(qualified, message)


def _field_of(message: str, label: str) -> str:
    """Return the field a store message is about, or ``""`` when it cannot be told."""
    label_refusals = {
        messages_identity.identity_duplicate(label),
        messages_identity.identity_maximum(label, MAX_AUTHENTICATED),
        messages_identity.identity_field_immutable(label),
        messages_identity.identity_unknown(label),
        messages_identity.identity_unknown(""),
        messages_identity.identity_anonymous_reserved(),
        messages_identity.identity_anonymous_not_editable(),
    }
    if message in label_refusals:
        return "label"
    if message == messages_identity.identity_missing_hosts(label):
        return "hosts"
    if message == messages_identity.identity_state_read_only():
        return "state"
    if message == messages_identity.identity_missing_credentials(label):
        return "cookie"
    if message == messages_identity.refresh_recipe_incomplete(label):
        return "refresh_url"
    if message.startswith(messages_identity.refresh_host_refused(label, "").partition("''")[0]):
        return "refresh_url"
    for key in ("hosts", "markers"):
        if message == messages_identity.identity_value_not_a_list(label, key):
            return key
    for key, maximum in LIMITS:
        if message == messages_identity.identity_value_too_long(label, key, maximum):
            return key
    if message.startswith("'") and message.endswith(_AFTER_QUOTED_VALUE):
        # The message quotes the refused host, so its opening varies and its tail does not.
        return "hosts"
    return ""
