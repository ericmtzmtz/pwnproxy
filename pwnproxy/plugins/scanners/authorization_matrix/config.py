"""The configuration this plugin publishes to every channel.

One :class:`PluginConfigSchema`, read as-is by the four channels (Web UI, MCP, CLI and
the CI file): no client knows the plugin by name, and no rule is reimplemented in a
client. The core validates the *shape* of a write with this declaration (types,
``choices``, ``max_length``, ``max_items``, ``required``, ``read_only``, unknown keys)
and the *capacity* of the collection (``409``); everything else is a business rule of
:mod:`pwnproxy.plugins.scanners.authorization_matrix.identities.models` and the store,
reported as ``422`` with its own message.

Five decisions are visible in the tables below and must stay visible:

* **the anonymous identity is not an item**: it always exists, cannot be created,
  edited or deleted, and is published as the read-only setting ``anonymous_identity``.
  ``max_items = 4`` therefore *is* the rule - four authenticated identities - and the
  core's ``409`` is exact without code from the plugin;
* **no secret declares a ``default``** (the schema is public) and **a secret is
  write-only** (the core publishes ``{"set": bool}`` and discards any value);
* **the recipe lives inside the identity**, so its URL is validated against the same
  item's ``hosts`` instead of through a second collection;
* **the label is written once** and is declared ``immutable``: the core refuses, from
  this declaration and the body alone, a ``PATCH`` that carries it - even when the
  value is the one the row already has - so the plugin is not even called (``422
  identities.label: cannot change after the item is created``). The plugin keeps **its
  own** refusal (``store_merge.merged_identity``) as defence in depth: it is the only
  guard on a write that reaches the store by another path, and it is the only one that
  can compare against the label the row has;
* **the numbers are the model's** (:mod:`pwnproxy.plugins.scanners.authorization_matrix.
  identities.models`): every ``max_length``/``max_items`` here is the constant of the
  model, so the CLI and the API cannot disagree.

``MAX_MARKER_LENGTH`` has no attribute in the contract (a ``FieldSpec`` can cap the
length of a string and the number of items of an array, not the length of *each* item),
so the model enforces it. Same for a write that does not come through the API.
"""

from __future__ import annotations

from pwnproxy.plugins.core.base import (
    ActionSpec,
    CollectionSpec,
    FieldSpec,
    PluginConfigSchema,
)
from pwnproxy.plugins.scanners.authorization_matrix import ENVIRONMENTS, PLUGIN_NAME
from pwnproxy.plugins.scanners.authorization_matrix.config_stateful import STATEFUL_ACTIONS
from pwnproxy.plugins.scanners.authorization_matrix.identities.models import (
    ANONYMOUS_LABEL,
    MAX_AUTHENTICATED,
    MAX_CREDENTIAL_LENGTH,
    MAX_HOSTS,
    MAX_LABEL_LENGTH,
    MAX_MARKERS,
    MAX_REFRESH_EXTRACT_LENGTH,
    MAX_REFRESH_URL_LENGTH,
    MAX_ROLE_NOTE_LENGTH,
    STATES,
)

#: Name of the collection of identities (``/collections/identities``).
IDENTITIES_COLLECTION = "identities"

#: Refresh HTTP methods the plugin may send (no state-changing verbs by accident).
REFRESH_METHODS = ("POST", "GET", "PUT", "PATCH")

#: Settings: the environment factor of the scorer and the fixed anonymous identity.
SETTINGS: tuple[FieldSpec, ...] = (
    FieldSpec(
        key="environment", type="enum", choices=ENVIRONMENTS, default="unknown",
        help=(
            "Deployment environment of the audited target; it weighs the impact score "
            "(prod 100%, staging 70%, dev 40%). 'unknown' weighs like prod and caps the "
            "severity at high."
        ),
    ),
    FieldSpec(
        key="anonymous_identity", type="string", read_only=True, default=ANONYMOUS_LABEL,
        help=(
            "The anonymous identity always plays and cannot be configured: it is not an "
            "element of the 'identities' collection and cannot be created, edited or "
            "deleted."
        ),
    ),
)

#: Fields of one authenticated identity (the item id is its ``label``).
IDENTITY_FIELDS: tuple[FieldSpec, ...] = (
    FieldSpec(
        key="label", type="string", required=True, immutable=True, max_length=MAX_LABEL_LENGTH,
        help=(
            "Operator-facing name of the identity. It is immutable after creation: it is "
            "the reference of this identity in findings and in the report draft, so a "
            "write that carries it is refused ('cannot change after the item is "
            "created'), the same value included."
        ),
    ),
    FieldSpec(
        key="role_note", type="string", max_length=MAX_ROLE_NOTE_LENGTH,
        help="What this role is (tenant, admin, read-only guest); never a credential.",
    ),
    FieldSpec(
        key="hosts", type="array", required=True, items="string", max_items=MAX_HOSTS,
        help=(
            "Hosts whose traffic may carry this identity's credentials: 'host' or "
            "'host:port', no scheme, no path, no wildcard. Required: the matrix never "
            "sends a credential to a host the identity does not declare."
        ),
    ),
    FieldSpec(
        key="cookie", type="string", secret=True, max_length=MAX_CREDENTIAL_LENGTH,
        help=(
            "Cookie header of this identity. Write-only: it reads back as set/unset. An "
            "empty string removes the header on a write."
        ),
    ),
    FieldSpec(
        key="authorization", type="string", secret=True, max_length=MAX_CREDENTIAL_LENGTH,
        help=(
            "Authorization header of this identity (e.g. 'Bearer ...'). Write-only: it "
            "reads back as set/unset."
        ),
    ),
    FieldSpec(
        key="markers", type="array", items="string", max_items=MAX_MARKERS,
        help=(
            "Values only this identity owns. A confirmed finding needs one of them in the "
            "response of another identity; without one a cell is only 'inferred'."
        ),
    ),
    FieldSpec(
        key="refresh_method", type="enum", choices=REFRESH_METHODS, default="POST",
        help="HTTP method of the refresh request.",
    ),
    FieldSpec(
        key="refresh_url", type="string", max_length=MAX_REFRESH_URL_LENGTH,
        help=(
            "Endpoint that returns a fresh credential on 401/403. Its host must be one of "
            "this identity's 'hosts', or the write is refused."
        ),
    ),
    FieldSpec(
        key="refresh_body", type="string", secret=True, max_length=MAX_CREDENTIAL_LENGTH,
        help=(
            "Body of the refresh request; it may carry a refresh token, so it is "
            "write-only and reads back as set/unset."
        ),
    ),
    FieldSpec(
        key="refresh_extract", type="string", max_length=MAX_REFRESH_EXTRACT_LENGTH,
        help=(
            "Dotted path of the new credential in the refresh response "
            "('data.session.token'). Needed whenever 'refresh_url' is set."
        ),
    ),
    FieldSpec(
        key="state", type="enum", choices=STATES, read_only=True,
        help=(
            "active or expired. The plugin owns it: writing a non-empty credential on an "
            "expired identity returns it to active."
        ),
    ),
)

#: Collections: the authenticated identities only (the anonymous one is not an item).
COLLECTIONS: tuple[CollectionSpec, ...] = (
    CollectionSpec(
        name=IDENTITIES_COLLECTION, item=IDENTITY_FIELDS, max_items=MAX_AUTHENTICATED,
        help=(
            "Identities the matrix replays with, one item per authenticated identity. "
            "The anonymous identity is always present and is not an item."
        ),
    ),
)

#: Identity-management actions: what an agent may run without touching a secret,
#: and what only a full token may run. None of them returns a credential.
_IDENTITY_ACTIONS: tuple[ActionSpec, ...] = (
    ActionSpec(
        name="validate_identities", requires_scope="agent",
        help=(
            "Check whether the stored identities are enough to run a matrix job and "
            "return counts and the reason (labels only, never a credential)."
        ),
    ),
    ActionSpec(
        name="identities_import", requires_scope="full",
        parameters=(
            FieldSpec(
                key="path", type="string", required=True,
                help=(
                    "TOML file with the identities, credentials as ${VAR} references. Its "
                    "variables are read from the environment of the API process."
                ),
            ),
            FieldSpec(
                key="dry_run", type="boolean", default=False,
                help="Report what would change without writing anything.",
            ),
        ),
        help=(
            "Create or complete identities from a versioned file, all or nothing, and "
            "return labels only."
        ),
    ),
)

#: Actions: the two identity-management ones plus the two stateful probes
#: (:mod:`pwnproxy.plugins.scanners.authorization_matrix.config_stateful`). Published
#: in this order; the stateful ones are dispatched in ``plugin.py``, not in
#: ``plugin_config.py``, because they need the plugin instance's replayer and
#: session reader.
ACTIONS: tuple[ActionSpec, ...] = _IDENTITY_ACTIONS + STATEFUL_ACTIONS

#: The whole declaration, published verbatim by ``GET .../schema``.
PLUGIN_SCHEMA = PluginConfigSchema(
    plugin=PLUGIN_NAME,
    settings=SETTINGS,
    collections=COLLECTIONS,
    actions=ACTIONS,
)
