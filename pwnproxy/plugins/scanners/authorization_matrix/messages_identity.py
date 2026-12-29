"""The operator-facing texts of the test identities, in one module.

Two rules, the same as the rest of the product: English, and **no value** - a refusal
names the identity, the field, the key and the **name** of a variable, never a
credential, a body or a marker. The literal ``No request was sent.`` is repeated in
this family instead of imported so the module holds text only.
"""

from __future__ import annotations

from collections.abc import Sequence

_NO_REQUEST_SENT = "No request was sent."


def identity_minimum(total: int) -> str:
    """Fewer than two identities, or no authenticated one."""
    return (
        f"The matrix needs at least 2 identities: the built-in anonymous identity plus at "
        f"least one authenticated identity of the same tenant (found {total}). "
        f"Register one with 'pwnproxy identity add'. {_NO_REQUEST_SENT}"
    )


def identity_maximum(label: str, maximum: int) -> str:
    """A fifth authenticated identity was rejected."""
    return (
        f"pwnproxy v1 supports at most {maximum} authenticated identities plus the "
        f"anonymous one; '{label}' was not created. Remove one first with "
        f"'pwnproxy identity remove <label>'."
    )


def identity_duplicate(label: str) -> str:
    """The label already exists."""
    return f"An identity labelled '{label}' already exists; remove it first or pick another label."


def identity_unknown(label: str) -> str:
    """The label is not in the store."""
    return f"There is no identity labelled '{label}'."


def identity_anonymous_reserved() -> str:
    """The anonymous identity is built in and cannot be redefined."""
    return "The anonymous identity is built in and cannot be created, replaced or removed."


def identity_anonymous_not_expirable() -> str:
    """The anonymous identity never expires."""
    return "The anonymous identity cannot be marked expired: it carries no credentials."


def identity_anonymous_hosts() -> str:
    """The anonymous identity cannot declare hosts: it carries no credentials."""
    return (
        "The anonymous identity declares no hosts: it carries no credentials, so there is "
        "nothing to restrict. Declare hosts on the authenticated identities instead."
    )


def identity_missing_hosts(label: str) -> str:
    """An authenticated identity must declare at least one host."""
    return (
        f"Identity '{label}' declares no host, so its credentials would never be sent. "
        f"Add at least one with --host <host> (host or host:port, no scheme, no wildcards): "
        f"the matrix only replays towards the hosts an identity declares. {_NO_REQUEST_SENT}"
    )


def identity_invalid_host(value: str) -> str:
    """The host entry is not usable."""
    return (
        f"'{value}' is not a usable host. Declare 'app.client.test' or "
        f"'app.client.test:8443': no scheme, no path, no wildcard."
    )


def refresh_host_refused(label: str, host: str) -> str:
    """The refresh recipe of an identity points at a host the identity does not declare."""
    return (
        f"The refresh recipe of identity '{label}' points at '{host}', which the identity does "
        f"not declare. A refresh carries the credential, so it may only go to a host of the "
        f"identity: add it with 'pwnproxy identity add-host {label} --host {host}'. "
        f"{_NO_REQUEST_SENT}"
    )


def identity_host_not_permitted(label: str, host: str) -> str:
    """Internal refusal: this credential may not travel to this host."""
    return (
        f"Identity '{label}' does not declare '{host}', so its credentials were not sent and "
        f"the request was not built. The matrix only replays towards the hosts an identity "
        f"declares (see 'pwnproxy identity list')."
    )


def identity_missing_credentials(label: str) -> str:
    """An authenticated identity needs at least one credential header."""
    return (
        f"Identity '{label}' needs at least one credential header (--cookie or "
        f"--authorization) to be usable as an attacker."
    )


def identity_unsupported_header(name: str) -> str:
    """Only ``Cookie`` and ``Authorization`` are credential headers."""
    return (
        f"'{name}' is not a credential header. Use --cookie for Cookie values and "
        "--authorization for Authorization values."
    )


def identity_store_unavailable(path: str, reason: str) -> str:
    """The SQLite store could not be opened or written."""
    return f"The identity store at {path} is not usable ({reason})."


def identity_hosts_unassigned(label: str) -> str:
    """A stored identity predates the host rule and cannot be used yet."""
    return (
        f"Identity '{label}' was registered before hosts were required and declares none, so "
        f"the matrix ignores it. Complete it with 'pwnproxy identity add-host {label} "
        f"--host <host>'; nothing is sent with its credentials until then."
    )


def identity_dead(label: str) -> str:
    """An identity stopped working and its cells become inconclusive."""
    return (
        f"Identity '{label}' is now expired: it answered 401/403 and its refresh recipe did not "
        "bring it back. Its cells are inconclusive, not 'clean'."
    )


def identity_value_too_long(label: str, field: str, maximum: int) -> str:
    """One value or one list of an identity is above its declared limit.

    Args:
        label: Identity being written (an identifier, never a credential).
        field: Schema key of the field (``label``, ``role_note``, ``cookie``,
            ``hosts``, ``markers``, ``refresh_url``, ``refresh_extract``).
        maximum: Declared maximum, in characters for a string or in entries for an
            array.

    Returns:
        The operator-facing refusal.
    """
    return (
        f"The {field} of identity '{label}' is too long: at most {maximum} characters, or "
        f"entries for a list, are accepted. Shorten it with 'pwnproxy identity add' or "
        f"from the plugin's configuration. {_NO_REQUEST_SENT}"
    )


def refresh_recipe_incomplete(label: str) -> str:
    """The refresh recipe has a URL without an extractor, or an extractor without a URL.

    Args:
        label: Identity whose recipe is being written.

    Returns:
        The operator-facing refusal; it names the identity and both fields.
    """
    return (
        f"The refresh recipe of identity '{label}' is incomplete: it needs refresh_url and "
        f"refresh_extract together, or neither of them. A recipe with only one of the two "
        f"would refresh nothing. {_NO_REQUEST_SENT}"
    )


def identity_field_immutable(label: str) -> str:
    """A write tried to rename an identity.

    Args:
        label: The label that was kept.

    Returns:
        The refusal, saying why the label does not move.
    """
    return (
        f"The label of identity '{label}' cannot be changed: it is how this identity is "
        f"named in the findings already emitted, in the audit log and in the report draft, "
        f"so renaming it would leave those pointing at a label that does not exist. Remove "
        f"it and create it again under the new label. {_NO_REQUEST_SENT}"
    )


def identity_field_unknown(field: str) -> str:
    """A write named a field the plugin does not publish.

    Args:
        field: The unknown key, as the client wrote it (never a value).

    Returns:
        The refusal; it names the key and where the declared ones are.
    """
    return (
        f"'{field}' is not a field of an identity. Use one of the fields the plugin "
        f"publishes in GET /api/v1/plugins/authorization-matrix/schema. {_NO_REQUEST_SENT}"
    )


def identity_state_read_only() -> str:
    """A write tried to set ``state``, which the product calculates."""
    return (
        "The state of an identity is calculated by the product and cannot be written: it "
        "becomes expired when the target rejects its credential, and writing a new cookie or "
        f"authorization returns it to active. {_NO_REQUEST_SENT}"
    )


def identity_anonymous_not_editable() -> str:
    """A write tried to change the built-in anonymous identity."""
    return (
        "The anonymous identity cannot be edited: it is built in, carries no credentials and "
        "is not an element of the configuration. Edit an authenticated identity instead."
    )


def identity_value_not_a_list(label: str, field: str) -> str:
    """A list field of a write came as something else.

    Args:
        label: Identity being written.
        field: Schema key of the field (``hosts`` or ``markers``).

    Returns:
        The refusal, with an example of the expected shape.
    """
    return (
        f"The {field} of identity '{label}' must be a list of values, for example "
        f"[\"app.client.test\"]. {_NO_REQUEST_SENT}"
    )


def settings_unknown_key(key: str, known: Sequence[str]) -> str:
    """A settings write named a key the plugin does not declare.

    Args:
        key: The unknown key as the client wrote it.
        known: Settings the plugin declares today.

    Returns:
        The refusal; it names the key and the declared ones, never a value.
    """
    return (
        f"'{key}' is not a setting of pwnproxy (settings: {', '.join(sorted(known))}). "
        "See GET /api/v1/plugins/authorization-matrix/schema for the declared ones."
    )


def collection_unknown(collection: str, known: Sequence[str]) -> str:
    """A client asked for a collection the plugin does not publish.

    Args:
        collection: The collection name the client wrote.
        known: Collections the plugin declares today.

    Returns:
        The refusal; it names the collection and the declared ones.
    """
    return (
        f"'{collection}' is not a collection of pwnproxy (collections: "
        f"{', '.join(sorted(known))}). See "
        f"GET /api/v1/plugins/authorization-matrix/schema for the declared ones."
    )


def action_unknown(action: str, known: Sequence[str]) -> str:
    """A client ran an action the plugin does not publish.

    The core answers ``404`` for an undeclared action before calling the plugin, so
    this is the fail-closed inside the plugin: no action runs by accident.

    Args:
        action: The action the client ran.
        known: Actions the plugin declares today.

    Returns:
        The refusal; it names the action and the declared ones.
    """
    return (
        f"'{action}' is not an action of pwnproxy (actions: {', '.join(sorted(known))}). "
        f"See GET /api/v1/plugins/authorization-matrix/schema for the declared ones."
    )
