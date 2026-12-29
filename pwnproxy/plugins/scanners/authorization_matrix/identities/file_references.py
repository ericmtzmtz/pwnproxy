"""The ``${VAR}`` references of the CI identity file.

A file that is versioned cannot carry a secret, so every credential of the file is a
reference to an environment variable of the process that runs the import. This module is
the only place that decides what a reference is and where its value comes from, and it
returns values **to the caller only**: nothing here writes, prints or logs.

The rule is decidable, which is why it is worth having:

* a ``cookie`` value is ``name=${VAR}``; a Cookie header may carry several pairs
  (``session=${ANA_COOKIE}; csrftoken=${ANA_CSRF}``) and each of them is exactly one
  reference;
* an ``authorization`` value is ``scheme ${VAR}`` (``Bearer ${BIA_TOKEN}``): the scheme
  stays, the credential does not;
* a ``refresh_body`` needs **at least one** reference, because a form body usually mixes
  fixed fields with the token.

Honesty about the limit: this catches the real mistake — a cookie pasted into the file —
not someone hiding a literal next to a reference (``password=hunter2&x=${VAR}`` passes).
An empty variable counts as an absent one: an empty credential never works, and the
message is clearer.
"""

from __future__ import annotations

import os
import re

from pwnproxy.plugins.scanners.authorization_matrix import messages_import
from pwnproxy.plugins.scanners.authorization_matrix.errors import IdentityConfigurationError

#: One ``${NAME}`` reference anywhere in a body.
REFERENCE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")

#: The whole text must be one reference: nothing else may travel in a header value.
WHOLE_REFERENCE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}\Z")


def header(label: str, field: str, value: str) -> tuple[str, tuple[str, ...]]:
    """Resolve a credential header of one identity.

    Args:
        label: Identity the header belongs to (for the message only).
        field: Schema key of the header: ``cookie`` or ``authorization``.
        value: Text of the file, e.g. ``session=${ANA_COOKIE}`` or ``Bearer ${BIA_TOKEN}``.

    Returns:
        The resolved header and the names of the variables it used, in order.

    Raises:
        IdentityConfigurationError: a value is a literal (or there is no value), so the
            file would carry a secret; or a referenced variable is not set.
    """
    if field == "cookie":
        used: list[str] = []
        resolved = "; ".join(_cookie_pair(label, segment, used) for segment in value.split(";"))
        return resolved, tuple(used)
    return _authorization(label, value)


def body(label: str, value: str) -> tuple[str, tuple[str, ...]]:
    """Resolve a refresh body, which needs at least one reference.

    Args:
        label: Identity the recipe belongs to (for the message only).
        value: Text of the file, e.g. ``grant_type=refresh_token&refresh_token=${ANA_REFRESH}``.

    Returns:
        The resolved body and the names of the variables it used, in order.

    Raises:
        IdentityConfigurationError: the body carries no reference, or one of its
            variables is not set.
    """
    if REFERENCE.search(value) is None:
        raise IdentityConfigurationError(messages_import.file_body_without_reference(label))
    used: list[str] = []
    resolved = REFERENCE.sub(lambda match: _variable(label, "refresh_body", match.group(1), used), value)
    return resolved, tuple(used)


def _cookie_pair(label: str, segment: str, used: list[str]) -> str:
    """One ``name=${VAR}`` pair of a Cookie header, resolved."""
    name, _, reference = segment.partition("=")
    name = name.strip()
    if not name or WHOLE_REFERENCE.match(reference.strip()) is None:
        raise IdentityConfigurationError(messages_import.file_header_not_a_reference(label, "cookie"))
    return f"{name}={_variable(label, 'cookie', _name(reference), used)}"


def _authorization(label: str, value: str) -> tuple[str, tuple[str, ...]]:
    """``Scheme ${VAR}``, resolved; the scheme is kept as the operator wrote it."""
    scheme, _, reference = value.strip().partition(" ")
    if not scheme or WHOLE_REFERENCE.match(reference.strip()) is None:
        raise IdentityConfigurationError(messages_import.file_header_not_a_reference(label, "authorization"))
    used: list[str] = []
    return f"{scheme} {_variable(label, 'authorization', _name(reference), used)}", tuple(used)


def _name(reference: str) -> str:
    """The variable name of a text already known to be exactly one reference."""
    match = WHOLE_REFERENCE.match(reference.strip())
    return match.group(1) if match is not None else ""


def _variable(label: str, field: str, name: str, used: list[str]) -> str:
    """Return the value of ``name`` in this process and record that it was used.

    Raises:
        IdentityConfigurationError: ``name`` is not set, or is empty. The message names
            the identity, the field and the variable — never a value.
    """
    value = os.environ.get(name, "")
    if not value:
        raise IdentityConfigurationError(messages_import.file_variable_missing(label, field, name))
    used.append(name)
    return value
