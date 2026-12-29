"""The actions the plugin implements: readiness and the CI file.

They live beside :mod:`pwnproxy.plugins.scanners.authorization_matrix.plugin_config` -
not inside it - because the seam must stay within the package's line budget, and because
each one is a call to a function the CLI already runs, with the result shaped for a JSON
response:

* ``validate_identities`` asks
  :func:`pwnproxy.plugins.scanners.authorization_matrix.identities.validation.\
validate_identities_for_job`, the same gate the matrix uses before sending anything, so
  an agent learns whether a job can run without receiving a credential.
* ``identities_import`` asks
  :func:`pwnproxy.plugins.scanners.authorization_matrix.identities.file_import.\
import_identities` - the **same** function behind the CI import command.

None of them returns a credential: a label, counts, hosts, states, variable names and
reasons only.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from pwnproxy.plugins.scanners.authorization_matrix.errors import IdentityConfigurationError
from pwnproxy.plugins.scanners.authorization_matrix.identities.file_import import import_identities
from pwnproxy.plugins.scanners.authorization_matrix.identities.models import TestIdentity
from pwnproxy.plugins.scanners.authorization_matrix.identities.store import IdentityStore
from pwnproxy.plugins.scanners.authorization_matrix.identities.validation import (
    authenticated_identities,
    validate_identities_for_job,
)
from pwnproxy.plugins.scanners.authorization_matrix.liveness import IdentityLiveness
from pwnproxy.plugins.scanners.authorization_matrix.plugin_config_items import refusal


def validate_identities(identities: Sequence[TestIdentity]) -> dict[str, object]:
    """Report whether the stored identities are enough to run a matrix job.

    Args:
        identities: Every stored identity, anonymous one included.

    Returns:
        ``{"ready", "identities", "authenticated", "reason"}``: counts, and the operator
        message of the first rule the configuration breaks (``""`` when ready). No label
        is listed and no credential is read.
    """
    authenticated = authenticated_identities(identities)
    counts = {"identities": len(identities), "authenticated": len(authenticated)}
    try:
        validate_identities_for_job(identities)
    except IdentityConfigurationError as exc:
        return {"ready": False, **counts, "reason": str(exc)}
    return {"ready": True, **counts, "reason": ""}


def identities_import(
    store: IdentityStore,
    parameters: Mapping[str, Any],
    liveness: IdentityLiveness | None = None,
) -> dict[str, Any]:
    """Create or complete identities from a versioned TOML file.

    The references ``${VAR}`` of the file are resolved from the environment of **this**
    process - the API server, when the action runs - and the result says so: a client
    cannot pass its own variables. A file that writes a credential on an expired identity
    revives it for the live session, like a ``PATCH`` of the item.

    Args:
        store: Open store of the live session, or of this disposable call.
        parameters: ``path`` of the TOML file and ``dry_run`` (validated by the core).
        liveness: Health of the live session, told about a revived identity.

    Returns:
        The summary as JSON: labels, hosts, variable names, ``environment`` and the note
        about whose environment resolved the references. Never a value.

    Raises:
        PluginValidationError: the file or one of its identities is not usable. Nothing
            was written.
    """
    try:
        summary = import_identities(
            store,
            Path(str(parameters.get("path") or "")),
            dry_run=bool(parameters.get("dry_run", False)),
        )
    except IdentityConfigurationError as exc:
        raise refusal(exc, "") from None
    if liveness is not None:
        for label in summary.revived:
            liveness.revive(label)
    return summary.as_result()
