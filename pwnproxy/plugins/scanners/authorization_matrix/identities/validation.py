"""Configuration rules a matrix job must satisfy before it sends anything.

v1 accepts **2 to 5** identities in total: the built-in anonymous one plus up to
four authenticated ones. The gate lives here, not inside the job runner, so both
the plugin's configuration and the matrix job ask the same question and get the
same message. The rule is checked *before* any request is built: a misconfigured
job is a configuration error, never a silently empty run.
"""

from __future__ import annotations

from collections.abc import Sequence

from pwnproxy.plugins.scanners.authorization_matrix import messages_identity
from pwnproxy.plugins.scanners.authorization_matrix.errors import IdentityConfigurationError
from pwnproxy.plugins.scanners.authorization_matrix.identities.models import (
    MAX_AUTHENTICATED,
    MIN_TOTAL,
    TestIdentity,
)


def authenticated_identities(identities: Sequence[TestIdentity]) -> list[TestIdentity]:
    """Return the identities that can act as attackers (not the anonymous one)."""
    return [identity for identity in identities if not identity.is_anonymous]


def validate_identities_for_job(identities: Sequence[TestIdentity]) -> None:
    """Check that ``identities`` can run a matrix job.

    Args:
        identities: Every stored identity, anonymous included.

    Raises:
        IdentityConfigurationError: fewer than two identities, no authenticated
            identity, more than four authenticated identities or two identities
            sharing a label. The message says what to fix and states that no
            request was sent.
    """
    authenticated = authenticated_identities(identities)
    if len(identities) < MIN_TOTAL or not authenticated:
        raise IdentityConfigurationError(messages_identity.identity_minimum(len(identities)))
    if len(authenticated) > MAX_AUTHENTICATED:
        raise IdentityConfigurationError(
            messages_identity.identity_maximum(authenticated[-1].label, MAX_AUTHENTICATED)
        )
    labels = [identity.label for identity in identities]
    if len(set(labels)) != len(labels):
        duplicates = sorted({label for label in labels if labels.count(label) > 1})
        raise IdentityConfigurationError(messages_identity.identity_duplicate(duplicates[0]))
