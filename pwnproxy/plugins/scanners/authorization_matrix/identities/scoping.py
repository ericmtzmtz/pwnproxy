"""Who may take part in a flow, given the host it goes to.

Two questions, asked by the matrix for every captured flow:

1. may any authenticated identity be used on this host? (no → the flow is ignored
   and nothing is sent, not even as the anonymous identity);
2. which identities are those? (they are the only possible origin and the only
   possible attackers; the anonymous identity is always allowed to attack).

Kept apart from :mod:`pwnproxy.plugins.scanners.authorization_matrix.hosts` because
these helpers know the identity model and the string rules do not.
"""

from __future__ import annotations

from collections.abc import Sequence

from pwnproxy.plugins.scanners.authorization_matrix.hosts import permits
from pwnproxy.plugins.scanners.authorization_matrix.identities.models import TestIdentity


def authenticated(identities: Sequence[TestIdentity]) -> list[TestIdentity]:
    """The identities that carry credentials."""
    return [identity for identity in identities if not identity.is_anonymous]


def permits_identity(identity: TestIdentity, key: str) -> bool:
    """Whether ``identity`` may be replayed towards ``key``.

    The anonymous identity carries no credential, so there is nothing to restrict on
    its side: what keeps it in check is rule 1 of the matrix (only a host some
    authenticated identity declared is touched at all).
    """
    if identity.is_anonymous:
        return True
    return permits(identity.hosts, key)


def scoped_identities(identities: Sequence[TestIdentity], key: str) -> list[TestIdentity]:
    """The identities allowed on ``key``: the anonymous one plus the matching ones."""
    return [
        identity
        for identity in identities
        if identity.is_anonymous or permits(identity.hosts, key)
    ]


def without_hosts(identities: Sequence[TestIdentity]) -> list[TestIdentity]:
    """Authenticated identities that declare no host, so they cannot be used yet."""
    return [identity for identity in authenticated(identities) if not identity.hosts]
