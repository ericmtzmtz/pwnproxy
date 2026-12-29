"""Which test identity does a captured flow belong to?

A cell is "the flow of identity A, replayed with the credentials of identity B", so
the matrix first has to answer who A was. The rule is credential matching, never a
guess:

* the flow carries no ``Cookie`` and no ``Authorization`` -> the origin is the
  built-in **anonymous** identity (that is what "captured without a session" means);
* the flow carries credentials and they belong to exactly one stored identity ->
  that identity is the origin;
* the flow carries credentials that match no stored identity -> the origin is
  **unknown** and the flow is not replayed: replaying another identity's object on
  a guess would be a false positive by construction.

Cookie values are compared as a **subset of pairs**: browsers send ``session=.;
theme=dark`` while the operator stored ``session=.``, and both are the same
identity. ``Authorization`` is compared verbatim. Values never leave this module:
the caller only gets a :class:`TestIdentity` (whose ``repr`` is redacted) or
``None``.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from pwnproxy.plugins.scanners.authorization_matrix.identities.models import (
    CREDENTIAL_HEADERS,
    TestIdentity,
)

#: Why a flow got the origin it got (kept as a slug for the log and the summary).
MATCHED = "credentials"
ANONYMOUS = "anonymous"
UNKNOWN = "unknown"


@dataclass(frozen=True)
class OriginResolution:
    """Result of looking for the identity behind a captured flow.

    Attributes:
        identity: The resolved identity, or ``None`` when the credentials are
            unknown and the flow must be skipped.
        reason: :data:`MATCHED`, :data:`ANONYMOUS` or :data:`UNKNOWN`.
        carried_credentials: Whether the flow carried a credential header at all.
    """

    identity: TestIdentity | None
    reason: str
    carried_credentials: bool


def credential_values(headers: Mapping[str, str]) -> dict[str, str]:
    """Return the credential headers of ``headers`` under their canonical names."""
    found: dict[str, str] = {}
    canonical = {name.lower(): name for name in CREDENTIAL_HEADERS}
    for name, value in headers.items():
        key = canonical.get(str(name).lower())
        if key is not None and str(value).strip():
            found[key] = str(value).strip()
    return found


def cookie_pairs(value: str) -> dict[str, str]:
    """Parse a ``Cookie`` header into ``{name: value}`` (last one wins)."""
    pairs: dict[str, str] = {}
    for chunk in value.split(";"):
        name, separator, cookie_value = chunk.strip().partition("=")
        if separator and name.strip():
            pairs[name.strip()] = cookie_value.strip()
    return pairs


def carries_identity_credentials(identity: TestIdentity, headers: Mapping[str, str]) -> bool:
    """Whether every credential stored on ``identity`` appears in ``headers``."""
    if not identity.has_credentials:
        return False
    seen = credential_values(headers)
    for name, value in identity.credential_headers.items():
        present = seen.get(name)
        if present is None:
            return False
        if name == "Cookie":
            stored = cookie_pairs(value)
            carried = cookie_pairs(present)
            if not stored or any(carried.get(key) != item for key, item in stored.items()):
                return False
        elif present.strip() != value.strip():
            return False
    return True


def resolve_origin(identities: Sequence[TestIdentity], headers: Mapping[str, str]) -> OriginResolution:
    """Resolve the origin identity of a captured flow.

    Args:
        identities: Every stored identity, anonymous row included.
        headers: The captured request headers (any case).

    Returns:
        The identity (or ``None`` with :data:`UNKNOWN`), never raising: a flow the
        product cannot attribute is skipped, not guessed.
    """
    carried = credential_values(headers)
    if not carried:
        anonymous = next((identity for identity in identities if identity.is_anonymous), None)
        return OriginResolution(identity=anonymous, reason=ANONYMOUS, carried_credentials=False)
    for identity in identities:
        if identity.is_anonymous:
            continue
        if carries_identity_credentials(identity, headers):
            return OriginResolution(identity=identity, reason=MATCHED, carried_credentials=True)
    return OriginResolution(identity=None, reason=UNKNOWN, carried_credentials=True)
