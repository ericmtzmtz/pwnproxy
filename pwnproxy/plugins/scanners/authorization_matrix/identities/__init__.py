"""Test identities: the local model, its SQLite store and the job-level rules."""

from __future__ import annotations

from pwnproxy.plugins.scanners.authorization_matrix.identities.models import (
    ANONYMOUS_LABEL,
    CREDENTIAL_HEADERS,
    MAX_AUTHENTICATED,
    MIN_TOTAL,
    IdentitySummary,
    TestIdentity,
    anonymous_identity,
)
from pwnproxy.plugins.scanners.authorization_matrix.identities.store import (
    IdentityStore,
    identities_db_path,
)
from pwnproxy.plugins.scanners.authorization_matrix.identities.validation import (
    authenticated_identities,
    validate_identities_for_job,
)

__all__ = [
    "ANONYMOUS_LABEL",
    "CREDENTIAL_HEADERS",
    "MAX_AUTHENTICATED",
    "MIN_TOTAL",
    "IdentityStore",
    "IdentitySummary",
    "TestIdentity",
    "anonymous_identity",
    "authenticated_identities",
    "identities_db_path",
    "validate_identities_for_job",
]
