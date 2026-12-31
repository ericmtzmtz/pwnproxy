"""The operator-facing texts of the two stateful actions, in one module.

Two rules, the same as the rest of the product: English, and **no value** - a line
names hosts, paths, field names, labels, statuses and counts, never a credential, a
request or response body, or the injected value itself.
"""

from __future__ import annotations


def stateful_session_required() -> str:
    """The stateful actions were called without an open session to read."""
    return (
        "The stateful actions need an active session with a cartographer map: start "
        "pwnproxy, browse the target, run the cartographer, and run the action again. "
        "No request was sent."
    )


def shadow_route_evidence(host: str, path: str, method: str, status: int, label: str) -> str:
    """One legible line for a confirmed shadow-route finding (labels and statuses only)."""
    return (
        f"'{label}' reached {method} {path} on {host} (HTTP {status}): a shadow route "
        f"the session never requested answered without the gates the map marks."
    )


def ghost_field_evidence(host: str, path: str, field_key: str, method: str, status: int) -> str:
    """One legible line for a confirmed mass-assignment finding (names and statuses only)."""
    return (
        f"The field '{field_key}' written through {method} on {host}{path} persisted on "
        f"read (HTTP {status}): the write endpoint accepts it and the read model returns it."
    )


def ghost_restore_scope_blocked(field_key: str, host: str, reason: str) -> str:
    """A written ghost field whose restore the live scope refused (names only)."""
    return (
        f"The field '{field_key}' on {host} was written and its restore was NOT sent "
        f"(scope refused it: {reason}): the change is left unreverted."
    )


def refresh_scope_blocked(label: str, host: str, reason: str) -> str:
    """An identity's refresh recipe refused by the live scope, not an expired credential."""
    return (
        f"The refresh of '{label}' was NOT sent (scope refused {host}: {reason}): "
        f"the credential is unverified, not expired."
    )
