"""Which attacker identities are still alive, and what happens when one dies.

An identity dies for one reason: the application stops accepting its credential
(``401``/``403``). It gets exactly **one** chance to recover and no more:

* one refresh attempt per identity per plugin session, using its own recipe;
* one retry with the refreshed credential;
* if that fails, the identity is marked ``expired`` in the store and its cells are
  **inconclusive** - never "clean", which would read as "no vulnerability here";
* the anonymous identity never expires: it has no credential to lose.

Expiry is persisted (:meth:`IdentityStore.mark_expired`) so the operator sees it and
the next plugin session starts from the truth.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from dataclasses import dataclass

from pwnproxy.plugins.scanners.authorization_matrix import messages_identity, messages_stateful
from pwnproxy.plugins.scanners.authorization_matrix.errors import IdentityConfigurationError
from pwnproxy.plugins.scanners.authorization_matrix.hosts import host_key
from pwnproxy.plugins.scanners.authorization_matrix.identities.models import TestIdentity
from pwnproxy.plugins.scanners.authorization_matrix.identities.store import IdentityStore
from pwnproxy.plugins.scanners.authorization_matrix.replay.refresh import refresh_identity
from pwnproxy.shared.scan.replayer import RequestReplayer

logger = logging.getLogger(__name__)

#: The refresh produced a usable credential.
REFRESHED = "refreshed"

#: The refresh ran and did not produce one (or the retry was refused too).
FAILED = "failed"

#: The identity already used its single refresh attempt in this session.
EXHAUSTED = "exhausted"

#: The live scope refused the refresh URL: nothing was sent (not an expiry).
SCOPE_BLOCKED = "scope-blocked"


@dataclass(frozen=True)
class Recovery:
    """Outcome of one identity's recovery attempt.

    Attributes:
        identity: The identity carrying the new credential, or ``None``.
        reason: :data:`REFRESHED`, :data:`FAILED`, :data:`EXHAUSTED` or
            :data:`SCOPE_BLOCKED`.
        blocked: Scope reason that refused the refresh URL (only with
            :data:`SCOPE_BLOCKED`).
    """

    identity: TestIdentity | None
    reason: str
    blocked: str | None = None


class IdentityLiveness:
    """Per-session health of the attacker identities.

    Args:
        store: Identity store of the session (persists an expiry).
    """

    def __init__(self, *, store: IdentityStore) -> None:
        self._store = store
        self._refreshed: dict[str, TestIdentity] = {}
        self._attempted: set[str] = set()
        self._expired: set[str] = set()

    @property
    def expired_labels(self) -> set[str]:
        """Labels that became expired in this session."""
        return set(self._expired)

    def current(self, identity: TestIdentity) -> TestIdentity:
        """The identity as it stands now (with a refreshed credential when there is one)."""
        return self._refreshed.get(identity.label, identity)

    def is_expired(self, label: str) -> bool:
        """Whether ``label`` is out of play in this session."""
        return label in self._expired

    def revive(self, label: str) -> bool:
        """Bring an identity back into play after a write put its credential right.

        A configuration write that stores a non-empty credential returns the identity to
        ``active`` in the store; this is the same change for the running session,
        which otherwise keeps it out of play until the plugin reloads. Its single refresh
        attempt stays spent: it was used, and the operator supplied the credential by hand
        instead of asking the product to guess another one.

        Args:
            label: Identity that was extended a new credential.

        Returns:
            ``True`` when this call brought it back, ``False`` when it was not expired.
        """
        revived = label in self._expired
        self._expired.discard(label)
        self._refreshed.pop(label, None)
        return revived

    async def recover(
        self,
        identity: TestIdentity,
        replayer: RequestReplayer,
        *,
        timeout: float,
        refusal: Callable[[str], str | None] | None = None,
    ) -> Recovery:
        """Try the identity's single refresh attempt.

        The refresh URL is judged with the live scope before it is sent
        (``refusal(url) -> reason | None``, the same rule a replay asks):
        self-generated traffic respects the scope with any token, and a
        refusal is reported as such, not as an expired credential.

        Args:
            identity: Identity that was refused.
            replayer: Session replayer (the core's client sends the refresh).
            timeout: Timeout of the refresh request.
            refusal: Verdict of the live scope for a URL; ``None`` when no judge
                is wired (older callers).

        Returns:
            A :class:`Recovery`; the caller expires the identity when it failed.
            ``reason`` is :data:`SCOPE_BLOCKED` and ``blocked`` carries the
            scope reason when the scope refused the refresh URL.
        """
        if identity.is_anonymous or identity.label in self._attempted:
            return Recovery(identity=None, reason=EXHAUSTED)
        recipe_url = str(dict(identity.refresh_recipe or {}).get("url") or "").strip()
        if refusal is not None and recipe_url:
            blocked = refusal(recipe_url)
            if blocked is not None:
                logger.warning(
                    messages_stateful.refresh_scope_blocked(
                        identity.label, host_key(recipe_url) or recipe_url, blocked
                    )
                )
                return Recovery(identity=None, reason=SCOPE_BLOCKED, blocked=blocked)
        self._attempted.add(identity.label)
        try:
            refreshed = await refresh_identity(replayer, identity, timeout=timeout)
        except IdentityConfigurationError:
            refreshed = None
        if refreshed is None:
            return Recovery(identity=None, reason=FAILED)
        self._refreshed[identity.label] = refreshed
        return Recovery(identity=refreshed, reason=REFRESHED)

    def expire(self, identity: TestIdentity) -> bool:
        """Mark ``identity`` expired once.

        Returns:
            ``True`` when this call expired it, ``False`` when it already was (or is
            the anonymous row, which has no credential to lose).
        """
        if identity.is_anonymous or identity.label in self._expired:
            return False
        self._expired.add(identity.label)
        try:
            self._store.mark_expired(identity.label)
        except IdentityConfigurationError:  # pragma: no cover - guarded above
            logger.debug("identity %s cannot be marked expired", identity.label)
        logger.warning(messages_identity.identity_dead(identity.label))
        return True

    def alive_authenticated(self, identities: list[TestIdentity]) -> list[TestIdentity]:
        """Authenticated identities that can still attack a flow."""
        return [
            identity
            for identity in identities
            if not identity.is_anonymous
            and identity.state == "active"
            and identity.label not in self._expired
        ]
