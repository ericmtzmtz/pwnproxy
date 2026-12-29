"""Which flows a matrix session may touch at all, and what it says about the rest.

The rule this class enforces is the one that keeps credentials at home: a flow is
only processed when **at least one authenticated identity declares its host**.
Everything else - the webmail tab, the analytics call, a partner API, a CDN that is
not a static resource - is ignored without sending anything, not even as the
anonymous identity, and counted.

Why it is a class and not three functions in the runner: the "say it once per host"
state (``ignored``) and the counter belong together, and the runner should not have
to remember which host it already explained. Reports are counts and host names only -
no URL, no endpoint, no credential.
"""

from __future__ import annotations

import logging
from collections.abc import Sequence

from pwnproxy.plugins.scanners.authorization_matrix import messages_identity, messages_matrix
from pwnproxy.plugins.scanners.authorization_matrix.hosts import host_key
from pwnproxy.plugins.scanners.authorization_matrix.identities.models import TestIdentity
from pwnproxy.plugins.scanners.authorization_matrix.identities.scoping import (
    authenticated,
    scoped_identities,
    without_hosts,
)
from pwnproxy.plugins.scanners.authorization_matrix.summary import MatrixSummary
from pwnproxy.shared.models import Flow

logger = logging.getLogger(__name__)


class HostScope:
    """Filter of the flows whose host no identity declares.

    Args:
        summary: Session counters (``host_skipped`` is incremented here).
    """

    def __init__(self, *, summary: MatrixSummary) -> None:
        self._summary = summary
        self._ignored: set[str] = set()

    def for_flow(self, flow: Flow, identities: Sequence[TestIdentity]) -> list[TestIdentity] | None:
        """Identities allowed on the flow's host, or ``None`` when nothing may be sent.

        Args:
            flow: Flow the core delivered to the plugin.
            identities: Identities of the session, as read for this flow.

        Returns:
            The anonymous identity plus the authenticated identities that declare the
            flow's host, when there is at least one of the latter; ``None`` otherwise,
            after counting the flow and explaining the host once per session.
        """
        key = host_key(flow.url)
        scoped = scoped_identities(identities, key)
        if authenticated(scoped):
            return scoped
        self._ignore(flow, key, identities)
        return None

    def _ignore(self, flow: Flow, key: str, identities: Sequence[TestIdentity]) -> None:
        """Count a flow no identity declares, and say why once per host.

        No log line per request on purpose: a browser session hits dozens of
        third-party hosts, and one line each would be noise. The summary carries the
        total and the first sighting of each host explains it.
        """
        self._summary.host_skipped += 1
        if not key:
            logger.debug("flow %s has no usable host; ignored", getattr(flow, "id", "?"))
            return
        if key in self._ignored:
            return
        self._ignored.add(key)
        logger.info(messages_matrix.matrix_host_ignored(key))
        legacy = without_hosts(list(identities))
        if legacy:
            logger.info(messages_identity.identity_hosts_unassigned(legacy[0].label))
