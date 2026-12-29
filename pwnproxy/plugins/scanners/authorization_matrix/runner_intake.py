"""Which flows a session replays, and with which identities (steps 1-6 of the matrix).

:class:`pwnproxy.plugins.scanners.authorization_matrix.runner.MatrixRunner` asks this
module one question per captured flow - "is this flow replayed at all, and by whom?" -
and this is where every reason to drop one is counted. The order is the one documented
in :mod:`pwnproxy.plugins.scanners.authorization_matrix.runner` and it matters: the
absolute answers (is there a job's worth of identities, does anyone declare the host,
may the method be replayed at all) come before the flow's credentials are read, and a
flow that fails one of them never reaches a single replay.

Nothing here sends a request, evaluates a cell or emits a finding: the counters go to
the session summary.

The one memory this module keeps is ``_tested``, the ``(method, url)`` pairs already
handed to a replay. A URL is marked only once its flow carried a *usable* baseline: a
capture with ``304``, ``5xx``, no body at all or a WAF block page is counted as a
``not_applicable`` cell and leaves the URL free, so the clean ``200`` that comes
later is still replayed.
"""

from __future__ import annotations

import logging
import sqlite3
from collections.abc import Sequence
from dataclasses import dataclass

from pwnproxy.plugins.scanners.authorization_matrix import messages_matrix
from pwnproxy.plugins.scanners.authorization_matrix.errors import IdentityConfigurationError
from pwnproxy.plugins.scanners.authorization_matrix.gating import (
    MethodGate,
    is_safe_method,
    is_static_resource,
)
from pwnproxy.plugins.scanners.authorization_matrix.host_scope import HostScope
from pwnproxy.plugins.scanners.authorization_matrix.hosts import host_key
from pwnproxy.plugins.scanners.authorization_matrix.identities.models import TestIdentity
from pwnproxy.plugins.scanners.authorization_matrix.identities.scoping import authenticated
from pwnproxy.plugins.scanners.authorization_matrix.identities.store import IdentityStore
from pwnproxy.plugins.scanners.authorization_matrix.identities.validation import (
    validate_identities_for_job,
)
from pwnproxy.plugins.scanners.authorization_matrix.liveness import IdentityLiveness
from pwnproxy.plugins.scanners.authorization_matrix.origin import resolve_origin
from pwnproxy.plugins.scanners.authorization_matrix.snapshots import captured_snapshot
from pwnproxy.plugins.scanners.authorization_matrix.summary import MatrixSummary
from pwnproxy.plugins.scanners.authorization_matrix.verdicts import (
    NOT_APPLICABLE,
    CellVerdict,
    ResponseSnapshot,
)
from pwnproxy.shared.models import Flow
from pwnproxy.shared.scan import urls

logger = logging.getLogger(__name__)

#: A flow costs at most this many replays (one per identity that is not the origin).
MAX_REPLAYS_PER_FLOW = 4


@dataclass(frozen=True)
class FlowPlan:
    """A flow that will be replayed, and what the cells need to evaluate it.

    Attributes:
        baseline: Response the origin identity received, which every cell compares
            against (a ``2xx`` one: anything else has nothing to leak).
        origin: Identity the flow belongs to; its seeded markers confirm a leak.
        attackers: Identities to replay with, already capped and scoped to the host.
    """

    baseline: ResponseSnapshot
    origin: TestIdentity
    attackers: list[TestIdentity]


class FlowIntake:
    """Decides which flows are replayed and by whom, counting the rest.

    Args:
        store: Identity store of the session (reread on every flow, so a write made
            through the API or the CLI applies to the next one).
        summary: Session counters: every drop of this module increments one of them.
        gate: Counter of the state-changing methods that are never sent.
        liveness: Per-session health of the attacker identities.
    """

    def __init__(
        self,
        *,
        store: IdentityStore,
        summary: MatrixSummary,
        gate: MethodGate,
        liveness: IdentityLiveness,
    ) -> None:
        self._store = store
        self._summary = summary
        self._gate = gate
        self._liveness = liveness
        self._scope = HostScope(summary=summary)
        self._tested: set[tuple[str, str]] = set()
        self._identities: list[TestIdentity] = []
        self._idle_reported = False
        self._halted = False
        self._skip_reason: str | None = None

    @property
    def halted(self) -> bool:
        """Whether replaying stopped for lack of a live authenticated attacker."""
        return self._halted

    @property
    def last_skip_reason(self) -> str | None:
        """Why the flow last handed to :meth:`plan` was not replayed, in words.

        ``None`` when the flow was replayed (glass-box coverage reads this after
        ``handle``: a ``None`` reason means ``status="ran"``, a text means
        ``status="skipped"``). Reset at the start of every ``plan`` call and set at
        each drop point, so it always describes the flow just handed in.
        """
        return self._skip_reason

    def plan(self, flow: Flow) -> FlowPlan | None:
        """Steps 1-6: the flow as a plan to replay, or ``None`` after counting it.

        The flow is only marked as tested once its baseline is usable, so a capture
        that cannot be compared against (``304``, ``5xx``, no body) leaves the URL
        free for the next flow of the same request.

        Args:
            flow: Flow the core delivered to the plugin.

        Returns:
            The baseline, the origin identity and the attackers to replay with, or
            ``None`` when nothing is sent (and the reason is already counted).
        """
        self._summary.flows_seen += 1
        self._skip_reason = None
        if self._halted:
            self._skip_reason = messages_matrix.matrix_flow_halted()
            return None
        identities = self._identities_now()
        if identities is None:
            self._skip_reason = messages_matrix.matrix_flow_idle()
            return None
        scoped = self._scope.for_flow(flow, identities)
        if scoped is None:
            self._skip_reason = messages_matrix.matrix_host_ignored(host_key(flow.url))
            return None
        if not is_safe_method(flow.method):
            self._refuse(flow)
            return None
        origin = resolve_origin(scoped, flow.request_headers)
        if origin.identity is None:
            self._summary.unknown_origin += 1
            logger.debug(
                "flow %s carries credentials of no stored identity of this host; skipped",
                getattr(flow, "id", "?"),
            )
            self._skip_reason = messages_matrix.flow_unknown_origin()
            return None
        if is_static_resource(flow.url, flow.response_headers):
            self._summary.static_skipped += 1
            self._skip_reason = messages_matrix.flow_static_resource()
            return None
        # A URL is spent only by a flow that carried a baseline worth comparing
        # against: a captured `304` (the browser's `If-None-Match`), a `5xx`, a
        # response with no body or a WAF block page confirms nothing, and marking
        # it here would silence the clean `200` for the same URL for the rest of
        # the session (a real BOLA was hidden by exactly that in the pilot). So the
        # baseline is validated first and the key marked after, and a flow dropped
        # for its baseline is a `not_applicable` cell, never a duplicate.
        #
        # Check-and-mark needs no lock: this method is synchronous, so there is no
        # suspension point between reading and writing ``_tested`` and no other flow
        # can see the URL as untested in between (guard: the intake stays free of
        # ``await``).
        baseline = captured_snapshot(flow)
        if baseline is None or not baseline.is_success or baseline.is_block_page():
            self._summary.record(CellVerdict(verdict=NOT_APPLICABLE, kind="baseline"))
            self._skip_reason = messages_matrix.flow_baseline_not_usable()
            return None
        keyed = (flow.method.upper(), flow.url)
        if keyed in self._tested:
            self._summary.duplicates_skipped += 1
            self._skip_reason = messages_matrix.flow_already_replayed()
            return None
        self._tested.add(keyed)
        attackers = self._attackers(scoped, origin.identity)
        if not attackers:
            self._skip_reason = messages_matrix.flow_no_attacker()
            return None
        self._summary.flows_replayed += 1
        return FlowPlan(baseline=baseline, origin=origin.identity, attackers=attackers)

    def halt_check(self) -> bool:
        """Stop replaying once no authenticated attacker is alive.

        Returns:
            Whether the matrix is halted, so the caller stops sending cells.
        """
        if self._halted:
            return True
        authenticated_identities = authenticated(self._identities)
        if authenticated_identities and self._liveness.alive_authenticated(self._identities):
            return False
        if not authenticated_identities:
            return False
        self._halted = True
        self._summary.halted = True
        logger.warning(messages_matrix.matrix_halted(self._summary.cells))
        return True

    def _identities_now(self) -> list[TestIdentity] | None:
        """Read the store and validate it, or report the matrix idle once."""
        try:
            identities = self._store.list()
        except sqlite3.Error:  # pragma: no cover - the store was closed underneath us
            logger.debug("identity store is not readable; flow skipped", exc_info=True)
            return None
        try:
            validate_identities_for_job(identities)
        except IdentityConfigurationError as error:
            if not self._idle_reported:
                self._idle_reported = True
                logger.info(messages_matrix.matrix_idle(len(identities)))
                logger.debug("matrix idle: %s", error)
            return None
        self._identities = identities
        return identities

    def _attackers(
        self, identities: Sequence[TestIdentity], origin: TestIdentity
    ) -> list[TestIdentity]:
        """Identities that attack this flow, capped by the design's four replays.

        ``identities`` is already scoped to the flow's host; the anonymous identity is
        always in play and an authenticated one only while it is alive.
        """
        alive = {identity.label for identity in self._liveness.alive_authenticated(list(identities))}
        anonymous = {identity.label for identity in identities if identity.is_anonymous}
        return [
            identity
            for identity in identities
            if identity.label != origin.label
            and (identity.label in alive or identity.label in anonymous)
        ][:MAX_REPLAYS_PER_FLOW]

    def _refuse(self, flow: Flow) -> None:
        """Count one request the matrix will not send; log it once per endpoint."""
        first = self._gate.observe(flow.method, flow.url)
        self._summary.omitted_requests += 1
        endpoint = urls.endpoint_pattern(flow.url)
        self._skip_reason = messages_matrix.method_omitted(flow.method.upper(), endpoint)
        if not first:
            return
        logger.info(messages_matrix.method_omitted(flow.method.upper(), endpoint))
