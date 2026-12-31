"""One evaluated cell, counted, and its finding when a marker confirms it (steps 7-8).

This is the back half of
:class:`pwnproxy.plugins.scanners.authorization_matrix.runner.MatrixRunner`: it takes
a flow :class:`pwnproxy.plugins.scanners.authorization_matrix.runner_intake.FlowIntake`
already accepted, replays it with one attacker through
:func:`pwnproxy.plugins.scanners.authorization_matrix.cells.evaluate_cell`, accounts
the verdict (and the single refresh attempt it may have cost) and - only when the
origin identity's seeded marker came back in the response - builds the finding.

Nothing here decides whether a flow is worth a cell; that is the intake's job. It does
not raise out of the matrix either: a refused credential is a verdict, not an error.

The two timeouts live here because this is the only place that pays them: one replay at
the core's client, one refresh attempt per identity.
"""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator, Callable

from pwnproxy.plugins.scanners.authorization_matrix import PLUGIN_VERSION
from pwnproxy.plugins.scanners.authorization_matrix.cells import evaluate_cell
from pwnproxy.plugins.scanners.authorization_matrix.findings import build_finding, technique_for
from pwnproxy.plugins.scanners.authorization_matrix.identities.models import TestIdentity
from pwnproxy.plugins.scanners.authorization_matrix.liveness import (
    FAILED,
    REFRESHED,
    IdentityLiveness,
)
from pwnproxy.plugins.scanners.authorization_matrix.runner_intake import FlowPlan
from pwnproxy.plugins.scanners.authorization_matrix.session import MatrixSession
from pwnproxy.plugins.scanners.authorization_matrix.summary import MatrixSummary
from pwnproxy.plugins.scanners.authorization_matrix.verdicts import LEAK
from pwnproxy.shared.models import Flow
from pwnproxy.shared.scan import urls
from pwnproxy.shared.scan.finding import Finding
from pwnproxy.shared.scan.replayer import RequestReplayer

logger = logging.getLogger(__name__)

#: Timeout of one replay (the core's client default is the same order).
REPLAY_TIMEOUT = 5.0

#: Timeout of one refresh request.
REFRESH_TIMEOUT = 10.0


class FindingReporter:
    """Turns one ``(flow, A->B)`` cell into a counted verdict and, maybe, a finding.

    Args:
        session: Open plugin session (the environment of the finding comes from it).
        replayer: Session replayer (credential swap only; it sends nothing else).
        summary: Session counters: cells, verdicts, findings, refreshes, expiries.
        liveness: Per-session health of the attacker identities.
        timeout: Timeout of one replay.
        refresh_timeout: Timeout of the refresh request.
    """

    def __init__(
        self,
        *,
        session: MatrixSession,
        replayer: RequestReplayer,
        summary: MatrixSummary,
        liveness: IdentityLiveness,
        timeout: float = REPLAY_TIMEOUT,
        refresh_timeout: float = REFRESH_TIMEOUT,
        refusal: Callable[[str], str | None] | None = None,
    ) -> None:
        self._session = session
        self._replayer = replayer
        self._summary = summary
        self._liveness = liveness
        self._timeout = timeout
        self._refresh_timeout = refresh_timeout
        self._refusal = refusal

    async def evaluate(
        self, flow: Flow, plan: FlowPlan, attacker: TestIdentity
    ) -> AsyncIterator[Finding]:
        """Evaluate one ``(flow, A->B)`` cell and yield its finding when confirmed.

        Args:
            flow: Flow the intake accepted.
            plan: Its baseline and origin identity.
            attacker: Identity to replay the flow with.

        Yields:
            One ``Finding`` when the origin identity's marker came back, nothing
            otherwise (a leak-shaped cell without a marker is counted as degraded).
        """
        baseline = plan.baseline
        origin = plan.origin
        outcome = await evaluate_cell(
            flow=flow,
            baseline=baseline,
            origin=origin,
            attacker=attacker,
            replayer=self._replayer,
            liveness=self._liveness,
            timeout=self._timeout,
            refresh_timeout=self._refresh_timeout,
            refusal=self._refusal,
        )
        if outcome.refresh == REFRESHED:
            self._summary.refreshes += 1
        elif outcome.refresh == FAILED:
            self._summary.refresh_failures += 1
        self._summary.expired = sorted(self._liveness.expired_labels)
        verdict = outcome.verdict
        self._summary.record(verdict)
        endpoint = urls.endpoint_pattern(flow.url)
        if not verdict.reported:
            if verdict.verdict == LEAK:
                logger.debug("degraded cell (no marker) on %s", endpoint)
            return
        point = outcome.point
        snapshot = outcome.snapshot
        if point is None or snapshot is None:  # pragma: no cover - a confirmed verdict carries both
            return
        finding = build_finding(
            flow=flow,
            point=point,
            verdict=verdict,
            technique=technique_for(point.name),
            endpoint=endpoint,
            origin=origin,
            attacker=outcome.identity,
            baseline_status=baseline.status,
            attacker_status=snapshot.status,
            attacker_body=snapshot.body,
            environment=self._session.settings.environment,
            plugin_version=PLUGIN_VERSION,
            refresh=outcome.refresh,
        )
        yield finding
