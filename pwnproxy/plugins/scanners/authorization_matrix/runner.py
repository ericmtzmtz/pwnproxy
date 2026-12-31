"""The live matrix: one captured flow in, zero or more findings out.

Order of decisions for every flow the core hands the plugin:

1. **Two identities are the minimum** (anonymous plus one authenticated); below that
   the matrix stays idle and says so once - it never half-runs.
2. **Does anyone declare the host?** Only a host some authenticated identity declares
   is touched at all. A flow to a webmail, a CDN or a partner API is ignored - not
   even replayed as the anonymous identity - and counted; this is what stops a cookie
   from reaching a third party.
3. **Would replaying change state?** Only ``GET``/``HEAD``/``OPTIONS`` are sent; the
   rest are counted per endpoint, recorded once per endpoint in the log and never
   leave the machine.
4. **Who is A?** Credential matching only
   (:mod:`pwnproxy.plugins.scanners.authorization_matrix.origin`), among the
   identities of that host: no credentials -> the anonymous identity; credentials of
   nobody -> skipped and counted as an unknown origin.
5. **Is it worth replaying?** Static resources and requests already replayed in this
   session are skipped.
6. **Baseline**: the response captured with A. Without a ``2xx`` baseline there is
   nothing to leak, so the flow is not replayed at all.
7. **One replay per attacker** (at most four), each to A's own URL; a refused
   credential triggers the identity's single refresh attempt
   (:mod:`pwnproxy.plugins.scanners.authorization_matrix.cells`).
8. **Confirmation** by seeded marker; same-shape responses are counted as degraded
   and not reported
   (:mod:`pwnproxy.plugins.scanners.authorization_matrix.verdicts`).

Work is bounded: the loader gives this plugin its own consumer task, so a slow matrix
delays this plugin only, and one flow costs at most four replays at the core's timeout
and rate limit. ``handle`` does not raise.

This module is the entry point; the two halves live in siblings so each file stays
reviewable:
:class:`pwnproxy.plugins.scanners.authorization_matrix.runner_intake.FlowIntake`
answers steps 1-6 ("is this flow replayed, and by whom?"), and
:class:`pwnproxy.plugins.scanners.authorization_matrix.runner_findings.FindingReporter`
answers steps 7-8 ("what did this cell conclude, and is it a finding?").
``MatrixRunner`` only holds the session's state and walks the flow.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Callable

from pwnproxy.plugins.scanners.authorization_matrix.gating import MethodGate
from pwnproxy.plugins.scanners.authorization_matrix.liveness import IdentityLiveness
from pwnproxy.plugins.scanners.authorization_matrix.report import close_report
from pwnproxy.plugins.scanners.authorization_matrix.runner_findings import (
    REFRESH_TIMEOUT,
    REPLAY_TIMEOUT,
    FindingReporter,
)
from pwnproxy.plugins.scanners.authorization_matrix.runner_intake import (  # noqa: F401 - re-exported for callers
    MAX_REPLAYS_PER_FLOW,
    FlowIntake,
)
from pwnproxy.plugins.scanners.authorization_matrix.session import MatrixSession
from pwnproxy.plugins.scanners.authorization_matrix.summary import MatrixSummary
from pwnproxy.shared.models import Flow
from pwnproxy.shared.scan.finding import Finding
from pwnproxy.shared.scan.replayer import RequestReplayer


class MatrixRunner:
    """Replays one flow with every other identity and yields confirmed findings."""

    def __init__(
        self,
        *,
        session: MatrixSession,
        replayer: RequestReplayer,
        timeout: float = REPLAY_TIMEOUT,
        refresh_timeout: float = REFRESH_TIMEOUT,
        refusal: Callable[[str], str | None] | None = None,
    ) -> None:
        self._session = session
        self._replayer = replayer
        self._summary = MatrixSummary()
        self._gate = MethodGate()
        self._liveness = IdentityLiveness(store=session.identities)
        self._refusal = refusal
        self._intake = FlowIntake(
            store=session.identities,
            summary=self._summary,
            gate=self._gate,
            liveness=self._liveness,
        )
        self._findings = FindingReporter(
            session=session,
            replayer=replayer,
            summary=self._summary,
            liveness=self._liveness,
            timeout=timeout,
            refresh_timeout=refresh_timeout,
            refusal=refusal,
        )

    @property
    def replayer(self) -> RequestReplayer:
        """The core replayer of this runner (the stateful actions share its rate limit)."""
        return self._replayer

    @property
    def summary(self) -> MatrixSummary:
        """Counters of this plugin session."""
        return self._summary

    @property
    def gate(self) -> MethodGate:
        """The refusal counter of state-changing methods."""
        return self._gate

    @property
    def halted(self) -> bool:
        """Whether replaying stopped for lack of a live authenticated attacker."""
        return self._intake.halted

    @property
    def liveness(self) -> IdentityLiveness:
        """Health of this session's attacker identities (a write may revive one)."""
        return self._liveness

    @property
    def refusal(self) -> Callable[[str], str | None] | None:
        """Live scope verdict for a URL (``url -> reason | None``), asked before a refresh."""
        return self._refusal

    @property
    def last_skip_reason(self) -> str | None:
        """Why the flow last handed to :meth:`handle` was not replayed, in words.

        ``None`` when the flow was replayed. The plugin's ``on_flow`` reads this after
        ``handle`` and records the scan's glass-box coverage (``skipped`` vs ``ran``).
        """
        return self._intake.last_skip_reason

    def take_requests_sent(self) -> int:
        """Replays sent since the last call (glass-box coverage), read + reset.

        The counter belongs to the core's replayer (every outgoing request, baseline
        and identity replays alike); this is the runner's read+reset seam for the
        plugin, which never touches the client itself.
        """
        return self._replayer.take_requests_sent()

    async def aclose(self) -> None:
        """Close the core client this runner borrowed (idempotent)."""
        await self._replayer.close()

    def close_report(self) -> None:
        """Log the session summary and the refused requests (see :mod:`report`)."""
        close_report(summary=self._summary, gate=self._gate)

    async def handle(self, flow: Flow) -> AsyncIterator[Finding]:
        """Evaluate one captured flow and yield the findings it confirms.

        Args:
            flow: Flow the core delivered to the plugin.

        Yields:
            One ``Finding`` per cell confirmed by a seeded marker.
        """
        plan = self._intake.plan(flow)
        if plan is None:
            return
        for attacker in plan.attackers:
            async for finding in self._findings.evaluate(flow, plan, attacker):
                yield finding
            if self._intake.halt_check():
                break
