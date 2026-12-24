import logging
from collections.abc import AsyncGenerator

from pwnproxy.plugins.core.base import Finding
from pwnproxy.plugins.core.budget import FlowBudgetMixin
from pwnproxy.plugins.core.chain import BudgetChain, DetectionDepth, chain_from_depth
from pwnproxy.plugins.scanners.xss.context import ContextAnalyzer, ReflectionContext
from pwnproxy.plugins.scanners.xss.dom_sinks import (
    find_param_location_sinks,
    find_param_location_snippet,
    find_sink_snippet,
    find_sinks,
)
from pwnproxy.plugins.scanners.xss.payloads import get_payloads_for_context
from pwnproxy.shared.models import Flow
from pwnproxy.shared.scan.params import InjectionPoint
from pwnproxy.shared.scan.replayer import RequestReplayer
from pwnproxy.shared.scan.stage import HUNT_DEPTH
from pwnproxy.shared.scan.stages.xss_stages import (
    DomStage,
    ReflectedStage,
    StoredStage,
)

logger = logging.getLogger(__name__)


class XSSScanner(FlowBudgetMixin):
    def __init__(
        self,
        replayer: RequestReplayer,
        depth: str = "fast",
        evasion: str = "none",
        stored_payloads: list[str] | None = None,
    ):
        self._replayer = replayer
        self._depth = depth
        self._evasion = evasion
        self._stored_payloads = stored_payloads or []
        self._reset_flow_truncation()

    def _tier_ms(self) -> float | None:
        """Per-point budget in milliseconds for the configured depth.

        ``None`` in hunt mode (``openspec/changes/glass-box-hunt-mode``): the
        flow envelope is removed and every point gets an unlimited slice.
        """
        if self._depth == HUNT_DEPTH:
            return None
        return BudgetChain.BUDGET_MS[DetectionDepth(self._depth)]

    def _build_chain(self) -> BudgetChain:
        """Build the budgeted detection chain for the configured depth.

        The chain escalates by waves up to ``self._depth`` and tiers its
        time budget by that depth (3000/15000/30000 ms).

        ``ReflectedStage`` is tiered: it re-runs in every wave and receives
        the two-argument ``get_payloads_for_context(context, tier)`` lookup,
        using the tier of the wave (fast payloads in the FAST wave, plus the
        standard ones in the STANDARD wave, ...). ``ContextAwareStage`` is no
        longer part of the scanner chain (kept in ``xss_stages`` for tests).
        """
        stages = [
            ReflectedStage(
                self._replayer,
                ContextAnalyzer,
                ReflectionContext,
                get_payloads_for_context,
                evasion_level=self._evasion,
            ),
            StoredStage(self._replayer, evasion_level=self._evasion, stored_payloads=self._stored_payloads),
            DomStage(
                self._replayer,
                find_sinks,
                find_sink_snippet,
                find_param_location_sinks,
                find_param_location_snippet,
                evasion_level=self._evasion,
            ),
        ]
        return chain_from_depth(stages, self._depth)

    async def scan_flow(
        self, flow: Flow, points: list[InjectionPoint]
    ) -> AsyncGenerator[Finding, None]:
        """Scan every injection point of one flow inside a shared flow envelope.

        One :class:`~pwnproxy.plugins.core.budget.FlowBudget` caps the whole
        flow at ``tier_ms * mult`` (9000 ms at fast depth) and slices it fairly
        across ``points``. Each point is scanned with its own absolute deadline;
        points that do not fit, or whose slice is below ``tier_ms``, are
        recorded as truncated in ``_last_truncated_points`` (never dropped
        silently).

        Args:
            flow: Flow the points were extracted from (kept for API parity;
                each point is scanned through its own synthetic flow).
            points: Deduplicated injection points of the flow, in scope order.

        Yields:
            Findings produced for each point tested.
        """
        budget = self._start_flow_budget(self._tier_ms(), len(points))
        for point in points:
            slice_ = budget.next_point_budget()
            if not slice_.fits:
                self._mark_point_truncated(point)
                continue
            if slice_.truncated:
                self._mark_point_truncated(point)
            async for finding in self._scan_point(point, deadline=slice_.deadline):
                yield finding

    async def _scan_point(
        self, point: InjectionPoint, deadline: float | None = None
    ) -> AsyncGenerator[Finding, None]:
        """Run the detection chain for one injection point.

        Args:
            point: Injection point to test.
            deadline: Absolute monotonic deadline for this point's slice (from
                :meth:`scan_flow`); ``None`` keeps the chain's own budget.

        Yields:
            Findings produced by the detection chain.
        """
        chain = self._build_chain()

        body_bytes = point.original_body.encode() if point.original_body else None
        flow = Flow(
            id=point.flow_id,
            method=point.method,
            url=point.url,
            request_headers=dict(point.original_headers),
            request_body=body_bytes,
        )

        runner = chain.run(flow, [point]) if deadline is None else chain.run(
            flow, [point], deadline=deadline
        )
        async for finding in runner:
            yield finding
        self._accumulate_chain_truncation(chain)
        self._merge_chain_stage_failures(chain)
