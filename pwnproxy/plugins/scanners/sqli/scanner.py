import logging
from collections.abc import AsyncGenerator

from pwnproxy.plugins.core.base import Finding
from pwnproxy.plugins.core.budget import FlowBudgetMixin
from pwnproxy.plugins.core.chain import BudgetChain, DetectionChain, DetectionDepth
from pwnproxy.shared.models import Flow
from pwnproxy.shared.scan.params import InjectionPoint
from pwnproxy.shared.scan.stage import HUNT_DEPTH

logger = logging.getLogger(__name__)


class SQLiScanner(FlowBudgetMixin):
    def __init__(self, chain: DetectionChain, depth: str = "fast"):
        """Create the scanner around a (shared) detection chain.

        Args:
            chain: Detection chain built once by the plugin (``BudgetChain``
                with the configured depth ceiling and budget).
            depth: Depth string the chain was built for; used to tier the
                per-point budget (3000/15000/30000 ms) of the flow envelope.
        """
        self._chain = chain
        self._depth = depth
        self._reset_flow_truncation()

    def _tier_ms(self) -> float | None:
        """Per-point budget in milliseconds for the configured depth.

        ``None`` in hunt mode (``openspec/changes/glass-box-hunt-mode``): the
        flow envelope is removed and every point gets an unlimited slice.
        """
        if self._depth == HUNT_DEPTH:
            return None
        return BudgetChain.BUDGET_MS[DetectionDepth(self._depth)]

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
            flow: Flow the points were extracted from; its captured response
                travels with every synthetic per-point flow.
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
            async for finding in self._scan_point(point, flow, deadline=slice_.deadline):
                yield finding

    async def _scan_point(
        self,
        point: InjectionPoint,
        source: Flow | None = None,
        deadline: float | None = None,
    ) -> AsyncGenerator[Finding, None]:
        """Run the detection chain for one injection point.

        Args:
            point: Injection point to test.
            source: Flow the point was extracted from. Its captured response
                (status, headers, body) travels with the synthetic per-point
                flow so ``ErrorBasedStage`` can skip a binary response without
                a single extra request (the §7 content-type gate needs the
                captured Content-Type). Omitting it keeps the old behaviour:
                no captured response, so the stage sends its own clean request.
            deadline: Absolute monotonic deadline for this point's slice (from
                :meth:`scan_flow`); ``None`` keeps the chain's own budget.

        Yields:
            Findings produced by the detection chain.
        """
        body_bytes = point.original_body.encode() if point.original_body else None
        flow = Flow(
            id=point.flow_id,
            method=point.method,
            url=point.url,
            request_headers=dict(point.original_headers),
            request_body=body_bytes,
            status_code=source.status_code if source is not None else None,
            response_headers=source.response_headers if source is not None else None,
            response_body=source.response_body if source is not None else None,
            response_body_truncated=(
                source.response_body_truncated if source is not None else False
            ),
        )

        runner = (
            self._chain.run(flow, [point])
            if deadline is None
            else self._chain.run(flow, [point], deadline=deadline)
        )
        async for finding in runner:
            yield finding
        self._accumulate_chain_truncation(self._chain)
        self._merge_chain_stage_failures(self._chain)
