from collections.abc import AsyncGenerator

from pwnproxy.plugins.core.base import Finding
from pwnproxy.plugins.core.budget import FlowBudgetMixin
from pwnproxy.plugins.core.chain import BudgetChain, DetectionDepth, chain_from_depth
from pwnproxy.plugins.scanners.command_injection.payloads import (
    COMMAND_PAYLOADS,
    WINDOWS_PAYLOADS,
)
from pwnproxy.plugins.scanners.command_injection.signatures import (
    get_evidence,
    has_command_output,
)
from pwnproxy.shared.models import Flow
from pwnproxy.shared.scan.params import InjectionPoint
from pwnproxy.shared.scan.replayer import RequestReplayer
from pwnproxy.shared.scan.stage import HUNT_DEPTH
from pwnproxy.shared.scan.stages.command_injection_stages import CommandInjectionStage


class CommandInjectionScanner(FlowBudgetMixin):
    """Scanner for OS command injection vulnerabilities."""

    def __init__(self, replayer: RequestReplayer, depth="fast", evasion="none"):
        payloads = COMMAND_PAYLOADS + WINDOWS_PAYLOADS
        self._depth = depth
        self._chain = chain_from_depth([
            CommandInjectionStage(
                replayer, payloads, has_command_output, get_evidence, evasion,
            ),
        ], depth=depth)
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
        """Run the chain for one injection point.

        Args:
            point: Injection point to test.
            source: Flow the point was extracted from. Its captured response
                (status, headers, body) travels with the synthetic per-point
                flow so the stage can skip binary responses without an extra
                request and use the captured body as the detection baseline.
                Omitting it keeps the old behaviour: no captured response, so
                the stage sends one clean request per point.
            deadline: Absolute monotonic deadline for this point's slice (from
                :meth:`scan_flow`); ``None`` keeps the chain's own budget.

        Yields:
            Findings produced by the detection chain.
        """
        flow = Flow(
            id=point.flow_id,
            method=point.method,
            url=point.url,
            request_headers=point.original_headers,
            request_body=point.original_body,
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
