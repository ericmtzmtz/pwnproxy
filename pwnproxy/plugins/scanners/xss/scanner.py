import logging
from collections.abc import AsyncGenerator

from pwnproxy.plugins.core.base import Finding
from pwnproxy.plugins.core.chain import BudgetChain, chain_from_depth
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
from pwnproxy.shared.scan.stages.xss_stages import (
    DomStage,
    ReflectedStage,
    StoredStage,
)

logger = logging.getLogger(__name__)


class XSSScanner:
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

    async def _scan_point(self, point: InjectionPoint) -> AsyncGenerator[Finding, None]:
        chain = self._build_chain()

        body_bytes = point.original_body.encode() if point.original_body else None
        flow = Flow(
            id=point.flow_id,
            method=point.method,
            url=point.url,
            request_headers=dict(point.original_headers),
            request_body=body_bytes,
        )

        async for finding in chain.run(flow, [point]):
            yield finding
