import logging
from collections.abc import AsyncGenerator

from pwnproxy.plugins.core.base import Finding
from pwnproxy.plugins.core.chain import DetectionChain
from pwnproxy.shared.models import Flow
from pwnproxy.shared.scan.params import InjectionPoint

logger = logging.getLogger(__name__)


class SQLiScanner:
    def __init__(self, chain: DetectionChain):
        self._chain = chain

    async def _scan_point(
        self, point: InjectionPoint, source: Flow | None = None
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

        async for finding in self._chain.run(flow, [point]):
            yield finding
