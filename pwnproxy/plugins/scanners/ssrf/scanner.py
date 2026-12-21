import logging
from collections.abc import AsyncGenerator

from pwnproxy.plugins.core.base import Finding
from pwnproxy.plugins.core.chain import BudgetChain, chain_from_depth
from pwnproxy.shared.models import Flow
from pwnproxy.shared.ports import DEFAULT_CALLBACK_PORT
from pwnproxy.shared.scan.params import InjectionPoint
from pwnproxy.shared.scan.replayer import RequestReplayer
from pwnproxy.shared.scan.stages.ssrf_stages import (
    RedirectStage,
    SsrfOOBStage,
    SsrfSimpleStage,
)

logger = logging.getLogger(__name__)


class SSRFScanner:
    def __init__(
        self,
        replayer: RequestReplayer,
        depth: str = "fast",
        evasion: str = "none",
        callback_host: str = "127.0.0.1",
        callback_port: int = DEFAULT_CALLBACK_PORT,
    ):
        self._replayer = replayer
        self._depth = depth
        self._evasion = evasion
        self._callback_host = callback_host
        self._callback_port = callback_port

    @property
    def callback_host(self) -> str:
        """Host the OOB payloads point at."""
        return self._callback_host

    @property
    def callback_port(self) -> int:
        """Port the OOB payloads point at (must match the callback listener)."""
        return self._callback_port

    def configure(
        self,
        callback_host: str | None = None,
        callback_port: int | None = None,
    ) -> None:
        """Apply runtime callback config.

        Same values ``SSRFScannerPlugin.on_load`` injects through the
        constructor; exposed publicly so the TUI config modal can update them
        without reaching into private attributes.
        """
        if callback_host is not None:
            self._callback_host = callback_host
        if callback_port is not None:
            self._callback_port = int(callback_port)

    def _build_chain(self) -> BudgetChain:
        """Build the budgeted detection chain for the configured depth.

        The chain escalates by waves up to ``self._depth`` and tiers its
        time budget by that depth (3000/15000/30000 ms).
        """
        stages = [
            SsrfSimpleStage(
                self._replayer,
                callback_host=self._callback_host,
                callback_port=self._callback_port,
                evasion_level=self._evasion,
            ),
            RedirectStage(self._replayer, evasion_level=self._evasion),
            SsrfOOBStage(
                self._replayer,
                callback_host=self._callback_host,
                callback_port=self._callback_port,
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
