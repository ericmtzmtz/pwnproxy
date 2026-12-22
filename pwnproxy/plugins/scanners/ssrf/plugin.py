"""SSRF plugin entry point."""

from __future__ import annotations

from collections.abc import AsyncGenerator

from pwnproxy.plugins.core.base import Finding, PluginMetadata, ScannerPlugin
from pwnproxy.plugins.scanners.ssrf.scanner import SSRFScanner
from pwnproxy.shared.models import Flow
from pwnproxy.shared.ports import DEFAULT_CALLBACK_PORT
from pwnproxy.shared.scan.params import InjectionPoint, is_url_like_param
from pwnproxy.shared.scan.params import extract as extract_params
from pwnproxy.shared.scan.replayer import RequestReplayer


class SSRFScannerPlugin(ScannerPlugin):
    metadata = PluginMetadata(
        name="ssrf",
        version="0.4.0",
        author="pwnproxy",
        consumes=["flow"],
        produces=["finding"],
    )
    techniques = ["ssrf-oob", "ssrf-redirect"]
    capabilities = ["server-side-request-forgery", "ssrf"]

    async def on_load(self) -> None:
        depth = self.context.config.get("depth", "fast")
        evasion_level = self.context.config.get("evasion_level", "none")
        if depth not in ("fast", "standard", "deep"):
            raise ValueError(f"invalid depth '{depth}' — expected fast|standard|deep")
        if evasion_level not in ("none", "light", "aggressive"):
            raise ValueError(f"invalid evasion_level '{evasion_level}'")
        callback_host = self.context.config.get("callback_host", "127.0.0.1")
        callback_port = int(self.context.config.get("callback_port", DEFAULT_CALLBACK_PORT))
        self._replayer = RequestReplayer()
        self._scanner = SSRFScanner(
            self._replayer,
            depth=depth,
            evasion=evasion_level,
            callback_host=callback_host,
            callback_port=callback_port,
        )

    async def on_flow(self, flow: Flow) -> AsyncGenerator[Finding, None]:
        """Filter and deduplicate the flow's injection points, then scan them in one envelope.

        Only URL-like query/body parameters are SSRF candidates. The scanner's
        ``scan_flow`` caps the time of the whole flow (see ``FlowBudget``).
        """
        points = extract_params(flow)
        seen = set()
        unique_points: list[InjectionPoint] = []
        for point in points:
            if point.location != "query" and point.location != "body":
                continue
            if not is_url_like_param(point.name):
                continue
            key = (point.host + point.path, point.name, point.location)
            if key in seen:
                continue
            seen.add(key)
            unique_points.append(point)
        async for finding in self._scanner.scan_flow(flow, unique_points):
            yield finding
        # Flow envelope closed: record what the budget cut (read + reset later
        # by ``take_coverage``; see ScannerPlugin in plugins/core/base.py).
        self._accumulate_envelope_coverage(unique_points)

    async def on_unload(self) -> None:
        await self._replayer.close()
