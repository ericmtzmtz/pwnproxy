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
from pwnproxy.shared.scan.stage import AUTO_SCAN_DEPTHS, HUNT_DEPTH, MANUAL_SCAN_DEPTHS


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
        manual_scan = self.context.config.get("manual_scan") is True
        if depth == HUNT_DEPTH and not manual_scan:
            raise ValueError(
                "invalid depth 'hunt' — hunt mode is only allowed in manual scans "
                "(expected fast|standard|deep)"
            )
        if not manual_scan and depth not in AUTO_SCAN_DEPTHS:
            raise ValueError(f"invalid depth '{depth}' — expected fast|standard|deep")
        if manual_scan and depth not in MANUAL_SCAN_DEPTHS:
            raise ValueError(f"invalid depth '{depth}' — expected fast|standard|deep|hunt")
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
        Flows with no parameters at all — or none URL-like — are reported as
        ``skipped`` (glass-box coverage) instead of passing silently.
        """
        points = extract_params(flow)
        if not points:
            self._record_skip("No injectable parameters found in request")
            return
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
        if not unique_points:
            self._record_skip("No URL-like query or body parameters found")
            return
        async for finding in self._scanner.scan_flow(flow, unique_points):
            yield finding
        # Flow envelope closed: record what the budget cut (read + reset later
        # by ``take_coverage``; see ScannerPlugin in plugins/core/base.py).
        self._accumulate_envelope_coverage(unique_points)

    async def on_unload(self) -> None:
        await self._replayer.close()
