"""XSS plugin entry point."""

from collections.abc import AsyncGenerator

from pwnproxy.plugins.core.base import Finding, PluginMetadata, ScannerPlugin
from pwnproxy.plugins.scanners.xss.payloads import STORED_PAYLOADS
from pwnproxy.plugins.scanners.xss.scanner import XSSScanner
from pwnproxy.shared.models import Flow
from pwnproxy.shared.scan.params import InjectionPoint
from pwnproxy.shared.scan.params import extract as extract_params
from pwnproxy.shared.scan.replayer import RequestReplayer
from pwnproxy.shared.scan.stage import AUTO_SCAN_DEPTHS, HUNT_DEPTH, MANUAL_SCAN_DEPTHS


class XSSScannerPlugin(ScannerPlugin):
    metadata = PluginMetadata(
        name="xss",
        version="0.3.0",
        author="pwnproxy",
        consumes=["flow"],
        produces=["finding"],
    )
    techniques = ["reflected-xss", "stored-xss", "unescaped-reflection"]
    capabilities = ["cross-site-scripting", "reflected-xss", "stored-xss", "unescaped-reflection"]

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
        self._replayer = RequestReplayer()
        self._scanner = XSSScanner(
            self._replayer, depth=depth, evasion=evasion_level,
            stored_payloads=STORED_PAYLOADS,
        )

    async def on_flow(self, flow: Flow) -> AsyncGenerator[Finding, None]:
        """Deduplicate the flow's injection points and scan them in one envelope.

        The scanner's ``scan_flow`` caps the time of the whole flow (see
        ``FlowBudget``); this method only decides which points take part. A
        flow with nothing injectable is reported as ``skipped`` (glass-box
        coverage) instead of passing silently.
        """
        points = extract_params(flow)
        seen = set()
        unique_points: list[InjectionPoint] = []
        for point in points:
            key = (point.host + point.path, point.name, point.location)
            if key in seen:
                continue
            seen.add(key)
            unique_points.append(point)
        if not unique_points:
            self._record_skip("No injectable parameters found in request")
            return
        async for finding in self._scanner.scan_flow(flow, unique_points):
            yield finding
        # Flow envelope closed: record what the budget cut (read + reset later
        # by ``take_coverage``; see ScannerPlugin in plugins/core/base.py).
        self._accumulate_envelope_coverage(unique_points)

    async def on_unload(self) -> None:
        await self._replayer.close()
