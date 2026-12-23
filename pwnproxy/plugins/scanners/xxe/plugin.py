"""XXE plugin entry point."""

from __future__ import annotations

from collections.abc import AsyncGenerator

from pwnproxy.plugins.core.base import Finding, PluginMetadata, ScannerPlugin
from pwnproxy.plugins.scanners.xxe.payloads import (
    OOB_PARAM_ENTITY_TEMPLATE,
    STAGE_ERROR_XML,
    STAGE_JSON_XML_TEMPLATE,
)
from pwnproxy.plugins.scanners.xxe.scanner import XXEScanner
from pwnproxy.shared.models import Flow
from pwnproxy.shared.scan.params import extract as extract_params
from pwnproxy.shared.scan.replayers.xxe import XxeReplayer
from pwnproxy.shared.scan.stage import AUTO_SCAN_DEPTHS, HUNT_DEPTH, MANUAL_SCAN_DEPTHS


class XXEScannerPlugin(ScannerPlugin):
    metadata = PluginMetadata(
        name="xxe",
        version="0.2.0",
        author="pwnproxy",
        consumes=["flow"],
        produces=["finding"],
    )
    techniques = ["xxe-error-based", "xxe-json-mutation", "xxe-oob"]
    capabilities = ["xml-external-entity", "xxe"]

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
        self._replayer = XxeReplayer()
        self._scanner = XXEScanner(
            self._replayer, depth=depth, evasion=evasion_level,
            error_template=STAGE_ERROR_XML,
            json_template=STAGE_JSON_XML_TEMPLATE,
            oob_template=OOB_PARAM_ENTITY_TEMPLATE,
        )

    async def on_flow(self, flow: Flow) -> AsyncGenerator[Finding, None]:
        self._replayer.flow = flow
        points = extract_params(flow)
        seen = set()
        valid_points = []
        for point in points:
            key = (point.host + point.path, point.name, point.location)
            if key in seen:
                continue
            seen.add(key)
            valid_points.append(point)

        if not valid_points:
            self._record_skip("No XML body or injectable parameters found in request")
            return

        findings = await self._scanner.scan(flow, valid_points)
        for finding in findings:
            yield finding
        # Whole-flow chain run finished: record the points its budget cut
        # (read + reset later by ``take_coverage``; lfi/xxe have no envelope).
        self._accumulate_chain_coverage(valid_points)

    async def on_unload(self) -> None:
        await self._replayer.close()
