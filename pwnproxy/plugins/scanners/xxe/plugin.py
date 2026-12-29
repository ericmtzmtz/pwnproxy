"""XXE plugin entry point.

Only genuinely testable points reach the chain: the body when it is a
well-formed XML document (once), a JSON body once (converted to XML by the
standard-depth stage) and parameters whose value already looks like a
well-formed XML document. Everything else is left untouched so coverage counts
only points that were truly tested.
"""

from __future__ import annotations

import json
from collections.abc import AsyncGenerator
from urllib.parse import urlparse

from pwnproxy.plugins.core.base import Finding, PluginMetadata, ScannerPlugin
from pwnproxy.plugins.scanners.xxe.scanner import XXEScanner
from pwnproxy.shared.models import Flow
from pwnproxy.shared.scan.params import (
    InjectionPoint,
    _header,
    _is_json_content_type,
)
from pwnproxy.shared.scan.params import (
    extract as extract_params,
)
from pwnproxy.shared.scan.replayers.xxe import XxeReplayer, is_well_formed_xml
from pwnproxy.shared.scan.stage import AUTO_SCAN_DEPTHS, HUNT_DEPTH, MANUAL_SCAN_DEPTHS

#: Skip reasons (in words, for the coverage report).
SKIP_NO_POINTS = "No XML body or injectable parameters found in request"
SKIP_NOT_WELL_FORMED = (
    "No well-formed XML body or XML-valued parameters found in request"
)
SKIP_JSON_VALIDITY = "Request body is declared JSON but is not valid JSON"
SKIP_JSON_DEPTH = (
    "JSON body requires standard depth or deeper to convert it to XML"
)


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
        self._depth = depth
        self._replayer = XxeReplayer()
        self._scanner = XXEScanner(
            self._replayer, depth=depth, evasion=evasion_level
        )

    async def on_flow(self, flow: Flow) -> AsyncGenerator[Finding, None]:
        self._replayer.flow = flow
        points = extract_params(flow)
        seen = set()
        deduped: list[InjectionPoint] = []
        for point in points:
            key = (point.host + point.path, point.name, point.location)
            if key in seen:
                continue
            seen.add(key)
            deduped.append(point)

        valid_points, skip_reason = self._select_testable_points(flow, deduped)
        if not valid_points:
            self._record_skip(skip_reason)
            return

        findings = await self._scanner.scan(flow, valid_points)
        for finding in findings:
            yield finding
        # Whole-flow chain run finished: record the points its budget cut
        # (read + reset later by ``take_coverage``; lfi/xxe have no envelope).
        self._accumulate_chain_coverage(valid_points)

    def _select_testable_points(
        self, flow: Flow, points: list[InjectionPoint]
    ) -> tuple[list[InjectionPoint], str]:
        """Keep only points that can really be tested, plus the skip reason."""
        selected: list[InjectionPoint] = []
        seen_body = False
        saw_candidate = False

        content_type = _header(flow.request_headers, "content-type")
        request_body = flow.request_body
        has_json_body = (
            _is_json_content_type(content_type)
            and request_body is not None
            and bool(request_body)
        )
        json_text: str | None = None
        if has_json_body and request_body is not None:
            candidate = request_body.decode("utf-8", "replace")
            try:
                json.loads(candidate)
                json_text = candidate
            except (ValueError, TypeError):
                json_text = None

        for point in points:
            point_ct = _header(point.original_headers, "content-type")
            is_whole_body = (
                point.location == "body"
                and point.original_body is not None
                and point.value == point.original_body
            )
            if is_whole_body:
                if _is_json_content_type(point_ct):
                    # JSON is handled once per request by the standard stage.
                    continue
                if seen_body:
                    continue
                saw_candidate = True
                if is_well_formed_xml(point.original_body or ""):
                    selected.append(point)
                    seen_body = True
                continue
            if point.location == "body" and _is_json_content_type(point_ct):
                # Individual JSON fields are never tested one by one.
                continue
            if not point.value:
                continue
            stripped = point.value.strip()
            if stripped.startswith("<") and stripped.endswith(">"):
                saw_candidate = True
                if is_well_formed_xml(point.value):
                    selected.append(point)

        depth = getattr(self, "_depth", "deep")
        allow_json = depth in ("standard", "deep", HUNT_DEPTH)
        if has_json_body and json_text is not None and allow_json:
            selected.append(self._json_point(flow, json_text))

        if selected:
            return selected, ""
        if has_json_body and json_text is None:
            return [], SKIP_JSON_VALIDITY
        if has_json_body and not allow_json:
            return [], SKIP_JSON_DEPTH
        if saw_candidate:
            return [], SKIP_NOT_WELL_FORMED
        return [], SKIP_NO_POINTS

    @staticmethod
    def _json_point(flow: Flow, body_text: str) -> InjectionPoint:
        parsed = urlparse(flow.url)
        return InjectionPoint(
            name="json_body",
            value=body_text,
            location="body",
            flow_id=flow.id,
            method=flow.method,
            url=flow.url,
            host=parsed.netloc,
            path=parsed.path,
            original_headers=flow.request_headers,
            original_body=body_text,
        )

    async def on_unload(self) -> None:
        await self._replayer.close()
