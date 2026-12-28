"""End-to-end XXE scanner plugin against real local HTTP/1.1 servers.

Exercises the real ``XXEScannerPlugin`` (replayer + stages + coverage) with
captured flows whose header names use HTTP/1.1 casing, and pins the request
budget: one tested point per XML body, no repetition per query/cookie/header
point, and one JSON->XML attempt per JSON request regardless of field count.
"""

from __future__ import annotations

import asyncio
import json
from unittest.mock import patch
from urllib.parse import parse_qs, quote, urlparse

import pytest

from pwnproxy.plugins.core.base import PluginContext
from pwnproxy.plugins.scanners.xxe.plugin import XXEScannerPlugin
from pwnproxy.shared.http_server import HTTPCallbackServer
from pwnproxy.shared.models import Flow

from ._recording_http_server import RecordingHTTPServer
from ._xxe_targets import (
    benign_json_and_xml,
    vulnerable_callback,
    vulnerable_callback_json_and_xml,
    vulnerable_external_entity_error,
    vulnerable_json_and_xml,
    well_formed,
)

XML_BODY = '<?xml version="1.0"?><root><data>foo</data></root>'
JSON_BODY = json.dumps({f"f{i}": f"v{i}" for i in range(10)})


async def _load(depth: str, evasion: str = "none") -> XXEScannerPlugin:
    plugin = XXEScannerPlugin()
    plugin.context = PluginContext(
        config={"depth": depth, "evasion_level": evasion, "manual_scan": False}
    )
    await plugin.on_load()
    return plugin


def _xml_flow(base_url: str, body: str = XML_BODY, extra_headers: dict | None = None, path: str = "/xml") -> Flow:
    body_bytes = body.encode()
    headers = {
        "Host": urlparse(base_url).netloc,
        "Content-Type": "text/xml",
        "Content-Length": str(len(body_bytes)),
    }
    if extra_headers:
        headers.update(extra_headers)
    return Flow(
        id="flow-1",
        method="POST",
        url=f"{base_url}{path}",
        request_headers=headers,
        request_body=body_bytes,
        status_code=200,
        response_headers={},
        response_body=b"ok",
    )


def _json_flow(base_url: str, body: str = JSON_BODY) -> Flow:
    body_bytes = body.encode()
    return Flow(
        id="flow-1",
        method="POST",
        url=f"{base_url}/api",
        request_headers={
            "Host": urlparse(base_url).netloc,
            "Content-Type": "application/json",
            "Content-Length": str(len(body_bytes)),
        },
        request_body=body_bytes,
        status_code=200,
        response_headers={},
        response_body=b"ok",
    )


async def _drain(plugin: XXEScannerPlugin, flow: Flow) -> list:
    return [finding async for finding in plugin.on_flow(flow)]


_REAL_SLEEP = asyncio.sleep


async def _fast_sleep(_seconds):
    await _REAL_SLEEP(0.05)


class TestXmlBodyFlow:
    def test_vulnerable_finding_with_http11_headers_and_differential_requests(self):
        async def _scenario():
            plugin = await _load("fast")
            async with RecordingHTTPServer(vulnerable_external_entity_error) as server:
                flow = _xml_flow(
                    server.base_url,
                    path="/xml?id=1",
                    extra_headers={"Cookie": "session=abc", "X-Forwarded-For": "1.2.3.4"},
                )
                findings = await _drain(plugin, flow)
                requests = list(server.requests)
            coverage = plugin.take_coverage()
            await plugin.on_unload()
            return findings, requests, coverage

        findings, requests, coverage = asyncio.run(_scenario())
        assert len(findings) == 1
        finding = findings[0]
        assert (finding.technique, finding.severity, finding.confidence) == (
            "xxe-error-based",
            "medium",
            "tentative",
        )
        assert (finding.param_name, finding.param_location) == ("xml_body", "body")
        assert well_formed(finding.request_data["body"])
        # payload + clean + control, independent of the non-XML query/cookie/header points
        assert len(requests) == 3
        assert coverage == {
            "scanner": "xxe",
            "status": "ran",
            "points_total": 1,
            "points_truncated": 0,
            "requests_sent": 3,
            "requests_failed": 0,
            "points": [],
            "capped": False,
            "skip_reason": None,
            "error": None,
        }

    def test_non_xml_points_are_not_tested(self):
        async def _scenario():
            plugin = await _load("fast")
            async with RecordingHTTPServer(vulnerable_external_entity_error) as server:
                flow = _xml_flow(
                    server.base_url,
                    path="/xml?id=1",
                    extra_headers={"Cookie": "session=abc", "X-Forwarded-For": "1.2.3.4"},
                )
                # Any response without the token/signature must not trigger findings or extra points.
                # Use a benign answer for every request by making the clean body the only testable one.
                findings = await _drain(plugin, flow)
                requests = list(server.requests)
            coverage = plugin.take_coverage()
            await plugin.on_unload()
            return findings, requests, coverage

        findings, requests, coverage = asyncio.run(_scenario())
        # The vulnerable body produces one finding; the count proves the query,
        # cookie and header points never generated their own requests.
        assert len(findings) == 1
        assert len(requests) == 3
        assert coverage["points_total"] == 1

    def test_malformed_xml_body_is_not_sent_and_skips_coverage(self):
        async def _scenario():
            plugin = await _load("fast")
            async with RecordingHTTPServer(vulnerable_external_entity_error) as server:
                flow = _xml_flow(server.base_url, body="<root><broken></root>")
                findings = await _drain(plugin, flow)
                requests = list(server.requests)
            coverage = plugin.take_coverage()
            await plugin.on_unload()
            return findings, requests, coverage

        findings, requests, coverage = asyncio.run(_scenario())
        assert (findings, requests) == ([], [])
        assert coverage == {
            "scanner": "xxe",
            "status": "skipped",
            "points_total": 0,
            "points_truncated": 0,
            "requests_sent": 0,
            "requests_failed": 0,
            "points": [],
            "capped": False,
            "skip_reason": "No well-formed XML body or XML-valued parameters found in request",
            "error": None,
        }

    def test_xml_valued_query_parameter_is_mutated_in_place(self):
        async def _scenario():
            plugin = await _load("fast")
            async with RecordingHTTPServer(vulnerable_external_entity_error) as server:
                xml_value = "<root><x>1</x></root>"
                flow = Flow(
                    id="flow-1",
                    method="GET",
                    url=f"{server.base_url}/search?doc={quote(xml_value)}&id=1",
                    request_headers={"Host": urlparse(server.base_url).netloc},
                    request_body=None,
                    status_code=200,
                    response_headers={},
                    response_body=b"ok",
                )
                findings = await _drain(plugin, flow)
                requests = list(server.requests)
            coverage = plugin.take_coverage()
            await plugin.on_unload()
            return findings, requests, coverage

        findings, requests, coverage = asyncio.run(_scenario())
        assert len(findings) == 1
        assert findings[0].param_name == "doc"
        assert findings[0].param_location == "query"
        assert len(requests) == 3
        query = parse_qs(urlparse(requests[0].target).query)
        sent_doc = query["doc"][0]
        assert well_formed(sent_doc)
        assert "&xxe;" in sent_doc
        assert query["id"] == ["1"]
        assert coverage["points_total"] == 1

    def test_evasion_does_not_break_the_xml_document(self):
        async def _scenario():
            plugin = await _load("fast", evasion="light")
            async with RecordingHTTPServer(vulnerable_external_entity_error) as server:
                flow = _xml_flow(server.base_url)
                findings = await _drain(plugin, flow)
                requests = list(server.requests)
            await plugin.on_unload()
            return findings, requests

        findings, requests = asyncio.run(_scenario())
        assert len(findings) == 1
        assert well_formed(requests[0].body.decode())
        assert "<!DOCTYPE root" in requests[0].body.decode()


class TestJsonFlow:
    def test_fast_depth_skips_json_body_with_a_clear_reason(self):
        async def _scenario():
            plugin = await _load("fast")
            async with RecordingHTTPServer(vulnerable_json_and_xml) as server:
                flow = _json_flow(server.base_url)
                findings = await _drain(plugin, flow)
                requests = list(server.requests)
            coverage = plugin.take_coverage()
            await plugin.on_unload()
            return findings, requests, coverage

        findings, requests, coverage = asyncio.run(_scenario())
        assert (findings, requests) == ([], [])
        assert coverage["status"] == "skipped"
        assert "standard" in coverage["skip_reason"].lower()

    def test_standard_vulnerable_converts_body_once_for_ten_fields(self):
        async def _scenario():
            plugin = await _load("standard")
            async with RecordingHTTPServer(vulnerable_json_and_xml) as server:
                flow = _json_flow(server.base_url)
                findings = await _drain(plugin, flow)
                requests = list(server.requests)
            coverage = plugin.take_coverage()
            await plugin.on_unload()
            return findings, requests, coverage

        findings, requests, coverage = asyncio.run(_scenario())
        assert len(findings) == 1
        assert findings[0].technique == "xxe-json-mutation"
        assert (findings[0].param_name, findings[0].param_location) == ("json_body", "body")
        assert len(requests) == 3  # payload + clean + control, not per field
        assert requests[0].header("content-type") == "application/xml"
        assert well_formed(requests[0].body.decode())
        assert requests[0].body.decode().count("<f") == 10
        assert coverage == {
            "scanner": "xxe",
            "status": "ran",
            "points_total": 1,
            "points_truncated": 0,
            "requests_sent": 3,
            "requests_failed": 0,
            "points": [],
            "capped": False,
            "skip_reason": None,
            "error": None,
        }

    def test_standard_benign_2xx_xml_is_not_a_finding(self):
        async def _scenario():
            plugin = await _load("standard")
            async with RecordingHTTPServer(benign_json_and_xml) as server:
                flow = _json_flow(server.base_url)
                findings = await _drain(plugin, flow)
                requests = list(server.requests)
            coverage = plugin.take_coverage()
            await plugin.on_unload()
            return findings, requests, coverage

        findings, requests, coverage = asyncio.run(_scenario())
        assert findings == []
        assert len(requests) == 1
        assert coverage["points_total"] == 1
        assert coverage["requests_sent"] == 1


class TestOobDepth:
    def test_deep_finds_callback_and_keeps_exact_request(self):
        async def _scenario():
            plugin = await _load("deep")
            callback_server = HTTPCallbackServer(host="127.0.0.1", port=0)
            await callback_server.start()
            try:
                async with RecordingHTTPServer(vulnerable_callback) as target:
                    flow = _xml_flow(target.base_url)
                    with patch(
                        "pwnproxy.shared.scan.stages.xxe_stages.get_server",
                        return_value=callback_server,
                    ), patch("asyncio.sleep", _fast_sleep):
                        findings = await _drain(plugin, flow)
                    requests = list(target.requests)
            finally:
                await callback_server.stop()
                await plugin.on_unload()
            coverage = plugin.take_coverage()
            return findings, requests, coverage

        findings, requests, coverage = asyncio.run(_scenario())
        assert len(findings) == 1
        finding = findings[0]
        assert (finding.technique, finding.severity, finding.confidence) == (
            "xxe-oob",
            "critical",
            "confirmed",
        )
        assert finding.response_data is None
        body = finding.request_data["body"]
        assert well_formed(body)
        assert "%xxe;" in body
        # fast error-based probe (no callback) + deep OOB probe
        assert len(requests) == 2
        assert requests[1].body.decode("utf-8") == body


    def test_deep_tests_the_json_body_also_by_oob_once(self):
        async def _scenario():
            plugin = await _load("deep")
            callback_server = HTTPCallbackServer(host="127.0.0.1", port=0)
            await callback_server.start()
            try:
                async with RecordingHTTPServer(vulnerable_callback_json_and_xml) as target:
                    flow = _json_flow(target.base_url)
                    with patch(
                        "pwnproxy.shared.scan.stages.xxe_stages.get_server",
                        return_value=callback_server,
                    ), patch("asyncio.sleep", _fast_sleep):
                        findings = await _drain(plugin, flow)
                    requests = list(target.requests)
            finally:
                await callback_server.stop()
                await plugin.on_unload()
            coverage = plugin.take_coverage()
            return findings, requests, coverage

        findings, requests, coverage = asyncio.run(_scenario())
        assert len(findings) == 1
        finding = findings[0]
        assert (finding.technique, finding.param_name, finding.param_location) == (
            "xxe-oob",
            "json_body",
            "body",
        )
        # JSON->XML stage probe + one OOB probe with the same converted document
        assert len(requests) == 2
        assert requests[0].header("content-type") == "application/xml"
        assert requests[1].header("content-type") == "application/xml"
        first = requests[0].body.decode()
        second = requests[1].body.decode()
        # Same converted document: the general entity adds a reference in f0,
        # the parameter entity only lives in the DTD subset.
        assert "<f0>&xxe;v0</f0>" in first
        assert "<f0>v0</f0>" in second
        assert first.count("<f") == 10 and second.count("<f") == 10
        assert "%xxe;" in second and "%xxe;" not in first
        assert finding.request_data["body"] == second
        assert coverage["requests_sent"] == 2


@pytest.mark.parametrize("depth", ["standard", "deep"])
def test_xml_body_with_no_other_points_stays_at_one_payload_for_benign(depth, monkeypatch):
    # This test assumes no callback server is available, so the deep OOB
    # stage fails closed and sends nothing there. Make that condition
    # explicit instead of relying on test order: another test may leave a
    # global server running in this process.
    import pwnproxy.shared.http_server as http_mod
    monkeypatch.setattr(http_mod, "_server", None)

    async def _scenario():
        plugin = await _load(depth)
        async with RecordingHTTPServer(benign_json_and_xml) as server:
            flow = _xml_flow(server.base_url)
            findings = await _drain(plugin, flow)
            requests = list(server.requests)
        coverage = plugin.take_coverage()
        await plugin.on_unload()
        return findings, requests, coverage

    findings, requests, coverage = asyncio.run(_scenario())
    assert findings == []
    # benign server answers 200 XML without the token/signature: no controls.
    # The deep OOB probe sends nothing because no callback server is running
    # (pinned above), so the budget stays at the single payload request.
    assert len(requests) == 1
    assert coverage["points_total"] == 1
