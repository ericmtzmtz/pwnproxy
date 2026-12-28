"""Differential XXE stages against real local HTTP servers.

The target responders live in ``_xxe_targets``: a vulnerable parser that
simulates a failed external-entity load (without reading any file), a
callback-capable parser, a safe parser that blocks DOCTYPE, a generic XML error
server, an echo server and JSON/XML acceptors.

Rules under test:
* a finding requires proof the parser tried to open the entity (unique token or
  an external-entity load failure signature), and that proof must be absent
  from both the clean request and the control document (same external
  declaration with the same token, but never referencing the entity).
* an echo of the XML (verbatim, HTML-escaped, inside JSON or just the DOCTYPE
  line) is not proof and DOCTYPE/DTD-blocked signatures are never a finding.
* the JSON body is converted to XML once per request (``application/xml``),
  never per field.
* OOB uses the real callback server; when it is unavailable nothing is sent, and
  a missing response (dropped connection) still checks the callback.
"""

from __future__ import annotations

import asyncio
import json
from unittest.mock import patch
from urllib.parse import parse_qs, quote, urlparse

import pytest

from pwnproxy.shared.canary import get_registry
from pwnproxy.shared.http_server import HTTPCallbackServer
from pwnproxy.shared.models import Flow
from pwnproxy.shared.scan.params import InjectionPoint, extract
from pwnproxy.shared.scan.replayers.xxe import XxeReplayer
from pwnproxy.shared.scan.stages.xxe_stages import (
    JSONMutateStage,
    XxeErrorBasedStage,
    XxeOOBStage,
)

from ._recording_http_server import RecordingHTTPServer
from ._xxe_targets import (
    always_external_entity_error_on_doctype,
    benign_json_and_xml,
    echo_body,
    echo_doctype_line_only,
    echo_document_html_escaped,
    echo_document_in_json,
    generic_xml_error,
    safe_dtd_blocked,
    vulnerable_callback,
    vulnerable_callback_json_and_xml,
    vulnerable_callback_then_drop,
    vulnerable_external_entity_error,
    vulnerable_external_entity_error_echoing_document,
    vulnerable_json_and_xml,
    well_formed,
)

XML_BODY = '<?xml version="1.0"?><root><data>foo</data></root>'
JSON_BODY = json.dumps({f"f{i}": f"v{i}" for i in range(10)})


def _xml_flow(base_url: str, body: str = XML_BODY, headers: dict | None = None) -> Flow:
    body_bytes = body.encode()
    base_headers = {
        "Host": urlparse(base_url).netloc,
        "Content-Type": "text/xml",
        "Content-Length": str(len(body_bytes)),
    }
    if headers:
        base_headers.update(headers)
    return Flow(
        id="flow-1",
        method="POST",
        url=f"{base_url}/xml",
        request_headers=base_headers,
        request_body=body_bytes,
        status_code=200,
        response_headers={},
        response_body=b"ok",
    )


def _json_flow(base_url: str, body: str = JSON_BODY, content_type: str = "application/json") -> Flow:
    body_bytes = body.encode()
    return Flow(
        id="flow-1",
        method="POST",
        url=f"{base_url}/api",
        request_headers={
            "Host": urlparse(base_url).netloc,
            "Content-Type": content_type,
            "Content-Length": str(len(body_bytes)),
        },
        request_body=body_bytes,
        status_code=200,
        response_headers={},
        response_body=b"ok",
    )


def _xml_point(flow: Flow) -> InjectionPoint:
    return InjectionPoint(
        name="xml_body",
        value=flow.request_body.decode(),
        location="body",
        flow_id=flow.id,
        method=flow.method,
        url=flow.url,
        host=urlparse(flow.url).netloc,
        path=urlparse(flow.url).path,
        original_headers=flow.request_headers,
        original_body=flow.request_body.decode(),
    )


class TestErrorBasedStage:
    def test_finding_on_vulnerable_parser(self):
        async def _scenario():
            async with RecordingHTTPServer(vulnerable_external_entity_error) as server:
                flow = _xml_flow(server.base_url)
                result = await _async_error_stage(flow, [_xml_point(flow)])
                return result, list(server.requests)

        result, requests = asyncio.run(_scenario())
        assert len(result.findings) == 1
        finding = result.findings[0]
        assert (finding.technique, finding.severity, finding.confidence) == (
            "xxe-error-based",
            "medium",
            "tentative",
        )
        assert (finding.param_name, finding.param_location) == ("xml_body", "body")
        assert finding.response_data["status"] == 400
        payload_body = finding.request_data["body"]
        assert well_formed(payload_body)
        assert "<!DOCTYPE root" in payload_body
        assert "&xxe;" in payload_body
        assert "/etc/passwd" not in payload_body and "win.ini" not in payload_body
        # payload + clean baseline + control document
        assert len(requests) == 3
        assert well_formed(requests[0].body.decode())
        assert requests[1].body == XML_BODY.encode()  # clean request
        control = requests[2].body.decode()
        assert well_formed(control)  # control document
        # Control repeats the same external declaration (same token) but never
        # references the entity: a vulnerable parser does not open it, while an
        # echoing server returns the same declaration and discards itself.
        assert requests[2].body.count(b"<!ENTITY xxe SYSTEM") == 1
        assert b"&xxe;" not in requests[2].body
        token = payload_body.split("pwnproxy-xxe-")[1].split('"')[0]
        assert f"pwnproxy-xxe-{token}" in control

    def test_no_finding_on_safe_dtd_blocked_parser(self):
        async def _scenario():
            async with RecordingHTTPServer(safe_dtd_blocked) as server:
                flow = _xml_flow(server.base_url)
                result = await _async_error_stage(flow, [_xml_point(flow)])
                return result, len(server.requests)

        result, count = asyncio.run(_scenario())
        assert (result.findings, count) == ([], 1)

    def test_no_finding_on_generic_xml_error(self):
        async def _scenario():
            async with RecordingHTTPServer(generic_xml_error) as server:
                flow = _xml_flow(server.base_url)
                result = await _async_error_stage(flow, [_xml_point(flow)])
                return result, len(server.requests)

        result, count = asyncio.run(_scenario())
        assert (result.findings, count) == ([], 1)

    def test_no_finding_on_literal_echo(self):
        async def _scenario():
            async with RecordingHTTPServer(echo_body) as server:
                flow = _xml_flow(server.base_url)
                result = await _async_error_stage(flow, [_xml_point(flow)])
                return result, len(server.requests)

        result, count = asyncio.run(_scenario())
        assert (result.findings, count) == ([], 1)

    def test_control_document_discards_signature_present_on_both(self):
        async def _scenario():
            async with RecordingHTTPServer(always_external_entity_error_on_doctype) as server:
                flow = _xml_flow(server.base_url)
                result = await _async_error_stage(flow, [_xml_point(flow)])
                return result, len(server.requests)

        result, count = asyncio.run(_scenario())
        assert (result.findings, count) == ([], 3)

    def test_vulnerable_parser_echoing_document_keeps_the_signature_finding(self):
        # The load-failure signature appears only in the payload response (the
        # control declares the entity without using it), so echoing the
        # document is not enough to discard the finding.
        async def _scenario():
            async with RecordingHTTPServer(
                vulnerable_external_entity_error_echoing_document
            ) as server:
                flow = _xml_flow(server.base_url)
                result = await _async_error_stage(flow, [_xml_point(flow)])
                return result, list(server.requests)

        result, requests = asyncio.run(_scenario())
        assert len(result.findings) == 1
        assert result.findings[0].technique == "xxe-error-based"
        assert len(requests) == 3


@pytest.mark.parametrize(
    "responder",
    [echo_document_html_escaped, echo_document_in_json, echo_doctype_line_only],
    ids=["escaped-html", "inside-json", "doctype-line-only"],
)
class TestEchoIsNotAFinding:
    """A healthy server that repeats the document (escaped) is not a finding."""

    def test_error_based_stage(self, responder):
        async def _scenario():
            async with RecordingHTTPServer(responder) as server:
                flow = _xml_flow(server.base_url)
                result = await _async_error_stage(flow, [_xml_point(flow)])
                return result, len(server.requests)

        result, count = asyncio.run(_scenario())
        assert (result.findings, count) == ([], 3)

    def test_json_mutate_stage(self, responder):
        async def _scenario():
            async with RecordingHTTPServer(responder) as server:
                flow = _json_flow(server.base_url)
                result = await _async_json_stage(flow, extract(flow))
                return result, len(server.requests)

        result, count = asyncio.run(_scenario())
        assert (result.findings, count) == ([], 3)


async def _async_error_stage(flow: Flow, points, evasion: str = "none"):
    replayer = XxeReplayer()
    stage = XxeErrorBasedStage(replayer, evasion_level=evasion)
    try:
        return await stage.execute(flow, points)
    finally:
        await replayer.close()


class TestJsonMutateStage:
    def test_converts_whole_body_once_and_finds_on_vulnerable(self):
        async def _scenario():
            async with RecordingHTTPServer(vulnerable_json_and_xml) as server:
                flow = _json_flow(server.base_url)
                result = await _async_json_stage(flow, extract(flow))
                return result, list(server.requests)

        result, requests = asyncio.run(_scenario())
        assert len(result.findings) == 1
        finding = result.findings[0]
        assert (finding.technique, finding.severity, finding.confidence) == (
            "xxe-json-mutation",
            "medium",
            "tentative",
        )
        assert (finding.param_name, finding.param_location) == ("json_body", "body")
        # 10 JSON fields, still one payload + clean + control
        assert len(requests) == 3
        payload_body = requests[0].body.decode()
        assert well_formed(payload_body)
        assert payload_body.count("<f") == 10
        assert "&xxe;" in payload_body
        assert requests[0].header("content-type") == "application/xml"
        assert requests[1].header("content-type") == "application/json"  # clean baseline
        assert well_formed(requests[2].body.decode())  # control
        assert requests[2].header("content-type") == "application/xml"
        assert finding.request_data["body"] == payload_body

    def test_benign_2xx_xml_is_not_a_finding(self):
        async def _scenario():
            async with RecordingHTTPServer(benign_json_and_xml) as server:
                flow = _json_flow(server.base_url)
                result = await _async_json_stage(flow, extract(flow))
                return result, list(server.requests)

        result, requests = asyncio.run(_scenario())
        assert (result.findings, len(requests)) == ([], 1)
        assert requests[0].header("content-type") == "application/xml"

    def test_plus_json_content_type_is_included(self):
        async def _scenario():
            async with RecordingHTTPServer(vulnerable_json_and_xml) as server:
                flow = _json_flow(server.base_url, content_type="application/vnd.api+json")
                result = await _async_json_stage(flow, extract(flow))
                return result, list(server.requests)

        result, requests = asyncio.run(_scenario())
        assert len(result.findings) == 1
        assert requests[0].header("content-type") == "application/xml"

    def test_invalid_key_names_are_sanitized_without_failing(self):
        body = json.dumps({"1bad key": "a<b", "a&b": 1, "": "x"})

        async def _scenario():
            async with RecordingHTTPServer(benign_json_and_xml) as server:
                flow = _json_flow(server.base_url, body=body)
                result = await _async_json_stage(flow, extract(flow))
                return result, list(server.requests)

        result, requests = asyncio.run(_scenario())
        assert result.findings == []
        assert len(requests) == 1
        assert well_formed(requests[0].body.decode())


async def _async_json_stage(flow: Flow, points):
    replayer = XxeReplayer()
    stage = JSONMutateStage(replayer)
    try:
        return await stage.execute(flow, points)
    finally:
        await replayer.close()


class _FakeServer:
    def __init__(self, running: bool = True):
        self.is_running = running
        self.host = "127.0.0.1"
        self.port = 9

    def get_callback_url(self, token: str) -> str:
        return f"http://127.0.0.1:{self.port}/{token}"


class TestOobStage:
    def test_real_callback_server_confirms_and_keeps_exact_request(self):
        async def _scenario():
            registry = get_registry()
            callback_server = HTTPCallbackServer(host="127.0.0.1", port=0)
            await callback_server.start()
            replayer = XxeReplayer()
            stage = XxeOOBStage(replayer)
            try:
                async with RecordingHTTPServer(vulnerable_callback) as target:
                    flow = _xml_flow(target.base_url)
                    with patch(
                        "pwnproxy.shared.scan.stages.xxe_stages.get_server",
                        return_value=callback_server,
                    ), patch("asyncio.sleep", _fast_sleep):
                        result = await stage.execute(flow, [_xml_point(flow)])
                    return result, list(target.requests), registry, callback_server.port
            finally:
                await replayer.close()
                await callback_server.stop()

        result, requests, _registry, _port = asyncio.run(_scenario())
        assert len(result.findings) == 1
        finding = result.findings[0]
        assert (finding.technique, finding.severity, finding.confidence) == (
            "xxe-oob",
            "critical",
            "confirmed",
        )
        assert finding.response_data is None
        body = finding.request_data["body"]
        assert well_formed(body)
        assert "<!ENTITY % xxe SYSTEM \"http://127.0.0.1:" in body
        assert "%xxe;" in body
        assert body == requests[0].body.decode("utf-8")  # exact request sent
        assert "oob_token" in finding.extra

    def test_dropped_connection_still_confirms_the_callback(self):
        async def _scenario():
            callback_server = HTTPCallbackServer(host="127.0.0.1", port=0)
            await callback_server.start()
            replayer = XxeReplayer()
            stage = XxeOOBStage(replayer)
            try:
                async with RecordingHTTPServer(vulnerable_callback_then_drop) as target:
                    flow = _xml_flow(target.base_url)
                    with patch(
                        "pwnproxy.shared.scan.stages.xxe_stages.get_server",
                        return_value=callback_server,
                    ), patch("asyncio.sleep", _slow_fast_sleep):
                        result = await stage.execute(flow, [_xml_point(flow)])
                    return result, list(target.requests)
            finally:
                await replayer.close()
                await callback_server.stop()

        result, requests = asyncio.run(_scenario())
        assert len(result.findings) == 1
        finding = result.findings[0]
        assert (finding.technique, finding.response_data) == ("xxe-oob", None)
        assert finding.request_data["body"] == requests[0].body.decode("utf-8")

    def test_json_body_is_tested_once_as_converted_xml(self):
        def _json_point(flow: Flow) -> InjectionPoint:
            body_text = flow.request_body.decode()
            return InjectionPoint(
                name="json_body",
                value=body_text,
                location="body",
                flow_id=flow.id,
                method=flow.method,
                url=flow.url,
                host=urlparse(flow.url).netloc,
                path=urlparse(flow.url).path,
                original_headers=flow.request_headers,
                original_body=body_text,
            )

        async def _scenario():
            callback_server = HTTPCallbackServer(host="127.0.0.1", port=0)
            await callback_server.start()
            replayer = XxeReplayer()
            stage = XxeOOBStage(replayer)
            try:
                async with RecordingHTTPServer(vulnerable_callback_json_and_xml) as target:
                    flow = _json_flow(target.base_url)
                    with patch(
                        "pwnproxy.shared.scan.stages.xxe_stages.get_server",
                        return_value=callback_server,
                    ), patch("asyncio.sleep", _slow_fast_sleep):
                        result = await stage.execute(flow, [_json_point(flow)])
                    return result, list(target.requests)
            finally:
                await replayer.close()
                await callback_server.stop()

        result, requests = asyncio.run(_scenario())
        assert len(result.findings) == 1
        finding = result.findings[0]
        assert (finding.technique, finding.param_name, finding.param_location) == (
            "xxe-oob",
            "json_body",
            "body",
        )
        assert len(requests) == 1
        assert requests[0].header("content-type") == "application/xml"
        sent = requests[0].body.decode()
        assert well_formed(sent)
        assert "%xxe;" in sent
        assert "<f0>v0</f0>" in sent
        assert finding.request_data["body"] == sent

    def test_unavailable_callback_server_sends_nothing(self):
        async def _scenario():
            replayer = XxeReplayer()
            stage = XxeOOBStage(replayer)
            try:
                async with RecordingHTTPServer(vulnerable_callback) as target:
                    flow = _xml_flow(target.base_url)
                    with patch(
                        "pwnproxy.shared.scan.stages.xxe_stages.get_server",
                        return_value=_FakeServer(running=False),
                    ):
                        result = await stage.execute(flow, [_xml_point(flow)])
                    return result, len(target.requests)
            finally:
                await replayer.close()

        result, count = asyncio.run(_scenario())
        assert (result.findings, count) == ([], 0)
        # Fail-closed must leave a self-reported note so the chain can surface
        # it in the coverage instead of a mute zero-finding run.
        assert result.errors == [
            "OOB callback server not running — XXE OOB confirmation skipped"
        ]

    def test_parameter_entity_mutated_param_point(self):
        async def _scenario():
            callback_server = HTTPCallbackServer(host="127.0.0.1", port=0)
            await callback_server.start()
            replayer = XxeReplayer()
            stage = XxeOOBStage(replayer)
            try:
                async with RecordingHTTPServer(vulnerable_callback) as target:
                    xml_value = "<root><x>1</x></root>"
                    url = f"{target.base_url}/search?doc={quote(xml_value)}"
                    flow = Flow(
                        id="flow-1",
                        method="GET",
                        url=url,
                        request_headers={"Host": urlparse(target.base_url).netloc},
                        request_body=None,
                        status_code=200,
                        response_headers={},
                        response_body=b"ok",
                    )
                    points = extract(flow)
                    assert len(points) == 1
                    with patch(
                        "pwnproxy.shared.scan.stages.xxe_stages.get_server",
                        return_value=callback_server,
                    ), patch("asyncio.sleep", _fast_sleep):
                        result = await stage.execute(flow, points)
                    return result, list(target.requests)
            finally:
                await replayer.close()
                await callback_server.stop()

        result, requests = asyncio.run(_scenario())
        assert len(result.findings) == 1
        assert result.findings[0].param_location == "query"
        query = parse_qs(urlparse(requests[0].target).query)
        sent_doc = query["doc"][0]
        assert well_formed(sent_doc)
        assert "%xxe;" in sent_doc
        assert "<!ENTITY % xxe SYSTEM" in sent_doc


_REAL_SLEEP = asyncio.sleep


async def _fast_sleep(_seconds):
    await _REAL_SLEEP(0.05)


async def _slow_fast_sleep(_seconds):
    await _REAL_SLEEP(0.3)
