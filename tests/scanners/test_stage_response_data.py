"""Every stage family stores the bounded HTTP response that evidenced the finding.

One test per scanner family: the finding's ``response_data`` is the exact
serialization of the injected response (status, headers, body, truncation flag,
real byte length), not the probe/baseline response.
"""

import asyncio
import uuid
from unittest.mock import patch

import httpx

from pwnproxy.plugins.scanners.command_injection.payloads import Payload
from pwnproxy.plugins.scanners.command_injection.signatures import (
    get_evidence,
    has_command_output,
)
from pwnproxy.plugins.scanners.lfi.payloads import UNIX_PAYLOADS
from pwnproxy.plugins.scanners.lfi.signatures import OsSignatureMatcher
from pwnproxy.plugins.scanners.sqli.payloads import get_control_payloads, get_error_payloads
from pwnproxy.plugins.scanners.sqli.signatures import ERROR_SIGNATURES
from pwnproxy.plugins.scanners.xss.context import ContextAnalyzer, ReflectionContext
from pwnproxy.plugins.scanners.xss.payloads import get_payloads_for_context
from pwnproxy.shared.models import Flow
from pwnproxy.shared.scan.params import InjectionPoint
from pwnproxy.shared.scan.stages.command_injection_stages import CommandInjectionStage
from pwnproxy.shared.scan.stages.lfi_stages import SimpleStage
from pwnproxy.shared.scan.stages.sqli_stages import ErrorBasedStage
from pwnproxy.shared.scan.stages.ssrf_stages import SsrfSimpleStage
from pwnproxy.shared.scan.stages.xss_stages import ReflectedStage
from pwnproxy.shared.scan.stages.xxe_stages import XxeErrorBasedStage


def _point(name="q", value="x") -> InjectionPoint:
    return InjectionPoint(
        name=name,
        value=value,
        location="query",
        flow_id=str(uuid.uuid4()),
        method="GET",
        url="http://example.com/page?q=x",
        host="example.com",
        path="/page",
        original_headers={"host": "example.com"},
        original_body=None,
    )


def _flow(request_url="http://example.com/page?q=x", response_body=None, response_headers=None) -> Flow:
    return Flow(
        id=str(uuid.uuid4()),
        method="GET",
        url=request_url,
        request_headers={"host": "example.com"},
        request_body=None,
        status_code=200,
        response_headers=response_headers,
        response_body=response_body,
        duration_ms=1,
        tls=False,
    )


def _expected(resp: httpx.Response) -> dict:
    """Expected response_data for a constructed httpx.Response."""
    body = resp.text
    return {
        "status": resp.status_code,
        "headers": dict(resp.headers),
        "body": body,
        "body_truncated": False,
        "length": len(resp.content),
    }


class _Replayer:
    """Scripted replayer returning fixed responses and building real requests."""

    def __init__(self, probe=None, injected=None, clean=None):
        self._probe = probe
        self._injected = injected
        self._clean = clean
        self.injected_responses = []

    async def replay(self, point, payload, timeout=5.0, evasion_level="none"):
        if self._probe is not None and payload == "pwnxss-testcanary123":
            return self._probe
        if self._injected is not None:
            self.injected_responses.append(self._injected)
        return self._injected

    async def send_clean(self, point, timeout=10.0):
        return self._clean

    def build_payload_request(self, point, payload, evasion_level="none"):
        return httpx.Request("GET", point.url, headers={"host": "example.com"})


class TestXssReflectedStageResponseData:
    def test_confirmed_reflected_xss_carries_the_injected_response(self):
        canary = "pwnxss-testcanary123"
        probe = httpx.Response(
            200,
            text=f"<html><body><p>{canary}</p></body></html>",
            headers={"content-type": "text/html; charset=utf-8"},
        )
        payload = "<script>alert(1)</script>"
        injected_body = f"<html><body><p>{payload}</p></body></html>"
        injected = httpx.Response(
            200,
            text=injected_body,
            headers={"content-type": "text/html; charset=utf-8"},
        )
        replayer = _Replayer(probe=probe, injected=injected)
        stage = ReflectedStage(
            replayer,
            ContextAnalyzer,
            ReflectionContext,
            get_payloads_for_context,
            canary_provider=lambda: canary,
        )

        result = asyncio.run(stage.execute(_flow(), [_point()]))

        assert len(result.findings) == 1
        finding = result.findings[0]
        assert (finding.technique, finding.payload, finding.response_data) == (
            "reflected-xss",
            payload,
            _expected(injected),
        )


class TestLfiSimpleStageResponseData:
    def test_confirmed_lfi_carries_the_matching_response(self):
        body = (
            "root:x:0:0:root:/root:/bin/bash\n"
            "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin"
        )
        injected = httpx.Response(200, text=body, headers={"content-type": "text/plain"})
        replayer = _Replayer(injected=injected)
        stage = SimpleStage(replayer, UNIX_PAYLOADS, OsSignatureMatcher(), evasion_level="none")
        flow = _flow(response_body=b"root:x:0:0:", response_headers={"content-type": "text/plain"})

        result = asyncio.run(stage.execute(flow, [_point("page", "x")]))

        assert len(result.findings) == 1
        finding = result.findings[0]
        assert (finding.technique, finding.response_data) == (
            "path-traversal",
            _expected(injected),
        )


class TestSqliErrorBasedStageResponseData:
    def test_confirmed_error_based_sqli_carries_the_error_response(self):
        clean = httpx.Response(
            200,
            text="<html><body><h1>Results</h1></body></html>",
            headers={"content-type": "text/html; charset=utf-8"},
        )
        error_body = (
            "<html><body>You have an error in your SQL syntax; "
            "check the manual near '1'' at line 1</body></html>"
        )
        injected = httpx.Response(
            200, text=error_body, headers={"content-type": "text/html; charset=utf-8"}
        )
        replayer = _Replayer(clean=clean, injected=injected)
        stage = ErrorBasedStage(
            replayer, ERROR_SIGNATURES, get_error_payloads(), get_control_payloads
        )

        result = asyncio.run(stage.execute(_flow(), [_point("id", "1")]))

        assert len(result.findings) == 1
        finding = result.findings[0]
        assert (finding.technique, finding.confidence, finding.response_data) == (
            "error-based",
            "confirmed",
            _expected(injected),
        )


class _FakeServer:
    is_running = True
    host = "127.0.0.1"
    port = 18081

    def get_callback_url(self, token):
        return f"http://127.0.0.1:18081/{token}"


class _FakeRegistry:
    def __init__(self):
        from pwnproxy.shared.canary import CanaryToken

        self._token = CanaryToken(token="deadbeefcafe1234", scan_id="ssrf")
        self._token.callback_received = True
        self._token.callback_ip = "10.0.0.1"

    def create(self, scan_id):
        return self._token

    def get(self, token):
        return self._token

    def cleanup_expired(self):
        return 0


class TestSsrfSimpleStageResponseData:
    def test_confirmed_ssrf_by_callback_leaves_response_data_null(self):
        injected = httpx.Response(
            200, text="<html>ok</html>", headers={"content-type": "text/html; charset=utf-8"}
        )
        replayer = _Replayer(injected=injected)
        stage = SsrfSimpleStage(replayer)

        async def _no_sleep(_seconds):
            return None

        async def _execute():
            with patch(
                "pwnproxy.shared.scan.stages.ssrf_stages.get_server",
                return_value=_FakeServer(),
            ), patch(
                "pwnproxy.shared.scan.stages.ssrf_stages.get_registry",
                return_value=_FakeRegistry(),
            ), patch("asyncio.sleep", _no_sleep):
                return await stage.execute(_flow(), [_point("url", "http://example.com")])

        result = asyncio.run(_execute())

        assert len(result.findings) == 1
        finding = result.findings[0]
        # Confirmation came from the OOB callback, not from the HTTP response:
        # the stage must not attach response_data.
        assert (finding.technique, finding.response_data) == (
            "ssrf-oob",
            None,
        )


class _XxeReplayerStub:
    """Scripted XML replayer for the differential XXE stage.

    The payload replay (referenced external entity) answers with the injected
    response and the control replay (same declaration, not referenced) answers
    benignly, so the injected response is proven absent from the control.
    """

    def __init__(self, injected: httpx.Response):
        self._injected = injected
        self.entities = []

    async def replay_entity(self, point, entity, timeout=5.0, evasion_level="none"):
        self.entities.append(entity)
        if not entity.referenced:
            return httpx.Response(200, text="<ok/>")
        return self._injected

    async def send_clean(self, point, timeout=10.0):
        return httpx.Response(200, text="ok")

    def build_document(self, point, entity):
        return (
            '<!DOCTYPE r [<!ENTITY xxe SYSTEM "file:///nonexistent/xxe-token">]>'
            "<r>&xxe;</r>"
        )

    def build_entity_request(self, point, entity, evasion_level="none"):
        return httpx.Request("GET", point.url, headers={"host": "example.com"})


class TestXxeErrorBasedStageResponseData:
    def test_xxe_error_based_carries_the_xml_error_response(self):
        injected = httpx.Response(
            400,
            text='parser error: failed to load external entity "file:///nonexistent/xxe-token"',
            headers={"content-type": "text/html; charset=utf-8"},
        )
        replayer = _XxeReplayerStub(injected)
        stage = XxeErrorBasedStage(replayer)

        result = asyncio.run(stage.execute(_flow(), [_point("xml", "x")]))

        assert len(result.findings) == 1
        finding = result.findings[0]
        assert (finding.technique, finding.response_data) == (
            "xxe-error-based",
            _expected(injected),
        )


class TestCommandInjectionStageResponseData:
    def test_confirmed_command_injection_carries_the_output_response(self):
        safe_text = "<html><body><h1>Static page</h1></body></html>"
        injected = httpx.Response(
            200,
            text="uid=33(www-data) gid=33(www-data) groups=33(www-data)\n",
            headers={"content-type": "text/plain"},
        )
        replayer = _Replayer(injected=injected)
        stage = CommandInjectionStage(
            replayer,
            [Payload("; id", "command-injection")],
            has_command_output,
            get_evidence,
        )
        flow = _flow(response_body=safe_text.encode(), response_headers={"content-type": "text/plain"})

        result = asyncio.run(stage.execute(flow, [_point("cmd", "1")]))

        assert len(result.findings) == 1
        finding = result.findings[0]
        assert (finding.confidence, finding.response_data) == (
            "confirmed",
            _expected(injected),
        )
