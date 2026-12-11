"""Content-type gate (§7 text evidence) for ``ErrorBasedStage`` + source wiring.

The error-based stage already compared against the clean baseline; what was
missing is the content-type rule shared with command injection:

- a captured flow whose response is binary (PDF/image/archive) skips the whole
  flow **without a single request**;
- a binary answer to a payload never produces a finding.

Plus the plugin wiring: ``SQLiScanner._scan_point`` receives the captured flow
so the stage can see the Content-Type the proxy recorded (same pattern as the
command-injection scanner).
"""

import pytest

from pwnproxy.plugins.scanners.sqli.payloads import (
    get_control_payloads,
    get_error_payloads,
)
from pwnproxy.plugins.scanners.sqli.scanner import SQLiScanner
from pwnproxy.plugins.scanners.sqli.signatures import ERROR_SIGNATURES
from pwnproxy.shared.models import Flow
from pwnproxy.shared.scan.params import InjectionPoint
from pwnproxy.shared.scan.stages.sqli_stages import ErrorBasedStage

NORMAL_PAGE = "<html><body><h1>Results</h1><p>1 row returned.</p></body></html>"
MYSQL_ERROR_PAGE = (
    "<html><body>You have an error in your SQL syntax; "
    "check the manual near '1'' at line 1</body></html>"
)
PDF_BODY = (
    b"%PDF-1.4\n"
    b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"
    b"stream\nendstream\ntrailer\n<< /Root 1 0 R >>\nstartxref\n0\n%%EOF\n"
)


class _Resp:
    """Minimal httpx.Response stand-in (headers/content/text)."""

    def __init__(self, body: bytes, content_type: str = "text/plain", status_code: int = 200):
        self._body = body
        self._content_type = content_type
        self.status_code = status_code

    @property
    def content(self) -> bytes:
        return self._body

    @property
    def text(self) -> str:
        return self._body.decode("utf-8", "replace")

    @property
    def headers(self) -> dict:
        if not self._content_type:
            return {}
        return {"content-type": self._content_type}


class _ScriptedReplayer:
    """Replayer with a fixed clean response and a fixed payload response."""

    def __init__(self, clean: _Resp | None, payload: _Resp | None):
        self._clean = clean
        self._payload = payload
        self.clean_calls = 0
        self.payload_calls = 0

    async def send_clean(self, point, timeout=10.0):
        self.clean_calls += 1
        return self._clean

    async def replay(self, point, payload, timeout=3.0, evasion_level="none"):
        self.payload_calls += 1
        return self._payload

    def build_payload_request(self, point, payload, evasion_level="none"):
        import httpx

        return httpx.Request("GET", point.url)


def _point() -> InjectionPoint:
    return InjectionPoint(
        name="id", value="1", location="query",
        flow_id="f1", method="GET", url="http://target.test/sqli/?id=1",
        host="target.test", path="/sqli/",
        original_headers={"Host": "target.test"}, original_body=None,
    )


def _flow(response_headers=None, response_body=None, status_code=200, truncated=False) -> Flow:
    return Flow(
        id="f1", method="GET", url="http://target.test/sqli/?id=1",
        request_headers={"Host": "target.test"}, request_body=None,
        status_code=status_code,
        response_headers=response_headers, response_body=response_body,
        response_body_truncated=truncated,
    )


def _stage(replayer) -> ErrorBasedStage:
    return ErrorBasedStage(
        replayer, ERROR_SIGNATURES, get_error_payloads(), get_control_payloads,
    )


class TestStageContentTypeGate:
    @pytest.mark.asyncio
    async def test_captured_pdf_flow_skips_without_any_request(self):
        replayer = _ScriptedReplayer(
            clean=_Resp(NORMAL_PAGE.encode(), "text/html"),
            payload=_Resp(MYSQL_ERROR_PAGE.encode(), "text/html"),
        )
        flow = _flow(
            response_headers={"content-type": "application/pdf"},
            response_body=PDF_BODY,
        )
        result = await _stage(replayer).execute(flow, [_point()])
        assert result.findings == []
        assert result.confirmed_points == set()
        assert replayer.clean_calls == 0
        assert replayer.payload_calls == 0

    @pytest.mark.asyncio
    async def test_captured_image_flow_skips_without_any_request(self):
        png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" + b"\x00" * 32
        replayer = _ScriptedReplayer(
            clean=_Resp(NORMAL_PAGE.encode(), "text/html"),
            payload=_Resp(MYSQL_ERROR_PAGE.encode(), "text/html"),
        )
        flow = _flow(response_headers={"content-type": "image/png"}, response_body=png)
        result = await _stage(replayer).execute(flow, [_point()])
        assert result.findings == []
        assert replayer.clean_calls == 0
        assert replayer.payload_calls == 0

    @pytest.mark.asyncio
    async def test_binary_payload_response_is_not_a_finding(self):
        replayer = _ScriptedReplayer(
            clean=_Resp(NORMAL_PAGE.encode(), "text/html"),
            payload=_Resp(PDF_BODY, "application/pdf"),
        )
        result = await _stage(replayer).execute(_flow(), [_point()])
        assert result.findings == []
        # The payloads were still sent (the type is only known per answer),
        # but a binary answer never becomes a finding.
        assert replayer.payload_calls == len(get_error_payloads())

    @pytest.mark.asyncio
    async def test_textual_sql_error_still_confirms(self):
        """Positive guard: the gate must not kill real error-based detection."""
        replayer = _ScriptedReplayer(
            clean=_Resp(NORMAL_PAGE.encode(), "text/html"),
            payload=_Resp(MYSQL_ERROR_PAGE.encode(), "text/html"),
        )
        result = await _stage(replayer).execute(_flow(), [_point()])
        assert len(result.findings) == 1
        finding = result.findings[0]
        assert (finding.technique, finding.confidence, finding.severity) == (
            "error-based", "confirmed", "high",
        )
        assert finding.extra["dbms"] == "mysql"


class _RecordingChain:
    """Chain stub that records the synthetic flow instead of running stages."""

    def __init__(self):
        self.flows: list[Flow] = []

    async def run(self, flow, points):
        self.flows.append(flow)
        if False:  # pragma: no cover — makes this an async generator
            yield None


class TestScanPointSourceWiring:
    @pytest.mark.asyncio
    async def test_source_response_travels_with_synthetic_flow(self):
        chain = _RecordingChain()
        scanner = SQLiScanner(chain)  # type: ignore[arg-type]
        source = _flow(
            response_headers={"content-type": "application/pdf"},
            response_body=PDF_BODY,
            status_code=200,
            truncated=True,
        )
        async for _ in scanner._scan_point(_point(), source):
            pass
        assert len(chain.flows) == 1
        flowed = chain.flows[0]
        assert flowed.response_headers == {"content-type": "application/pdf"}
        assert flowed.response_body == PDF_BODY
        assert flowed.status_code == 200
        assert flowed.response_body_truncated is True

    @pytest.mark.asyncio
    async def test_without_source_keeps_old_behaviour(self):
        chain = _RecordingChain()
        scanner = SQLiScanner(chain)  # type: ignore[arg-type]
        async for _ in scanner._scan_point(_point()):
            pass
        assert len(chain.flows) == 1
        flowed = chain.flows[0]
        assert flowed.response_headers is None
        assert flowed.response_body is None
        assert flowed.status_code is None
        assert flowed.response_body_truncated is False
