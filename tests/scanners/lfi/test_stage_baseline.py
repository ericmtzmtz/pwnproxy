"""LFI stage tests for the §7 text-evidence/baseline rule.

Drives ``SimpleStage`` / ``PHPWrapperStage`` directly with a scripted replayer
so request counts and baselines are asserted exactly. The rule under test:
a ``confirmed`` LFI finding needs a *text* response, signature groups whose
lines are **not** already in the baseline response, and specific signatures.

The false positives under regression: a documentation page mentioning
``/bin/bash`` + ``/bin/sh`` (or printing a passwd example) was reported
high/confirmed; a PDF/image decoded as text could match too.
"""

import base64

import pytest

from pwnproxy.plugins.scanners.lfi.payloads import (
    PHP_WRAPPER_PAYLOADS,
    UNIX_PAYLOADS,
)
from pwnproxy.plugins.scanners.lfi.signatures import OsSignatureMatcher
from pwnproxy.shared.models import Flow
from pwnproxy.shared.scan.params import InjectionPoint
from pwnproxy.shared.scan.stages.lfi_stages import PHPWrapperStage, SimpleStage

# Documentation page: shell prose only (the live FP shape).
DOC_PAGE_SHELLS = (
    "<html><body><h1>Shell scripting guide</h1>"
    "<p>Always prefer /bin/bash over /bin/sh for portable scripts.</p>"
    "</body></html>"
)
# Documentation page: a full passwd-format example + shell prose. Under the
# OLD signatures this counted >=2 unix matches and confirmed.
DOC_PAGE_PASSWD_EXAMPLE = (
    "<html><body><h1>/etc/passwd explained</h1><pre>\n"
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "</pre><p>Use /bin/bash, never bare /bin/sh.</p></body></html>"
)
SAFE_PAGE = "<html><body><h1>Welcome</h1><p>Nothing to see here.</p></body></html>"
PASSWD_BODY = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "bin:x:1:1:bin:/bin:/sbin/nologin\n"
)
PHP_SOURCE = '<?php\n$config = ["db" => "localhost"];\necho "ok";\n?>'
PHP_B64 = base64.b64encode(PHP_SOURCE.encode()).decode()

# Minimal PDF (ASCII), same idea as the command-injection fixture.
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

    async def replay(self, point, payload, timeout=5.0, evasion_level="none"):
        self.payload_calls += 1
        return self._payload

    def build_payload_request(self, point, payload, evasion_level="none"):
        import httpx

        return httpx.Request("GET", point.url)


def _point() -> InjectionPoint:
    return InjectionPoint(
        name="page", value="x", location="query",
        flow_id="f1", method="GET", url="http://target.test/page.php?page=x",
        host="target.test", path="/page.php",
        original_headers={"Host": "target.test"}, original_body=None,
    )


def _flow(response_headers=None, response_body=None) -> Flow:
    return Flow(
        id="f1", method="GET", url="http://target.test/page.php?page=x",
        request_headers={"Host": "target.test"}, request_body=None,
        response_headers=response_headers, response_body=response_body,
    )


def _simple(replayer) -> SimpleStage:
    return SimpleStage(replayer, UNIX_PAYLOADS, OsSignatureMatcher())


def _php(replayer) -> PHPWrapperStage:
    return PHPWrapperStage(replayer, PHP_WRAPPER_PAYLOADS, OsSignatureMatcher())


class TestStageBaseline:
    """Signature lines already served without a payload are page text."""

    @pytest.mark.asyncio
    async def test_doc_page_with_shell_tokens_is_zero_findings(self):
        docs = _Resp(DOC_PAGE_SHELLS.encode(), "text/html")
        replayer = _ScriptedReplayer(clean=docs, payload=docs)
        result = await _simple(replayer).execute(_flow(), [_point()])
        assert result.findings == []
        assert result.confirmed_points == set()
        assert replayer.clean_calls == 1
        assert replayer.payload_calls == len(UNIX_PAYLOADS)

    @pytest.mark.asyncio
    async def test_passwd_example_in_docs_page_is_zero_findings(self):
        docs = _Resp(DOC_PAGE_PASSWD_EXAMPLE.encode(), "text/html")
        replayer = _ScriptedReplayer(clean=docs, payload=docs)
        result = await _simple(replayer).execute(_flow(), [_point()])
        assert result.findings == []
        assert replayer.clean_calls == 1
        assert replayer.payload_calls == len(UNIX_PAYLOADS)

    @pytest.mark.asyncio
    async def test_passwd_only_after_payload_confirms(self):
        replayer = _ScriptedReplayer(
            clean=_Resp(SAFE_PAGE.encode(), "text/html"),
            payload=_Resp(PASSWD_BODY.encode(), "text/plain"),
        )
        result = await _simple(replayer).execute(_flow(), [_point()])
        assert len(result.findings) == 1
        finding = result.findings[0]
        assert (finding.scanner, finding.confidence, finding.severity) == (
            "lfi", "confirmed", "high",
        )
        assert finding.technique == "path-traversal"
        assert finding.payload == UNIX_PAYLOADS[0].value
        assert finding.evidence == "root:x:0:0:"
        assert finding.extra == {"os": "unix"}
        # One clean baseline for the point, then the confirming payload.
        assert replayer.clean_calls == 1
        assert replayer.payload_calls == 1

    @pytest.mark.asyncio
    async def test_captured_body_is_the_baseline_without_a_clean_request(self):
        safe = SAFE_PAGE.encode()
        replayer = _ScriptedReplayer(
            clean=_Resp(b"NEVER SERVED", "text/plain"),
            payload=_Resp(safe, "text/html"),
        )
        flow = _flow(response_headers={"content-type": "text/html"}, response_body=safe)
        result = await _simple(replayer).execute(flow, [_point()])
        assert result.findings == []
        assert replayer.clean_calls == 0
        assert replayer.payload_calls == len(UNIX_PAYLOADS)

    @pytest.mark.asyncio
    async def test_signature_already_in_baseline_is_not_a_finding(self):
        passwd = _Resp(PASSWD_BODY.encode(), "text/plain")
        replayer = _ScriptedReplayer(clean=passwd, payload=passwd)
        result = await _simple(replayer).execute(_flow(), [_point()])
        assert result.findings == []
        # One baseline for the point, reused for every payload.
        assert replayer.clean_calls == 1
        assert replayer.payload_calls == len(UNIX_PAYLOADS)

    @pytest.mark.asyncio
    async def test_failed_baseline_skips_point_fail_closed(self):
        replayer = _ScriptedReplayer(
            clean=None,
            payload=_Resp(PASSWD_BODY.encode(), "text/plain"),
        )
        result = await _simple(replayer).execute(_flow(), [_point()])
        assert result.findings == []
        assert replayer.clean_calls == 1
        assert replayer.payload_calls == 0

    @pytest.mark.asyncio
    async def test_sloppy_matcher_evidence_in_baseline_is_dropped(self):
        """The stage enforces the baseline even if the detector ignores it."""

        class SloppyMatcher:
            def match(self, body: str, baseline: str = ""):
                if "root:x:0:0:" in body:
                    return "unix", "root:x:0:0:"
                return None, None

        passwd = _Resp(PASSWD_BODY.encode(), "text/plain")
        replayer = _ScriptedReplayer(clean=passwd, payload=passwd)
        stage = SimpleStage(replayer, UNIX_PAYLOADS, SloppyMatcher())
        result = await stage.execute(_flow(), [_point()])
        assert result.findings == []
        assert replayer.payload_calls == len(UNIX_PAYLOADS)


class TestStageContentType:
    """Binary responses are skipped before any payload is sent."""

    @pytest.mark.asyncio
    async def test_captured_pdf_skips_without_any_request(self):
        replayer = _ScriptedReplayer(
            clean=_Resp(PDF_BODY, "application/pdf"),
            payload=_Resp(PDF_BODY, "application/pdf"),
        )
        flow = _flow(
            response_headers={"content-type": "application/pdf"},
            response_body=PDF_BODY,
        )
        result = await _simple(replayer).execute(flow, [_point()])
        assert result.findings == []
        assert replayer.clean_calls == 0
        assert replayer.payload_calls == 0

    @pytest.mark.asyncio
    async def test_captured_image_skips_without_any_request(self):
        png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" + b"\x00" * 32
        replayer = _ScriptedReplayer(clean=_Resp(png, "image/png"), payload=_Resp(png, "image/png"))
        flow = _flow(response_headers={"content-type": "image/png"}, response_body=png)
        result = await _simple(replayer).execute(flow, [_point()])
        assert result.findings == []
        assert replayer.clean_calls == 0
        assert replayer.payload_calls == 0

    @pytest.mark.asyncio
    async def test_binary_clean_baseline_skips_payloads(self):
        replayer = _ScriptedReplayer(
            clean=_Resp(PDF_BODY, "application/pdf"),
            payload=_Resp(PDF_BODY, "application/pdf"),
        )
        result = await _simple(replayer).execute(_flow(), [_point()])
        assert result.findings == []
        assert replayer.clean_calls == 1
        assert replayer.payload_calls == 0

    @pytest.mark.asyncio
    async def test_binary_payload_response_is_not_a_finding(self):
        replayer = _ScriptedReplayer(
            clean=_Resp(SAFE_PAGE.encode(), "text/html"),
            payload=_Resp(PASSWD_BODY.encode(), "image/png"),
        )
        result = await _simple(replayer).execute(_flow(), [_point()])
        assert result.findings == []
        assert replayer.payload_calls == len(UNIX_PAYLOADS)


class TestStagePhpWrapper:
    """php://filter leaks: decoded content must be PHP code, and new."""

    @pytest.mark.asyncio
    async def test_php_wrapper_base64_source_confirms(self):
        replayer = _ScriptedReplayer(
            clean=_Resp(SAFE_PAGE.encode(), "text/html"),
            payload=_Resp(PHP_B64.encode(), "text/html"),
        )
        result = await _php(replayer).execute(_flow(), [_point()])
        assert len(result.findings) == 1
        finding = result.findings[0]
        assert (finding.scanner, finding.confidence, finding.technique) == (
            "lfi", "confirmed", "php-wrapper",
        )
        assert finding.extra == {"os": "php"}
        assert finding.evidence.startswith("<?php")
        assert replayer.clean_calls == 1
        assert replayer.payload_calls == 1

    @pytest.mark.asyncio
    async def test_php_blob_already_in_baseline_is_zero_findings(self):
        blob_page = _Resp(f"<pre>{PHP_B64}</pre>".encode(), "text/html")
        replayer = _ScriptedReplayer(clean=blob_page, payload=blob_page)
        result = await _php(replayer).execute(_flow(), [_point()])
        assert result.findings == []
        assert replayer.clean_calls == 1
        assert replayer.payload_calls == len(PHP_WRAPPER_PAYLOADS)

    @pytest.mark.asyncio
    async def test_php_source_already_rendered_in_baseline_is_zero_findings(self):
        rendered = _Resp(PHP_SOURCE.encode(), "text/html")
        blob = _Resp(PHP_B64.encode(), "text/html")
        replayer = _ScriptedReplayer(clean=rendered, payload=blob)
        result = await _php(replayer).execute(_flow(), [_point()])
        assert result.findings == []
