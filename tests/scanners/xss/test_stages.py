"""Regression tests for the XSS detection stages.

Covers the scanner-accuracy group 4 work:
- ReflectedStage uses the ContextAnalyzer + is_exploitable gate instead of the
  old ``_detect_context`` 50-char heuristic and ``point.original`` access.
- A reflected-but-not-exploitable canary yields ``unescaped-reflection``
  (low / tentative) and does NOT confirm the point.
- The old ``point.original`` bug is dead: the stage never reads an
  ``original`` attribute (InjectionPoint only has ``value``), so running it
  against a real InjectionPoint proves no regression.
"""

import asyncio

import httpx
import pytest

from pwnproxy.plugins.scanners.xss.context import ContextAnalyzer, ReflectionContext
from pwnproxy.plugins.scanners.xss.payloads import get_payloads_for_context
from pwnproxy.shared.models import Flow
from pwnproxy.shared.scan.params import InjectionPoint
from pwnproxy.shared.scan.stages.xss_stages import (
    ContextAwareStage,
    ReflectedStage,
    StoredStage,
    _default_canary,
)

CANARY = "pwnxss-testcanary123"
PROBE_HTML_BODY = f"<html><body><p>{CANARY}</p></body></html>"
PROBE_HTML_ATTR = f'<html><body><input value="{CANARY}"></body></html>'


def _ctx_aware(replayer):
    """ContextAwareStage with the plugin-owned context data injected."""
    return ContextAwareStage(
        replayer, ContextAnalyzer, ReflectionContext, get_payloads_for_context,
    )


class FakeXssReplayer:
    def __init__(self, probe_body=PROBE_HTML_BODY, exploitable=True):
        self.probe_body = probe_body
        self.exploitable = exploitable
        self.calls = []
        self.build_calls = []
        self.sent = None

    async def replay(self, point, payload, timeout=5.0, evasion_level="none"):
        self.calls.append(payload)
        self.sent = payload
        if payload == CANARY:
            return httpx.Response(
                200, text=self.probe_body, headers={"content-type": "text/html; charset=utf-8"}
            )
        if self.exploitable:
            body = f"<html><body><p>{payload}</p></body></html>"
        else:
            escaped = payload.replace("<", "&lt;").replace(">", "&gt;")
            body = f"<html><body><p>{escaped}</p></body></html>"
        return httpx.Response(
            200, text=body, headers={"content-type": "text/html; charset=utf-8"}
        )

    def build_payload_request(self, point, payload, evasion_level="none"):
        self.build_calls.append(payload)
        return httpx.Request("GET", point.url)


class ScriptedXssReplayer:
    """Replayer returning prebuilt probe/payload responses for gate tests."""

    def __init__(self, probe_response, payload_response):
        self.probe_response = probe_response
        self.payload_response = payload_response
        self.clean_response = None
        self.calls = []

    async def replay(self, point, payload, timeout=5.0, evasion_level="none"):
        self.calls.append(payload)
        if payload == CANARY:
            return self.probe_response
        return self.payload_response

    async def send_clean(self, point, timeout=5.0):
        self.calls.append("<clean>")
        return self.clean_response

    def build_payload_request(self, point, payload, evasion_level="none"):
        return httpx.Request("GET", point.url)


def _point(value="1"):
    return InjectionPoint(
        name="q",
        value=value,
        location="query",
        flow_id="f1",
        method="GET",
        url="http://t.com/page?q=1",
        host="t.com",
        path="/page",
        original_headers={},
        original_body=None,
    )


def _flow():
    return Flow(id="f1", method="GET", url="http://t.com/page?q=1", request_headers={})


def _run(stage, points):
    return asyncio.run(stage.execute(_flow(), points))


class TestReflectedStagePointValueRegression:
    def test_point_value_used_not_original(self):
        """The stage must not access ``point.original`` (which does not exist).
        A real InjectionPoint has only ``value``; if the old bug returned the
        stage would raise AttributeError."""
        replayer = FakeXssReplayer(exploitable=True)
        stage = ReflectedStage(
            replayer, ContextAnalyzer, ReflectionContext, get_payloads_for_context,
            canary_provider=lambda: CANARY,
        )
        result = _run(stage, [_point()])
        assert len(result.findings) >= 1
        xss = [f for f in result.findings if f.technique == "reflected-xss"]
        assert xss, result.findings
        assert replayer.sent is not None


class TestReflectedStageExploitabilityGate:
    def test_exploitable_confirms_reflected_xss(self):
        replayer = FakeXssReplayer(probe_body=PROBE_HTML_BODY, exploitable=True)
        stage = ReflectedStage(
            replayer, ContextAnalyzer, ReflectionContext, get_payloads_for_context,
            canary_provider=lambda: CANARY,
        )
        result = _run(stage, [_point()])

        xss = [f for f in result.findings if f.technique == "reflected-xss"]
        assert len(xss) == 1
        f = xss[0]
        assert f.severity == "high"
        assert f.confidence == "confirmed"
        assert f.payload != CANARY
        html_body_payloads = get_payloads_for_context("html_body")
        assert f.payload in [p.value for p in html_body_payloads]
        assert f.extra and f.extra.get("context") == "html_body"
        assert len(result.confirmed_points) == 1

    def test_reflected_but_not_exploitable_is_unescaped_reflection(self):
        replayer = FakeXssReplayer(probe_body=PROBE_HTML_BODY, exploitable=False)
        stage = ReflectedStage(
            replayer, ContextAnalyzer, ReflectionContext, get_payloads_for_context,
            canary_provider=lambda: CANARY,
        )
        result = _run(stage, [_point()])

        low = [f for f in result.findings if f.technique == "unescaped-reflection"]
        assert len(low) == 1
        f = low[0]
        assert f.severity == "low"
        assert f.confidence == "tentative"
        assert "reflected-xss" not in [x.technique for x in result.findings]
        assert result.confirmed_points == set()  # not exploitable → do not confirm

    def test_not_reflected_skips_point(self):
        replayer = FakeXssReplayer(probe_body="<html><body>nothing here</body></html>")
        stage = ReflectedStage(
            replayer, ContextAnalyzer, ReflectionContext, get_payloads_for_context,
            canary_provider=lambda: CANARY,
        )
        result = _run(stage, [_point()])
        assert result.findings == []
        assert result.confirmed_points == set()

    def test_multiple_contexts_uses_first_exploitable(self):
        # Canary reflected in both html_body and html_attr; exploitable path taken.
        probe_body = f'<html><body><p>{CANARY}</p><input value="{CANARY}"></body></html>'
        replayer = FakeXssReplayer(probe_body=probe_body, exploitable=True)
        stage = ReflectedStage(
            replayer, ContextAnalyzer, ReflectionContext, get_payloads_for_context,
            canary_provider=lambda: CANARY,
        )
        result = _run(stage, [_point()])
        xss = [f for f in result.findings if f.technique == "reflected-xss"]
        assert len(xss) == 1


class TestContextAwareStage:
    def test_deep_uses_exploitable_gate(self):
        replayer = FakeXssReplayer(probe_body=PROBE_HTML_BODY, exploitable=True)
        stage = ContextAwareStage(
            replayer, ContextAnalyzer, ReflectionContext, get_payloads_for_context,
            canary_provider=lambda: CANARY,
        )
        result = _run(stage, [_point()])
        xss = [f for f in result.findings if f.technique == "reflected-xss"]
        assert xss
        assert xss[0].confidence == "confirmed"

    def test_deep_not_reflected_yields_nothing(self):
        replayer = FakeXssReplayer(probe_body="<html><body>none</body></html>")
        stage = ContextAwareStage(
            replayer, ContextAnalyzer, ReflectionContext, get_payloads_for_context,
            canary_provider=lambda: CANARY,
        )
        result = _run(stage, [_point()])
        assert result.findings == []


@pytest.mark.asyncio
async def test_canary_is_unique_per_scan():
    """Per-scan unique canaries (no fixed constant)."""
    assert _default_canary() != _default_canary()
    assert _default_canary().startswith("pwnxss-")


class TestContextAwareStageDepthGating:
    """Task 4.7: depth=deep is what activates ContextAwareStage."""

    def test_context_aware_stage_only_runs_at_deep(self):
        from pwnproxy.plugins.core.chain import (
            DetectionChain,
            DetectionDepth,
            DetectionStage,
        )

        class DummyStage(DetectionStage):
            order = 99
            min_depth = DetectionDepth.FAST

            async def execute(self, flow, injection_points):
                from pwnproxy.plugins.core.chain import StageResult
                return StageResult(findings=[], confirmed_points=set())

        stages = [_ctx_aware(FakeXssReplayer()), DummyStage()]
        DetectionChain(stages, DetectionDepth.FAST)
        DetectionChain(stages, DetectionDepth.STANDARD)
        DetectionChain(stages, DetectionDepth.DEEP)

        # should_run must be False below DEEP for ContextAwareStage
        assert not _ctx_aware(FakeXssReplayer()).should_run(DetectionDepth.FAST)
        assert not _ctx_aware(FakeXssReplayer()).should_run(DetectionDepth.STANDARD)
        assert _ctx_aware(FakeXssReplayer()).should_run(DetectionDepth.DEEP)


# --- Markup gate: responses that cannot render markup never confirm XSS ---

SCHEMA_ERROR_HEADERS = {
    "content-type": "text/plain; charset=UTF-8",
    "x-content-type-options": "nosniff",
}
HTML_HEADERS = {"content-type": "text/html; charset=utf-8"}
SCHEMA_ERROR_PROBE = (
    "Schema validation error: Field 'client/category' validation failed: "
    f"error.enum.invalid ('{CANARY}, app, backend_service, integration)"
)
SCHEMA_ERROR_PAYLOAD = (
    "Schema validation error: Field 'client/category' validation failed: "
    "error.enum.invalid (';alert(1)//, app, backend_service, integration)"
)


class TestReflectedStageMarkupGate:
    def test_text_plain_schema_error_yields_no_findings(self):
        replayer = ScriptedXssReplayer(
            httpx.Response(400, text=SCHEMA_ERROR_PROBE, headers=SCHEMA_ERROR_HEADERS),
            httpx.Response(400, text=SCHEMA_ERROR_PAYLOAD, headers=SCHEMA_ERROR_HEADERS),
        )
        stage = ReflectedStage(
            replayer, ContextAnalyzer, ReflectionContext, get_payloads_for_context,
            canary_provider=lambda: CANARY,
        )
        result = _run(stage, [_point()])

        assert result.findings == []
        assert result.confirmed_points == set()
        assert replayer.calls == [CANARY]

    def test_text_plain_payload_response_is_not_exploitable(self):
        # Probe is HTML so the canary context is resolved, but the payload
        # response comes back text/plain → no XSS confirmation.
        payload = "';alert(1)//"
        replayer = ScriptedXssReplayer(
            httpx.Response(
                200, text=f'<script>var x = "{CANARY}";</script>', headers=HTML_HEADERS
            ),
            httpx.Response(400, text=SCHEMA_ERROR_PAYLOAD, headers=SCHEMA_ERROR_HEADERS),
        )
        stage = ReflectedStage(
            replayer, ContextAnalyzer, ReflectionContext, get_payloads_for_context,
            canary_provider=lambda: CANARY,
        )
        result = _run(stage, [_point()])

        assert [f.technique for f in result.findings] == ["unescaped-reflection"]
        assert result.confirmed_points == set()
        assert replayer.calls[0] == CANARY
        assert payload in replayer.calls

    def test_text_html_schema_error_not_confirmed_without_script(self):
        replayer = ScriptedXssReplayer(
            httpx.Response(400, text=SCHEMA_ERROR_PROBE, headers=HTML_HEADERS),
            httpx.Response(400, text=SCHEMA_ERROR_PAYLOAD, headers=HTML_HEADERS),
        )
        stage = ReflectedStage(
            replayer, ContextAnalyzer, ReflectionContext, get_payloads_for_context,
            canary_provider=lambda: CANARY,
        )
        result = _run(stage, [_point()])

        assert result.confirmed_points == set()
        assert [f.technique for f in result.findings] == ["unescaped-reflection"]
        assert replayer.calls == [CANARY]

    def test_html_script_js_string_breakout_is_confirmed(self):
        payload = "';alert(1)//"
        replayer = ScriptedXssReplayer(
            httpx.Response(
                200, text=f'<script>var x = "{CANARY}";</script>', headers=HTML_HEADERS
            ),
            httpx.Response(
                200, text=f'<script>var x = "{payload}";</script>', headers=HTML_HEADERS
            ),
        )
        stage = ReflectedStage(
            replayer, ContextAnalyzer, ReflectionContext, get_payloads_for_context,
            canary_provider=lambda: CANARY,
        )
        result = _run(stage, [_point()])

        assert len(result.findings) == 1
        finding = result.findings[0]
        assert (
            finding.technique,
            finding.severity,
            finding.confidence,
            finding.payload,
            finding.extra.get("context"),
        ) == ("reflected-xss", "high", "confirmed", payload, "js_string")
        assert result.confirmed_points == {("GET", "t.com/page", "q", "query")}

    def test_html_body_script_payload_is_confirmed(self):
        payload = "<script>alert(1)</script>"
        replayer = ScriptedXssReplayer(
            httpx.Response(
                200,
                text=f"<html><body><p>{CANARY}</p></body></html>",
                headers=HTML_HEADERS,
            ),
            httpx.Response(
                200,
                text=f"<html><body><p>{payload}</p></body></html>",
                headers=HTML_HEADERS,
            ),
        )
        stage = ReflectedStage(
            replayer, ContextAnalyzer, ReflectionContext, get_payloads_for_context,
            canary_provider=lambda: CANARY,
        )
        result = _run(stage, [_point()])

        assert len(result.findings) == 1
        finding = result.findings[0]
        assert (
            finding.technique,
            finding.confidence,
            finding.payload,
            finding.extra.get("context"),
        ) == ("reflected-xss", "confirmed", payload, "html_body")
        assert result.confirmed_points == {("GET", "t.com/page", "q", "query")}

    def test_javascript_mime_document_confirms_js_string_breakout(self):
        payload = "';alert(1)//"
        js_headers = {"content-type": "application/javascript"}
        replayer = ScriptedXssReplayer(
            httpx.Response(200, text=f'var x = "{CANARY}";', headers=js_headers),
            httpx.Response(200, text=f'var x = "{payload}";', headers=js_headers),
        )
        stage = ReflectedStage(
            replayer, ContextAnalyzer, ReflectionContext, get_payloads_for_context,
            canary_provider=lambda: CANARY,
        )
        result = _run(stage, [_point()])

        assert len(result.findings) == 1
        finding = result.findings[0]
        assert (
            finding.technique,
            finding.confidence,
            finding.payload,
            finding.extra.get("context"),
        ) == ("reflected-xss", "confirmed", payload, "js_string")


class TestContextAwareStageMarkupGate:
    def test_text_plain_schema_error_yields_no_findings(self):
        replayer = ScriptedXssReplayer(
            httpx.Response(400, text=SCHEMA_ERROR_PROBE, headers=SCHEMA_ERROR_HEADERS),
            httpx.Response(400, text=SCHEMA_ERROR_PAYLOAD, headers=SCHEMA_ERROR_HEADERS),
        )
        stage = ContextAwareStage(
            replayer, ContextAnalyzer, ReflectionContext, get_payloads_for_context,
            canary_provider=lambda: CANARY,
        )
        result = _run(stage, [_point()])

        assert result.findings == []
        assert result.confirmed_points == set()
        assert replayer.calls == [CANARY]

    def test_text_html_schema_error_not_confirmed(self):
        replayer = ScriptedXssReplayer(
            httpx.Response(400, text=SCHEMA_ERROR_PROBE, headers=HTML_HEADERS),
            httpx.Response(400, text=SCHEMA_ERROR_PAYLOAD, headers=HTML_HEADERS),
        )
        stage = ContextAwareStage(
            replayer, ContextAnalyzer, ReflectionContext, get_payloads_for_context,
            canary_provider=lambda: CANARY,
        )
        result = _run(stage, [_point()])

        assert result.findings == []
        assert result.confirmed_points == set()
        assert replayer.calls == [CANARY]


class TestStoredStageMarkupGate:
    def test_text_plain_clean_response_is_ignored(self):
        payload = "<script>alert(1)</script>"
        replayer = ScriptedXssReplayer(
            httpx.Response(200, text="ok", headers=SCHEMA_ERROR_HEADERS),
            httpx.Response(200, text="still ok", headers=SCHEMA_ERROR_HEADERS),
        )
        replayer.clean_response = httpx.Response(
            200, text=f"echo {payload}", headers=SCHEMA_ERROR_HEADERS
        )
        stage = StoredStage(replayer, stored_payloads=[payload])
        result = _run(stage, [_point()])

        assert result.findings == []
        assert result.confirmed_points == set()

    def test_text_plain_payload_response_is_ignored(self):
        payload = "<script>alert(1)</script>"
        replayer = ScriptedXssReplayer(
            httpx.Response(200, text="ok", headers=HTML_HEADERS),
            httpx.Response(200, text=payload, headers=SCHEMA_ERROR_HEADERS),
        )
        replayer.clean_response = httpx.Response(
            200, text=f"<html><body>{payload}</body></html>", headers=HTML_HEADERS
        )
        stage = StoredStage(replayer, stored_payloads=[payload])
        result = _run(stage, [_point()])

        assert result.findings == []
        assert result.confirmed_points == set()

    def test_html_clean_response_still_confirms(self):
        payload = "<script>alert(1)</script>"
        replayer = ScriptedXssReplayer(
            httpx.Response(200, text="ok", headers=HTML_HEADERS),
            httpx.Response(200, text="still ok", headers=HTML_HEADERS),
        )
        replayer.clean_response = httpx.Response(
            200, text=f"<html><body>{payload}</body></html>", headers=HTML_HEADERS
        )
        stage = StoredStage(replayer, stored_payloads=[payload])
        result = _run(stage, [_point()])

        assert [f.technique for f in result.findings] == ["stored-xss"]
        assert result.confirmed_points == {("GET", "t.com/page", "q", "query")}

