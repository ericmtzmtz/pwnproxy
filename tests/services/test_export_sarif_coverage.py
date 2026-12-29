"""SARIF export embeds the scan coverage; every other format stays untouched.

Shape (contract F): ``runs[0].properties.coverage`` = the same
``{scanner: ScanCoverage.to_dict()}`` dict the task result and the WS event
carry. Without coverage the document keeps its exact pre-change shape (no
``properties`` key on the run).
"""

import json

from pwnproxy.services.findings.engine import ExportEngine
from pwnproxy.shared.scan.finding import Finding

COVERAGE = {
    "xss": {
        "scanner": "xss",
        "points_total": 12,
        "points_truncated": 3,
        "points": [{"name": "id", "location": "query", "truncated": True}],
        "capped": True,
    }
}


def _finding() -> Finding:
    return Finding(
        scanner="xss",
        url="http://target.local/a?id=1",
        method="GET",
        param_name="id",
        param_location="query",
        technique="reflected-xss",
        severity="high",
        confidence="confirmed",
        payload="<script>alert(1)</script>",
        evidence="unescaped breakout",
    )


def test_sarif_includes_coverage_property():
    doc = json.loads(ExportEngine([_finding()], coverage=COVERAGE).to_sarif())
    assert doc["runs"][0]["properties"] == {"coverage": COVERAGE}
    # Results keep their previous shape alongside the new property.
    result = doc["runs"][0]["results"][0]
    assert result["ruleId"] == "xss/reflected-xss"
    assert result["properties"] == {
        "payload": "<script>alert(1)</script>",
        "evidence": "unescaped breakout",
    }


def test_sarif_carries_requests_failed_verbatim():
    coverage = {
        "xss": {
            "scanner": "xss",
            "status": "ran",
            "points_total": 1,
            "points_truncated": 0,
            "requests_sent": 4,
            "requests_failed": 2,
            "points": [],
            "capped": False,
            "skip_reason": None,
            "error": "2 of 4 requests got no response (last error: ReadTimeout)",
        }
    }
    doc = json.loads(ExportEngine([_finding()], coverage=coverage).to_sarif())
    assert doc["runs"][0]["properties"] == {"coverage": coverage}
    entry = doc["runs"][0]["properties"]["coverage"]["xss"]
    assert (entry["requests_failed"], entry["error"]) == (
        2, "2 of 4 requests got no response (last error: ReadTimeout)"
    )


def test_sarif_without_coverage_is_unchanged():
    doc = json.loads(ExportEngine([_finding()]).to_sarif())
    assert "properties" not in doc["runs"][0]


def test_empty_coverage_dict_does_not_add_the_property():
    doc = json.loads(ExportEngine([_finding()], coverage={}).to_sarif())
    assert "properties" not in doc["runs"][0]


def test_json_output_never_carries_coverage():
    engine = ExportEngine([_finding()], coverage=COVERAGE)
    assert "coverage" not in engine.to_json()