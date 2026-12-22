"""Coverage model unit tests (openspec/changes/scan-coverage-channel, unit 2).

Contract under test: ``PointCoverage`` speaks words (name + location, never
internal keys), ``ScanCoverage.to_dict()`` is JSON-safe with the exact agreed
shape, and ``CoverageAccumulator.take()`` is read + reset (a second take with
no new flow reports nothing).
"""

import json

from pwnproxy.shared.scan.coverage import (
    CoverageAccumulator,
    PointCoverage,
    ScanCoverage,
    summarize,
)


def _key(method="GET", target="http://h/a", name="id", location="query"):
    """An ``InjectionPoint.key`` tuple exactly as ``params.InjectionPoint`` builds it."""
    return (method, "h/a", name, location)


class TestPointCoverage:
    def test_to_dict_is_words_only(self):
        point = PointCoverage(name="id", location="query", truncated=True)
        assert point.to_dict() == {"name": "id", "location": "query", "truncated": True}

    def test_from_point_key_extracts_name_and_location(self):
        point = PointCoverage.from_point_key(_key(name="q", location="body"))
        assert point == PointCoverage(name="q", location="body", truncated=True)

    def test_from_point_key_rejects_malformed_keys(self):
        # Defensive: mocks, legacy shapes or non-key tuples must not crash a report.
        assert PointCoverage.from_point_key(("GET", "h/a")) is None
        assert PointCoverage.from_point_key("not-a-key") is None
        assert PointCoverage.from_point_key((1, 2, 3, 4)) is None
        assert PointCoverage.from_point_key(("GET", "h/a", None, "query")) is None


class TestScanCoverage:
    def test_to_dict_exact_shape_and_json_safe(self):
        coverage = ScanCoverage(
            scanner="xss",
            points_total=12,
            points_truncated=1,
            points=[PointCoverage(name="id", location="query", truncated=True)],
            capped=True,
        )
        payload = coverage.to_dict()
        assert payload == {
            "scanner": "xss",
            "points_total": 12,
            "points_truncated": 1,
            "points": [{"name": "id", "location": "query", "truncated": True}],
            "capped": True,
        }
        assert json.loads(json.dumps(payload)) == payload


class TestCoverageAccumulator:
    def test_add_flow_sums_points_and_records_truncated_in_words(self):
        acc = CoverageAccumulator("xss")
        acc.add_flow(5, [_key(name="id"), _key(name="tag", location="header")], capped=True)
        acc.add_flow(7, [])
        taken = acc.take()
        assert taken == {
            "scanner": "xss",
            "points_total": 12,
            "points_truncated": 2,
            "points": [
                {"name": "id", "location": "query", "truncated": True},
                {"name": "tag", "location": "header", "truncated": True},
            ],
            "capped": True,
        }

    def test_take_resets_so_second_call_reports_nothing(self):
        acc = CoverageAccumulator("sqli")
        acc.add_flow(3, [_key()])
        assert acc.take()["points_total"] == 3
        # No new flow between takes: nothing to report, and the accumulator stays empty.
        assert acc.take() is None

    def test_take_without_any_flow_returns_none(self):
        assert CoverageAccumulator("xxe").take() is None

    def test_duplicate_point_across_flows_counts_once(self):
        acc = CoverageAccumulator("lfi")
        acc.add_flow(2, [_key(name="file")])
        acc.add_flow(2, [_key(name="file")])  # same (name, location) in another flow
        taken = acc.take()
        assert (taken["points_total"], taken["points_truncated"], len(taken["points"])) == (4, 1, 1)

    def test_capped_is_sticky_across_flows(self):
        acc = CoverageAccumulator("ssrf")
        acc.add_flow(1, [], capped=False)
        acc.add_flow(1, [], capped=True)
        acc.add_flow(1, [], capped=False)
        assert acc.take()["capped"] is True

    def test_negative_and_zero_point_counts_are_ignored(self):
        acc = CoverageAccumulator("x")
        acc.add_flow(-5, [])
        assert acc.take() is None  # still nothing tested

    def test_malformed_keys_do_not_break_the_report(self):
        acc = CoverageAccumulator("x")
        acc.add_flow(2, ["junk", _key(name="ok")])
        taken = acc.take()
        assert taken["points"] == [{"name": "ok", "location": "query", "truncated": True}]
        assert taken["points_truncated"] == 1


class TestSummarize:
    def test_aggregates_totals_and_cap_flag(self):
        coverage = {
            "xss": {"points_total": 10, "points_truncated": 3, "points": [], "capped": True},
            "sqli": {"points_total": 2, "points_truncated": 0, "points": [], "capped": False},
        }
        assert summarize(coverage) == (12, 3, True)

    def test_empty_coverage_totals_zero(self):
        assert summarize({}) == (0, 0, False)