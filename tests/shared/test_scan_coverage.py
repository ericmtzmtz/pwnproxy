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
            status="ran",
            requests_sent=40,
        )
        payload = coverage.to_dict()
        assert payload == {
            "scanner": "xss",
            "status": "ran",
            "points_total": 12,
            "points_truncated": 1,
            "requests_sent": 40,
            "requests_failed": 0,
            "points": [{"name": "id", "location": "query", "truncated": True}],
            "capped": True,
            "skip_reason": None,
            "error": None,
        }
        assert json.loads(json.dumps(payload)) == payload

    def test_default_status_is_ran_and_every_key_is_always_present(self):
        # The 9 reporting keys exist even for a bare instance: consumers never
        # have to guess whether a key is missing.
        payload = ScanCoverage(scanner="cors").to_dict()
        assert set(payload) == {
            "scanner", "status", "points_total", "points_truncated",
            "requests_sent", "requests_failed", "points", "capped",
            "skip_reason", "error",
        }
        assert payload["requests_failed"] == 0
        assert payload["status"] == "ran"


class TestCoverageAccumulator:
    def test_add_flow_sums_points_and_records_truncated_in_words(self):
        acc = CoverageAccumulator("xss")
        acc.add_flow(5, [_key(name="id"), _key(name="tag", location="header")], capped=True)
        acc.add_flow(7, [])
        taken = acc.take()
        assert taken == {
            "scanner": "xss",
            "status": "ran",
            "points_total": 12,
            "points_truncated": 2,
            "requests_sent": 0,
            "requests_failed": 0,
            "points": [
                {"name": "id", "location": "query", "truncated": True},
                {"name": "tag", "location": "header", "truncated": True},
            ],
            "capped": True,
            "skip_reason": None,
            "error": None,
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


class TestCoverageStatuses:
    """Glass-box statuses: ran / skipped / failed and their precedence."""

    def test_ran_status_with_zero_points_but_requests(self):
        # A scanner that sent requests but found nothing injectable still ran.
        acc = CoverageAccumulator("cors")
        acc.add_flow(0, [], requests_sent=3)
        taken = acc.take()
        assert taken == {
            "scanner": "cors",
            "status": "ran",
            "points_total": 0,
            "points_truncated": 0,
            "requests_sent": 3,
            "requests_failed": 0,
            "points": [],
            "capped": False,
            "skip_reason": None,
            "error": None,
        }

    def test_add_ran_marks_ran_with_everything_zero(self):
        # Flow-level scanners (no points, maybe no requests) must still report.
        acc = CoverageAccumulator("authorization-matrix")
        acc.add_ran()
        taken = acc.take()
        assert taken["status"] == "ran"
        assert taken["points_total"] == 0
        assert taken["requests_sent"] == 0

    def test_add_ran_accumulates_points_requests_and_capped(self):
        acc = CoverageAccumulator("matrix")
        acc.add_ran(points_total=4, requests_sent=2, capped=True)
        acc.add_ran(points_total=1, requests_sent=1)
        taken = acc.take()
        assert (taken["points_total"], taken["requests_sent"], taken["capped"]) == (5, 3, True)
        assert taken["status"] == "ran"

    def test_skipped_status_carries_the_first_reason_only(self):
        acc = CoverageAccumulator("sqli")
        acc.add_skip("No injectable parameters found in request")
        acc.add_skip("Second reason must not overwrite the first")
        taken = acc.take()
        assert taken == {
            "scanner": "sqli",
            "status": "skipped",
            "points_total": 0,
            "points_truncated": 0,
            "requests_sent": 0,
            "requests_failed": 0,
            "points": [],
            "capped": False,
            "skip_reason": "No injectable parameters found in request",
            "error": None,
        }

    def test_blank_skip_reason_is_ignored(self):
        acc = CoverageAccumulator("sqli")
        acc.add_skip("   ")
        acc.add_skip("")
        assert acc.take() is None  # nothing recorded -> nothing to report

    def test_failed_status_keeps_partial_data(self):
        acc = CoverageAccumulator("xss")
        acc.add_flow(3, [_key(name="id")], capped=True, requests_sent=7)
        acc.add_failure("boom while testing")
        taken = acc.take()
        assert taken["status"] == "failed"
        assert taken["error"] == "boom while testing"
        assert taken["skip_reason"] is None
        # Partial data accumulated before the failure survives the report.
        assert (taken["points_total"], taken["requests_sent"], taken["capped"]) == (3, 7, True)
        assert taken["points"] == [{"name": "id", "location": "query", "truncated": True}]

    def test_failed_beats_ran_and_skipped_multi_flow(self):
        # Precedence failed > ran > skipped: flow 1 ran, flow 2 skipped,
        # flow 3 failed -> the whole scan reports "failed".
        acc = CoverageAccumulator("ssrf")
        acc.add_flow(2, [], requests_sent=4)
        acc.add_skip("No URL-like query or body parameters found")
        acc.add_failure("callback listener died")
        taken = acc.take()
        assert taken["status"] == "failed"
        assert taken["error"] == "callback listener died"
        assert taken["points_total"] == 2
        assert taken["requests_sent"] == 4

    def test_ran_beats_skipped_multi_flow(self):
        # A scanner that ran on one flow and skipped another reports "ran".
        acc = CoverageAccumulator("ssrf")
        acc.add_skip("No URL-like query or body parameters found")
        acc.add_flow(1, [], requests_sent=2)
        taken = acc.take()
        assert taken["status"] == "ran"
        assert taken["skip_reason"] is None
        assert taken["points_total"] == 1

    def test_take_resets_status_flags_too(self):
        acc = CoverageAccumulator("x")
        acc.add_skip("nothing")
        acc.add_flow(1, [])
        assert acc.take()["status"] == "ran"
        # Both the skip and the run are gone: a fresh accumulator reports None.
        assert acc.take() is None
        acc.add_skip("nothing again")
        assert acc.take()["status"] == "skipped"

    def test_negative_points_with_requests_still_marks_ran(self):
        # add_flow(-5, ...) alone is ignored, but with requests it is real activity.
        acc = CoverageAccumulator("x")
        acc.add_flow(-5, [], requests_sent=1)
        taken = acc.take()
        assert taken["status"] == "ran"
        assert taken["points_total"] == 0
        assert taken["requests_sent"] == 1

    def test_non_integer_requests_sent_contributes_nothing(self):
        # Defensive: a mock or legacy shape must not poison the counter.
        acc = CoverageAccumulator("x")
        acc.add_flow(2, [], requests_sent="5")  # type: ignore[arg-type]
        taken = acc.take()
        assert taken["status"] == "ran"
        assert taken["requests_sent"] == 0


class TestRequestFailures:
    """Requests that got no response: failed status / partial error + counter."""

    def test_all_requests_failed_marks_scanner_failed(self):
        acc = CoverageAccumulator("sqli")
        acc.add_flow(
            2, [], requests_sent=5, requests_failed=5,
            requests_answered=0, last_failure_type="ReadTimeout",
        )
        taken = acc.take()
        assert taken == {
            "scanner": "sqli",
            "status": "failed",
            "points_total": 2,
            "points_truncated": 0,
            "requests_sent": 5,
            "requests_failed": 5,
            "points": [],
            "capped": False,
            "skip_reason": None,
            "error": "None of the 5 requests got a response (last error: ReadTimeout)",
        }

    def test_partial_failure_stays_ran_with_exact_counts(self):
        acc = CoverageAccumulator("sqlite")
        acc.add_flow(
            2, [], requests_sent=5, requests_failed=2,
            requests_answered=3, last_failure_type="ConnectError",
        )
        taken = acc.take()
        assert taken["status"] == "ran"
        assert taken["requests_sent"] == 5
        assert taken["requests_failed"] == 2
        assert taken["error"] == (
            "2 of 5 requests got no response (last error: ConnectError)"
        )

    def test_answered_defaults_from_sent_when_the_replayer_does_not_report_it(self):
        acc = CoverageAccumulator("x")
        acc.add_flow(
            1, [], requests_sent=10, requests_failed=3, last_failure_type="ReadTimeout"
        )
        taken = acc.take()
        assert taken["status"] == "ran"
        assert taken["error"] == (
            "3 of 10 requests got no response (last error: ReadTimeout)"
        )

    def test_stage_error_and_request_error_are_both_kept_within_the_limit(self):
        acc = CoverageAccumulator("sqli")
        acc.add_flow(
            1, [], requests_sent=4, requests_failed=1,
            requests_answered=3, last_failure_type="ReadTimeout",
        )
        stage_error = "_Stage: RuntimeError: " + "x" * 300
        acc.add_partial_error(stage_error)
        taken = acc.take()
        assert taken["status"] == "ran"
        error = taken["error"]
        assert error.startswith(
            "1 of 4 requests got no response (last error: ReadTimeout); "
            "_Stage: RuntimeError: "
        )
        assert len(error) <= 160

    def test_explicit_failure_wins_over_request_failures(self):
        acc = CoverageAccumulator("xss")
        acc.add_flow(
            1, [], requests_sent=2, requests_failed=2,
            requests_answered=0, last_failure_type="ReadTimeout",
        )
        acc.add_failure("stage boom")
        taken = acc.take()
        assert taken["status"] == "failed"
        assert taken["error"] == "stage boom"
        assert taken["requests_failed"] == 2

    def test_request_failures_alone_are_activity_even_with_zero_sent(self):
        acc = CoverageAccumulator("xss")
        acc.add_flow(
            0, [], requests_sent=0, requests_failed=1,
            requests_answered=0, last_failure_type="ValueError",
        )
        taken = acc.take()
        assert taken == {
            "scanner": "xss",
            "status": "failed",
            "points_total": 0,
            "points_truncated": 0,
            "requests_sent": 0,
            "requests_failed": 1,
            "points": [],
            "capped": False,
            "skip_reason": None,
            "error": "None of the 1 requests got a response (last error: ValueError)",
        }

    def test_non_integer_requests_failed_and_bad_error_type_are_ignored(self):
        acc = CoverageAccumulator("x")
        acc.add_flow(
            1, [], requests_sent=2, requests_failed="3",  # type: ignore[arg-type]
            last_failure_type=object(),  # type: ignore[arg-type]
        )
        taken = acc.take()
        assert taken["status"] == "ran"
        assert taken["requests_failed"] == 0
        assert taken["error"] is None

    def test_take_resets_request_failures(self):
        acc = CoverageAccumulator("x")
        acc.add_flow(
            1, [], requests_sent=2, requests_failed=2,
            requests_answered=0, last_failure_type="ReadTimeout",
        )
        assert acc.take()["status"] == "failed"
        acc.add_flow(1, [])
        taken = acc.take()
        assert taken["status"] == "ran"
        assert taken["requests_failed"] == 0
        assert taken["error"] is None


class TestSanitizeCoverageError:
    def test_collapses_whitespace_and_newlines(self):
        from pwnproxy.shared.scan.coverage import sanitize_coverage_error

        assert sanitize_coverage_error("boom\n  at line two\tand three") == "boom at line two and three"

    def test_removes_windows_absolute_paths(self):
        from pwnproxy.shared.scan.coverage import sanitize_coverage_error

        out = sanitize_coverage_error(r"open failed: C:\Users\ericm\secrets\db.toml (denied)")
        assert "C:\\" not in out and "ericm" not in out
        assert out.startswith("open failed:")

    def test_removes_posix_absolute_paths(self):
        from pwnproxy.shared.scan.coverage import sanitize_coverage_error

        out = sanitize_coverage_error("No such file or directory: '/home/eric/.pwnproxy/config.toml'")
        assert "/home/eric" not in out

    def test_truncates_to_160_characters(self):
        from pwnproxy.shared.scan.coverage import sanitize_coverage_error

        out = sanitize_coverage_error("x" * 500)
        assert len(out) == 160


class TestSummarizeScanners:
    def test_counts_statuses_and_totals(self):
        from pwnproxy.shared.scan.coverage import CoverageSummary, summarize_scanners

        coverage = {
            "xss": {"status": "ran", "points_total": 10, "points_truncated": 3,
                    "requests_sent": 40, "capped": True},
            "sqli": {"status": "skipped", "points_total": 0, "points_truncated": 0,
                     "requests_sent": 0, "capped": False,
                     "skip_reason": "No injectable parameters found in request"},
            "lfi": {"status": "failed", "points_total": 2, "points_truncated": 0,
                    "requests_sent": 5, "capped": False, "error": "boom"},
            "cors": {"points_total": 1, "points_truncated": 0, "requests_sent": 2,
                     "capped": False},  # legacy dict without status -> ran
        }
        assert summarize_scanners(coverage) == CoverageSummary(
            ran_count=2, skipped_count=1, failed_count=1,
            points_total=13, points_truncated=3, requests_sent=47, capped_any=True,
        )

    def test_empty_coverage_is_all_zero(self):
        from pwnproxy.shared.scan.coverage import CoverageSummary, summarize_scanners

        assert summarize_scanners({}) == CoverageSummary()

    def test_sums_requests_failed_and_ignores_non_integer_values(self):
        from pwnproxy.shared.scan.coverage import CoverageSummary, summarize_scanners

        coverage = {
            "xss": {"status": "ran", "requests_sent": 10, "requests_failed": 3},
            "sqli": {"status": "failed", "requests_sent": 5, "requests_failed": 5},
            "lfi": {"status": "ran", "requests_sent": 2, "requests_failed": "4"},
            "cors": {"status": "ran", "requests_sent": 1},  # legacy: no field
        }
        assert summarize_scanners(coverage) == CoverageSummary(
            ran_count=3, failed_count=1, requests_sent=18, requests_failed=8,
        )


class TestSummarize:
    def test_aggregates_totals_and_cap_flag(self):
        coverage = {
            "xss": {"points_total": 10, "points_truncated": 3, "points": [], "capped": True},
            "sqli": {"points_total": 2, "points_truncated": 0, "points": [], "capped": False},
        }
        assert summarize(coverage) == (12, 3, True)

    def test_empty_coverage_totals_zero(self):
        assert summarize({}) == (0, 0, False)