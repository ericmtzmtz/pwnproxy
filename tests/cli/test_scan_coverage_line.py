"""The CLI coverage line: printed only when the budget truncated points.

``pwnproxy scan url`` must say, in words and right after the ``Completed``
line, how many injection points the scan budget cut — and stay silent when
nothing was truncated (no noise on clean runs).
"""

import asyncio

import httpx

from apps.terminal.cli import scan as cli_scan
from pwnproxy.services.scan import runner as runner_mod

TRUNCATED_COVERAGE = {
    "xss": {
        "scanner": "xss",
        "points_total": 12,
        "points_truncated": 3,
        "points": [{"name": "id", "location": "query", "truncated": True}],
        "capped": True,
    },
}

CLEAN_COVERAGE = {
    "xss": {
        "scanner": "xss",
        "points_total": 12,
        "points_truncated": 0,
        "points": [],
        "capped": False,
    },
}

SKIPPED_COVERAGE = {
    "sqli": {
        "scanner": "sqli",
        "status": "skipped",
        "points_total": 0,
        "points_truncated": 0,
        "requests_sent": 0,
        "points": [],
        "capped": False,
        "skip_reason": "No injectable parameters found in request",
        "error": None,
    },
}

FAILED_COVERAGE = {
    "lfi": {
        "scanner": "lfi",
        "status": "failed",
        "points_total": 2,
        "points_truncated": 0,
        "requests_sent": 5,
        "points": [],
        "capped": False,
        "skip_reason": None,
        "error": "Scanner failed during execution (RuntimeError)",
    },
}


class _Loader:
    """PluginLoader stand-in with fixed coverage."""

    def __init__(self, coverage):
        self._coverage = coverage

    async def run_scan(self, flow):
        return []

    def collect_coverage(self):
        cov = self._coverage
        self._coverage = {}
        return cov


def _run(capsys, coverage, loader=None):
    """Run ``_scan_target`` against a fake transport; return captured stdout."""

    class T(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request):
            return httpx.Response(200, text="<ok/>", request=request)

    RealAsyncClient = httpx.AsyncClient

    def fake_client(*args, **kwargs):
        kwargs["transport"] = T()
        return RealAsyncClient(*args, **kwargs)

    original = runner_mod.httpx.AsyncClient
    runner_mod.httpx.AsyncClient = fake_client

    out: dict = {}
    try:
        findings = asyncio.run(cli_scan._scan_target(
            loader or _Loader(coverage), "http://target.local/a?id=1", 10,
            coverage_out=out,
        ))
    finally:
        runner_mod.httpx.AsyncClient = original

    assert findings == []
    return capsys.readouterr().out, out


def test_coverage_line_appears_when_points_were_truncated(capsys):
    stdout, out = _run(capsys, TRUNCATED_COVERAGE)
    assert "Coverage: 3 of 12 point(s) truncated by the scan budget" in stdout
    # The line follows the Completed line and never leaks internal keys.
    completed_at = stdout.index("Completed in")
    coverage_at = stdout.index("Coverage:")
    assert completed_at < coverage_at
    assert "('GET'" not in stdout  # no raw InjectionPoint.key tuples


def test_no_coverage_line_on_clean_runs(capsys):
    stdout, _ = _run(capsys, CLEAN_COVERAGE)
    assert "Coverage:" not in stdout
    assert "Completed in" in stdout


def test_no_coverage_line_without_any_coverage(capsys):
    stdout, _ = _run(capsys, {})
    assert "Coverage:" not in stdout


def test_coverage_out_is_filled_for_the_sarif_export(capsys):
    _stdout, out = _run(capsys, TRUNCATED_COVERAGE)
    assert out == TRUNCATED_COVERAGE


class TestSkippedAndFailedLines:
    def test_skipped_scanner_is_reported_with_its_reason(self, capsys):
        stdout, _ = _run(capsys, SKIPPED_COVERAGE)
        assert "Skipped: sqli (No injectable parameters found in request)" in stdout

    def test_failed_scanner_is_reported_with_its_error(self, capsys):
        stdout, _ = _run(capsys, FAILED_COVERAGE)
        assert "Failed: lfi (Scanner failed during execution (RuntimeError))" in stdout

    def test_both_lines_appear_together(self, capsys):
        stdout, _ = _run(capsys, {**SKIPPED_COVERAGE, **FAILED_COVERAGE})
        assert "Skipped: sqli (No injectable parameters found in request)" in stdout
        assert "Failed: lfi (Scanner failed during execution (RuntimeError))" in stdout

    def test_legacy_dict_without_status_prints_no_extra_line(self, capsys):
        # CLEAN_COVERAGE has no "status" key: treated as ran, no noise.
        stdout, _ = _run(capsys, CLEAN_COVERAGE)
        assert "Skipped:" not in stdout
        assert "Failed:" not in stdout

    def test_missing_reason_falls_back_to_a_generic_one(self, capsys):
        stdout, _ = _run(capsys, {
            "xss": {"scanner": "xss", "status": "skipped", "skip_reason": None},
        })
        assert "Skipped: xss (no injectable parameters)" in stdout

    def test_missing_error_falls_back_to_unknown(self, capsys):
        stdout, _ = _run(capsys, {
            "xss": {"scanner": "xss", "status": "failed", "error": None},
        })
        assert "Failed: xss (unknown error)" in stdout


FAILED_REQUESTS_COVERAGE = {
    "xss": {
        "scanner": "xss",
        "status": "ran",
        "points_total": 1,
        "points_truncated": 0,
        "requests_sent": 10,
        "requests_failed": 3,
        "points": [],
        "capped": False,
        "skip_reason": None,
        "error": "3 of 10 requests got no response (last error: ReadTimeout)",
    },
    "sqli": {
        "scanner": "sqli",
        "status": "ran",
        "points_total": 1,
        "points_truncated": 0,
        "requests_sent": 2,
        "requests_failed": 0,
        "points": [],
        "capped": False,
        "skip_reason": None,
        "error": None,
    },
}


INCOMPLETE_COVERAGE = {
    "ssrf": {
        "scanner": "ssrf",
        "status": "ran",
        "points_total": 2,
        "points_truncated": 0,
        "requests_sent": 0,
        "requests_failed": 0,
        "points": [],
        "capped": False,
        "skip_reason": None,
        "error": "OOB callback server not running — SSRF confirmation skipped",
    },
}


class TestIncompleteLine:
    """A ``ran`` scanner with a non-empty ``error`` is incomplete, not clean."""

    def test_ran_with_error_prints_the_incomplete_line_once(self, capsys):
        cli_scan._print_coverage_note(INCOMPLETE_COVERAGE)
        out = capsys.readouterr().out
        line = "Incomplete: ssrf (OOB callback server not running — SSRF confirmation skipped)"
        assert out.count(line) == 1

    def test_clean_coverage_prints_no_incomplete_line(self, capsys):
        cli_scan._print_coverage_note(CLEAN_COVERAGE)
        assert "Incomplete:" not in capsys.readouterr().out

    def test_empty_error_prints_no_incomplete_line(self, capsys):
        entry = dict(INCOMPLETE_COVERAGE["ssrf"], error="")
        cli_scan._print_coverage_note({"ssrf": entry})
        assert "Incomplete:" not in capsys.readouterr().out

    def test_whitespace_only_error_prints_no_incomplete_line(self, capsys):
        entry = dict(INCOMPLETE_COVERAGE["ssrf"], error="   ")
        cli_scan._print_coverage_note({"ssrf": entry})
        assert "Incomplete:" not in capsys.readouterr().out

    def test_skipped_and_failed_scanners_do_not_print_incomplete(self, capsys):
        cli_scan._print_coverage_note({**SKIPPED_COVERAGE, **FAILED_COVERAGE})
        out = capsys.readouterr().out
        assert "Incomplete:" not in out
        assert "Skipped:" in out
        assert "Failed:" in out


class TestFailedRequestSummaryLine:
    def test_summary_line_appears_only_when_requests_failed(self, capsys):
        cli_scan._print_coverage_note(FAILED_REQUESTS_COVERAGE)
        out = capsys.readouterr().out
        assert "Requests: 12 sent, 3 failed" in out

    def test_no_summary_line_without_failed_requests(self, capsys):
        cli_scan._print_coverage_note(CLEAN_COVERAGE)
        assert "Requests:" not in capsys.readouterr().out

    def test_no_summary_line_for_legacy_dict_without_the_field(self, capsys):
        cli_scan._print_coverage_note(SKIPPED_COVERAGE)
        assert "Requests:" not in capsys.readouterr().out


class TestDepthValidation:
    def test_invalid_depth_exits_with_code_two(self):
        from typer.testing import CliRunner

        # ``scan.app`` has a single command: typer invokes it without its name.
        result = CliRunner().invoke(cli_scan.app, ["http://target.local/", "--depth", "turbo"])
        assert result.exit_code == 2
        assert "Invalid --depth 'turbo'" in result.output
        assert "Must be one of: fast, standard, deep, hunt" in result.output

    def test_hunt_depth_is_accepted(self):
        from unittest.mock import AsyncMock, patch

        from typer.testing import CliRunner

        loader = _Loader(CLEAN_COVERAGE)
        with patch.object(cli_scan, "build_scan_loader", new=AsyncMock(return_value=loader)), \
             patch.object(cli_scan, "_scan_target", new=AsyncMock(return_value=[])):
            result = CliRunner().invoke(
                cli_scan.app, ["http://target.local/", "--depth", "hunt"],
            )
        assert result.exit_code == 0, result.output
        assert "Invalid --depth" not in result.output