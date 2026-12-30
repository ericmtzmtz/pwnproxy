"""``scan_target`` closes the coverage loop: ``coverage_out`` + ``scan_log`` rows.

The runner reads the loader's per-scan coverage exactly once (read + reset),
hands it to the caller through ``coverage_out`` and persists one ``scan_log``
row per scanner that reported coverage — best effort, into a database the test
points at ``tmp_path`` (never the developer's real ``~/.pwnproxy``).
"""

import asyncio
import json
import sqlite3

import httpx

from pwnproxy.services.scan import runner as runner_mod
from pwnproxy.services.scan.runner import scan_target
from pwnproxy.shared.scan.finding import Finding

COVERAGE = {
    "xss": {
        "scanner": "xss",
        "points_total": 4,
        "points_truncated": 1,
        "points": [{"name": "id", "location": "query", "truncated": True}],
        "capped": True,
        "requests_sent": 7,
        "requests_failed": 3,
    },
    "sqli": {
        "scanner": "sqli",
        "points_total": 2,
        "points_truncated": 0,
        "points": [],
        "capped": False,
    },
}


def _finding(scanner: str) -> Finding:
    return Finding(
        scanner=scanner,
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


class _FakeLoader:
    """PluginLoader stand-in with a fixed finding list and coverage dict."""

    def __init__(self, findings, coverage, *, with_collect=True):
        self._findings = findings
        self._coverage = coverage
        self.collect_calls = 0
        if not with_collect:
            self.collect_coverage = None  # type: ignore[assignment]

    async def run_scan(self, flow):
        return list(self._findings)

    def collect_coverage(self):
        self.collect_calls += 1
        cov = self._coverage
        self._coverage = {}  # read + reset semantics of the real loader
        return cov


def _run_scan_target(loader, db_path=None, coverage_out=None, target="http://target.local/a?id=1"):
    """Call ``scan_target`` against a fake transport (no network)."""

    class T(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request):
            return httpx.Response(200, text="<ok/>", request=request)

    RealAsyncClient = httpx.AsyncClient
    original = runner_mod.httpx.AsyncClient

    def fake_client(*args, **kwargs):
        kwargs["transport"] = T()
        return RealAsyncClient(*args, **kwargs)

    runner_mod.httpx.AsyncClient = fake_client
    try:
        return asyncio.run(
            scan_target(
                loader, target, 10,
                coverage_out=coverage_out, db_path=db_path,
            )
        )
    finally:
        runner_mod.httpx.AsyncClient = original


def _rows(db_path) -> list[dict]:
    with sqlite3.connect(db_path) as conn:
        conn.row_factory = sqlite3.Row
        return [dict(r) for r in conn.execute("SELECT * FROM scan_log ORDER BY rowid")]


class TestCoverageOut:
    def test_coverage_is_handed_to_the_caller_exactly_once(self):
        loader = _FakeLoader([], COVERAGE)
        out: dict = {}
        findings = _run_scan_target(loader, coverage_out=out)

        assert findings == []
        assert loader.collect_calls == 1
        assert out == COVERAGE
        # The loader was reset by the single collect call.
        assert loader._coverage == {}

    def test_loader_without_collect_coverage_degrades_gracefully(self):
        loader = _FakeLoader([], {}, with_collect=False)
        out: dict = {}
        findings = _run_scan_target(loader, coverage_out=out)
        assert findings == []
        assert out == {}

    def test_no_collect_call_when_loader_lacks_it_and_no_db_written(self, tmp_path):
        db = tmp_path / "never.db"
        loader = _FakeLoader([], {}, with_collect=False)
        _run_scan_target(loader, db_path=str(db))
        assert not db.exists()  # nothing reported -> database untouched


class TestScanLogRows:
    def test_one_row_per_scanner_with_truncation_data(self, tmp_path):
        db = str(tmp_path / "scan.db")
        loader = _FakeLoader([_finding("xss"), _finding("xss")], COVERAGE)
        _run_scan_target(loader, db_path=db)

        rows = _rows(db)
        assert len(rows) == 2
        by_scanner = {r["scanner_name"]: r for r in rows}

        xss = by_scanner["xss"]
        assert xss["status"] == "completed"
        assert xss["finding_count"] == 2  # both findings belong to xss
        # The writer persists the coverage counters verbatim, failures included.
        assert (xss["requests_sent"], xss["requests_failed"]) == (7, 3)
        assert xss["truncated"] == 1
        assert json.loads(xss["truncated_points"]) == COVERAGE["xss"]["points"]
        assert xss["url"] == "http://target.local/a?id=1"
        assert xss["method"] == "GET"
        assert xss["duration_ms"] >= 0
        assert len(xss["flow_id"]) > 0  # the scanned flow's id

        sqli = by_scanner["sqli"]
        assert sqli["finding_count"] == 0
        # A legacy coverage entry without the counters defaults them to zero.
        assert (sqli["requests_sent"], sqli["requests_failed"]) == (0, 0)
        assert sqli["truncated"] == 0
        assert sqli["truncated_points"] is None  # nothing truncated -> no JSON

    def test_rows_share_the_flow_id_of_the_scanned_flow(self, tmp_path):
        db = str(tmp_path / "scan.db")
        loader = _FakeLoader([], COVERAGE)
        _run_scan_target(loader, db_path=db)
        rows = _rows(db)
        assert len(rows) == 2
        assert rows[0]["flow_id"] == rows[1]["flow_id"]

    def test_empty_coverage_writes_no_rows_and_no_database(self, tmp_path):
        db = tmp_path / "none.db"
        loader = _FakeLoader([_finding("xss")], {})
        _run_scan_target(loader, db_path=str(db))
        assert not db.exists()

    def test_storage_failure_does_not_fail_the_scan(self, tmp_path, monkeypatch):
        # A broken store must never take the scan down (best-effort telemetry).
        loader = _FakeLoader([], COVERAGE)

        def boom(*args, **kwargs):
            raise OSError("disk on fire")

        from pwnproxy.services.scan import scan_log_store as store_mod

        # ``_log_scan_to_db`` imports the class inside the function, so the
        # module attribute is what the call resolves at runtime.
        monkeypatch.setattr(store_mod, "ScanLogStore", boom)
        findings = _run_scan_target(loader, db_path=str(tmp_path / "x.db"))
        assert findings == []


class TestRestPathUsesLiveScannerEngineDb:
    """``_run_scan`` derives the log database from the live scanner engine."""

    def test_run_scan_passes_engine_database_and_coverage_out(self, tmp_path):
        # Wire-level check without uvicorn: the engine URL's database becomes
        # the ScanLogStore path and the task result carries the coverage dict.
        # ``pwnproxy.transport.rest`` rebinds ``tasks`` to its router, so the
        # module must come from ``sys.modules`` via importlib.
        import importlib
        from unittest import mock

        tasks_mod = importlib.import_module("pwnproxy.transport.rest.tasks")

        from sqlalchemy.ext.asyncio import create_async_engine

        db = str(tmp_path / "session-scanner.db")
        engine = create_async_engine(f"sqlite+aiosqlite:///{db}")
        captured: dict = {}

        async def fake_scan_target(loader, url, timeout, **kwargs):
            captured.update(kwargs)
            return []

        class _State:
            session_manager = None
            task_store = None
            hook_bus = None
            plugin_loader = None
            scanner_engine = engine

        class _App:
            state = _State()

        class _Req:
            app = _App()

        store_updates: list = []

        class _Store:
            async def update(self, task_id, **kwargs):
                store_updates.append(kwargs)

            async def get(self, task_id):
                return {"created_at": None, "completed_at": None}

        loader = mock.MagicMock()

        async def run():
            with mock.patch("pwnproxy.services.scan.runner.scan_target", fake_scan_target), \
                 mock.patch("pwnproxy.plugins.core.catalog.build_scan_loader",
                            mock.AsyncMock(return_value=loader)):
                await tasks_mod._run_scan(
                    {"url": "http://t.local/"}, "task-1", _Store(), _Req(),
                )

        asyncio.run(run())
        asyncio.run(engine.dispose())

        assert captured["db_path"] == db
        assert captured["coverage_out"] == {}
        completed = [u for u in store_updates if u.get("status") == "completed"]
        assert len(completed) == 1
        assert completed[0]["result"]["coverage"] == {}