"""``ScanLogStore`` truncation columns and schema-evolution route.

Two database shapes must both work through ``create_table`` +
``insert_scan_log``: a fresh one (every column from the ORM) and a pre-existing
one created before the coverage change (no ``truncated`` / ``truncated_points``
columns — SQLite never alters an existing table, so a guarded ALTER adds them).
"""

import asyncio
import json

from pwnproxy.services.scan.scan_log_store import ScanLogStore

# The scan_log table as it existed before the coverage change.
_OLD_SCHEMA = """
CREATE TABLE scan_log (
    id INTEGER NOT NULL PRIMARY KEY,
    flow_id VARCHAR NOT NULL,
    url VARCHAR NOT NULL,
    method VARCHAR NOT NULL,
    scanner_name VARCHAR NOT NULL,
    status VARCHAR NOT NULL,
    duration_ms FLOAT,
    finding_count INTEGER NOT NULL,
    started_at DATETIME,
    completed_at DATETIME
)
"""


def _columns(db_path) -> list[str]:
    """Column names of ``scan_log`` in insertion order (PRAGMA mapping)."""
    import sqlite3

    with sqlite3.connect(db_path) as conn:
        return [row[1] for row in conn.execute("PRAGMA table_info(scan_log)")]


def _rows(db_path) -> list[dict]:
    """Every scan_log row as dicts, read through the same PRAGMA mapping."""
    import sqlite3

    with sqlite3.connect(db_path) as conn:
        conn.row_factory = sqlite3.Row
        return [dict(row) for row in conn.execute("SELECT * FROM scan_log ORDER BY id")]


class TestFreshDatabase:
    def test_create_table_then_insert_roundtrip(self, tmp_path):
        db = str(tmp_path / "scan.db")
        points = [{"name": "id", "location": "query", "truncated": True}]

        async def run():
            store = ScanLogStore(db)
            await store.create_table()
            await store.insert_scan_log(
                flow_id="f1", url="http://h/a?id=1", method="GET",
                scanner_name="xss", status="completed",
                duration_ms=12.5, finding_count=2,
                truncated=1, truncated_points=json.dumps(points),
                requests_sent=5, requests_failed=2,
            )
            await store.dispose()

        asyncio.run(run())

        assert _columns(db)[-6:] == [
            "truncated", "truncated_points",
            "requests_sent", "requests_failed", "skip_reason", "error",
        ]
        rows = _rows(db)
        assert len(rows) == 1
        assert rows[0]["scanner_name"] == "xss"
        assert rows[0]["truncated"] == 1
        assert json.loads(rows[0]["truncated_points"]) == points
        # Glass-box columns round-trip what the caller recorded.
        assert (rows[0]["requests_sent"], rows[0]["requests_failed"], rows[0]["skip_reason"], rows[0]["error"]) == (5, 2, None, None)

    def test_defaults_when_truncation_not_given(self, tmp_path):
        db = str(tmp_path / "scan.db")

        async def run():
            store = ScanLogStore(db)
            await store.create_table()
            await store.insert_scan_log(
                flow_id="f1", url="http://h/", method="GET",
                scanner_name="sqli", status="completed",
            )
            await store.dispose()

        asyncio.run(run())
        row = _rows(db)[0]
        assert (row["truncated"], row["truncated_points"], row["finding_count"]) == (0, None, 0)
        assert (row["requests_sent"], row["requests_failed"], row["skip_reason"], row["error"]) == (0, 0, None, None)


class TestPreExistingDatabase:
    def test_guarded_alter_adds_missing_columns(self, tmp_path):
        import sqlite3

        db = str(tmp_path / "old.db")
        points = [{"name": "file", "location": "query", "truncated": True}]
        with sqlite3.connect(db) as conn:
            conn.executescript(_OLD_SCHEMA)
            conn.execute(
                "INSERT INTO scan_log (flow_id, url, method, scanner_name, status,"
                " finding_count) VALUES ('old', 'http://h/', 'GET', 'lfi', 'completed', 0)"
            )

        async def run():
            store = ScanLogStore(db)
            await store.create_table()  # ALTER route: old table gains the columns
            await store.insert_scan_log(
                flow_id="f2", url="http://h/?file=x", method="GET",
                scanner_name="lfi", status="completed",
                duration_ms=3.0, finding_count=1,
                truncated=1, truncated_points=json.dumps(points),
                requests_failed=3,
            )
            await store.dispose()

        asyncio.run(run())

        # The ALTER leaves the new columns at the end; the pre-existing row gets
        # the column defaults (NOT NULL DEFAULT 0 -> 0, nullable text -> NULL).
        assert _columns(db)[-6:] == [
            "truncated", "truncated_points",
            "requests_sent", "requests_failed", "skip_reason", "error",
        ]
        rows = _rows(db)
        assert [r["flow_id"] for r in rows] == ["old", "f2"]
        assert rows[0]["truncated"] == 0
        assert rows[0]["truncated_points"] is None
        assert rows[0]["requests_failed"] == 0
        assert rows[1]["truncated"] == 1
        assert json.loads(rows[1]["truncated_points"]) == points
        assert rows[1]["requests_failed"] == 3

    def test_create_table_is_idempotent_on_updated_database(self, tmp_path):
        db = str(tmp_path / "scan.db")

        async def run():
            store = ScanLogStore(db)
            await store.create_table()
            await store.create_table()  # second call: nothing missing, no error
            await store.insert_scan_log(
                flow_id="f1", url="http://h/", method="GET",
                scanner_name="ssrf", status="completed",
                truncated=2, truncated_points="[]",
            )
            await store.dispose()

        asyncio.run(run())
        assert len(_rows(db)) == 1

    def test_query_helpers_still_work_with_new_columns(self, tmp_path):
        db = str(tmp_path / "scan.db")

        async def run():
            store = ScanLogStore(db)
            await store.create_table()
            await store.insert_scan_log(
                flow_id="f1", url="http://h/a", method="GET",
                scanner_name="xxe", status="completed",
                duration_ms=1.0, finding_count=0, truncated=1,
            )
            grouped = await store.query_logs_grouped_by_url()
            per_url = await store.query_findings_for_url("http://h/a")
            await store.dispose()
            return grouped, per_url

        grouped, per_url = asyncio.run(run())
        assert grouped[0]["url"] == "http://h/a"
        assert per_url[0]["scanner_name"] == "xxe"