"""Tests for finding response_data capture (serializer + storage roundtrip)."""

import asyncio
import sqlite3
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.shared.scan.finding import Finding
from pwnproxy.shared.scan.replayer import MAX_RESPONSE_BODY_CHARS, serialize_response

T0 = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)

RESPONSE_DATA = {
    "status": 200,
    "headers": {"content-type": "text/plain"},
    "body": "root:x:0:0:root:/root:/bin/bash",
    "body_truncated": False,
    "length": 32,
}


def _finding(**overrides) -> Finding:
    """A baseline finding; tests flip exactly one field at a time."""
    base = dict(
        scanner="lfi",
        url="http://example.com/page.php?page=x",
        method="GET",
        param_name="page",
        param_location="query",
        technique="path-traversal",
        severity="high",
        confidence="confirmed",
        payload="../../../../../../etc/passwd",
        evidence="root:x:0:0:",
        timestamp=T0,
    )
    return Finding(**{**base, **overrides})


class TestSerializeResponse:
    def test_status_headers_and_body(self):
        resp = httpx.Response(
            201,
            text="root:x:0:0:",
            headers={"Content-Type": "text/plain", "Set-Cookie": "a=1"},
        )
        data = serialize_response(resp)
        assert data == {
            "status": 201,
            "headers": {
                "content-type": "text/plain",
                "set-cookie": "a=1",
                "content-length": "11",
            },
            "body": "root:x:0:0:",
            "body_truncated": False,
            "length": 11,
        }

    def test_empty_body_is_none(self):
        data = serialize_response(httpx.Response(204))
        assert (data["status"], data["body"], data["body_truncated"], data["length"]) == (
            204, None, False, 0,
        )

    def test_long_body_is_truncated_and_length_is_real(self):
        raw = b"a" * (MAX_RESPONSE_BODY_CHARS + 100)
        data = serialize_response(httpx.Response(200, content=raw))
        assert (
            len(data["body"]),
            data["body_truncated"],
            data["length"],
        ) == (MAX_RESPONSE_BODY_CHARS, True, MAX_RESPONSE_BODY_CHARS + 100)


class TestStorageResponseData:
    def test_save_load_response_data(self, tmp_path):
        engine = create_async_engine(f"sqlite+aiosqlite:///{Path(tmp_path) / 't.db'}")

        async def run():
            storage = _storage(engine)
            await storage.create_table()
            await storage.save(_finding(response_data=dict(RESPONSE_DATA)))
            rows = await storage.list("lfi")
            await engine.dispose()
            return rows

        rows = asyncio.run(run())
        assert len(rows) == 1
        assert rows[0]["response_data"] == RESPONSE_DATA

    def test_upgrade_replaces_response_data(self, tmp_path):
        engine = create_async_engine(f"sqlite+aiosqlite:///{Path(tmp_path) / 't.db'}")

        async def run():
            storage = _storage(engine)
            await storage.create_table()
            first = await storage.save_or_merge(_finding(
                severity="medium", confidence="inferred",
                response_data={**RESPONSE_DATA, "status": 500},
            ))
            upgraded = await storage.save_or_merge(_finding(
                severity="high", confidence="confirmed",
                response_data=dict(RESPONSE_DATA),
            ))
            row = await storage.get(first.id)
            await engine.dispose()
            return upgraded, row

        upgraded, row = asyncio.run(run())
        assert (upgraded.outcome, row["response_data"]) == ("upgraded", RESPONSE_DATA)

    def test_merge_does_not_overwrite_response_data(self, tmp_path):
        engine = create_async_engine(f"sqlite+aiosqlite:///{Path(tmp_path) / 't.db'}")

        async def run():
            storage = _storage(engine)
            await storage.create_table()
            first = await storage.save_or_merge(_finding(response_data=dict(RESPONSE_DATA)))
            merged = await storage.save_or_merge(_finding(
                severity="low", confidence="tentative",
                response_data={**RESPONSE_DATA, "status": 404, "body": "weak"},
            ))
            row = await storage.get(first.id)
            await engine.dispose()
            return merged, row

        merged, row = asyncio.run(run())
        assert (merged.outcome, row["response_data"]) == ("merged", RESPONSE_DATA)


#: Schema exactly as ``create_table`` left it *before* the response_data column.
OLD_FINDINGS_DDL = """
CREATE TABLE findings (
    id INTEGER NOT NULL,
    scanner VARCHAR(50) NOT NULL,
    url TEXT NOT NULL,
    method VARCHAR(10),
    param_name VARCHAR(255),
    param_location VARCHAR(50),
    technique VARCHAR(100),
    severity VARCHAR(20),
    confidence VARCHAR(20),
    payload TEXT,
    evidence TEXT,
    timestamp DATETIME,
    extra JSON,
    request_data JSON,
    triage_score FLOAT,
    triage_verdict VARCHAR(20),
    triage_method VARCHAR(10),
    triage_reason VARCHAR(255),
    PRIMARY KEY (id)
);
"""


class TestMigration:
    def test_existing_database_gains_response_data_column(self, tmp_path):
        db_path = tmp_path / "old.db"
        conn = sqlite3.connect(db_path)
        conn.executescript(OLD_FINDINGS_DDL)
        conn.execute(
            "INSERT INTO findings (id, scanner, url, method, param_name, param_location,"
            " technique, severity, confidence, payload, evidence, timestamp, extra)"
            " VALUES (1, 'lfi', 'http://t.local/page.php?page=x', 'GET', 'page', 'query',"
            " 'path-traversal', 'high', 'confirmed', 'p', 'ev', '2026-01-01 00:00:00', '{}')"
        )
        conn.commit()
        conn.close()
        engine = create_async_engine(f"sqlite+aiosqlite:///{db_path}")

        async def run():
            await _storage(engine).create_table()
            await engine.dispose()

        asyncio.run(run())
        conn = sqlite3.connect(db_path)
        columns = [row[1] for row in conn.execute("PRAGMA table_info(findings)")]
        row = conn.execute("SELECT response_data FROM findings WHERE id = 1").fetchone()
        conn.close()
        assert ("response_data" in columns, row[0]) == (True, None)


def _storage(engine):
    from pwnproxy.shared.findings.storage import FindingStorage

    return FindingStorage(engine)


@pytest.fixture(autouse=True)
def _no_on_saved(monkeypatch):
    """Keep async notification tasks out of these storage tests."""
    from pwnproxy.shared.findings.storage import FindingStorage

    monkeypatch.setattr(FindingStorage, "on_saved", None)
