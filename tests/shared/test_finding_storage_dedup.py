"""``FindingStorage`` keeps one row per logical finding (``findings-dedup``).

Covers the contract, every rule with its negative case:

- repeat → ``occurrences`` bumps, ``last_seen`` advances, nothing downgrades;
- a stronger repeat upgrades in place (evidence replaced, triage re-run,
  ``on_saved`` fires again); an equal-or-weaker one never does;
- two concurrent saves of the same finding converge to one row;
- the additive migration merges pre-existing databases (triage history
  included), is idempotent and leaves duplicate-free databases untouched.

Every dedup test here fails against the pre-dedup storage: ``save_or_merge``
did not exist and repeated saves inserted fresh rows.
"""

import asyncio
import json
import sqlite3
from datetime import UTC, datetime
from pathlib import Path

import pytest
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.shared.findings.fingerprint import finding_fingerprint
from pwnproxy.shared.findings.storage import FindingStorage
from pwnproxy.shared.scan.finding import Finding

T0 = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)


def _finding(**overrides) -> Finding:
    """A baseline finding; tests flip exactly one field at a time."""
    base = dict(
        scanner="sqli",
        url="http://target.local/item?id=1",
        method="GET",
        param_name="id",
        param_location="query",
        technique="error-based",
        severity="high",
        confidence="confirmed",
        payload="' OR 1=1-- -",
        evidence="SQL syntax error in the response body",
        timestamp=T0,
    )
    return Finding(**{**base, **overrides})


@pytest.fixture
def engine(tmp_path):
    eng = create_async_engine(f"sqlite+aiosqlite:///{Path(tmp_path) / 'scanner_results.db'}")
    yield eng
    asyncio.run(eng.dispose())


@pytest.fixture
def saved(engine, monkeypatch):
    """Collect ``on_saved`` notifications so each save is observable."""
    calls: list[dict] = []

    async def _on_saved(row: dict) -> None:
        calls.append(row)

    monkeypatch.setattr(FindingStorage, "on_saved", staticmethod(_on_saved))
    return calls


async def _wait_for(callback, expected: int, timeout: float = 5.0) -> None:
    """Let fire-and-forget notification tasks run until ``expected`` arrived."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while len(callback) < expected and loop.time() < deadline:
        await asyncio.sleep(0.01)


class TestSaveOrMerge:
    def test_first_save_creates_the_row(self, engine, saved):
        async def run():
            storage = FindingStorage(engine)
            await storage.create_table()
            result = await storage.save_or_merge(_finding())
            await _wait_for(saved, 1)
            return result

        result = asyncio.run(run())

        assert (result.id, result.outcome, result.occurrences) == (1, "created", 1)
        assert [row["confidence"] for row in saved] == ["confirmed"]

    def test_a_repeat_merges_into_one_row_and_bumps_last_seen(self, engine, saved):
        async def run():
            storage = FindingStorage(engine)
            await storage.create_table()
            first = await storage.save_or_merge(_finding())
            # A later occurrence: same identity, new payload/evidence/time.
            second = await storage.save_or_merge(
                _finding(payload="UNION SELECT 2", evidence="other cell", timestamp=datetime(2026, 6, 1, tzinfo=UTC))
            )
            row = await storage.get(first.id)
            await _wait_for(saved, 1)
            return first, second, row

        first, second, row = asyncio.run(run())

        assert (first.outcome, second.outcome) == ("created", "merged")
        assert (second.id, second.occurrences) == (first.id, 2)
        # Occurrence data does not overwrite the strongest one…
        assert (row["payload"], row["evidence"]) == ("' OR 1=1-- -", "SQL syntax error in the response body")
        # …but the row is tracked as seen twice, later than the first sighting.
        assert row["last_seen"] > row["timestamp"]
        # A plain repeat never re-triages: only the creation notified.
        assert len(saved) == 1

    def test_an_equal_repeat_never_downgrades_nothing(self, engine, saved):
        async def run():
            storage = FindingStorage(engine)
            await storage.create_table()
            first = await storage.save_or_merge(_finding())
            weaker = await storage.save_or_merge(
                _finding(severity="low", confidence="tentative", payload="weak", evidence="weak-evidence")
            )
            return first, weaker, await storage.get(first.id)

        first, weaker, row = asyncio.run(run())

        assert weaker.outcome == "merged"
        assert (row["confidence"], row["severity"]) == ("confirmed", "high")
        assert (row["payload"], row["evidence"]) == ("' OR 1=1-- -", "SQL syntax error in the response body")
        assert row["occurrences"] == 2
        assert len(saved) == 1  # no downgrade → no re-triage

    def test_a_stronger_repeat_upgrades_in_place_and_re_triages(self, engine, saved):
        async def run():
            storage = FindingStorage(engine)
            await storage.create_table()
            first = await storage.save_or_merge(
                _finding(severity="medium", confidence="inferred", evidence="maybe")
            )
            upgraded = await storage.save_or_merge(
                _finding(
                    severity="critical",
                    confidence="confirmed",
                    payload="' OR 1=1-- /*x*/",
                    evidence="root:x:0:0 via sqlmap",
                    request_data={"url": "http://target.local/item?id=1", "headers": {}, "body": None},
                    extra={"scan_id": "task-9"},
                )
            )
            row = await storage.get(first.id)
            await _wait_for(saved, 2)
            return first, upgraded, row

        first, upgraded, row = asyncio.run(run())

        assert upgraded.outcome == "upgraded"
        assert upgraded.id == first.id  # the same row climbs, it is not a new finding
        assert (row["confidence"], row["severity"]) == ("confirmed", "critical")
        assert row["payload"] == "' OR 1=1-- /*x*/"
        assert row["evidence"] == "root:x:0:0 via sqlmap"
        assert row["request_data"]["url"] == "http://target.local/item?id=1"
        assert row["extra"] == {"scan_id": "task-9"}
        assert row["occurrences"] == 2
        # The upgrade re-runs triage on the refreshed row (2 notifications total).
        assert [(r["id"], r["evidence"]) for r in saved] == [
            (first.id, "maybe"),
            (first.id, "root:x:0:0 via sqlmap"),
        ]

    def test_a_simple_repeat_keeps_the_current_triage_verdict(self, engine, saved):
        async def run():
            storage = FindingStorage(engine)
            await storage.create_table()
            fid = (await storage.save_or_merge(_finding())).id
            await storage.set_triage(fid, verdict="false_positive", method="human", reason="reviewed")
            await storage.save_or_merge(_finding(payload="again"))
            return await storage.get(fid)

        row = asyncio.run(run())

        assert (row["triage_verdict"], row["triage_method"], row["triage_reason"]) == (
            "false_positive",
            "human",
            "reviewed",
        )
        assert row["occurrences"] == 2

    def test_different_techniques_stay_separate_findings(self, engine, saved):
        """Out-of-scope note kept honest: distinct technique = distinct finding."""

        async def run():
            storage = FindingStorage(engine)
            await storage.create_table()
            a = await storage.save_or_merge(_finding())
            b = await storage.save_or_merge(_finding(technique="boolean-blind"))
            return a, b

        a, b = asyncio.run(run())

        assert (a.outcome, b.outcome, a.id != b.id) == ("created", "created", True)

    def test_two_concurrent_saves_converge_to_one_row(self, engine, saved):
        async def run():
            storage = FindingStorage(engine)
            await storage.create_table()
            results = await asyncio.gather(
                storage.save_or_merge(_finding()),
                storage.save_or_merge(_finding()),
            )
            rows = await storage.list()
            return results, rows

        results, rows = asyncio.run(run())

        outcomes = sorted(result.outcome for result in results)
        # Equal strength can never produce an upgrade: one creates, one merges.
        assert outcomes == ["created", "merged"]
        assert {result.id for result in results} == {rows[0]["id"]}
        assert len(rows) == 1
        assert rows[0]["occurrences"] == 2
        assert sorted(result.occurrences for result in results) == [1, 2]

    def test_legacy_save_returns_the_id_and_dedupes_too(self, engine, saved):
        async def run():
            storage = FindingStorage(engine)
            await storage.create_table()
            first = await storage.save(_finding())
            second = await storage.save(_finding(payload="repeat"))
            return first, second, await storage.count()

        first, second, count = asyncio.run(run())

        assert (first, second, count) == (1, 1, 1)

    def test_count_counts_unique_findings(self, engine, saved):
        async def run():
            storage = FindingStorage(engine)
            await storage.create_table()
            await storage.save_or_merge(_finding())
            await storage.save_or_merge(_finding(payload="x"))
            await storage.save_or_merge(_finding(technique="boolean-blind"))
            return await storage.count(), await storage.count(scanner="sqli"), await storage.count(scanner="xss")

        total, sqli, xss = asyncio.run(run())

        assert (total, sqli, xss) == (2, 2, 0)


#: Schema exactly as ``create_table`` left it *before* the dedup columns.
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

OLD_TRIAGE_HISTORY_DDL = """
CREATE TABLE triage_history (
    id INTEGER NOT NULL,
    finding_id INTEGER NOT NULL,
    verdict VARCHAR(20) NOT NULL,
    method VARCHAR(10) NOT NULL,
    score FLOAT,
    reason VARCHAR(255),
    timestamp DATETIME,
    PRIMARY KEY (id)
);
"""


def _legacy_db(db_path: Path) -> None:
    """Seed an old-schema database: one duplicate group + one lone finding."""
    conn = sqlite3.connect(db_path)
    conn.executescript(OLD_FINDINGS_DDL + OLD_TRIAGE_HISTORY_DDL)
    weak = (
        1, "sqli", "http://target.local/item?id=1", "GET", "id", "query", "error-based",
        "medium", "tentative", "weak-payload", "weak-evidence", "2026-01-01 00:00:00",
        "{}", None, None, None, None, None,
    )
    strong = (
        2, "sqli", "http://target.local/item?id=1", "GET", "id", "query", "error-based",
        "critical", "confirmed", "strong-payload", "strong-evidence", "2026-02-02 00:00:00",
        json.dumps({"scan_id": "task-1"}), json.dumps({"url": "http://target.local/item?id=1"}),
        0.9, "true_positive", "llm", "SQL error confirmed",
    )
    lone = (
        3, "xss", "http://target.local/search?q=1", "GET", "q", "query", "reflected-xss",
        "low", "inferred", "p-xss", "ev-xss", "2026-03-03 00:00:00", "{}", None,
        None, None, None, None,
    )
    conn.executemany(
        "INSERT INTO findings (id, scanner, url, method, param_name, param_location,"
        " technique, severity, confidence, payload, evidence, timestamp, extra,"
        " request_data, triage_score, triage_verdict, triage_method, triage_reason)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        [weak, strong, lone],
    )
    # History attached to the row the merge must delete (id=2)…
    conn.execute(
        "INSERT INTO triage_history (finding_id, verdict, method, score, reason, timestamp)"
        " VALUES (2, 'true_positive', 'llm', 0.9, 'SQL error confirmed', '2026-02-02 00:00:00')"
    )
    # …and one to the survivor's own row, which must survive untouched.
    conn.execute(
        "INSERT INTO triage_history (finding_id, verdict, method, score, reason, timestamp)"
        " VALUES (3, 'false_positive', 'human', NULL, 'reviewed', '2026-03-04 00:00:00')"
    )
    conn.commit()
    conn.close()


def _dump(db_path: Path, table: str) -> list[tuple]:
    conn = sqlite3.connect(db_path)
    rows = conn.execute(f"SELECT * FROM {table} ORDER BY id").fetchall()
    conn.close()
    return rows


def _findings_row_dict(db_path: Path, row: tuple) -> dict:
    """Map a raw ``SELECT *`` findings row by the table's *physical* column order.

    ``ALTER TABLE ADD COLUMN`` appends migrated columns at the end, so the
    order of ``FindingORM.__table__.columns`` no longer matches ``SELECT *``.
    """
    conn = sqlite3.connect(db_path)
    columns = [info[1] for info in conn.execute("PRAGMA table_info(findings)")]
    conn.close()
    return dict(zip(columns, row, strict=True))


class TestMigration:
    def test_existing_duplicates_are_merged_with_history_moved(self, tmp_path, caplog):
        import logging

        db_path = tmp_path / "old.db"
        _legacy_db(db_path)
        engine = create_async_engine(f"sqlite+aiosqlite:///{db_path}")

        async def migrate():
            storage = FindingStorage(engine)
            await storage.create_table()

        with caplog.at_level(logging.INFO, logger="pwnproxy.shared.findings.storage"):
            asyncio.run(migrate())
            findings_after = _dump(db_path, "findings")
            asyncio.run(FindingStorage(engine).create_table())  # idempotent second run
            findings_again = _dump(db_path, "findings")
            history = _dump(db_path, "triage_history")
            index = sqlite3.connect(db_path).execute(
                "SELECT name, sql FROM sqlite_master WHERE type='index' AND tbl_name='findings'"
            ).fetchall()
            asyncio.run(engine.dispose())

        survivor = [row for row in findings_after if row[1] == "sqli"]
        assert len(findings_after) == 2, f"the duplicate group must collapse: {findings_after}"
        assert survivor[0][0] == 1  # the oldest row survives
        # Identity columns are shared by construction; strength columns come from row 2.
        row = _findings_row_dict(db_path, survivor[0])
        assert (row["confidence"], row["severity"]) == ("confirmed", "critical")
        assert (row["payload"], row["evidence"]) == ("strong-payload", "strong-evidence")
        assert (row["triage_verdict"], row["triage_method"], row["triage_score"]) == (
            "true_positive", "llm", 0.9,
        )
        # ``_dump`` reads raw SQLite: JSON columns come back as text.
        assert json.loads(row["extra"]) == {"scan_id": "task-1"}
        assert row["occurrences"] == 2
        assert str(row["last_seen"]).startswith("2026-02-02")  # newest timestamp of the group
        # The lone finding is untouched apart from the new columns.
        lone = [r for r in findings_after if r[1] == "xss"][0]
        lone_row = _findings_row_dict(db_path, lone)
        assert (lone_row["occurrences"], lone_row["payload"]) == (1, "p-xss")
        # Triage history follows the surviving ids.
        assert sorted(hist[1] for hist in history) == [1, 3]
        # The unique index exists.
        assert any("fingerprint" in (sql or "") for _, sql in index)
        # The merge is logged with its row count.
        assert any("duplicate" in record.getMessage().lower() for record in caplog.records)
        # Second run changes nothing.
        assert findings_again == findings_after

    def test_old_database_without_duplicates_only_gains_columns(self, tmp_path):
        db_path = tmp_path / "clean.db"
        conn = sqlite3.connect(db_path)
        conn.executescript(OLD_FINDINGS_DDL)
        conn.execute(
            "INSERT INTO findings (id, scanner, url, method, param_name, param_location,"
            " technique, severity, confidence, payload, evidence, timestamp, extra)"
            " VALUES (7, 'xss', 'http://t.local/s?q=1', 'GET', 'q', 'query', 'reflected-xss',"
            " 'low', 'inferred', 'p', 'ev', '2026-01-01 00:00:00', '{}')"
        )
        conn.commit()
        conn.close()
        engine = create_async_engine(f"sqlite+aiosqlite:///{db_path}")

        async def migrate():
            await FindingStorage(engine).create_table()

        asyncio.run(migrate())
        after = _dump(db_path, "findings")
        asyncio.run(engine.dispose())

        assert len(after) == 1
        migrated = _findings_row_dict(db_path, after[0])
        # Original data is byte-identical…
        assert (migrated["id"], migrated["scanner"], migrated["url"], migrated["payload"]) == (
            7, "xss", "http://t.local/s?q=1", "p",
        )
        # …plus the three new columns filled coherently.
        assert migrated["occurrences"] == 1
        assert migrated["fingerprint"] == finding_fingerprint(_finding(
            scanner="xss", url="http://t.local/s?q=1", method="GET", param_name="q",
            param_location="query", technique="reflected-xss", severity="low",
            confidence="inferred", payload="p", evidence="ev", timestamp=T0,
        ))


class TestEvidenceRows:
    """``evidence_rows`` (D11 repeat cutoff): the NEWEST rows, ascending.

    With 5 findings and ``limit = 2`` it must return ids 4 and 5 (the newest
    two), in ascending id order, with the exact key set (seven digest columns
    plus ``timestamp``, ``last_seen`` and ``technique``). An ``ORDER BY id ASC
    LIMIT 2`` query would return ids 1 and 2 instead and fail this test.
    """

    def test_limit_returns_the_newest_rows_in_ascending_order(self, engine, saved):
        from pwnproxy.shared.findings.storage import DIGEST_COLUMNS

        async def run():
            storage = FindingStorage(engine)
            await storage.create_table()
            for i in range(1, 6):
                await storage.save_or_merge(
                    _finding(url=f"http://target.local/item/{i}", payload=f"p{i}")
                )
            await _wait_for(saved, 5)
            return await storage.evidence_rows(limit=2)

        rows = asyncio.run(run())

        assert [row["id"] for row in rows] == [4, 5]
        assert all(
            set(row) == set((*DIGEST_COLUMNS, "timestamp", "last_seen", "technique"))
            for row in rows
        )
        assert [row["url"] for row in rows] == [
            "http://target.local/item/4",
            "http://target.local/item/5",
        ]
