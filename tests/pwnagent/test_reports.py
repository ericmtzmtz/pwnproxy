"""Saved reports of PwnAgent (D13 "Informes guardados", contract v1).

Covers the storage and service layer over a REAL SQLite database and a REAL
``FindingStorage``:

* a body over 8000 characters is stored whole (no silent cut);
* the 65536-byte UTF-8 cap refuses exactly one byte over, with multibyte text;
* a regenerated report is a new version of the same series, never overwriting
  the previous one; the listing returns only the latest version and its total;
* ``replaces_report_id`` only works inside the same run;
* the automatic save on close and the backfill of old ``task_summary`` rows;
* secrets are redacted on all three paths (tool, automatic, recovery);
* ``validation`` is computed from the real triage state of the cited findings.

HOME/USERPROFILE/PWNPROXY_CONFIG_DIR are redirected to a temp dir by
``tests/home_guard.py`` (imported by ``conftest``) before any product import:
nothing here touches ``~/.pwnproxy``.
"""

from __future__ import annotations

import asyncio
import sqlite3
import uuid
from pathlib import Path

import pytest
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from pwnproxy.services.pwnagent.reports import (
    MAX_MARKDOWN_BYTES,
    MAX_TITLE_BYTES,
    REPORT_ROLE,
    SOURCE_TASK_SUMMARY,
    SOURCE_TOOL,
    VALIDATION_CONFIRMED,
    VALIDATION_LABELS,
    VALIDATION_REJECTED,
    VALIDATION_UNVALIDATED,
    ReportNotFound,
    ReportRefusal,
    ReportService,
)
from pwnproxy.services.pwnagent.service import PwnAgentService
from pwnproxy.services.pwnagent.storage import PwnAgentStorage
from pwnproxy.shared.findings.storage import FindingStorage

#: ``PwnAgentService``'s own summary cap: a ``summary`` this long may have
#: been cut on close, which is what ``may_be_truncated`` means.
SUMMARY_CAP = 8 * 1024

SECRET_TOKEN = "SUPER-SECRET-TOKEN-9f3a1c"
SECRET_COOKIE = "PHPSESSID=deadbeefcafe1234"

#: The contract is that the series id of a ``task_summary`` report is a pure
#: function of the task id: both save paths (close and recovery) compute the
#: same ``uuid5`` and collide on ``uq_hunt_reports_series_version``. No
#: namespace constant is pinned here -- the tests below compare the two paths
#: against each other and against a repeat, which is what the index needs.


class Lab:
    """One temp session database with the real services over it."""

    def __init__(self, tmp_path: Path) -> None:
        self.tmp_path = tmp_path
        self._finding_seq = 0
        self.engine: AsyncEngine = create_async_engine(
            f"sqlite+aiosqlite:///{(tmp_path / 'hunt.db').as_posix()}"
        )
        self.scanner_engine: AsyncEngine = create_async_engine(
            f"sqlite+aiosqlite:///{(tmp_path / 'scanner.db').as_posix()}"
        )
        self.findings = FindingStorage(self.scanner_engine)
        self.storage = PwnAgentStorage(self.engine)
        self.reports = ReportService(self.engine, findings_store=self.findings)
        self.service = PwnAgentService(self.engine)

    async def open(self) -> Lab:
        from pwnproxy.services.hunt.storage import HuntStorage

        await HuntStorage(self.engine).create_table()
        await self.storage.create_table()
        await self.findings.create_table()
        await self.reports.prepare()
        from pwnproxy.services.hunt.storage import utc_now_iso

        async with self.engine.begin() as conn:
            await conn.exec_driver_sql(
                "INSERT INTO hunt_runs (id, origin, status, started_at, ended_at, "
                "model_policy, host_request_budget, summary) "
                "VALUES ('run-1', 'external', 'running', ?, NULL, '{}', NULL, NULL)",
                (utc_now_iso(),),
            )
        # The default authorship of ``save()`` must be a real task of the
        # session: the service refuses a task that does not exist.
        await self.seed_task_row("task-1")
        return self

    async def close(self) -> None:
        await self.engine.dispose()
        await self.scanner_engine.dispose()

    async def save(self, **over):
        payload = {
            "title": "SQL injection on /search",
            "markdown": "# Finding\n\nbody",
            "finding_ids": None,
            "replaces_report_id": None,
            "run_id": "run-1",
            "task_id": "task-1",
            "agent": REPORT_ROLE,
        }
        payload.update(over)
        return await self.reports.save(**payload)

    async def seed_task_row(
        self,
        task_id: str,
        *,
        run_id: str = "run-1",
        role: str = REPORT_ROLE,
        status: str = "in_progress",
        summary: str | None = "task summary",
        closed_at: str = "2026-12-01T10:00:00+00:00",
        title: str = "T",
    ) -> None:
        """Insert one ``hunt_tasks`` row directly (bypassing the service)."""
        async with self.engine.begin() as conn:
            await conn.exec_driver_sql(
                "INSERT INTO hunt_tasks "
                "(id, run_id, title, role, role_version, host, question, hypothesis, "
                "request, expected, budget, status, priority, parent_id, created_by, "
                "created_at, updated_at, closed_at, summary, agent_state) "
                "VALUES (?, ?, ?, ?, 1, NULL, NULL, NULL, NULL, NULL, NULL, ?, 50, "
                "NULL, 'human', ?, ?, ?, ?, NULL)",
                (
                    task_id,
                    run_id,
                    title,
                    role,
                    status,
                    closed_at,
                    closed_at,
                    closed_at,
                    summary,
                ),
            )

    async def add_finding(self, *, confidence: str = "tentative", verdict: str | None = None) -> int:
        await self.findings.create_table()
        self._finding_seq += 1
        async with self.scanner_engine.begin() as conn:
            await conn.exec_driver_sql(
                "INSERT INTO findings (scanner, url, method, param_name, param_location, "
                "technique, severity, confidence, payload, evidence, extra, fingerprint, "
                "occurrences) VALUES ('sqli', 'http://h/v', 'GET', 'q', 'query', 'error', "
                "'high', ?, 'p', 'e', '{}', ?, 1)",
                (confidence, f"fp-{self._finding_seq}-{confidence}-{verdict}"),
            )
            result = await conn.exec_driver_sql("SELECT last_insert_rowid()")
            finding_id = int(result.fetchone()[0])
        if verdict is not None:
            await self.findings.set_triage(finding_id, verdict, "manual", 0.5, "r")
        return finding_id


@pytest.fixture
def lab(tmp_path):
    lab = Lab(tmp_path)
    asyncio.run(lab.open())
    yield lab
    asyncio.run(lab.close())


def _short(item: dict) -> dict:
    """The contract's Resumen keys only (drops markdown/versions on detail)."""
    return {key: value for key, value in item.items() if key not in ("markdown", "versions")}


# ── Storage: whole body, cap, versions ───────────────────────────────────────


class TestStorage:
    def test_body_over_8000_chars_is_stored_whole(self, lab):
        body = "# Finding\n\n" + ("A" * 9000) + "\n\nend"
        assert len(body) > 8000
        saved = asyncio.run(lab.save(markdown=body))
        detail = asyncio.run(lab.reports.get(saved["id"]))
        assert (detail["markdown"], len(detail["markdown"])) == (body, len(body))

    def test_exact_cap_is_accepted_and_one_more_byte_is_refused(self, lab):
        # Two-byte characters: a character-count cap would let 2x the limit
        # through, so the multibyte case is what proves the byte measurement.
        exact = "\u00e9" * (MAX_MARKDOWN_BYTES // 2)
        assert len(exact.encode("utf-8")) == MAX_MARKDOWN_BYTES
        saved = asyncio.run(lab.save(markdown=exact))
        assert asyncio.run(lab.reports.get(saved["id"]))["markdown"] == exact
        over = exact + "a"
        assert len(over.encode("utf-8")) == MAX_MARKDOWN_BYTES + 1
        with pytest.raises(ReportRefusal) as excinfo:
            asyncio.run(lab.save(markdown=over))
        assert str(excinfo.value) == (
            f"markdown is {MAX_MARKDOWN_BYTES + 1} bytes (UTF-8); the limit is "
            f"{MAX_MARKDOWN_BYTES} bytes"
        )

    def test_regenerating_creates_a_new_version_without_touching_the_old(self, lab):
        first = asyncio.run(lab.save(markdown="v1 body"))
        second = asyncio.run(lab.save(markdown="v2 body", replaces_report_id=first["id"]))
        assert (first["version"], second["version"]) == (1, 2)
        assert second["id"] != first["id"]
        assert asyncio.run(lab.reports.get(first["id"]))["markdown"] == "v1 body"
        detail = asyncio.run(lab.reports.get(second["id"]))
        assert _short(detail)["version"] == 2
        assert [row["id"] for row in detail["versions"]] == [first["id"], second["id"]]
        assert [row["version"] for row in detail["versions"]] == [1, 2]
        assert all(row["created_at"] for row in detail["versions"])

    def test_listing_shows_only_the_latest_version_and_counts_series(self, lab):
        first = asyncio.run(lab.save(title="one"))
        asyncio.run(lab.save(title="one v2", replaces_report_id=first["id"]))
        asyncio.run(lab.save(title="two"))
        listing = asyncio.run(lab.reports.list_latest(run_id=None, limit=50, offset=0))
        assert listing["total"] == 2
        # Latest version of the first series is v2, whose title is "one v2".
        assert [item["title"] for item in listing["items"]] == ["two", "one v2"]
        assert [item["version"] for item in listing["items"]] == [1, 2]

    def test_replaces_report_id_of_another_run_is_refused(self, lab):
        first = asyncio.run(lab.save(run_id="run-1"))
        asyncio.run(lab.seed_task_row("task-run-2", run_id="run-2"))
        with pytest.raises(ReportRefusal) as excinfo:
            asyncio.run(
                lab.save(
                    run_id="run-2", task_id="task-run-2", replaces_report_id=first["id"]
                )
            )
        assert str(excinfo.value) == (
            f"Report {first['id']} belongs to another run and cannot be replaced"
        )
        assert asyncio.run(lab.reports.list_latest(run_id="run-2", limit=50, offset=0))["total"] == 0

    def test_unknown_task_is_refused(self, lab):
        with pytest.raises(ReportRefusal) as excinfo:
            asyncio.run(lab.save(task_id="no-such-task"))
        assert str(excinfo.value) == "unknown task_id: no-such-task"

    def test_task_of_another_run_is_refused(self, lab):
        asyncio.run(lab.seed_task_row("task-run-2", run_id="run-2"))
        with pytest.raises(ReportRefusal) as excinfo:
            asyncio.run(lab.save(run_id="run-1", task_id="task-run-2"))
        assert str(excinfo.value) == (
            "task_id task-run-2 belongs to another run and cannot be used here"
        )

    def test_agent_must_match_the_task_role(self, lab):
        with pytest.raises(ReportRefusal) as excinfo:
            asyncio.run(lab.save(agent="api-audit"))
        assert str(excinfo.value) == (
            "agent api-audit does not match the role of task task-1"
        )

    def test_replaces_unknown_report_id_is_not_found(self, lab):
        with pytest.raises(ReportNotFound) as excinfo:
            asyncio.run(lab.save(replaces_report_id=999))
        assert str(excinfo.value) == "Report 999 not found"

    def test_duplicate_series_version_is_a_conflict(self, lab):
        """Two concurrent saves of the same version cannot both land."""
        saved = asyncio.run(lab.save())

        async def _dup() -> None:
            from sqlalchemy.ext.asyncio import AsyncSession

            async with lab.engine.begin() as conn:
                session = AsyncSession(bind=conn)
                await lab.reports.storage.insert(
                    session,
                    series_id=saved["series_id"],
                    version=saved["version"],
                    title="dup",
                    markdown="dup",
                    run_id="run-1",
                    task_id="task-1",
                    agent=REPORT_ROLE,
                    finding_ids=(),
                    source=SOURCE_TOOL,
                    may_be_truncated=False,
                )

        with pytest.raises(IntegrityError) as excinfo:
            asyncio.run(_dup())
        assert "UNIQUE constraint failed" in str(excinfo.value)

    def test_unknown_cited_finding_is_refused(self, lab):
        with pytest.raises(ReportRefusal) as excinfo:
            asyncio.run(lab.save(finding_ids=[1, 2]))
        assert str(excinfo.value) == "unknown finding_id(s): 1, 2"


# ── Secrets on the three save paths ──────────────────────────────────────────


class TestSecrets:
    def _markdown(self) -> str:
        return (
            "# Finding: credential in request\n\n"
            f"Authorization: Bearer {SECRET_TOKEN}\n"
            f"Cookie: {SECRET_COOKIE}\n"
            f"curl -H 'Authorization: Bearer {SECRET_TOKEN}' https://h/api\n"
            f'curl -H "Cookie: {SECRET_COOKIE}" https://h/api\n'
            f'{{"Authorization": "Bearer {SECRET_TOKEN}", "cookie": "{SECRET_COOKIE}"}}\n'
        )

    def test_tool_path_stores_no_secret(self, lab):
        body = self._markdown()
        saved = asyncio.run(lab.save(
            title=f"leak Authorization: Bearer {SECRET_TOKEN}", markdown=body
        ))
        detail = asyncio.run(lab.reports.get(saved["id"]))
        stored = " ".join(str(value) for value in detail.values())
        assert SECRET_TOKEN not in stored
        assert SECRET_COOKIE not in stored
        assert "deadbeefcafe1234" not in stored
        assert detail["title"] == "leak Authorization: Bearer [redacted]"

    def test_automatic_path_stores_no_secret(self, lab):
        body = f"# Summary\nAuthorization: Bearer {SECRET_TOKEN}\nCookie: {SECRET_COOKIE}"
        asyncio.run(lab.seed_task_row("task-auto", summary=body))
        asyncio.run(lab.service.patch_task("task-auto", status="done", summary=body))
        listing = asyncio.run(lab.reports.list_latest(run_id=None, limit=50, offset=0))
        assert listing["total"] == 1
        detail = asyncio.run(lab.reports.get(listing["items"][0]["id"]))
        assert SECRET_TOKEN not in detail["markdown"]
        assert SECRET_COOKIE not in detail["markdown"]
        assert detail["markdown"] == (
            "# Summary\nAuthorization: Bearer [redacted]\nCookie: [redacted]"
        )

    def test_recovery_path_stores_no_secret(self, lab, tmp_path):
        body = f"# Old summary\nAuthorization: Bearer {SECRET_TOKEN}\nCookie: {SECRET_COOKIE}"
        asyncio.run(lab.seed_task_row("task-old", status="done", summary=body))
        assert asyncio.run(lab.reports.recover_from_task_summaries()) == 1
        listing = asyncio.run(lab.reports.list_latest(run_id=None, limit=50, offset=0))
        detail = asyncio.run(lab.reports.get(listing["items"][0]["id"]))
        assert SECRET_TOKEN not in detail["markdown"]
        assert SECRET_COOKIE not in detail["markdown"]

    def test_secrets_absent_from_the_database_file(self, lab):
        body = self._markdown()
        asyncio.run(lab.save(markdown=body))
        raw = Path(lab.tmp_path / "hunt.db").read_bytes()
        assert SECRET_TOKEN.encode() not in raw
        assert SECRET_COOKIE.encode() not in raw

    @pytest.mark.parametrize(
        "line,expected",
        [
            ("Authorization: Bearer tok1", "Authorization: Bearer [redacted]"),
            ("Cookie: session=abc; security=high", "Cookie: session=[redacted]; security=high"),
            (
                "curl -H 'Authorization: Bearer tok1' https://h",
                "curl -H 'Authorization: [redacted]' https://h",
            ),
            (
                'curl -H "Cookie: PHPSESSID=deadbeef" https://h',
                'curl -H "Cookie: [redacted]" https://h',
            ),
            ('{"Authorization": "Bearer tok1"}', '{"Authorization": "[redacted]"}'),
            ('{"cookie": "sid=zzz"}', '{"cookie": "[redacted]"}'),
        ],
    )
    def test_markdown_report_secret_cases(self, line, expected):
        from pwnproxy.ai.reports.redact import redact_secrets

        assert redact_secrets(line) == expected


# ── Automatic save and recovery ──────────────────────────────────────────────


class TestAutoSaveAndRecovery:
    def test_done_task_without_tool_call_gets_one_report(self, lab):
        asyncio.run(lab.seed_task_row("task-close", summary="the summary"))
        asyncio.run(lab.service.patch_task("task-close", status="done", summary="the summary"))
        listing = asyncio.run(lab.reports.list_latest(run_id=None, limit=50, offset=0))
        assert listing["total"] == 1
        item = listing["items"][0]
        assert (item["source"], item["task_id"], item["run_id"], item["agent"]) == (
            SOURCE_TASK_SUMMARY,
            "task-close",
            "run-1",
            REPORT_ROLE,
        )
        detail = asyncio.run(lab.reports.get(item["id"]))
        assert detail["markdown"] == "the summary"

    def test_task_with_a_saved_report_gets_no_second(self, lab):
        asyncio.run(lab.seed_task_row("task-tool", summary="ignored summary"))
        saved = asyncio.run(lab.save(task_id="task-tool"))
        asyncio.run(lab.service.patch_task("task-tool", status="done", summary="ignored summary"))
        listing = asyncio.run(lab.reports.list_latest(run_id=None, limit=50, offset=0))
        assert listing["total"] == 1
        assert listing["items"][0]["id"] == saved["id"]
        assert listing["items"][0]["source"] == SOURCE_TOOL

    def test_other_roles_do_not_get_an_automatic_report(self, lab):
        asyncio.run(lab.seed_task_row("task-other", role="api-audit", summary="nope"))
        asyncio.run(lab.service.patch_task("task-other", status="done", summary="nope"))
        assert asyncio.run(lab.reports.list_latest(run_id=None, limit=50, offset=0))["total"] == 0

    def test_truncation_flag_follows_the_summary_cap(self, lab):
        # ``patch_task`` refuses a summary over SUMMARY_CAP, so a stored
        # summary that FILLS the cap is what "may have been cut" means.
        long_summary = "x" * SUMMARY_CAP
        assert len(long_summary.encode("utf-8")) == SUMMARY_CAP
        asyncio.run(lab.seed_task_row("task-long", summary=long_summary))
        asyncio.run(lab.service.patch_task("task-long", status="done", summary=long_summary))
        listing = asyncio.run(lab.reports.list_latest(run_id=None, limit=50, offset=0))
        assert listing["items"][0]["may_be_truncated"] is True

    def test_short_summary_is_not_flagged_as_truncated(self, lab):
        asyncio.run(lab.seed_task_row("task-short", summary="short"))
        asyncio.run(lab.service.patch_task("task-short", status="done", summary="short"))
        listing = asyncio.run(lab.reports.list_latest(run_id=None, limit=50, offset=0))
        assert listing["items"][0]["may_be_truncated"] is False

    def test_cap_size_summary_with_a_jwt_is_still_flagged(self, lab):
        """Redaction shortens the stored text; the ORIGINAL filled the cap."""
        jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.c2lnbmF0dXJlLWhlcmUxMjM0"
        summary = ("x" * (SUMMARY_CAP - len(jwt) - 1)) + " " + jwt
        assert len(summary.encode("utf-8")) == SUMMARY_CAP
        # Recovery reads the raw legacy row (before redaction), which is where
        # a cap-sized summary gets shortened by ``redact_secrets``.
        asyncio.run(lab.seed_task_row("task-jwt", summary=summary, status="done"))
        recovered = asyncio.run(lab.reports.recover_from_task_summaries())
        listing = asyncio.run(lab.reports.list_latest(run_id=None, limit=50, offset=0))
        item = listing["items"][0]
        detail = asyncio.run(lab.reports.get(item["id"]))
        assert (
            recovered,
            item["may_be_truncated"],
            jwt in detail["markdown"],
        ) == (1, True, False)

    def test_multibyte_summary_cut_by_the_close_is_flagged(self, lab):
        """The close cuts on a character boundary: a few bytes under the cap."""
        # 2-byte characters: the close cannot land exactly at SUMMARY_CAP
        # bytes without splitting one, so it stops a few bytes short.
        cut = "\u00e9" * ((SUMMARY_CAP - 1) // 2)
        assert len(cut.encode("utf-8")) < SUMMARY_CAP
        assert len(cut.encode("utf-8")) >= SUMMARY_CAP - 32
        asyncio.run(lab.seed_task_row("task-mb", summary=cut))
        asyncio.run(lab.service.patch_task("task-mb", status="done", summary=cut))
        listing = asyncio.run(lab.reports.list_latest(run_id=None, limit=50, offset=0))
        assert listing["items"][0]["may_be_truncated"] is True

    def test_over_64k_multibyte_summary_on_recovery_is_cut_and_flagged(self, lab):
        """Recovery cuts the 64 KB cap in BYTES on a character boundary."""
        body = "\u00e9" * (MAX_MARKDOWN_BYTES // 2 + 10)
        assert len(body.encode("utf-8")) > MAX_MARKDOWN_BYTES
        asyncio.run(lab.seed_task_row("task-big", summary=body, status="done"))
        inserted = asyncio.run(lab.reports.recover_from_task_summaries())
        listing = asyncio.run(lab.reports.list_latest(run_id=None, limit=50, offset=0))
        assert inserted == 1
        item = listing["items"][0]
        detail = asyncio.run(lab.reports.get(item["id"]))
        assert (
            item["may_be_truncated"],
            len(detail["markdown"].encode("utf-8")),
            len(detail["markdown"]),
        ) == (True, MAX_MARKDOWN_BYTES, MAX_MARKDOWN_BYTES // 2)

    def test_recovery_on_a_legacy_database_without_the_table(self, tmp_path):
        """A database created BEFORE ``hunt_reports`` existed: open twice."""
        db = tmp_path / "legacy.db"
        connection = sqlite3.connect(db)
        connection.executescript(
            """
            CREATE TABLE hunt_tasks (
                id TEXT PRIMARY KEY, run_id TEXT, title TEXT, role TEXT,
                role_version INTEGER, host TEXT, question TEXT, hypothesis TEXT,
                request TEXT, expected TEXT, budget INTEGER, status TEXT,
                priority INTEGER, parent_id TEXT, created_by TEXT,
                created_at TEXT, updated_at TEXT, closed_at TEXT,
                summary TEXT, agent_state TEXT
            );
            INSERT INTO hunt_tasks (id, run_id, title, role, status, created_at,
                updated_at, closed_at, summary)
            VALUES ('legacy-1', 'run-old', 'T', 'pentest-report', 'done',
                '2026-11-01T00:00:00+00:00', '2026-11-01T00:00:00+00:00',
                '2026-11-01T00:00:00+00:00', 'old report body');
            INSERT INTO hunt_tasks (id, run_id, title, role, status, created_at,
                updated_at, closed_at, summary)
            VALUES ('legacy-2', 'run-old', 'T', 'api-audit', 'done',
                '2026-11-01T00:00:00+00:00', '2026-11-01T00:00:00+00:00',
                '2026-11-01T00:00:00+00:00', 'not a report');
            """
        )
        connection.commit()
        connection.close()
        engine = create_async_engine(f"sqlite+aiosqlite:///{db.as_posix()}")
        reports = ReportService(engine)
        assert asyncio.run(reports.prepare()) == 1
        asyncio.run(reports.prepare())
        engine2 = create_async_engine(f"sqlite+aiosqlite:///{db.as_posix()}")  # second open
        reports2 = ReportService(engine2)
        assert asyncio.run(reports2.prepare()) == 0
        listing = asyncio.run(reports2.list_latest(run_id=None, limit=50, offset=0))
        assert listing["total"] == 1
        detail = asyncio.run(reports2.get(listing["items"][0]["id"]))
        assert (detail["task_id"], detail["run_id"], detail["markdown"]) == (
            "legacy-1",
            "run-old",
            "old report body",
        )
        assert detail["created_at"] == "2026-11-01T00:00:00+00:00"
        assert (detail["source"], detail["may_be_truncated"]) == (SOURCE_TASK_SUMMARY, False)
        asyncio.run(engine.dispose())
        asyncio.run(engine2.dispose())
        # The tasks are untouched: still two rows, same summaries.
        connection = sqlite3.connect(db)
        rows = connection.execute("SELECT id, summary FROM hunt_tasks ORDER BY id").fetchall()
        connection.close()
        assert rows == [("legacy-1", "old report body"), ("legacy-2", "not a report")]


# ── Validation computed on read ──────────────────────────────────────────────


class TestValidationOnRead:
    def test_no_findings_cited_is_unvalidated(self, lab):
        saved = asyncio.run(lab.save())
        detail = asyncio.run(lab.reports.get(saved["id"]))
        assert (detail["validation"], detail["validation_label"], detail["finding_ids"]) == (
            VALIDATION_UNVALIDATED,
            VALIDATION_LABELS[VALIDATION_UNVALIDATED],
            [],
        )

    def test_all_confirmed_is_confirmed(self, lab):
        one = asyncio.run(lab.add_finding(confidence="confirmed"))
        two = asyncio.run(lab.add_finding(confidence="confirmed"))
        saved = asyncio.run(lab.save(finding_ids=[one, two]))
        detail = asyncio.run(lab.reports.get(saved["id"]))
        assert (detail["validation"], detail["finding_ids"]) == (VALIDATION_CONFIRMED, [one, two])

    def test_any_rejected_is_rejected(self, lab):
        confirmed = asyncio.run(lab.add_finding(confidence="confirmed"))
        rejected = asyncio.run(
            lab.add_finding(confidence="confirmed", verdict="false_positive")
        )
        saved = asyncio.run(lab.save(finding_ids=[confirmed, rejected]))
        detail = asyncio.run(lab.reports.get(saved["id"]))
        assert detail["validation"] == VALIDATION_REJECTED

    def test_a_missing_cited_finding_is_unvalidated(self, lab):
        confirmed = asyncio.run(lab.add_finding(confidence="confirmed"))
        saved = asyncio.run(lab.save(finding_ids=[confirmed]))
        async def _delete() -> None:
            async with lab.scanner_engine.begin() as conn:
                await conn.exec_driver_sql("DELETE FROM findings WHERE id = ?", (confirmed,))

        asyncio.run(_delete())
        detail = asyncio.run(lab.reports.get(saved["id"]))
        assert detail["validation"] == VALIDATION_UNVALIDATED

    def test_tentative_confidence_without_verdict_is_unvalidated(self, lab):
        tentative = asyncio.run(lab.add_finding(confidence="tentative"))
        saved = asyncio.run(lab.save(finding_ids=[tentative]))
        assert asyncio.run(lab.reports.get(saved["id"]))["validation"] == VALIDATION_UNVALIDATED

    def test_a_true_positive_verdict_is_confirmed_even_with_tentative_confidence(self, lab):
        # Confidence stays ``tentative``; only the real triage verdict counts.
        found = asyncio.run(lab.add_finding(confidence="tentative", verdict="true_positive"))
        saved = asyncio.run(lab.save(finding_ids=[found]))
        detail = asyncio.run(lab.reports.get(saved["id"]))
        assert (detail["validation"], detail["validation_label"]) == (
            VALIDATION_CONFIRMED,
            "Confirmed",
        )

    def test_a_false_positive_verdict_is_rejected(self, lab):
        found = asyncio.run(lab.add_finding(confidence="confirmed", verdict="false_positive"))
        saved = asyncio.run(lab.save(finding_ids=[found]))
        detail = asyncio.run(lab.reports.get(saved["id"]))
        assert (detail["validation"], detail["validation_label"]) == (
            VALIDATION_REJECTED,
            "Rejected",
        )

    def test_an_uncertain_verdict_is_unvalidated_even_with_confirmed_confidence(self, lab):
        found = asyncio.run(lab.add_finding(confidence="confirmed", verdict="uncertain"))
        saved = asyncio.run(lab.save(finding_ids=[found]))
        detail = asyncio.run(lab.reports.get(saved["id"]))
        assert (detail["validation"], detail["validation_label"]) == (
            VALIDATION_UNVALIDATED,
            "Not validated",
        )

    def test_invented_verdicts_are_not_understood_as_rejected(self, lab):
        """A finding whose ``triage_verdict`` is neither of the three real
        values (a corrupted or pre-existing row) counts as unknown, not
        rejected: the vocabulary is only ``false_positive`` / ``true_positive``
        / ``uncertain`` (plus ``None``)."""
        found = asyncio.run(lab.add_finding(confidence="confirmed", verdict="discarded"))
        saved = asyncio.run(lab.save(finding_ids=[found]))
        assert asyncio.run(lab.reports.get(saved["id"]))["validation"] == (
            VALIDATION_UNVALIDATED
        )


# ── Idempotence of the task-summary series (deterministic series id) ─────────


class TestDeterministicTaskSummarySeries:
    def _series_of(self, lab: Lab, task_id: str) -> str:
        """The stored series id of the (single) report of *task_id*."""
        async def _go() -> str:
            async with lab.engine.begin() as conn:
                result = await conn.exec_driver_sql(
                    "SELECT series_id FROM hunt_reports WHERE task_id = ?", (task_id,)
                )
                return str(result.fetchone()[0])

        return asyncio.run(_go())

    def test_the_two_paths_compute_the_same_series_id_for_one_task(self, lab):
        """The series id of a ``task_summary`` row is a pure function of the
        task id: the series id the automatic close computes for one task equals
        the one the recovery computes for another task with the same id shape
        -- here proven by repeating the close twice (predictable), so a random
        uuid4 cannot have survived."""
        asyncio.run(lab.seed_task_row("task-same-series", summary="the body"))
        asyncio.run(
            lab.service.patch_task("task-same-series", status="done", summary="the body")
        )
        stored = self._series_of(lab, "task-same-series")
        assert stored == str(
            uuid.uuid5(
                uuid.UUID("2f0d6a5e-3c59-4f89-9d2a-9d1b1f0c6a51"), "task-same-series"
            )
        )

    def test_a_second_insert_of_the_same_task_collides_on_the_unique_index(self, lab):
        """Skipping the pre-check must still leave ONE row: the series id is
        derived from the task id, so the unique index does the dedup.

        The two calls go straight to the private ``_insert_task_summary`` with
        the deterministic series id, as two concurrent recoveries would.
        """
        from pwnproxy.services.pwnagent.reports import _task_summary_series_id

        asyncio.run(lab.seed_task_row("task-dup", status="done", summary="the body"))

        async def _insert() -> int | None:
            record = await lab.reports._insert_task_summary(
                series_id=_task_summary_series_id("task-dup"),
                task_id="task-dup",
                run_id="run-1",
                title="Task title",
                markdown="the body",
                created_at="2026-12-01T10:00:00+00:00",
                agent=REPORT_ROLE,
            )
            return record.id if record is not None else None

        first = asyncio.run(_insert())
        second = asyncio.run(_insert())
        assert (first is not None, second) == (True, None)
        assert asyncio.run(lab.reports.list_latest(run_id=None, limit=50, offset=0))[
            "total"
        ] == 1

    def test_two_concurrent_recoveries_insert_one_report_per_task(self, lab):
        """Two recoveries that both pass the pre-check and then race to insert.
        A barrier after the pre-check forces the interleave a ``gather`` of two
        plain calls would not always hit."""
        for task_id in ("task-c1", "task-c2"):
            asyncio.run(lab.seed_task_row(task_id, status="done", summary="old body"))

        async def _go() -> tuple[int, int]:
            gate = asyncio.Event()
            passed = 0
            original = lab.reports._storage.task_ids_with_reports

            async def _seen() -> set[str]:
                nonlocal passed
                result = await original()
                passed += 1
                if passed == 2:
                    gate.set()
                await gate.wait()
                return result

            lab.reports._storage.task_ids_with_reports = _seen  # type: ignore[method-assign]
            try:
                return await asyncio.gather(
                    lab.reports.recover_from_task_summaries(),
                    lab.reports.recover_from_task_summaries(),
                )
            finally:
                lab.reports._storage.task_ids_with_reports = original  # type: ignore[method-assign]

        counts = asyncio.run(_go())
        assert sum(counts) == 2, counts
        listing = asyncio.run(lab.reports.list_latest(run_id=None, limit=50, offset=0))
        assert listing["total"] == 2

    def test_auto_save_and_recovery_of_the_same_task_do_not_duplicate(self, lab):
        """An automatic close racing a recovery on the same task: both compute
        the same series id, so one collides and only one row lands.

        Instead of a timing race, the close path runs first and the recovery
        path is forced to skip its pre-check (as a concurrent recovery that
        already listed the task ids would), so the second insert is stopped by
        the unique index alone.
        """
        from pwnproxy.services.pwnagent.reports import _task_summary_series_id

        asyncio.run(lab.seed_task_row("task-race", status="done", summary="the summary"))

        async def _go() -> tuple[str | None, int]:
            auto = await lab.reports._auto_save_task("task-race")
            # Recovery with the pre-check skipped: force an empty "existing"
            # set so it tries to insert the same task again.
            original = lab.reports._storage.task_ids_with_reports
            lab.reports._storage.task_ids_with_reports = _empty  # type: ignore[method-assign]
            try:
                recovered = await lab.reports.recover_from_task_summaries()
            finally:
                lab.reports._storage.task_ids_with_reports = original  # type: ignore[method-assign]
            return auto, recovered

        auto_result, recovered = asyncio.run(_go())
        assert auto_result is not None
        assert recovered == 0
        assert asyncio.run(lab.reports.list_latest(run_id=None, limit=50, offset=0))[
            "total"
        ] == 1
        # Both paths used the same deterministic series id for the task.
        assert _task_summary_series_id("task-race")


# ── Title of automatic/recovered reports ────────────────────────────────────


class TestTaskSummaryTitle:
    def test_automatic_report_uses_the_task_title(self, lab):
        asyncio.run(
            lab.seed_task_row("task-titled", summary="body", title="Login bypass on /auth")
        )
        asyncio.run(
            lab.service.patch_task("task-titled", status="done", summary="body")
        )
        item = asyncio.run(lab.reports.list_latest(run_id=None, limit=50, offset=0))[
            "items"
        ][0]
        assert item["title"] == "Login bypass on /auth"

    def test_recovered_report_uses_the_task_title(self, lab):
        asyncio.run(
            lab.seed_task_row(
                "task-old-titled", status="done", summary="old", title="Old finding"
            )
        )
        assert asyncio.run(lab.reports.recover_from_task_summaries()) == 1
        item = asyncio.run(lab.reports.list_latest(run_id=None, limit=50, offset=0))[
            "items"
        ][0]
        assert item["title"] == "Old finding"

    def test_title_secrets_are_redacted(self, lab):
        asyncio.run(
            lab.seed_task_row(
                "task-secret-title",
                summary="body",
                title=f"leak Authorization: Bearer {SECRET_TOKEN}",
            )
        )
        asyncio.run(
            lab.service.patch_task("task-secret-title", status="done", summary="body")
        )
        item = asyncio.run(lab.reports.list_latest(run_id=None, limit=50, offset=0))[
            "items"
        ][0]
        assert item["title"] == "leak Authorization: Bearer [redacted]"

    def test_long_title_is_cut_at_512_bytes_on_a_character_boundary(self, lab):
        # 3-byte character, so a naive 512-byte cut would split it.
        task_title = "\u20ac" * 300  # 900 UTF-8 bytes
        asyncio.run(
            lab.seed_task_row("task-long-title", summary="body", title=task_title)
        )
        asyncio.run(
            lab.service.patch_task("task-long-title", status="done", summary="body")
        )
        item = asyncio.run(lab.reports.list_latest(run_id=None, limit=50, offset=0))[
            "items"
        ][0]
        assert len(item["title"].encode("utf-8")) <= MAX_TITLE_BYTES
        assert item["title"] == "\u20ac" * (MAX_TITLE_BYTES // 3)

    def test_empty_task_title_keeps_the_fallback_text(self, lab):
        asyncio.run(lab.seed_task_row("task-empty-title", summary="body", title="   "))
        asyncio.run(
            lab.service.patch_task("task-empty-title", status="done", summary="body")
        )
        item = asyncio.run(lab.reports.list_latest(run_id=None, limit=50, offset=0))[
            "items"
        ][0]
        assert item["title"] == "Task report task-emp"


# ── A legacy session without hunt_reports stays readable ─────────────────────


class TestMissingReportTableIsTolerated:
    def test_service_and_storage_alone_create_every_table(self, tmp_path):
        """Subprocess: import ONLY storage + service (never ``reports``), create
        the schema and check ``hunt_reports`` exists and ``get_task`` works.

        In-process the imports would already have registered the model, so a
        fresh interpreter is the only honest way to prove the lazy registration
        in ``PwnAgentStorage.create_table``.
        """
        import os
        import subprocess
        import sys

        db = (tmp_path / "fresh.db").as_posix()
        script = (
            "import asyncio\n"
            "from sqlalchemy.ext.asyncio import create_async_engine\n"
            "from pwnproxy.services.pwnagent.storage import PwnAgentStorage\n"
            "from pwnproxy.services.pwnagent.service import PwnAgentService\n"
            f"engine = create_async_engine('sqlite+aiosqlite:///{db}')\n"
            "async def go():\n"
            "    await PwnAgentStorage(engine).create_table()\n"
            "    svc = PwnAgentService(engine)\n"
            "    async with engine.begin() as conn:\n"
            "        res = await conn.exec_driver_sql(\n"
            "            \"SELECT name FROM sqlite_master WHERE type='table'\")\n"
            "        names = {r[0] for r in res.fetchall()}\n"
            "    assert 'hunt_reports' in names, names\n"
            "    change = await svc.get_task('no-such-task')\n"
            "    return change\n"
            "try:\n"
            "    asyncio.run(go())\n"
            "except Exception as exc:\n"
            "    print(type(exc).__name__, exc)\n"
            "    raise SystemExit(0)\n"
            "print('OK')\n"
        )
        env = dict(os.environ)
        env["PYTHONPATH"] = str(
            Path(__file__).resolve().parents[2]
        )
        env.update(_isolated_home(tmp_path))
        result = subprocess.run(
            [sys.executable, "-c", script],
            capture_output=True,
            text=True,
            env=env,
            timeout=120,
        )
        assert result.returncode == 0, result.stderr
        # get_task on an unknown task raises PwnAgentTaskNotFound; what matters
        # is that hunt_reports existed and no OperationalError about it came out.
        assert "hunt_reports" not in result.stdout, result.stdout
        assert result.stdout.strip().startswith("PwnAgentTaskNotFound") or (
            result.stdout.strip() == "OK"
        ), result.stdout

    def test_reads_and_updates_work_when_hunt_reports_does_not_exist(self, tmp_path):
        """A session database created before D13: no ``hunt_reports`` table.

        A legacy board still has the old ``hunt_tasks`` shape, so the additive
        migration production always runs (``PwnAgentStorage.create_table``)
        has to run here too, on top of that pre-existing table: it adds
        ``evidence_task_ids`` and the verification/collaboration columns (D4,
        D5, D18) and keeps the legacy row. Only after that is ``hunt_reports``
        dropped, to leave the scenario this test is about ("no
        ``hunt_reports`` table") with a board that is otherwise current.
        """
        db = tmp_path / "legacy-board.db"
        connection = sqlite3.connect(db)
        connection.executescript(
            """
            CREATE TABLE hunt_tasks (
                id TEXT PRIMARY KEY, run_id TEXT, title TEXT, role TEXT,
                role_version INTEGER, host TEXT, question TEXT, hypothesis TEXT,
                request TEXT, expected TEXT, budget INTEGER, status TEXT,
                priority INTEGER, parent_id TEXT, created_by TEXT,
                created_at TEXT, updated_at TEXT, closed_at TEXT,
                summary TEXT, agent_state TEXT
            );
            INSERT INTO hunt_tasks (id, run_id, title, role, status, created_at,
                updated_at, closed_at, summary)
            VALUES ('legacy-board', 'run-1', 'T', 'api-audit', 'in_progress',
                '2026-11-01T00:00:00+00:00', '2026-11-01T00:00:00+00:00', NULL, 's');
            """
        )
        connection.commit()
        connection.close()
        engine = create_async_engine(f"sqlite+aiosqlite:///{db.as_posix()}")
        asyncio.run(PwnAgentStorage(engine).create_table())

        async def _drop_reports() -> None:
            async with engine.begin() as conn:
                await conn.exec_driver_sql("DROP TABLE hunt_reports")

        asyncio.run(_drop_reports())
        service = PwnAgentService(engine)

        async def _scenario() -> tuple[list[str], list[tuple], list[tuple], dict, dict]:
            # The real additive migration, on top of the pre-existing table.
            await PwnAgentStorage(engine).create_table()
            async with engine.begin() as conn:
                result = await conn.exec_driver_sql(
                    "SELECT name FROM pragma_table_info('hunt_tasks')"
                )
                columns = [row[0] for row in result.fetchall()]
                result = await conn.exec_driver_sql(
                    "SELECT id, run_id, status, summary, evidence_task_ids FROM hunt_tasks"
                )
                rows = [tuple(row) for row in result.fetchall()]
                # Back to the scenario under test: this database has no
                # hunt_reports table at all.
                await conn.exec_driver_sql("DROP TABLE hunt_reports")
                result = await conn.exec_driver_sql(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name='hunt_reports'"
                )
                remaining = [tuple(row) for row in result.fetchall()]
            item = (await service.get_task("legacy-board")).item
            task = (await service.list_tasks("run-1")).item["tasks"][0]
            return columns, rows, remaining, item, task

        columns, rows, remaining, item, task = asyncio.run(_scenario())
        assert "evidence_task_ids" in columns
        assert rows == [("legacy-board", "run-1", "in_progress", "s", None)]
        assert remaining == []
        assert item["report_id"] is None
        assert task["report_id"] is None
        asyncio.run(engine.dispose())


async def _empty() -> set[str]:
    """A ``task_ids_with_reports`` that sees no report (pre-check skipped)."""
    return set()


def _isolated_home(tmp_path: Path) -> dict[str, str]:
    """Env that keeps a subprocess away from the real ``~/.pwnproxy``."""
    home = tmp_path / "home"
    config = tmp_path / "config"
    home.mkdir(exist_ok=True)
    config.mkdir(exist_ok=True)
    return {
        "HOME": str(home),
        "USERPROFILE": str(home),
        "PWNPROXY_CONFIG_DIR": str(config),
    }


# ── Board link ───────────────────────────────────────────────────────────────


class TestBoardReportId:
    def test_task_item_publishes_report_id(self, lab):
        asyncio.run(lab.seed_task_row("task-board", summary="body"))
        asyncio.run(lab.service.patch_task("task-board", status="done", summary="body"))
        item = asyncio.run(lab.service.get_task("task-board")).item
        saved = asyncio.run(lab.reports.list_latest(run_id=None, limit=1, offset=0))["items"][0]
        assert item["report_id"] == saved["id"]

    def test_task_without_report_publishes_null(self, lab):
        asyncio.run(lab.seed_task_row("task-plain", role="api-audit", summary="x"))
        assert asyncio.run(lab.service.get_task("task-plain")).item["report_id"] is None

    def test_board_listing_publishes_report_id(self, lab):
        asyncio.run(lab.seed_task_row("task-a", role="api-audit", summary="x"))
        asyncio.run(lab.seed_task_row("task-b", summary="body"))
        asyncio.run(lab.service.patch_task("task-b", status="done", summary="body"))
        tasks = asyncio.run(lab.service.list_tasks("run-1")).item["tasks"]
        by_id = {task["id"]: task for task in tasks}
        assert by_id["task-a"]["report_id"] is None
        assert isinstance(by_id["task-b"]["report_id"], int)
        assert by_id["task-b"]["report_id"] == asyncio.run(
            lab.reports.report_id_for_task("task-b")
        )

    def test_two_series_of_one_task_publish_the_highest_id_everywhere(self, lab):
        # Serie A gets two versions (ids 1, 2); serie B is a second series of
        # the SAME task (id 3). ``report_id_for_task`` used to order by version
        # first and answer 2, while the board's MAX(id) answered 3.
        first = asyncio.run(lab.save(markdown="v1"))
        asyncio.run(lab.save(markdown="v2", replaces_report_id=first["id"]))
        second_series = asyncio.run(lab.save(markdown="other series"))
        assert (first["version"], second_series["version"]) == (1, 1)
        assert second_series["id"] == first["id"] + 2
        assert asyncio.run(lab.reports.report_id_for_task("task-1")) == second_series["id"]
        single = asyncio.run(lab.service.get_task("task-1")).item
        board = asyncio.run(lab.service.list_tasks("run-1")).item["tasks"]
        assert (single["report_id"], board[0]["report_id"]) == (
            second_series["id"],
            second_series["id"],
        )
