"""A session name used again never loses the previous evidence.

Rule: when a session folder is **created** and the backup folder already holds
copies of that name, the newest previous copy becomes protected (like a
``delete`` copy: it does not count for retention and is never removed
automatically) before the first copy of the new session, under the lock. Each
reuse protects one more copy. Restoring with the same name is not a creation
and continues the same history. If the previous copy cannot be protected, no
copy of the new session is made and the reason is recorded.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import shutil
import sqlite3
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.services.session import backup
from pwnproxy.services.session.backup import (
    PROTECTION_PENDING_NAME,
    REASON_INTERVAL,
    REASON_MANUAL,
    REASON_OPEN,
    BackupError,
    BackupFailedError,
    backup_session,
    list_session_copies,
    protect_previous_copies_on_creation,
    restore_session,
    status,
)
from pwnproxy.services.session.manager import SessionManager
from pwnproxy.services.session.storage import TokenStorage


def _make_session(root: Path, name: str, values: list[str] | None = None) -> Path:
    path = root / name
    path.mkdir(parents=True)
    (path / "session.json").write_text(
        json.dumps({"name": name, "last_modified": "2026-01-01T00:00:00", "version": 1}),
        encoding="utf-8",
    )
    conn = sqlite3.connect(str(path / "traffic.db"))
    try:
        conn.execute("CREATE TABLE notes (id INTEGER PRIMARY KEY, value TEXT NOT NULL)")
        conn.executemany("INSERT INTO notes (value) VALUES (?)", [(v,) for v in values or ["x"]])
        conn.commit()
    finally:
        conn.close()
    return path


def _read_notes(path: Path) -> list[str]:
    conn = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
    try:
        return [row[0] for row in conn.execute("SELECT value FROM notes ORDER BY id")]
    finally:
        conn.close()


def _overwrite_notes(session: Path, values: list[str]) -> None:
    (session / "traffic.db").unlink()
    conn = sqlite3.connect(str(session / "traffic.db"))
    try:
        conn.execute("CREATE TABLE notes (id INTEGER PRIMARY KEY, value TEXT NOT NULL)")
        conn.executemany("INSERT INTO notes (value) VALUES (?)", [(v,) for v in values])
        conn.commit()
    finally:
        conn.close()


@pytest.fixture
def home(monkeypatch, tmp_path):
    sessions = tmp_path / "data" / "sessions"
    sessions.mkdir(parents=True)
    config = tmp_path / ".pwnproxy"
    config.mkdir()
    backups = tmp_path / ".pwnproxy-backup"
    monkeypatch.setattr("pwnproxy.services.session.manager.SESSIONS_ROOT", sessions)
    monkeypatch.setattr(
        "pwnproxy.services.session.manager.LAST_SESSION_FILE", sessions / ".last_session"
    )
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(config))
    monkeypatch.setenv("PWNPROXY_BACKUP_DIR", str(backups))
    return sessions, config, backups


async def _make_manager(tmp_path: Path) -> SessionManager:
    return SessionManager(
        traffic_engine=create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'traffic_root.db'}"),
        scanner_engine=create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'scanner_root.db'}"),
        token_storage=TokenStorage(db_path=str(tmp_path / "tokens_root.db")),
    )


async def _dispose_manager(mgr: SessionManager) -> None:
    with contextlib.suppress(asyncio.CancelledError):
        await mgr.stop()
    for engine in (
        mgr.get_traffic_engine(),
        mgr.get_scanner_engine(),
        mgr.get_crawler_engine(),
        mgr.get_cartographer_engine(),
    ):
        if engine is not None:
            await engine.dispose()
    if mgr.task_store is not None:
        await mgr.task_store.dispose()
    await mgr.get_token_storage().engine.dispose()


def _create_in_new_process(sessions: Path, tmp_path: Path, name: str) -> subprocess.CompletedProcess:
    """Create a session the way the CLI does, from a fresh process."""
    script = tmp_path / "cli_create.py"
    script.write_text(
        "import asyncio, contextlib, sys\n"
        "from pathlib import Path\n"
        "from sqlalchemy.ext.asyncio import create_async_engine\n"
        "import pwnproxy.services.session.manager as m\n"
        "sessions, engines, name = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]\n"
        "m.SESSIONS_ROOT = sessions\n"
        "m.LAST_SESSION_FILE = sessions / '.last_session'\n"
        "from pwnproxy.services.session.manager import SessionManager\n"
        "from pwnproxy.services.session.storage import TokenStorage\n"
        "async def main():\n"
        "    mgr = SessionManager(\n"
        "        traffic_engine=create_async_engine(f'sqlite+aiosqlite:///{engines / \"t.db\"}'),\n"
        "        scanner_engine=create_async_engine(f'sqlite+aiosqlite:///{engines / \"s.db\"}'),\n"
        "        token_storage=TokenStorage(db_path=str(engines / 'tok.db')),\n"
        "    )\n"
        "    await mgr.create(name)\n"
        "    with contextlib.suppress(Exception):\n"
        "        await mgr.stop()\n"
        "    for engine in (mgr.get_traffic_engine(), mgr.get_scanner_engine(),\n"
        "                   mgr.get_crawler_engine(), mgr.get_cartographer_engine()):\n"
        "        if engine is not None:\n"
        "            await engine.dispose()\n"
        "    if mgr.task_store is not None:\n"
        "        await mgr.task_store.dispose()\n"
        "    await mgr.get_token_storage().engine.dispose()\n"
        "asyncio.run(main())\n",
        encoding="utf-8",
    )
    engines = tmp_path / "cli-engines"
    engines.mkdir(exist_ok=True)
    return subprocess.run(
        [sys.executable, str(script), str(sessions), str(engines), name],
        cwd=str(Path(__file__).resolve().parents[3]),
        capture_output=True,
        timeout=120,
    )


class TestCreationProtectsPreviousCopies:
    @pytest.mark.asyncio
    async def test_manager_create_protects_the_newest_previous_copy_before_the_first_new_one(
        self, home, tmp_path
    ):
        sessions, _config, _backups = home
        old = _make_session(sessions, "alpha", ["old-evidence-1"])
        backup_session(old, REASON_MANUAL, now=datetime(2026, 1, 1, 9, tzinfo=UTC))
        _overwrite_notes(old, ["old-evidence-2"])
        backup_session(old, REASON_INTERVAL, now=datetime(2026, 1, 1, 10, tzinfo=UTC))
        shutil.rmtree(old)  # the working folder was lost

        mgr = await _make_manager(tmp_path)
        try:
            await mgr.create("alpha")
            await mgr._backups.wait_pending(timeout=15)
        finally:
            await _dispose_manager(mgr)

        copies = list_session_copies("alpha")
        protected = [copy for copy in copies if copy.protected]
        assert (
            [copy.id for copy in protected],
            [copy.protected_reason for copy in protected],
            _read_notes(protected[0].path / "traffic.db") if protected else [],
            copies[0].protected,
            len(copies),
        ) == (
            ["20260101T100000Z"],
            [backup.PROTECTED_NAME_REUSED],
            ["old-evidence-2"],
            False,
            3,
        )

    def test_nothing_to_protect_creates_no_backup_folder(self, home):
        _sessions, _config, backups = home
        assert protect_previous_copies_on_creation("alpha") is None
        assert (backups / backup.SESSIONS_DIR_NAME).exists() is False


class TestRestoreContinuesTheSameHistory:
    def test_restoring_with_the_same_name_protects_nothing_and_keeps_pruning_normally(
        self, home
    ):
        sessions, _config, _backups = home
        path = _make_session(sessions, "alpha", ["old"])
        first = backup_session(path, REASON_MANUAL, now=datetime(2026, 1, 1, 8, tzinfo=UTC))
        shutil.rmtree(path)

        restored = restore_session("alpha")
        assert [copy.protected for copy in list_session_copies("alpha")] == [False]

        for index in range(1, 4):
            _overwrite_notes(restored, [f"change-{index}"])
            backup_session(
                restored, REASON_INTERVAL, now=datetime(2026, 1, 1, 9, index, tzinfo=UTC)
            )

        copies = list_session_copies("alpha")
        assert (
            [copy.protected for copy in copies],
            [copy.id for copy in copies],
            first.copy is not None and first.copy.id not in {copy.id for copy in copies},
        ) == (
            [False, False, False],
            ["20260101T090300Z", "20260101T090200Z", "20260101T090100Z"],
            True,
        )


class TestFullScenario:
    def test_over_several_days_and_reuses_with_new_processes_the_old_evidence_survives(
        self, home, tmp_path
    ):
        sessions, config, _backups = home
        # The fresh processes only create the session; automatic copies are
        # off there so this test controls the clock of every copy.
        (config / "config.toml").write_text("[backup]\nenabled = false\n", encoding="utf-8")
        # Day 1: an old "default" session with unique evidence, copied.
        old = _make_session(sessions, "default", ["old-evidence"])
        backup_session(old, REASON_INTERVAL, now=datetime(2026, 1, 1, 8, tzinfo=UTC))
        _overwrite_notes(old, ["old-evidence"])
        backup_session(old, REASON_INTERVAL, now=datetime(2026, 1, 1, 9, tzinfo=UTC))

        # The working folder is lost. A new process (the CLI) creates "default".
        shutil.rmtree(old)
        created = _create_in_new_process(sessions, tmp_path, "default")
        assert created.returncode == 0, created.stderr.decode(errors="replace")
        copies = list_session_copies("default")
        first_protected = [copy.id for copy in copies if copy.protected]
        assert first_protected == ["20260101T090000Z"]

        # The new session works for several days (injected clock): same day,
        # then later days. The protected copy is never pruned.
        new_path = sessions / "default"
        observations: list[tuple[str, list[str]]] = []
        stamp = 0
        for day in (2, 3, 4):
            for index in range(3):
                stamp += 1
                _overwrite_notes(new_path, [f"session-2-change-{stamp}"])
                backup_session(
                    new_path,
                    REASON_INTERVAL,
                    now=datetime(2026, 1, day, 10, index, tzinfo=UTC),
                )
            copies = list_session_copies("default")
            protected = [copy for copy in copies if copy.protected]
            observations.append(
                (
                    f"day{day}",
                    _read_notes(protected[0].path / "traffic.db") if protected else [],
                )
            )
        assert observations == [
            ("day2", ["old-evidence"]),
            ("day3", ["old-evidence"]),
            ("day4", ["old-evidence"]),
        ]

        # Reuse the name a second time, again from a fresh process: one more
        # copy (the newest of the second incarnation) is protected.
        shutil.rmtree(new_path)
        created = _create_in_new_process(sessions, tmp_path, "default")
        assert created.returncode == 0, created.stderr.decode(errors="replace")
        copies = list_session_copies("default")
        protected = [copy for copy in copies if copy.protected]
        assert (
            len(protected),
            [_read_notes(copy.path / "traffic.db") for copy in sorted(protected, key=lambda c: c.id)],
        ) == (2, [["old-evidence"], ["session-2-change-9"]])

        # A third incarnation keeps making copies: both protected copies stay.
        third = sessions / "default"
        for index in range(4):
            _overwrite_notes(third, [f"session-3-change-{index}"])
            backup_session(
                third, REASON_INTERVAL, now=datetime(2026, 1, 5, 10, index, tzinfo=UTC)
            )
        final = list_session_copies("default")
        protected = [copy for copy in final if copy.protected]
        assert (
            [copy.id for copy in protected],
            sorted(
                value
                for copy in protected
                for value in _read_notes(copy.path / "traffic.db")
            ),
            len([copy for copy in final if not copy.protected]),
        ) == (
            ["20260104T100200Z", "20260101T090000Z"],
            sorted(["old-evidence", "session-2-change-9"]),
            3,
        )


class TestProtectionFailure:
    def test_if_the_previous_copy_cannot_be_protected_no_new_copy_is_made_and_it_is_recorded(
        self, home, monkeypatch, tmp_path
    ):
        sessions, _config, backups = home
        old = _make_session(sessions, "alpha", ["old-evidence"])
        first = backup_session(old, REASON_MANUAL, now=datetime(2026, 1, 1, 9, tzinfo=UTC))
        shutil.rmtree(old)
        new = _make_session(sessions, "alpha", ["new-evidence"])
        original = backup.mark_manifest_protected

        def _fail(*_args, **_kwargs):
            raise BackupError("cannot rewrite manifest: disk is full")

        monkeypatch.setattr(backup, "mark_manifest_protected", _fail)
        mgr = object.__new__(SessionManager)
        mgr._protect_on_session_created(new)  # must not raise (creation never fails)
        marker = backups / backup.SESSIONS_DIR_NAME / "alpha" / PROTECTION_PENDING_NAME
        after_create = (marker.exists(), status()["last_error"])

        with pytest.raises(BackupFailedError) as exc:
            backup_session(new, REASON_OPEN, now=datetime(2026, 1, 2, 9, tzinfo=UTC))

        copies = list_session_copies("alpha")
        failed = (
            "cannot rewrite manifest" in str(exc.value),
            "cannot rewrite manifest" in str(status()["last_error"]),
            [(copy.id, copy.protected) for copy in copies],
            marker.exists(),
        )

        monkeypatch.setattr(backup, "mark_manifest_protected", original)
        result = backup_session(new, REASON_OPEN, now=datetime(2026, 1, 2, 9, tzinfo=UTC))
        copies = list_session_copies("alpha")
        recovered = (
            result.created,
            marker.exists(),
            [(copy.id, copy.protected) for copy in copies],
            first.copy is not None
            and _read_notes(next(c for c in copies if c.protected).path / "traffic.db")
            == ["old-evidence"],
        )
        assert (
            after_create[0],
            after_create[1] is not None and "cannot rewrite manifest" in after_create[1],
            failed,
            recovered,
        ) == (
            True,
            True,
            (True, True, [("20260101T090000Z", False)], True),
            (True, False, [("20260102T090000Z", False), ("20260101T090000Z", True)], True),
        )
