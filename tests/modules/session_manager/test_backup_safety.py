"""Safety fixes: the unchanged check under the lock, restore typos and leftovers.

Rules covered here:

* the ``unchanged`` comparison happens inside the session (and config) lock, so
  two copies starting together publish only one;
* restoring a name with no copies creates nothing, and a session name can never
  resolve outside ``<backup>/sessions/`` (no ``C:foo`` drive jump on Windows);
* a ``.restore-*`` folder left by a dead restore is never listed as a session,
  does not silence the start notice, and the next restore removes it (unless a
  running restore still holds its lock), after the same kind of path check.
"""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import threading
from datetime import UTC, datetime
from pathlib import Path

import pytest

from pwnproxy.services.session import backup, backup_fs
from pwnproxy.services.session.backup import (
    PROTECTION_PENDING_NAME,
    REASON_MANUAL,
    REASON_OPEN,
    RESTORE_LOCK_NAME,
    RESTORE_TEMP_PREFIX,
    SESSIONS_DIR_NAME,
    BackupRestoreError,
    backup_session,
    copy_config_if_changed,
    list_config_copies,
    list_session_copies,
    no_sessions_notice,
    protect_previous_copies_on_creation,
    restore_session,
)
from pwnproxy.services.session.backup_fs import BackupLock
from pwnproxy.services.session.manager import SessionManager
from pwnproxy.services.session.names import existing_session_path
from pwnproxy.services.session.paths import comparable_path


def _make_sqlite(path: Path, values: list[str]) -> None:
    conn = sqlite3.connect(str(path))
    try:
        conn.execute("CREATE TABLE notes (id INTEGER PRIMARY KEY, value TEXT NOT NULL)")
        conn.executemany("INSERT INTO notes (value) VALUES (?)", [(v,) for v in values])
        conn.commit()
    finally:
        conn.close()


def _make_session(root: Path, name: str, values: list[str] | None = None) -> Path:
    path = root / name
    path.mkdir(parents=True)
    (path / "session.json").write_text(
        json.dumps({"name": name, "last_modified": "2026-01-01T00:00:00", "version": 1}),
        encoding="utf-8",
    )
    _make_sqlite(path / "traffic.db", values or ["a"])
    (path / "notes.txt").write_text(f"notes of {name}", encoding="utf-8")
    return path


def _read_notes(path: Path) -> list[str]:
    conn = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
    try:
        return [row[0] for row in conn.execute("SELECT value FROM notes ORDER BY id")]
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


class TestUnchangedCheckInsideLock:
    def test_two_threads_copying_the_same_changed_session_publish_one_copy(self, home):
        sessions, _config, _backups = home
        path = _make_session(sessions, "alpha")
        moment = datetime(2026, 1, 2, 3, 0, 0, tzinfo=UTC)
        start = threading.Barrier(4)
        results: list[tuple[bool, str | None]] = []
        lock = threading.Lock()

        def _run() -> None:
            start.wait(timeout=10)
            try:
                result = backup_session(path, REASON_OPEN, now=moment)
                item = (result.created, result.skipped)
            except Exception as exc:  # recorded below; a failure fails the assert
                item = (False, f"error: {exc}")
            with lock:
                results.append(item)

        threads = [threading.Thread(target=_run) for _ in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30)

        created = [item for item in results if item[0]]
        skipped = [item for item in results if item == (False, "unchanged")]
        assert (
            len(created),
            len(skipped),
            len(results),
            [copy.id for copy in list_session_copies("alpha")],
        ) == (1, 3, 4, ["20260102T030000Z"])

    def test_two_threads_copying_the_same_changed_config_publish_one_copy(self, home):
        _sessions, config, _backups = home
        config_file = config / "config.toml"
        config_file.write_text("value = 1\n", encoding="utf-8")
        moment = datetime(2026, 1, 2, 3, 0, 0, tzinfo=UTC)
        start = threading.Barrier(2)
        results: list[tuple[bool, str | None]] = []
        lock = threading.Lock()

        def _run() -> None:
            start.wait(timeout=10)
            result = copy_config_if_changed(now=moment)
            with lock:
                results.append((result.created, result.skipped))

        threads = [threading.Thread(target=_run) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30)

        assert (
            sorted(item[0] for item in results),
            sorted(str(item[1]) for item in results),
            [copy.id for copy in list_config_copies()],
        ) == ([False, True], ["None", "unchanged"], ["20260102T030000Z"])


class TestRestoreNameChecks:
    def test_restoring_an_unknown_name_creates_no_backup_folder(self, home):
        _sessions, _config, backups = home
        with pytest.raises(BackupRestoreError) as exc:
            restore_session("typo")
        assert (
            "No backup copies found for session 'typo'" in str(exc.value),
            (backups / SESSIONS_DIR_NAME / "typo").exists(),
        ) == (True, False)

    @pytest.mark.skipif(os.name != "nt", reason="drive-relative paths are a Windows rule")
    def test_a_drive_relative_name_cannot_leave_the_backup_folder(self, home):
        sessions, _config, backups = home
        path = _make_session(sessions, "alpha")
        backup_session(path, REASON_MANUAL)
        refused: list[str] = []
        for call in (
            lambda: list_session_copies("C:alpha"),
            lambda: backup_session(path, REASON_MANUAL, session_name="C:alpha"),
            lambda: restore_session("C:alpha"),
            lambda: protect_previous_copies_on_creation("C:alpha"),
        ):
            with pytest.raises(BackupRestoreError):
                call()
            refused.append("refused")
        assert (
            len(refused),
            sorted(entry.name for entry in (backups / SESSIONS_DIR_NAME).iterdir()),
        ) == (4, ["alpha"])

    def test_a_crafted_name_never_resolves_inside_the_backup_folder(self):
        for bad in ("../x", "..\\x", "a/b", "", ".", ".."):
            with pytest.raises(BackupRestoreError):
                backup._checked_backup_session_name(bad)


class _LockHolder:
    def __init__(self, directory: Path, name: str = backup_fs.LOCK_FILE_NAME) -> None:
        self.lock = BackupLock(directory, name=name, timeout=5)
        self.ready = threading.Event()
        self.done = threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)

    def _run(self) -> None:
        self.lock.acquire()
        self.ready.set()
        self.done.wait(timeout=30)
        self.lock.release()

    def __enter__(self) -> _LockHolder:
        self.thread.start()
        assert self.ready.wait(5)
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.done.set()
        self.thread.join(5)


class TestRestoreLeftovers:
    def test_a_leftover_is_never_a_session_nor_silences_the_notice(self, home):
        sessions, _config, _backups = home
        leftover = sessions / f"{RESTORE_TEMP_PREFIX}dead1"
        leftover.mkdir()
        (leftover / (RESTORE_LOCK_NAME)).write_text("", encoding="utf-8")
        (leftover / "traffic.db").write_bytes(b"half")
        assert (SessionManager.list(), no_sessions_notice()) == ([], None)
        with pytest.raises(ValueError):
            existing_session_path(leftover.name)

    def test_a_leftover_does_not_silence_the_notice_with_copies(self, home):
        sessions, _config, _backups = home
        path = _make_session(sessions, "alpha")
        backup_session(path, REASON_MANUAL)
        shutil.rmtree(path)
        (sessions / f"{RESTORE_TEMP_PREFIX}dead1").mkdir()
        notice = no_sessions_notice()
        assert (
            notice is not None and "pwnproxy session restore alpha" in notice,
            SessionManager.list(),
        ) == (True, [])

    def test_the_next_restore_removes_the_leftover_and_skips_one_in_use(self, home):
        sessions, _config, _backups = home
        path = _make_session(sessions, "alpha", ["kept"])
        backup_session(path, REASON_MANUAL)
        shutil.rmtree(path)
        leftover = sessions / f"{RESTORE_TEMP_PREFIX}dead1"
        leftover.mkdir()
        (leftover / "traffic.db").write_bytes(b"half")
        in_use = sessions / f"{RESTORE_TEMP_PREFIX}live1"
        in_use.mkdir()
        stray = sessions / "not-a-restore"
        stray.mkdir()

        with _LockHolder(in_use, name=RESTORE_LOCK_NAME):
            restored = restore_session("alpha")
            after_first = (leftover.exists(), in_use.exists(), stray.exists())
        restore_session("alpha", as_name="beta")
        after_second = (in_use.exists(), stray.exists(), restored.is_dir())
        assert (after_first, after_second) == ((False, True, True), (False, True, True))

    def test_a_folder_that_is_not_a_restore_leftover_is_refused(self, home, tmp_path):
        sessions, _config, _backups = home
        session = _make_session(sessions, "alpha")
        stray = tmp_path / "stray"
        stray.mkdir()
        refused = 0
        for candidate in (session, sessions, stray, sessions / "not-added-yet"):
            with pytest.raises(BackupRestoreError):
                backup.removable_restore_temp(candidate, sessions)
            refused += 1
        assert (refused, session.is_dir(), stray.is_dir()) == (4, True, True)


class TestExtendedLengthPrefixComparison:
    """`Path.resolve()` on Windows can return one of two paths naming the same
    folder with the `\\\\?\\` extended-length prefix while the other has none
    (seen while the automatic open copy was still creating the session's backup
    folder during a delete). Every path guard must compare them as the same
    folder; the synthetic prefixed paths here make the comparison deterministic.
    """

    @pytest.mark.parametrize("prefixed_side", ["parent", "child"])
    def test_a_session_folder_is_accepted_when_one_side_resolves_with_the_extended_prefix(
        self, home, monkeypatch, prefixed_side
    ):
        _sessions, _config, backups = home
        sessions_dir = backups / SESSIONS_DIR_NAME
        sessions_dir.mkdir(parents=True)
        real_resolve = Path.resolve

        def fake_resolve(self: Path, strict: bool = False) -> Path:
            resolved = real_resolve(self, strict)
            prefixed = (
                self == sessions_dir
                if prefixed_side == "parent"
                else self.name == "alpha"
            )
            if prefixed:
                return Path("\\\\?\\" + str(resolved))
            return resolved

        monkeypatch.setattr(Path, "resolve", fake_resolve)
        assert (
            backup._checked_backup_session_name("alpha", backups),
            str((sessions_dir / "alpha").resolve()).startswith("\\\\?\\"),
        ) == ("alpha", prefixed_side == "child")

    def test_a_backup_folder_that_resolves_with_the_extended_prefix_is_still_refused(
        self, home, monkeypatch
    ):
        _sessions, config, _backups = home
        real_resolve = Path.resolve
        resolves: list[str] = []

        def fake_resolve(self: Path, strict: bool = False) -> Path:
            resolved = real_resolve(self, strict)
            resolves.append(str(self))
            if len(resolves) == 1:
                return Path("\\\\?\\" + str(resolved))
            return resolved

        monkeypatch.setattr(Path, "resolve", fake_resolve)
        problem = backup.backup_location_problem(config)
        assert (
            problem is not None,
            "is the same folder as" in (problem or ""),
        ) == (True, True)

    def test_a_restore_leftover_with_the_extended_prefix_is_still_removable(
        self, home, monkeypatch
    ):
        sessions, _config, _backups = home
        leftover = sessions / f"{RESTORE_TEMP_PREFIX}dead1"
        leftover.mkdir()
        real_resolve = Path.resolve

        def fake_resolve(self: Path, strict: bool = False) -> Path:
            resolved = real_resolve(self, strict)
            if self.name == leftover.name:
                return Path("\\\\?\\" + str(resolved))
            return resolved

        monkeypatch.setattr(Path, "resolve", fake_resolve)
        returned = backup.removable_restore_temp(leftover, sessions)
        assert (
            returned.name,
            comparable_path(returned),
            leftover.is_dir(),
        ) == (leftover.name, real_resolve(leftover), True)


class TestProtectionMarker:
    def test_a_pending_marker_protects_the_old_copy_before_the_new_one_is_written(self, home):
        sessions, _config, backups = home
        old = _make_session(sessions, "alpha", ["old-evidence"])
        first = backup_session(old, REASON_MANUAL, now=datetime(2026, 1, 1, 9, tzinfo=UTC))
        shutil.rmtree(old)
        new = _make_session(sessions, "alpha", ["new-evidence"])
        marker = backups.resolve() / SESSIONS_DIR_NAME / "alpha" / PROTECTION_PENDING_NAME
        marker.write_text("2026-01-02T00:00:00Z", encoding="utf-8")

        result = backup_session(new, REASON_OPEN, now=datetime(2026, 1, 2, 9, tzinfo=UTC))

        copies = list_session_copies("alpha")
        protected = [copy for copy in copies if copy.protected]
        assert (
            result.created,
            marker.exists(),
            [(copy.id, copy.protected) for copy in copies],
            [copy.id for copy in protected],
            _read_notes(protected[0].path / "traffic.db") if protected else [],
        ) == (
            True,
            False,
            [("20260102T090000Z", False), ("20260101T090000Z", True)],
            [first.copy.id if first.copy else ""],
            ["old-evidence"],
        )
