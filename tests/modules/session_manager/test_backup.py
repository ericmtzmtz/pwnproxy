"""Copies of a session: consistent, complete or absent, retained and restored.

Contract (design D2, D4, D6 and ``specs/session-backups/spec.md``):

* a database is copied with the SQLite online backup API from a read-only
  connection, while another process keeps writing, and must pass
  ``PRAGMA quick_check``; ``-wal``, ``-shm`` and ``-journal`` are never copied;
* a copy is written to ``<stamp>.partial``, the manifest is written last and
  the folder is renamed; partial folders are never listed;
* one copy per session at a time across processes and threads (an OS lock on
  the lock file, released by the OS when the owner dies; the PID inside is
  informative only and the file stays);
* free space below the estimate plus 2 GB refuses the copy and removes nothing;
* retention keeps the two newest and the newest from an earlier day; ``delete``
  copies do not count and are never removed;
* restoring never overwrites an existing session and suggests ``--as``.
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import threading
import time
from datetime import UTC, datetime
from pathlib import Path

import pytest

from pwnproxy.services.session import backup, backup_fs
from pwnproxy.services.session.backup import (
    CONFIG_COPIES_KEPT,
    CONFIG_DIR_NAME,
    REASON_DELETE,
    REASON_INTERVAL,
    REASON_MANUAL,
    REASON_OPEN,
    REASON_SWITCH,
    SESSIONS_DIR_NAME,
    BackupError,
    BackupFailedError,
    BackupLocationError,
    BackupLockedError,
    BackupRestoreError,
    backup_session,
    copy_config_if_changed,
    list_all_copies,
    list_config_copies,
    list_session_copies,
    no_sessions_notice,
    prune_copies,
    restore_config,
    restore_session,
    status,
)
from pwnproxy.services.session.backup_fs import (
    FREE_SPACE_RESERVE_BYTES,
    LOCK_FILE_NAME,
    MANIFEST_NAME,
    PARTIAL_SUFFIX,
    BackupLock,
    begin_session_copy,
    end_session_copy,
    iter_regular_files,
    read_lock_pid,
    removable_copy_path,
    session_fingerprint,
    stamp_sort_key,
    utc_stamp,
    wait_for_session_copies,
)
from pwnproxy.services.session.manager import SessionManager
from pwnproxy.services.session.paths import comparable_path


def _snapshot(path: Path) -> dict[str, bytes | None]:
    out: dict[str, bytes | None] = {}
    for entry in sorted(path.rglob("*")):
        rel = entry.relative_to(path).as_posix()
        out[rel] = entry.read_bytes() if entry.is_file() else None
    return out


def _make_sqlite(path: Path, values: list[str] | None = None) -> None:
    """Create a small database with a ``notes`` table and the given rows."""
    conn = sqlite3.connect(str(path))
    try:
        conn.execute("CREATE TABLE notes (id INTEGER PRIMARY KEY, value TEXT NOT NULL)")
        conn.executemany(
            "INSERT INTO notes (value) VALUES (?)", [(value,) for value in values or ["a", "b"]]
        )
        conn.commit()
    finally:
        conn.close()


def _read_notes(path: Path) -> list[str]:
    conn = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
    try:
        return [row[0] for row in conn.execute("SELECT value FROM notes ORDER BY id").fetchall()]
    finally:
        conn.close()


def _make_session(root: Path, name: str, *, db_rows: list[str] | None = None) -> Path:
    """A session folder with metadata, scope and a real traffic database."""
    path = root / name
    path.mkdir(parents=True)
    (path / "session.json").write_text(
        json.dumps({"name": name, "last_modified": "2026-01-01T00:00:00", "version": 1}),
        encoding="utf-8",
    )
    (path / "scope.json").write_text(
        json.dumps({"in_scope": ["http://app.test/*"], "out_of_scope": [], "enabled": True}),
        encoding="utf-8",
    )
    _make_sqlite(path / "traffic.db", db_rows)
    (path / "notes.txt").write_text(f"notes of {name}", encoding="utf-8")
    return path


@pytest.fixture
def home(monkeypatch, tmp_path):
    """Isolated sessions folder, configuration folder and sibling backup folder."""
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


def _copy_dirs(backups: Path, name: str) -> list[Path]:
    base = backups / SESSIONS_DIR_NAME / name
    if not base.is_dir():
        return []
    return sorted(
        (entry for entry in base.iterdir() if entry.is_dir() and not entry.name.endswith(PARTIAL_SUFFIX)),
        key=lambda entry: stamp_sort_key(entry.name),
    )


class TestOneCopy:
    def test_copy_contains_every_file_and_the_manifest_describes_it(self, home):
        sessions, _config, backups = home
        path = _make_session(sessions, "alpha")
        (path / "nested").mkdir()
        (path / "nested" / "cache.bin").write_bytes(b"\x00\x01\x02")

        result = backup_session(path, REASON_MANUAL, now=datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC))

        copy = result.copy
        assert copy is not None
        copied = _snapshot(copy.path)
        manifest = json.loads((copy.path / MANIFEST_NAME).read_text(encoding="utf-8"))
        observed = {
            "created": result.created,
            "id": copy.id,
            "reason": copy.reason,
            "session": copy.session,
            "created_at": copy.created_at,
            "names": sorted(copied),
            "manifest_version": manifest["version"],
            "manifest_session": manifest["session"],
            "manifest_created_at": manifest["created_at"],
            "manifest_reason": manifest["reason"],
            "manifest_fingerprint": manifest["fingerprint"],
            "manifest_total": manifest["total_bytes"],
            "total_matches_copy": manifest["total_bytes"] == copy.total_bytes,
            "sizes_match_total": sum(item["size"] for item in manifest["files"])
            == manifest["total_bytes"],
            "file_names": sorted(item["name"] for item in manifest["files"]),
            "notes": _read_notes(copy.path / "traffic.db"),
        }
        assert observed == {
            "created": True,
            "id": "20260102T030405Z",
            "reason": REASON_MANUAL,
            "session": "alpha",
            "created_at": "2026-01-02T03:04:05Z",
            "names": sorted(
                [
                    "nested",
                    "nested/cache.bin",
                    "notes.txt",
                    "scope.json",
                    "session.json",
                    "traffic.db",
                    MANIFEST_NAME,
                ]
            ),
            "manifest_version": 1,
            "manifest_session": "alpha",
            "manifest_created_at": "2026-01-02T03:04:05Z",
            "manifest_reason": REASON_MANUAL,
            "manifest_fingerprint": copy.fingerprint,
            "manifest_total": copy.total_bytes,
            "total_matches_copy": True,
            "sizes_match_total": True,
            "file_names": sorted(item["name"] for item in manifest["files"]),
            "notes": ["a", "b"],
        }

    def test_database_is_recognised_by_its_header_not_its_extension(self, home):
        sessions, _config, backups = home
        path = _make_session(sessions, "alpha")
        (path / "fake.db").write_text("not a database at all", encoding="utf-8")
        _make_sqlite(path / "map.bin", ["hidden"])

        result = backup_session(path, REASON_MANUAL)

        copy = result.copy
        assert copy is not None
        assert (
            (copy.path / "fake.db").read_text(encoding="utf-8"),
            _read_notes(copy.path / "map.bin"),
            (copy.path / "map.bin").read_bytes()[:16],
        ) == ("not a database at all", ["hidden"], b"SQLite format 3\x00")

    def test_sqlite_sidecars_and_lock_files_are_never_copied(self, home):
        sessions, _config, _backups = home
        path = _make_session(sessions, "alpha")
        for sidecar in ("ghost.db-wal", "ghost.db-shm", "ghost.db-journal"):
            (path / sidecar).write_bytes(b"sidecar")
        (path / LOCK_FILE_NAME).write_text("1\n", encoding="ascii")

        result = backup_session(path, REASON_MANUAL)

        copy = result.copy
        assert copy is not None
        assert sorted(entry.name for entry in copy.path.iterdir()) == [
            MANIFEST_NAME,
            "notes.txt",
            "scope.json",
            "session.json",
            "traffic.db",
        ]

    def test_iter_regular_files_skips_sidecars_lock_files_and_links(self, tmp_path):
        root = tmp_path / "root"
        root.mkdir()
        (root / "keep.txt").write_text("x", encoding="utf-8")
        for name in ("a.db-wal", "b.db-shm", "c.db-journal", LOCK_FILE_NAME):
            (root / name).write_bytes(b"skip")
        link = root / "link.txt"
        try:
            link.symlink_to(root / "keep.txt")
        except OSError:
            link = None  # Windows without symlink permission
        listed = [rel for rel, _path in iter_regular_files(root)]
        assert listed == ["keep.txt"]

    def test_automatic_reasons_skip_an_unchanged_session_but_manual_and_delete_never_do(self, home):
        sessions, _config, backups = home
        path = _make_session(sessions, "alpha")
        first = backup_session(path, REASON_OPEN, now=datetime(2026, 1, 2, 3, 0, 0, tzinfo=UTC))

        # A plain save only moves last_modified in session.json: not a change.
        meta = json.loads((path / "session.json").read_text(encoding="utf-8"))
        meta["last_modified"] = "2026-06-06T06:06:06"
        (path / "session.json").write_text(json.dumps(meta), encoding="utf-8")
        skipped = backup_session(path, REASON_INTERVAL, now=datetime(2026, 1, 2, 3, 5, 0, tzinfo=UTC))

        (path / "notes.txt").write_text("changed", encoding="utf-8")
        interval = backup_session(path, REASON_SWITCH, now=datetime(2026, 1, 2, 3, 10, 0, tzinfo=UTC))
        manual = backup_session(path, REASON_MANUAL, now=datetime(2026, 1, 2, 3, 11, 0, tzinfo=UTC))
        delete = backup_session(path, REASON_DELETE, now=datetime(2026, 1, 2, 3, 12, 0, tzinfo=UTC))

        assert (
            first.created,
            skipped.created,
            skipped.skipped,
            interval.created,
            manual.created,
            delete.created,
            len(list_session_copies("alpha")),
        ) == (True, False, "unchanged", True, True, True, 4)

    def test_fingerprint_changes_when_a_database_or_its_wal_changes(self, home):
        sessions, _config, _backups = home
        path = _make_session(sessions, "alpha")
        before = session_fingerprint(path)
        (path / "traffic.db").write_bytes((path / "traffic.db").read_bytes() + b"\x00")
        after_db = session_fingerprint(path)
        (path / "traffic.db-wal").write_bytes(b"wal-bytes")
        after_wal = session_fingerprint(path)
        assert (before != after_db, after_db != after_wal) == (True, True)


class TestConsistency:
    def test_copy_while_another_process_writes_flows_is_consistent_and_keeps_committed_flows(
        self, home, tmp_path
    ):
        """Scenario "Capture in progress": a second process commits flows during the copy."""
        sessions, _config, _backups = home
        path = sessions / "alpha"
        path.mkdir()
        (path / "session.json").write_text('{"name": "alpha"}', encoding="utf-8")
        db = path / "traffic.db"
        _make_sqlite(db, [f"before-{index}" for index in range(5)])
        writer_code = (
            "import pathlib, sqlite3, sys, time\n"
            "db, started, stop = sys.argv[1], sys.argv[2], sys.argv[3]\n"
            "conn = sqlite3.connect(db, timeout=10)\n"
            "conn.execute('PRAGMA journal_mode=WAL')\n"
            "conn.execute('PRAGMA busy_timeout=5000')\n"
            "index = 0\n"
            "while not pathlib.Path(stop).exists():\n"
            "    index += 1\n"
            "    conn.execute('INSERT INTO notes (value) VALUES (?)', (f'during-{index}',))\n"
            "    conn.commit()\n"
            "    pathlib.Path(started).write_text('1', encoding='utf-8')\n"
            "    time.sleep(0.002)\n"
            "conn.close()\n"
        )
        script = tmp_path / "writer.py"
        script.write_text(writer_code, encoding="utf-8")
        started = tmp_path / "writer-started"
        stop = tmp_path / "writer-stop"
        writer = subprocess.Popen([sys.executable, str(script), str(db), str(started), str(stop)])
        try:
            deadline = time.monotonic() + 15
            while not started.exists() and time.monotonic() < deadline:
                time.sleep(0.01)
            assert started.exists(), "the writer process did not start"
            result = backup_session(path, REASON_MANUAL)
        finally:
            stop.write_text("1", encoding="utf-8")
            writer.wait(timeout=15)
        copy = result.copy
        assert copy is not None
        notes = _read_notes(copy.path / "traffic.db")
        conn = sqlite3.connect(copy.path / "traffic.db")
        try:
            check = conn.execute("PRAGMA quick_check").fetchall()
        finally:
            conn.close()
        assert (
            check,
            notes[:5],
            len(notes) >= 5,
            sorted(entry.name for entry in copy.path.iterdir() if "-wal" in entry.name),
        ) == ([("ok",)], [f"before-{index}" for index in range(5)], True, [])

    def test_a_damaged_database_fails_the_copy_and_publishes_nothing(self, home):
        sessions, _config, backups = home
        path = _make_session(sessions, "alpha")
        (path / "broken.db").write_bytes(b"SQLite format 3\x00" + b"\x00" * 64)

        with pytest.raises(BackupFailedError) as exc:
            backup_session(path, REASON_MANUAL)

        dest = backups / SESSIONS_DIR_NAME / "alpha"
        assert (
            "broken.db" in str(exc.value),
            _copy_dirs(backups, "alpha"),
            [
                entry.name
                for entry in dest.iterdir()
                if entry.name != LOCK_FILE_NAME
            ]
            if dest.is_dir()
            else [],
            status()["last_error"] is not None and "broken.db" in status()["last_error"],
        ) == (True, [], [], True)

    def test_missing_session_folder_fails_cleanly(self, home):
        sessions, _config, _backups = home
        with pytest.raises(BackupFailedError) as exc:
            backup_session(sessions / "ghost", REASON_MANUAL)
        assert "does not exist" in str(exc.value)

    def test_unknown_reason_is_a_programming_error(self, home):
        sessions, _config, _backups = home
        path = _make_session(sessions, "alpha")
        with pytest.raises(ValueError):
            backup_session(path, "whenever")


class TestInterruptedCopy:
    def test_partial_folder_is_never_listed_and_is_removed_by_the_next_copy(self, home):
        sessions, _config, backups = home
        path = _make_session(sessions, "alpha")
        first = backup_session(path, REASON_MANUAL, now=datetime(2026, 1, 2, 3, 0, 0, tzinfo=UTC))
        dest = backups / SESSIONS_DIR_NAME / "alpha"
        partial = dest / "20260102T031000Z.partial"
        partial.mkdir()
        (partial / "traffic.db").write_bytes(b"half copied")
        (partial / MANIFEST_NAME).write_text(json.dumps({"version": 1}), encoding="utf-8")

        listed = list_session_copies("alpha")
        partial_before = partial.exists()
        second = backup_session(path, REASON_MANUAL, now=datetime(2026, 1, 2, 3, 20, 0, tzinfo=UTC))

        assert (
            [copy.id for copy in listed],
            listed[0].id == first.copy.id,
            partial_before,
            partial.exists(),
            second.created,
            sorted(entry.name for entry in dest.iterdir() if entry.name.endswith(PARTIAL_SUFFIX)),
        ) == ([first.copy.id], True, True, False, True, [])

    def test_a_process_killed_mid_copy_leaves_no_offerable_copy_and_blocks_nothing(self, home, tmp_path):
        """Scenario "Interrupted copy": the child takes the lock, writes a partial and dies."""
        sessions, _config, backups = home
        path = _make_session(sessions, "alpha")
        dest = backups / SESSIONS_DIR_NAME / "alpha"
        script = tmp_path / "killed.py"
        script.write_text(
            "import os, sys\n"
            "from pathlib import Path\n"
            "from pwnproxy.services.session.backup_fs import BackupLock\n"
            "dest = Path(sys.argv[1])\n"
            "stamp = sys.argv[2]\n"
            "BackupLock(dest).acquire()\n"
            "partial = dest / (stamp + '.partial')\n"
            "partial.mkdir(parents=True)\n"
            "(partial / 'traffic.db').write_bytes(b'half')\n"
            "os._exit(9)\n",
            encoding="utf-8",
        )
        child = subprocess.run(
            [sys.executable, str(script), str(dest), "20260102T030000Z"],
            cwd=str(Path(__file__).resolve().parents[3]),
            capture_output=True,
            timeout=60,
        )
        lock_file = dest / LOCK_FILE_NAME
        assert (
            child.returncode,
            (dest / "20260102T030000Z.partial").is_dir(),
            lock_file.is_file(),
            list_session_copies("alpha"),
        ) == (9, True, True, [])

        result = backup_session(path, REASON_MANUAL, now=datetime(2026, 1, 2, 3, 5, 0, tzinfo=UTC))

        assert (
            result.created,
            [copy.id for copy in list_session_copies("alpha")],
            (dest / "20260102T030000Z.partial").exists(),
            lock_file.exists(),
        ) == (True, ["20260102T030500Z"], False, True)


class _LockHolder:
    """Holds a :class:`BackupLock` in another thread until released."""

    def __init__(self, directory: Path) -> None:
        self.lock = BackupLock(directory, timeout=5)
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


class TestLock:
    def test_a_lock_file_with_a_dead_pid_and_no_holder_is_not_a_lock(self, home):
        sessions, _config, backups = home
        path = _make_session(sessions, "alpha")
        dest = backups / SESSIONS_DIR_NAME / "alpha"
        dest.mkdir(parents=True)
        (dest / LOCK_FILE_NAME).write_text("999999999\n", encoding="ascii")

        result = backup_session(path, REASON_MANUAL)

        assert (result.created, (dest / LOCK_FILE_NAME).exists()) == (True, True)

    def test_a_lock_file_with_the_pid_of_a_live_foreign_process_but_no_os_lock_enters(
        self, home
    ):
        """A reused PID cannot block a session: only a held OS lock counts."""
        sessions, _config, backups = home
        path = _make_session(sessions, "alpha")
        dest = backups / SESSIONS_DIR_NAME / "alpha"
        dest.mkdir(parents=True)
        (dest / LOCK_FILE_NAME).write_text(f"{os.getpid()}\n", encoding="ascii")

        result = backup_session(path, REASON_MANUAL)

        assert (
            result.created,
            read_lock_pid(dest / LOCK_FILE_NAME),
            (dest / LOCK_FILE_NAME).exists(),
        ) == (True, os.getpid(), True)

    def test_a_lock_file_with_garbage_and_no_holder_is_not_a_lock(self, home):
        sessions, _config, backups = home
        path = _make_session(sessions, "alpha")
        dest = backups / SESSIONS_DIR_NAME / "alpha"
        dest.mkdir(parents=True)
        (dest / LOCK_FILE_NAME).write_text("garbage\n", encoding="ascii")
        assert backup_session(path, REASON_MANUAL).created is True

    def test_a_held_lock_makes_the_copy_wait_and_then_fail_with_a_clear_message(
        self, home, monkeypatch
    ):
        sessions, _config, backups = home
        path = _make_session(sessions, "alpha")
        dest = backups / SESSIONS_DIR_NAME / "alpha"
        monkeypatch.setattr(backup_fs, "LOCK_TIMEOUT_SECONDS", 0.15)

        with _LockHolder(dest):
            with pytest.raises(BackupLockedError) as exc:
                backup_session(path, REASON_MANUAL)

        assert (
            "still running" in str(exc.value),
            f"pid {os.getpid()}" in str(exc.value),
            _copy_dirs(backups, "alpha"),
            status()["last_error"] is not None
            and "still running" in status()["last_error"],
        ) == (True, True, [], True)

    def test_the_lock_excludes_two_threads_of_the_same_process(self, home):
        sessions, _config, backups = home
        dest = backups / SESSIONS_DIR_NAME / "alpha"
        with _LockHolder(dest):
            with pytest.raises(BackupLockedError):
                BackupLock(dest, timeout=0.05).acquire()

    def test_restore_waits_for_the_same_lock_and_fails_with_a_clear_message(
        self, home, monkeypatch
    ):
        sessions, _config, backups = home
        path = _make_session(sessions, "alpha")
        backup_session(path, REASON_MANUAL)
        dest = backups / SESSIONS_DIR_NAME / "alpha"
        monkeypatch.setattr(backup_fs, "LOCK_TIMEOUT_SECONDS", 0.15)

        with _LockHolder(dest):
            with pytest.raises(BackupLockedError):
                restore_session("alpha")

        assert sorted(entry.name for entry in sessions.iterdir()) == ["alpha"]

    def test_delete_waits_for_the_lock_and_leaves_the_session_whole(self, home, monkeypatch):
        sessions, _config, backups = home
        path = _make_session(sessions, "alpha")
        before = _snapshot(path)
        dest = backups / SESSIONS_DIR_NAME / "alpha"
        dest.mkdir(parents=True)
        monkeypatch.setattr(backup_fs, "LOCK_TIMEOUT_SECONDS", 0.15)

        with _LockHolder(dest):
            with pytest.raises(BackupLockedError):
                asyncio.run(SessionManager.delete_session("alpha"))

        assert (path.exists(), _snapshot(path) == before, _copy_dirs(backups, "alpha")) == (
            True,
            True,
            [],
        )

    def test_the_lock_file_is_kept_after_a_copy_with_this_process_pid(self, home):
        sessions, _config, backups = home
        path = _make_session(sessions, "alpha")
        backup_session(path, REASON_MANUAL)
        lock_file = backups / SESSIONS_DIR_NAME / "alpha" / LOCK_FILE_NAME
        assert (lock_file.is_file(), read_lock_pid(lock_file)) == (True, os.getpid())

    def test_a_killed_holder_releases_the_lock_for_the_next_copy(self, home, tmp_path):
        """The OS drops the lock when the process dies: no PID check, no stale file."""
        sessions, _config, backups = home
        path = _make_session(sessions, "alpha")
        dest = backups / SESSIONS_DIR_NAME / "alpha"
        script = tmp_path / "holder.py"
        script.write_text(
            "import os, sys\n"
            "from pathlib import Path\n"
            "from pwnproxy.services.session.backup_fs import BackupLock\n"
            "lock = BackupLock(Path(sys.argv[1])).acquire()\n"
            "Path(sys.argv[2]).write_text('1')\n"
            "os._exit(7)\n",
            encoding="utf-8",
        )
        started = tmp_path / "started"
        child = subprocess.run(
            [sys.executable, str(script), str(dest), str(started)],
            cwd=str(Path(__file__).resolve().parents[3]),
            capture_output=True,
            timeout=60,
        )
        lock_file = dest / LOCK_FILE_NAME
        began = time.monotonic()
        result = backup_session(path, REASON_MANUAL)
        elapsed = time.monotonic() - began
        assert (
            child.returncode,
            started.exists(),
            lock_file.exists(),
            result.created,
            elapsed < 10,
        ) == (7, True, True, True, True)

    def test_the_thread_lock_of_a_lock_file_is_the_same_for_both_spellings(
        self, tmp_path, monkeypatch
    ):
        lock_file = tmp_path / ".backup.lock"
        lock_file.write_text("", encoding="utf-8")
        real_resolve = Path.resolve
        prefixed = {"on": False}

        def fake_resolve(self: Path, strict: bool = False) -> Path:
            resolved = real_resolve(self, strict)
            if prefixed["on"] and self == lock_file:
                return Path("\\\\?\\" + str(resolved))
            return resolved

        monkeypatch.setattr(Path, "resolve", fake_resolve)
        plain_lock = backup_fs._thread_lock_for(lock_file)
        prefixed["on"] = True
        prefixed_lock = backup_fs._thread_lock_for(lock_file)

        assert (
            plain_lock is prefixed_lock,
            str(lock_file.resolve()).startswith("\\\\?\\"),
        ) == (True, True)


class TestFreeSpace:
    def test_not_enough_space_refuses_the_copy_removes_nothing_and_says_why(
        self, home, monkeypatch
    ):
        sessions, _config, backups = home
        path = _make_session(sessions, "alpha")
        first = backup_session(path, REASON_MANUAL, now=datetime(2026, 1, 2, 3, 0, 0, tzinfo=UTC))
        (path / "notes.txt").write_text("changed", encoding="utf-8")
        monkeypatch.setattr(backup, "free_bytes", lambda _root: FREE_SPACE_RESERVE_BYTES - 1)

        with pytest.raises(BackupFailedError) as exc:
            backup_session(path, REASON_MANUAL, now=datetime(2026, 1, 2, 3, 10, 0, tzinfo=UTC))

        state = status()
        assert (
            "Not enough free space" in str(exc.value),
            [copy.id for copy in list_session_copies("alpha")],
            state["last_error"] is not None and "Not enough free space" in state["last_error"],
            state["last_success_at"] == "2026-01-02T03:00:00Z",
        ) == (True, [first.copy.id], True, True)

    def test_the_reserve_is_two_gigabytes(self):
        assert FREE_SPACE_RESERVE_BYTES == 2 * 1024 * 1024 * 1024


class TestRetention:
    def test_ten_copies_today_and_one_from_yesterday_keep_yesterday_and_todays_two_newest(self, home):
        sessions, _config, backups = home
        path = _make_session(sessions, "alpha")
        backup_session(path, REASON_INTERVAL, now=datetime(2026, 1, 1, 9, 0, 0, tzinfo=UTC))
        for index in range(10):
            (path / "notes.txt").write_text(f"change {index}", encoding="utf-8")
            backup_session(
                path,
                REASON_INTERVAL,
                now=datetime(2026, 1, 2, 10, index, 0, tzinfo=UTC),
            )
        kept = [copy.id for copy in list_session_copies("alpha")]
        on_disk = sorted(entry.name for entry in _copy_dirs(backups, "alpha"))
        assert (kept, on_disk) == (
            ["20260102T100900Z", "20260102T100800Z", "20260101T090000Z"],
            sorted(["20260102T100900Z", "20260102T100800Z", "20260101T090000Z"]),
        )

    def test_without_an_earlier_day_the_third_newest_takes_the_slot(self, home):
        sessions, _config, _backups = home
        path = _make_session(sessions, "alpha")
        for index in range(5):
            (path / "notes.txt").write_text(f"change {index}", encoding="utf-8")
            backup_session(
                path, REASON_INTERVAL, now=datetime(2026, 1, 2, 10, index, 0, tzinfo=UTC)
            )
        assert [copy.id for copy in list_session_copies("alpha")] == [
            "20260102T100400Z",
            "20260102T100300Z",
            "20260102T100200Z",
        ]

    def test_delete_copies_never_count_and_survive_a_new_session_with_the_same_name(self, home):
        sessions, _config, backups = home
        path = _make_session(sessions, "alpha", db_rows=["evidence of the deleted session"])
        backup_session(path, REASON_MANUAL, now=datetime(2026, 1, 1, 8, 0, 0, tzinfo=UTC))
        asyncio.run(SessionManager.delete_session("alpha"))
        delete_id = next(
            copy.id for copy in list_session_copies("alpha") if copy.reason == REASON_DELETE
        )

        recreated = _make_session(sessions, "alpha", db_rows=["new session"])
        for index in range(5):
            (recreated / "notes.txt").write_text(f"new change {index}", encoding="utf-8")
            backup_session(
                recreated, REASON_INTERVAL, now=datetime(2026, 1, 2, 10, index, 0, tzinfo=UTC)
            )

        copies = list_session_copies("alpha")
        delete_copies = [copy for copy in copies if copy.reason == REASON_DELETE]
        assert (
            len(delete_copies),
            delete_copies[0].id == delete_id,
            _read_notes(delete_copies[0].path / "traffic.db"),
            [copy.id for copy in copies if copy.reason != REASON_DELETE],
            sorted(entry.name for entry in _copy_dirs(backups, "alpha")),
        ) == (
            1,
            True,
            ["evidence of the deleted session"],
            ["20260102T100400Z", "20260102T100300Z", "20260101T080000Z"],
            sorted(
                [
                    delete_id,
                    "20260102T100400Z",
                    "20260102T100300Z",
                    "20260101T080000Z",
                ]
            ),
        )

    def test_old_copies_are_removed_only_after_the_new_one_is_complete(self, home, monkeypatch):
        sessions, _config, backups = home
        path = _make_session(sessions, "alpha")
        for index in range(4):
            (path / "notes.txt").write_text(f"change {index}", encoding="utf-8")
            backup_session(
                path, REASON_INTERVAL, now=datetime(2026, 1, 2, 10, index, 0, tzinfo=UTC)
            )
        before = sorted(entry.name for entry in _copy_dirs(backups, "alpha"))
        (path / "broken.db").write_bytes(b"SQLite format 3\x00" + b"\x00" * 64)
        with pytest.raises(BackupFailedError):
            backup_session(path, REASON_MANUAL, now=datetime(2026, 1, 2, 11, 0, 0, tzinfo=UTC))
        assert (
            sorted(entry.name for entry in _copy_dirs(backups, "alpha")),
            len(before),
        ) == (before, 3)


class TestSafeRemoval:
    @pytest.mark.parametrize("prefixed_side", ["parent", "child"])
    def test_a_copy_is_accepted_when_one_side_resolves_with_the_extended_prefix(
        self, tmp_path, monkeypatch, prefixed_side
    ):
        session_dir = tmp_path / "sessions" / "alpha"
        copy_dir = session_dir / "20260102T030405Z"
        copy_dir.mkdir(parents=True)
        plain = copy_dir.resolve()
        real_resolve = Path.resolve

        def fake_resolve(self: Path, strict: bool = False) -> Path:
            resolved = real_resolve(self, strict)
            prefixed = (
                self == session_dir if prefixed_side == "parent" else self == copy_dir
            )
            if prefixed:
                return Path("\\\\?\\" + str(resolved))
            return resolved

        monkeypatch.setattr(Path, "resolve", fake_resolve)

        returned = removable_copy_path(copy_dir, session_dir)

        assert (
            returned.name,
            comparable_path(returned),
            str(session_dir.resolve()).startswith("\\\\?\\"),
            str(copy_dir.resolve()).startswith("\\\\?\\"),
        ) == (copy_dir.name, plain, prefixed_side == "parent", prefixed_side == "child")

    @pytest.mark.parametrize("candidate", ["session", "parent", "stray"])
    def test_a_copy_check_still_refuses_anything_else_with_the_extended_prefix(
        self, tmp_path, monkeypatch, candidate
    ):
        session_dir = tmp_path / "sessions" / "alpha"
        copy_dir = session_dir / "20260102T030405Z"
        copy_dir.mkdir(parents=True)
        stray = session_dir / "notes"
        stray.mkdir()
        path = {
            "session": session_dir,
            "parent": session_dir.parent,
            "stray": stray,
        }[candidate]
        real_resolve = Path.resolve

        def fake_resolve(self: Path, strict: bool = False) -> Path:
            resolved = real_resolve(self, strict)
            if self == session_dir:
                return Path("\\\\?\\" + str(resolved))
            return resolved

        monkeypatch.setattr(Path, "resolve", fake_resolve)

        with pytest.raises(BackupError):
            removable_copy_path(path, session_dir)
        assert (stray.is_dir(), str(session_dir.resolve()).startswith("\\\\?\\")) == (
            True,
            True,
        )

    def test_removable_copy_path_accepts_only_a_stamped_direct_child(self, tmp_path):
        session_dir = tmp_path / "sessions" / "alpha"
        copy_dir = session_dir / "20260102T030405Z"
        copy_dir.mkdir(parents=True)
        partial = session_dir / "20260102T030405Z.partial"
        partial.mkdir()
        stray = session_dir / "notes"
        stray.mkdir()

        accepted = (
            removable_copy_path(copy_dir, session_dir),
            removable_copy_path(partial, session_dir),
        )
        refused: list[str] = []
        for candidate in (session_dir, session_dir.parent, stray, tmp_path):
            with pytest.raises(BackupError):
                removable_copy_path(candidate, session_dir)
            refused.append(candidate.name)
        assert (accepted, len(refused), stray.exists()) == (
            (copy_dir.resolve(), partial.resolve()),
            4,
            True,
        )

    def test_prune_refuses_a_folder_that_is_not_a_stamped_copy(self, home):
        sessions, _config, backups = home
        path = _make_session(sessions, "alpha")
        backup_session(path, REASON_MANUAL)
        dest = backups / SESSIONS_DIR_NAME / "alpha"
        stray = dest / "keep-me"
        stray.mkdir()
        removed = prune_copies(dest)
        assert (removed, stray.exists(), len(list_session_copies("alpha"))) == ([], True, 1)


class TestRestore:
    def test_restoring_a_deleted_session_gives_back_every_file_and_keeps_the_copy(self, home):
        sessions, _config, backups = home
        path = _make_session(sessions, "alpha", db_rows=["one", "two"])
        original = _snapshot(path)
        backup_session(path, REASON_DELETE, now=datetime(2026, 1, 2, 3, 0, 0, tzinfo=UTC))
        asyncio.run(SessionManager.delete_session("alpha"))
        copy_ids = [copy.id for copy in list_session_copies("alpha")]
        _wipe(sessions)

        destination = restore_session("alpha")

        restored = _snapshot(destination)
        assert (
            destination,
            json.loads(restored["session.json"]),
            restored["scope.json"] == original["scope.json"],
            restored["notes.txt"] == original["notes.txt"],
            _read_notes(destination / "traffic.db"),
            [copy.id for copy in list_session_copies("alpha")],
            "20260102T030000Z" in copy_ids and len(copy_ids) == 2,
            [entry.name for entry in sessions.iterdir()],
        ) == (
            sessions / "alpha",
            {"name": "alpha", "last_modified": "2026-01-01T00:00:00", "version": 1},
            True,
            True,
            ["one", "two"],
            copy_ids,
            True,
            ["alpha"],
        )

    def test_session_json_name_follows_the_destination_name(self, home):
        sessions, _config, _backups = home
        path = _make_session(sessions, "alpha")
        backup_session(path, REASON_MANUAL)
        _wipe(sessions)

        destination = restore_session("alpha", as_name="beta")

        meta = json.loads((destination / "session.json").read_text(encoding="utf-8"))
        assert (destination.name, meta["name"], meta["version"]) == ("beta", "beta", 1)

    def test_restoring_over_an_existing_session_is_refused_and_suggests_as(self, home):
        sessions, _config, _backups = home
        path = _make_session(sessions, "alpha", db_rows=["backed up"])
        backup_session(path, REASON_MANUAL)
        (path / "notes.txt").write_text("current work", encoding="utf-8")
        before = _snapshot(sessions)

        with pytest.raises(BackupRestoreError) as exc:
            restore_session("alpha")

        message = str(exc.value)
        assert (
            "already exists" in message,
            "--as alpha-restored" in message,
            _snapshot(sessions) == before,
        ) == (True, True, True)

    def test_restore_as_picks_a_free_name_when_the_suggestion_is_taken(self, home):
        sessions, _config, _backups = home
        path = _make_session(sessions, "alpha", db_rows=["backed up"])
        backup_session(path, REASON_MANUAL)
        (sessions / "alpha-restored").mkdir()
        with pytest.raises(BackupRestoreError) as exc:
            restore_session("alpha")
        assert "--as alpha-restored-2" in str(exc.value)
        assert restore_session("alpha", as_name="alpha-restored-2").name == "alpha-restored-2"

    @pytest.mark.parametrize("bad", ["", "..", "a/b", "CON", "trailing ", "x" * 101])
    def test_restore_as_refuses_an_invalid_name_and_touches_nothing(self, home, bad):
        sessions, _config, _backups = home
        path = _make_session(sessions, "alpha")
        backup_session(path, REASON_MANUAL)
        before = _snapshot(sessions)
        with pytest.raises(ValueError):
            restore_session("alpha", as_name=bad)
        assert _snapshot(sessions) == before

    def test_restore_of_an_unknown_session_or_stamp_is_refused(self, home):
        sessions, _config, _backups = home
        path = _make_session(sessions, "alpha")
        backup_session(path, REASON_MANUAL, now=datetime(2026, 1, 2, 3, 0, 0, tzinfo=UTC))
        _wipe(sessions)
        errors: list[str] = []
        for name, stamp in (("ghost", None), ("alpha", "20200101T000000Z")):
            with pytest.raises(BackupRestoreError) as exc:
                restore_session(name, stamp=stamp)
            errors.append(str(exc.value))
        assert (
            errors,
            "No backup copies found" in errors[0],
            "No backup copy '20200101T000000Z'" in errors[1],
            list(sessions.iterdir()),
        ) == (errors, True, True, [])

    def test_restore_can_pick_an_older_copy(self, home):
        sessions, _config, _backups = home
        path = _make_session(sessions, "alpha", db_rows=["old content"])
        backup_session(path, REASON_MANUAL, now=datetime(2026, 1, 2, 3, 0, 0, tzinfo=UTC))
        (path / "traffic.db").unlink()
        _make_sqlite(path / "traffic.db", ["new content"])
        backup_session(path, REASON_MANUAL, now=datetime(2026, 1, 2, 4, 0, 0, tzinfo=UTC))
        _wipe(sessions)

        destination = restore_session("alpha", stamp="20260102T030000Z")

        assert (
            _read_notes(destination / "traffic.db"),
            restore_session("alpha", stamp="20260102T030000Z", as_name="beta").name,
        ) == (["old content"], "beta")

    def test_an_incomplete_copy_is_refused_and_leaves_no_temporary_folder(self, home):
        sessions, _config, backups = home
        path = _make_session(sessions, "alpha")
        backup_session(path, REASON_MANUAL, now=datetime(2026, 1, 2, 3, 0, 0, tzinfo=UTC))
        copy_dir = backups / SESSIONS_DIR_NAME / "alpha" / "20260102T030000Z"
        (copy_dir / "notes.txt").write_text("different length than the manifest", encoding="utf-8")
        _wipe(sessions)

        with pytest.raises(BackupRestoreError) as exc:
            restore_session("alpha")

        assert (
            "incomplete" in str(exc.value),
            "notes.txt" in str(exc.value),
            sorted(entry.name for entry in sessions.iterdir()),
        ) == (True, True, [])

    def test_a_missing_file_of_the_copy_is_refused(self, home):
        sessions, _config, backups = home
        path = _make_session(sessions, "alpha")
        backup_session(path, REASON_MANUAL, now=datetime(2026, 1, 2, 3, 0, 0, tzinfo=UTC))
        copy_dir = backups / SESSIONS_DIR_NAME / "alpha" / "20260102T030000Z"
        (copy_dir / "scope.json").unlink()
        _wipe(sessions)

        with pytest.raises(BackupRestoreError) as exc:
            restore_session("alpha")

        assert ("scope.json" in str(exc.value), list(sessions.iterdir())) == (True, [])

    def test_a_damaged_database_in_the_copy_is_refused(self, home):
        sessions, _config, backups = home
        path = _make_session(sessions, "alpha")
        backup_session(path, REASON_MANUAL, now=datetime(2026, 1, 2, 3, 0, 0, tzinfo=UTC))
        copy_dir = backups / SESSIONS_DIR_NAME / "alpha" / "20260102T030000Z"
        db = copy_dir / "traffic.db"
        data = bytearray(db.read_bytes())
        for index in range(100, min(len(data), 4000)):
            data[index] = 0xFF
        db.write_bytes(bytes(data))
        _wipe(sessions)

        with pytest.raises(BackupRestoreError):
            restore_session("alpha")

        assert list(sessions.iterdir()) == []

    def test_a_bad_session_name_never_reaches_the_backup_folder(self, home):
        sessions, _config, _backups = home
        for name in ("", ".", "..", "../x", "a/b", "a\\b"):
            with pytest.raises(BackupRestoreError):
                list_session_copies(name)
        assert list(sessions.iterdir()) == []


def _wipe(sessions: Path) -> None:
    """Remove every session folder (simulates losing the working folder)."""
    for entry in list(sessions.iterdir()):
        if entry.is_dir():
            shutil.rmtree(entry)


class TestConfigCopies:
    def test_only_a_changed_config_is_copied_and_tokens_are_never_copied(self, home):
        _sessions, config, backups = home
        assert copy_config_if_changed().skipped == "missing"
        config_file = config / "config.toml"
        config_file.write_text("[backup]\nenabled = true\n", encoding="utf-8")
        (config / "api-token").write_text("secret-api", encoding="utf-8")
        (config / "mcp-token").write_text("secret-mcp", encoding="utf-8")

        first = copy_config_if_changed(now=datetime(2026, 1, 2, 3, 0, 0, tzinfo=UTC))
        second = copy_config_if_changed(now=datetime(2026, 1, 2, 3, 1, 0, tzinfo=UTC))
        config_file.write_text("[backup]\nenabled = false\n", encoding="utf-8")
        third = copy_config_if_changed(now=datetime(2026, 1, 2, 3, 2, 0, tzinfo=UTC))
        forced = copy_config_if_changed(force=True, now=datetime(2026, 1, 2, 3, 3, 0, tzinfo=UTC))

        copies = list_config_copies()
        files = sorted(entry.name for entry in copies[-1].path.iterdir())
        assert (
            first.created,
            second.created,
            second.skipped,
            third.created,
            forced.created,
            [copy.id for copy in copies],
            files,
        ) == (
            True,
            False,
            "unchanged",
            True,
            True,
            ["20260102T030300Z", "20260102T030200Z", "20260102T030000Z"],
            ["config.toml"],
        )

    def test_only_the_ten_newest_configuration_copies_are_kept(self, home):
        _sessions, config, _backups = home
        config_file = config / "config.toml"
        for index in range(CONFIG_COPIES_KEPT + 2):
            config_file.write_text(f"value = {index}\n", encoding="utf-8")
            copy_config_if_changed(now=datetime(2026, 1, 2, 3, index, 0, tzinfo=UTC))
        copies = list_config_copies()
        assert (len(copies), copies[0].id, copies[-1].id) == (
            CONFIG_COPIES_KEPT,
            "20260102T031100Z",
            "20260102T030200Z",
        )
        assert copies[0].path.joinpath("config.toml").read_text(encoding="utf-8") == "value = 11\n"

    def test_restore_copies_the_current_config_first_and_restores_the_chosen_copy(self, home):
        _sessions, config, _backups = home
        config_file = config / "config.toml"
        config_file.write_text('mode = "old"\n', encoding="utf-8")
        copy_config_if_changed(now=datetime(2026, 1, 2, 3, 0, 0, tzinfo=UTC))
        config_file.write_text('mode = "current"\n', encoding="utf-8")
        copy_config_if_changed(now=datetime(2026, 1, 2, 4, 0, 0, tzinfo=UTC))

        target = restore_config("20260102T030000Z", now=datetime(2026, 1, 2, 5, 0, 0, tzinfo=UTC))

        ids = [copy.id for copy in list_config_copies()]
        restore_copy = config_file.read_text(encoding="utf-8")
        snapshot_of_current = (
            list_config_copies()[0].path / "config.toml"
        ).read_text(encoding="utf-8")
        assert (
            target,
            restore_copy,
            snapshot_of_current,
            ids,
        ) == (
            config / "config.toml",
            'mode = "old"\n',
            'mode = "current"\n',
            ["20260102T050000Z", "20260102T040000Z", "20260102T030000Z"],
        )

    def test_restore_without_copies_or_with_an_unknown_stamp_is_refused(self, home):
        _sessions, config, _backups = home
        config_file = config / "config.toml"
        config_file.write_text("x = 1\n", encoding="utf-8")
        with pytest.raises(BackupRestoreError) as no_copies:
            restore_config()
        copy_config_if_changed(now=datetime(2026, 1, 2, 3, 0, 0, tzinfo=UTC))
        with pytest.raises(BackupRestoreError) as unknown:
            restore_config("20200101T000000Z")
        assert (
            "No configuration backup copies found" in str(no_copies.value),
            "No configuration backup copy '20200101T000000Z'" in str(unknown.value),
            config_file.read_text(encoding="utf-8"),
        ) == (True, True, "x = 1\n")

    def test_a_backup_folder_inside_the_configuration_folder_is_refused_for_config_copies(
        self, home, monkeypatch
    ):
        _sessions, config, _backups = home
        (config / "config.toml").write_text("x = 1\n", encoding="utf-8")
        monkeypatch.setenv("PWNPROXY_BACKUP_DIR", str(config / CONFIG_DIR_NAME))
        with pytest.raises(BackupLocationError):
            copy_config_if_changed()
        assert sorted(entry.name for entry in config.iterdir()) == ["config.toml"]


class TestStatusAndNotice:
    def test_status_lists_copies_and_the_last_success(self, home):
        sessions, _config, backups = home
        path = _make_session(sessions, "alpha")
        copy = backup_session(
            path, REASON_MANUAL, now=datetime(2026, 1, 2, 3, 0, 0, tzinfo=UTC)
        ).copy
        state = status()
        assert (
            state["enabled"],
            state["path"],
            state["interval_minutes"],
            state["last_success_at"],
            state["last_error"],
            state["sessions"],
        ) == (
            True,
            str(backups.resolve()),
            30,
            "2026-01-02T03:00:00Z",
            None,
            {
                "alpha": {
                    "copies": [
                        {
                            "id": copy.id,
                            "created_at": "2026-01-02T03:00:00Z",
                            "reason": REASON_MANUAL,
                            "total_bytes": copy.total_bytes,
                        }
                    ]
                }
            },
        )

    def test_status_keeps_the_last_success_when_a_later_copy_fails(self, home, monkeypatch):
        sessions, _config, _backups = home
        path = _make_session(sessions, "alpha")
        backup_session(path, REASON_MANUAL, now=datetime(2026, 1, 2, 3, 0, 0, tzinfo=UTC))
        monkeypatch.setattr(backup, "free_bytes", lambda _root: 0)
        (path / "notes.txt").write_text("changed", encoding="utf-8")
        with pytest.raises(BackupFailedError):
            backup_session(path, REASON_MANUAL, now=datetime(2026, 1, 2, 4, 0, 0, tzinfo=UTC))
        state = status()
        assert (
            state["last_success_at"],
            "Not enough free space" in state["last_error"],
            state["last_error_at"],
        ) == ("2026-01-02T03:00:00Z", True, "2026-01-02T04:00:00Z")

    def test_enabled_false_in_config_turns_automatic_copies_off_but_copies_still_work(self, home):
        sessions, config, _backups = home
        (config / "config.toml").write_text("[backup]\nenabled = false\n", encoding="utf-8")
        path = _make_session(sessions, "alpha")
        assert status()["enabled"] is False
        assert backup_session(path, REASON_MANUAL).created is True
        assert list_all_copies()["alpha"][0].reason == REASON_MANUAL

    def test_no_sessions_notice_names_the_exact_restore_command(self, home):
        sessions, _config, _backups = home
        assert no_sessions_notice() is None
        path = _make_session(sessions, "pentest 01")
        backup_session(path, REASON_MANUAL)
        asyncio.run(SessionManager.delete_session("pentest 01"))
        assert no_sessions_notice() == (
            f'No sessions in {sessions} but 1 backed-up session found; '
            'restore one with: pwnproxy session restore "pentest 01"'
        )
        _make_session(sessions, "other")
        assert no_sessions_notice() is None

    def test_no_sessions_notice_is_silent_without_copies(self, home):
        assert no_sessions_notice() is None


class TestActiveCopyRegistry:
    """A folder with a copy in progress is known in-process so a rename waits for it."""

    def test_wait_blocks_while_a_copy_is_registered_and_returns_after_release(self, tmp_path):
        session = tmp_path / "alpha"
        session.mkdir()
        begin_session_copy(session)
        begin_session_copy(session)
        end_session_copy(session)
        assert wait_for_session_copies(session, timeout=0.05) is False
        released = threading.Event()

        def _release() -> None:
            time.sleep(0.05)
            end_session_copy(session)
            released.set()

        thread = threading.Thread(target=_release)
        thread.start()
        free = wait_for_session_copies(session, timeout=5.0)
        thread.join(timeout=5)
        assert (free, released.is_set(), wait_for_session_copies(session, timeout=0.01)) == (
            True,
            True,
            True,
        )

    def test_a_copy_registered_and_released_under_different_prefix_spellings_balances(
        self, tmp_path, monkeypatch
    ):
        """The registry key is the resolved folder without the `\\\\?\\` prefix,
        so a copy registered as `<dir>` is seen and released as `\\\\?\\<dir>`."""
        session = tmp_path / "alpha"
        session.mkdir()
        real_resolve = Path.resolve
        prefixed = {"on": False}

        def fake_resolve(self: Path, strict: bool = False) -> Path:
            resolved = real_resolve(self, strict)
            if prefixed["on"] and self == session:
                return Path("\\\\?\\" + str(resolved))
            return resolved

        monkeypatch.setattr(Path, "resolve", fake_resolve)
        begin_session_copy(session)
        prefixed["on"] = True
        while_registered = wait_for_session_copies(session, timeout=0.05)
        end_session_copy(session)
        prefixed["on"] = False
        after_release = wait_for_session_copies(session, timeout=0.05)

        assert (
            while_registered,
            after_release,
            backup_fs._ACTIVE_SESSION_COPIES.get(backup_fs._copy_key(session), 0),
        ) == (False, True, 0)


class TestClockAndStamps:
    def test_stamp_order_and_validation(self):
        assert (
            utc_stamp(datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)),
            backup_fs.is_valid_stamp("20260102T030405Z"),
            backup_fs.is_valid_stamp("20260102T030405Z-2"),
            backup_fs.is_valid_stamp("20260102T030405Z.partial"),
            backup_fs.is_valid_stamp("20261345T030405Z"),
            stamp_sort_key("20260102T030405Z-2") > stamp_sort_key("20260102T030405Z"),
        ) == ("20260102T030405Z", True, True, False, False, True)

    def test_two_copies_with_the_same_clock_do_not_collide(self, home):
        sessions, _config, _backups = home
        path = _make_session(sessions, "alpha")
        moment = datetime(2026, 1, 2, 3, 0, 0, tzinfo=UTC)
        ids = [backup_session(path, REASON_MANUAL, now=moment).copy.id for _ in range(3)]
        assert ids == ["20260102T030000Z", "20260102T030000Z-1", "20260102T030000Z-2"]


class TestNotificationsDatabaseExcluded:
    """D10: the notifications database (tokens and webhook URLs) is never backed up.

    It lives in the configuration folder, not in any session; a session copy must
    not carry it and neither the ``config.toml`` copy nor a restore may move it.
    """

    def test_a_session_copy_never_carries_notifications_db(self, home):
        sessions, config, backups = home
        (config / "notifications.db").write_bytes(b"sqlite-with-secrets")
        path = _make_session(sessions, "alpha")

        result = backup_session(path, REASON_MANUAL, now=datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC))

        copied = _snapshot(result.copy.path)
        assert "notifications.db" not in copied
        assert sorted(copied) == [
            MANIFEST_NAME,
            "notes.txt",
            "scope.json",
            "session.json",
            "traffic.db",
        ]

    def test_a_config_copy_only_copies_config_toml(self, home):
        _sessions, config, _backups = home
        (config / "config.toml").write_text("x = 1\n", encoding="utf-8")
        (config / "notifications.db").write_bytes(b"sqlite-with-secrets")

        result = copy_config_if_changed(now=datetime(2026, 1, 2, 3, 0, 0, tzinfo=UTC))

        names = sorted(entry.name for entry in result.copy.path.iterdir())
        assert names == ["config.toml"]
