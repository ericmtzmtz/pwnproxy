"""Renaming and deleting the ACTIVE session happens inside SessionManager.

Contract (task "renaming a session empties its map/history", 27-dic-2026,
with the deletion review of the same day):

* Renaming the active session closes the engines, moves the folder and
  repoints every engine at the new folder — all under the same lock as
  ``save()``. The session stays usable: ``save()`` writes the new folder,
  the data survived the move and ``session.json`` keeps ``created_at``.
  The move is the boundary: anything failing before it restores the old
  session; once moved, the rename IS done (a corrupt ``session.json`` is
  rewritten valid, never fails the rename).
* Renaming to a name whose backup copies still exist protects the newest
  previous copy, exactly like creating the name again.
* A running task OR an active crawl refuses the rename/delete with
  ``SessionBusyError``; nothing is cancelled and nothing is cut off.
* Deleting follows ONE rule on both paths: the final ``delete`` copy is
  made FIRST with the engines still open, then (active only) the crawler
  hook and the engines close, the folder MOVES IN ONE STEP to a
  ``.deleting-*`` sibling and only the sibling is removed. A refused move
  (another process has the folder open — simulated or a real Windows
  handle) deletes NOTHING: every byte stays, the session stays active and
  usable. A failed staged removal leaves the session deleted with a
  warning; the next deletion cleans the staging up.
* After deleting the active session the manager is left where the startup
  WITHOUT a session leaves it: no active name, engines at the process
  defaults (reads answer empty, never 500), no task store — and another
  session can be opened right after.

Every test runs against a temporary sessions root, config dir and backup
folder: nothing touches ``~/.pwnproxy``.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import shutil
import sqlite3
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from pwnproxy.services.session.backup import (
    REASON_DELETE,
    REASON_INTERVAL,
    REASON_MANUAL,
    REASON_OPEN,
    BackupFailedError,
    backup_session,
    list_session_copies,
)
from pwnproxy.services.session.manager import SessionBusyError, SessionManager
from pwnproxy.services.session.storage import TokenStorage
from pwnproxy.services.session.store import TaskStore
from pwnproxy.shared.db import FlowRecord
from pwnproxy.shared.task_model import create_task_engine, init_task_db


def _make_session(root: Path, name: str, values: list[str] | None = None) -> Path:
    """A bare session folder with a ``notes`` table (no manager involved)."""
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
    """Temporary sessions root, config dir and backup folder."""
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


async def _write_flow(mgr: SessionManager, url: str) -> None:
    """Insert one flow through the open traffic engine (the handle stays open)."""
    factory = async_sessionmaker(mgr.get_traffic_engine(), expire_on_commit=False)
    async with factory() as session:
        session.add(
            FlowRecord(
                method="GET",
                url=url,
                request_headers={},
                status_code=200,
                response_headers={},
            )
        )
        await session.commit()


async def _read_urls(mgr: SessionManager) -> list[str]:
    from sqlalchemy import select

    factory = async_sessionmaker(mgr.get_traffic_engine(), expire_on_commit=False)
    async with factory() as session:
        rows = (await session.execute(select(FlowRecord.url))).scalars().all()
    return list(rows)


async def _start_long_task(mgr: SessionManager):
    """Register a running task that only finishes when released."""
    store = mgr.task_store
    assert store is not None
    task_id = await store.create("scan", {"target": "https://example.com"})
    await store.update(task_id, status="running")
    release = asyncio.Event()

    async def _runner() -> None:
        await release.wait()
        await store.update(task_id, status="completed", result={"ok": True})

    store.track(task_id, _runner())
    return task_id, release


def _json_snapshot(folder: Path) -> dict[str, bytes]:
    """The session's JSON files, byte-for-byte (its metadata)."""
    return {path.name: path.read_bytes() for path in sorted(folder.glob("*.json"))}


def _durable_names(folder: Path) -> set[str]:
    """The folder's file names WITHOUT the SQLite scratch files.

    ``-wal``/``-shm`` churn on every engine connection (WAL recovery and
    checkpoint — the product enables WAL on every session database), so they
    are engine scratch, not session content: the durable check is the file
    set without them, plus the rows the databases answer.
    """
    return {
        path.name
        for path in folder.iterdir()
        if path.is_file() and not path.name.endswith(("-wal", "-shm"))
    }


async def _seed_crawl_job(mgr: SessionManager, status: str) -> None:
    """One crawler job row in the session's ``crawler.db`` (the worker's table)."""
    from pwnproxy.services.crawler.storage import JobORM

    engine = mgr.get_crawler_engine()
    async with engine.begin() as conn:
        await conn.run_sync(JobORM.__table__.create)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with factory() as session:
        session.add(JobORM(type="active", status=status, config="{}", stats="{}"))
        await session.commit()


async def _crawl_job_statuses(mgr: SessionManager) -> list[str]:
    """The status of every crawler job row of the active session."""
    from sqlalchemy import select

    from pwnproxy.services.crawler.storage import JobORM

    factory = async_sessionmaker(mgr.get_crawler_engine(), expire_on_commit=False)
    async with factory() as session:
        return list((await session.execute(select(JobORM.status))).scalars().all())


class TestRenameActiveSession:
    @pytest.mark.asyncio
    async def test_rename_active_moves_folder_repoints_engines_and_keeps_data(
        self, home, tmp_path
    ):
        sessions, _config, _backups = home
        mgr = await _make_manager(tmp_path)
        try:
            await mgr.create("old-name")
            old_dir = sessions / "old-name"
            new_dir = sessions / "new-name"
            await _write_flow(mgr, "https://kept.example/x")
            created_before = json.loads((old_dir / "session.json").read_text())["created_at"]

            await mgr.rename_session("old-name", "new-name")

            assert mgr.active_name == "new-name"
            assert mgr.active_path == new_dir
            assert old_dir.exists() is False
            # Every engine was repointed at the moved folder and the data
            # survived the move (the open handles did not block it).
            assert (
                Path(mgr.get_traffic_engine().url.database),
                Path(mgr.get_scanner_engine().url.database),
                await _read_urls(mgr),
            ) == (new_dir / "traffic.db", new_dir / "scanner_results.db", ["https://kept.example/x"])
            # session.json follows the folder: new name, created_at kept.
            meta = json.loads((new_dir / "session.json").read_text())
            assert {k: v for k, v in meta.items() if k != "last_modified"} == {
                "name": "new-name",
                "created_at": created_before,
                "version": 1,
            }
            # The recorded last session moved with the folder.
            assert (sessions / ".last_session").read_text() == "new-name"
            # The session keeps working: a save writes into the new folder.
            mgr.mark_unsaved()
            await mgr.save()
            assert json.loads((new_dir / "scope.json").read_text()) == mgr.scope.to_dict()
        finally:
            await _dispose_manager(mgr)

    @pytest.mark.asyncio
    async def test_rename_active_refuses_while_a_task_runs_and_cancels_nothing(
        self, home, tmp_path
    ):
        sessions, _config, _backups = home
        mgr = await _make_manager(tmp_path)
        try:
            await mgr.create("s1")
            task_id, release = await _start_long_task(mgr)

            with pytest.raises(SessionBusyError) as excinfo:
                await mgr.rename_session("s1", "s2")

            assert "still running" in str(excinfo.value)
            record = await mgr.task_store.get(task_id)
            runner = mgr.task_store._running_tasks.get(task_id)
            assert (
                record["status"],
                runner is not None and not runner.done(),
                (sessions / "s1").is_dir(),
                (sessions / "s2").exists(),
            ) == ("running", True, True, False)

            release.set()
            await asyncio.wait_for(runner, timeout=2)
        finally:
            await _dispose_manager(mgr)

    @pytest.mark.asyncio
    async def test_rename_filesystem_failure_keeps_session_usable(
        self, home, tmp_path, monkeypatch
    ):
        sessions, _config, _backups = home
        mgr = await _make_manager(tmp_path)
        try:
            await mgr.create("s1")
            old_dir = sessions / "s1"

            def _blocked(self: Path, target):  # Windows: the move is refused.
                raise PermissionError("the folder is in use by another process")

            with monkeypatch.context() as mp:
                mp.setattr(Path, "rename", _blocked)
                with pytest.raises(OSError):
                    await mgr.rename_session("s1", "s2")

            # The session is usable again: engines point back at the old
            # folder, the name never changed and a save still works.
            assert mgr.active_name == "s1"
            assert Path(mgr.get_traffic_engine().url.database) == old_dir / "traffic.db"
            assert (sessions / "s2").exists() is False
            mgr.mark_unsaved()
            await mgr.save()
            assert (old_dir / "scope.json").exists()
        finally:
            await _dispose_manager(mgr)

    @pytest.mark.asyncio
    async def test_rename_to_reused_name_protects_the_newest_previous_copy(
        self, home, tmp_path
    ):
        sessions, _config, _backups = home
        # The "alpha" folder is lost; two backup copies of it remain.
        ghost = _make_session(sessions, "alpha", ["old-evidence-1"])
        backup_session(ghost, REASON_MANUAL, now=datetime(2026, 1, 1, 9, tzinfo=UTC))
        _overwrite_notes(ghost, ["old-evidence-2"])
        second = backup_session(ghost, REASON_INTERVAL, now=datetime(2026, 1, 1, 10, tzinfo=UTC))
        shutil.rmtree(ghost)

        mgr = await _make_manager(tmp_path)
        try:
            await mgr.create("beta")
            await mgr._backups.wait_pending(timeout=15)

            await mgr.rename_session("beta", "alpha")
            await mgr._backups.wait_pending(timeout=15)

            copies = list_session_copies("alpha")
            assert (
                [c.id for c in copies if c.protected],
                len(copies),
            ) == ([second.copy.id], 3)  # protected old + manual old + open copy of the rename
        finally:
            await _dispose_manager(mgr)

    @pytest.mark.asyncio
    async def test_rename_non_active_moves_folder_and_leaves_engines_alone(
        self, home, tmp_path
    ):
        sessions, _config, _backups = home
        mgr = await _make_manager(tmp_path)
        try:
            await mgr.create("a")
            await mgr.create("b")  # b is the active session
            traffic_before = mgr.get_traffic_engine()

            await mgr.rename_session("a", "c")

            assert (
                mgr.active_name,
                (sessions / "a").exists(),
                (sessions / "c").is_dir(),
                mgr.get_traffic_engine() is traffic_before,
            ) == ("b", False, True, True)
            assert json.loads((sessions / "c" / "session.json").read_text())["name"] == "c"
        finally:
            await _dispose_manager(mgr)

    @pytest.mark.asyncio
    async def test_corrupt_session_json_does_not_undo_the_move(
        self, home, tmp_path, caplog
    ):
        """Once the folder moved the rename IS done: the corrupt meta file is
        rewritten valid and the session keeps working under the new name."""
        sessions, _config, _backups = home
        mgr = await _make_manager(tmp_path)
        try:
            await mgr.create("s1")
            s1 = sessions / "s1"
            new_dir = sessions / "s2"
            (s1 / "session.json").write_text("{not json at all", encoding="utf-8")
            await _write_flow(mgr, "https://kept.example/x")

            with caplog.at_level(
                logging.WARNING, logger="pwnproxy.services.session.manager"
            ):
                await mgr.rename_session("s1", "s2")

            assert (
                mgr.active_name,
                new_dir.is_dir(),
                s1.exists(),
                await _read_urls(mgr),
            ) == ("s2", True, False, ["https://kept.example/x"])
            # The meta file is valid again: new name, a creation date (the old
            # one was unreadable) and the session saves into the new folder.
            meta = json.loads((new_dir / "session.json").read_text(encoding="utf-8"))
            assert meta["name"] == "s2"
            assert meta["created_at"] and meta["last_modified"] and meta["version"] == 1
            assert "unreadable" in caplog.text
            mgr.mark_unsaved()
            await mgr.save()
            assert json.loads((new_dir / "scope.json").read_text()) == mgr.scope.to_dict()
        finally:
            await _dispose_manager(mgr)

    @pytest.mark.asyncio
    async def test_destination_appearing_mid_rename_restores_the_old_session(
        self, home, tmp_path, monkeypatch
    ):
        """A failure that is NOT an OSError before the move (the destination
        race answering ``ValueError``/``FileExistsError``) also restores the
        old session — the callers only caught ``OSError`` before."""
        sessions, _config, _backups = home
        mgr = await _make_manager(tmp_path)
        try:
            await mgr.create("s1")
            s1 = sessions / "s1"
            await _write_flow(mgr, "https://stays.example/x")
            json_before = _json_snapshot(s1)
            names_before = _durable_names(s1)
            raced = sessions / "s2"

            real_rename = Path.rename

            def _raced(self: Path, target):
                # The destination appeared between the check and the move
                # (Windows refuses the rename onto an existing folder).
                if Path(target).exists():
                    raise FileExistsError("the destination appeared in the meantime")
                return real_rename(self, target)

            def _protect_then_race(path: Path) -> None:
                # The race window: someone creates the destination folder
                # after the ``exists()`` check, before the move.
                path.mkdir()

            with monkeypatch.context() as mp:
                mp.setattr(Path, "rename", _raced)
                mp.setattr(SessionManager, "_protect_on_session_created", staticmethod(_protect_then_race))
                with pytest.raises(OSError):
                    await mgr.rename_session("s1", "s2")

            # The old session is exactly as it was: active, engines open on
            # the intact folder — the JSON metadata byte-for-byte the same,
            # every durable file still there — and it reads/writes.
            assert (
                mgr.active_name,
                _json_snapshot(s1) == json_before,
                _durable_names(s1) == names_before,
                Path(mgr.get_traffic_engine().url.database) == s1 / "traffic.db",
            ) == ("s1", True, True, True)
            assert await _read_urls(mgr) == ["https://stays.example/x"]
            await _write_flow(mgr, "https://still-here.example/y")
            assert len(await _read_urls(mgr)) == 2
            # The raced-in destination folder was created by the race itself.
            assert raced.is_dir()
        finally:
            await _dispose_manager(mgr)


class TestDeleteActiveSession:
    @pytest.mark.asyncio
    async def test_delete_active_with_open_engines_removes_folder_and_copies(
        self, home, tmp_path
    ):
        sessions, _config, _backups = home
        mgr = await _make_manager(tmp_path)
        try:
            await mgr.create("s1")
            s1 = sessions / "s1"
            await _write_flow(mgr, "https://gone.example/x")
            await mgr._backups.wait_pending(timeout=15)  # the "open" copy of create()

            await mgr.delete("s1")

            copies = list_session_copies("s1")
            assert (
                mgr.has_active_session,
                s1.exists(),
                mgr.active_path,
                [c.reason for c in copies],
            ) == (False, False, sessions / "default", [REASON_DELETE, REASON_OPEN])
        finally:
            await _dispose_manager(mgr)

    @pytest.mark.asyncio
    async def test_delete_active_refuses_while_a_task_runs_and_cancels_nothing(
        self, home, tmp_path
    ):
        sessions, _config, _backups = home
        mgr = await _make_manager(tmp_path)
        try:
            await mgr.create("s1")
            s1 = sessions / "s1"
            task_id, release = await _start_long_task(mgr)

            with pytest.raises(SessionBusyError) as excinfo:
                await mgr.delete("s1")

            assert "still running" in str(excinfo.value)
            record = await mgr.task_store.get(task_id)
            runner = mgr.task_store._running_tasks.get(task_id)
            assert (
                record["status"],
                runner is not None and not runner.done(),
                s1.is_dir(),
                mgr.has_active_session,
            ) == ("running", True, True, True)

            release.set()
            await asyncio.wait_for(runner, timeout=2)
        finally:
            await _dispose_manager(mgr)

    @pytest.mark.asyncio
    async def test_delete_active_backup_failure_keeps_session_usable(
        self, home, tmp_path, monkeypatch
    ):
        sessions, _config, _backups = home
        mgr = await _make_manager(tmp_path)
        try:
            await mgr.create("s1")
            s1 = sessions / "s1"

            def _fail(*args, **kwargs):
                raise BackupFailedError("no space left on the backup folder")

            with monkeypatch.context() as mp:
                mp.setattr("pwnproxy.services.session.manager.backup_session", _fail)
                with pytest.raises(BackupFailedError):
                    await mgr.delete("s1")

            # The session is intact and usable: engines back on the folder,
            # the active state never changed and a save still works.
            assert (mgr.active_name, s1.is_dir()) == ("s1", True)
            assert Path(mgr.get_traffic_engine().url.database) == s1 / "traffic.db"
            mgr.mark_unsaved()
            await mgr.save()
            assert (s1 / "scope.json").exists()
        finally:
            await _dispose_manager(mgr)

    @pytest.mark.asyncio
    async def test_write_during_the_final_copy_and_complete_removal_after(
        self, home, tmp_path, monkeypatch
    ):
        """The proxy keeps writing WHILE the final copy runs (the new rule
        copies BEFORE closing the engines, so the write lands through the
        live file); the copy holds it and the removal completes afterwards —
        no half-deleted folder, no staging left behind."""
        from pwnproxy.services.session import manager as manager_module

        sessions, _config, _backups = home
        mgr = await _make_manager(tmp_path)
        try:
            await mgr.create("s1")
            s1 = sessions / "s1"
            await _write_flow(mgr, "https://before.example/x")
            real_backup = manager_module.backup_session

            def _backup_with_a_write_between(*args, **kwargs):
                # The "proxy" writes to traffic.db during the copy window:
                # the engines are still open, so the write goes through.
                conn = sqlite3.connect(str(s1 / "traffic.db"))
                try:
                    conn.execute("CREATE TABLE IF NOT EXISTS proxy_writes (note TEXT NOT NULL)")
                    conn.execute("INSERT INTO proxy_writes VALUES ('during-copy')")
                    conn.commit()
                finally:
                    conn.close()
                return real_backup(*args, **kwargs)

            with monkeypatch.context() as mp:
                mp.setattr(manager_module, "backup_session", _backup_with_a_write_between)
                await mgr.delete("s1")

            copies = list_session_copies("s1")
            delete_copies = [c for c in copies if c.reason == REASON_DELETE]
            assert len(delete_copies) == 1
            # The final copy was made with the engines open: it holds the flow
            # written before AND the write that landed during the copy.
            conn = sqlite3.connect(str(Path(delete_copies[0].path) / "traffic.db"))
            try:
                copied_writes = conn.execute("SELECT note FROM proxy_writes").fetchall()
                copied_urls = conn.execute(
                    "SELECT url FROM flows WHERE url = 'https://before.example/x'"
                ).fetchall()
            finally:
                conn.close()
            assert (copied_writes, copied_urls) == (
                [("during-copy",)],
                [("https://before.example/x",)],
            )
            # The removal completed: nothing half-deleted, no staging left.
            assert (
                s1.exists(),
                mgr.has_active_session,
                [p.name for p in sessions.iterdir() if p.name.startswith(".deleting-")],
            ) == (False, False, [])
        finally:
            await _dispose_manager(mgr)

    @pytest.mark.asyncio
    async def test_refused_move_keeps_every_byte_and_the_session_usable(
        self, home, tmp_path, monkeypatch
    ):
        """Another process holds the folder open (simulated): the move is
        refused, NOTHING is deleted — every byte stays — and the session is
        still active and reads/writes where it always did."""
        sessions, _config, _backups = home
        mgr = await _make_manager(tmp_path)
        try:
            await mgr.create("s1")
            s1 = sessions / "s1"
            await _write_flow(mgr, "https://stays.example/x")
            json_before = _json_snapshot(s1)
            names_before = _durable_names(s1)

            def _blocked(self: Path, target):
                # Windows: the session folder's move is refused. The copy
                # machinery renames other things (staging inside the backup
                # folder): those go through.
                if self == s1:
                    raise PermissionError("the folder is in use by another process")
                return real_rename(self, target)

            real_rename = Path.rename
            with monkeypatch.context() as mp:
                mp.setattr(Path, "rename", _blocked)
                with pytest.raises(SessionBusyError) as excinfo:
                    await mgr.delete("s1")

            sentence = str(excinfo.value)
            assert "another process" in sentence
            assert "Nothing was deleted" in sentence
            assert "The final backup copy already exists" in sentence
            # The JSON metadata is byte-for-byte the same and every durable
            # file is still there (the ``-wal``/``-shm`` scratch files churn
            # on every engine connection — they are not session content).
            assert (
                _json_snapshot(s1) == json_before,
                _durable_names(s1) == names_before,
            ) == (True, True)
            # ...and the session is still active: it reads and writes.
            assert (
                mgr.active_name,
                Path(mgr.get_traffic_engine().url.database) == s1 / "traffic.db",
            ) == ("s1", True)
            assert await _read_urls(mgr) == ["https://stays.example/x"]
            await _write_flow(mgr, "https://still-usable.example/y")
            assert len(await _read_urls(mgr)) == 2
            mgr.mark_unsaved()
            await mgr.save()
            assert (s1 / "scope.json").exists()
            # No staging folder was left behind.
            assert [p.name for p in sessions.iterdir() if p.name.startswith(".deleting-")] == []
        finally:
            await _dispose_manager(mgr)

    @pytest.mark.asyncio
    @pytest.mark.skipif(
        sys.platform != "win32", reason="needs a real Windows directory handle"
    )
    async def test_refused_move_with_a_real_open_handle(self, home, tmp_path):
        """The same refusal with a REAL handle (no simulation): Windows
        refuses to rename a directory that has an open handle."""
        import ctypes
        from ctypes import wintypes

        sessions, _config, _backups = home
        mgr = await _make_manager(tmp_path)
        kernel32 = ctypes.windll.kernel32
        kernel32.CreateFileW.restype = wintypes.HANDLE
        kernel32.CreateFileW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.LPVOID,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.HANDLE,
        ]
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        handle = None
        try:
            await mgr.create("s1")
            s1 = sessions / "s1"
            await _write_flow(mgr, "https://stays.example/x")
            # A REAL handle on the folder: opened for READ, shared read/write
            # but WITHOUT FILE_SHARE_DELETE — the exact state that makes
            # Windows refuse a directory rename (ERROR_SHARING_VIOLATION).
            # (A handle opened with zero access does not participate in the
            # sharing check — probed on this machine, 27-dic-2026.) The copy
            # step reads the files INSIDE the folder, which this handle does
            # not block.
            handle = kernel32.CreateFileW(
                str(s1), 0x80000000, 0b011, None, 3, 0x02000000, None
            )
            assert handle is not None and int(handle) != -1

            with pytest.raises(SessionBusyError) as excinfo:
                await mgr.delete("s1")

            assert "another process" in str(excinfo.value)
            assert (mgr.active_name, s1.is_dir()) == ("s1", True)
            assert await _read_urls(mgr) == ["https://stays.example/x"]
        finally:
            if handle is not None and int(handle) != -1:
                kernel32.CloseHandle(handle)
            await _dispose_manager(mgr)

    @pytest.mark.asyncio
    async def test_failed_staged_removal_leaves_the_session_deleted_and_cleans_up_next(
        self, home, tmp_path, monkeypatch, caplog
    ):
        """The move succeeded but the staged ``rmtree`` failed: the session IS
        deleted (it moved away from its name), a warning is recorded, the
        staging folder stays — and the NEXT deletion cleans it up."""
        sessions, _config, _backups = home
        mgr = await _make_manager(tmp_path)
        try:
            await mgr.create("s1")
            s1 = sessions / "s1"

            def _fail_rmtree(*args, **kwargs):
                raise OSError("the file is locked by another program")

            with monkeypatch.context() as mp:
                mp.setattr("shutil.rmtree", _fail_rmtree)
                with caplog.at_level(
                    logging.WARNING, logger="pwnproxy.services.session.manager"
                ):
                    # Does NOT raise: the session is deleted either way.
                    await mgr.delete("s1")

            assert (
                mgr.has_active_session,
                s1.exists(),
                "could not be fully removed" in caplog.text,
            ) == (False, False, True)
            staged = [p for p in sessions.iterdir() if p.name.startswith(".deleting-")]
            assert len(staged) == 1
            assert (staged[0] / "traffic.db").exists()

            # The next deletion cleans the leftover up (and deletes itself
            # completely — the staging of THAT one is removed for real).
            await mgr.create("s2")
            await mgr.delete("s2")
            assert [p.name for p in sessions.iterdir() if p.name.startswith(".deleting-")] == []
            assert (sessions / "s2").exists() is False
        finally:
            await _dispose_manager(mgr)

    @pytest.mark.asyncio
    async def test_delete_active_leaves_the_startup_no_session_state(
        self, home, tmp_path
    ):
        """After deleting the active session the engines must NOT point at the
        deleted folder: the manager is left where the startup WITHOUT a
        session leaves it, reads answer empty (never 500) and another session
        can be opened right after."""
        sessions, _config, _backups = home
        mgr = await _make_manager(tmp_path)
        try:
            await mgr.create("s1")
            await _write_flow(mgr, "https://gone.example/x")

            await mgr.delete("s1")

            # The state the no-session startup leaves (_ensure_lazy)...
            assert (
                mgr.active_name,
                mgr.active_path,
                mgr.has_unsaved_changes,
                mgr.scope.enabled,
                mgr.task_store,
            ) == (None, sessions / "default", False, False, None)
            # ...plus engines at the process defaults (the no-session start
            # captures into them), not at the deleted folder. The defaults
            # come from config_dir() (PWNPROXY_CONFIG_DIR wins), never from
            # a hand-built home path.
            from pwnproxy.shared.config_dir import config_dir

            defaults = config_dir()
            assert (
                Path(mgr.get_traffic_engine().url.database),
                Path(mgr.get_scanner_engine().url.database),
            ) == (defaults / "traffic.db", defaults / "scanner_results.db")
            # Reading the default engines works and answers empty...
            assert await _read_urls(mgr) == []
            # ...the deleted folder was not recreated...
            assert (sessions / "s1").exists() is False
            # ...and another session can be opened and works.
            await mgr.create("s2")
            await _write_flow(mgr, "https://next.example/y")
            assert (
                Path(mgr.get_traffic_engine().url.database),
                await _read_urls(mgr),
            ) == (sessions / "s2" / "traffic.db", ["https://next.example/y"])
        finally:
            await _dispose_manager(mgr)


class TestCrawlCountsAsBusy:
    @pytest.mark.asyncio
    async def test_active_crawl_refuses_rename_and_delete_and_is_not_cut(
        self, home, tmp_path
    ):
        sessions, _config, _backups = home
        mgr = await _make_manager(tmp_path)
        try:
            await mgr.create("s1")
            s1 = sessions / "s1"
            await _seed_crawl_job(mgr, "running")

            with pytest.raises(SessionBusyError) as excinfo:
                await mgr.rename_session("s1", "s2")
            assert "still running" in str(excinfo.value)

            with pytest.raises(SessionBusyError) as excinfo:
                await mgr.delete("s1")
            assert "still running" in str(excinfo.value)

            # The crawl was not cut off and the session never moved.
            assert (
                await _crawl_job_statuses(mgr),
                mgr.active_name,
                s1.is_dir(),
                (sessions / "s2").exists(),
            ) == (["running"], "s1", True, False)
        finally:
            await _dispose_manager(mgr)

    @pytest.mark.asyncio
    async def test_finished_crawl_does_not_block(self, home, tmp_path):
        sessions, _config, _backups = home
        mgr = await _make_manager(tmp_path)
        try:
            await mgr.create("s1")
            await _seed_crawl_job(mgr, "completed")

            await mgr.rename_session("s1", "s2")

            assert (mgr.active_name, (sessions / "s2").is_dir()) == ("s2", True)
        finally:
            await _dispose_manager(mgr)

    @pytest.mark.asyncio
    async def test_session_that_never_crawled_creates_no_job_file(
        self, home, tmp_path
    ):
        """The gate opens without creating an empty ``crawler.db``: a session
        that never crawled has no job file at all."""
        sessions, _config, _backups = home
        mgr = await _make_manager(tmp_path)
        try:
            await mgr.create("s1")

            await mgr.rename_session("s1", "s2")

            assert (sessions / "s2" / "crawler.db").exists() is False
        finally:
            await _dispose_manager(mgr)


class TestTaskStoreRunningCheck:
    @pytest.mark.asyncio
    async def test_has_running_tasks_tracks_queued_running_and_cancelled(self, tmp_path):
        engine = create_task_engine(str(tmp_path))
        await init_task_db(engine)
        store = TaskStore(engine)
        await store.init()
        try:
            assert await store.has_running_tasks() is False

            task_id = await store.create("scan", {})
            assert await store.has_running_tasks() is True  # a queued row is running work

            await store.update(task_id, status="running")
            release = asyncio.Event()

            async def _runner() -> None:
                await release.wait()

            store.track(task_id, _runner())
            assert await store.has_running_tasks() is True

            await store.cancel(task_id)
            release.set()
            assert await store.has_running_tasks() is False
        finally:
            await engine.dispose()