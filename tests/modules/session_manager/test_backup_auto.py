"""Automatic moments of the copies and the runner that schedules them.

Contract (design D3): the active session is copied at the interval, when
leaving it, when it is opened and on clean shutdown; ``config.toml`` is copied
when its content changes (startup, every tick, shutdown). Copies run in a
thread, never delay opening, and a failed automatic copy is logged and recorded
but breaks neither the process nor the session change.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import threading
from pathlib import Path

import pytest
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.services.session import backup
from pwnproxy.services.session.backup import (
    REASON_CLOSE,
    REASON_INTERVAL,
    REASON_OPEN,
    REASON_SWITCH,
    BackupFailedError,
    backup_session,
    list_config_copies,
    list_session_copies,
    status,
)
from pwnproxy.services.session.backup_auto import AutoBackupRunner
from pwnproxy.services.session.manager import SessionManager
from pwnproxy.services.session.storage import TokenStorage


def _make_session(root: Path, name: str) -> Path:
    path = root / name
    path.mkdir(parents=True)
    (path / "session.json").write_text(json.dumps({"name": name}), encoding="utf-8")
    (path / "notes.txt").write_text(f"notes of {name}", encoding="utf-8")
    return path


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


class TestRunnerMoments:
    @pytest.mark.asyncio
    async def test_opening_a_session_copies_it_in_the_background(self, home):
        sessions, _config, _backups = home
        path = _make_session(sessions, "alpha")
        runner = AutoBackupRunner()
        runner.session_opened(path, "alpha")
        assert list_session_copies("alpha") == []
        await runner.wait_pending(timeout=10)
        assert [copy.reason for copy in list_session_copies("alpha")] == [REASON_OPEN]

    @pytest.mark.asyncio
    async def test_leaving_a_session_copies_the_folder_captured_before_the_change(self, home):
        sessions, _config, _backups = home
        old = _make_session(sessions, "alpha")
        new = _make_session(sessions, "beta")
        runner = AutoBackupRunner()
        runner.session_opened(new, "beta")
        await runner.wait_pending(timeout=10)
        runner.session_left(old, "alpha")
        await runner.wait_pending(timeout=10)
        copied = json.loads((old / "session.json").read_text(encoding="utf-8"))
        assert (
            [copy.reason for copy in list_session_copies("alpha")],
            [copy.reason for copy in list_session_copies("beta")],
            copied["name"],
        ) == ([REASON_SWITCH], [REASON_OPEN], "alpha")

    @pytest.mark.asyncio
    async def test_interval_fires_when_it_is_due_and_skips_an_unchanged_session(self, home):
        sessions, _config, _backups = home
        path = _make_session(sessions, "alpha")
        clock = {"now": 0.0}
        runner = AutoBackupRunner(monotonic=lambda: clock["now"])
        runner.session_opened(path, "alpha")
        await runner.wait_pending(timeout=10)

        clock["now"] = 30 * 60 - 1
        await runner.tick()
        await runner.wait_pending(timeout=10)
        before_due = [copy.reason for copy in list_session_copies("alpha")]

        clock["now"] = 30 * 60
        await runner.tick()
        await runner.wait_pending(timeout=10)
        unchanged = [copy.reason for copy in list_session_copies("alpha")]

        (path / "notes.txt").write_text("changed", encoding="utf-8")
        clock["now"] = 2 * 30 * 60
        await runner.tick()
        await runner.wait_pending(timeout=10)
        changed = [copy.reason for copy in list_session_copies("alpha")]
        assert (before_due, unchanged, changed) == (
            [REASON_OPEN],
            [REASON_OPEN],
            [REASON_INTERVAL, REASON_OPEN],
        )

    @pytest.mark.asyncio
    async def test_clean_shutdown_copies_the_active_session_and_the_config(self, home):
        sessions, config, _backups = home
        (config / "config.toml").write_text("[backup]\nenabled = true\n", encoding="utf-8")
        path = _make_session(sessions, "alpha")
        runner = AutoBackupRunner()
        runner.session_opened(path, "alpha")
        await runner.wait_pending(timeout=10)
        (path / "notes.txt").write_text("work done before closing", encoding="utf-8")

        await runner.stop(path, "alpha")

        assert (
            [copy.reason for copy in list_session_copies("alpha")],
            len(list_config_copies()),
            runner._active,
        ) == ([REASON_CLOSE, REASON_OPEN], 1, None)

    @pytest.mark.asyncio
    async def test_clean_shutdown_skips_the_close_copy_when_nothing_changed(self, home):
        sessions, _config, _backups = home
        path = _make_session(sessions, "alpha")
        runner = AutoBackupRunner()
        runner.session_opened(path, "alpha")
        await runner.wait_pending(timeout=10)
        await runner.stop(path, "alpha")
        assert [copy.reason for copy in list_session_copies("alpha")] == [REASON_OPEN]

    @pytest.mark.asyncio
    async def test_config_is_copied_when_it_changes_at_startup_tick_and_shutdown(self, home):
        sessions, config, _backups = home
        config_file = config / "config.toml"
        config_file.write_text("value = 1\n", encoding="utf-8")
        path = _make_session(sessions, "alpha")
        runner = AutoBackupRunner()
        runner.start()
        await runner.wait_pending(timeout=10)
        startup = len(list_config_copies())

        config_file.write_text("value = 2\n", encoding="utf-8")
        await runner.tick()
        await runner.wait_pending(timeout=10)
        ticked = len(list_config_copies())

        config_file.write_text("value = 3\n", encoding="utf-8")
        await runner.stop(path, "alpha")
        shutdown = len(list_config_copies())
        reasons = [copy.path.joinpath("config.toml").read_text(encoding="utf-8") for copy in list_config_copies()]
        assert (startup, ticked, shutdown, sorted(reasons)) == (
            1,
            2,
            3,
            sorted(["value = 1\n", "value = 2\n", "value = 3\n"]),
        )

    @pytest.mark.asyncio
    async def test_enabled_false_stops_every_automatic_copy(self, home):
        sessions, config, backups = home
        (config / "config.toml").write_text("[backup]\nenabled = false\n", encoding="utf-8")
        path = _make_session(sessions, "alpha")
        runner = AutoBackupRunner()
        runner.session_opened(path, "alpha")
        await runner.tick()
        await runner.stop(path, "alpha")
        assert (
            backups.exists(),
            list_session_copies("alpha"),
            list_config_copies(),
            status()["enabled"],
        ) == (False, [], [], False)

    @pytest.mark.asyncio
    async def test_a_failed_automatic_copy_is_recorded_and_breaks_nothing(self, home):
        sessions, _config, _backups = home
        path = _make_session(sessions, "alpha")
        (path / "broken.db").write_bytes(b"SQLite format 3\x00" + b"\x00" * 64)
        runner = AutoBackupRunner()
        runner.session_opened(path, "alpha")
        await runner.wait_pending(timeout=10)
        state = status()
        assert (
            list_session_copies("alpha"),
            state["last_error"] is not None and "broken.db" in state["last_error"],
            state["last_success_at"],
        ) == ([], True, None)

    @pytest.mark.asyncio
    async def test_a_refused_backup_folder_warns_once_and_does_not_copy(self, home, monkeypatch):
        sessions, config, _backups = home
        monkeypatch.setenv("PWNPROXY_BACKUP_DIR", str(config / "nested"))
        path = _make_session(sessions, "alpha")
        runner = AutoBackupRunner()
        runner.session_opened(path, "alpha")
        await runner.wait_pending(timeout=10)
        with pytest.raises(backup.BackupLocationError):
            list_session_copies("alpha")
        assert (
            (config / "nested").exists(),
            status()["last_error"] is not None
            and "is inside the configuration folder" in status()["last_error"],
        ) == (False, True)

    @pytest.mark.asyncio
    async def test_a_manual_copy_is_never_skipped_even_when_unchanged(self, home):
        sessions, _config, _backups = home
        path = _make_session(sessions, "alpha")
        runner = AutoBackupRunner()
        runner.session_opened(path, "alpha")
        await runner.wait_pending(timeout=10)
        result = backup_session(path, backup.REASON_MANUAL)
        assert (result.created, [c.reason for c in list_session_copies("alpha")]) == (
            True,
            [backup.REASON_MANUAL, REASON_OPEN],
        )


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


class TestManagerWiring:
    @pytest.mark.asyncio
    async def test_create_and_switch_copy_the_session_opened_and_the_one_left(self, home, tmp_path):
        sessions, _config, _backups = home
        mgr = await _make_manager(tmp_path)
        try:
            await mgr.create("alpha")
            await mgr._backups.wait_pending(timeout=15)
            await mgr.create("beta")
            await mgr._backups.wait_pending(timeout=15)
            assert (
                sorted(copy.reason for copy in list_session_copies("alpha")),
                [copy.reason for copy in list_session_copies("beta")],
            ) == (sorted([REASON_OPEN, REASON_SWITCH]), [REASON_OPEN])
        finally:
            await _dispose_manager(mgr)

    @pytest.mark.asyncio
    async def test_delete_makes_the_final_copy_and_then_removes_the_session(self, home, tmp_path):
        sessions, _config, _backups = home
        mgr = await _make_manager(tmp_path)
        try:
            await mgr.create("alpha")
            await mgr.create("beta")
            await mgr._backups.wait_pending(timeout=15)
            await mgr.delete("alpha")
            assert (
                (sessions / "alpha").exists(),
                list_session_copies("alpha")[0].reason,
                (sessions / "beta").exists(),
            ) == (False, "delete", True)
        finally:
            await _dispose_manager(mgr)

    @pytest.mark.asyncio
    async def test_delete_keeps_the_session_whole_when_the_final_copy_fails(
        self, home, tmp_path, monkeypatch
    ):
        sessions, _config, _backups = home
        mgr = await _make_manager(tmp_path)
        try:
            await mgr.create("alpha")
            await mgr.create("beta")
            await mgr._backups.wait_pending(timeout=15)
            before = {
                entry.relative_to(sessions / "alpha").as_posix(): entry.read_bytes()
                for entry in sorted((sessions / "alpha").rglob("*"))
                if entry.is_file()
            }

            def _fail(_path, reason, *, session_name=None, now=None):
                raise BackupFailedError("disk is on fire")

            monkeypatch.setattr("pwnproxy.services.session.manager.backup_session", _fail)
            with pytest.raises(BackupFailedError):
                await mgr.delete("alpha")
            after = {
                entry.relative_to(sessions / "alpha").as_posix(): entry.read_bytes()
                for entry in sorted((sessions / "alpha").rglob("*"))
                if entry.is_file()
            }
            assert ((sessions / "alpha").is_dir(), after == before) == (True, True)
        finally:
            await _dispose_manager(mgr)

    @pytest.mark.asyncio
    async def test_stop_copies_the_active_session_as_close(self, home, tmp_path):
        sessions, config, _backups = home
        (config / "config.toml").write_text("x = 1\n", encoding="utf-8")
        mgr = await _make_manager(tmp_path)
        await mgr.create("alpha")
        await mgr._backups.wait_pending(timeout=15)
        (sessions / "alpha" / "notes.txt").write_text("work before shutdown", encoding="utf-8")
        await mgr.stop()
        reasons = [copy.reason for copy in list_session_copies("alpha")]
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
        assert (
            REASON_CLOSE in reasons,
            len(list_config_copies()),
            (sessions / "alpha").is_dir(),
        ) == (True, 1, True)

    @pytest.mark.asyncio
    async def test_start_auto_save_starts_the_backup_tick_loop(self, home, tmp_path):
        sessions, config, _backups = home
        (config / "config.toml").write_text("x = 1\n", encoding="utf-8")
        mgr = await _make_manager(tmp_path)
        try:
            mgr.start_auto_save()
            await mgr._backups.wait_pending(timeout=15)
            assert (
                len(list_config_copies()),
                mgr._backups._loop_task is not None and not mgr._backups._loop_task.done(),
            ) == (1, True)
        finally:
            await _dispose_manager(mgr)

    @pytest.mark.asyncio
    async def test_opening_does_not_wait_for_the_copy(self, home, tmp_path, monkeypatch):
        """The open copy is scheduled in a thread, never awaited by ``create``."""
        sessions, _config, _backups = home
        entered = threading.Event()
        release = threading.Event()
        called: list[tuple[str | None, str]] = []

        def _blocked(path, reason, *, session_name=None, now=None):
            called.append((session_name, reason))
            entered.set()
            release.wait(timeout=15)
            raise BackupFailedError("blocked on purpose")

        monkeypatch.setattr(
            "pwnproxy.services.session.backup_auto.backup.backup_session", _blocked
        )
        mgr = await _make_manager(tmp_path)
        try:
            await mgr.create("alpha")
            started_copy = await asyncio.to_thread(entered.wait, 10)
            release.set()
            await mgr._backups.wait_pending(timeout=15)
            assert (started_copy, called, mgr.active_name) == (
                True,
                [("alpha", REASON_OPEN)],
                "alpha",
            )
        finally:
            release.set()
            await _dispose_manager(mgr)


class TestBackupLeftComparison:
    """`SessionManager._note_backup_left` compares the two folders resolved.

    `Path.resolve()` on Windows can spell the SAME folder with the `\\\\?\\`
    extended-length prefix on one side only; that is not leaving a session and
    must not schedule a `switch` copy. Another folder is still left as before.
    """

    @staticmethod
    def _manager_with_recorder(
        monkeypatch: pytest.MonkeyPatch,
    ) -> tuple[SessionManager, list[tuple[str, Path]]]:
        left: list[tuple[str, Path]] = []
        runner = AutoBackupRunner()
        monkeypatch.setattr(
            runner, "session_left", lambda path, name: left.append((name, path))
        )
        mgr = SessionManager.__new__(SessionManager)
        mgr._backups = runner
        return mgr, left

    def test_the_same_folder_with_the_prefix_is_not_a_session_left(
        self, home, monkeypatch
    ):
        sessions, _config, _backups = home
        folder = _make_session(sessions, "alpha")
        real_resolve = Path.resolve
        returns: list[str] = []

        def fake_resolve(self: Path, strict: bool = False) -> Path:
            resolved = real_resolve(self, strict)
            if self != folder:
                return resolved
            if not returns:
                prefixed = "\\\\?\\" + str(resolved)
                returns.append(prefixed)
                return Path(prefixed)
            returns.append(str(resolved))
            return resolved

        monkeypatch.setattr(Path, "resolve", fake_resolve)
        mgr, left = self._manager_with_recorder(monkeypatch)

        mgr._note_backup_left(("alpha", folder), Path(str(folder)))

        assert (
            left,
            [prefix.startswith("\\\\?\\") for prefix in returns],
        ) == ([], [True, False])

    def test_another_folder_is_still_reported_as_left(self, home, monkeypatch):
        sessions, _config, _backups = home
        alpha = _make_session(sessions, "alpha")
        beta = _make_session(sessions, "beta")
        real_resolve = Path.resolve

        def fake_resolve(self: Path, strict: bool = False) -> Path:
            resolved = real_resolve(self, strict)
            if self == alpha:
                return Path("\\\\?\\" + str(resolved))
            return resolved

        monkeypatch.setattr(Path, "resolve", fake_resolve)
        mgr, left = self._manager_with_recorder(monkeypatch)

        mgr._note_backup_left(("alpha", alpha), beta)

        assert (
            left,
            str(alpha.resolve()).startswith("\\\\?\\"),
            str(beta.resolve()).startswith("\\\\?\\"),
        ) == ([("alpha", alpha)], True, False)
