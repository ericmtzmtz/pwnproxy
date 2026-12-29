"""CLI for session and configuration backups.

Contract (design D5 and D6):

* ``pwnproxy session delete`` makes the final verified copy first, through the
  same single deletion path as the API; when the copy fails it exits 1 and the
  session stays whole. ``--no-backup`` is the only way to skip the copy and it
  asks for confirmation.
* ``session backup [name]``, ``session backups [name]``, ``session restore
  <name> [--from <stamp>] [--as <new>]``.
* ``config backups`` and ``config restore [--from <stamp>]``.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest
from typer.testing import CliRunner

from apps.terminal.cli import app as cli_app
from pwnproxy.services.session.backup import (
    BackupFailedError,
    copy_config_if_changed,
    list_config_copies,
    list_session_copies,
)

runner = CliRunner()


def _snapshot(path: Path) -> dict[str, bytes | None]:
    out: dict[str, bytes | None] = {}
    for entry in sorted(path.rglob("*")):
        rel = entry.relative_to(path).as_posix()
        out[rel] = entry.read_bytes() if entry.is_file() else None
    return out


def _make_sqlite(path: Path, values: list[str]) -> None:
    conn = sqlite3.connect(str(path))
    try:
        conn.execute("CREATE TABLE notes (id INTEGER PRIMARY KEY, value TEXT NOT NULL)")
        conn.executemany("INSERT INTO notes (value) VALUES (?)", [(value,) for value in values])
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
    _make_sqlite(path / "traffic.db", values or ["a", "b"])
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


class TestSessionBackupCommands:
    def test_backup_copies_the_named_session(self, home):
        sessions, _config, _backups = home
        path = _make_session(sessions, "alpha")
        result = runner.invoke(cli_app, ["session", "backup", "alpha"])
        assert (
            result.exit_code,
            "Backed up session" in result.output,
            "alpha" in result.output,
            [copy.reason for copy in list_session_copies("alpha")],
        ) == (0, True, True, ["manual"])
        assert path.is_dir()

    def test_backup_without_a_name_uses_the_last_session(self, home):
        sessions, _config, _backups = home
        _make_session(sessions, "alpha")
        (sessions / ".last_session").write_text("alpha", encoding="utf-8")
        result = runner.invoke(cli_app, ["session", "backup"])
        assert (
            result.exit_code,
            [copy.session for copy in list_session_copies("alpha")],
        ) == (0, ["alpha"])

    def test_backup_without_a_name_and_no_last_session_fails_cleanly(self, home):
        result = runner.invoke(cli_app, ["session", "backup"])
        assert (
            result.exit_code,
            "no last session recorded" in result.output,
            "Traceback" not in result.output,
        ) == (1, True, True)

    def test_backup_of_a_missing_session_exits_1(self, home):
        result = runner.invoke(cli_app, ["session", "backup", "ghost"])
        assert (
            result.exit_code,
            "Session 'ghost' not found" in result.output,
            "Traceback" not in result.output,
        ) == (1, True, True)

    def test_backups_lists_one_session_or_all(self, home):
        sessions, _config, _backups = home
        _make_session(sessions, "alpha")
        _make_session(sessions, "beta")
        runner.invoke(cli_app, ["session", "backup", "alpha"])
        runner.invoke(cli_app, ["session", "backup", "beta"])

        one = runner.invoke(cli_app, ["session", "backups", "alpha"])
        everything = runner.invoke(cli_app, ["session", "backups"])

        assert (
            one.exit_code,
            "alpha" in one.output,
            "beta" not in one.output,
            everything.exit_code,
            "alpha" in everything.output,
            "beta" in everything.output,
            "manual" in everything.output,
        ) == (0, True, True, 0, True, True, True)

    def test_backups_shows_a_protected_copy_in_words(self, home):
        sessions, _config, _backups = home
        _make_session(sessions, "alpha")
        runner.invoke(cli_app, ["session", "backup", "alpha"])
        # The working folder was lost and the name is used again: the newest
        # previous copy is protected.
        from pwnproxy.services.session.backup import protect_previous_copies_on_creation

        assert protect_previous_copies_on_creation("alpha") is not None

        result = runner.invoke(cli_app, ["session", "backups", "alpha"])

        assert (
            result.exit_code,
            "kept:" in result.output,
            "created again with this name"
            in " ".join(result.output.replace("\u2502", " ").split()),
        ) == (0, True, True)

    def test_backups_says_when_there_are_none(self, home):
        sessions, _config, _backups = home
        _make_session(sessions, "alpha")
        none_for_session = runner.invoke(cli_app, ["session", "backups", "alpha"])
        none_at_all = runner.invoke(cli_app, ["session", "backups"])
        assert (
            none_for_session.exit_code,
            "No backup copies for session" in none_for_session.output,
            none_at_all.exit_code,
            "No backup copies found" in none_at_all.output,
        ) == (0, True, 0, True)


class TestSessionDeleteCli:
    def test_delete_makes_the_final_copy_before_removing(self, home):
        sessions, _config, _backups = home
        _make_session(sessions, "alpha", ["evidence"])
        result = runner.invoke(cli_app, ["session", "delete", "alpha"])
        copies = list_session_copies("alpha")
        assert (
            result.exit_code,
            (sessions / "alpha").exists(),
            [copy.reason for copy in copies],
            "Deleted session" in result.output,
        ) == (0, False, ["delete"], True)

    def test_delete_keeps_the_session_whole_and_exits_1_when_the_copy_fails(self, home, monkeypatch):
        sessions, _config, _backups = home
        path = _make_session(sessions, "alpha")
        before = _snapshot(path)

        def _fail(_path, _reason, *, session_name=None, now=None):
            raise BackupFailedError("disk is on fire")

        monkeypatch.setattr("pwnproxy.services.session.manager.backup_session", _fail)

        result = runner.invoke(cli_app, ["session", "delete", "alpha"])

        assert (
            result.exit_code,
            "disk is on fire" in result.output,
            "Traceback" not in result.output,
            (sessions / "alpha").is_dir(),
            _snapshot(path) == before,
            list_session_copies("alpha"),
        ) == (1, True, True, True, True, [])

    def test_no_backup_asks_and_aborts_on_no(self, home):
        sessions, _config, _backups = home
        _make_session(sessions, "alpha")
        result = runner.invoke(
            cli_app, ["session", "delete", "alpha", "--no-backup"], input="n\n"
        )
        assert (
            result.exit_code,
            "Aborted" in result.output,
            (sessions / "alpha").is_dir(),
            list_session_copies("alpha"),
        ) == (1, True, True, [])

    def test_no_backup_confirmed_deletes_without_copying(self, home):
        sessions, _config, _backups = home
        _make_session(sessions, "alpha")
        result = runner.invoke(
            cli_app, ["session", "delete", "alpha", "--no-backup"], input="y\n"
        )
        assert (
            result.exit_code,
            (sessions / "alpha").exists(),
            list_session_copies("alpha"),
        ) == (0, False, [])


class TestSessionRestoreCli:
    def test_restore_brings_back_a_deleted_session(self, home):
        sessions, _config, _backups = home
        path = _make_session(sessions, "alpha", ["kept"])
        runner.invoke(cli_app, ["session", "delete", "alpha"])
        assert path.exists() is False

        result = runner.invoke(cli_app, ["session", "restore", "alpha"])

        assert (
            result.exit_code,
            "Restored session" in result.output,
            (sessions / "alpha" / "session.json").is_file(),
            (sessions / "alpha" / "notes.txt").read_text(encoding="utf-8"),
        ) == (0, True, True, "notes of alpha")

    def test_restore_suggests_as_and_accepts_it(self, home):
        sessions, _config, _backups = home
        _make_session(sessions, "alpha", ["copied"])
        runner.invoke(cli_app, ["session", "backup", "alpha"])

        refused = runner.invoke(cli_app, ["session", "restore", "alpha"])
        accepted = runner.invoke(cli_app, ["session", "restore", "alpha", "--as", "beta"])

        assert (
            refused.exit_code,
            "--as alpha-restored" in refused.output,
            accepted.exit_code,
            (sessions / "beta" / "session.json").is_file(),
            (sessions / "alpha" / "notes.txt").read_text(encoding="utf-8"),
        ) == (1, True, 0, True, "notes of alpha")

    def test_restore_from_an_older_stamp(self, home):
        sessions, _config, _backups = home
        path = _make_session(sessions, "alpha", ["old"])
        runner.invoke(cli_app, ["session", "backup", "alpha"])
        old_id = list_session_copies("alpha")[0].id
        (path / "traffic.db").unlink()
        _make_sqlite(path / "traffic.db", ["new"])
        runner.invoke(cli_app, ["session", "backup", "alpha"])

        result = runner.invoke(
            cli_app, ["session", "restore", "alpha", "--from", old_id, "--as", "beta"]
        )

        conn = sqlite3.connect(sessions / "beta" / "traffic.db")
        try:
            rows = [row[0] for row in conn.execute("SELECT value FROM notes")]
        finally:
            conn.close()
        assert (result.exit_code, rows) == (0, ["old"])

    def test_restore_with_an_invalid_as_name_exits_1(self, home):
        sessions, _config, _backups = home
        _make_session(sessions, "alpha")
        runner.invoke(cli_app, ["session", "backup", "alpha"])
        result = runner.invoke(cli_app, ["session", "restore", "alpha", "--as", "../evil"])
        assert (
            result.exit_code,
            "Session name cannot contain '/'" in result.output,
            "Traceback" not in result.output,
            sorted(entry.name for entry in sessions.iterdir() if entry.is_dir()),
        ) == (1, True, True, ["alpha"])


class TestConfigCommands:
    def test_config_backups_and_restore(self, home):
        _sessions, config, _backups = home
        config_file = config / "config.toml"
        config_file.write_text('value = "old"\n', encoding="utf-8")
        copy_config_if_changed()
        config_file.write_text('value = "new"\n', encoding="utf-8")

        listed = runner.invoke(cli_app, ["config", "backups"])
        restored = runner.invoke(cli_app, ["config", "restore"])

        assert (
            listed.exit_code,
            "Configuration backup copies" in listed.output,
            restored.exit_code,
            "Restored configuration" in restored.output,
            "must be restarted" in restored.output,
            config_file.read_text(encoding="utf-8"),
            len(list_config_copies()) == 2,
        ) == (0, True, 0, True, True, 'value = "old"\n', True)

    def test_config_backups_says_when_there_are_none(self, home):
        result = runner.invoke(cli_app, ["config", "backups"])
        assert (result.exit_code, "No configuration backup copies" in result.output) == (
            0,
            True,
        )

    def test_config_restore_without_copies_exits_1(self, home):
        result = runner.invoke(cli_app, ["config", "restore"])
        assert (
            result.exit_code,
            "No configuration backup copies found" in result.output,
            "Traceback" not in result.output,
        ) == (1, True, True)
