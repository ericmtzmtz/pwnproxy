"""``pwnproxy session delete`` when the folder move is refused (review 27-dic-2026).

The CLI contract the revision pins:

* the move to the ``.deleting-*`` staging folder refused (another process —
  the running proxy — has the session open) answers with the clear sentence
  (another process has it open, NOTHING was deleted, and — when the copy ran
  — the final backup copy already exists) and exit code 1;
* ``--no-backup`` skips the copy, so its sentence does not mention a copy;
* nothing was deleted either way: every file stays byte-for-byte and no
  staging folder is left behind.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from apps.terminal.cli import app as cli_app

runner = CliRunner()

#: The exact refusal sentence pieces the CLI must show (rich wraps long lines:
#: every test sets ``COLUMNS=200`` so the sentence stays on one line).
_OTHER_PROCESS = "another process has the folder open"
_NOTHING_DELETED = "Nothing was deleted"
_COPY_EXISTS = "The final backup copy already exists"


def _create_workspace(base: Path, name: str) -> None:
    """A minimal session folder (the CLI delete only needs the folder)."""
    path = base / name
    path.mkdir(parents=True, exist_ok=True)
    meta = {
        "name": name,
        "created_at": "2026-01-01T00:00:00",
        "last_modified": "2026-01-01T00:00:00",
        "version": 1,
    }
    (path / "session.json").write_text(json.dumps(meta), encoding="utf-8")
    (path / "scope.json").write_text(
        json.dumps({"enabled": True, "in_scope": ["*.example.com"], "out_of_scope": []}),
        encoding="utf-8",
    )


def _json_snapshot(folder: Path) -> dict[str, bytes]:
    """The session's JSON files, byte-for-byte."""
    return {path.name: path.read_bytes() for path in sorted(folder.glob("*.json"))}


@pytest.fixture
def workspace(monkeypatch, tmp_path):
    """Temp sessions root + backup folder + a created session; patches active."""
    base = tmp_path / "sessions"
    base.mkdir()
    backups = tmp_path / ".pwnproxy-backup"
    monkeypatch.setattr("pwnproxy.services.session.manager.SESSIONS_ROOT", base)
    monkeypatch.setattr(
        "pwnproxy.services.session.manager.LAST_SESSION_FILE", base / ".last_session"
    )
    monkeypatch.setenv("PWNPROXY_BACKUP_DIR", str(backups))
    # Rich wraps the sentence at the terminal width; 200 keeps it on one line.
    monkeypatch.setenv("COLUMNS", "200")
    _create_workspace(base, "s1")
    return base


class TestRefusedMoveCli:
    def test_refused_move_exits_1_with_the_sentence_and_deletes_nothing(
        self, workspace, monkeypatch
    ):
        """Simulated refusal (Windows: the move is refused because another
        process holds the folder open): exit 1, the sentence, and every file
        byte-for-byte the same."""
        s1 = workspace / "s1"
        before = _json_snapshot(s1)
        real_rename = Path.rename

        def _blocked(self: Path, target):
            # Only the session folder's move is refused; the copy machinery
            # renames other things (staging inside the backup folder).
            if self == s1:
                raise PermissionError("the folder is in use by another process")
            return real_rename(self, target)

        with monkeypatch.context() as mp:
            mp.setattr(Path, "rename", _blocked)
            result = runner.invoke(cli_app, ["session", "delete", "s1"])

        assert result.exit_code == 1, result.output
        assert _OTHER_PROCESS in result.output
        assert _NOTHING_DELETED in result.output
        # The default delete copies first, so the sentence says so.
        assert _COPY_EXISTS in result.output
        # Nothing was deleted: the files are byte-for-byte the same and no
        # staging folder was left behind.
        assert _json_snapshot(s1) == before
        assert [p.name for p in workspace.iterdir() if p.name.startswith(".deleting-")] == []

    def test_no_backup_refusal_sentence_does_not_mention_a_copy(
        self, workspace, monkeypatch
    ):
        """``--no-backup`` (confirmed): the refusal still exits 1 with the
        sentence, but there is no copy, so the sentence does not mention one."""
        s1 = workspace / "s1"
        before = _json_snapshot(s1)
        real_rename = Path.rename

        def _blocked(self: Path, target):
            if self == s1:
                raise PermissionError("the folder is in use by another process")
            return real_rename(self, target)

        with monkeypatch.context() as mp:
            mp.setattr(Path, "rename", _blocked)
            result = runner.invoke(
                cli_app, ["session", "delete", "s1", "--no-backup"], input="y\n"
            )

        assert result.exit_code == 1, result.output
        assert _OTHER_PROCESS in result.output
        assert _NOTHING_DELETED in result.output
        assert _COPY_EXISTS not in result.output
        assert _json_snapshot(s1) == before
        assert [p.name for p in workspace.iterdir() if p.name.startswith(".deleting-")] == []
