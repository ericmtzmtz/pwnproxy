"""CLI tests for 'pwnproxy session pick' and 'pwnproxy start --resume-last'.

Both run against a temporary SESSIONS_ROOT/LAST_SESSION_FILE: nothing touches
the real ~/.pwnproxy and no port is opened ('pick' must not start the proxy).
"""

import json
from pathlib import Path
from unittest.mock import patch

import pytest
from typer.testing import CliRunner

from apps.terminal.cli import app as cli_app

runner = CliRunner()


def _create_workspace(base: Path, name: str):
    path = base / name
    path.mkdir(parents=True, exist_ok=True)
    meta = {"name": name, "created_at": "2026-01-01T00:00:00", "last_modified": "2026-01-01T00:00:00", "version": 1}
    (path / "session.json").write_text(json.dumps(meta))
    (path / "scope.json").write_text(json.dumps({"enabled": True, "in_scope": ["*.example.com"], "out_of_scope": []}))
    return path


class _PatchedSessions:
    """Points every SESSIONS_ROOT/LAST_SESSION_FILE reader at a temp folder."""

    def __init__(self, tmp_path: Path):
        self.root = tmp_path / "sessions"
        self.last_file = tmp_path / ".last_session"
        self.root.mkdir(parents=True, exist_ok=True)
        self._patches = [
            patch("pwnproxy.services.session.manager.SESSIONS_ROOT", self.root),
            patch("pwnproxy.services.session.manager.LAST_SESSION_FILE", self.last_file),
        ]

    def __enter__(self):
        for p in self._patches:
            p.start()
        return self

    def __exit__(self, *exc):
        for p in self._patches:
            p.stop()
        return False


class TestSessionPick:
    def test_quit_exits_with_code_2_and_writes_nothing(self, tmp_path):
        with _PatchedSessions(tmp_path) as sessions:
            result = runner.invoke(cli_app, ["session", "pick"], input="q\n")
            assert result.exit_code == 2
            assert list(sessions.root.iterdir()) == []
            assert not sessions.last_file.exists()

    def test_new_session_is_created_and_recorded_as_last(self, tmp_path):
        with _PatchedSessions(tmp_path) as sessions:
            # Empty sessions: "[1] Create a new session  [q] Quit" -> 1, then the name.
            result = runner.invoke(cli_app, ["session", "pick"], input="1\nbrandnew\n")
            assert result.exit_code == 0, result.output
            assert (sessions.root / "brandnew" / "session.json").exists()
            assert sessions.last_file.read_text().strip() == "brandnew"

    def test_picking_an_existing_session_rewrites_the_last_session(self, tmp_path):
        with _PatchedSessions(tmp_path) as sessions:
            _create_workspace(sessions.root, "alpha")
            _create_workspace(sessions.root, "beta")
            sessions.last_file.write_text("alpha")
            # Two sessions: "[1] Resume  [2] Browse all sessions  [3] New session  [q] Quit"
            # -> 2 (browse), then number 2 (beta).
            result = runner.invoke(cli_app, ["session", "pick"], input="2\n2\n")
            assert result.exit_code == 0, result.output
            assert sessions.last_file.read_text().strip() == "beta"

    def test_a_bad_new_name_asks_for_the_name_again(self, tmp_path):
        with _PatchedSessions(tmp_path) as sessions:
            # Empty sessions: "[1] Create a new session  [q] Quit" -> 1, then a
            # name that leaves the folder, then a good one.
            result = runner.invoke(cli_app, ["session", "pick"], input="1\n../evil\nokname\n")
            assert result.exit_code == 0, result.output
            assert sorted(p.name for p in sessions.root.iterdir()) == ["okname"]
            assert "Session name cannot contain '/'" in result.output

    def test_an_existing_name_asks_for_the_name_again(self, tmp_path):
        with _PatchedSessions(tmp_path) as sessions:
            _create_workspace(sessions.root, "alpha")
            # One session: "[1] Browse all sessions  [2] New session  [q] Quit"
            # -> 2 (new), "alpha" (already exists), then "alpha2".
            result = runner.invoke(cli_app, ["session", "pick"], input="2\nalpha\nalpha2\n")
            assert result.exit_code == 0, result.output
            assert sorted(p.name for p in sessions.root.iterdir()) == ["alpha", "alpha2"]
            assert "Session 'alpha' already exists" in result.output

    def test_resume_last_choice_keeps_it_as_last_session(self, tmp_path):
        with _PatchedSessions(tmp_path) as sessions:
            _create_workspace(sessions.root, "alpha")
            _create_workspace(sessions.root, "beta")
            sessions.last_file.write_text("alpha")
            # Default answer "1" resumes the recorded last session ("alpha").
            result = runner.invoke(cli_app, ["session", "pick"], input="1\n")
            assert result.exit_code == 0, result.output
            assert sessions.last_file.read_text().strip() == "alpha"


class TestResumeLastFlag:
    @pytest.mark.parametrize(
        "conflicting_args",
        [
            ["--session", "alpha"],
            ["--session-name", "brandnew"],
            ["--no-restore-session"],
        ],
    )
    def test_incompatible_flags_fail_fast_without_starting(self, conflicting_args):
        # Validation happens before any engine/proxy work, so this never binds a port.
        result = runner.invoke(cli_app, ["start", "--resume-last"] + conflicting_args)
        assert result.exit_code != 0
        assert "--resume-last cannot be combined" in result.output