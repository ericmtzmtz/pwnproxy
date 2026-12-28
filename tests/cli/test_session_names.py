"""CLI: a bad session name prints the sentence in red and exits 1, no traceback.

Covers ``pwnproxy session info|delete|rename`` and the ``--session`` /
``--session-name`` flags of ``pwnproxy start`` (validated before anything is
started, so no port is bound and no engine is created). Every case checks that
the sessions folder and a sibling folder next to it are byte-for-byte the same.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from apps.terminal.cli import app as cli_app

runner = CliRunner()


def _snapshot(path: Path) -> dict[str, bytes | None]:
    out: dict[str, bytes | None] = {}
    for entry in sorted(path.rglob("*")):
        rel = entry.relative_to(path).as_posix()
        out[rel] = entry.read_bytes() if entry.is_file() else None
    return out


@pytest.fixture
def workspace(monkeypatch, tmp_path):
    root = tmp_path / "sessions"
    root.mkdir()
    sibling = tmp_path / "sibling"
    sibling.mkdir()
    (sibling / "keep.txt").write_text("do not touch", encoding="utf-8")
    for name in ("alpha", "beta"):
        (root / name).mkdir()
        (root / name / "session.json").write_text(f'{{"name": "{name}"}}', encoding="utf-8")
    monkeypatch.setattr("pwnproxy.services.session.manager.SESSIONS_ROOT", root)
    monkeypatch.setattr(
        "pwnproxy.services.session.manager.LAST_SESSION_FILE", root / ".last_session"
    )
    return root, sibling


class TestSessionInfoAndDelete:
    @pytest.mark.parametrize("name", ["", " ", ".", "..", "../sibling"])
    def test_info_refuses_and_touches_nothing(self, workspace, name):
        root, sibling = workspace
        before = (_snapshot(root), _snapshot(sibling))

        result = runner.invoke(cli_app, ["session", "info", name])

        assert (
            result.exit_code,
            f"Session '{name}' not found" in result.output,
            "Traceback" not in result.output,
            _snapshot(root) == before[0],
            _snapshot(sibling) == before[1],
        ) == (1, True, True, True, True)

    @pytest.mark.parametrize("name", ["", " ", ".", "..", "../sibling"])
    def test_delete_refuses_and_touches_nothing(self, workspace, name):
        root, sibling = workspace
        before = (_snapshot(root), _snapshot(sibling))

        result = runner.invoke(cli_app, ["session", "delete", name])

        assert (
            result.exit_code,
            f"Session '{name}' not found" in result.output,
            "Traceback" not in result.output,
            _snapshot(root) == before[0],
            _snapshot(sibling) == before[1],
        ) == (1, True, True, True, True)

    def test_info_and_delete_still_work_for_a_normal_session(self, workspace):
        root, _sibling = workspace

        info = runner.invoke(cli_app, ["session", "info", "alpha"])
        deleted = runner.invoke(cli_app, ["session", "delete", "alpha"])

        assert (
            info.exit_code,
            "alpha" in info.output,
            deleted.exit_code,
            (root / "alpha").exists(),
            (root / "beta").exists(),
        ) == (0, True, 0, False, True)


class TestSessionRename:
    @pytest.mark.parametrize(
        "old, new, fragment",
        [
            ("alpha", "..", "'.' or '..'"),
            ("alpha", "a/b", "cannot contain '/'"),
            ("alpha", "CON", "reserved device"),
            ("alpha", "beta", "already exists"),
            ("", "gamma", "not found"),
            ("..", "gamma", "not found"),
            ("../sibling", "gamma", "not found"),
        ],
    )
    def test_rename_refuses_and_touches_nothing(self, workspace, old, new, fragment):
        root, sibling = workspace
        before = (_snapshot(root), _snapshot(sibling))

        result = runner.invoke(cli_app, ["session", "rename", old, new])

        assert (
            result.exit_code,
            fragment in result.output,
            "Traceback" not in result.output,
            _snapshot(root) == before[0],
            _snapshot(sibling) == before[1],
        ) == (1, True, True, True, True)

    def test_rename_still_works(self, workspace):
        root, _sibling = workspace

        result = runner.invoke(cli_app, ["session", "rename", "alpha", "gamma"])

        assert (
            result.exit_code,
            sorted(p.name for p in root.iterdir() if p.is_dir()),
        ) == (0, ["beta", "gamma"])


class TestStartSessionFlags:
    def test_start_with_a_bad_session_name_exits_1_without_a_trace(self, workspace):
        root, sibling = workspace
        before = (_snapshot(root), _snapshot(sibling))

        result = runner.invoke(cli_app, ["start", "--session", "../sibling"])

        assert (
            result.exit_code,
            "Session '../sibling' not found" in result.output,
            "Traceback" not in result.output,
            _snapshot(root) == before[0],
            _snapshot(sibling) == before[1],
        ) == (1, True, True, True, True)

    @pytest.mark.parametrize("name", ["../escape", "", "CON", "x" * 101])
    def test_start_with_a_bad_new_session_name_exits_1_without_a_trace(self, workspace, name):
        root, sibling = workspace
        before = (_snapshot(root), _snapshot(sibling))

        result = runner.invoke(cli_app, ["start", "--session-name", name])

        assert (
            result.exit_code,
            "Session name" in result.output,
            "Traceback" not in result.output,
            _snapshot(root) == before[0],
            _snapshot(sibling) == before[1],
        ) == (1, True, True, True, True)
