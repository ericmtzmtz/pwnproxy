"""``pwnproxy session list`` surfaces the legacy-sessions notice on stderr."""

from pathlib import Path

import pytest
from typer.testing import CliRunner

from apps.terminal.cli import app as cli_app
from pwnproxy.services.session import manager as manager_module
from pwnproxy.shared.config_dir import CONFIG_DIR_ENV

runner = CliRunner()


@pytest.fixture
def moved_home(tmp_path, monkeypatch):
    """A fake home holding old sessions; ``PWNPROXY_CONFIG_DIR`` points elsewhere."""
    home = tmp_path / "home"
    cfg = tmp_path / "cfg"
    legacy = home / ".pwnproxy" / "sessions"
    for name in ("old-one", "old-two"):
        (legacy / name).mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv(CONFIG_DIR_ENV, str(cfg))
    # Wide terminal so rich does not wrap the long paths the notice prints.
    monkeypatch.setenv("COLUMNS", "200")
    return home, cfg


def test_session_list_prints_the_notice_on_stderr(moved_home):
    home, _cfg = moved_home
    result = runner.invoke(cli_app, ["session", "list"])
    assert result.exit_code == 0
    assert "2 sessions left behind" in result.stderr
    assert str(home / ".pwnproxy" / "sessions") in result.stderr
    assert str(Path(manager_module.SESSIONS_ROOT)) in result.stderr


def test_session_list_is_silent_without_legacy_sessions(tmp_path, monkeypatch):
    home = tmp_path / "home"
    cfg = tmp_path / "cfg"
    (home / ".pwnproxy").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv(CONFIG_DIR_ENV, str(cfg))
    monkeypatch.setenv("COLUMNS", "200")
    result = runner.invoke(cli_app, ["session", "list"])
    assert result.exit_code == 0
    assert "left behind" not in (result.stderr or "")
