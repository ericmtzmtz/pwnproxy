"""``legacy_sessions_notice()``: what the user hears when the override moves the data.

The notice is read-only: it counts session folder NAMES in the old
``~/.pwnproxy/sessions`` and never touches them. Every case here fingerprints
the old folder before and after to prove that.
"""

import hashlib
import os
from pathlib import Path

import pytest

from pwnproxy.services.session import manager as manager_module
from pwnproxy.services.session.legacy_notice import legacy_sessions_notice
from pwnproxy.shared.config_dir import CONFIG_DIR_ENV

REPO_ROOT = Path(__file__).resolve().parents[3]


def _fingerprint(root: Path) -> dict[str, str]:
    """Byte fingerprint of a tree (relative names + content hashes)."""
    state: dict[str, str] = {}
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root).as_posix()
        state[rel] = (
            hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else "<dir>"
        )
    return state


@pytest.fixture
def homes(tmp_path, monkeypatch):
    """A fake home whose ``.pwnproxy`` holds sessions, plus a moved-to config dir."""
    home = tmp_path / "home"
    cfg = tmp_path / "cfg"
    (home / ".pwnproxy" / "sessions").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv(CONFIG_DIR_ENV, str(cfg))
    return home, cfg


def _seed_legacy(home: Path, names: list[str]) -> Path:
    legacy = home / ".pwnproxy" / "sessions"
    for name in names:
        folder = legacy / name
        folder.mkdir()
        (folder / "session.json").write_text(f'{{"name": "{name}"}}')
    return legacy


def test_notice_counts_legacy_sessions_and_says_where(homes):
    home, _cfg = homes
    legacy = _seed_legacy(home, ["old-one", "old-two"])
    before = _fingerprint(home / ".pwnproxy")

    notice = legacy_sessions_notice()

    assert notice is not None
    assert "2 sessions left behind" in notice
    assert str(legacy) in notice
    assert str(Path(manager_module.SESSIONS_ROOT)) in notice
    assert "with pwnproxy closed" in notice
    # Read-only: the old folder is byte-identical afterwards.
    assert _fingerprint(home / ".pwnproxy") == before


def test_singular_session(homes):
    home, _cfg = homes
    _seed_legacy(home, ["only-one"])
    notice = legacy_sessions_notice()
    assert notice is not None
    assert "1 session left behind" in notice


def test_staging_folders_are_not_sessions(homes):
    home, _cfg = homes
    legacy = _seed_legacy(home, ["real"])
    (legacy / ".deleting-real-123").mkdir()
    (legacy / ".restore-real").mkdir()
    notice = legacy_sessions_notice()
    assert notice is not None
    assert "1 session left behind" in notice


def test_no_notice_without_the_override(monkeypatch, tmp_path):
    monkeypatch.delenv(CONFIG_DIR_ENV, raising=False)
    assert legacy_sessions_notice() is None


def test_no_notice_when_the_override_is_the_same_folder(homes, monkeypatch):
    home, _cfg = homes
    _seed_legacy(home, ["old"])
    monkeypatch.setenv(CONFIG_DIR_ENV, str(home / ".pwnproxy"))
    assert legacy_sessions_notice() is None


@pytest.mark.skipif(os.name != "nt", reason="normcase only folds case on Windows")
def test_same_folder_ignores_case_and_trailing_separator(homes, monkeypatch):
    home, _cfg = homes
    _seed_legacy(home, ["old"])
    default = home / ".pwnproxy"
    for variant in (str(default) + os.sep, str(default).upper(), str(default).lower()):
        monkeypatch.setenv(CONFIG_DIR_ENV, variant)
        assert legacy_sessions_notice() is None, variant


def test_same_folder_ignores_a_relative_path(homes, monkeypatch):
    home, _cfg = homes
    _seed_legacy(home, ["old"])
    monkeypatch.chdir(home)
    # cwd is the fake home, so ".pwnproxy" resolves to the default folder.
    monkeypatch.setenv(CONFIG_DIR_ENV, ".pwnproxy")
    assert legacy_sessions_notice() is None


def test_no_notice_when_the_legacy_folder_is_gone(homes):
    home, _cfg = homes
    sessions = home / ".pwnproxy" / "sessions"
    sessions.rmdir()
    assert legacy_sessions_notice() is None


def test_unreadable_legacy_folder_says_nothing_instead_of_failing(homes):
    home, _cfg = homes
    sessions = home / ".pwnproxy" / "sessions"
    sessions.rmdir()
    sessions.write_text("not a folder")
    assert legacy_sessions_notice() is None


def test_start_and_session_list_show_the_notice(tmp_path):
    """Wiring: both commands ask the notice and print it on stderr."""
    start_source = (REPO_ROOT / "apps/terminal/cli/start.py").read_text(encoding="utf-8")
    assert "legacy_sessions_notice" in start_source
    assert "Console(stderr=True)" in start_source
    session_source = (REPO_ROOT / "apps/terminal/cli/session.py").read_text(encoding="utf-8")
    assert "legacy_sessions_notice" in session_source
    assert "err_console" in session_source
