"""Where the copies live and how ``[backup]`` is read and validated.

Contract (design D1 and D3):

* ``backup_dir()`` order: ``PWNPROXY_BACKUP_DIR``, then ``[backup] path`` in
  ``config.toml``, then the sibling of the configuration folder named
  ``<config folder name>-backup``.
* A backup folder equal to, inside or above the configuration folder or the
  sessions folder is refused with a clear sentence; backups are then off and
  the status says why.
* ``[backup]`` has ``enabled`` (bool, default true), ``interval_minutes`` (5 to
  1440, default 30) and ``path``; an invalid value falls back to its default
  with a warning and never blocks startup.
"""

from __future__ import annotations

import logging
from pathlib import Path

import pytest

from pwnproxy.services.session import backup
from pwnproxy.services.session.backup_settings import (
    DEFAULT_INTERVAL_MINUTES,
    MAX_INTERVAL_MINUTES,
    MIN_INTERVAL_MINUTES,
    BackupSettings,
    load_backup_settings,
)
from pwnproxy.shared.config_dir import backup_dir, default_backup_dir


@pytest.fixture
def isolated(monkeypatch, tmp_path):
    """A configuration folder, a sessions folder and a sibling backup folder."""
    config = tmp_path / ".pwnproxy"
    config.mkdir()
    sessions = tmp_path / "data" / "sessions"
    sessions.mkdir(parents=True)
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(config))
    monkeypatch.delenv("PWNPROXY_BACKUP_DIR", raising=False)
    monkeypatch.setattr("pwnproxy.services.session.manager.SESSIONS_ROOT", sessions)
    monkeypatch.setattr(
        "pwnproxy.services.session.manager.LAST_SESSION_FILE", sessions / ".last_session"
    )
    return config, sessions


class TestBackupSettings:
    def test_missing_file_yields_defaults_silently(self, tmp_path):
        settings = load_backup_settings(tmp_path / "absent.toml")
        assert settings == BackupSettings()

    def test_valid_values_are_kept(self, tmp_path):
        path = tmp_path / "config.toml"
        path.write_text(
            '[backup]\nenabled = false\ninterval_minutes = 5\npath = "D:/copies"\n',
            encoding="utf-8",
        )
        settings = load_backup_settings(path)
        assert (settings.enabled, settings.interval_minutes, settings.path, settings.warnings) == (
            False,
            MIN_INTERVAL_MINUTES,
            "D:/copies",
            (),
        )

    def test_upper_interval_boundary_is_accepted(self, tmp_path):
        path = tmp_path / "config.toml"
        path.write_text("[backup]\ninterval_minutes = 1440\n", encoding="utf-8")
        settings = load_backup_settings(path)
        assert (settings.interval_minutes, settings.warnings) == (
            MAX_INTERVAL_MINUTES,
            (),
        )

    @pytest.mark.parametrize("value", ["4", "1441", '"30"', "true", "3.5"])
    def test_invalid_interval_falls_back_with_a_warning(self, tmp_path, value):
        path = tmp_path / "config.toml"
        path.write_text(f"[backup]\ninterval_minutes = {value}\n", encoding="utf-8")
        settings = load_backup_settings(path)
        assert (
            settings.interval_minutes,
            len(settings.warnings),
            "interval_minutes" in settings.warnings[0],
            str(DEFAULT_INTERVAL_MINUTES) in settings.warnings[0],
        ) == (DEFAULT_INTERVAL_MINUTES, 1, True, True)

    @pytest.mark.parametrize("value", ['"yes"', "1", "0"])
    def test_invalid_enabled_falls_back_to_true_with_a_warning(self, tmp_path, value):
        path = tmp_path / "config.toml"
        path.write_text(f"[backup]\nenabled = {value}\n", encoding="utf-8")
        settings = load_backup_settings(path)
        assert (settings.enabled, len(settings.warnings), "enabled" in settings.warnings[0]) == (
            True,
            1,
            True,
        )

    @pytest.mark.parametrize("value", ["123", '""', '"   "'])
    def test_invalid_path_falls_back_to_the_default_with_a_warning(self, tmp_path, value):
        path = tmp_path / "config.toml"
        path.write_text(f"[backup]\npath = {value}\n", encoding="utf-8")
        settings = load_backup_settings(path)
        assert (settings.path, len(settings.warnings), "path" in settings.warnings[0]) == (
            None,
            1,
            True,
        )

    def test_malformed_file_falls_back_to_defaults_with_a_warning(self, tmp_path):
        path = tmp_path / "config.toml"
        path.write_text("[backup\nenabled = true\n", encoding="utf-8")
        settings = load_backup_settings(path)
        assert (settings.enabled, settings.interval_minutes, len(settings.warnings)) == (
            True,
            DEFAULT_INTERVAL_MINUTES,
            1,
        )

    def test_backup_section_of_another_type_falls_back_with_a_warning(self, tmp_path):
        path = tmp_path / "config.toml"
        path.write_text('backup = "yes"\n', encoding="utf-8")
        settings = load_backup_settings(path)
        assert (
            settings.enabled,
            settings.interval_minutes,
            settings.path,
            len(settings.warnings),
        ) == (True, DEFAULT_INTERVAL_MINUTES, None, 1)

    def test_invalid_value_is_logged_as_a_warning(self, tmp_path, caplog):
        path = tmp_path / "config.toml"
        path.write_text("[backup]\ninterval_minutes = 1\n", encoding="utf-8")
        with caplog.at_level(logging.WARNING, logger="pwnproxy.services.session.backup_settings"):
            load_backup_settings(path)
        assert any("interval_minutes" in record.getMessage() for record in caplog.records)


class TestBackupDirResolution:
    def test_env_wins_over_file_and_default(self, isolated, monkeypatch, tmp_path):
        config, _sessions = isolated
        (config / "config.toml").write_text(
            '[backup]\npath = "from-file"\n', encoding="utf-8"
        )
        override = tmp_path / "from-env"
        monkeypatch.setenv("PWNPROXY_BACKUP_DIR", str(override))
        assert backup_dir() == override

    def test_configured_path_used_without_env(self, isolated, tmp_path):
        config, _sessions = isolated
        configured = tmp_path / "from-file"
        (config / "config.toml").write_text(
            f'[backup]\npath = "{configured.as_posix()}"\n', encoding="utf-8"
        )
        assert backup_dir() == configured

    def test_configured_path_expands_tilde(self, isolated):
        config, _sessions = isolated
        (config / "config.toml").write_text('[backup]\npath = "~/copies"\n', encoding="utf-8")
        assert backup_dir() == Path.home() / "copies"

    def test_default_is_the_sibling_of_the_configuration_folder(self, isolated):
        config, _sessions = isolated
        assert backup_dir() == config.parent / f"{config.name}-backup"
        assert backup_dir() == default_backup_dir(config)

    def test_default_for_the_real_home_is_dot_pwnproxy_backup(self):
        assert default_backup_dir(Path("/home/u/.pwnproxy")) == Path("/home/u/.pwnproxy-backup")


class TestBackupLocationProblem:
    def test_a_sibling_folder_is_safe(self, isolated):
        config, _sessions = isolated
        assert backup.backup_location_problem(config.parent / ".pwnproxy-backup") is None

    @pytest.mark.parametrize("relation", ["same", "inside", "above"])
    def test_configuration_folder_relations_are_refused(self, isolated, relation):
        config, _sessions = isolated
        candidate = {
            "same": config,
            "inside": config / "backups",
            "above": config.parent,
        }[relation]
        problem = backup.backup_location_problem(candidate)
        assert (
            problem is not None,
            "configuration folder" in problem,
            "backup folder" in problem,
        ) == (True, True, True)

    @pytest.mark.parametrize("relation", ["same", "inside", "above"])
    def test_sessions_folder_relations_are_refused_too(self, isolated, relation):
        config, sessions = isolated
        # A backup folder that is safe with respect to the configuration folder
        # but wrong with respect to the (separate) sessions folder.
        candidate = {
            "same": sessions,
            "inside": sessions / "backups",
            "above": sessions.parent,
        }[relation]
        problem = backup.backup_location_problem(candidate)
        assert (
            problem is not None,
            "sessions folder" in problem,
            "configuration folder" not in problem,
        ) == (True, True, True)

    def test_backup_root_raises_a_location_error(self, isolated, monkeypatch):
        config, _sessions = isolated
        monkeypatch.setenv("PWNPROXY_BACKUP_DIR", str(config / "backups"))
        with pytest.raises(backup.BackupLocationError) as exc:
            backup.backup_root()
        assert "is inside the configuration folder" in str(exc.value)

    def test_status_reports_a_refused_location_as_the_last_error(self, isolated, monkeypatch):
        config, _sessions = isolated
        monkeypatch.setenv("PWNPROXY_BACKUP_DIR", str(config))
        state = backup.status()
        assert (
            state["enabled"],
            state["last_error"] is not None and "configuration folder" in state["last_error"],
            state["sessions"],
            (config / "sessions").exists(),
        ) == (False, True, {}, False)
