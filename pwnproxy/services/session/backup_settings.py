"""The ``[backup]`` section of ``config.toml``, read and validated.

Three values live there:

* ``enabled`` (bool, default ``true``) — automatic copies. ``false`` stops the
  automatic ones; ``manual`` and ``delete`` copies still work.
* ``interval_minutes`` (int, 5 to 1440, default ``30``) — how often the active
  session is copied while nothing else triggers a copy.
* ``path`` (string) — where the copies live; read by
  :func:`pwnproxy.shared.config_dir.backup_dir`, only accepted here so a bad
  value is reported instead of silently ignored.

A value that is invalid falls back to its default with a warning: reading this
section runs at startup and must never stop the proxy.

The file is read on every call (``PWNPROXY_CONFIG_DIR`` / ``config.toml`` are
resolved each time) so a test can point the configuration at a temporary folder
and a running process picks up an edit on its next check.
"""

from __future__ import annotations

import logging
import tomllib
from dataclasses import dataclass
from pathlib import Path

from pwnproxy.shared.config_dir import config_path

logger = logging.getLogger(__name__)

#: Table name inside ``config.toml``.
BACKUP_TABLE = "backup"

#: Default interval between automatic copies of the active session (minutes).
DEFAULT_INTERVAL_MINUTES = 30

#: Lowest accepted ``[backup] interval_minutes``.
MIN_INTERVAL_MINUTES = 5

#: Highest accepted ``[backup] interval_minutes`` (one day).
MAX_INTERVAL_MINUTES = 1440

__all__ = [
    "BACKUP_TABLE",
    "DEFAULT_INTERVAL_MINUTES",
    "MAX_INTERVAL_MINUTES",
    "MIN_INTERVAL_MINUTES",
    "BackupSettings",
    "load_backup_settings",
]


@dataclass(frozen=True)
class BackupSettings:
    """Validated ``[backup]`` configuration.

    Attributes:
        enabled: Whether automatic copies are on (``manual`` and ``delete``
            copies ignore this flag).
        interval_minutes: Minutes between automatic copies of the active
            session, between :data:`MIN_INTERVAL_MINUTES` and
            :data:`MAX_INTERVAL_MINUTES`.
        path: ``[backup] path`` as written, or ``None`` for the default folder
            next to the configuration folder.
        warnings: One sentence per invalid value that was replaced by its
            default (also logged). Empty when the section is valid.
    """

    enabled: bool = True
    interval_minutes: int = DEFAULT_INTERVAL_MINUTES
    path: str | None = None
    warnings: tuple[str, ...] = ()


def _validate(table: dict, source: str, warnings: list[str]) -> BackupSettings:
    """Turn the raw ``[backup]`` table into a :class:`BackupSettings`."""
    enabled: bool = True
    interval: int = DEFAULT_INTERVAL_MINUTES
    path: str | None = None

    if "enabled" in table:
        raw_enabled = table["enabled"]
        if isinstance(raw_enabled, bool):
            enabled = raw_enabled
        else:
            warnings.append(
                f"Invalid {source} [backup] enabled = {raw_enabled!r} (expected true or false); "
                f"using {str(enabled).lower()}"
            )

    if "interval_minutes" in table:
        raw_interval = table["interval_minutes"]
        if (
            isinstance(raw_interval, int)
            and not isinstance(raw_interval, bool)
            and MIN_INTERVAL_MINUTES <= raw_interval <= MAX_INTERVAL_MINUTES
        ):
            interval = raw_interval
        else:
            warnings.append(
                f"Invalid {source} [backup] interval_minutes = {raw_interval!r} "
                f"(expected an integer from {MIN_INTERVAL_MINUTES} to {MAX_INTERVAL_MINUTES}); "
                f"using {interval}"
            )

    if "path" in table:
        raw_path = table["path"]
        if isinstance(raw_path, str) and raw_path.strip():
            path = raw_path
        else:
            warnings.append(
                f"Invalid {source} [backup] path = {raw_path!r} (expected a folder path); "
                "using the default backup folder next to the configuration folder"
            )

    return BackupSettings(
        enabled=enabled,
        interval_minutes=interval,
        path=path,
        warnings=tuple(warnings),
    )


def load_backup_settings(config_file: Path | None = None) -> BackupSettings:
    """Read and validate ``[backup]`` from ``config.toml``.

    Never raises: a missing file yields the defaults silently, an unreadable or
    malformed file and every invalid value fall back to the default with a
    warning (logged and returned in :attr:`BackupSettings.warnings`).

    Args:
        config_file: File to read; defaults to
            :func:`pwnproxy.shared.config_dir.config_path`.

    Returns:
        The validated settings.
    """
    path = config_file if config_file is not None else config_path()
    if not path.exists():
        return BackupSettings()
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        message = f"Could not read {path} for [backup]: {exc}; using the defaults"
        logger.warning(message)
        return BackupSettings(warnings=(message,))
    table = data.get(BACKUP_TABLE)
    if table is None:
        return BackupSettings()
    if not isinstance(table, dict):
        message = (
            f"Invalid {path} [backup] section (expected a table); using the defaults"
        )
        logger.warning(message)
        return BackupSettings(warnings=(message,))
    warnings: list[str] = []
    settings = _validate(table, str(path), warnings)
    for message in settings.warnings:
        logger.warning(message)
    return settings
