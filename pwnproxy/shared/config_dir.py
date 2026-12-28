"""Single source of truth for the pwnproxy configuration directory.

Why this module exists: ``config_dir()`` started inside
``pwnproxy/plugins/core/config.py``, but the API token files, the REST auth
middleware and the CLI need the same directory and they are **not** part of the
plugin layer. ``pwnproxy/shared/`` may not import ``pwnproxy.plugins`` (the
layering guard in ``tests/architecture/test_layering.py`` enforces the
``plugins -> shared`` direction), so the function moved here and the plugin
config module re-exports it: one implementation, two import paths.

``PWNPROXY_CONFIG_DIR`` wins over ``~/.pwnproxy``. The test suite points it at a
temporary directory for the whole session, so no test ever reads or writes the
developer's real configuration.

The same module answers where the automatic copies live
(:func:`backup_dir`): they must be **outside** the working folder so losing
``~/.pwnproxy`` does not take the copies with it. The order is
``PWNPROXY_BACKUP_DIR``, then ``[backup] path`` in ``config.toml``, then the
sibling of the configuration folder named ``<config folder name>-backup``
(``~/.pwnproxy-backup``). Whether the result is actually safe (a backup folder
inside, equal to or above the configuration or sessions folder is refused) is
checked by :mod:`pwnproxy.services.session.backup`: this module only resolves.
"""

from __future__ import annotations

import os
import tomllib
from pathlib import Path

#: Environment variable that overrides the configuration directory.
CONFIG_DIR_ENV = "PWNPROXY_CONFIG_DIR"

#: Default directory under the user's home.
DEFAULT_CONFIG_DIR_NAME = ".pwnproxy"

#: Environment variable that overrides where the automatic copies live.
BACKUP_DIR_ENV = "PWNPROXY_BACKUP_DIR"

#: Suffix appended to the configuration folder name for the default backup folder.
BACKUP_DIR_SUFFIX = "-backup"

#: File name of the configuration inside :func:`config_dir`.
CONFIG_FILE_NAME = "config.toml"

__all__ = [
    "BACKUP_DIR_ENV",
    "BACKUP_DIR_SUFFIX",
    "CONFIG_DIR_ENV",
    "CONFIG_FILE_NAME",
    "DEFAULT_CONFIG_DIR_NAME",
    "backup_dir",
    "config_dir",
    "config_path",
    "default_backup_dir",
]


def config_dir() -> Path:
    """Return the pwnproxy configuration directory.

    Returns:
        ``PWNPROXY_CONFIG_DIR`` when it is set and non-empty, else
        ``~/.pwnproxy``. The directory is not created here: callers create it
        when they actually write something.
    """
    override = os.environ.get(CONFIG_DIR_ENV)
    if override:
        return Path(override)
    return Path.home() / DEFAULT_CONFIG_DIR_NAME


def config_path() -> Path:
    """Return the path of ``config.toml`` inside :func:`config_dir`."""
    return config_dir() / CONFIG_FILE_NAME


def default_backup_dir(config_folder: Path | None = None) -> Path:
    """Return the sibling backup folder of *config_folder* (or of :func:`config_dir`).

    The sibling keeps the copies on the same disk as the working folder (no
    second disk is required) while a delete or a wipe of ``~/.pwnproxy`` leaves
    them untouched.

    Args:
        config_folder: Configuration folder to sit next to; defaults to
            :func:`config_dir`.

    Returns:
        ``<parent>/<config folder name>-backup`` (``~/.pwnproxy-backup``).
    """
    base = config_folder if config_folder is not None else config_dir()
    return base.parent / f"{base.name}{BACKUP_DIR_SUFFIX}"


def _configured_backup_path() -> str | None:
    """Return a usable ``[backup] path`` from ``config.toml``, else ``None``.

    Only a non-empty string counts: validating and warning about a bad value is
    :mod:`pwnproxy.services.session.backup_settings`'s job, this resolver just
    falls back to the default when the value cannot be a path.
    """
    path = config_path()
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError):
        return None
    table = data.get("backup")
    if not isinstance(table, dict):
        return None
    value = table.get("path")
    if isinstance(value, str) and value.strip():
        return value
    return None


def backup_dir() -> Path:
    """Return the folder where the automatic copies are stored.

    Order: ``PWNPROXY_BACKUP_DIR`` (when set and non-empty), then ``[backup]
    path`` in ``config.toml``, then :func:`default_backup_dir`
    (``~/.pwnproxy-backup``). ``~`` in the configured path is expanded.

    Returns:
        The resolved backup folder. It is **not** checked here against the
        working folders and it is not created: see
        :func:`pwnproxy.services.session.backup.backup_root`.
    """
    override = os.environ.get(BACKUP_DIR_ENV)
    if override and override.strip():
        return Path(override).expanduser()
    configured = _configured_backup_path()
    if configured:
        return Path(configured).expanduser()
    return default_backup_dir()
