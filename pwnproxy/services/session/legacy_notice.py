"""Notice about sessions left behind in ``~/.pwnproxy`` when the data moves.

When ``PWNPROXY_CONFIG_DIR`` points somewhere else, every data path follows
it (config, sessions, databases) and nothing is moved, copied or deleted
automatically. If the default folder still holds sessions, the user must hear
about it: this module answers that question in one sentence, read-only (it
only lists folder names — it never opens a database, never creates anything
and never fails on a folder it cannot read).
"""

from __future__ import annotations

import os
from pathlib import Path

from pwnproxy.services.session.names import DELETING_PREFIX, RESTORE_TEMP_PREFIX
from pwnproxy.shared.config_dir import CONFIG_DIR_ENV, DEFAULT_CONFIG_DIR_NAME, config_dir

__all__ = ["legacy_sessions_notice"]

#: Folder names that are never a session (staging of a deletion, a restore in
#: progress); they do not count and never appear in the notice.
_NON_SESSION_PREFIXES = (DELETING_PREFIX, RESTORE_TEMP_PREFIX)


def _same_folder(left: Path, right: Path) -> bool:
    """True when two paths point at the same folder.

    Compared after ``abspath`` + ``normcase`` so a relative override, a
    trailing separator or Windows casing do not split one folder into two.
    Nothing is resolved through the filesystem (the folders may not exist).
    """
    return os.path.normcase(os.path.abspath(left)) == os.path.normcase(os.path.abspath(right))


def _legacy_sessions_dir() -> Path | None:
    """The ``~/.pwnproxy/sessions`` folder when the override points elsewhere.

    Returns:
        The default sessions folder, or ``None`` when ``PWNPROXY_CONFIG_DIR``
        is not set or resolves to the same folder as ``config_dir()`` (in
        that case there is nothing left behind and nothing to say).
    """
    if not (os.environ.get(CONFIG_DIR_ENV) or "").strip():
        return None
    default_root = Path.home() / DEFAULT_CONFIG_DIR_NAME
    if _same_folder(default_root, config_dir()):
        return None
    return default_root / "sessions"


def _count_sessions(sessions_dir: Path) -> int | None:
    """Count the session folders in *sessions_dir* by name, or ``None``.

    Only directory names are read: no database is opened, nothing is created.
    ``None`` means "cannot tell" (missing folder, no permission) and the
    notice stays silent instead of failing.
    """
    try:
        entries = [entry for entry in sessions_dir.iterdir() if entry.is_dir()]
    except OSError:
        return None
    return sum(
        1
        for entry in entries
        if not entry.name.startswith(_NON_SESSION_PREFIXES)
    )


def legacy_sessions_notice() -> str | None:
    """One sentence about sessions still in the default folder.

    Shown by ``pwnproxy start`` and ``pwnproxy session list`` on **stderr** so
    it never pollutes a JSON output.

    Returns:
        The notice (how many sessions, where they are, where pwnproxy looks
        now, and that they must be moved by hand with pwnproxy closed), or
        ``None`` when there is nothing to say: no override, the override is
        the same folder, or the default folder holds no sessions.
    """
    legacy_sessions = _legacy_sessions_dir()
    if legacy_sessions is None:
        return None
    count = _count_sessions(legacy_sessions)
    if not count:
        return None

    # Read through the manager module at call time: SESSIONS_ROOT is the one
    # sessions root every other component follows (and tests patch it).
    from pwnproxy.services.session import manager as session_manager_module

    current_sessions = Path(session_manager_module.SESSIONS_ROOT)
    plural = "s" if count != 1 else ""
    return (
        f"{CONFIG_DIR_ENV} is set, but {count} session{plural} left behind "
        f"in {legacy_sessions}; pwnproxy now looks for sessions in "
        f"{current_sessions}. Nothing was moved: copy the session folders "
        f"manually into {current_sessions} with pwnproxy closed."
    )
