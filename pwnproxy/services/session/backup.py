"""Automatic copies of sessions and of ``config.toml``.

pwnproxy holds evidence that cannot be captured again (``traffic.db`` most of
all), so it keeps its own copies without asking the user for a second disk:

```text
~/.pwnproxy-backup/
  config/<stamp>/config.toml
  sessions/<session>/<stamp>/   every file of the session + manifest.json
```

Everything about *how* one copy is written atomically, checked and locked lives
in :mod:`pwnproxy.services.session.backup_fs`; this module decides *what*,
*when* it is skipped and *how many* copies stay:

* Where the copies live is resolved by
  :func:`pwnproxy.shared.config_dir.backup_dir` and checked here: a folder
  equal to, inside or above the configuration folder or the sessions folder is
  refused with a clear sentence (backups are then off and :func:`status` says
  so). The configuration folder and the sessions folder may come from different
  places; both are checked.
* A copy is skipped when nothing changed since the last published copy
  (fingerprint), except ``manual`` and ``delete`` copies, which are never
  skipped and always write their own copy. The comparison is made inside the
  session lock, so two copies starting together publish only one.
* Free space must be at least the estimated size plus
  :data:`~pwnproxy.services.session.backup_fs.FREE_SPACE_RESERVE_BYTES`;
  otherwise no copy is made and nothing is removed.
* Retention keeps three copies per session: the two newest and the newest one
  from an earlier day (the third newest while there is none). ``delete`` copies
  and protected copies do not count and are never removed automatically.
* When a session folder is created again with a name that already has copies
  (a lost ``~/.pwnproxy`` and a new session called ``default``), the newest
  previous copy is marked protected before the first copy of the new session,
  so new copies never push the old evidence out. Each reuse protects one more
  copy. Restoring does not protect (it continues the same history).
* A copy is written to ``<stamp>.partial``, its databases must pass
  ``PRAGMA quick_check``, the manifest is written last and the folder is renamed
  into place. Partial folders are never listed and orphans left by a dead
  process are removed by the next copy of that session.
* Restoring never overwrites a session: the copy is unpacked into a temporary
  folder under the sessions folder, verified against its manifest and renamed
  into place; when the destination exists the error suggests ``--as``.
* ``config.toml`` is copied when its content changes (its hash is compared with
  the newest copy); the newest ten are kept. Token files (``api-token``,
  ``mcp-token``) are not copied — they are regenerated.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import os
import shutil
import tempfile
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pwnproxy.services.session import backup_fs
from pwnproxy.services.session.backup_fs import (
    FREE_SPACE_RESERVE_BYTES,
    MANIFEST_VERSION,
    PARTIAL_SUFFIX,
    SESSION_META_NAME,
    BackupError,
    BackupFailedError,
    BackupLocationError,
    BackupLock,
    BackupLockedError,
    BackupRestoreError,
    begin_session_copy,
    check_sqlite_file,
    copy_sqlite_readonly,
    end_session_copy,
    ensure_private_dir,
    estimate_dir_bytes,
    free_bytes,
    is_link,
    is_sqlite_file,
    is_valid_stamp,
    iter_regular_files,
    mark_manifest_protected,
    read_manifest,
    remove_copy_tree,
    session_fingerprint,
    stamp_day,
    stamp_sort_key,
    utc_stamp,
    write_manifest,
)
from pwnproxy.services.session.backup_settings import load_backup_settings
from pwnproxy.services.session.names import (
    DELETING_PREFIX,
    RESTORE_TEMP_PREFIX,
    validate_session_name,
)
from pwnproxy.services.session.paths import comparable_path
from pwnproxy.shared.config_dir import CONFIG_FILE_NAME, backup_dir, config_dir, config_path

logger = logging.getLogger(__name__)

#: Why a copy was made; ``manifest.json`` stores one of these.
REASON_INTERVAL = "interval"
REASON_SWITCH = "switch"
REASON_OPEN = "open"
REASON_CLOSE = "close"
REASON_MANUAL = "manual"
REASON_DELETE = "delete"
REASONS = (
    REASON_INTERVAL,
    REASON_SWITCH,
    REASON_OPEN,
    REASON_CLOSE,
    REASON_MANUAL,
    REASON_DELETE,
)

#: Automatic reasons: skipped when the session is unchanged since its last copy.
AUTO_REASONS = (REASON_INTERVAL, REASON_SWITCH, REASON_OPEN, REASON_CLOSE)

#: Subfolder of the backup folder that holds session copies.
SESSIONS_DIR_NAME = "sessions"

#: Subfolder of the backup folder that holds configuration copies.
CONFIG_DIR_NAME = "config"

#: Name of the file that records the last success and the last failure.
STATUS_FILE_NAME = "status.json"

#: Configuration copies kept (newest ones).
CONFIG_COPIES_KEPT = 10

#: Lock file held inside a restore's temporary folder so leftover cleanup can
#: tell a folder in use from one left by a process that died.
RESTORE_LOCK_NAME = ".restore.lock"

#: Sentence written in the manifest of a copy protected because the session
#: name was used again by a new session (shown by ``session backups``).
PROTECTED_NAME_REUSED = (
    "kept: the session was created again with this name; this copy does not "
    "count for retention and is never removed automatically"
)

#: Marker file written in a session's backup folder when the protection of the
#: previous copies could not be done yet: no copy of the new session is made
#: until the old evidence is protected.
PROTECTION_PENDING_NAME = ".name-reuse-pending"

__all__ = [
    "AUTO_REASONS",
    "CONFIG_COPIES_KEPT",
    "CONFIG_DIR_NAME",
    "PROTECTED_NAME_REUSED",
    "PROTECTION_PENDING_NAME",
    "REASONS",
    "REASON_CLOSE",
    "REASON_DELETE",
    "REASON_INTERVAL",
    "REASON_MANUAL",
    "REASON_OPEN",
    "REASON_SWITCH",
    "RESTORE_LOCK_NAME",
    "RESTORE_TEMP_PREFIX",
    "SESSIONS_DIR_NAME",
    "BackupError",
    "BackupFailedError",
    "BackupLocationError",
    "BackupLockedError",
    "BackupResult",
    "BackupRestoreError",
    "ConfigCopy",
    "SessionCopy",
    "backup_location_problem",
    "backup_root",
    "backup_session",
    "copy_config_if_changed",
    "list_all_copies",
    "list_config_copies",
    "list_session_copies",
    "no_sessions_notice",
    "protect_previous_copies_on_creation",
    "prune_copies",
    "restore_config",
    "restore_session",
    "status",
]


@dataclass(frozen=True)
class SessionCopy:
    """One published copy of a session."""

    id: str
    session: str
    created_at: str
    reason: str
    total_bytes: int
    fingerprint: str
    path: Path
    #: Whether the copy is kept forever (a ``delete`` copy or one protected
    #: when the session name was reused); it does not count for retention.
    protected: bool = False
    #: Sentence explaining the protection (empty when not protected by reuse).
    protected_reason: str = ""

    def to_status(self) -> dict[str, Any]:
        """The fields the status endpoint publishes for a copy."""
        return {
            "id": self.id,
            "created_at": self.created_at,
            "reason": self.reason,
            "total_bytes": self.total_bytes,
        }


@dataclass(frozen=True)
class ConfigCopy:
    """One published copy of ``config.toml``."""

    id: str
    created_at: str
    path: Path
    sha256: str
    total_bytes: int

    def to_status(self) -> dict[str, Any]:
        """The fields the status endpoint publishes for a configuration copy."""
        return {
            "id": self.id,
            "created_at": self.created_at,
            "total_bytes": self.total_bytes,
        }


@dataclass(frozen=True)
class BackupResult:
    """Outcome of a copy attempt.

    Attributes:
        created: Whether a new copy was published.
        skipped: ``"unchanged"`` or ``"missing"`` when nothing was written,
            else ``None``.
        copy: The published copy, or ``None`` when skipped.
    """

    created: bool
    skipped: str | None = None
    copy: SessionCopy | ConfigCopy | None = None


def _sessions_root() -> Path:
    """Return the sessions folder as ``manager`` currently defines it."""
    import pwnproxy.services.session.manager as manager

    return Path(manager.SESSIONS_ROOT)


def _iso_utc(moment: datetime) -> str:
    value = moment if moment.tzinfo is not None else moment.replace(tzinfo=UTC)
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _now() -> datetime:
    return datetime.now(UTC)


def _stamp_to_iso(stamp: str) -> str:
    try:
        value = datetime.strptime(stamp[:16], backup_fs.STAMP_FORMAT).replace(tzinfo=UTC)
    except ValueError:
        return ""
    return _iso_utc(value)


def backup_location_problem(root: Path | None = None) -> str | None:
    """Why the backup folder cannot be used, or ``None`` when it is safe.

    A backup folder equal to, inside or containing the configuration folder or
    the sessions folder is refused: losing the working folder must not take the
    copies with it. Both working folders are checked because they can come from
    different places (tests, ``PWNPROXY_CONFIG_DIR``, a patched
    ``SESSIONS_ROOT``).

    Args:
        root: Backup folder to check; defaults to :func:`pwnproxy.shared.config_dir.backup_dir`.

    Returns:
        A sentence in English naming both folders and the relation, or ``None``.
    """
    candidate = Path(root) if root is not None else backup_dir()
    try:
        resolved_candidate = comparable_path(candidate.resolve())
    except OSError:
        resolved_candidate = candidate
    for label, folder in (
        ("configuration folder", config_dir()),
        ("sessions folder", _sessions_root()),
    ):
        try:
            resolved_folder = comparable_path(Path(folder).resolve())
        except OSError:
            continue
        if resolved_candidate == resolved_folder:
            relation = "is the same folder as"
        elif resolved_candidate in resolved_folder.parents:
            relation = "contains"
        elif resolved_folder in resolved_candidate.parents:
            relation = "is inside"
        else:
            continue
        return (
            f"The backup folder '{resolved_candidate}' {relation} the {label} "
            f"'{resolved_folder}': copies must live in a folder of their own, neither "
            "inside nor above the working folders, so losing one does not lose the other."
        )
    return None


def backup_root() -> Path:
    """Return the backup folder, refusing a location inside or above a working folder.

    Raises:
        BackupLocationError: The backup folder is equal to, inside or contained
            by the configuration folder or the sessions folder.
    """
    root = backup_dir()
    problem = backup_location_problem(root)
    if problem is not None:
        raise BackupLocationError(problem)
    try:
        return root.resolve()
    except OSError as exc:
        raise BackupFailedError(f"could not resolve the backup folder '{root}': {exc}") from exc


def _checked_backup_session_name(session_name: str, root: Path | None = None) -> str:
    """Validate a session name used in the backup folder.

    Besides the obvious bad values the resolved folder must be a **direct
    child** of ``<backup>/sessions/``: on Windows ``C:foo`` joins to another
    drive (``Path('sessions') / 'C:foo'`` does not stay under ``sessions``),
    and a drive-relative or rooted name would read or write outside the backup
    folder. Used by every function that receives a session name.

    Args:
        session_name: Name to validate.
        root: Backup folder; defaults to :func:`backup_root`.

    Returns:
        The same *session_name*.

    Raises:
        BackupLocationError: The backup folder is not safe to use.
        BackupRestoreError: The name is not a valid folder directly under the
            backup folder's ``sessions/``.
    """
    if (
        not isinstance(session_name, str)
        or session_name in ("", ".", "..")
        or "/" in session_name
        or "\\" in session_name
        or "\x00" in session_name
        or os.path.splitdrive(session_name)[0]
    ):
        raise BackupRestoreError(
            f"Session '{session_name}' is not a valid backup folder name"
        )
    base = root if root is not None else backup_root()
    sessions_dir = _sessions_backup_dir(base)
    try:
        resolved_parent = comparable_path(sessions_dir.resolve())
        resolved = comparable_path((sessions_dir / session_name).resolve())
    except OSError as exc:
        raise BackupRestoreError(
            f"Session '{session_name}' is not a valid backup folder name: {exc}"
        ) from exc
    if resolved == resolved_parent or resolved.parent != resolved_parent:
        raise BackupRestoreError(
            f"Session '{session_name}' is not a valid backup folder name: copies are "
            f"folders directly under '{resolved_parent}'"
        )
    return session_name


def _sessions_backup_dir(root: Path) -> Path:
    return root / SESSIONS_DIR_NAME


def _session_backup_dir(root: Path, session_name: str) -> Path:
    return _sessions_backup_dir(root) / session_name


def _config_backup_dir(root: Path) -> Path:
    return root / CONFIG_DIR_NAME


def _list_copies_in(session_dir: Path, session_name: str) -> list[SessionCopy]:
    """Published copies under *session_dir*, newest first (partials never listed)."""
    if not session_dir.is_dir():
        return []
    copies: list[SessionCopy] = []
    for entry in session_dir.iterdir():
        if not entry.is_dir() or not is_valid_stamp(entry.name):
            continue
        try:
            manifest = read_manifest(entry)
        except BackupError:
            continue
        copies.append(
            SessionCopy(
                id=entry.name,
                session=str(manifest.get("session", session_name)),
                created_at=str(manifest.get("created_at", "")),
                reason=str(manifest.get("reason", "")),
                total_bytes=int(manifest.get("total_bytes", 0) or 0),
                fingerprint=str(manifest.get("fingerprint", "")),
                path=entry,
                protected=bool(manifest.get("protected", False)),
                protected_reason=str(manifest.get("protected_reason", "")),
            )
        )
    copies.sort(key=lambda copy: stamp_sort_key(copy.id), reverse=True)
    return copies


def list_session_copies(session_name: str) -> list[SessionCopy]:
    """Return the published copies of *session_name*, newest first.

    Raises:
        BackupLocationError: The backup folder is not safe to use.
        BackupRestoreError: *session_name* is not a valid folder name.
    """
    root = backup_root()
    name = _checked_backup_session_name(session_name, root)
    return _list_copies_in(_session_backup_dir(root, name), name)


def list_all_copies() -> dict[str, list[SessionCopy]]:
    """Return ``{session_name: copies}`` for every session that has copies."""
    root = backup_root()
    sessions_dir = _sessions_backup_dir(root)
    if not sessions_dir.is_dir():
        return {}
    out: dict[str, list[SessionCopy]] = {}
    for entry in sorted(sessions_dir.iterdir(), key=lambda item: item.name):
        if not entry.is_dir():
            continue
        copies = _list_copies_in(entry, entry.name)
        if copies:
            out[entry.name] = copies
    return out


def _unique_stamp(dest_dir: Path, moment: datetime) -> str:
    """Stamp of *moment*, suffixed ``-1``, ``-2``... on collision."""
    base = utc_stamp(moment)
    candidate = base
    suffix = 0
    while (dest_dir / candidate).exists() or (dest_dir / f"{candidate}{PARTIAL_SUFFIX}").exists():
        suffix += 1
        candidate = f"{base}-{suffix}"
    return candidate


def _remove_stale_partials(dest_dir: Path) -> None:
    """Remove partial copies left by a dead process (call only while holding the lock)."""
    if not dest_dir.is_dir():
        return
    for entry in dest_dir.iterdir():
        if not entry.name.endswith(PARTIAL_SUFFIX) or not entry.is_dir():
            continue
        try:
            remove_copy_tree(entry, dest_dir)
            logger.info("Removed the partial backup '%s' left by an interrupted copy", entry)
        except (OSError, BackupError) as exc:
            logger.warning("Could not remove the partial backup '%s': %s", entry, exc)


def _copy_session_tree(session_path: Path, dest: Path) -> tuple[list[dict[str, Any]], int]:
    """Copy every file of *session_path* into *dest*; databases via SQLite backup.

    Returns:
        ``(files, total_bytes)`` — one ``{"name", "size"}`` entry per file, paths
        relative to the session folder.
    """
    files: list[dict[str, Any]] = []
    total = 0
    for rel, path in iter_regular_files(session_path):
        target = dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        if is_sqlite_file(path):
            copy_sqlite_readonly(path, target)
        else:
            shutil.copy2(path, target)
        size = target.stat().st_size
        files.append({"name": rel, "size": size})
        total += size
    return files, total


def _retention_keep(copies: list[SessionCopy]) -> set[str]:
    """Ids kept by retention: the two newest and the newest from an earlier day.

    *copies* is newest first and without ``delete`` copies. When no copy comes
    from an earlier day than the newest one, the third newest takes the slot.
    """
    if len(copies) <= 2:
        return {copy.id for copy in copies}
    keep = {copies[0].id, copies[1].id}
    anchor_day = stamp_day(copies[0].id)
    for copy in copies[2:]:
        if stamp_day(copy.id) < anchor_day:
            keep.add(copy.id)
            return keep
    keep.add(copies[2].id)
    return keep


def _is_exempt(copy: SessionCopy) -> bool:
    """Whether *copy* never counts for retention and is never removed automatically."""
    return copy.reason == REASON_DELETE or copy.protected


def prune_copies(session_dir: Path) -> list[str]:
    """Apply retention to *session_dir*; returns the ids it removed.

    ``delete`` copies and protected copies (name reuse) never count and are
    never removed, old rows are removed only after the new copy is complete,
    and every removal passes the second path check
    (:func:`backup_fs.removable_copy_path`).
    """
    copies = _list_copies_in(session_dir, session_dir.name)
    counted = [copy for copy in copies if not _is_exempt(copy)]
    keep = _retention_keep(counted)
    removed: list[str] = []
    for copy in copies:
        if _is_exempt(copy) or copy.id in keep:
            continue
        try:
            remove_copy_tree(copy.path, session_dir)
            removed.append(copy.id)
        except (OSError, BackupError) as exc:
            logger.warning("Could not remove old backup copy '%s': %s", copy.path, exc)
    return removed


def _pending_protection_marker(dest_dir: Path) -> Path:
    return dest_dir / PROTECTION_PENDING_NAME


def _protect_newest_under_lock(
    dest_dir: Path, session_name: str, moment: datetime
) -> SessionCopy | None:
    """Protect the newest previous copy that is not exempt (lock must be held).

    Returns:
        The copy that was marked, or ``None`` when every copy is already a
        ``delete`` copy or protected (nothing left to protect).
    """
    candidates = [
        copy for copy in _list_copies_in(dest_dir, session_name) if not _is_exempt(copy)
    ]
    if not candidates:
        return None
    newest = candidates[0]
    manifest = mark_manifest_protected(
        newest.path, reason=PROTECTED_NAME_REUSED, moment=moment
    )
    return SessionCopy(
        id=newest.id,
        session=newest.session,
        created_at=str(manifest.get("created_at", newest.created_at)),
        reason=newest.reason,
        total_bytes=newest.total_bytes,
        fingerprint=newest.fingerprint,
        path=newest.path,
        protected=True,
        protected_reason=PROTECTED_NAME_REUSED,
    )


def protect_previous_copies_on_creation(
    session_name: str,
    *,
    now: datetime | None = None,
    wait: float = 0.0,
) -> SessionCopy | None:
    """Protect the newest previous copy when a session is created with a used name.

    Called when a session **folder is created** (not when one is restored: a
    restore continues the same history). If the backup folder already holds
    copies of that name, the newest one that is neither a ``delete`` copy nor
    protected is marked protected: it stops counting for retention and is never
    removed automatically, so the copies of the new session cannot push out the
    evidence of the old one. Creating the name again protects one more copy.

    The marking happens under the session lock, before the first copy of the
    new session. A pending marker is written first: if the marking cannot be
    done now (the lock is held elsewhere, an I/O error), the marker stays and
    every copy of the new session (`automatic`, `manual` or `delete`) refuses
    to run until the previous copy is protected — better no new copy than
    losing the old one. The failure is recorded in the backup status.

    Args:
        session_name: Name of the session being created.
        now: Clock for the manifest and the status.
        wait: Seconds to wait for the session lock (zero: never delay creation).

    Returns:
        The protected copy, or ``None`` when there is nothing to protect (no
        copies yet, or all of them already protected or ``delete``).

    Raises:
        BackupLocationError: The backup folder is not safe to use.
        BackupRestoreError: *session_name* is not a valid backup folder name.
        BackupFailedError: The previous copies could not be protected; the
            pending marker stays and no copy of the new session will run.
    """
    root = backup_root()
    name = _checked_backup_session_name(session_name, root)
    dest_dir = _session_backup_dir(root, name)
    copies = _list_copies_in(dest_dir, name)
    if not any(not _is_exempt(copy) for copy in copies):
        return None
    moment = now if now is not None else _now()
    marker = _pending_protection_marker(dest_dir)
    try:
        ensure_private_dir(dest_dir)
        temp = marker.with_name(f".{PROTECTION_PENDING_NAME}.{os.getpid()}.tmp")
        temp.write_text(_iso_utc(moment), encoding="utf-8")
        os.replace(temp, marker)
    except OSError as exc:
        message = (
            f"Could not record that session '{name}' was created again "
            f"(previous copies left unprotected): {exc}"
        )
        _record_failure(message, moment)
        raise BackupFailedError(message) from exc
    try:
        with BackupLock(dest_dir, timeout=wait):
            protected = _protect_newest_under_lock(dest_dir, name, moment)
            _clear_pending_protection(dest_dir)
            return protected
    except BackupError as exc:
        message = (
            f"Could not protect the previous backup copies of session '{name}' "
            f"before copying the new one: {exc}"
        )
        _record_failure(message, moment)
        raise BackupFailedError(message) from exc
    except OSError as exc:
        message = (
            f"Could not protect the previous backup copies of session '{name}' "
            f"before copying the new one: {exc}"
        )
        _record_failure(message, moment)
        raise BackupFailedError(message) from exc


def _clear_pending_protection(dest_dir: Path) -> None:
    with contextlib.suppress(OSError):
        _pending_protection_marker(dest_dir).unlink()


def _write_status_file(root: Path, state: dict[str, Any]) -> None:
    try:
        ensure_private_dir(root)
        target = root / STATUS_FILE_NAME
        temp = target.with_name(f".{STATUS_FILE_NAME}.{os.getpid()}.tmp")
        temp.write_text(json.dumps(state, indent=2, sort_keys=True), encoding="utf-8")
        os.replace(temp, target)
    except OSError as exc:
        logger.debug("Could not record the backup status: %s", exc)


def _read_status_file(root: Path) -> dict[str, Any]:
    try:
        data = json.loads((root / STATUS_FILE_NAME).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _record_success(moment: datetime) -> None:
    """Record a successful copy (last success time, clears the last error)."""
    root = backup_dir()
    if backup_location_problem(root) is not None:
        return
    state = _read_status_file(root)
    state["last_success_at"] = _iso_utc(moment)
    state["last_error"] = None
    state["last_error_at"] = None
    _write_status_file(root, state)


def _record_failure(message: str, moment: datetime) -> None:
    """Record a failed copy with its reason; the last success time is kept."""
    root = backup_dir()
    if backup_location_problem(root) is not None:
        return
    state = _read_status_file(root)
    state["last_error"] = message
    state["last_error_at"] = _iso_utc(moment)
    _write_status_file(root, state)


def backup_session(
    session_path: Path,
    reason: str,
    *,
    session_name: str | None = None,
    now: datetime | None = None,
) -> BackupResult:
    """Copy one session folder into the backup folder.

    Runs in whatever thread the caller gives it (the automatic runner uses
    ``asyncio.to_thread``), takes the session's lock (OS lock + per-file thread
    lock) and never publishes an incomplete copy: everything lands in
    ``<stamp>.partial``, every database must pass ``PRAGMA quick_check``,
    ``manifest.json`` is written last and the folder is renamed into place.
    Anything else is removed on failure and :class:`BackupFailedError` carries
    the reason. The fingerprint and the ``unchanged`` comparison happen inside
    the lock, so two copies starting together publish only one; a pending
    name-reuse protection (:func:`protect_previous_copies_on_creation`) is
    completed before any new copy is written and blocks the copy if it fails.

    Args:
        session_path: The session folder (``SESSIONS_ROOT / <name>``).
        reason: One of :data:`REASONS`.
        session_name: Name recorded in the manifest and used for the backup
            folder; defaults to ``session_path.name``.
        now: Clock used for the stamp and the manifest (tests pass a fixed one).

    Returns:
        :class:`BackupResult` with ``created=False, skipped="unchanged"`` when an
        automatic reason finds the session identical to its newest copy.

    Raises:
        BackupLocationError: The backup folder is inside or above a working folder.
        BackupRestoreError: *session_name* is not a valid backup folder name.
        BackupLockedError: Another copy holds the lock past the timeout.
        BackupFailedError: The copy failed (damaged database, no free space,
            pending protection that could not be marked, I/O error); nothing
            was published and the session is untouched.
    """
    if reason not in REASONS:
        raise ValueError(f"Unknown backup reason: {reason}")
    session_path = Path(session_path)
    name = session_name if session_name is not None else session_path.name
    moment = now if now is not None else _now()
    root = backup_root()
    name = _checked_backup_session_name(name, root)
    if not session_path.is_dir():
        raise BackupFailedError(f"Session folder '{session_path}' does not exist")
    dest_dir = _session_backup_dir(root, name)
    published: SessionCopy | None = None
    # Registered so a rename of this folder (or anything that moves it) waits
    # while the files are being read.
    begin_session_copy(session_path)
    try:
        with BackupLock(dest_dir):
            _remove_stale_partials(dest_dir)
            if _pending_protection_marker(dest_dir).is_file():
                # A session was created again with this name and its previous
                # copies are not protected yet: protect them before writing
                # anything new (raises and publishes nothing when it fails).
                try:
                    _protect_newest_under_lock(dest_dir, name, moment)
                except BackupError as exc:
                    raise BackupFailedError(
                        f"Could not protect the previous backup copies of session '{name}' "
                        f"before copying the new one: {exc}"
                    ) from exc
                _clear_pending_protection(dest_dir)
            # Fingerprint and comparison inside the lock: two copies starting
            # together (open + switch, or two processes) publish only one.
            fingerprint = session_fingerprint(session_path)
            if reason in AUTO_REASONS:
                copies = _list_copies_in(dest_dir, name)
                if copies and copies[0].fingerprint == fingerprint:
                    return BackupResult(created=False, skipped="unchanged", copy=None)
            estimate = estimate_dir_bytes(session_path)
            available = free_bytes(root)
            if available < estimate + FREE_SPACE_RESERVE_BYTES:
                raise BackupFailedError(
                    f"Not enough free space to copy session '{name}': the copy needs "
                    f"{estimate} bytes plus a {FREE_SPACE_RESERVE_BYTES} byte reserve and "
                    f"only {available} bytes are free"
                )
            ensure_private_dir(root)
            stamp = _unique_stamp(dest_dir, moment)
            partial = dest_dir / f"{stamp}{PARTIAL_SUFFIX}"
            ensure_private_dir(partial)
            try:
                files, total = _copy_session_tree(session_path, partial)
                created_at = _iso_utc(moment)
                manifest = {
                    "version": MANIFEST_VERSION,
                    "session": name,
                    "created_at": created_at,
                    "reason": reason,
                    "fingerprint": fingerprint,
                    "files": files,
                    "total_bytes": total,
                }
                write_manifest(partial, manifest)
                partial.rename(dest_dir / stamp)
                published = SessionCopy(
                    id=stamp,
                    session=name,
                    created_at=created_at,
                    reason=reason,
                    total_bytes=total,
                    fingerprint=fingerprint,
                    path=dest_dir / stamp,
                )
            except BaseException:
                with contextlib.suppress(OSError, BackupError):
                    remove_copy_tree(partial, dest_dir)
                raise
            prune_copies(dest_dir)
    except BackupError as exc:
        _record_failure(str(exc), moment)
        raise
    except OSError as exc:
        message = f"Could not copy session '{name}': {exc}"
        _record_failure(message, moment)
        raise BackupFailedError(message) from exc
    finally:
        end_session_copy(session_path)
    if published is None:  # the block above returns or raises on every path
        raise BackupFailedError(f"Session '{name}' was not copied")
    _record_success(moment)
    return BackupResult(created=True, skipped=None, copy=published)


def _checked_restore_entry(rel: str) -> Path:
    """Reject a manifest entry that would escape the destination folder."""
    path = Path(rel)
    if not rel or path.is_absolute() or ".." in path.parts:
        raise BackupRestoreError(f"The copy lists an invalid file name: {rel!r}")
    return path


def _restore_into(
    source_dir: Path, dest: Path, manifest: dict[str, Any], destination_name: str
) -> None:
    """Unpack *source_dir* into *dest*, verifying every file against the manifest."""
    entries = manifest.get("files")
    if not isinstance(entries, list) or not entries:
        raise BackupRestoreError(
            f"The manifest of copy '{source_dir.name}' has no file list"
        )
    for item in entries:
        if not isinstance(item, dict) or "name" not in item:
            raise BackupRestoreError(
                f"The manifest of copy '{source_dir.name}' has an invalid file entry"
            )
        rel = _checked_restore_entry(str(item["name"]))
        source = source_dir / rel
        if not source.is_file():
            raise BackupRestoreError(
                f"The copy '{source_dir.name}' is incomplete: '{rel}' is missing"
            )
        expected = item.get("size")
        actual = source.stat().st_size
        if isinstance(expected, int) and not isinstance(expected, bool) and actual != expected:
            raise BackupRestoreError(
                f"The copy '{source_dir.name}' is incomplete: '{rel}' is {actual} bytes "
                f"instead of {expected}"
            )
        target = dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)
        if is_sqlite_file(target):
            check_sqlite_file(target)
    meta_path = dest / SESSION_META_NAME
    if meta_path.exists():
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            meta = None
        if isinstance(meta, dict):
            meta["name"] = destination_name
            meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")


def removable_restore_temp(path: Path, sessions_root: Path) -> Path:
    """Second check before removing a leftover restore folder.

    The folder must be a direct child of *sessions_root*, named with
    :data:`RESTORE_TEMP_PREFIX` and be a real folder (not a link); anything
    else is refused and nothing is touched.

    Raises:
        BackupRestoreError: *path* is not a restore temporary folder.
    """
    try:
        resolved_root = Path(sessions_root).resolve()
        resolved = Path(path).resolve()
    except OSError as exc:
        raise BackupRestoreError(f"refusing to remove '{path}': it cannot be resolved") from exc
    comparable_root = comparable_path(resolved_root)
    comparable = comparable_path(resolved)
    if (
        comparable == comparable_root
        or comparable.parent != comparable_root
        or not comparable.name.startswith(RESTORE_TEMP_PREFIX)
        or not comparable.is_dir()
        or is_link(Path(path))
    ):
        raise BackupRestoreError(
            f"refusing to remove '{resolved}': a restore leftover is a '"
            f"{RESTORE_TEMP_PREFIX}...' folder directly under '{resolved_root}'"
        )
    return resolved


def _cleanup_restore_leftovers(sessions_root: Path) -> list[Path]:
    """Remove ``.restore-*`` folders left by a process that died mid-restore.

    A folder whose :data:`RESTORE_LOCK_NAME` lock is held by a running restore
    is left alone; any other is checked again (:func:`removable_restore_temp`)
    and removed.

    Returns:
        The folders removed.
    """
    removed: list[Path] = []
    try:
        entries = sorted(sessions_root.iterdir())
    except OSError:
        return removed
    for entry in entries:
        if not entry.is_dir() or not entry.name.startswith(RESTORE_TEMP_PREFIX):
            continue
        if is_link(entry):
            continue
        lock = BackupLock(entry, name=RESTORE_LOCK_NAME, timeout=0)
        try:
            lock.acquire()
        except BackupLockedError:
            continue  # a restore is using it
        except (BackupError, OSError) as exc:
            logger.warning("Could not check restore leftover '%s': %s", entry, exc)
            continue
        try:
            path = removable_restore_temp(entry, sessions_root)
        except (OSError, BackupError) as exc:
            lock.release()
            logger.warning("Refusing to remove restore leftover '%s': %s", entry, exc)
            continue
        # Released before the tree is removed: on Windows an open descriptor
        # of the lock file makes its folder impossible to delete.
        lock.release()
        try:
            shutil.rmtree(path)
            removed.append(path)
            logger.info("Removed the restore leftover '%s' left by an interrupted restore", path)
        except OSError as exc:
            logger.warning("Could not remove restore leftover '%s': %s", entry, exc)
    return removed


def _free_restore_name(sessions_root: Path, name: str) -> str:
    """A name close to *name* that does not exist in *sessions_root*."""
    candidate = f"{name}-restored"
    counter = 1
    while (sessions_root / candidate).exists():
        counter += 1
        candidate = f"{name}-restored-{counter}"
    return candidate


def restore_session(
    session_name: str,
    *,
    stamp: str | None = None,
    as_name: str | None = None,
) -> Path:
    """Restore a session from a copy without ever overwriting an existing one.

    The copy (the newest, or *stamp*) is unpacked into a temporary folder under
    the sessions folder, verified against its manifest (missing files, wrong
    sizes and a failing ``quick_check`` abort it) and renamed into place. The
    ``name`` inside ``session.json`` follows the destination. The copy is kept.
    A session name with no copies is refused before anything is created (no
    empty backup folder). Leftover ``.restore-*`` folders from a restore that
    died are removed first unless a running restore still holds their lock.

    Args:
        session_name: Session whose copies are looked up (it may be a deleted
            session: only the backup folder is read).
        stamp: Copy id to restore; defaults to the newest copy.
        as_name: Destination session name; validated as a new session name.

    Returns:
        The restored session folder.

    Raises:
        BackupRestoreError: No copies, unknown stamp, destination exists (the
            message suggests ``--as``), or the copy is incomplete or damaged.
        BackupLockedError: Another copy of the session holds the lock past the
            timeout.
        ValueError: *as_name* is not a valid new session name.
        BackupLocationError: The backup folder is not safe to use.
    """
    root = backup_root()
    name = _checked_backup_session_name(session_name, root)
    destination_name = as_name if as_name is not None else name
    if as_name is not None:
        validate_session_name(as_name)
    sessions = _sessions_root()
    destination = sessions / destination_name
    dest_dir = _session_backup_dir(root, name)
    # Checked before the lock is taken: taking the lock creates the session's
    # backup folder, so a typo would otherwise leave an empty folder behind.
    if not _list_copies_in(dest_dir, name):
        raise BackupRestoreError(f"No backup copies found for session '{name}'")
    # The lock is held while the copy is read and unpacked: a copy starting at
    # the same time could prune the folder being restored. Another copy (or a
    # delete) holding it makes this wait and then fail with a clear message.
    with BackupLock(dest_dir):
        _cleanup_restore_leftovers(sessions)
        copies = _list_copies_in(dest_dir, name)
        if not copies:
            raise BackupRestoreError(f"No backup copies found for session '{name}'")
        if stamp is not None:
            chosen = next((copy for copy in copies if copy.id == stamp), None)
            if chosen is None:
                raise BackupRestoreError(f"No backup copy '{stamp}' for session '{name}'")
        else:
            chosen = copies[0]
        if destination.exists():
            suggestion = _free_restore_name(sessions, destination_name)
            raise BackupRestoreError(
                f"Session '{destination_name}' already exists; nothing was restored. "
                f"Choose another name with --as (for example: --as {suggestion})"
            )
        try:
            manifest = read_manifest(chosen.path)
        except BackupError as exc:
            raise BackupRestoreError(str(exc)) from exc
        sessions.mkdir(parents=True, exist_ok=True)
        temp = Path(tempfile.mkdtemp(dir=str(sessions), prefix=RESTORE_TEMP_PREFIX))
        # Held while unpacking so a concurrent restore's cleanup skips this
        # folder; released (and its lock file removed) before the rename, or
        # the folder would not be a clean session.
        temp_lock = BackupLock(temp, name=RESTORE_LOCK_NAME, timeout=0)
        try:
            temp_lock.acquire()
        except BaseException:
            with contextlib.suppress(OSError):
                temp.rmdir()
            raise
        try:
            _restore_into(chosen.path, temp, manifest, destination_name)
            temp_lock.release()
            with contextlib.suppress(OSError):
                (temp / RESTORE_LOCK_NAME).unlink()
            temp.rename(destination)
        except BaseException:
            temp_lock.release()
            shutil.rmtree(temp, ignore_errors=True)
            raise
    return destination


def _list_config_copies_in(dest_dir: Path) -> list[ConfigCopy]:
    if not dest_dir.is_dir():
        return []
    copies: list[ConfigCopy] = []
    for entry in dest_dir.iterdir():
        if not entry.is_dir() or not is_valid_stamp(entry.name):
            continue
        source = entry / CONFIG_FILE_NAME
        if not source.is_file():
            continue
        try:
            data = source.read_bytes()
        except OSError:
            continue
        copies.append(
            ConfigCopy(
                id=entry.name,
                created_at=_stamp_to_iso(entry.name),
                path=entry,
                sha256=hashlib.sha256(data).hexdigest(),
                total_bytes=len(data),
            )
        )
    copies.sort(key=lambda copy: stamp_sort_key(copy.id), reverse=True)
    return copies


def list_config_copies() -> list[ConfigCopy]:
    """Return the published copies of ``config.toml``, newest first."""
    root = backup_root()
    return _list_config_copies_in(_config_backup_dir(root))


def _prune_config_copies(dest_dir: Path) -> None:
    copies = _list_config_copies_in(dest_dir)
    for copy in copies[CONFIG_COPIES_KEPT:]:
        try:
            remove_copy_tree(copy.path, dest_dir)
        except (OSError, BackupError) as exc:
            logger.warning("Could not remove old configuration backup '%s': %s", copy.path, exc)


def copy_config_if_changed(
    config_file: Path | None = None,
    *,
    force: bool = False,
    now: datetime | None = None,
) -> BackupResult:
    """Copy ``config.toml`` when its content differs from the newest copy.

    Only ``config.toml`` is copied: token files (``api-token``, ``mcp-token``)
    are regenerated, never copied. The newest :data:`CONFIG_COPIES_KEPT` copies
    are kept and old ones are removed only after the new copy is complete.

    Args:
        config_file: File to copy; defaults to :func:`pwnproxy.shared.config_dir.config_path`.
        force: Copy even when the content equals the newest copy.
        now: Clock used for the stamp (tests pass a fixed one).

    Returns:
        :class:`BackupResult` (``skipped="missing"`` when there is no
        ``config.toml``, ``skipped="unchanged"`` when it did not change).
    """
    source = Path(config_file) if config_file is not None else config_path()
    moment = now if now is not None else _now()
    root = backup_root()
    if not source.is_file():
        return BackupResult(created=False, skipped="missing", copy=None)
    dest_dir = _config_backup_dir(root)
    published_config: ConfigCopy | None = None
    try:
        with BackupLock(dest_dir):
            _remove_stale_partials(dest_dir)
            # Read and compare inside the lock: two copies starting together
            # publish only one.
            data = source.read_bytes()
            digest = hashlib.sha256(data).hexdigest()
            existing = _list_config_copies_in(dest_dir)
            if not force and existing and existing[0].sha256 == digest:
                return BackupResult(created=False, skipped="unchanged", copy=None)
            ensure_private_dir(root)
            stamp = _unique_stamp(dest_dir, moment)
            partial = dest_dir / f"{stamp}{PARTIAL_SUFFIX}"
            ensure_private_dir(partial)
            try:
                (partial / CONFIG_FILE_NAME).write_bytes(data)
                partial.rename(dest_dir / stamp)
                published_config = ConfigCopy(
                    id=stamp,
                    created_at=_iso_utc(moment),
                    path=dest_dir / stamp,
                    sha256=digest,
                    total_bytes=len(data),
                )
            except BaseException:
                with contextlib.suppress(OSError, BackupError):
                    remove_copy_tree(partial, dest_dir)
                raise
            _prune_config_copies(dest_dir)
    except BackupError as exc:
        _record_failure(str(exc), moment)
        raise
    except OSError as exc:
        message = f"Could not copy the configuration: {exc}"
        _record_failure(message, moment)
        raise BackupFailedError(message) from exc
    if published_config is None:  # the block above returns or raises on every path
        raise BackupFailedError("The configuration was not copied")
    _record_success(moment)
    return BackupResult(created=True, skipped=None, copy=published_config)


def restore_config(stamp: str | None = None, *, now: datetime | None = None) -> Path:
    """Restore ``config.toml`` from the newest or a chosen copy.

    The current configuration is copied first (when it exists), so a restore
    can be undone. A running pwnproxy must be restarted to read it.

    Args:
        stamp: Copy id to restore; defaults to the newest copy.
        now: Clock used for the snapshot of the current configuration.

    Returns:
        The path of the restored ``config.toml``.

    Raises:
        BackupRestoreError: No copies or an unknown stamp.
        BackupFailedError: The copy of the current configuration failed (nothing
            is overwritten then).
        BackupLocationError: The backup folder is not safe to use.
    """
    root = backup_root()
    copies = _list_config_copies_in(_config_backup_dir(root))
    if not copies:
        raise BackupRestoreError("No configuration backup copies found")
    if stamp is not None:
        chosen = next((copy for copy in copies if copy.id == stamp), None)
        if chosen is None:
            raise BackupRestoreError(f"No configuration backup copy '{stamp}'")
    else:
        chosen = copies[0]
    target = config_path()
    if target.is_file():
        copy_config_if_changed(force=True, now=now)
    data = (chosen.path / CONFIG_FILE_NAME).read_bytes()
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        temp = target.with_name(f".{target.name}.{os.getpid()}.tmp")
        temp.write_bytes(data)
        os.replace(temp, target)
    except OSError as exc:
        raise BackupFailedError(f"Could not restore the configuration: {exc}") from exc
    return target


def status() -> dict[str, Any]:
    """Return what the status endpoint (and the CLI) needs to show about copies.

    Ready for the REST endpoint and the Web UI of the next lot: no route is
    registered here.

    Returns:
        ``enabled`` (automatic copies on: ``[backup] enabled`` and a safe
        location), ``path``, ``interval_minutes``, ``last_success_at``,
        ``last_error`` (sentence in English: the location problem when the
        folder is refused, else why the last copy failed), ``last_error_at``,
        and ``sessions``: ``{name: {"copies": [{id, created_at, reason,
        total_bytes}]}}`` newest first.
    """
    settings = load_backup_settings()
    root = backup_dir()
    problem = backup_location_problem(root)
    state: dict[str, Any] = _read_status_file(root) if problem is None else {}
    sessions: dict[str, dict[str, Any]] = {}
    if problem is None:
        try:
            for name, copies in list_all_copies().items():
                sessions[name] = {"copies": [copy.to_status() for copy in copies]}
        except (BackupError, OSError) as exc:
            problem = str(exc)
    return {
        "enabled": bool(settings.enabled and problem is None),
        "path": str(root),
        "interval_minutes": settings.interval_minutes,
        "last_success_at": state.get("last_success_at"),
        "last_error": problem or state.get("last_error"),
        "last_error_at": state.get("last_error_at"),
        "sessions": sessions,
    }


def no_sessions_notice() -> str | None:
    """One line for ``pwnproxy start`` when there are no sessions but there are copies.

    Returns:
        The notice with the exact restore command, or ``None`` when there is
        nothing to say (sessions exist, no copies, or the backup folder is
        refused).
    """
    sessions = _sessions_root()
    try:
        if sessions.is_dir() and any(
            entry.is_dir()
            and not entry.name.startswith((RESTORE_TEMP_PREFIX, DELETING_PREFIX))
            for entry in sessions.iterdir()
        ):
            return None
    except OSError:
        return None
    if backup_location_problem() is not None:
        return None
    try:
        all_copies = list_all_copies()
    except (BackupError, OSError):
        return None
    if not all_copies:
        return None
    newest_name = max(
        all_copies.items(), key=lambda item: stamp_sort_key(item[1][0].id)
    )[0]
    command = (
        f'pwnproxy session restore "{newest_name}"'
        if any(char.isspace() for char in newest_name)
        else f"pwnproxy session restore {newest_name}"
    )
    count = len(all_copies)
    plural = "s" if count != 1 else ""
    return (
        f"No sessions in {sessions} but {count} backed-up session{plural} found; "
        f"restore one with: {command}"
    )
