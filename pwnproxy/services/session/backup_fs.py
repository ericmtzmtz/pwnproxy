"""Filesystem primitives for the automatic session backups.

Low level on purpose: this module knows how to copy a SQLite database safely,
how to fingerprint a session folder, how to write and read a manifest, how to
take the cross-process lock and how to remove a backup copy after a second
path check. What to copy, when and how many live in
:mod:`pwnproxy.services.session.backup`.

Rules that come from the contract and are implemented here:

* A database is recognised by its **header** (``SQLite format 3\\0``), never by
  its extension, and is copied with ``sqlite3.Connection.backup()`` from its own
  read-only connection so a writing process (proxy worker, crawler worker) is
  never disturbed and the copy is consistent. ``-wal``, ``-shm`` and
  ``-journal`` are never copied on their own.
* Every database of a copy must pass ``PRAGMA quick_check``; a copy is
  published only when all of them do.
* One copy per session at a time, also across processes and across threads of
  the same process: an operating-system lock held on an open descriptor of the
  lock file (``msvcrt.locking`` on Windows, ``fcntl.flock`` on POSIX). The OS
  releases it when the process dies, so a killed process never blocks the
  session and a reused PID inherits nothing; the PID written in the file is
  informative only (used in the timeout message). The file is kept on release.
* Links and junctions are never followed.
"""

from __future__ import annotations

import contextlib
import errno
import hashlib
import json
import logging
import os
import re
import shutil
import sqlite3
import threading
import time
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pwnproxy.services.session.paths import comparable_path

logger = logging.getLogger(__name__)

#: First bytes of every SQLite database file.
SQLITE_HEADER = b"SQLite format 3\x00"

#: Session metadata file whose ``last_modified`` key is ignored by the fingerprint.
SESSION_META_NAME = "session.json"

#: Format of a backup stamp (UTC).
STAMP_FORMAT = "%Y%m%dT%H%M%SZ"

#: A stamp: ``YYYYMMDDTHHMMSSZ`` with an optional numeric collision suffix.
STAMP_RE = re.compile(r"^\d{8}T\d{6}Z(?:-\d+)?$")

#: Name of the manifest written last inside each copy.
MANIFEST_NAME = "manifest.json"

#: Current manifest format version.
MANIFEST_VERSION = 1

#: Suffix of a copy still being written.
PARTIAL_SUFFIX = ".partial"

#: Lock file name inside the backup folder of one session (or of the config).
LOCK_FILE_NAME = ".backup.lock"

#: Byte offset locked in the lock file on Windows: far from the PID text so
#: other processes can still read it (Windows does not allow reading a locked
#: byte range). On POSIX the whole file is locked with ``flock``.
LOCK_BYTE_OFFSET = 1 << 20

#: Free space that must stay free besides the copy itself.
FREE_SPACE_RESERVE_BYTES = 2 * 1024 * 1024 * 1024

#: How long a copy waits for another copy's lock before failing (seconds).
LOCK_TIMEOUT_SECONDS = 120.0

#: Time between two attempts to take the lock (seconds).
LOCK_POLL_SECONDS = 0.2

#: SQLite busy timeout for opening and copying a database (seconds).
SQLITE_TIMEOUT_SECONDS = 30.0

#: Suffixes SQLite writes next to a database; never copied on their own.
SQLITE_SIDECAR_SUFFIXES = ("-wal", "-shm", "-journal")

__all__ = [
    "FREE_SPACE_RESERVE_BYTES",
    "LOCK_FILE_NAME",
    "LOCK_POLL_SECONDS",
    "LOCK_TIMEOUT_SECONDS",
    "MANIFEST_NAME",
    "MANIFEST_VERSION",
    "PARTIAL_SUFFIX",
    "SESSION_META_NAME",
    "SQLITE_HEADER",
    "SQLITE_SIDECAR_SUFFIXES",
    "STAMP_FORMAT",
    "STAMP_RE",
    "BackupError",
    "BackupFailedError",
    "BackupLocationError",
    "BackupLockedError",
    "BackupRestoreError",
    "BackupLock",
    "begin_session_copy",
    "check_sqlite_file",
    "copy_sqlite_readonly",
    "ensure_private_dir",
    "estimate_dir_bytes",
    "free_bytes",
    "is_link",
    "is_sqlite_file",
    "is_valid_stamp",
    "iter_regular_files",
    "mark_manifest_protected",
    "read_lock_pid",
    "read_manifest",
    "remove_copy_tree",
    "removable_copy_path",
    "end_session_copy",
    "session_fingerprint",
    "stamp_day",
    "stamp_sort_key",
    "utc_stamp",
    "wait_for_session_copies",
    "write_manifest",
]


class BackupError(RuntimeError):
    """Something went wrong with a backup copy or a restore."""


class BackupFailedError(BackupError):
    """A copy was attempted and could not be completed: nothing was published.

    Deleting a session makes a final copy first and raises this when the copy
    fails; the API answers ``409`` with the message and the CLI exits ``1``.
    """


class BackupLockedError(BackupFailedError):
    """Another copy of the same session holds the lock and did not finish in time."""


class BackupLocationError(BackupFailedError):
    """The backup folder is inside, equal to or above a working folder."""


class BackupRestoreError(BackupError):
    """A copy cannot be restored (missing, incomplete, or the destination exists)."""


#: Session folders with a copy scheduled or running in this process (per resolved path).
_ACTIVE_SESSION_COPIES: dict[str, int] = {}
_ACTIVE_COPIES_CONDITION = threading.Condition()


def _copy_key(session_path: Path) -> str:
    return os.path.normcase(str(comparable_path(Path(session_path).resolve())))


def begin_session_copy(session_path: Path) -> None:
    """Mark a copy of *session_path* as pending or running in this process.

    Used so an operation that moves the folder (``rename``) waits for copies
    already scheduled: on Windows an open database handle makes the folder
    rename fail. The cross-process lock in the backup folder covers two copies,
    not this.
    """
    key = _copy_key(session_path)
    with _ACTIVE_COPIES_CONDITION:
        _ACTIVE_SESSION_COPIES[key] = _ACTIVE_SESSION_COPIES.get(key, 0) + 1


def end_session_copy(session_path: Path) -> None:
    """Release one pending/running mark taken by :func:`begin_session_copy`."""
    key = _copy_key(session_path)
    with _ACTIVE_COPIES_CONDITION:
        remaining = _ACTIVE_SESSION_COPIES.get(key, 0) - 1
        if remaining > 0:
            _ACTIVE_SESSION_COPIES[key] = remaining
        else:
            _ACTIVE_SESSION_COPIES.pop(key, None)
        _ACTIVE_COPIES_CONDITION.notify_all()


def wait_for_session_copies(session_path: Path, timeout: float | None = None) -> bool:
    """Wait until no copy of *session_path* is pending or running in this process.

    Args:
        session_path: The session folder about to be moved.
        timeout: Maximum seconds to wait; ``None`` waits without limit.

    Returns:
        ``True`` when the folder is free, ``False`` if *timeout* elapsed first.
    """
    key = _copy_key(session_path)
    deadline = None if timeout is None else time.monotonic() + timeout
    with _ACTIVE_COPIES_CONDITION:
        while _ACTIVE_SESSION_COPIES.get(key, 0) > 0:
            if deadline is None:
                _ACTIVE_COPIES_CONDITION.wait()
                continue
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            _ACTIVE_COPIES_CONDITION.wait(remaining)
        return True


def utc_stamp(moment: datetime | None = None) -> str:
    """Return the UTC stamp ``YYYYMMDDTHHMMSSZ`` of *moment* (now by default)."""
    value = moment if moment is not None else datetime.now(UTC)
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).strftime(STAMP_FORMAT)


def is_valid_stamp(name: str) -> bool:
    """Whether *name* is a backup stamp (with or without a numeric suffix)."""
    if not STAMP_RE.match(name):
        return False
    try:
        datetime.strptime(name[:16], STAMP_FORMAT)
    except ValueError:
        return False
    return True


def stamp_day(stamp: str) -> str:
    """Return ``YYYY-MM-DD`` (UTC) of the day a stamp names."""
    return f"{stamp[0:4]}-{stamp[4:6]}-{stamp[6:8]}"


def stamp_sort_key(name: str) -> tuple[str, int]:
    """Chronological sort key of a stamp (a suffixed stamp sorts after its base)."""
    base, _, suffix = name.partition("-")
    return (base, int(suffix) if suffix.isdigit() else 0)


def is_link(path: Path) -> bool:
    """Whether *path* is a symlink or (Windows) a junction, without following it."""
    try:
        if path.is_symlink():
            return True
    except OSError:
        return True
    isjunction = getattr(os.path, "isjunction", None)
    if isjunction is not None:
        try:
            return bool(isjunction(path))
        except OSError:
            return True
    return False


def iter_regular_files(root: Path) -> Iterator[tuple[str, Path]]:
    """Yield ``(relative posix path, path)`` for every regular file under *root*.

    Links and junctions (files and folders) are skipped, never followed. The
    lock file and the SQLite sidecars (``-wal``, ``-shm``, ``-journal``) are not
    listed: sidecars travel with their database, never on their own.
    """
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        base = Path(dirpath)
        dirnames[:] = sorted(name for name in dirnames if not is_link(base / name))
        for name in sorted(filenames):
            path = base / name
            if name == LOCK_FILE_NAME or is_link(path):
                continue
            if name.lower().endswith(SQLITE_SIDECAR_SUFFIXES):
                continue
            if not path.is_file():
                continue
            yield path.relative_to(root).as_posix(), path


def is_sqlite_file(path: Path) -> bool:
    """Whether *path* starts with the SQLite header (extension is irrelevant)."""
    try:
        with open(path, "rb") as handle:
            return handle.read(len(SQLITE_HEADER)) == SQLITE_HEADER
    except OSError:
        return False


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _json_without_last_modified(path: Path) -> str:
    """Hash of a JSON file with ``last_modified`` removed (raw bytes if not JSON)."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        try:
            return _file_sha256(path)
        except OSError:
            return "unreadable"
    if isinstance(data, dict):
        data.pop("last_modified", None)
    canonical = json.dumps(data, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def session_fingerprint(root: Path) -> str:
    """Fingerprint of a session folder: changes when anything worth copying changes.

    Each database contributes its size and modification time, plus those of its
    ``-wal`` when it exists (cheap enough to run every interval on a big
    database). Every other file contributes the SHA-256 of its content;
    ``session.json`` is hashed with ``last_modified`` left out, so a plain save
    that only touched the timestamp does not count as a change.
    """
    digest = hashlib.sha256()
    for rel, path in iter_regular_files(root):
        try:
            stat = path.stat()
        except OSError:
            continue
        if is_sqlite_file(path):
            digest.update(f"db\0{rel}\0{stat.st_size}\0{stat.st_mtime_ns}\n".encode())
            wal = path.with_name(f"{path.name}-wal")
            if wal.is_file() and not is_link(wal):
                try:
                    wal_stat = wal.stat()
                except OSError:
                    continue
                digest.update(
                    f"wal\0{rel}-wal\0{wal_stat.st_size}\0{wal_stat.st_mtime_ns}\n".encode()
                )
        elif rel == SESSION_META_NAME:
            digest.update(f"json\0{rel}\0{_json_without_last_modified(path)}\n".encode())
        else:
            try:
                content_hash = _file_sha256(path)
            except OSError:
                continue
            digest.update(f"file\0{rel}\0{content_hash}\n".encode())
    return digest.hexdigest()


def _sqlite_readonly_uri(path: Path) -> str:
    """``file:`` URI of *path* opened read-only, valid on POSIX and Windows."""
    return f"{path.resolve().as_uri()}?mode=ro"


def _quick_check(connection: sqlite3.Connection) -> list[Any]:
    return connection.execute("PRAGMA quick_check").fetchall()


def copy_sqlite_readonly(source: Path, dest: Path) -> None:
    """Copy a SQLite database with the online backup API, read-only, then check it.

    The source is opened through its own read-only connection, so the process
    writing it (the proxy or crawler worker) keeps writing and the copy is a
    consistent database including the committed content of its ``-wal``. The
    copy is switched to a single-file journal mode and must pass
    ``PRAGMA quick_check``.

    Raises:
        BackupFailedError: The database cannot be opened, is damaged or fails
            the integrity check; the message names the file and the cause.
    """
    dest.parent.mkdir(parents=True, exist_ok=True)
    try:
        src = sqlite3.connect(
            _sqlite_readonly_uri(source), uri=True, timeout=SQLITE_TIMEOUT_SECONDS
        )
    except sqlite3.Error as exc:
        raise BackupFailedError(
            f"could not open database '{source.name}' read-only: {exc}"
        ) from exc
    try:
        try:
            dst = sqlite3.connect(str(dest), timeout=SQLITE_TIMEOUT_SECONDS)
        except sqlite3.Error as exc:
            raise BackupFailedError(
                f"could not create the copy of database '{source.name}': {exc}"
            ) from exc
        try:
            src.backup(dst)
            with contextlib.suppress(sqlite3.Error):
                dst.execute("PRAGMA journal_mode=DELETE")
            rows = _quick_check(dst)
        except sqlite3.Error as exc:
            raise BackupFailedError(
                f"could not copy database '{source.name}': {exc}"
            ) from exc
        finally:
            dst.close()
    finally:
        src.close()
    if rows != [("ok",)]:
        detail = rows[0][0] if rows and rows[0] else "no result"
        raise BackupFailedError(
            f"database '{source.name}' failed the integrity check after copying: {detail}"
        )


def check_sqlite_file(path: Path) -> None:
    """Verify a database of a copy with ``PRAGMA quick_check`` (read-only)."""
    try:
        conn = sqlite3.connect(
            _sqlite_readonly_uri(path), uri=True, timeout=SQLITE_TIMEOUT_SECONDS
        )
    except sqlite3.Error as exc:
        raise BackupRestoreError(
            f"database '{path.name}' of the copy cannot be opened: {exc}"
        ) from exc
    try:
        rows = _quick_check(conn)
    except sqlite3.Error as exc:
        raise BackupRestoreError(
            f"database '{path.name}' of the copy is damaged: {exc}"
        ) from exc
    finally:
        conn.close()
    if rows != [("ok",)]:
        detail = rows[0][0] if rows and rows[0] else "no result"
        raise BackupRestoreError(
            f"database '{path.name}' of the copy failed the integrity check: {detail}"
        )


def estimate_dir_bytes(root: Path) -> int:
    """Bytes the copy of *root* will need (every file, its ``-wal`` included)."""
    total = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        base = Path(dirpath)
        dirnames[:] = [name for name in dirnames if not is_link(base / name)]
        for name in filenames:
            path = base / name
            if is_link(path) or name.lower().endswith(("-shm", "-journal")):
                continue
            try:
                total += path.stat().st_size
            except OSError:
                continue
    return total


def free_bytes(path: Path) -> int:
    """Free bytes on the filesystem that holds *path* (or its nearest parent)."""
    probe = Path(path)
    while not probe.exists() and probe != probe.parent:
        probe = probe.parent
    return shutil.disk_usage(probe).free


def ensure_private_dir(path: Path) -> Path:
    """Create *path* (parents included) and keep it ``0700`` on POSIX.

    Copies hold real cookies and tokens, so the root and every copy folder are
    created private to the user.
    """
    if path.is_dir():
        return path
    path.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        with contextlib.suppress(OSError):
            os.chmod(path, 0o700)
    return path


def write_manifest(directory: Path, manifest: dict[str, Any]) -> None:
    """Write ``manifest.json`` into *directory* (the last file of a copy)."""
    (directory / MANIFEST_NAME).write_text(
        json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8"
    )


def read_manifest(directory: Path) -> dict[str, Any]:
    """Read ``manifest.json`` from *directory*.

    Raises:
        BackupError: The manifest is missing, unreadable or not an object.
    """
    path = directory / MANIFEST_NAME
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise BackupError(f"manifest of '{directory}' is missing or unreadable: {exc}") from exc
    if not isinstance(data, dict):
        raise BackupError(f"manifest of '{directory}' is not a JSON object")
    return data


def mark_manifest_protected(
    directory: Path, *, reason: str, moment: datetime
) -> dict[str, Any]:
    """Mark the manifest of a published copy as protected, atomically.

    A protected copy is kept like a ``delete`` copy: it does not count for
    retention and is never removed automatically. It is used when a session is
    created again with a name that already has copies: the newest previous copy
    is marked before the first copy of the new session, so the new copies can
    never push the old evidence out.

    The manifest is rewritten to a temporary file in the same folder and moved
    over the old one, so a reader sees either the old or the new manifest.

    Args:
        directory: The copy folder (``<backup>/sessions/<name>/<stamp>``).
        reason: Sentence explaining why the copy is protected (stored in the
            manifest and shown by ``pwnproxy session backups``).
        moment: Clock for ``protected_at``.

    Returns:
        The updated manifest.

    Raises:
        BackupError: The manifest cannot be read or written.
    """
    manifest = read_manifest(directory)
    value = moment if moment.tzinfo is not None else moment.replace(tzinfo=UTC)
    manifest["protected"] = True
    manifest["protected_reason"] = reason
    manifest["protected_at"] = value.astimezone(UTC).isoformat().replace("+00:00", "Z")
    temp = directory / f".{MANIFEST_NAME}.{os.getpid()}.{threading.get_ident()}.tmp"
    try:
        temp.write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")
        os.replace(temp, directory / MANIFEST_NAME)
    except OSError as exc:
        with contextlib.suppress(OSError):
            temp.unlink()
        raise BackupError(f"could not mark '{directory}' as protected: {exc}") from exc
    return manifest


def read_lock_pid(path: Path) -> int | None:
    """PID written in a lock file, or ``None`` when it is unreadable or not a PID."""
    try:
        text = path.read_text(encoding="ascii", errors="replace")
    except OSError:
        return None
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if not lines or not lines[0].isdigit():
        return None
    return int(lines[0])


#: Process-wide locks per lock file: the OS lock alone may not exclude two
#: threads of the same process (Windows byte-range locks are per handle, and a
#: thread pair would still race on the PID text and on the waiting loop).
_THREAD_LOCKS: dict[str, threading.Lock] = {}
_THREAD_LOCKS_GUARD = threading.Lock()


def _thread_lock_for(path: Path) -> threading.Lock:
    """The in-process ``threading.Lock`` that goes with one lock file."""
    key = os.path.normcase(str(comparable_path(Path(path).resolve())))
    with _THREAD_LOCKS_GUARD:
        lock = _THREAD_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _THREAD_LOCKS[key] = lock
        return lock


def _try_os_lock(fd: int) -> bool:
    """Try to take the OS lock on *fd* without waiting.

    Returns:
        ``True`` when this process now holds it, ``False`` when another open
        descriptor holds it. Any other OS error is raised.
    """
    try:
        if os.name == "nt":
            import msvcrt

            os.lseek(fd, LOCK_BYTE_OFFSET, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as exc:
        busy = {errno.EACCES, errno.EAGAIN, errno.EDEADLK, getattr(errno, "EWOULDBLOCK", errno.EAGAIN)}
        if exc.errno in busy:
            return False
        raise
    return True


def _release_os_lock(fd: int) -> None:
    """Release the OS lock held on *fd*; errors are ignored (the descriptor is closing)."""
    try:
        if os.name == "nt":
            import msvcrt

            os.lseek(fd, LOCK_BYTE_OFFSET, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            fcntl.flock(fd, fcntl.LOCK_UN)
    except OSError:
        pass


class BackupLock:
    """One copy of a folder at a time, across processes and across threads.

    The lock is an operating-system file lock held on an open descriptor of the
    lock file (``msvcrt.locking`` on Windows, ``fcntl.flock`` on POSIX): the OS
    releases it when the process dies, so a killed process never leaves a
    stale lock and a PID reused by an unrelated process inherits nothing. On
    Windows a byte far from the text (:data:`LOCK_BYTE_OFFSET`) is locked so
    the PID written at the start of the file stays readable; that PID is only
    informative, used in the timeout message. The lock file is kept on release.
    A process-wide ``threading.Lock`` per file excludes two threads of the same
    process. A second copy waits up to ``timeout`` seconds and then fails with
    :class:`BackupLockedError`.
    """

    def __init__(
        self,
        directory: Path,
        *,
        name: str = LOCK_FILE_NAME,
        timeout: float | None = None,
        poll: float | None = None,
    ) -> None:
        self._directory = Path(directory)
        self._path = self._directory / name
        self._timeout = LOCK_TIMEOUT_SECONDS if timeout is None else timeout
        self._poll = LOCK_POLL_SECONDS if poll is None else poll
        self._held = False
        self._fd: int | None = None
        self._thread_lock: threading.Lock | None = None

    @property
    def path(self) -> Path:
        """The lock file."""
        return self._path

    def _locked_message(self, owner: int | None) -> str:
        who = f" (pid {owner})" if owner is not None else ""
        return (
            f"another backup of '{self._directory.name}' is still running{who}; "
            f"waited {self._timeout:g} seconds. Wait for it to finish and try again."
        )

    def acquire(self) -> BackupLock:
        """Take the lock, waiting at most ``timeout`` seconds."""
        try:
            self._directory.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise BackupFailedError(
                f"could not create the backup folder '{self._directory}': {exc}"
            ) from exc
        deadline = time.monotonic() + self._timeout
        thread_lock = _thread_lock_for(self._path)
        while not thread_lock.acquire(blocking=False):
            if time.monotonic() >= deadline:
                raise BackupLockedError(self._locked_message(read_lock_pid(self._path)))
            remaining = deadline - time.monotonic()
            time.sleep(max(0.01, min(self._poll, remaining)))
        try:
            try:
                fd = os.open(str(self._path), os.O_RDWR | os.O_CREAT, 0o600)
            except OSError as exc:
                raise BackupFailedError(
                    f"could not open the backup lock '{self._path}': {exc}"
                ) from exc
            locked = False
            try:
                while True:
                    try:
                        locked = _try_os_lock(fd)
                    except OSError as exc:
                        raise BackupFailedError(
                            f"could not lock '{self._path}': {exc}"
                        ) from exc
                    if locked:
                        break
                    if time.monotonic() >= deadline:
                        raise BackupLockedError(self._locked_message(read_lock_pid(self._path)))
                    remaining = deadline - time.monotonic()
                    time.sleep(max(0.01, min(self._poll, remaining)))
                # Informative only: the lock, not this text, is what excludes.
                # Written without truncating (the locked byte lies further on).
                with contextlib.suppress(OSError):
                    os.lseek(fd, 0, os.SEEK_SET)
                    os.write(fd, f"{os.getpid()}\n".encode("ascii"))
            except BaseException:
                if locked:
                    _release_os_lock(fd)
                os.close(fd)
                raise
            self._fd = fd
            self._thread_lock = thread_lock
            self._held = True
            return self
        except BaseException:
            thread_lock.release()
            raise

    def release(self) -> None:
        """Release the lock (the lock file stays where it is)."""
        if not self._held:
            return
        self._held = False
        fd = self._fd
        self._fd = None
        if fd is not None:
            _release_os_lock(fd)
            with contextlib.suppress(OSError):
                os.close(fd)
        thread_lock = self._thread_lock
        self._thread_lock = None
        if thread_lock is not None:
            thread_lock.release()

    def __enter__(self) -> BackupLock:
        return self.acquire()

    def __exit__(self, *exc_info: object) -> bool:
        self.release()
        return False


def removable_copy_path(path: Path, session_dir: Path) -> Path:
    """Second check before removing a backup copy or a partial copy.

    The resolved folder must be a direct child of *session_dir* and be named
    with a valid stamp (``<stamp>`` or ``<stamp>.partial``); anything else —
    the session folder, an ancestor, an unrelated folder — is refused and
    nothing is touched.

    Raises:
        BackupError: *path* is not a copy of this session.
    """
    resolved_parent = comparable_path(Path(session_dir).resolve())
    try:
        resolved = Path(path).resolve()
    except OSError as exc:
        raise BackupError(f"refusing to delete '{path}': it cannot be resolved") from exc
    name = resolved.name
    base = name[: -len(PARTIAL_SUFFIX)] if name.endswith(PARTIAL_SUFFIX) else name
    comparable = comparable_path(resolved)
    if (
        comparable.parent != resolved_parent
        or not is_valid_stamp(base)
        or not comparable.is_dir()
    ):
        raise BackupError(
            f"refusing to delete '{resolved}': a backup copy is a stamped folder directly "
            f"under '{resolved_parent}'"
        )
    return resolved


def remove_copy_tree(path: Path, session_dir: Path) -> None:
    """Remove one backup copy (or partial copy) after the second path check."""
    resolved = removable_copy_path(path, session_dir)
    shutil.rmtree(resolved)
