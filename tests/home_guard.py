"""Two barriers that keep the test suite away from the user's real ``~/.pwnproxy``.

A test run must never read, create, rename or delete anything in the developer's
``~/.pwnproxy``, ``~/.pwnproxy-backup`` (the automatic copies hold real cookies
and tokens) or ``~/.pwnproxy-pro`` (a mis-written test once ran
``pwnproxy session delete ".."`` against the real directory). Two independent
layers make that impossible:

1. **Isolation from the start** (:func:`install`): the root ``conftest.py`` calls
   this before pytest collects anything, so ``HOME``, ``USERPROFILE`` and
   ``PWNPROXY_CONFIG_DIR`` already point at a throwaway home when the first
   product module is imported. Every constant computed at import time
   (``SESSIONS_ROOT`` and its copies) and every child process therefore lands in
   the temporary directory.

2. **A refusing audit hook** (:func:`install_audit_hook`): a ``sys.addaudithook``
   that raises :class:`ProtectedPathError` when something tries to delete, rename,
   create or open for writing (``sqlite3.connect`` included) a path inside the real
   protected roots, or to delete/rename a directory that contains one.

The protected roots cover the union of the home the environment reports and the
home the operating system reports without looking at environment variables
(:func:`system_home`): launching the suite from a shell that already exported a
temporary ``USERPROFILE`` no longer leaves the real home unprotected.

The hook's decision lives in the pure function :func:`forbidden_operation`, which
takes the protected roots as a parameter so tests can exercise it against a fake
root in ``tmp_path`` without ever naming the real one.
"""

from __future__ import annotations

import atexit
import ctypes
import os
import shutil
import sys
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, unquote, urlsplit

#: Name the guard module is registered under in ``sys.modules``. The root
#: ``conftest.py`` loads this file with that name and the tests look it up there.
MODULE_NAME = "_pwnproxy_home_guard"

#: Environment variable the product uses for its configuration directory.
CONFIG_DIR_ENV = "PWNPROXY_CONFIG_DIR"

#: Environment variables that resolve the home directory (Windows and POSIX).
HOME_ENVS = ("HOME", "USERPROFILE")

#: Directory names under the home that hold the user's real data. The first one
#: is the configuration directory the isolated run exports.
PROTECTED_DIR_NAMES = (".pwnproxy", ".pwnproxy-backup", ".pwnproxy-pro")

#: Characters in the ``mode`` argument of ``open`` that make it a write.
_WRITE_MODE_CHARS = frozenset("wax+")

#: ``open`` flags (used by ``os.open``) that make it a write.
_WRITE_OPEN_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND

#: Audit events that remove a path (an ancestor of a protected root counts).
_DELETE_EVENTS = frozenset({"os.remove", "os.rmdir", "shutil.rmtree"})

#: Audit events that rename a path (source and destination are checked).
_RENAME_EVENTS = frozenset({"os.rename", "os.replace"})

#: Audit events that create or truncate a path (only inside the roots counts).
_CREATE_EVENTS = frozenset({"os.mkdir", "os.truncate"})

#: Every audit event the hook inspects. Written actions against anything else
#: return immediately, so the hook stays cheap on the hot paths (``open`` reads
#: included).
WATCHED_EVENTS = frozenset(
    {"open", "sqlite3.connect"} | _DELETE_EVENTS | _RENAME_EVENTS | _CREATE_EVENTS
)

#: SQLite query parameter values SQLite reads as a true boolean.
_SQLITE_TRUE_VALUES = frozenset({"1", "yes", "true", "on"})

#: How many times :func:`install` ran and how many temporary homes it created.
#: Printed by the probe tests to prove a run installed the guard exactly once.
install_calls = 0
temp_homes_created = 0


class ProtectedPathError(PermissionError):
    """Raised by the audit hook when something touches a real protected root."""


@dataclass(frozen=True)
class IsolationState:
    """What :func:`install` decided, for tests and diagnostics.

    Attributes:
        real_homes: The homes whose ``.pwnproxy`` directories are protected: the
            environment home before isolation and the operating system's home.
        temp_home: The throwaway home the process now uses.
        config_dir: ``PWNPROXY_CONFIG_DIR`` as exported (inside ``temp_home``).
        protected_roots: The real directories the audit hook refuses to modify.
        audit_hook_installed: Whether the audit hook was added in this process.
    """

    real_homes: tuple[Path, ...]
    temp_home: Path
    config_dir: Path
    protected_roots: tuple[Path, ...]
    audit_hook_installed: bool


_state: IsolationState | None = None


def protected_roots_for_homes(*homes: Path | str | None) -> tuple[Path, ...]:
    """``<home>/.pwnproxy``, ``<home>/.pwnproxy-backup`` and ``<home>/.pwnproxy-pro``.

    One root per name in :data:`PROTECTED_DIR_NAMES` for every distinct home.

    Args:
        *homes: Home directories; ``None`` entries are ignored. Duplicates (after
            case and separator normalization) contribute their roots once.

    Returns:
        The protected roots, in the order the homes were given.
    """
    roots: list[Path] = []
    seen: set[str] = set()
    for home in homes:
        if home is None:
            continue
        base = Path(home)
        for name in PROTECTED_DIR_NAMES:
            root = base / name
            key = os.path.normcase(os.path.normpath(str(root)))
            if key not in seen:
                seen.add(key)
                roots.append(root)
    return tuple(roots)


class _Guid(ctypes.Structure):
    """Windows ``GUID`` layout used by ``SHGetKnownFolderPath``."""

    _fields_ = [
        ("Data1", ctypes.c_ulong),
        ("Data2", ctypes.c_ushort),
        ("Data3", ctypes.c_ushort),
        ("Data4", ctypes.c_ubyte * 8),
    ]


#: ``FOLDERID_Profile`` = {5E6C858F-0E22-4760-9AFE-EA3317B67173}.
_FOLDERID_PROFILE = _Guid(
    0x5E6C858F, 0x0E22, 0x4760, (ctypes.c_ubyte * 8)(0x9A, 0xFE, 0xEA, 0x33, 0x17, 0xB6, 0x71, 0x73)
)


def _windows_profile_dir() -> str:
    """The profile directory Windows reports for the current user.

    Returns:
        The directory path, or ``""`` when the call fails.
    """
    shell32 = ctypes.windll.shell32
    ole32 = ctypes.windll.ole32
    shell32.SHGetKnownFolderPath.argtypes = [
        ctypes.c_void_p,
        ctypes.c_ulong,
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_wchar_p),
    ]
    shell32.SHGetKnownFolderPath.restype = ctypes.c_long
    ole32.CoTaskMemFree.argtypes = [ctypes.c_void_p]
    buffer = ctypes.c_wchar_p()
    result = shell32.SHGetKnownFolderPath(
        ctypes.byref(_FOLDERID_PROFILE), 0, None, ctypes.byref(buffer)
    )
    if result != 0:
        return ""
    try:
        return buffer.value or ""
    finally:
        ole32.CoTaskMemFree(buffer)


def system_home() -> Path | None:
    """The home directory the operating system reports, ignoring environment variables.

    Windows: ``SHGetKnownFolderPath(FOLDERID_Profile)`` through ``ctypes``.
    POSIX: ``pwd.getpwuid(os.getuid()).pw_dir``. Reading the environment (what
    :func:`pathlib.Path.home` does) is not enough: a shell that exported a
    temporary ``USERPROFILE`` would hide the real home from the guard.

    The function is looked up as a module global in :func:`collect_real_homes`,
    so tests can substitute it with ``monkeypatch.setattr``.

    Returns:
        The directory, or ``None`` when the system call fails or yields nothing.
    """
    try:
        if os.name == "nt":
            value: str | None = _windows_profile_dir()
        else:
            import pwd

            value = pwd.getpwuid(os.getuid()).pw_dir
    except Exception:  # any failure here falls back to the environment home
        return None
    if not value:
        return None
    return Path(value)


def collect_real_homes() -> tuple[Path, ...]:
    """The homes whose ``.pwnproxy`` must be protected: environment + system.

    Returns:
        The environment home first, then :func:`system_home` when it succeeds and
        differs from the first. When :func:`system_home` raises or returns
        ``None``, the environment home alone is returned.
    """
    try:
        env_home = Path.home()
    except RuntimeError:  # no home in the environment
        env_home = Path(os.path.expanduser("~"))
    homes: list[Path] = [env_home]
    try:
        os_home = system_home()
    except Exception:  # a failing system call must not stop isolation
        os_home = None
    if os_home is not None:
        keys = {os.path.normcase(os.path.normpath(str(home))) for home in homes}
        if os.path.normcase(os.path.normpath(str(os_home))) not in keys:
            homes.append(os_home)
    return tuple(homes)


def _normalize_path(raw: object, cwd: str | None) -> str | None:
    """Normalize a path argument to a comparable string, or ``None`` if not a path.

    Accepts ``str``, ``bytes`` and ``os.PathLike`` (``Path`` included); integers
    (file descriptors) and anything else yield ``None``. ``..``, relative paths,
    Windows case and the ``\\\\?\\`` prefix are normalized so the comparison with a
    protected root does not depend on how the path was spelled.

    Args:
        raw: The path argument from the audited call.
        cwd: Directory relative paths resolve against. ``None`` means the process
            current directory, read only when a path is actually relative (an
            absolute path never pays for the ``getcwd`` call).

    Returns:
        The normalized path, or ``None`` when ``raw`` is not a filesystem path.
    """
    if isinstance(raw, int):
        return None
    try:
        value = os.fspath(raw)  # type: ignore[arg-type]
    except TypeError:
        return None
    if isinstance(value, bytes):
        value = os.fsdecode(value)
    if not isinstance(value, str) or not value:
        return None
    if value.startswith("\\\\?\\") or value.startswith("\\\\.\\"):
        value = value[4:]
    if not os.path.isabs(value):
        value = os.path.join(os.getcwd() if cwd is None else cwd, value)
    return os.path.normcase(os.path.normpath(value))


def _same_or_inside(path: str, root: str) -> bool:
    """True when the normalized ``path`` is ``root`` or lies somewhere below it."""
    return path == root or path.startswith(root + os.sep)


def _same_or_above(path: str, root: str) -> bool:
    """True when the normalized ``path`` is ``root`` or one of its ancestors."""
    return root == path or root.startswith(path + os.sep)


def _open_is_write(args: tuple[Any, ...]) -> bool:
    """Whether the ``open`` audit event describes a write/create open."""
    mode = args[1] if len(args) > 1 else None
    if isinstance(mode, str):
        return any(char in _WRITE_MODE_CHARS for char in mode)
    flags = args[2] if len(args) > 2 else None
    if isinstance(flags, int):
        return bool(flags & _WRITE_OPEN_FLAGS)
    return False


def _reason(
    event: str,
    raw_path: object,
    roots: tuple[str, ...],
    base_dir: str | None,
    *,
    allow_above: bool,
) -> str | None:
    """Message when ``raw_path`` is forbidden for ``event``; ``None`` if allowed."""
    normalized = _normalize_path(raw_path, base_dir)
    if normalized is None:
        return None
    for root in roots:
        inside = _same_or_inside(normalized, root)
        if inside or (allow_above and _same_or_above(normalized, root)):
            verb = "delete or rename a directory containing" if allow_above and not inside else "modify"
            return (
                f"the test suite blocks {event}({raw_path!r}): it would {verb} the real "
                f"pwnproxy directory {root!r}. Use the isolated home that tests/home_guard.py "
                f"exports (HOME/USERPROFILE/{CONFIG_DIR_ENV}) instead."
            )
    return None


def _sqlite_uri_parts(text: str) -> tuple[str, dict[str, str]] | None:
    """Split a ``file:`` SQLite URI into its decoded path and lower-cased query.

    Handles the spellings SQLite accepts: ``file:data.db`` (relative),
    ``file:C:/x.db``, ``file:/C:/x.db``, ``file:///C:/x.db`` and
    ``file://localhost/C:/x.db`` (the leading slash before a Windows drive is
    dropped), plus ``%xx`` escapes.

    Args:
        text: The database argument of ``sqlite3.connect``.

    Returns:
        ``(path, query)`` when ``text`` starts with ``file:`` and parses, else
        ``None``. A ``None`` makes the caller treat the whole string as a plain
        path, which is the conservative choice.
    """
    if text[:5].lower() != "file:":
        return None
    try:
        parts = urlsplit(text)
    except ValueError:
        return None
    path = unquote(parts.path)
    netloc = parts.netloc
    if netloc and netloc.lower() != "localhost":
        path = f"//{netloc}{path}"
    if (
        os.name == "nt"
        and len(path) >= 3
        and path[0] in "/\\"
        and path[1].isalpha()
        and path[2] == ":"
    ):
        path = path[1:]
    try:
        pairs = parse_qsl(parts.query, keep_blank_values=True)
    except ValueError:
        pairs = []
    return path, {key.lower(): value for key, value in pairs}


def _sqlite_reason(
    raw_database: object,
    roots: tuple[str, ...],
    base_dir: str | None,
) -> str | None:
    """Decide a ``sqlite3.connect`` argument.

    The audit event does not carry ``uri=True``, so a ``file:`` string is always
    read as a URI *and* the plain-path interpretation is never trusted: inside a
    protected root a ``file:`` URI is allowed only when its query opens the
    database read-only (``mode=ro`` or ``immutable=1``). In-memory databases
    (``:memory:``, ``file::memory:``, ``mode=memory``) are always allowed.
    """
    if not isinstance(raw_database, (str, bytes)):
        return _reason("sqlite3.connect", raw_database, roots, base_dir, allow_above=False)
    text = os.fsdecode(raw_database)
    if text == ":memory:":
        return None
    parsed = _sqlite_uri_parts(text)
    if parsed is None:
        return _reason("sqlite3.connect", raw_database, roots, base_dir, allow_above=False)
    path, query = parsed
    mode = query.get("mode", "").strip().lower()
    if path == ":memory:" or mode == "memory":
        return None
    if not path:
        return None
    inside = _reason("sqlite3.connect", path, roots, base_dir, allow_above=False)
    if inside is None:
        return None
    if mode == "ro" or query.get("immutable", "").strip().lower() in _SQLITE_TRUE_VALUES:
        return None
    return (
        f"{inside} A file: URI inside it is only allowed with mode=ro or immutable=1."
    )


def forbidden_operation(
    event: str,
    args: tuple[Any, ...],
    protected_roots: Sequence[Path | str],
    *,
    cwd: str | Path | None = None,
) -> str | None:
    """Decide whether an audited operation touches a protected root.

    Pure: it only inspects the event name, its arguments and the roots it is
    given. :func:`install_audit_hook` calls it with the real roots; tests call it
    with a fake root under ``tmp_path``.

    Rules:

    * ``open`` in a read mode, and every unwatched event: allowed.
    * ``open`` in a write/create mode, ``os.mkdir``, ``os.truncate``: blocked when
      the path is inside (or equal to) a protected root.
    * ``os.remove``, ``os.rmdir``, ``shutil.rmtree``: blocked when the path is
      inside a protected root *or* an ancestor of one (removing the home would
      take the root with it).
    * ``os.rename`` / ``os.replace``: the source follows the delete rule, the
      destination the write rule.
    * ``sqlite3.connect``: blocked for a database path inside a protected root.
      A ``file:`` URI is resolved to its path (percent-decoding, Windows drive
      forms, relative paths, ``file://localhost/...``) and allowed inside a root
      only when the query says read-only (``mode=ro`` or ``immutable=1``);
      ``:memory:``, ``file::memory:`` and ``mode=memory`` are always allowed.
      The audit event does not say whether ``uri=True`` was passed, so a URI is
      interpreted as one and, when in doubt, blocked.

    Args:
        event: Audit event name (``sys.addaudithook`` callback argument).
        args: Audit event arguments.
        protected_roots: Directories that must not be modified.
        cwd: Directory relative paths resolve against. ``None`` (default) means
            the process current directory, read only if a path is relative.

    Returns:
        A human-readable explanation when the operation is forbidden, else
        ``None``.
    """
    if event not in WATCHED_EVENTS:
        return None
    # Cheapest check first: a read open (the hot path of the whole suite) is
    # allowed without touching a single path.
    if event == "open" and not _open_is_write(args):
        return None
    base_dir = None if cwd is None else os.fspath(cwd)
    roots = tuple(
        normalized
        for normalized in (_normalize_path(root, base_dir) for root in protected_roots)
        if normalized is not None
    )
    if not roots:
        return None

    if event == "open":
        return _reason(event, args[0] if args else None, roots, base_dir, allow_above=False)
    if event in _RENAME_EVENTS:
        source = _reason(event, args[0] if args else None, roots, base_dir, allow_above=True)
        if source is not None:
            return source
        return _reason(event, args[1] if len(args) > 1 else None, roots, base_dir, allow_above=False)
    if event in _DELETE_EVENTS:
        return _reason(event, args[0] if args else None, roots, base_dir, allow_above=True)
    if event in _CREATE_EVENTS:
        return _reason(event, args[0] if args else None, roots, base_dir, allow_above=False)
    return _sqlite_reason(args[0] if args else None, roots, base_dir)


def install_audit_hook(protected: Sequence[Path | str]) -> None:
    """Install a ``sys.addaudithook`` that refuses modifying ``protected``.

    The hook returns immediately for events outside :data:`WATCHED_EVENTS`, and
    raises :class:`ProtectedPathError` with the message from
    :func:`forbidden_operation` when an operation is forbidden.

    Args:
        protected: Roots to protect (given to :func:`forbidden_operation`).
    """
    roots = tuple(Path(root) for root in protected)

    def _audit(event: str, args: tuple[Any, ...]) -> None:
        if event not in WATCHED_EVENTS:
            return
        reason = forbidden_operation(event, args, roots)
        if reason is not None:
            raise ProtectedPathError(reason)

    sys.addaudithook(_audit)


def _cleanup(path: Path) -> None:
    """Remove the temporary home at interpreter exit (best effort)."""
    shutil.rmtree(path, ignore_errors=True)


def install(*, protect_audit: bool = True) -> IsolationState:
    """Redirect the home to a folder for this run and install the audit hook.

    Call it before importing any product module so the constants computed at
    import time see the temporary home. Idempotent: later calls return the state
    of the first one without changing the environment again.

    Args:
        protect_audit: Also install the refusing audit hook (default). Tests of
            the hook itself turn it off to inspect the environment alone.

    Returns:
        The :class:`IsolationState` of the installation.
    """
    global _state, install_calls, temp_homes_created
    install_calls += 1
    if _state is not None:
        return _state
    real_homes = collect_real_homes()
    temp_home = Path(tempfile.mkdtemp(prefix="pwnproxy-test-home-"))
    temp_homes_created += 1
    config_dir = temp_home / PROTECTED_DIR_NAMES[0]
    os.environ["HOME"] = str(temp_home)
    os.environ["USERPROFILE"] = str(temp_home)
    os.environ[CONFIG_DIR_ENV] = str(config_dir)
    roots = protected_roots_for_homes(*real_homes)
    if protect_audit:
        install_audit_hook(roots)
    atexit.register(_cleanup, temp_home)
    _state = IsolationState(
        real_homes=real_homes,
        temp_home=temp_home,
        config_dir=config_dir,
        protected_roots=roots,
        audit_hook_installed=protect_audit,
    )
    return _state


def state() -> IsolationState:
    """The installed :class:`IsolationState`.

    Raises:
        RuntimeError: When :func:`install` has not run (the root ``conftest.py``
            was not loaded).
    """
    if _state is None:
        raise RuntimeError(
            "home isolation is not installed: the root conftest.py (tests/home_guard.py) did not load"
        )
    return _state


__all__: list[str] = [
    "CONFIG_DIR_ENV",
    "HOME_ENVS",
    "MODULE_NAME",
    "PROTECTED_DIR_NAMES",
    "ProtectedPathError",
    "WATCHED_EVENTS",
    "IsolationState",
    "collect_real_homes",
    "forbidden_operation",
    "install",
    "install_audit_hook",
    "install_calls",
    "protected_roots_for_homes",
    "state",
    "system_home",
    "temp_homes_created",
]
