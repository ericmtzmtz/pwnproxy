"""The only two ways a session name becomes a session folder.

A session name is text chosen by the user (CLI argument, API body, interactive
prompt) and it used to be pasted straight into ``SESSIONS_ROOT / name``: an
empty name pointed at the sessions folder itself (``delete("")`` wiped every
session), ``..`` at the whole config folder, and ``../x`` or an absolute path
wrote outside the sessions folder.

Two rules, one per kind of name:

* :func:`validate_session_name` / :func:`new_session_path` — a **new** name
  (``create`` and the destination of ``rename``). The text is validated and a
  ``ValueError`` with a sentence in English says what is wrong. The rules are
  the same on every platform so a session created on Linux can be opened on
  Windows.
* :func:`existing_session_path` — an **existing** name (``load``, ``delete`` and
  the source of ``rename``). The folder has to be a direct child of
  ``SESSIONS_ROOT`` and be named after it; anything else is
  ``Session '<name>' not found``. The new-name rules are deliberately **not**
  applied: a session that already exists with an odd name (say, longer than a
  new name may be) can still be opened, renamed away and deleted. On a
  case-insensitive filesystem (Windows) ``DVWA`` finds the folder ``dvwa`` and
  the folder's real name is what comes back.

``SESSIONS_ROOT`` is read from :mod:`pwnproxy.services.session.manager` on
every call (tests patch it there), and the import is deferred so ``manager``
can import this module at the top without a cycle.
"""

from __future__ import annotations

from pathlib import Path

from pwnproxy.services.session.paths import comparable_path

#: Longest name a new session may have (characters).
MAX_SESSION_NAME_LENGTH = 100

#: Prefix of the temporary folder a restore unpacks into (inside the sessions
#: folder). Never a session: hidden from every list and refused as a name.
RESTORE_TEMP_PREFIX = ".restore-"

#: Prefix of the staging folder a deletion moves the session into before
#: removing it (inside the sessions folder). Never a session either: hidden
#: from every list, never opened, never copied, refused as a name — and the
#: next deletion cleans up any leftover of a failed staged removal.
DELETING_PREFIX = ".deleting-"

#: Characters no session folder may contain, on any platform: the Windows set
#: plus both path separators (on POSIX only ``/`` separates, but a name with a
#: backslash cannot be created on Windows and sessions are meant to move).
FORBIDDEN_CHARS = ("/", "\\", ":", "*", "?", '"', "<", ">", "|")

#: Windows device names, refused with or without an extension. ``COM0``/``LPT0``
#: and ``COM10``+ are ordinary names.
RESERVED_DEVICE_NAMES = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{i}" for i in range(1, 10)}
    | {f"LPT{i}" for i in range(1, 10)}
)


def _sessions_root() -> Path:
    """Return the sessions folder as ``manager`` currently defines it."""
    import pwnproxy.services.session.manager as manager

    return Path(manager.SESSIONS_ROOT)


def validate_session_name(name: str) -> str:
    """Validate *name* as a **new** session name and return it unchanged.

    Refuses (with a ``ValueError`` saying why) an empty or blank name, ``.``
    and ``..``, the characters ``/ \\ : * ? " < > |`` and any control
    character, a leading or trailing space, a trailing dot, the Windows device
    names (with or without an extension, any case) and anything longer than
    :data:`MAX_SESSION_NAME_LENGTH`. Inner spaces, hyphens, inner dots,
    parentheses and accents are fine.

    Args:
        name: The name as the user typed it (never stripped here: a name with
            a surrounding space is a name with a surrounding space).

    Returns:
        The same *name*, so callers can write ``name = validate_session_name(name)``.

    Raises:
        ValueError: The name cannot be used for a new session.
    """
    if not isinstance(name, str):
        raise ValueError("Session name must be text")
    if not name.strip():
        raise ValueError("Session name cannot be empty")
    if name in (".", ".."):
        raise ValueError("Session name cannot be '.' or '..'")
    if name.startswith(RESTORE_TEMP_PREFIX):
        raise ValueError(
            f"Session name cannot start with '{RESTORE_TEMP_PREFIX}' (reserved for restores)"
        )
    if name.startswith(DELETING_PREFIX):
        raise ValueError(
            f"Session name cannot start with '{DELETING_PREFIX}' (reserved for deletions)"
        )
    if len(name) > MAX_SESSION_NAME_LENGTH:
        raise ValueError(
            f"Session name cannot be longer than {MAX_SESSION_NAME_LENGTH} characters"
        )
    for char in name:
        if char in FORBIDDEN_CHARS:
            raise ValueError(f"Session name cannot contain '{char}'")
        if ord(char) < 32 or ord(char) == 127:
            raise ValueError("Session name cannot contain control characters")
    if name != name.strip():
        raise ValueError("Session name cannot start or end with a space")
    if name.endswith("."):
        raise ValueError("Session name cannot end with a dot")
    # Windows also reserves the device name when it is followed by an extension
    # ("CON.txt", "nul.tar.gz"): the base is what the filesystem looks at.
    base = name.split(".", 1)[0].rstrip(" ")
    if base.upper() in RESERVED_DEVICE_NAMES:
        raise ValueError(
            f"Session name cannot be a reserved device name ({base.upper()}) on Windows"
        )
    return name


def new_session_path(name: str) -> Path:
    """Return the folder for a **new** session called *name*.

    The name is validated first (:func:`validate_session_name`), so the path is
    always a direct child of the sessions root. Whether a folder with that name
    already exists is the caller's business (``create`` reports it, ``rename``
    refuses to overwrite).

    Args:
        name: The new session name.

    Returns:
        ``SESSIONS_ROOT / name``.

    Raises:
        ValueError: *name* is not a valid new session name.
    """
    return _sessions_root() / validate_session_name(name)


def existing_session_path(name: str) -> Path:
    """Return the folder of the **existing** session called *name*.

    Only a direct child of the sessions folder held by that name is accepted;
    the new-name rules are not applied. The lookup follows the filesystem, so
    on Windows (case-insensitive) ``DVWA`` returns the folder ``dvwa`` and
    ``path.name`` is its real name — callers should use that name, not the one
    they were given. Anything else — empty, ``.``/``..``, a path with
    separators, an absolute path, a missing folder — raises the same error.

    Args:
        name: The session name as given to ``load``/``delete``/``rename``.

    Returns:
        The resolved folder of the existing session.

    Raises:
        ValueError: ``Session '<name>' not found``.
    """
    not_found = ValueError(f"Session '{name}' not found")
    if (
        not isinstance(name, str)
        or name in ("", ".", "..")
        or name.startswith(RESTORE_TEMP_PREFIX)
        or name.startswith(DELETING_PREFIX)
    ):
        raise not_found
    if "/" in name or "\\" in name or "\x00" in name:
        raise not_found
    root = _sessions_root()
    try:
        resolved_root = comparable_path(root.resolve())
        resolved = (root / name).resolve()
    except OSError as exc:
        raise not_found from exc
    comparable = comparable_path(resolved)
    if comparable.parent != resolved_root or not comparable.is_dir():
        raise not_found
    return resolved


def removable_session_path(path: Path) -> Path:
    """Second line of defence immediately before deleting a session folder.

    The caller has already turned a name into a folder (:func:`existing_session_path`
    or :func:`new_session_path`); this checks the folder itself once more so a
    wrong path — the sessions root, an ancestor, a sibling dropped next to it,
    anything nested deeper — is refused before the filesystem is touched. It
    complements the name rules instead of replacing them: a defect in a caller
    must not be able to wipe the sessions root or the folder above it.

    Args:
        path: The session folder about to be removed.

    Returns:
        The resolved folder, which is a direct child of the sessions root.

    Raises:
        ValueError: *path* is not a session folder (it is the root, an ancestor,
            a sibling or a deeper path); the message names the folder.
    """
    root = comparable_path(_sessions_root().resolve())
    try:
        resolved = Path(path).resolve()
    except OSError as exc:
        raise ValueError(f"Refusing to delete '{path}': it cannot be resolved") from exc
    comparable = comparable_path(resolved)
    if comparable == root or comparable.parent != root:
        raise ValueError(
            f"Refusing to delete '{resolved}': a session is a direct child of the sessions folder"
        )
    if not comparable.is_dir():
        raise ValueError(f"Refusing to delete '{resolved}': not a session folder")
    return resolved
