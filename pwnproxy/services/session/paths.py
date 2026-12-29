"""Path comparisons that do not depend on how Windows spelled the resolved path.

:meth:`pathlib.Path.resolve` on Windows can return the extended-length form
(``\\\\?\\C:\\...`` or ``\\\\?\\UNC\\server\\share\\...``) for one of two paths
that name the same folder — for example while another thread is still creating
it — and :class:`~pathlib.Path` compares the two spellings as different. Every
session path guard that checks "is this a direct child of that folder?" compares
both sides through :func:`comparable_path`, so the prefix never decides the
answer.

Only the comparison uses the stripped path: callers keep and return the path
they resolved, so an intentionally long path stays in its extended form.
"""

from __future__ import annotations

import ntpath
from pathlib import Path

#: Windows extended-length path prefix that ``Path.resolve()`` may return.
EXTENDED_PREFIX = "\\\\?\\"
#: Extended-length prefix for UNC paths (``\\\\?\\UNC\\server\\share``).
EXTENDED_UNC_PREFIX = "\\\\?\\UNC\\"

__all__ = [
    "EXTENDED_PREFIX",
    "EXTENDED_UNC_PREFIX",
    "comparable_path",
]


def comparable_path(path: Path) -> Path:
    """Return *path* without the Windows extended-length prefix, to compare.

    ``\\\\?\\UNC\\server\\share\\...`` becomes ``\\\\server\\share\\...`` and
    ``\\\\?\\C:\\...`` becomes ``C:\\...``; the result is normalized with
    :func:`ntpath.normpath`, which reads Windows separators on any platform.
    ``ntpath.normpath`` still returns a string joined with ``\\``, and
    rebuilding a :class:`~pathlib.Path` from it uses whichever path flavour
    the *host* OS has (``WindowsPath`` understands ``\\`` fine, but
    ``PosixPath`` -- the flavour used on the Linux CI runner -- does not treat
    ``\\`` as a separator at all and folds the whole string into one odd
    component). The backslashes are replaced with ``/`` before rebuilding the
    ``Path`` so the result splits into the same components on every host OS.
    A path without the prefix is returned unchanged.

    Args:
        path: Path to compare (normally the result of ``Path.resolve()``).

    Returns:
        A path naming the same folder, without the extended-length prefix.
    """
    text = str(path)
    if text.startswith(EXTENDED_UNC_PREFIX):
        rest = text[len(EXTENDED_UNC_PREFIX) :]
        if not rest:
            return path
        plain = "\\\\" + rest
    elif text.startswith(EXTENDED_PREFIX):
        plain = text[len(EXTENDED_PREFIX) :]
        if not plain:
            return path
    else:
        return path
    return Path(ntpath.normpath(plain).replace("\\", "/"))
