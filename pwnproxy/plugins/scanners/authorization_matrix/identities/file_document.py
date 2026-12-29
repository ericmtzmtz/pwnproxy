"""Reading the CI identity file, without interpreting its identities.

Three questions, three functions: is it a readable TOML document, which
``[[identity]]`` tables does it declare, and what does it say about ``environment``.
They are here instead of in ``file_import`` because that module is close to the
package's line budget, and because "read the file" and "decide what an identity may
become" are two different jobs.

Two rules are visible here:

* **nothing of the file is ever quoted**: a TOML parse error message can echo the line
  that failed, and a file that must not carry secrets is exactly the wrong place to echo
  a line into a terminal or a log. The refusal names the path only;
* **the vocabulary is fixed**: the only top-level keys are ``identity`` and
  ``environment``, and a third one is refused by name instead of being ignored.
"""

from __future__ import annotations

import tomllib
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from pwnproxy.plugins.scanners.authorization_matrix import ENVIRONMENTS, messages_import
from pwnproxy.plugins.scanners.authorization_matrix.errors import IdentityConfigurationError
from pwnproxy.plugins.scanners.authorization_matrix.identities.store_import import ENVIRONMENT

#: Key of the array of tables, one per identity (``[[identity]]``).
FILE_KEY = "identity"


def document(path: Path) -> Mapping[str, Any]:
    """Read ``path`` as TOML.

    Args:
        path: File the operator named (relative paths are the importing process's).

    Returns:
        The parsed document.

    Raises:
        IdentityConfigurationError: the file does not exist, cannot be decoded as UTF-8
            or is not valid TOML. The message names the path and never a line of it.
    """
    try:
        return tomllib.loads(path.read_bytes().decode("utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise IdentityConfigurationError(messages_import.file_unreadable(str(path))) from exc


def rows(document: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    """The ``[[identity]]`` entries of the document, in file order.

    Args:
        document: The parsed file.

    Raises:
        IdentityConfigurationError: a top-level key that is neither ``identity`` nor
            ``environment`` (refused by name, never ignored), or an ``identity`` that is
            not an array of tables.
    """
    unknown = sorted(key for key in document if key not in (FILE_KEY, ENVIRONMENT))
    if unknown:
        raise IdentityConfigurationError(
            messages_import.file_top_key_unknown(unknown[0], (FILE_KEY, ENVIRONMENT))
        )
    declared = document.get(FILE_KEY, [])
    if not isinstance(declared, list) or any(not isinstance(row, Mapping) for row in declared):
        raise IdentityConfigurationError(messages_import.file_identities_not_an_array(FILE_KEY))
    return list(declared)


def environment(document: Mapping[str, Any]) -> str | None:
    """The ``environment`` the document declares, or ``None``.

    It is a deployment setting, not a field of an identity, so it is validated with the
    same choices the impact scorer knows.

    Raises:
        IdentityConfigurationError: the value is not one of
            :data:`pwnproxy.plugins.scanners.authorization_matrix.ENVIRONMENTS`.
    """
    if ENVIRONMENT not in document:
        return None
    value = document[ENVIRONMENT]
    if not isinstance(value, str) or value not in ENVIRONMENTS:
        raise IdentityConfigurationError(
            messages_import.file_environment_unknown(str(value), ENVIRONMENTS)
        )
    return value
