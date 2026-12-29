"""Guard: the scanners never open or write the core's session database.

The product emits findings with ``yield Finding`` and the core stores them. A scanner
therefore may not know where the session lives, which is why three things are
forbidden here:

* any ``.db`` name that is not the identity store (``scanner_results.db``,
  ``traffic.db``, ``tokens.db``, ``crawler.db``, ``tasks.db``) — including as a
  string;
* ``sqlite3.connect`` anywhere outside :mod:`pwnproxy.plugins.scanners.\
authorization_matrix.identities.store`, the one file that owns the product's own
  database;
* the core's storage layer (``sqlalchemy`` / ``pwnproxy.shared.findings``), which
  would be a second writer on a database the core owns.

The point is structural: a rule that only says "do not write" is easy to break by
accident; a rule that says "you cannot even name the file" cannot be broken quietly.
"""

from __future__ import annotations

import ast
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SOURCE_ROOT = REPO_ROOT / "pwnproxy" / "plugins" / "scanners"

#: The only database file the scanners own.
OWN_DATABASE = "identities.db"

#: Module allowed to open it.
OWN_DATABASE_MODULE = (
    SOURCE_ROOT / "authorization_matrix" / "identities" / "store.py"
)

#: Session files the core owns; the scanners may not name them at all.
FORBIDDEN_DATABASE_NAMES = frozenset(
    {
        "crawler.db",
        "scanner_results.db",
        "tasks.db",
        "tokens.db",
        "traffic.db",
    }
)

#: Modules that would give a scanner a handle on the core's databases.
FORBIDDEN_CORE_MODULES = frozenset({"sqlalchemy", "pwnproxy.shared.findings"})


def _files() -> list[Path]:
    return sorted(SOURCE_ROOT.rglob("*.py"))


def _parsed() -> list[tuple[Path, ast.AST]]:
    return [(path, ast.parse(path.read_text(encoding="utf-8"))) for path in _files()]


def _is_forbidden_module(module: str) -> bool:
    """Whether ``module`` is one of :data:`FORBIDDEN_CORE_MODULES` or inside one."""
    return any(
        module == forbidden or module.startswith(f"{forbidden}.")
        for forbidden in FORBIDDEN_CORE_MODULES
    )


def _forbidden_imports(tree: ast.AST) -> list[tuple[int, str]]:
    """``(lineno, module)`` for every import of the core's storage layer."""
    found: list[tuple[int, str]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if _is_forbidden_module(alias.name):
                    found.append((node.lineno, alias.name))
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            if _is_forbidden_module(module):
                found.append((node.lineno, module))
    return found


def test_no_session_database_is_named():
    offenders = [
        f"{path.relative_to(REPO_ROOT)}:{number} mentions {name}"
        for path in _files()
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1)
        for name in FORBIDDEN_DATABASE_NAMES
        if name in line
    ]

    assert offenders == []


def test_sqlite_is_opened_only_for_the_identity_store():
    offenders: list[str] = []
    for path, tree in _parsed():
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            target = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
            if target == "connect" and path != OWN_DATABASE_MODULE:
                offenders.append(f"{path.relative_to(REPO_ROOT)}:{node.lineno} opens a database")

    assert offenders == []


def test_the_core_storage_layer_is_not_imported():
    offenders = [
        f"{path.relative_to(REPO_ROOT)}:{lineno} imports {module}"
        for path, tree in _parsed()
        for lineno, module in _forbidden_imports(tree)
    ]

    assert offenders == []


def test_the_guard_sees_the_only_database_the_product_owns():
    """A guard that looks at the wrong tree is worse than no guard."""
    names = {path.name for path in _files()}

    assert (OWN_DATABASE, "store.py" in names, OWN_DATABASE_MODULE.exists()) == (
        "identities.db",
        True,
        True,
    )


def test_the_core_module_check_covers_both_import_forms():
    """Both ``import x.y`` and ``from x import y`` are caught, whatever the depth."""
    forbidden = (
        "import sqlalchemy\n",
        "from sqlalchemy.ext.asyncio import create_async_engine\n",
        "import pwnproxy.shared.findings\n",
        "import pwnproxy.shared.findings.storage\n",
        "from pwnproxy.shared.findings.storage import FindingStorage\n",
    )
    allowed = (
        "import pwnproxy.shared.models\n",
        "from pwnproxy.shared.scan import urls\n",
    )

    assert (
        [len(_forbidden_imports(ast.parse(source))) for source in forbidden],
        [len(_forbidden_imports(ast.parse(source))) for source in allowed],
    ) == ([1] * len(forbidden), [0] * len(allowed))
