"""Guard: every ``create_async_engine`` call site is covered by the stop() patch.

The aiosqlite shutdown-hang fix (``pwnproxy/shared/aiosqlite_stop.py``) only
works if it is applied BEFORE any engine exists in a process. It is installed
from ``pwnproxy/__init__.py`` -- and a process that calls
``create_async_engine`` without importing ``pwnproxy`` would run on the buggy
path. This guard finds every module that mentions ``create_async_engine`` and
checks that the package that owns it reaches the installation (the module's
package ``__init__``, or a package it imports on the way in, imports
``pwnproxy``).

Two rules:

1. every ``create_async_engine`` reference is inside a module whose import
   reaches ``pwnproxy/__init__.py`` (the installation point); a violation
   names the file and the line;
2. ``pwnproxy/__init__.py`` really installs the patch and the installed
   ``aiosqlite.Connection.stop`` carries the idempotence marker.
"""

from __future__ import annotations

import ast
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]

#: Directories whose ``create_async_engine`` call sites must be covered.
SCANNED_ROOTS = ("pwnproxy", "apps")

PRUNED_DIR_NAMES = {"__pycache__", ".venv", "node_modules", "dist", ".astro"}

#: The module that performs the installation.
INSTALL_MODULE = REPO_ROOT / "pwnproxy" / "__init__.py"


#: The install module itself mentions the name in its docstring; it is the fix,
#: not a call site.
INSTALL_MODULE_PATH = REPO_ROOT / "pwnproxy" / "shared" / "aiosqlite_stop.py"


def _iter_python_files() -> list[Path]:
    files: list[Path] = []
    for root_name in SCANNED_ROOTS:
        root = REPO_ROOT / root_name
        if not root.is_dir():
            continue
        for path in sorted(root.rglob("*.py")):
            if any(part in PRUNED_DIR_NAMES for part in path.parts):
                continue
            if path == INSTALL_MODULE_PATH:
                continue
            files.append(path)
    return files


def _module_tree(path: Path) -> ast.Module:
    return ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


def _mentions_create_async_engine(path: Path) -> int | None:
    """The first line of ``path`` that uses ``create_async_engine`` in code.

    Only real references count (an import, a name, an attribute) -- a mention
    in a docstring is prose, not a call site.
    """
    tree = _module_tree(path)
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node.id == "create_async_engine":
            return node.lineno
        if isinstance(node, ast.Attribute) and node.attr == "create_async_engine":
            return node.lineno
        if isinstance(node, ast.ImportFrom) and any(
            alias.name == "create_async_engine" for alias in node.names
        ):
            return node.lineno
        if isinstance(node, ast.Import) and any(
            alias.name.endswith(".create_async_engine") or alias.name == "create_async_engine"
            for alias in node.names
        ):
            return node.lineno
    return None


def _imports_module(path: Path, target_prefix: str) -> bool:
    """True when ``path`` imports something under ``target_prefix``."""
    tree = _module_tree(path)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == target_prefix or alias.name.startswith(
                    target_prefix + "."
                ):
                    return True
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            if module == target_prefix or module.startswith(target_prefix + "."):
                return True
    return False


def _package_chain(path: Path) -> list[Path]:
    """The ``__init__.py`` files that run before ``path``, outermost last."""
    chain: list[Path] = []
    candidate_dir = REPO_ROOT.joinpath(*path.relative_to(REPO_ROOT).parts[:-1])
    while True:
        init = candidate_dir / "__init__.py"
        if init.is_file():
            chain.append(init)
        if candidate_dir == REPO_ROOT:
            break
        candidate_dir = candidate_dir.parent
    return chain


def _covered_by_init(path: Path) -> bool:
    """Does importing ``path`` install the patch?

    Every module under the ``pwnproxy`` package runs ``pwnproxy/__init__.py``
    when imported, and that is where the install lives. A module outside it
    (``apps/api/server.py``, the CLI modules) is covered when it imports
    ``pwnproxy`` itself or its package ``__init__`` chain does -- that import
    is what runs the install before the engine is created.
    """
    chain = _package_chain(path)
    if INSTALL_MODULE in chain:
        return True
    if _imports_module(path, "pwnproxy"):
        return True
    return any(_imports_module(init, "pwnproxy") for init in chain)


class TestEveryEngineCallSiteIsCovered:
    def test_every_create_async_engine_reference_is_covered(self):
        uncovered: list[str] = []
        for path in _iter_python_files():
            line = _mentions_create_async_engine(path)
            if line is None:
                continue
            if not _covered_by_init(path):
                uncovered.append(f"{path.relative_to(REPO_ROOT).as_posix()}:{line}")
        assert uncovered == [], (
            "create_async_engine used without importing pwnproxy (the aiosqlite "
            "stop() patch install point): " + ", ".join(uncovered)
        )


class TestTheInstallPoint:
    def test_pwnproxy_init_installs_the_patch(self):
        assert INSTALL_MODULE.is_file()
        source = INSTALL_MODULE.read_text(encoding="utf-8")
        assert "aiosqlite_stop" in source
        assert "install" in source

    def test_import_pwnproxy_marks_aiosqlite_stop(self):
        import aiosqlite

        import pwnproxy  # noqa: F401 - the install runs at import

        assert getattr(aiosqlite.Connection.stop, "__pwnproxy_stop_idempotent__", False)
