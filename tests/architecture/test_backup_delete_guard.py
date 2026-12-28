"""One deletion path for sessions, guarded with an AST walk.

``shutil.rmtree`` on a session folder is only allowed inside
``_remove_session_folder`` — the ONE physical removal shared by every path:
the folder MOVES IN ONE STEP to a ``.deleting-*`` sibling (a refused move
deletes nothing) and the rmtree runs on the staged sibling, after
``removable_session_path`` — plus ``_cleanup_deleting_leftovers``, the
best-effort removal of staging folders left by a failed staged removal (the
next deletion cleans them up). The other allowed calls live inside the backup
folder: removing one stamped copy after the second path check, and removing
the temporary folder of a restore that failed. A new ``rmtree`` anywhere
else — in a CLI, an endpoint or a helper — fails this guard.
"""

from __future__ import annotations

import ast
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
PRODUCT_ROOTS = (REPO_ROOT / "pwnproxy", REPO_ROOT / "apps")

#: ``(relative file, enclosing function)`` allowed to call ``rmtree``.
ALLOWED: dict[tuple[str, str], str] = {
    (
        "pwnproxy/services/session/manager.py",
        "_remove_session_folder",
    ): "the single physical removal of a session: the folder moves to .deleting-* staging first (a refused move deletes nothing), the rmtree runs on the staged sibling after removable_session_path",
    (
        "pwnproxy/services/session/manager.py",
        "_cleanup_deleting_leftovers",
    ): "best-effort removal of .deleting-* staging left by a failed staged removal, after removable_session_path",
    (
        "pwnproxy/services/session/backup_fs.py",
        "remove_copy_tree",
    ): "removes one stamped backup copy after removable_copy_path",
    (
        "pwnproxy/services/session/backup.py",
        "restore_session",
    ): "removes the temporary folder of a restore that failed",
    (
        "pwnproxy/services/session/backup.py",
        "_cleanup_restore_leftovers",
    ): "removes a .restore-* folder left by a process that died, after removable_restore_temp",
}


def _enclosing_function(tree: ast.AST, lineno: int) -> str | None:
    """Name of the innermost function that contains *lineno*."""
    best: tuple[int, str] | None = None
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            start = node.lineno
            end = getattr(node, "end_lineno", None) or start
            if start <= lineno <= end and (best is None or start > best[0]):
                best = (start, node.name)
    return best[1] if best else None


def _rmtree_calls(path: Path) -> list[tuple[str | None, int]]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    calls: list[tuple[str | None, int]] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        name = None
        if isinstance(func, ast.Attribute) and func.attr == "rmtree" or isinstance(func, ast.Name) and func.id == "rmtree":
            name = "rmtree"
        if name is None:
            continue
        calls.append((_enclosing_function(tree, node.lineno), node.lineno))
    return calls


def test_rmtree_appears_only_in_the_allowed_session_and_backup_functions():
    found: list[tuple[str, str | None, int]] = []
    for root in PRODUCT_ROOTS:
        for path in sorted(root.rglob("*.py")):
            relative = path.relative_to(REPO_ROOT).as_posix()
            for function, lineno in _rmtree_calls(path):
                found.append((relative, function, lineno))
    unexpected = [
        entry
        for entry in found
        if (entry[0], entry[1] or "") not in ALLOWED
    ]
    seen_allowed = {(entry[0], entry[1] or "") for entry in found}
    missing = sorted(set(ALLOWED) - seen_allowed)
    assert (unexpected, missing) == ([], [])


def test_the_single_removal_is_the_one_that_moves_then_rmtree():
    found = _rmtree_calls(REPO_ROOT / "pwnproxy/services/session/manager.py")
    # Sorted: ``ast.walk`` is breadth-first, not source order — the point is
    # WHICH functions hold the rmtree, not where they sit in the file.
    assert sorted(function for function, _line in found) == [
        "_cleanup_deleting_leftovers",
        "_remove_session_folder",
    ]


def test_the_cli_has_no_rmtree_of_its_own():
    found: list[tuple[str, str | None]] = []
    for path in sorted((REPO_ROOT / "apps").rglob("*.py")):
        relative = path.relative_to(REPO_ROOT).as_posix()
        found.extend((relative, function) for function, _line in _rmtree_calls(path))
    assert found == []
