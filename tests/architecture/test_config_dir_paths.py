"""Every data path comes from ``config_dir()`` — no hand-built home folders.

``PWNPROXY_CONFIG_DIR`` moves the whole data folder (sessions, databases,
tokens, logs). A ``Path.home() / ".pwnproxy"`` or ``expanduser`` left behind
in one module splits the data in two: config in the override, sessions and
traffic in the home. This guard scans the product code (``pwnproxy/``,
``apps/terminal/``, ``apps/api/``) for those two calls. ``apps/mcp`` is a
separate package that resolves the directory on its own — not scanned.
"""

import ast
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]

#: Roots scanned for hand-built data directories.
SCANNED_ROOTS = ("pwnproxy", "apps/terminal", "apps/api")

#: The modules allowed to build the data folder by hand: they ARE the rule.
#: ``config_dir.py`` resolves it; ``legacy_notice.py`` names the OLD default
#: folder to compare against the override (read-only, never writes there).
ALLOWED_FILES = {
    "pwnproxy/shared/config_dir.py",
    "pwnproxy/services/session/legacy_notice.py",
}

#: Justified exceptions, ``path:line`` relative to the repo root. Each entry
#: must still be a real violation (a stale entry would hide a regression),
#: which the last test checks.
WHITELIST = {
    # mitmproxy's own certificate folder (~/.mitmproxy), not pwnproxy data.
    "pwnproxy/services/proxy/engine.py:68",
    # Expanding a --confdir path the USER passed on the command line.
    "pwnproxy/services/proxy/proxy_worker.py:443",
}


def _is_home_or_expanduser_call(node: ast.Call) -> bool:
    """True for ``Path.home()`` and any ``expanduser(...)`` call."""
    func = node.func
    if isinstance(func, ast.Attribute) and func.attr == "home":
        value = func.value
        return isinstance(value, ast.Name) and value.id == "Path"
    if isinstance(func, ast.Attribute):
        return func.attr == "expanduser"
    return isinstance(func, ast.Name) and func.id == "expanduser"


def find_data_dir_builds(root: Path, base: Path | None = None) -> list[tuple[str, int, str]]:
    """Return every ``Path.home()`` / ``expanduser`` call under *root*.

    Args:
        root: Directory to walk (``.py`` files only, ``__pycache__`` skipped).
        base: Root the reported paths are relative to (defaults to the repo
            root, so whitelist entries match ``path:line``).

    Returns:
        ``(path relative to *base*, line number, stripped source line)`` for
        each offending call, sorted.
    """
    base = base if base is not None else REPO_ROOT
    violations: list[tuple[str, int, str]] = []
    for path in sorted(root.rglob("*.py")):
        if "__pycache__" in path.parts:
            continue
        rel = path.relative_to(base).as_posix()
        if rel in ALLOWED_FILES:
            continue
        try:
            source = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        try:
            tree = ast.parse(source)
        except SyntaxError:
            continue
        lines = source.splitlines()
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and _is_home_or_expanduser_call(node):
                violations.append((rel, node.lineno, lines[node.lineno - 1].strip()))
    violations.sort(key=lambda item: (item[0], item[1]))
    return violations


def _scan_product() -> list[tuple[str, int, str]]:
    violations: list[tuple[str, int, str]] = []
    for root in SCANNED_ROOTS:
        violations.extend(find_data_dir_builds(REPO_ROOT / root))
    return violations


def test_seeded_case_is_caught(tmp_path: Path) -> None:
    """The scanner fails a file that builds the data folder by hand."""
    (tmp_path / "bad.py").write_text(
        "from pathlib import Path\n"
        "import os\n"
        "a = Path.home() / '.pwnproxy' / 'sessions'\n"
        "b = os.path.expanduser('~/.pwnproxy')\n"
        "c = Path('~').expanduser()\n",
        encoding="utf-8",
    )
    (tmp_path / "good.py").write_text(
        "from pathlib import Path\n"
        "from pwnproxy.shared.config_dir import config_dir\n"
        "a = config_dir() / 'sessions'\n",
        encoding="utf-8",
    )
    found = find_data_dir_builds(tmp_path, base=tmp_path)
    assert [(rel, line) for rel, line, _ in found] == [
        ("bad.py", 3),
        ("bad.py", 4),
        ("bad.py", 5),
    ]


def test_no_hand_built_data_dirs_in_product() -> None:
    """The product only builds the data folder inside ``config_dir.py``."""
    unwhitelisted = [
        f"{rel}:{line}: {text}"
        for rel, line, text in _scan_product()
        if f"{rel}:{line}" not in WHITELIST
    ]
    assert unwhitelisted == []


def test_whitelist_entries_are_still_real_violations() -> None:
    """A stale whitelist entry would hide a regression: none may exist."""
    found = {f"{rel}:{line}" for rel, line, _ in _scan_product()}
    assert found.issuperset(WHITELIST), f"stale whitelist entries: {sorted(WHITELIST - found)}"
