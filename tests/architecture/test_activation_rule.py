"""Guard: the activation rule is written once, in the plugin catalog.

Whether a plugin runs when ``[plugin.activation]`` says nothing about it is
decided by ``pwnproxy.plugins.core.catalog.record_enabled``: a built-in runs
unless its own metadata declares ``enabled_by_default=False``; an installed
package never runs unasked. The loader, the one-shot scan path and the CLI all
call that function; any other ``activation.get(`` is a second copy of the rule
that drifts from the first.
"""

from __future__ import annotations

import ast
from collections.abc import Iterable
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SCANNED_ROOTS = (REPO_ROOT / "pwnproxy", REPO_ROOT / "apps")

#: The one module allowed to read the activation table (inside ``record_enabled``).
CATALOG = "pwnproxy/plugins/core/catalog.py"


def _owner_name(node: ast.AST) -> str:
    """The identifier a ``.get(...)`` is called on (``activation`` / ``_activation``)."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""


def _activation_reads(path: Path) -> list[int]:
    """Line numbers of every ``<something>activation.get(...)`` call in ``path``."""
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    lines: list[int] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if not (isinstance(func, ast.Attribute) and func.attr == "get"):
            continue
        if "activation" in _owner_name(func.value):
            lines.append(node.lineno)
    return lines


def _scan(roots: Iterable[Path] = SCANNED_ROOTS) -> list[str]:
    """Collect ``archivo:línea`` for every activation-table read under ``roots``."""
    hits: list[str] = []
    for root in roots:
        for path in sorted(root.rglob("*.py")):
            relative = path.relative_to(REPO_ROOT).as_posix()
            hits.extend(f"{relative}:{lineno}" for lineno in _activation_reads(path))
    return hits


class TestActivationIsReadOnce:
    def test_the_activation_table_is_consulted_only_in_the_catalog(self):
        hits = _scan()
        assert len(hits) == 1 and hits[0].startswith(f"{CATALOG}:"), (
            "the [plugin.activation] default rule lives in catalog.record_enabled; "
            "call it instead of reading the table again:\n" + "\n".join(hits)
        )

    def test_the_guard_catches_a_second_reader(self, tmp_path):
        path = tmp_path / "copy.py"
        path.write_text(
            "def enabled(self, name):\n"
            "    return self._activation.get(name, True)\n"
            "def again(activation, name):\n"
            "    return activation.get(name, False)\n",
            encoding="utf-8",
        )

        assert _activation_reads(path) == [2, 4]

    def test_a_plain_dict_lookup_is_not_the_activation_table(self, tmp_path):
        path = tmp_path / "other.py"
        path.write_text("def f(d):\n    return d.get('x')\n", encoding="utf-8")

        assert _activation_reads(path) == []
