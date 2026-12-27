"""Architecture guards for the cartographer classification vocabulary.

Two rules, both enforced with an AST walk (imports nested in functions,
``if TYPE_CHECKING:`` blocks or ``try/except`` are caught too):

1. Only modules under ``pwnproxy/services/cartographer/`` may import
   ``pwnproxy.services.cartographer.classification`` (``classification.py`` is
   the single server-side rule; REST, CLI, MCP and plugins consume its output,
   never the rule).
2. The vocabulary (categories, host sources, interest words, static
   extensions, rules version, slice/asset caps) is imported ONLY from
   ``pwnproxy.services.cartographer.schemas`` — never re-imported from
   ``classification`` or any other cartographer module.
"""

from __future__ import annotations

import ast
from collections.abc import Iterable
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
CARTOGRAPHER_DIR = REPO_ROOT / "pwnproxy" / "services" / "cartographer"
CLASSIFICATION_MODULE = "pwnproxy.services.cartographer.classification"
CARTOGRAPHER_PACKAGE = "pwnproxy.services.cartographer"
SCHEMAS_MODULE = "pwnproxy.services.cartographer.schemas"

#: Python source trees of the product (``apps/web`` is not Python).
SOURCE_ROOTS: tuple[Path, ...] = (
    REPO_ROOT / "pwnproxy",
    REPO_ROOT / "apps" / "api",
    REPO_ROOT / "apps" / "mcp",
    REPO_ROOT / "apps" / "terminal",
)

#: Vocabulary that every consumer must read from ``schemas``.
VOCABULARY_NAMES = frozenset(
    {
        "EndpointCategory",
        "HIDDEN_CATEGORIES",
        "VISIBLE_CATEGORIES",
        "HostSource",
        "HOST_SOURCE_PRECEDENCE",
        "INTEREST_WORDS",
        "STATIC_EXTENSIONS",
        "NON_RPC_SUFFIXES",
        "CART_RULES_VERSION",
        "MAX_ENTRIES_PER_SLICE",
        "MAX_SLICES_PER_ASSET",
    }
)

_SKIP_PARTS = frozenset({"__pycache__", "tests", ".pytest_cache"})


def _module_name(path: Path, repo_root: Path) -> str:
    relative = path.relative_to(repo_root).with_suffix("")
    parts = list(relative.parts)
    if parts and parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts)


def _resolve_relative(path: Path, level: int, module: str | None, repo_root: Path) -> str:
    package = _module_name(path, repo_root).split(".")
    if path.name != "__init__.py":
        package = package[:-1]
    base = package[: len(package) - (level - 1)] if level > 1 else package
    return ".".join([*base, module] if module else base)


def _imported_modules(path: Path, repo_root: Path) -> list[tuple[int, str]]:
    """Return ``(lineno, module)`` for every imported module in ``path``."""
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    hits: list[tuple[int, str]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                hits.append((node.lineno, alias.name))
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            if node.level:
                module = _resolve_relative(path, node.level, node.module, repo_root)
            hits.append((node.lineno, module))
            if module == CARTOGRAPHER_PACKAGE:
                for alias in node.names:
                    hits.append((node.lineno, f"{module}.{alias.name}"))
    return hits


def _is_classification_module(module: str) -> bool:
    return module == CLASSIFICATION_MODULE or module.startswith(CLASSIFICATION_MODULE + ".")


def _classification_imports(path: Path, repo_root: Path = REPO_ROOT) -> list[tuple[int, str]]:
    return [
        (lineno, module)
        for lineno, module in _imported_modules(path, repo_root)
        if _is_classification_module(module)
    ]


def _iter_sources(roots: Iterable[Path]) -> Iterable[Path]:
    for root in roots:
        if not root.exists():
            continue
        for path in sorted(root.rglob("*.py")):
            if _SKIP_PARTS.intersection(path.parts):
                continue
            yield path


def _display_path(path: Path, base: Path) -> str:
    try:
        return path.relative_to(REPO_ROOT).as_posix()
    except ValueError:
        return path.relative_to(base).as_posix()


def _scan_classification_outside_cartographer(
    roots: Iterable[Path] = SOURCE_ROOTS,
    cartographer_dir: Path = CARTOGRAPHER_DIR,
    repo_root: Path = REPO_ROOT,
) -> list[tuple[str, int, str]]:
    resolved_cartographer = cartographer_dir.resolve()
    violations: list[tuple[str, int, str]] = []
    for path in _iter_sources(roots):
        if resolved_cartographer in path.resolve().parents:
            continue
        for lineno, module in _classification_imports(path, repo_root):
            violations.append((_display_path(path, repo_root), lineno, module))
    return violations


def _vocabulary_imports(path: Path, repo_root: Path = REPO_ROOT) -> list[tuple[int, str, list[str]]]:
    """Return imports of vocabulary names NOT coming from ``schemas``."""
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    hits: list[tuple[int, str, list[str]]] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.ImportFrom):
            continue
        module = node.module or ""
        if node.level:
            module = _resolve_relative(path, node.level, node.module, repo_root)
        imported = sorted({alias.name for alias in node.names} & VOCABULARY_NAMES)
        if imported and module != SCHEMAS_MODULE:
            hits.append((node.lineno, module, imported))
    return hits


def _scan_vocabulary_imports(
    roots: Iterable[Path] = SOURCE_ROOTS,
    repo_root: Path = REPO_ROOT,
) -> list[tuple[str, int, str, list[str]]]:
    violations: list[tuple[str, int, str, list[str]]] = []
    for path in _iter_sources(roots):
        for lineno, module, names in _vocabulary_imports(path, repo_root):
            violations.append((_display_path(path, repo_root), lineno, module, names))
    return violations


class TestClassificationImportGuard:
    def test_only_cartographer_internal_modules_import_classification(self):
        violations = _scan_classification_outside_cartographer()
        assert violations == [], (
            "pwnproxy/services/cartographer/classification.py may only be "
            "imported from inside pwnproxy/services/cartographer/:\n"
            + "\n".join(f"{path}:{line} imports {module}" for path, line, module in violations)
        )

    def test_guard_detects_synthetic_classification_import(self, tmp_path):
        consumer = tmp_path / "pwnproxy" / "transport" / "rest" / "cartographer.py"
        consumer.parent.mkdir(parents=True)
        consumer.write_text(
            "from pwnproxy.services.cartographer.classification import classify_endpoint\n"
            "from pwnproxy.services.cartographer import classification\n"
            "def handler():\n"
            "    import pwnproxy.services.cartographer.classification as cls\n"
            "    return cls.classify_endpoint\n",
            encoding="utf-8",
        )
        internal = tmp_path / "pwnproxy" / "services" / "cartographer" / "service.py"
        internal.parent.mkdir(parents=True)
        internal.write_text(
            "from pwnproxy.services.cartographer.classification import classify_endpoint\n",
            encoding="utf-8",
        )
        violations = _scan_classification_outside_cartographer(
            roots=(tmp_path,),
            cartographer_dir=tmp_path / "pwnproxy" / "services" / "cartographer",
            repo_root=tmp_path,
        )
        assert violations == [
            ("pwnproxy/transport/rest/cartographer.py", 1, CLASSIFICATION_MODULE),
            ("pwnproxy/transport/rest/cartographer.py", 2, CLASSIFICATION_MODULE),
            ("pwnproxy/transport/rest/cartographer.py", 4, CLASSIFICATION_MODULE),
        ]


class TestVocabularyImportGuard:
    def test_vocabulary_is_only_imported_from_schemas(self):
        violations = _scan_vocabulary_imports()
        assert violations == [], (
            "cartographer vocabulary must be imported from "
            f"{SCHEMAS_MODULE} only:\n"
            + "\n".join(
                f"{path}:{line} imports {names} from {module}"
                for path, line, module, names in violations
            )
        )

    def test_guard_detects_vocabulary_imported_from_classification(self, tmp_path):
        sample = tmp_path / "pwnproxy" / "transport" / "rest" / "map.py"
        sample.parent.mkdir(parents=True)
        sample.write_text(
            "from pwnproxy.services.cartographer.schemas import EndpointCategory\n"
            "from pwnproxy.services.cartographer.classification import HIDDEN_CATEGORIES\n",
            encoding="utf-8",
        )
        violations = _scan_vocabulary_imports(roots=(tmp_path,), repo_root=tmp_path)
        assert violations == [
            (
                "pwnproxy/transport/rest/map.py",
                2,
                CLASSIFICATION_MODULE,
                ["HIDDEN_CATEGORIES"],
            )
        ]
