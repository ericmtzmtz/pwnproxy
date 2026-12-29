"""Guard: a built-in plugin never reimplements a shared scan helper (design D20).

Three helpers already live in ``pwnproxy/shared/scan/`` and every scanner must use them
instead of carrying its own copy (the private repo had one copy per plugin):

* depth: ``shared/scan/run_depth.py`` (``runs_as``/``validate_depth``);
* probe memory: ``shared/scan/probe_memory.py`` (``ProbeKey``/``ProbeMemory``);
* WAF block-page detection: ``shared/scan/waf.py:looks_like_block_page``.

The guard is a file-name scan over ``pwnproxy/plugins/`` so it stays valid for every
plugin added later: a ``depth.py``, ``probe_memory.py`` or ``wafpages.py`` anywhere under
the factory plugin tree is the shape of a duplicate. The whitelist is empty on purpose.
"""

from __future__ import annotations

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]

#: Whatever lives under ``pwnproxy/plugins/``; the factory scanners are its main part.
PLUGINS_ROOT = REPO_ROOT / "pwnproxy" / "plugins"

#: Duplicated helper file names banned under the plugin tree, as they were in Pro.
BANNED_FILE_NAMES = frozenset({"depth.py", "probe_memory.py", "wafpages.py"})

#: Deliberate exceptions, ``"relative/path.py" -> reason``. Empty by design.
WHITELIST: dict[str, str] = {}


def _duplicates(root: Path) -> list[str]:
    """Return ``pwnproxy/plugins/...`` for every banned helper file under ``root``."""
    hits: list[str] = []
    for path in sorted(root.rglob("*.py")):
        if path.name not in BANNED_FILE_NAMES:
            continue
        relative = path.relative_to(REPO_ROOT).as_posix() if root == PLUGINS_ROOT else str(path)
        if relative in WHITELIST:
            continue
        hits.append(relative)
    return hits


class TestNoDuplicatedSharedScanHelpers:
    def test_no_plugin_reimplements_depth_probe_memory_or_waf_pages(self):
        violations = _duplicates(PLUGINS_ROOT)
        assert violations == [], (
            "usa shared/scan/run_depth.runs_as, shared/scan/probe_memory y "
            "shared/scan/waf.looks_like_block_page en vez de copiarlos al plugin:\n"
            + "\n".join(violations)
        )

    def test_the_guard_catches_a_planted_duplicate(self, tmp_path):
        for name in ("depth.py", "probe_memory.py", "wafpages.py"):
            (tmp_path / "scanners" / "some_plugin").mkdir(parents=True, exist_ok=True)
            (tmp_path / "scanners" / "some_plugin" / name).write_text("", encoding="utf-8")
        (tmp_path / "scanners" / "some_plugin" / "run_depth.py").write_text("", encoding="utf-8")

        assert sorted(Path(hit).name for hit in _duplicates(tmp_path)) == [
            "depth.py",
            "probe_memory.py",
            "wafpages.py",
        ]
