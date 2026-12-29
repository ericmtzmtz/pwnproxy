"""Isolate the MCP suite from the real ``~/.pwnproxy`` when run from ``apps/mcp``.

Run from the repository root, pytest loads the root ``conftest.py`` first, which
installs the home guard (``tests/home_guard.py``). Run from ``apps/mcp``
(``python -m pytest tests``), the root conftest lies outside pytest's rootdir and
is not loaded — this file runs the root conftest's bootstrap instead of copying
it. The guard is idempotent, so with both trees collected the run still installs
it exactly once (one temporary home, one audit hook).
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

_BOOTSTRAP_NAME = "_pwnproxy_root_bootstrap"
_ROOT_CONFTEST = Path(__file__).resolve().parents[3] / "conftest.py"


def _run_root_bootstrap() -> ModuleType:
    """Execute the root ``conftest.py`` as a private module (installs the guard)."""
    existing = sys.modules.get(_BOOTSTRAP_NAME)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(_BOOTSTRAP_NAME, _ROOT_CONFTEST)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load the root conftest from {_ROOT_CONFTEST}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[_BOOTSTRAP_NAME] = module
    spec.loader.exec_module(module)
    return module


_run_root_bootstrap()
