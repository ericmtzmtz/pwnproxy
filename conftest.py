"""Root pytest configuration: isolate the suite from the real ``~/.pwnproxy``.

pytest loads this file before any other ``conftest.py`` and before collecting a
test module, whether the run covers ``tests/``, ``apps/mcp/tests/`` or both. The
isolation therefore happens here, at import time, before the first product module
is imported: ``HOME``, ``USERPROFILE`` and ``PWNPROXY_CONFIG_DIR`` point at a
throwaway folder, so constants computed at import time (``SESSIONS_ROOT`` and any
copy of it) and child processes stay inside it. A second barrier — an audit hook —
raises when something tries to modify the real ``~/.pwnproxy`` or
``~/.pwnproxy-pro``.

The logic lives in ``tests/home_guard.py`` so the tests can use it too.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import Any

_GUARD_MODULE = "_pwnproxy_home_guard"


def _load_home_guard() -> Any:
    """Load ``tests/home_guard.py`` under a fixed module name and return it.

    The fixed name matters: the tests (and the ``isolated_pwnproxy_config_dir``
    fixture) look the module up in ``sys.modules`` to read the installed state
    instead of loading a second copy whose state would be empty.
    """
    existing = sys.modules.get(_GUARD_MODULE)
    if existing is not None:
        return existing
    path = Path(__file__).resolve().parent / "tests" / "home_guard.py"
    spec = importlib.util.spec_from_file_location(_GUARD_MODULE, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load the home guard from {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[_GUARD_MODULE] = module
    spec.loader.exec_module(module)
    return module


_home_guard = _load_home_guard()
_home_guard.install()
