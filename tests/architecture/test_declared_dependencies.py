"""Guards that runtime-critical transitive deps stay declared in pyproject.

``sniffio`` is probed by httpcore on nearly every request; when it is not
installed httpcore pays a slower fallback path (and ``import sniffio``
fails outright). Declaring it explicitly keeps the fast path.
"""

from __future__ import annotations

import tomllib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_sniffio_is_declared_and_importable():
    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    dependencies = pyproject["tool"]["poetry"]["dependencies"]

    assert "sniffio" in dependencies

    import sniffio

    assert callable(sniffio.current_async_library)
