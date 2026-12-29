"""Fixtures of the authorization-matrix suite: an isolated config dir and a lab.

``isolated_home`` points the global pwnproxy configuration directory (where the
identity store lives: ``config_dir()/identities.db``) at a temporary folder for one
test, so no test reads or writes the developer's ``~/.pwnproxy``.

``lab`` starts the fake target of :mod:`tests.scanners.authorization_matrix._matrix_lab`
on an ephemeral loopback port and closes it afterwards.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

from ._matrix_lab import Lab


@pytest.fixture
def isolated_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Point the configuration directory (identity store included) at ``tmp_path``."""
    home = tmp_path / "pwnproxy-config"
    home.mkdir()
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(home))
    return home


@pytest.fixture
def lab() -> Iterator[Lab]:
    """A fake target on an ephemeral loopback port (no real network, no fixed port)."""
    server = Lab()
    try:
        yield server
    finally:
        server.close()
