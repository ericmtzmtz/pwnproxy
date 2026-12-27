"""Shared fixtures for the raw-wire tests.

Fixtures live here (pytest injects them by name); test modules reach shared
*helpers* through relative imports of the plain modules next to them, never by
importing this conftest (architecture guard ``test_no_conftest_imports``).
"""

from __future__ import annotations

from pathlib import Path

import pytest

from ._wire_tls import make_self_signed_cert


@pytest.fixture(scope="session")
def wire_tls_cert(tmp_path_factory) -> tuple[Path, Path]:
    """One self-signed 127.0.0.1 cert pair for the whole session (RSA is slow).

    Tests build their own server ``SSLContext`` from these paths with
    ``build_server_tls_context`` so each server can pin its own ALPN offer.
    """
    directory = tmp_path_factory.mktemp("wire-tls")
    return make_self_signed_cert(directory)