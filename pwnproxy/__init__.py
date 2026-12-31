"""pwnproxy package.

Installing the aiosqlite ``stop()`` patch here (not in a service module) is
what covers every product process: the API server, the terminal CLI and the
spawned proxy and crawler worker processes all import ``pwnproxy`` before they
can call ``create_async_engine``. Keeping it out of ``pwnproxy/shared/db.py``
would leave the CLI processes, whose engines are created by other modules, on
the buggy path. ``tests/architecture/test_aiosqlite_stop_guard.py`` checks the
coverage.
"""

from __future__ import annotations

from pwnproxy.shared.aiosqlite_stop import install as _install_aiosqlite_stop

_install_aiosqlite_stop()
