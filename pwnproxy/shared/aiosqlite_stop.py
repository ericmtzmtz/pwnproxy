"""Make ``aiosqlite.Connection.stop()`` idempotent -- the shutdown-hang fix.

Why this exists
---------------
SQLAlchemy's ``AsyncAdapt_terminate.terminate()`` (``sqlalchemy/connectors/
asyncio.py``) gracefully closes a connection under ``asyncio.shield()`` and, if
that shield is cancelled, falls back to ``_terminate_force_close()``, which is
``aiosqlite.Connection.stop()``. ``stop()`` puts a sentinel on the connection's
``_tx`` queue and returns a future that only the worker thread resolves; once
the thread has consumed that sentinel and exited, any later ``stop()`` returns
another future no thread will ever resolve.

That is exactly what a cancelled SQLAlchemy ``terminate()`` leaves behind:

1. A task is cancelled while inside a DB call. ``terminate()`` starts its
   shielded ``_terminate_graceful_close()`` -- a NEW task awaiting
   ``aiosqlite.Connection.close()``.
2. A second cancellation of the outer task aborts the shield and runs
   ``_terminate_force_close()`` -> ``Connection.stop()``: the worker thread
   consumes the sentinel and ends.
3. The orphaned ``_terminate_graceful_close()`` task is cancelled in turn (the
   event loop's ``_cancel_all_tasks`` gives it one cancel). Its
   ``Connection.close()`` runs its ``finally``, calls ``stop()`` AGAIN and
   awaits a future queued for a thread that has already terminated. It never
   resolves, so the task sits at ``cancelling() == 1`` for ever and the
   runner's ``gather`` / ``_cancel_all_tasks`` blocks for ever.

With ``stop()`` idempotent -- a second call marks the connection as stopped
already and returns ``None``, which ``Connection.close()`` already handles
(``if future: await future``) -- step 3 resolves immediately and nothing hangs.

Applies to
----------
aiosqlite 0.22.1 (the ``stop()`` / ``_tx`` sentinel design) with SQLAlchemy
2.1.10 (``AsyncAdapt_terminate`` shield + ``_terminate_force_close``). Re-check
after bumping either: the patch is a no-op when a future aiosqlite has no
``Connection.stop`` (a dialect may then not support ``terminate()`` at all).

Installed from ``pwnproxy/__init__.py``: that covers every product process --
the API server, the terminal CLI and the spawned proxy and crawler worker
processes -- before any ``create_async_engine`` call, and costs the aiosqlite
import (about 25 ms once asyncio, which every one of these processes loads
anyway, is imported). ``tests/architecture/test_aiosqlite_stop_guard.py`` fails
if a
product module ever calls ``create_async_engine`` without going through a
process where this is installed.
"""

from __future__ import annotations

import logging
from typing import Any

logger = logging.getLogger(__name__)

#: Marker attribute on the patched ``stop`` to keep ``install()`` idempotent
#: (it is called from ``pwnproxy/__init__.py`` and may be imported again).
_PATCH_MARKER = "__pwnproxy_stop_idempotent__"

#: Marker attribute on a connection whose worker thread was told to stop.
_STOP_REQUESTED = "__pwnproxy_stop_requested__"

_installed = False

#: The library's own ``Connection.stop``, kept so a test can put it back and
#: show the bug without the patch (see tests/pwnagent/test_aiosqlite_stop_hang.py).
_ORIGINAL_STOP: Any = None


def install() -> bool:
    """Patch ``aiosqlite.Connection.stop`` to be idempotent.

    Returns ``True`` when the patch is in place (newly applied or already
    applied), ``False`` when the installed aiosqlite has no ``Connection.stop``
    to patch -- in which case the bug cannot happen through this API and the
    caller carries on untouched. Safe to call any number of times.
    """
    global _installed
    if _installed:
        return True

    try:
        import aiosqlite
    except Exception:  # pragma: no cover - aiosqlite is a declared dependency
        logger.debug("aiosqlite not importable; skip the stop() patch")
        return False

    connection_cls = getattr(aiosqlite, "Connection", None)
    original_stop = getattr(connection_cls, "stop", None)
    if connection_cls is None or original_stop is None:
        # A future aiosqlite without this method has no stop()-future hang to
        # fix; leave it alone rather than guessing at its API.
        logger.debug("aiosqlite.Connection.stop absent; skip the stop() patch")
        return False

    if getattr(original_stop, _PATCH_MARKER, False):
        _installed = True
        return True

    def stop(self: Any) -> Any:
        """``stop()`` that only asks the worker thread to end once.

        The first call queues the sentinel and returns the future that
        resolves when the thread has ended. A later call (``close()``'s
        ``finally``, after a forced close already stopped the thread) returns
        ``None``: the thread is gone, so there is nothing to wait for and a
        new future would never resolve.
        """
        if getattr(self, _STOP_REQUESTED, False):
            return None
        setattr(self, _STOP_REQUESTED, True)
        return original_stop(self)

    global _ORIGINAL_STOP
    _ORIGINAL_STOP = original_stop
    setattr(stop, _PATCH_MARKER, True)
    connection_cls.stop = stop
    _installed = True
    return True
