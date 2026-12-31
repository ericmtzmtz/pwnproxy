"""Regression for the shutdown hang caused by a second ``aiosqlite.stop()``.

``PwnAgentWorker``'s notification loop used to leave a cancelled delivery round
in a state that hung the event loop's ``_cancel_all_tasks``. The real cause is
in the libraries, and is deterministic:

* a task is cancelled inside a SQLAlchemy aiosqlite call -> ``terminate()``
  shields ``_terminate_graceful_close()``;
* a second cancellation runs ``_terminate_force_close()`` -> ``Connection.stop()``
  ends the worker thread;
* the now-orphaned ``_terminate_graceful_close()`` task is cancelled, runs
  ``Connection.close()``'s ``finally``, calls ``stop()`` AGAIN and awaits a
  future queued for a dead thread. It never resolves; the task sits at
  ``cancelling() == 1`` and whatever gathers it blocks for ever.

``pwnproxy.shared.aiosqlite_stop`` makes ``stop()`` idempotent (the second call
returns ``None``, which ``Connection.close()`` already handles). This module
runs the exact scenario in a child process -- a hang there is an assertion
failure here, not a stalled test run -- and uses the REAL installation from
``pwnproxy/__init__.py``.

Red without the patch: ``aiosqlite.Connection.stop`` patched out => the child
exits ``HANG`` (it cannot hang pytest itself, it has a 5 s bound).
"""

from __future__ import annotations

import os
import subprocess
import sys
import textwrap
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]

#: Bound for the child process: the scenario finishes in well under a second
#: when nothing hangs; the hang would otherwise block for ever.
CHILD_TIMEOUT_S = 20


def _child_script(*, uninstall: bool) -> str:
    """The scenario as a standalone script, run with ``-c`` in a fresh process."""
    return textwrap.dedent(
        f"""
        import asyncio, os, sqlite3, sys, tempfile, threading
        sys.path.insert(0, {str(REPO_ROOT)!r})
        import pwnproxy  # noqa: F401 - installs the aiosqlite stop() patch
        if {uninstall!r}:
            # Prove the test exercises the product patch: put the library's
            # own stop() back, as it was without the fix.
            import aiosqlite
            from pwnproxy.shared import aiosqlite_stop as mod

            aiosqlite.Connection.stop = mod._ORIGINAL_STOP  # noqa: SLF001
        from sqlalchemy import text
        from sqlalchemy.ext.asyncio import create_async_engine

        def out(s):
            print(s, flush=True)
            os._exit(0)

        w = threading.Timer(5, lambda: out("HANG"))
        w.daemon = True
        w.start()
        path = os.path.join(tempfile.mkdtemp(prefix="stop3-"), "x.db")
        holder = sqlite3.connect(path, isolation_level=None, check_same_thread=False)
        holder.execute("create table t(a)")

        async def write(engine):
            async with engine.begin() as c:
                await c.execute(text("insert into t values (1)"))

        async def main():
            engine = create_async_engine("sqlite+aiosqlite:///" + path)
            holder.execute("begin immediate")
            t = asyncio.create_task(write(engine))
            await asyncio.sleep(0.4)
            for _ in range(3):
                t.cancel()
                await asyncio.sleep(0)
            threading.Timer(0.5, lambda: holder.execute("rollback")).start()

        asyncio.run(main())
        out("OK")
        """
    )


def _run_child(script: str) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT)
    return subprocess.run(
        [sys.executable, "-c", script],
        capture_output=True,
        text=True,
        timeout=CHILD_TIMEOUT_S,
        env=env,
    )


class TestSecondStopDoesNotHang:
    def test_the_double_cancel_scenario_finishes_bounded(self):
        """The product patch makes the orphan's second ``stop()`` harmless.

        Exact scenario of the bug (``probe_stop3.py``): a SQLAlchemy write
        blocked on a SQLite lock, cancelled three times on the same tick.
        """
        started = time.monotonic()
        proc = _run_child(_child_script(uninstall=False))
        elapsed = time.monotonic() - started
        assert proc.returncode == 0, proc.stderr[-2000:]
        assert proc.stdout.strip().splitlines()[-1] == "OK"
        assert elapsed < CHILD_TIMEOUT_S

    def test_the_scenario_hangs_without_the_patch(self):
        """Negative: without the product patch the same child reports HANG."""
        proc = _run_child(_child_script(uninstall=True))
        assert proc.stdout.strip().splitlines()[-1] == "HANG"


class TestNormalCloseStillWorks:
    def test_close_ends_the_thread_and_the_file_can_be_removed(self):
        """The idempotent ``stop()`` must not break a normal close."""
        script = textwrap.dedent(
            f"""
            import asyncio, os, sys, tempfile
            sys.path.insert(0, {str(REPO_ROOT)!r})
            import pwnproxy  # noqa: F401 - installs the patch
            import aiosqlite

            async def main():
                path = os.path.join(tempfile.mkdtemp(prefix="stop3-close-"), "x.db")
                async with aiosqlite.connect(path) as conn:
                    await conn.execute("create table t(a)")
                    await conn.execute("insert into t values (1)")
                    await conn.commit()
                # the worker thread ended and the connection is closed
                assert conn._connection is None
                # aiosqlite resolves the stop future from the worker thread
                # before that thread finishes unwinding; give it a bounded
                # join instead of checking is_alive() the instant we resume.
                conn._thread.join(timeout=2)
                assert not conn._thread.is_alive()
                os.remove(path)
                print("OK", flush=True)

            asyncio.run(main())
            """
        )
        proc = _run_child(script)
        assert proc.returncode == 0, proc.stderr[-2000:]
        assert proc.stdout.strip().splitlines()[-1] == "OK"
