"""Guard: pytest collection must not depend on the process hash seed.

Bug this prevents: ``CANDIDATE_STATUSES`` is a ``frozenset``
(``pwnproxy/services/hunt/contracts.py``) and
``TestCandidateStatusTransitionMatrix`` in ``tests/hunt/test_contracts.py``
built its ``@pytest.mark.parametrize`` cases with ``itertools.product`` over
that frozenset without sorting. Frozenset iteration order depends on
``PYTHONHASHSEED``, so with ``pytest-xdist`` every worker collected the same
tests in a different order and xdist aborted with ``Different tests were
collected between gw0 and gw1``. The fix was ``sorted(CANDIDATE_STATUSES)``
at the parametrize site; this guard keeps the whole suite from reintroducing
the pattern anywhere else.

``PYTHONHASHSEED`` only takes effect when the interpreter starts, so the
collections run as real subprocesses (``sys.executable -m pytest``), one per
seed. The two runs go concurrently: one full collection takes ~40 s, and two
sequential ones would approach the per-test ``faulthandler_timeout`` of 120 s
configured in ``pyproject.toml``.
"""

from __future__ import annotations

import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]

#: Hash seeds compared. They must differ: equal seeds would make the guard
#: pass vacuously (same process layout, same order).
HASH_SEEDS = ("1", "2")

#: Same selection the CI ``suite`` job runs, so the guard covers exactly the
#: collection xdist workers must agree on.
MARKER_FILTER = "not live and not golden and not perf"

#: A single collection is far below this; the bound only exists so a hung
#: subprocess fails this test instead of burning the job timeout.
COLLECTION_TIMEOUT_SECONDS = 300


def _collect_once(hash_seed: str) -> subprocess.CompletedProcess[str]:
    """Run one ``--collect-only`` collection in a fresh interpreter.

    Args:
        hash_seed: Value for ``PYTHONHASHSEED`` in the child environment;
            fixed before the child interpreter starts, which is the only
            moment the variable has any effect.

    Returns:
        The completed subprocess, with stdout/stderr captured as text.
    """
    env = dict(os.environ)
    env["PYTHONHASHSEED"] = hash_seed
    # Hermetic: an ambient PYTEST_ADDOPTS would change what gets collected
    # independently of the seed, hiding or faking a difference.
    env.pop("PYTEST_ADDOPTS", None)
    return subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "--collect-only",
            "-q",
            # Without this, the warnings summary prints node ids a second
            # time after the listing; the parser below stops at the first
            # blank line either way, but a clean listing needs no caveat.
            "-p",
            "no:warnings",
            "-m",
            MARKER_FILTER,
        ],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=COLLECTION_TIMEOUT_SECONDS,
        check=False,
    )


def _test_ids(stdout: str) -> list[str]:
    """Extract the collected test ids from ``--collect-only -q`` output.

    With ``-q`` pytest prints one node id per line, then a blank line, then
    the ``N tests collected`` summary. Only the leading block is ids, so
    parsing stops at the first blank line; a line must also contain ``::``
    and carry no surrounding whitespace to count as an id.

    Args:
        stdout: Captured standard output of the collection subprocess.

    Returns:
        The test ids in collection order.
    """
    ids: list[str] = []
    for line in stdout.splitlines():
        if not line.strip():
            break
        if "::" in line and line == line.strip():
            ids.append(line)
    return ids


def _first_differences(seed1_ids: list[str], seed2_ids: list[str]) -> str:
    """Describe the first position where two id listings diverge.

    Args:
        seed1_ids: Ids collected with the first hash seed.
        seed2_ids: Ids collected with the second hash seed.

    Returns:
        Human-readable first differences for the assertion message, or an
        empty string when the listings are identical.
    """
    lines: list[str] = []
    for index, (seed1_id, seed2_id) in enumerate(zip(seed1_ids, seed2_ids, strict=False)):
        if seed1_id != seed2_id:
            lines.append(f"position {index}: seed1={seed1_id!r} seed2={seed2_id!r}")
            if len(lines) >= 20:
                break
    if len(seed1_ids) != len(seed2_ids):
        lines.append(f"counts differ: seed1={len(seed1_ids)} seed2={len(seed2_ids)}")
    return "\n".join(lines)


class TestPytestCollectionStability:
    """The collected test ids are identical under different hash seeds."""

    def test_collection_order_does_not_depend_on_hash_seed(self) -> None:
        """Fail if any parametrize iterates an unsorted set/frozenset.

        Such iteration makes collection order seed-dependent, which aborts
        ``pytest-xdist`` runs (``Different tests were collected between gw0
        and gw1``) even though every test passes in serial.
        """
        with ThreadPoolExecutor(max_workers=len(HASH_SEEDS)) as executor:
            futures = {seed: executor.submit(_collect_once, seed) for seed in HASH_SEEDS}
            completed = {seed: future.result() for seed, future in futures.items()}

        for seed, proc in completed.items():
            assert proc.returncode == 0, (
                f"collection with PYTHONHASHSEED={seed} failed (rc={proc.returncode})\n"
                f"stdout tail:\n{proc.stdout[-2000:]}\nstderr tail:\n{proc.stderr[-2000:]}"
            )

        ids_by_seed = {seed: _test_ids(proc.stdout) for seed, proc in completed.items()}
        for seed, ids in ids_by_seed.items():
            assert ids, f"collection with PYTHONHASHSEED={seed} produced no test ids"

        seed1_ids = ids_by_seed[HASH_SEEDS[0]]
        seed2_ids = ids_by_seed[HASH_SEEDS[1]]
        assert seed1_ids == seed2_ids, (
            "pytest collection order depends on PYTHONHASHSEED; some parametrize "
            "iterates a set/frozenset without sorting it (xdist aborts with "
            "'Different tests were collected between gw0 and gw1' on this). "
            f"First differences:\n{_first_differences(seed1_ids, seed2_ids)}"
        )
