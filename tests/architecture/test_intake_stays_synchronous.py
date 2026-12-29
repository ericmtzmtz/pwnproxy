"""The intake's check-and-mark must never span a suspension point.

``FlowIntake.plan`` decides whether a URL is already tested by reading and writing
``_tested`` with no lock (see the comment above the dedup rule in
``runner_intake.py``): the sequence is atomic only because the whole method is
synchronous, so no other flow can run between the read and the write. That is a real
invariant, not a style note — making ``plan`` async, or dropping an ``await`` into it,
would let two flows of the same URL both be planned. This guard keeps the invariant
testable instead of trusting the comment.
"""

from __future__ import annotations

import ast
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]

INTAKE_PATH = (
    REPO_ROOT
    / "pwnproxy"
    / "plugins"
    / "scanners"
    / "authorization_matrix"
    / "runner_intake.py"
)


def test_the_intake_plan_does_not_suspend_between_reading_and_marking_the_url():
    tree = ast.parse(INTAKE_PATH.read_text(encoding="utf-8"))
    plans = [
        node
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == "plan"
    ]

    # One ``plan``, a plain ``def``, and not a single ``await`` inside it.
    assert [
        (
            type(node).__name__,
            [type(inner).__name__ for inner in ast.walk(node) if isinstance(inner, ast.Await)],
        )
        for node in plans
    ] == [("FunctionDef", [])]
