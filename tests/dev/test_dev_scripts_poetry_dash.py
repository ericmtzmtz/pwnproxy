"""Regression: the poetry-wrapped Python command must carry `--` right after `run`.

Why: Poetry 2.x parses options of its OWN out of `poetry run <cmd> ...` even when
they belong to the child command. With `poetry run python scripts/dev_reload.py
--health-url X ... -- pwnproxy start ...`, Poetry sees the later `--` separator,
treats `--health-url` as its own option and dies with
`The option "--health-url" does not exist` (reproduced with Poetry 2.4.1).
`poetry run -- python ...` stops Poetry's option parsing at `--`, so every flag
after it reaches the supervisor untouched. Real-user failure of dev.ps1 -Reload.
"""

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]


def _dev_ps1_python_command_block() -> str:
    text = (REPO_ROOT / "dev.ps1").read_text(encoding="utf-8")
    match = re.search(r"function Get-PythonCommand \{.*?\n\}", text, flags=re.DOTALL)
    assert match, "Get-PythonCommand no longer exists in dev.ps1"
    return match.group(0)


def test_dev_ps1_poetry_python_prefix_has_double_dash():
    block = _dev_ps1_python_command_block()
    assert 'Prefix = @("run", "--", "python")' in block, (
        "Get-PythonCommand must use Prefix = @('run', '--', 'python'): without the '--' "
        "Poetry swallows the supervisor's own options (--health-url & co.) and the "
        "backend never starts"
    )


def test_dev_sh_poetry_python_command_has_double_dash():
    text = (REPO_ROOT / "dev.sh").read_text(encoding="utf-8")
    assert "PYTHON_CMD=(poetry run -- python)" in text, (
        "dev.sh must invoke 'poetry run -- python': without the '--' Poetry swallows "
        "the supervisor's own options (--health-url & co.) and --reload breaks"
    )