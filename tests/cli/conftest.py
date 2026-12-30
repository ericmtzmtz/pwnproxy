"""Unfreeze the Rich console width that the CLI modules froze at import.

Every module in ``apps/terminal/cli/`` builds its console once, at import,
as a module-level singleton (``console = Console()``, plus ``err_console``
in ``oob``/``session``). Rich freezes the width in ``Console.__init__``
when ``COLUMNS`` happens to be present in the environment at that moment:
``self._width`` is set once and the ``size`` property never looks at the
environment again. When ``_width`` is still ``None`` the ``size`` property
does the opposite — it re-reads ``COLUMNS`` on every render, which is the
behaviour these tests rely on: several of them put ``COLUMNS=200``/``400``
around an invocation (via ``monkeypatch.setenv`` or
``CliRunner.invoke(env=...)``) precisely so long sentences and paths stay
on one line for exact-text assertions instead of being word-wrapped.

In a serial run the singletons are normally first built while ``COLUMNS``
is absent, so the dynamic behaviour survives and the tests pass. Under
``pytest-xdist`` a worker can build one while ``COLUMNS`` is already set
in that process, freezing a narrow width for the worker's whole life; the
per-test ``COLUMNS=200`` then has no effect and the exact-text assertions
fail on the inserted wrapping newlines (CI run 52640261323, the first
parallel ``Suite`` job: 5 red tests, all under ``tests/cli/``).

Resetting ``_width``/``_height`` to ``None`` before every test restores
Rich's documented dynamic behaviour — the console re-reads ``COLUMNS`` at
render time — without touching any test. Writing the private attributes
directly (instead of the public ``size`` setter, which demands a
``tuple[int, int]``) is what allows the ``None`` reset.
"""

from __future__ import annotations

import importlib

import pytest

#: Module-level Rich singletons of the CLI, as ``(module, attribute)`` pairs.
#: Keep in sync with ``grep '^(console|err_console) =' apps/terminal/cli/*.py``
#: (13 consoles in 11 modules). ``start`` is included for its module-level
#: ``console``; the two consoles built inline inside its functions construct
#: a fresh ``Console`` per call and read ``COLUMNS`` dynamically already.
_CLI_CONSOLE_SINGLETONS: tuple[tuple[str, str], ...] = (
    ("apps.terminal.cli.config", "console"),
    ("apps.terminal.cli.findings", "console"),
    ("apps.terminal.cli.history", "console"),
    ("apps.terminal.cli.import_cmd", "console"),
    ("apps.terminal.cli.oob", "console"),
    ("apps.terminal.cli.oob", "err_console"),
    ("apps.terminal.cli.plugin", "console"),
    ("apps.terminal.cli.scan", "console"),
    ("apps.terminal.cli.session", "console"),
    ("apps.terminal.cli.session", "err_console"),
    ("apps.terminal.cli.session_prompt", "console"),
    ("apps.terminal.cli.start", "console"),
    ("apps.terminal.cli.tokens", "console"),
)


@pytest.fixture(autouse=True)
def reset_cli_console_widths(monkeypatch: pytest.MonkeyPatch) -> None:
    """Return every CLI console singleton to Rich's dynamic-width state.

    Runs before each test under ``tests/cli/``: importing a module that is
    not loaded yet builds its singleton now (under whatever ``COLUMNS`` the
    worker inherited), and the reset right after clears the width Rich
    froze during that construction. ``monkeypatch`` restores the previous
    values at teardown, so the freeze another test might have relied on
    cannot leak — and the next test resets again regardless.
    """
    for module_name, attribute in _CLI_CONSOLE_SINGLETONS:
        module = importlib.import_module(module_name)
        console = getattr(module, attribute, None)
        if console is None:
            continue
        monkeypatch.setattr(console, "_width", None, raising=False)
        monkeypatch.setattr(console, "_height", None, raising=False)
