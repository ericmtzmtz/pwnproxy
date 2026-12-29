"""``comparable_path``: the Windows extended-length prefix never decides a comparison.

`Path.resolve()` on Windows may return the extended-length form
(`\\\\?\\C:\\...` or `\\\\?\\UNC\\server\\share\\...`) for one of two paths that
name the same folder; comparing the two spellings as strings says they differ.
Every session path guard compares through :func:`comparable_path`, and this
file pins the prefix handling itself (drive and UNC), plus that a path without
the prefix comes back untouched.
"""

from __future__ import annotations

from pathlib import Path, PurePosixPath

import pytest

from pwnproxy.services.session.paths import comparable_path


class TestComparablePath:
    """Expected-value literals use ``/`` on purpose, not ``\\``: pathlib treats
    ``/`` as a valid separator on Windows too (these tests still pass there
    unchanged), but ``PosixPath`` -- the flavour the Linux CI runner
    constructs -- never treats ``\\`` as a separator, so a ``/`` literal is
    the only spelling that keeps the same split-into-components meaning on
    every host OS that runs this suite.
    """

    def test_a_drive_path_loses_the_extended_prefix_and_keeps_its_meaning(self):
        assert comparable_path(
            Path("\\\\?\\C:\\data\\.pwnproxy-backup\\sessions\\s1")
        ) == Path("C:/data/.pwnproxy-backup/sessions/s1")

    def test_a_unc_path_becomes_a_plain_unc_path(self):
        assert comparable_path(
            Path("\\\\?\\UNC\\server\\share\\.pwnproxy-backup\\sessions\\s1")
        ) == Path("//server/share/.pwnproxy-backup/sessions/s1")

    def test_a_path_without_the_prefix_is_returned_unchanged(self):
        plain = Path("C:\\data\\.pwnproxy-backup\\sessions\\s1")
        assert comparable_path(plain) is plain

    def test_the_result_is_normalized(self):
        assert comparable_path(Path("\\\\?\\C:\\data\\sessions\\s1\\..\\s1\\.\\x")) == Path(
            "C:/data/sessions/s1/x"
        )

    @pytest.mark.parametrize("text", ["\\\\?\\", "\\\\?\\UNC\\"])
    def test_a_bare_prefix_is_left_alone(self, text):
        path = Path(text)
        assert comparable_path(path) is path

    def test_a_prefixed_path_compares_equal_to_its_plain_form(self):
        prefixed = Path("\\\\?\\C:\\data\\.pwnproxy-backup\\sessions\\s1")
        plain = Path("C:/data/.pwnproxy-backup/sessions/s1")
        assert (prefixed == plain, comparable_path(prefixed) == comparable_path(plain)) == (
            False,
            True,
        )


class TestComparablePathAcrossHostPathFlavors:
    """``comparable_path`` rebuilds its result with the module's own ``Path``
    name, which is ``WindowsPath`` when this suite runs here but ``PosixPath``
    on the Linux CI runner. ``PosixPath`` does not treat ``\\`` as a
    separator, so a result that still had backslashes in it collapses into a
    single odd path component there instead of splitting into real
    parent/child components -- every "is this a direct child of that
    folder?" guard built on :func:`comparable_path` then silently refuses
    paths it should accept. That is exactly how this regression broke 13
    tests on the Linux CI run of PR #100 while every test in
    :class:`TestComparablePath` above kept passing on Windows: those tests
    compare two ``Path(...)`` values built the same naive way, so on Linux
    both sides of the ``==`` are "wrong" in the identical way and the
    comparison survives by coincidence -- only inspecting ``.parts`` (actual
    component splitting) exposes the bug.

    ``PosixPath`` itself refuses to instantiate on a Windows host
    (``NotImplementedError: cannot instantiate 'PosixPath' on your
    system``), so these tests monkeypatch the module's ``Path`` name to
    :class:`~pathlib.PurePosixPath`, its pure (filesystem-free) sibling that
    parses paths the same way ``PosixPath`` does, to reproduce that flavor
    right here on Windows -- so this file catches the regression locally
    instead of needing the Linux CI run to find it again.
    """

    @pytest.mark.parametrize(
        ("raw", "expected_parts"),
        [
            pytest.param(
                "\\\\?\\C:\\data\\sessions\\s1\\..\\s1\\.\\x",
                ("C:", "data", "sessions", "s1", "x"),
                id="drive",
            ),
            pytest.param(
                "\\\\?\\UNC\\server\\share\\.pwnproxy-backup\\sessions\\s1",
                ("//", "server", "share", ".pwnproxy-backup", "sessions", "s1"),
                id="unc",
            ),
        ],
    )
    def test_the_result_splits_into_real_components_under_the_posix_path_flavor(
        self, monkeypatch, raw, expected_parts
    ):
        monkeypatch.setattr("pwnproxy.services.session.paths.Path", PurePosixPath)
        result = comparable_path(Path(raw))
        assert result.parts == expected_parts
