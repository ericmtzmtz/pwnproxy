"""``comparable_path``: the Windows extended-length prefix never decides a comparison.

`Path.resolve()` on Windows may return the extended-length form
(`\\\\?\\C:\\...` or `\\\\?\\UNC\\server\\share\\...`) for one of two paths that
name the same folder; comparing the two spellings as strings says they differ.
Every session path guard compares through :func:`comparable_path`, and this
file pins the prefix handling itself (drive and UNC), plus that a path without
the prefix comes back untouched.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from pwnproxy.services.session.paths import comparable_path


class TestComparablePath:
    def test_a_drive_path_loses_the_extended_prefix_and_keeps_its_meaning(self):
        assert comparable_path(
            Path("\\\\?\\C:\\data\\.pwnproxy-backup\\sessions\\s1")
        ) == Path("C:\\data\\.pwnproxy-backup\\sessions\\s1")

    def test_a_unc_path_becomes_a_plain_unc_path(self):
        assert comparable_path(
            Path("\\\\?\\UNC\\server\\share\\.pwnproxy-backup\\sessions\\s1")
        ) == Path("\\\\server\\share\\.pwnproxy-backup\\sessions\\s1")

    def test_a_path_without_the_prefix_is_returned_unchanged(self):
        plain = Path("C:\\data\\.pwnproxy-backup\\sessions\\s1")
        assert comparable_path(plain) is plain

    def test_the_result_is_normalized(self):
        assert comparable_path(Path("\\\\?\\C:\\data\\sessions\\s1\\..\\s1\\.\\x")) == Path(
            "C:\\data\\sessions\\s1\\x"
        )

    @pytest.mark.parametrize("text", ["\\\\?\\", "\\\\?\\UNC\\"])
    def test_a_bare_prefix_is_left_alone(self, text):
        path = Path(text)
        assert comparable_path(path) is path

    def test_a_prefixed_path_compares_equal_to_its_plain_form(self):
        prefixed = Path("\\\\?\\C:\\data\\.pwnproxy-backup\\sessions\\s1")
        plain = Path("C:\\data\\.pwnproxy-backup\\sessions\\s1")
        assert (prefixed == plain, comparable_path(prefixed) == comparable_path(plain)) == (
            False,
            True,
        )
