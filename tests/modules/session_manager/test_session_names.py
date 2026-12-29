"""A session name never leaves the sessions folder.

``SessionManager`` used to build the folder as ``SESSIONS_ROOT / name`` without
looking at the name: ``delete("")`` removed every session, ``delete("..")`` the
whole config folder, and ``create``/``load``/``rename`` happily wrote outside
the sessions folder.

Every test runs against a temporary sessions root that has a sibling folder
next to it; the sibling must stay byte-for-byte as it was, and so must the
sessions folder whenever the name is rejected. Expectations come from the
contract: a new name is validated (create, rename destination); an existing
name must be a direct child of the root and is looked up with the folder's
real name (load, delete, rename source); a session that already exists with a
name the new rules would refuse can still be opened and deleted.
"""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import Callable
from pathlib import Path

import pytest
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.services.session.manager import SessionManager
from pwnproxy.services.session.names import (
    existing_session_path,
    new_session_path,
    removable_session_path,
    validate_session_name,
)
from pwnproxy.services.session.paths import comparable_path
from pwnproxy.services.session.storage import TokenStorage

#: Names that must never become a folder for a new session.
BAD_NAMES = [
    "",
    "   ",
    ".",
    "..",
    "../evil",
    "..\\evil",
    "a/b",
    "a\\b",
    "/etc/passwd",
    "C:\\Windows\\Temp",
    "C:evil",
    "a:b",
    "a*b",
    "a?b",
    'a"b',
    "a<b",
    "a>b",
    "a|b",
    "tab\tname",
    "newline\nname",
    "nul\x00byte",
    "ctrl\x07char",
    " leading",
    "trailing ",
    "trailing.",
    "CON",
    "con",
    "Con.txt",
    "PRN",
    "AUX",
    "NUL",
    "COM1",
    "com9.log",
    "LPT1",
    "lpt9.tar.gz",
    "x" * 101,
]

#: Odd but legal names: inner spaces, hyphens, inner dots, parentheses, accents.
GOOD_NAMES = [
    "DVWA",
    "pentest 01",
    "cliente(a)",
    "a.b-c",
    "ñandú",
    "NUL_1",
    "COM10",
    "x" * 100,
]


def _snapshot(path: Path) -> dict[str, bytes | None]:
    """Return ``{relative path: file bytes}`` (``None`` for folders)."""
    out: dict[str, bytes | None] = {}
    for entry in sorted(path.rglob("*")):
        rel = entry.relative_to(path).as_posix()
        out[rel] = entry.read_bytes() if entry.is_file() else None
    return out


async def _make_manager(tmp_path: Path) -> SessionManager:
    return SessionManager(
        traffic_engine=create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'traffic_root.db'}"),
        scanner_engine=create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'scanner_root.db'}"),
        token_storage=TokenStorage(db_path=str(tmp_path / "tokens_root.db")),
    )


async def _dispose_manager(mgr: SessionManager) -> None:
    with contextlib.suppress(asyncio.CancelledError):
        await mgr.stop()
    for engine in (
        mgr.get_traffic_engine(),
        mgr.get_scanner_engine(),
        mgr.get_crawler_engine(),
        mgr.get_cartographer_engine(),
    ):
        if engine is not None:
            await engine.dispose()
    if mgr.task_store is not None:
        await mgr.task_store.dispose()
    await mgr.get_token_storage().engine.dispose()


@pytest.fixture
def workspace(monkeypatch, tmp_path):
    """A temporary sessions root plus a sibling folder that must never change."""
    root = tmp_path / "sessions"
    root.mkdir()
    sibling = tmp_path / "sibling"
    sibling.mkdir()
    (sibling / "keep.txt").write_text("do not touch", encoding="utf-8")
    monkeypatch.setattr("pwnproxy.services.session.manager.SESSIONS_ROOT", root)
    monkeypatch.setattr("pwnproxy.services.session.manager.LAST_SESSION_FILE", root / ".last_session")
    return root, sibling


class TestValidateName:
    """``validate_session_name`` is the rule for a new name."""

    @pytest.mark.parametrize(
        "name, fragment",
        [
            ("", "empty"),
            ("   ", "empty"),
            (".", "'.' or '..'"),
            ("..", "'.' or '..'"),
            ("a/b", "'/'"),
            ("a\\b", "'\\'"),
            ("a:b", "':'"),
            ("a*b", "'*'"),
            ("tab\tname", "control"),
            (" leading", "space"),
            ("trailing ", "space"),
            ("trailing.", "dot"),
            ("CON", "reserved"),
            ("con.txt", "reserved"),
            ("com9.log", "reserved"),
            ("lpt9", "reserved"),
            ("x" * 101, "100"),
        ],
    )
    def test_rejected_with_a_sentence_saying_what_is_wrong(self, name, fragment):
        with pytest.raises(ValueError) as exc:
            validate_session_name(name)
        assert fragment in str(exc.value).lower()

    @pytest.mark.parametrize("name", GOOD_NAMES)
    def test_accepted(self, name):
        assert validate_session_name(name) == name

    def test_new_session_path_is_a_direct_child_of_the_root(self, workspace):
        root, _sibling = workspace
        assert new_session_path("cliente(a)") == root / "cliente(a)"

    def test_new_session_path_refuses_a_bad_name(self, workspace):
        with pytest.raises(ValueError):
            new_session_path("../evil")


class TestExistingSessionPath:
    def test_finds_a_direct_child(self, workspace):
        root, _sibling = workspace
        (root / "alpha").mkdir()
        assert existing_session_path("alpha") == (root / "alpha").resolve()

    @pytest.mark.parametrize(
        "name",
        ["", ".", "..", "../sibling", "..\\sibling", "x/y", "x\\y", "missing", "alpha/../alpha"],
    )
    def test_refuses_anything_that_is_not_a_child_held_by_name(self, workspace, name):
        root, _sibling = workspace
        (root / "alpha").mkdir()
        with pytest.raises(ValueError) as exc:
            existing_session_path(name)
        assert str(exc.value) == f"Session '{name}' not found"

    def test_refuses_an_absolute_path_even_when_it_is_a_real_folder(self, workspace):
        _root, sibling = workspace
        with pytest.raises(ValueError) as exc:
            existing_session_path(str(sibling))
        assert str(exc.value) == f"Session '{sibling}' not found"

    def test_uses_the_folder_real_name_when_the_filesystem_folds_case(self, workspace):
        root, _sibling = workspace
        (root / "dvwa").mkdir()
        if (root / "DVWA").is_dir():
            # Case-insensitive filesystem (Windows): the lookup finds the folder
            # and hands back its real name.
            assert existing_session_path("DVWA").name == "dvwa"
        else:
            # Case-sensitive filesystem: DVWA is another session, not this one.
            with pytest.raises(ValueError):
                existing_session_path("DVWA")


class TestManagerCreate:
    @pytest.mark.asyncio
    async def test_every_bad_name_is_rejected_and_both_folders_are_untouched(
        self, workspace, tmp_path
    ):
        root, sibling = workspace
        before = (_snapshot(root), _snapshot(sibling))
        mgr = await _make_manager(tmp_path)
        try:
            errors: dict[str, str] = {}
            for name in BAD_NAMES:
                try:
                    await mgr.create(name)
                except ValueError as exc:
                    errors[name] = str(exc)
            assert (
                sorted(set(BAD_NAMES) - set(errors)),
                all(errors.values()),
                _snapshot(root) == before[0],
                _snapshot(sibling) == before[1],
                mgr.active_name,
            ) == ([], True, True, True, None)
        finally:
            await _dispose_manager(mgr)

    @pytest.mark.asyncio
    async def test_accepted_names_create_their_folder_and_round_trip(
        self, workspace, tmp_path
    ):
        root, sibling = workspace
        before_sibling = _snapshot(sibling)
        mgr = await _make_manager(tmp_path)
        try:
            created = []
            for name in GOOD_NAMES:
                await mgr.create(name)
                created.append((root / name / "session.json").exists())
            listed = sorted(s["name"] for s in SessionManager.list())
            recreated = []
            for name in GOOD_NAMES:
                await mgr.load(name)
                recreated.append(mgr.active_name)
            assert (created, listed, recreated, _snapshot(sibling) == before_sibling) == (
                [True] * len(GOOD_NAMES),
                sorted(GOOD_NAMES),
                GOOD_NAMES,
                True,
            )
        finally:
            await _dispose_manager(mgr)

    @pytest.mark.asyncio
    async def test_an_existing_name_is_still_reported_as_already_existing(
        self, workspace, tmp_path
    ):
        mgr = await _make_manager(tmp_path)
        try:
            await mgr.create("alpha")
            with pytest.raises(ValueError) as exc:
                await mgr.create("alpha")
            assert str(exc.value) == "Session 'alpha' already exists"
        finally:
            await _dispose_manager(mgr)


class TestManagerLoad:
    @pytest.mark.asyncio
    async def test_bad_names_are_rejected_and_nothing_is_repointed(
        self, workspace, tmp_path
    ):
        root, sibling = workspace
        bad = ["", ".", "..", "../sibling", str(sibling), "../evil", "a/b", "missing"]
        mgr = await _make_manager(tmp_path)
        try:
            await mgr.create("current")
            before = (_snapshot(root), _snapshot(sibling))
            errors: dict[str, str] = {}
            for name in bad:
                try:
                    await mgr.load(name)
                except ValueError as exc:
                    errors[name] = str(exc)
            assert (
                sorted(errors),
                [errors[n] for n in bad],
                _snapshot(root) == before[0],
                _snapshot(sibling) == before[1],
                mgr.active_name,
            ) == (
                sorted(bad),
                [f"Session '{n}' not found" for n in bad],
                True,
                True,
                "current",
            )
        finally:
            await _dispose_manager(mgr)


class TestManagerDelete:
    @pytest.mark.asyncio
    async def test_bad_names_delete_nothing(self, workspace, tmp_path):
        """``delete("")`` and ``delete("..")`` used to wipe everything nearby."""
        root, sibling = workspace
        for name in ("alpha", "beta"):
            (root / name).mkdir()
            (root / name / "session.json").write_text(f'{{"name": "{name}"}}', encoding="utf-8")
        before = (_snapshot(root), _snapshot(sibling))
        mgr = await _make_manager(tmp_path)
        try:
            errors: dict[str, str] = {}
            for name in [
                "",
                " ",
                ".",
                "..",
                "../sibling",
                str(sibling),
                "alpha/../beta",
                "alpha/../../sibling",
                "missing",
            ]:
                try:
                    await mgr.delete(name)
                except ValueError as exc:
                    errors[name] = str(exc)
            assert (
                sorted(errors),
                all(v.startswith("Session '") and v.endswith("' not found") for v in errors.values()),
                _snapshot(root) == before[0],
                _snapshot(sibling) == before[1],
            ) == (
                sorted(["", " ", ".", "..", "../sibling", str(sibling), "alpha/../beta",
                        "alpha/../../sibling", "missing"]),
                True,
                True,
                True,
            )
        finally:
            await _dispose_manager(mgr)

    @pytest.mark.asyncio
    async def test_a_normal_session_is_still_deleted(self, workspace, tmp_path):
        root, sibling = workspace
        before_sibling = _snapshot(sibling)
        mgr = await _make_manager(tmp_path)
        try:
            # Create a second session so the engines are not holding the folder
            # being deleted (Windows refuses to remove open SQLite files).
            await mgr.create("alpha")
            await mgr.create("other")
            await mgr.delete("alpha")
            assert (
                (root / "alpha").exists(),
                sorted(p.name for p in root.iterdir() if p.is_dir()),
                _snapshot(sibling) == before_sibling,
            ) == (False, ["other"], True)
        finally:
            await _dispose_manager(mgr)


class TestManagerRename:
    @pytest.mark.asyncio
    async def test_bad_source_or_destination_renames_nothing(self, workspace, tmp_path):
        root, sibling = workspace
        (root / "alpha").mkdir()
        (root / "alpha" / "session.json").write_text('{"name": "alpha"}', encoding="utf-8")
        (root / "beta").mkdir()
        before = (_snapshot(root), _snapshot(sibling))
        mgr = await _make_manager(tmp_path)
        try:
            errors: list[str] = []
            for old, new in [
                ("alpha", ""),
                ("alpha", ".."),
                ("alpha", "../escape"),
                ("alpha", "a/b"),
                ("alpha", "CON"),
                ("alpha", "trailing."),
                ("alpha", "beta"),
                ("", "renamed"),
                ("..", "renamed"),
                ("../sibling", "renamed"),
                ("missing", "renamed"),
            ]:
                try:
                    await SessionManager.rename(old, new)
                except ValueError as exc:
                    errors.append((old, new, str(exc)))
            assert (
                len(errors),
                _snapshot(root) == before[0],
                _snapshot(sibling) == before[1],
            ) == (11, True, True)
        finally:
            await _dispose_manager(mgr)

    @pytest.mark.asyncio
    async def test_a_normal_rename_moves_the_folder_and_updates_the_metadata(
        self, workspace, tmp_path
    ):
        import json

        root, sibling = workspace
        before_sibling = _snapshot(sibling)
        mgr = await _make_manager(tmp_path)
        try:
            # "other" becomes the active session, so nothing holds "alpha"'s
            # SQLite files (Windows refuses to rename an open folder).
            await mgr.create("alpha")
            await mgr.create("other")
            await SessionManager.rename("alpha", "beta")
            meta = json.loads((root / "beta" / "session.json").read_text())
            assert (
                (root / "alpha").exists(),
                sorted(p.name for p in root.iterdir() if p.is_dir()),
                meta["name"],
                _snapshot(sibling) == before_sibling,
            ) == (False, ["beta", "other"], "beta", True)
        finally:
            await _dispose_manager(mgr)


class TestOddButExistingSession:
    """A session already on disk whose name breaks the new rules stays usable."""

    @pytest.mark.asyncio
    async def test_it_can_be_opened_and_deleted(self, workspace, tmp_path):
        root, _sibling = workspace
        odd = "s" * 120
        (root / odd).mkdir()
        (root / odd / "session.json").write_text(f'{{"name": "{odd}"}}', encoding="utf-8")
        mgr = await _make_manager(tmp_path)
        try:
            await mgr.create("current")
            await mgr.load(odd)
            loaded = mgr.active_name
            await mgr.load("current")
            await mgr.delete(odd)
            assert (loaded, (root / odd).exists()) == (odd, False)
        finally:
            await _dispose_manager(mgr)

    @pytest.mark.asyncio
    async def test_it_can_be_the_source_of_a_rename(self, workspace, tmp_path):
        root, _sibling = workspace
        odd = "t" * 120
        (root / odd).mkdir()
        mgr = await _make_manager(tmp_path)
        try:
            await SessionManager.rename(odd, "renamed")
            assert sorted(p.name for p in root.iterdir()) == ["renamed"]
        finally:
            await _dispose_manager(mgr)

    def test_the_name_rules_would_refuse_it_as_a_new_name(self):
        with pytest.raises(ValueError):
            validate_session_name("s" * 120)


class TestExtendedLengthPrefixComparison:
    """A resolved path with the Windows `\\\\?\\` prefix names the same folder.

    `Path.resolve()` on Windows can return the extended-length form for one
    side and the plain form for the other while the folder is being created;
    the guards must still find the direct child and still refuse everything
    else. The prefixed side is injected here, never left to the environment.
    """

    @staticmethod
    def _prefixed_resolve(
        real_resolve: Callable[[Path, bool], Path], prefixed: Callable[[Path], bool]
    ) -> Callable[[Path, bool], Path]:
        def fake_resolve(self: Path, strict: bool = False) -> Path:
            resolved = real_resolve(self, strict)
            if prefixed(self):
                return Path("\\\\?\\" + str(resolved))
            return resolved

        return fake_resolve

    @pytest.mark.parametrize("prefixed_side", ["root", "child"])
    def test_existing_session_path_finds_the_child_when_resolution_carries_the_prefix(
        self, workspace, monkeypatch, prefixed_side
    ):
        root, _sibling = workspace
        folder = root / "alpha"
        folder.mkdir()
        plain = folder.resolve()
        monkeypatch.setattr(
            Path,
            "resolve",
            self._prefixed_resolve(
                Path.resolve,
                (lambda p: p == root)
                if prefixed_side == "root"
                else (lambda p: p.name == "alpha"),
            ),
        )

        returned = existing_session_path("alpha")

        assert (
            returned.name,
            comparable_path(returned),
            str(root.resolve()).startswith("\\\\?\\"),
            str(folder.resolve()).startswith("\\\\?\\"),
        ) == ("alpha", plain, prefixed_side == "root", prefixed_side == "child")

    def test_existing_session_path_still_refuses_a_missing_folder_with_the_prefix(
        self, workspace, monkeypatch
    ):
        root, _sibling = workspace
        monkeypatch.setattr(
            Path, "resolve", self._prefixed_resolve(Path.resolve, lambda p: p == root)
        )
        with pytest.raises(ValueError) as exc:
            existing_session_path("missing")
        assert (
            str(exc.value),
            str(root.resolve()).startswith("\\\\?\\"),
        ) == ("Session 'missing' not found", True)

    @pytest.mark.parametrize("prefixed_side", ["root", "child"])
    def test_removable_session_path_accepts_the_child_when_resolution_carries_the_prefix(
        self, workspace, monkeypatch, prefixed_side
    ):
        root, _sibling = workspace
        folder = root / "alpha"
        folder.mkdir()
        plain = folder.resolve()
        monkeypatch.setattr(
            Path,
            "resolve",
            self._prefixed_resolve(
                Path.resolve,
                (lambda p: p == root)
                if prefixed_side == "root"
                else (lambda p: p.name == "alpha"),
            ),
        )

        returned = removable_session_path(folder)

        assert (
            returned.name,
            comparable_path(returned),
            str(root.resolve()).startswith("\\\\?\\"),
            str(folder.resolve()).startswith("\\\\?\\"),
        ) == ("alpha", plain, prefixed_side == "root", prefixed_side == "child")

    @pytest.mark.parametrize("probe", ["root", "parent", "nested"])
    def test_removable_session_path_still_refuses_anything_else_with_the_prefix(
        self, workspace, monkeypatch, probe
    ):
        root, _sibling = workspace
        (root / "alpha").mkdir()
        (root / "alpha" / "inner").mkdir()
        path = {
            "root": root,
            "parent": root.parent,
            "nested": root / "alpha" / "inner",
        }[probe]
        monkeypatch.setattr(
            Path, "resolve", self._prefixed_resolve(Path.resolve, lambda p: p == root)
        )
        with pytest.raises(ValueError) as exc:
            removable_session_path(path)
        assert (
            "Refusing to delete" in str(exc.value),
            str(root.resolve()).startswith("\\\\?\\"),
        ) == (True, True)


class TestRemovableSessionPathDefence:
    """The check right before the removal, independent of how the path was built."""

    def test_a_direct_child_is_accepted_and_returned_resolved(self, workspace):
        root, _sibling = workspace
        (root / "alpha").mkdir()
        assert removable_session_path(root / "alpha") == (root / "alpha").resolve()

    @pytest.mark.parametrize("probe", ["root", "parent", "sibling", "nested", "missing"])
    def test_anything_but_a_session_folder_is_refused_without_touching_the_disk(
        self, workspace, probe
    ):
        root, sibling = workspace
        (root / "alpha").mkdir()
        (root / "alpha" / "inner").mkdir()
        (sibling / "kid").mkdir()
        path = {
            "root": root,
            "parent": root.parent,
            "sibling": sibling,
            "nested": root / "alpha" / "inner",
            "missing": root / "missing",
        }[probe]
        before = (_snapshot(root), _snapshot(sibling), _snapshot(root.parent))

        with pytest.raises(ValueError) as exc:
            removable_session_path(path)

        assert (
            "Refusing to delete" in str(exc.value),
            (_snapshot(root), _snapshot(sibling)) == (before[0], before[1]),
            _snapshot(root.parent) == before[2],
        ) == (True, True, True)

    @pytest.mark.asyncio
    async def test_manager_delete_refuses_a_folder_that_is_not_a_session_child(
        self, workspace, tmp_path, monkeypatch
    ):
        """Even with a resolver that returns the wrong folder, nothing is removed."""
        root, sibling = workspace
        (sibling / "keep.txt").write_text("do not touch", encoding="utf-8")
        mgr = await _make_manager(tmp_path)
        rmtree_calls: list[Path] = []

        def _spy_rmtree(path, *args, **kwargs):
            rmtree_calls.append(Path(path))

        monkeypatch.setattr(
            "pwnproxy.services.session.manager.shutil.rmtree", _spy_rmtree
        )
        try:
            before = (_snapshot(root), _snapshot(sibling), _snapshot(root.parent))
            for wrong in (root, root.parent, sibling):
                monkeypatch.setattr(
                    "pwnproxy.services.session.manager.existing_session_path",
                    lambda _name, _p=wrong: _p,
                )
                with pytest.raises(ValueError):
                    await mgr.delete("anything")
            assert (
                rmtree_calls,
                (_snapshot(root), _snapshot(sibling)) == (before[0], before[1]),
                _snapshot(root.parent) == before[2],
            ) == ([], True, True)
        finally:
            await _dispose_manager(mgr)

