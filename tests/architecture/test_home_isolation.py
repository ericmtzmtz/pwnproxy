"""Guards: the suite works in a throwaway home and cannot modify the real ``~/.pwnproxy``.

The root ``conftest.py`` installs both barriers when it loads (see
``tests/home_guard.py``):

* isolation — ``HOME``, ``USERPROFILE`` and ``PWNPROXY_CONFIG_DIR`` point to a
  folder of this run before any product module is imported, so ``Path.home()``
  and every import-time constant (``SESSIONS_ROOT``, ...) land there; the
  protected roots cover both the environment home and the OS-reported home;
* a ``sys.addaudithook`` that refuses delete/rename/create/write operations
  against the real ``~/.pwnproxy``, ``~/.pwnproxy-backup`` and
  ``~/.pwnproxy-pro``, exercised here in a child process against a *fake* home
  in ``tmp_path`` (never the real one).

The last class runs ``pytest`` as a child process from ``apps/mcp`` (the root
``conftest.py`` lies outside that rootdir, so ``apps/mcp/tests/conftest.py``
runs the same bootstrap) and from the repository root with both trees.

No test in this file opens, stats or names the developer's real ``.pwnproxy``:
the protected root used by every audit-hook test is a directory created under
``tmp_path``.
"""

from __future__ import annotations

import ast
import importlib
import json
import os
import subprocess
import sys
from pathlib import Path
from urllib.parse import quote

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
GUARD_MODULE = "_pwnproxy_home_guard"
GUARD_PATH = REPO_ROOT / "tests" / "home_guard.py"

#: Product trees whose import-time constants are checked.
PRODUCT_ROOTS = (REPO_ROOT / "pwnproxy", REPO_ROOT / "apps" / "terminal")
PRUNED_DIR_NAMES = {"__pycache__", ".venv", "node_modules"}


def _guard():
    """The guard module the root conftest loaded (never a second copy)."""
    module = sys.modules.get(GUARD_MODULE)
    assert module is not None, "the root conftest.py did not load tests/home_guard.py"
    return module


def _module_level_home_assignments(path: Path) -> list[str]:
    """Names assigned at module level from an expression that calls ``Path.home()``."""
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    names: list[str] = []
    for node in tree.body:
        if isinstance(node, ast.Assign):
            targets, value = node.targets, node.value
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            targets, value = [node.target], node.value
        else:
            continue
        uses_home = any(
            isinstance(sub, ast.Call)
            and isinstance(sub.func, ast.Attribute)
            and sub.func.attr in {"home", "expanduser"}
            for sub in ast.walk(value)
        )
        if not uses_home:
            continue
        for target in targets:
            if isinstance(target, ast.Name):
                names.append(target.id)
    return names


def _iter_product_modules() -> list[Path]:
    """Every product ``.py`` file under :data:`PRODUCT_ROOTS`."""
    files: list[Path] = []
    for root in PRODUCT_ROOTS:
        for path in root.rglob("*.py"):
            if any(part in PRUNED_DIR_NAMES for part in path.parts):
                continue
            files.append(path)
    return sorted(files)


class TestIsolationAtStartup:
    """Before any product module imports, the suite already lives in a temp home."""

    def test_path_home_and_env_point_at_the_temporary_home(self):
        guard = _guard()
        state = guard.state()
        assert (
            Path.home(),
            state.temp_home in state.real_homes,
            os.environ.get("HOME"),
            os.environ.get("USERPROFILE"),
            os.environ.get("PWNPROXY_CONFIG_DIR"),
            state.config_dir.name,
            state.audit_hook_installed,
            state.protected_roots,
        ) == (
            state.temp_home,
            False,
            str(state.temp_home),
            str(state.temp_home),
            str(state.temp_home / ".pwnproxy"),
            ".pwnproxy",
            True,
            guard.protected_roots_for_homes(*state.real_homes),
        )

    def test_protected_roots_include_the_system_home(self):
        """The OS-reported home is protected even when the environment was redirected."""
        guard = _guard()
        state = guard.state()
        system_home = guard.system_home()
        if system_home is None:
            pytest.skip("the operating system reports no home directory on this machine")
        assert (
            system_home in state.real_homes,
            system_home / ".pwnproxy" in state.protected_roots,
            system_home / ".pwnproxy-backup" in state.protected_roots,
            system_home / ".pwnproxy-pro" in state.protected_roots,
        ) == (True, True, True, True)

    def test_backup_directory_is_protected_in_both_homes(self):
        """``~/.pwnproxy-backup`` joins the protected roots for every real home."""
        guard = _guard()
        state = guard.state()
        system_home = guard.system_home()
        expected = {Path(home) / ".pwnproxy-backup" for home in state.real_homes}
        actual = {root for root in state.protected_roots if root.name == ".pwnproxy-backup"}
        system_covered = system_home is None or (
            system_home / ".pwnproxy-backup" in state.protected_roots
        )
        assert (
            len(state.real_homes) >= 1,
            actual,
            actual == expected,
            system_covered,
        ) == (True, expected, True, True)

    def test_protected_roots_list_backup_between_the_config_and_pro_roots(self):
        guard = _guard()
        home = Path("/fake-home")
        assert tuple(root.name for root in guard.protected_roots_for_homes(home)) == (
            ".pwnproxy",
            ".pwnproxy-backup",
            ".pwnproxy-pro",
        )

    def test_system_home_can_be_substituted_and_falls_back_to_the_environment(self, tmp_path, monkeypatch):
        """``collect_real_homes`` uses the module-level ``system_home`` and survives its failure."""
        guard = _guard()
        env_home = Path.home()
        fake_system = tmp_path / "system-home"
        monkeypatch.setattr(guard, "system_home", lambda: fake_system)
        with_substitute = guard.collect_real_homes()

        def boom() -> Path:
            raise OSError("no known folder")

        monkeypatch.setattr(guard, "system_home", boom)
        with_error = guard.collect_real_homes()
        monkeypatch.setattr(guard, "system_home", lambda: None)
        with_none = guard.collect_real_homes()
        assert (with_substitute, with_error, with_none) == (
            (env_home, fake_system),
            (env_home,),
            (env_home,),
        )

    @pytest.mark.skipif(os.name != "nt", reason="SHGetKnownFolderPath is Windows-only")
    def test_system_home_ignores_the_environment(self, tmp_path, monkeypatch):
        """It reads the OS profile, never ``HOME``/``USERPROFILE``."""
        guard = _guard()
        monkeypatch.setenv("USERPROFILE", str(tmp_path / "bogus"))
        monkeypatch.setenv("HOME", str(tmp_path / "bogus"))
        value = guard.system_home()
        if value is None:
            pytest.skip("SHGetKnownFolderPath failed on this machine")
        assert (Path(value).is_absolute(), Path(value) != tmp_path / "bogus") == (True, True)

    def test_session_manager_root_is_the_temporary_sessions_folder(self):
        manager = importlib.import_module("pwnproxy.services.session.manager")
        state = _guard().state()
        assert (
            Path(manager.SESSIONS_ROOT),
            Path(manager.LAST_SESSION_FILE),
        ) == (
            state.temp_home / ".pwnproxy" / "sessions",
            state.temp_home / ".pwnproxy" / "sessions" / ".last_session",
        )

    def test_every_import_time_pwnproxy_constant_is_isolated(self):
        """No import-time constant builds ``.pwnproxy`` from the home anymore.

        The data folder comes from ``config_dir()`` (``PWNPROXY_CONFIG_DIR``
        wins over ``~/.pwnproxy``), so a module-level ``Path.home()`` constant
        would split the data from the override. The scan expects none; if one
        ever reappears it must still land inside the temporary home, and
        ``SESSIONS_ROOT`` must stay isolated like every other constant.
        """
        state = _guard().state()
        offenders: list[str] = []
        for path in _iter_product_modules():
            names = _module_level_home_assignments(path)
            if not names:
                continue
            relative = path.relative_to(REPO_ROOT).with_suffix("")
            module_name = ".".join(relative.parts)
            module = importlib.import_module(module_name)
            for name in names:
                value = getattr(module, name, None)
                if not isinstance(value, (str, os.PathLike)):
                    continue
                if ".pwnproxy" not in str(value):
                    continue
                resolved = Path(value).resolve()
                try:
                    resolved.relative_to(state.temp_home.resolve())
                except ValueError:
                    offenders.append(f"{module_name}.{name} -> {resolved}")
        manager = importlib.import_module("pwnproxy.services.session.manager")
        sessions_root_isolated = Path(manager.SESSIONS_ROOT).is_relative_to(
            state.temp_home.resolve()
        )
        assert (offenders, sessions_root_isolated) == ([], True)

    def test_child_process_inherits_the_isolation(self, tmp_path):
        script = tmp_path / "print_env.py"
        script.write_text(
            "import json, os, sys\n"
            "from pathlib import Path\n"
            "print(json.dumps({\n"
            "    'home': os.environ.get('HOME'),\n"
            "    'userprofile': os.environ.get('USERPROFILE'),\n"
            "    'config_dir': os.environ.get('PWNPROXY_CONFIG_DIR'),\n"
            "    'path_home': str(Path.home()),\n"
            "}))\n",
            encoding="utf-8",
        )
        state = _guard().state()
        completed = subprocess.run(
            [sys.executable, str(script)],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        expected = {
            "home": str(state.temp_home),
            "userprofile": str(state.temp_home),
            "config_dir": str(state.config_dir),
            "path_home": str(state.temp_home),
        }
        assert (completed.returncode, json.loads(completed.stdout or "null"), completed.stderr) == (
            0,
            expected,
            "",
        )


class TestForbiddenOperationDecision:
    """The pure decision function against a fake home in ``tmp_path``."""

    @pytest.fixture
    def roots(self, tmp_path):
        home = tmp_path / "home"
        (home / ".pwnproxy").mkdir(parents=True)
        (home / ".pwnproxy-backup").mkdir()
        (home / ".pwnproxy-pro").mkdir()
        return _guard().protected_roots_for_homes(home)

    def test_reads_are_allowed(self, roots):
        guard = _guard()
        root = roots[0]
        target = str(root / "config.toml")
        assert (
            guard.forbidden_operation("open", (target, "r", -1), roots),
            guard.forbidden_operation("open", (target, "rb", -1), roots),
            guard.forbidden_operation("open", (target, None, os.O_RDONLY), roots),
            guard.forbidden_operation("sqlite3.connect", (":memory:",), roots),
            guard.forbidden_operation("socket.connect", (target,), roots),
        ) == (None, None, None, None, None)

    def test_write_open_inside_root_is_blocked(self, roots):
        guard = _guard()
        target = str(roots[0] / "config.toml")
        reasons = [
            guard.forbidden_operation("open", (target, "w", -1), roots),
            guard.forbidden_operation("open", (target, "a", -1), roots),
            guard.forbidden_operation("open", (target, "r+", -1), roots),
            guard.forbidden_operation("open", (target, None, os.O_WRONLY), roots),
            guard.forbidden_operation("open", (target, None, os.O_RDWR | os.O_CREAT), roots),
        ]
        assert all(reason is not None and "blocks open" in reason for reason in reasons)

    @pytest.mark.parametrize("event", ["os.remove", "os.rmdir", "shutil.rmtree"])
    def test_delete_of_the_root_or_its_parent_is_blocked(self, roots, event):
        guard = _guard()
        root = roots[0]
        parent = root.parent
        args_ok = (None,)  # dir_fd placeholder ignored by the decision
        assert (
            guard.forbidden_operation(event, (str(root),) + args_ok, roots) is not None,
            guard.forbidden_operation(event, (str(parent),) + args_ok, roots) is not None,
            guard.forbidden_operation(event, (str(root / "traffic.db"),) + args_ok, roots) is not None,
        ) == (True, True, True)

    def test_parent_and_dotdot_spellings_are_blocked(self, roots):
        guard = _guard()
        root = roots[0]
        home = root.parent
        (home / "sub").mkdir()
        spellings = [
            str(home / "sub" / ".." / ".pwnproxy" / "x.db"),
            str(home / ".pwnproxy" / ".." / ".pwnproxy" / "x.db"),
            os.fsencode(str(root / "x.db")),
        ]
        reasons = [
            guard.forbidden_operation("open", (spelling, "w", -1), roots) for spelling in spellings
        ]
        relative = guard.forbidden_operation("open", (".pwnproxy/x.db", "w", -1), roots, cwd=str(home))
        assert all(reason is not None for reason in reasons) and relative is not None

    @pytest.mark.skipif(os.name != "nt", reason="Windows paths are case-insensitive")
    def test_windows_uppercase_spelling_is_blocked(self, roots):
        guard = _guard()
        target = str(roots[0] / "x.db").upper()
        assert guard.forbidden_operation("open", (target, "w", -1), roots) is not None

    def test_rename_source_and_destination(self, roots):
        guard = _guard()
        root = roots[0]
        home = root.parent
        assert (
            guard.forbidden_operation("os.rename", (str(root), str(home / "moved")), roots) is not None,
            guard.forbidden_operation("os.rename", (str(home), str(home / "moved")), roots) is not None,
            guard.forbidden_operation("os.rename", (str(root / "a"), str(home / "a")), roots) is not None,
            guard.forbidden_operation("os.rename", (str(home / "a"), str(root / "a")), roots) is not None,
        ) == (True, True, True, True)

    def test_create_and_sqlite_inside_are_blocked(self, roots):
        guard = _guard()
        root = roots[0]
        pro_root = root.parent / ".pwnproxy-pro"
        backup_root = root.parent / ".pwnproxy-backup"
        assert (
            guard.forbidden_operation("os.mkdir", (str(root / "new"), 0o777), roots) is not None,
            guard.forbidden_operation("os.truncate", (str(root / "f"), 0), roots) is not None,
            guard.forbidden_operation("sqlite3.connect", (str(root / "sessions.db"),), roots) is not None,
            guard.forbidden_operation(
                "sqlite3.connect", (str(pro_root / "findings.db"),), roots
            ) is not None,
            guard.forbidden_operation(
                "sqlite3.connect", (str(backup_root / "copy.db"),), roots
            ) is not None,
        ) == (True, True, True, True, True)

    def test_backup_root_is_protected_like_the_config_roots(self, roots):
        """``~/.pwnproxy-backup`` holds real cookies and tokens: any write is refused."""
        guard = _guard()
        backup_root = roots[0].parent / ".pwnproxy-backup"
        session_copy = backup_root / "sessions" / "alpha" / "20261227T000000Z" / "traffic.db"
        assert (
            backup_root in roots,
            guard.forbidden_operation("open", (str(session_copy), "w", -1), roots) is not None,
            guard.forbidden_operation("os.mkdir", (str(backup_root / "config"), 0o700), roots) is not None,
            guard.forbidden_operation("os.rename", (str(backup_root), str(roots[0].parent / "x")), roots) is not None,
            guard.forbidden_operation("os.rename", (str(roots[0].parent / "x"), str(backup_root / "x")), roots) is not None,
            guard.forbidden_operation("shutil.rmtree", (str(backup_root), None), roots) is not None,
            guard.forbidden_operation("shutil.rmtree", (str(roots[0].parent), None), roots) is not None,
            guard.forbidden_operation("sqlite3.connect", (str(backup_root / "state.db"),), roots) is not None,
            guard.forbidden_operation(
                "open", (str(roots[0].parent / ".pwnproxy-backup2" / "x"), "w", -1), roots
            ),
            guard.forbidden_operation("open", (str(session_copy), "rb", -1), roots),
        ) == (True, True, True, True, True, True, True, True, None, None)

    def test_sqlite_file_uri_inside_a_root_is_blocked_unless_read_only(self, roots):
        """A ``file:`` URI may create/write, so only ``mode=ro``/``immutable`` passes."""
        guard = _guard()
        root = roots[0]
        db = str(root / "state.db").replace("\\", "/")
        blocked = [
            f"file:{db}",
            f"file:{db}?mode=rwc",
            f"file:{db}?mode=rw",
            f"file:{db}?immutable=0",
            f"FILE:{db}",
            f"file:{quote(db)}",
            f"file:{quote(db)}?mode=rw",
        ]
        allowed = [
            f"file:{db}?mode=ro",
            f"file:{db}?mode=RO&cache=shared",
            f"file:{db}?immutable=1",
            f"file:{db}?immutable=true",
            f"file:{quote(db)}?mode=ro",
            ":memory:",
            "file::memory:",
            "file::memory:?cache=shared",
            "file:other.db?mode=memory",
        ]
        assert (
            [guard.forbidden_operation("sqlite3.connect", (text,), roots) is not None for text in blocked],
            [guard.forbidden_operation("sqlite3.connect", (text,), roots) for text in allowed],
        ) == ([True] * len(blocked), [None] * len(allowed))

    @pytest.mark.skipif(os.name != "nt", reason="Windows drive-letter URI spellings")
    def test_sqlite_windows_uri_spellings_are_blocked(self, roots):
        guard = _guard()
        root = roots[0]
        drive_path = str(root / "state.db")
        assert drive_path[1] == ":"
        forms = [
            f"file:{drive_path}",
            f"file:{drive_path.replace(os.sep, '/')}",
            f"file:/{drive_path.replace(os.sep, '/')}",
            f"file:///{drive_path.replace(os.sep, '/')}",
            f"file://localhost/{drive_path.replace(os.sep, '/')}",
        ]
        assert (
            [guard.forbidden_operation("sqlite3.connect", (form,), roots) is not None for form in forms],
            [
                guard.forbidden_operation("sqlite3.connect", (form + "?mode=ro",), roots)
                for form in forms
            ],
        ) == ([True] * len(forms), [None] * len(forms))

    def test_sqlite_uri_relative_and_dotdot_resolve_against_cwd(self, roots):
        guard = _guard()
        home = roots[0].parent
        blocked = [
            "file:.pwnproxy/state.db",
            "file:sub/../.pwnproxy/state.db",
            f"file:{home / 'sub' / '..' / '.pwnproxy' / 'state.db'}",
        ]
        assert (
            [
                guard.forbidden_operation("sqlite3.connect", (text,), roots, cwd=str(home)) is not None
                for text in blocked
            ],
            guard.forbidden_operation("sqlite3.connect", ("file:.pwnproxy/state.db?mode=ro",), roots, cwd=str(home)),
            guard.forbidden_operation("sqlite3.connect", (".pwnproxy/state.db",), roots, cwd=str(home)) is not None,
        ) == ([True, True, True], None, True)

    def test_sibling_and_unrelated_paths_are_allowed(self, roots):
        """Siblings of the protected roots (another folder next to them) stay writable."""
        guard = _guard()
        home = roots[0].parent
        allowed = [
            ("open", (str(home / ".pwnproxy2" / "x"), "w", -1)),
            ("open", (str(home / "other" / "x"), "w", -1)),
            ("sqlite3.connect", (str(home / "other.db"),)),
            ("shutil.rmtree", (str(home / "other"), None)),
            ("os.rename", (str(home / "other"), str(home / "other2"))),
        ]
        assert [guard.forbidden_operation(event, args, roots) for event, args in allowed] == [
            None,
            None,
            None,
            None,
            None,
        ]


_CHILD_SCRIPT = '''
import importlib.util
import json
import os
import shutil
import sqlite3
import sys
from pathlib import Path
from urllib.parse import quote

guard_path = Path(sys.argv[1])
fake_home = Path(sys.argv[2])
spec = importlib.util.spec_from_file_location("_pwnproxy_home_guard", guard_path)
guard = importlib.util.module_from_spec(spec)
sys.modules["_pwnproxy_home_guard"] = guard
spec.loader.exec_module(guard)

protected = fake_home / ".pwnproxy"
pro = fake_home / ".pwnproxy-pro"
backup = fake_home / ".pwnproxy-backup"
backup.mkdir()
# Setup before the hook is installed: a database that exists to open read-only.
existing_db = protected / "existing.db"
sqlite3.connect(str(existing_db)).close()
existing_uri = existing_db.as_posix()

state = guard.install()

results = {}


def attempt(name, action):
    try:
        action()
    except guard.ProtectedPathError:
        results[name] = "blocked"
    except Exception as exc:  # report, the parent asserts the exact outcome
        results[name] = "error:" + type(exc).__name__
    else:
        results[name] = "allowed"


attempt("write_inside_config", lambda: (protected / "config.toml").write_text("x", encoding="utf-8"))
attempt("os_open_flags_inside", lambda: os.close(os.open(str(protected / "a.txt"), os.O_WRONLY | os.O_CREAT)))
attempt("rmtree_root", lambda: shutil.rmtree(protected))
attempt("rmtree_parent", lambda: shutil.rmtree(fake_home))
attempt("remove_inside", lambda: os.remove(protected / "keep.txt"))
attempt("rename_root", lambda: os.rename(protected, fake_home / "moved"))
attempt("mkdir_inside", lambda: os.mkdir(protected / "sub"))
attempt("dotdot_write", lambda: (fake_home / "sub" / ".." / ".pwnproxy" / "x.txt").write_text("x", encoding="utf-8"))
attempt("sqlite_inside", lambda: sqlite3.connect(str(protected / "state.db")).close())
attempt("sqlite_pro_inside", lambda: sqlite3.connect(str(pro / "state.db")).close())
attempt("write_backup_inside", lambda: (backup / "sessions" / "s" / "x.txt").write_text("x", encoding="utf-8"))
attempt("rmtree_backup", lambda: shutil.rmtree(backup))
attempt("sqlite_backup_inside", lambda: sqlite3.connect(str(backup / "state.db")).close())
attempt("sqlite_uri_create_inside", lambda: sqlite3.connect("file:" + (protected / "uri_new.db").as_posix(), uri=True).close())
attempt("sqlite_uri_rw_inside", lambda: sqlite3.connect("file:" + existing_uri + "?mode=rw", uri=True).close())
attempt("sqlite_uri_ro_inside", lambda: sqlite3.connect("file:" + existing_uri + "?mode=ro", uri=True).close())
attempt("sqlite_uri_immutable_inside", lambda: sqlite3.connect("file:" + existing_uri + "?immutable=1", uri=True).close())
attempt("sqlite_uri_encoded_inside", lambda: sqlite3.connect("file:" + quote((protected / "enc.db").as_posix()), uri=True).close())
attempt("sqlite_uri_memory", lambda: sqlite3.connect("file::memory:?cache=shared", uri=True).close())
attempt(
    "sqlite_uri_relative_dotdot",
    lambda: sqlite3.connect("file:" + (fake_home / "sub" / ".." / ".pwnproxy" / "rel.db").as_posix(), uri=True).close(),
)
attempt("read_inside", lambda: (protected / "keep.txt").read_text(encoding="utf-8"))
attempt("write_sibling", lambda: (fake_home / "sibling" / "ok.txt").write_text("ok", encoding="utf-8"))
attempt("sqlite_sibling", lambda: sqlite3.connect(str(fake_home / "sibling" / "ok.db")).close())
attempt("sqlite_uri_sibling_ro", lambda: sqlite3.connect("file:" + (fake_home / "sibling" / "ok.db").as_posix() + "?mode=ro", uri=True).close())

print(json.dumps({"state_home": str(state.temp_home), "results": results}, sort_keys=True))
'''


class TestAuditHookInChildProcess:
    """The installed hook refuses each operation, in a child process, against a fake home.

    A child process is used so the hook (which cannot be removed) lives only
    there, and so the protected roots are a fake home under ``tmp_path``.
    """

    EXPECTED = {
        "write_inside_config": "blocked",
        "os_open_flags_inside": "blocked",
        "rmtree_root": "blocked",
        "rmtree_parent": "blocked",
        "remove_inside": "blocked",
        "rename_root": "blocked",
        "mkdir_inside": "blocked",
        "dotdot_write": "blocked",
        "sqlite_inside": "blocked",
        "sqlite_pro_inside": "blocked",
        "write_backup_inside": "blocked",
        "rmtree_backup": "blocked",
        "sqlite_backup_inside": "blocked",
        "sqlite_uri_create_inside": "blocked",
        "sqlite_uri_rw_inside": "blocked",
        "sqlite_uri_encoded_inside": "blocked",
        "sqlite_uri_relative_dotdot": "blocked",
        "sqlite_uri_ro_inside": "allowed",
        "sqlite_uri_immutable_inside": "allowed",
        "sqlite_uri_memory": "allowed",
        "read_inside": "allowed",
        "write_sibling": "allowed",
        "sqlite_sibling": "allowed",
        "sqlite_uri_sibling_ro": "allowed",
    }

    def test_hook_blocks_every_protected_operation_and_allows_the_rest(self, tmp_path):
        fake_home = tmp_path / "fakehome"
        protected = fake_home / ".pwnproxy"
        protected.mkdir(parents=True)
        (protected / "keep.txt").write_text("keep", encoding="utf-8")
        (fake_home / ".pwnproxy-pro").mkdir()
        (fake_home / "sibling").mkdir()
        (fake_home / "sub").mkdir()
        script = tmp_path / "child.py"
        script.write_text(_CHILD_SCRIPT, encoding="utf-8")
        env = {**os.environ, "HOME": str(fake_home), "USERPROFILE": str(fake_home)}
        env.pop("PWNPROXY_CONFIG_DIR", None)
        completed = subprocess.run(
            [sys.executable, str(script), str(GUARD_PATH), str(fake_home)],
            capture_output=True,
            text=True,
            timeout=120,
            env=env,
            check=False,
        )
        output = json.loads(completed.stdout or "null")
        results = None if output is None else output["results"]
        child_home = None if output is None else output["state_home"]
        kept = (protected / "keep.txt").read_text(encoding="utf-8") if (protected / "keep.txt").exists() else None
        assert (
            completed.returncode,
            completed.stderr,
            results,
            kept,
            child_home is not None and child_home != os.environ.get("HOME"),
        ) == (0, "", self.EXPECTED, "keep", True)


_PROBE_PLUGIN = '''
"""Pytest plugin that reports the home isolation a run installed (no test needed)."""
import json
import os
import sys
from pathlib import Path


def pytest_sessionstart(session):
    guard = sys.modules.get("_pwnproxy_home_guard")
    state = guard.state() if guard is not None else None
    protected_file = Path(os.environ["PROBE_PROTECTED"]) / "probe.txt"
    try:
        protected_file.write_text("x", encoding="utf-8")
        write = "allowed"
    except PermissionError:
        write = "blocked"
    except Exception as exc:
        write = "error:" + type(exc).__name__
    state_dict = {
        "temp_home": None if state is None else str(state.temp_home),
        "temp_homes_created": None if guard is None else guard.temp_homes_created,
        "install_calls": None if guard is None else guard.install_calls,
        "protected_root": None if state is None else str(state.protected_roots[0]),
    }
    print("PROBE_JSON " + json.dumps({
        "home": str(Path.home()),
        "config_dir": os.environ.get("PWNPROXY_CONFIG_DIR"),
        "protected_write": write,
        "bootstrap_loaded": "_pwnproxy_root_bootstrap" in sys.modules,
        **state_dict,
    }))
'''


def _run_probe(
    tmp_path: Path, *, cwd: Path, targets: list[str], extra_args: list[str] | None = None
) -> dict[str, object]:
    """Run pytest with the probe plugin from ``cwd`` under a fake environment.

    The launched process gets ``HOME``/``USERPROFILE`` pointing at a fake home in
    ``tmp_path`` and ``PWNPROXY_CONFIG_DIR`` at its (fake) ``.pwnproxy`` — the
    situation that used to leave the real home unprotected. The probe writes only
    to that fake ``.pwnproxy`` (which must be refused) and to nothing else.
    """
    fake_home = tmp_path / "fakehome"
    fake_protected = fake_home / ".pwnproxy"
    fake_protected.mkdir(parents=True)
    plugins = tmp_path / "probe_plugins"
    plugins.mkdir()
    (plugins / "probe_isolation.py").write_text(_PROBE_PLUGIN, encoding="utf-8")
    env = {
        **os.environ,
        "HOME": str(fake_home),
        "USERPROFILE": str(fake_home),
        "PWNPROXY_CONFIG_DIR": str(fake_protected),
        "PYTHONPATH": str(plugins),
        "PROBE_PROTECTED": str(fake_protected),
    }
    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            *targets,
            *(extra_args or []),
            "--collect-only",
            "-q",
            "-p",
            "probe_isolation",
            "-p",
            "no:cacheprovider",
        ],
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        timeout=180,
        check=False,
    )
    lines = [line for line in completed.stdout.splitlines() if line.startswith("PROBE_JSON ")]
    payload = json.loads(lines[0][len("PROBE_JSON ") :]) if len(lines) == 1 else None
    return {
        "returncode": completed.returncode,
        "stderr_tail": completed.stderr[-2000:],
        "probe": payload,
        "fake_home": str(fake_home),
        "fake_protected_exists": fake_protected.exists(),
        "probe_file": (fake_protected / "probe.txt").exists(),
    }


class TestAppsMcpSuiteIsolation:
    """`apps/mcp/tests` isolates itself even when pytest runs from `apps/mcp`."""

    def test_apps_mcp_suite_is_isolated_when_run_from_apps_mcp(self, tmp_path):
        """``--confcutdir .`` keeps the root conftest out, as a rootdir of ``apps/mcp`` does."""
        outcome = _run_probe(
            tmp_path,
            cwd=REPO_ROOT / "apps" / "mcp",
            targets=["tests/test_resources.py"],
            extra_args=["--confcutdir", "."],
        )
        probe = outcome["probe"]
        assert isinstance(probe, dict), outcome
        assert (
            outcome["returncode"],
            probe["protected_write"],
            probe["home"] == probe["temp_home"],
            probe["home"] != outcome["fake_home"],
            str(probe["config_dir"]).startswith(str(probe["home"])),
            str(probe["home"]).replace("\\", "/").split("/")[-1].startswith("pwnproxy-test-home-"),
            probe["temp_homes_created"],
            probe["install_calls"],
            probe["protected_root"] == f"{outcome['fake_home']}{os.sep}.pwnproxy",
            outcome["probe_file"],
        ) == (0, "blocked", True, True, True, True, 1, 1, True, False)

    def test_apps_mcp_and_tests_together_install_once_from_the_root(self, tmp_path):
        outcome = _run_probe(
            tmp_path,
            cwd=REPO_ROOT,
            targets=["tests/architecture/test_home_isolation.py", "apps/mcp/tests/test_resources.py"],
        )
        probe = outcome["probe"]
        assert isinstance(probe, dict), outcome
        assert (
            outcome["returncode"],
            probe["protected_write"],
            probe["home"] == probe["temp_home"],
            probe["home"] != outcome["fake_home"],
            probe["bootstrap_loaded"],
            probe["temp_homes_created"],
            probe["install_calls"],
        ) == (0, "blocked", True, True, True, 1, 2)
