"""Saving the active session must not cancel in-flight work (regression 27-dic-2026).

``SessionManager.save()`` used to call ``_point_engines`` unconditionally, which
disposed the ``TaskStore`` (``cancel_all()``) and recreated every session engine.
Changing the scope or a save from the Web UI killed running scans/Intruder runs
and marked their task records ``cancelled``.

The tests build a real ``SessionManager`` on temporary engines and a temporary
SESSIONS_ROOT: nothing touches ``~/.pwnproxy``. All expectations come from the
contract in the task (save writes the four JSON files and only repoints the
engines when the active folder changed; switching sessions still cancels; the
auto-save loop starts once and ``stop()`` closes it).
"""

import ast
import asyncio
import contextlib
import inspect
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.services.session.manager import ScopeConfig, SessionManager
from pwnproxy.services.session.storage import TokenStorage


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


async def _start_long_task(mgr: SessionManager):
    """Register a running task that only finishes when released."""
    store = mgr.task_store
    assert store is not None
    task_id = await store.create("scan", {"target": "https://example.com"})
    await store.update(task_id, status="running")
    release = asyncio.Event()

    async def _runner() -> None:
        await release.wait()
        await store.update(task_id, status="completed", result={"ok": True})

    store.track(task_id, _runner())
    return task_id, release


def _runner_of(mgr: SessionManager, task_id: str):
    return mgr.task_store._running_tasks.get(task_id)


@pytest.fixture
def sessions_root(monkeypatch, tmp_path):
    root = tmp_path / "sessions"
    root.mkdir()
    monkeypatch.setattr("pwnproxy.services.session.manager.SESSIONS_ROOT", root)
    monkeypatch.setattr("pwnproxy.services.session.manager.LAST_SESSION_FILE", root / ".last_session")
    return root


class TestSaveDoesNotCancelWork:
    @pytest.mark.asyncio
    async def test_running_task_survives_save_and_completes(self, sessions_root, tmp_path):
        mgr = await _make_manager(tmp_path)
        try:
            await mgr.create("s1")
            task_id, release = await _start_long_task(mgr)
            mgr.mark_unsaved()

            await mgr.save()

            record = await mgr.task_store.get(task_id)
            runner = _runner_of(mgr, task_id)
            assert record is not None
            assert (record["status"], runner is not None and not runner.done()) == ("running", True)

            release.set()
            await asyncio.wait_for(runner, timeout=2)
            final = await mgr.task_store.get(task_id)
            assert final["status"] == "completed"
        finally:
            await _dispose_manager(mgr)

    @pytest.mark.asyncio
    async def test_running_task_survives_update_scope_and_completes(self, sessions_root, tmp_path):
        mgr = await _make_manager(tmp_path)
        try:
            await mgr.create("s1")
            task_id, release = await _start_long_task(mgr)

            await mgr.update_scope({"enabled": True, "in_scope": ["https://example.com/*"]})

            record = await mgr.task_store.get(task_id)
            runner = _runner_of(mgr, task_id)
            assert record is not None
            assert (record["status"], runner is not None and not runner.done()) == ("running", True)

            release.set()
            await asyncio.wait_for(runner, timeout=2)
            final = await mgr.task_store.get(task_id)
            assert final["status"] == "completed"
        finally:
            await _dispose_manager(mgr)

    @pytest.mark.asyncio
    async def test_running_task_survives_autosave_round_and_completes(
        self, sessions_root, tmp_path, monkeypatch
    ):
        monkeypatch.setattr("pwnproxy.services.session.manager.AUTO_SAVE_INTERVAL", 0.01)
        mgr = await _make_manager(tmp_path)
        try:
            await mgr.create("s1")
            task_id, release = await _start_long_task(mgr)
            mgr.start_auto_save()
            mgr.mark_unsaved()

            # Wait for the auto-save loop to write the session (no fixed long sleeps).
            for _ in range(200):
                if not mgr.has_unsaved_changes:
                    break
                await asyncio.sleep(0.01)
            assert mgr.has_unsaved_changes is False

            record = await mgr.task_store.get(task_id)
            runner = _runner_of(mgr, task_id)
            assert record is not None
            assert (record["status"], runner is not None and not runner.done()) == ("running", True)

            release.set()
            await asyncio.wait_for(runner, timeout=2)
            final = await mgr.task_store.get(task_id)
            assert final["status"] == "completed"
        finally:
            await _dispose_manager(mgr)

    @pytest.mark.asyncio
    async def test_save_keeps_the_same_engines_and_task_store(self, sessions_root, tmp_path):
        mgr = await _make_manager(tmp_path)
        try:
            await mgr.create("s1")
            before = {
                "traffic": mgr.get_traffic_engine(),
                "scanner": mgr.get_scanner_engine(),
                "crawler": mgr.get_crawler_engine(),
                "cartographer": mgr.get_cartographer_engine(),
                "task_store": mgr.task_store,
            }

            await mgr.save()

            after = {
                "traffic": mgr.get_traffic_engine(),
                "scanner": mgr.get_scanner_engine(),
                "crawler": mgr.get_crawler_engine(),
                "cartographer": mgr.get_cartographer_engine(),
                "task_store": mgr.task_store,
            }
            assert after == before
        finally:
            await _dispose_manager(mgr)


class TestLoadStillCancels:
    @pytest.mark.asyncio
    async def test_load_of_another_session_cancels_running_task(self, sessions_root, tmp_path):
        mgr = await _make_manager(tmp_path)
        try:
            await mgr.create("a")
            await mgr.create("b")
            await mgr.load("a")
            task_id, release = await _start_long_task(mgr)
            store_a = mgr.task_store
            runner = _runner_of(mgr, task_id)

            await mgr.load("b")

            assert runner.done() is True
            record = await store_a.get(task_id)
            assert record["status"] == "cancelled"
        finally:
            await _dispose_manager(mgr)


class TestRenameOverApiMovesEverything:
    @pytest.mark.asyncio
    async def test_api_rename_moves_engines_and_save_keeps_working(self, sessions_root, tmp_path):
        from pwnproxy.transport.rest.session import SessionManageRequest, manage_session

        mgr = await _make_manager(tmp_path)
        try:
            await mgr.create("old-name")
            old_dir = sessions_root / "old-name"
            new_dir = sessions_root / "new-name"
            request = SimpleNamespace(
                app=SimpleNamespace(state=SimpleNamespace(session_manager=mgr))
            )
            # The rename of the active session happens entirely inside the
            # manager: it closes the pools itself (Windows cannot move a
            # folder whose SQLite files are open), moves the folder and
            # repoints every engine — no manual dispose, no save() fix-up.
            await manage_session(
                request,
                SessionManageRequest(action="rename", name="old-name", new_name="new-name"),
            )

            assert mgr.active_name == "new-name"
            assert mgr.active_path == new_dir
            assert Path(mgr.get_traffic_engine().url.database) == new_dir / "traffic.db"
            assert Path(mgr.get_scanner_engine().url.database) == new_dir / "scanner_results.db"
            assert Path(mgr.get_crawler_engine().url.database) == new_dir / "crawler.db"
            assert Path(mgr.get_cartographer_engine().url.database) == new_dir / "cartographer.db"
            assert (new_dir / "tasks.db").exists()
            assert not (old_dir / "session.json").exists()

            # A later save writes into the new folder without repointing again.
            await mgr.save()
            assert json.loads((new_dir / "session.json").read_text())["name"] == "new-name"
        finally:
            await _dispose_manager(mgr)


class TestSaveWritesJsonFiles:
    @pytest.mark.asyncio
    async def test_four_json_files_written_and_unsaved_flag_cleared(
        self, sessions_root, tmp_path
    ):
        mgr = await _make_manager(tmp_path)
        try:
            await mgr.create("s1")
            await mgr.update_scope({"enabled": True, "in_scope": ["https://example.com/*"]})
            session_dir = sessions_root / "s1"
            created_at = json.loads((session_dir / "session.json").read_text())["created_at"]
            mgr.mark_unsaved()

            await mgr.save()

            assert mgr.has_unsaved_changes is False
            written = sorted(p.name for p in session_dir.iterdir() if p.suffix == ".json")
            assert written == ["modules.json", "proxy.json", "scope.json", "session.json"]

            # ``save`` keeps the ``created_at`` written at creation: the meta
            # file is rewritten but the creation date never disappears.
            session_meta = json.loads((session_dir / "session.json").read_text())
            assert {k: v for k, v in session_meta.items() if k != "last_modified"} == {
                "name": "s1",
                "created_at": created_at,
                "version": 1,
            }
            assert isinstance(session_meta["last_modified"], str)

            scope_data = json.loads((session_dir / "scope.json").read_text())
            assert scope_data == ScopeConfig(
                {"enabled": True, "in_scope": ["https://example.com/*"]}
            ).to_dict()

            proxy_data = json.loads((session_dir / "proxy.json").read_text())
            assert proxy_data == mgr.proxy_config.to_dict()

            modules_data = json.loads((session_dir / "modules.json").read_text())
            assert modules_data == {"interceptor_enabled": True}
        finally:
            await _dispose_manager(mgr)


class TestPointEnginesFailureIsRetried:
    @pytest.mark.asyncio
    async def test_failed_point_engines_is_retried_by_next_save(
        self, sessions_root, tmp_path, monkeypatch
    ):
        from pwnproxy.services.session import manager as manager_mod

        mgr = await _make_manager(tmp_path)
        try:
            await mgr.create("s1")
            new_dir = sessions_root / "s1-moved"
            mgr._active_path = new_dir

            real_init = manager_mod.TaskStore.init
            calls = {"n": 0}

            async def _flaky_init(self):
                calls["n"] += 1
                if calls["n"] == 1:
                    raise RuntimeError("disk full")
                await real_init(self)

            monkeypatch.setattr(manager_mod.TaskStore, "init", _flaky_init)

            with pytest.raises(RuntimeError, match="disk full"):
                await mgr.save()

            # The failed attempt must not leave the folder marked as pointed:
            # the next save has to run _point_engines again.
            real_point = mgr._point_engines
            point_calls = {"n": 0}

            async def _spy_point(session_path):
                point_calls["n"] += 1
                await real_point(session_path)

            mgr._point_engines = _spy_point

            await mgr.save()

            assert point_calls["n"] == 1
            assert Path(mgr.get_traffic_engine().url.database) == new_dir / "traffic.db"
            assert Path(mgr.get_cartographer_engine().url.database) == new_dir / "cartographer.db"
        finally:
            await _dispose_manager(mgr)


class TestAutoSaveLoop:
    @pytest.mark.asyncio
    async def test_start_auto_save_twice_keeps_one_loop_and_stop_closes_it(self, sessions_root, tmp_path):
        mgr = await _make_manager(tmp_path)
        try:
            mgr.start_auto_save()
            task = mgr._auto_save_task
            mgr.start_auto_save()

            def _autosave_tasks():
                return [
                    t for t in asyncio.all_tasks()
                    if getattr(t.get_coro(), "__name__", "") == "_auto_save_loop"
                ]

            assert mgr._auto_save_task is task
            assert len(_autosave_tasks()) == 1
            assert task.done() is False

            await mgr.stop()

            assert task.done() is True
            assert len(_autosave_tasks()) == 0
        finally:
            await _dispose_manager(mgr)

    @pytest.mark.asyncio
    async def test_autosave_before_a_session_exists_writes_nothing_and_saves_after_create(
        self, sessions_root, tmp_path, monkeypatch
    ):
        monkeypatch.setattr("pwnproxy.services.session.manager.AUTO_SAVE_INTERVAL", 0.01)
        mgr = await _make_manager(tmp_path)
        try:
            mgr.start_auto_save()

            # No active session yet: the loop must not touch the sessions folder.
            await asyncio.sleep(0.05)
            assert list(sessions_root.iterdir()) == []

            await mgr.create("s1")
            mgr.mark_unsaved()
            for _ in range(200):
                if not mgr.has_unsaved_changes:
                    break
                await asyncio.sleep(0.01)

            assert mgr.has_unsaved_changes is False
            assert (sessions_root / "s1" / "session.json").exists()
        finally:
            await _dispose_manager(mgr)

    @pytest.mark.asyncio
    async def test_start_still_starts_the_autosave_loop(self, sessions_root, tmp_path):
        mgr = await _make_manager(tmp_path)
        try:
            await mgr.start()
            assert mgr._auto_save_task is not None
            assert mgr._auto_save_task.done() is False
            await mgr.stop()
            assert mgr._auto_save_task.done() is True
        finally:
            await _dispose_manager(mgr)


class TestCliStartsAutoSave:
    """The startup coroutine of ``pwnproxy start`` must always arm auto-save.

    It has to be a direct statement of ``_run``'s body, never inside an ``if``:
    a process started without a session through the interactive picker that
    creates or loads one later from the Web UI must auto-save too. The loop
    itself does nothing while there is no active session.
    """

    def test_start_command_calls_autosave_unconditionally(self):
        import apps.terminal.cli.start as start_mod

        tree = ast.parse(inspect.getsource(start_mod))
        start_fn = next(
            node
            for node in tree.body
            if isinstance(node, ast.FunctionDef) and node.name == "start"
        )
        run_fn = next(
            node
            for node in ast.walk(start_fn)
            if isinstance(node, ast.AsyncFunctionDef) and node.name == "_run"
        )

        direct_calls = [
            stmt
            for stmt in run_fn.body
            if isinstance(stmt, ast.Expr)
            and isinstance(stmt.value, ast.Call)
            and ast.unparse(stmt.value.func) == "session_manager.start_auto_save"
            and not stmt.value.args
            and not stmt.value.keywords
        ]
        nested_calls = [
            child
            for node in ast.walk(run_fn)
            if isinstance(node, ast.If)
            for child in ast.walk(node)
            if isinstance(child, ast.Call)
            and ast.unparse(child.func) == "session_manager.start_auto_save"
        ]
        assert (len(direct_calls), nested_calls) == (1, [])
