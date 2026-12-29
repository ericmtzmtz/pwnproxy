"""``POST /sessions/manage`` rename/delete of the ACTIVE session over HTTP.

The regression this file pins (task "renaming a session empties its
map/history", 27-dic-2026): the map/tree/discards/tasks rows of a session
survive a rename of the ACTIVE session. Each session has its own databases;
after the rename the rows still carry the OLD session name, so a read that
filtered by the stored name answered an empty map — the history looked
deleted. Reads never filter by the stored name any more.

The API contract:

* rename/delete of the active session answer ``200`` (nothing else can fail
  silently: the engines are closed inside the call);
* a running task OR an active crawl answers ``409`` with a sentence and
  nothing is cancelled or cut off;
* a filesystem failure answers ``409`` (never ``500``) and the session stays
  usable (a ``save`` right after answers ``200``);
* after deleting the active session every read answers like the startup
  WITHOUT a session (flows ``200 []``, tasks ``503``, cartographer ``409`` —
  never ``500``) and the deleted folder is not recreated;
* bad names answer ``400`` with the validation sentence.

The app runs on ONE event loop (``httpx.ASGITransport``): the test seeds the
session databases and issues the requests against the same engines the routes
use, so nothing crosses event loops.
"""

from __future__ import annotations

import contextlib
from pathlib import Path

import httpx
import pytest
import pytest_asyncio
from sqlalchemy import text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from pwnproxy.services.cartographer.schemas import CartographerRunSummary, EndpointEntry
from pwnproxy.services.cartographer.storage import CartographerStorage, DiscardORM
from pwnproxy.services.session.manager import SessionManager
from pwnproxy.services.session.storage import TokenStorage
from pwnproxy.shared.db import FlowRecord
from pwnproxy.shared.hooks import HookBus
from pwnproxy.transport.rest.app import app

BASE = "/api/v1"

#: The endpoint seeded into the cartographer database: visible in the default
#: view (in-scope category, confirmed by a 200) so the before/after comparison
#: is over real rows, not over an empty map.
PANEL_ENDPOINT = EndpointEntry(
    kind="observed",
    method="GET",
    host="app.acme.example",
    path_template="/api/panel",
    risk="medium",
    category="in_scope",
    host_source="page",
    observed_statuses=[200],
    evidence="confirmed",
)


@pytest.fixture
def api_env(monkeypatch, tmp_path):
    """Temporary sessions root, backup folder and a real SessionManager."""
    root = tmp_path / "sessions"
    root.mkdir()
    monkeypatch.setattr("pwnproxy.services.session.manager.SESSIONS_ROOT", root)
    monkeypatch.setattr(
        "pwnproxy.services.session.manager.LAST_SESSION_FILE", root / ".last_session"
    )
    backups = tmp_path / ".pwnproxy-backup"
    monkeypatch.setenv("PWNPROXY_BACKUP_DIR", str(backups))
    engine_dir = tmp_path / "engines"
    engine_dir.mkdir()
    mgr = SessionManager(
        traffic_engine=create_async_engine(f"sqlite+aiosqlite:///{engine_dir / 'traffic.db'}"),
        scanner_engine=create_async_engine(f"sqlite+aiosqlite:///{engine_dir / 'scanner.db'}"),
        token_storage=TokenStorage(db_path=str(engine_dir / "tokens.db")),
    )
    return root, mgr


@pytest_asyncio.fixture
async def client(api_env, tmp_path, api_token_env):
    """The real app on one loop, with the manager mounted and cleaned up after."""
    _root, mgr = api_env
    app.state.session_manager = mgr
    app.state.hook_bus = HookBus()
    # Deterministic ``GET /tasks`` after a delete: the task store falls back
    # to ``app.state.task_store`` and a test run must not inherit one from
    # another test file (then the answer would be 200 instead of the 503 a
    # session-less manager must produce).
    app.state.task_store = None
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://testserver",
        headers={"Authorization": f"Bearer {api_token_env}"},
        timeout=30.0,
    ) as http:
        try:
            yield http, mgr
        finally:
            for engine in (
                mgr.get_traffic_engine(),
                mgr.get_scanner_engine(),
                mgr.get_crawler_engine(),
                mgr.get_cartographer_engine(),
            ):
                if engine is not None:
                    with contextlib.suppress(Exception):
                        await engine.dispose()
            if mgr.task_store is not None:
                with contextlib.suppress(Exception):
                    await mgr.task_store.dispose()
            with contextlib.suppress(Exception):
                await mgr.get_token_storage().engine.dispose()
            for attribute in ("session_manager", "hook_bus", "task_store"):
                if hasattr(app.state, attribute):
                    delattr(app.state, attribute)


@pytest_asyncio.fixture
async def client_with_root(client, api_env):
    """The ``(http, mgr)`` client plus the temporary sessions root."""
    http, mgr = client
    root, _mgr = api_env
    yield http, mgr, root


async def _create(http: httpx.AsyncClient, name: str) -> None:
    response = await http.post(f"{BASE}/sessions/manage", json={"action": "create", "name": name})
    assert response.status_code == 200, response.text


async def _seed_cartographer(mgr: SessionManager, session_name: str) -> None:
    """One confirmed run + one proposed discard, stored under *session_name*."""
    engine = mgr.get_cartographer_engine()
    storage = CartographerStorage(engine)
    await storage.create_table()
    await storage.save_run(
        CartographerRunSummary(
            run_id="run-1",
            session_id=session_name,
            status="completed",
            started_at="2026-12-27T10:00:00+00:00",
        ),
        endpoints=[PANEL_ENDPOINT],
    )
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with factory() as session:
        session.add(
            DiscardORM(
                host="app.acme.example",
                path_prefix="/api",
                reason="already_tested",
                status="proposed",
                created_by="user",
                created_at="2026-12-27T10:00:00+00:00",
            )
        )
        await session.commit()


async def _seed_task(mgr: SessionManager, session_name: str) -> str:
    task_id = await mgr.task_store.create(
        "repeater", {"raw_request": "GET /api/panel HTTP/1.1\r\n\r\n"}, session_name=session_name
    )
    await mgr.task_store.update(task_id, status="running")
    await mgr.task_store.update(task_id, status="completed", result={"ok": True})
    return task_id


async def _seed_crawl_job(mgr: SessionManager, status: str) -> None:
    """One crawler job row in the session's ``crawler.db`` (the worker's table)."""
    from pwnproxy.services.crawler.storage import JobORM

    engine = mgr.get_crawler_engine()
    async with engine.begin() as conn:
        await conn.run_sync(JobORM.__table__.create)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with factory() as session:
        session.add(JobORM(type="active", status=status, config="{}", stats="{}"))
        await session.commit()


async def _crawl_job_statuses(mgr: SessionManager) -> list[str]:
    """The status of every crawler job row of the active session."""
    from sqlalchemy import select

    from pwnproxy.services.crawler.storage import JobORM

    factory = async_sessionmaker(mgr.get_crawler_engine(), expire_on_commit=False)
    async with factory() as session:
        return list((await session.execute(select(JobORM.status))).scalars().all())


class TestRenameActiveSessionOverHttp:
    @pytest.mark.asyncio
    async def test_map_tree_discards_and_tasks_are_identical_before_and_after(
        self, client
    ):
        http, mgr = client
        await _create(http, "old-name")
        await _seed_cartographer(mgr, "old-name")
        await _seed_task(mgr, "old-name")

        map_before = await http.get(f"{BASE}/cartographer/map", params={"section": "endpoints"})
        tree_before = await http.get(f"{BASE}/cartographer/tree")
        discards_before = await http.get(f"{BASE}/cartographer/discards")
        tasks_before = await http.get(f"{BASE}/tasks")
        assert (
            map_before.status_code,
            tree_before.status_code,
            discards_before.status_code,
            tasks_before.status_code,
        ) == (200, 200, 200, 200)
        # The seeded rows are really there before the rename (the comparison
        # below is over content, not over two empty answers).
        assert map_before.json()["has_run"] is True
        assert discards_before.json()["total"] == 1
        assert tasks_before.json()["total"] == 1

        renamed = await http.post(
            f"{BASE}/sessions/manage",
            json={"action": "rename", "name": "old-name", "new_name": "new-name"},
        )

        map_after = await http.get(f"{BASE}/cartographer/map", params={"section": "endpoints"})
        tree_after = await http.get(f"{BASE}/cartographer/tree")
        discards_after = await http.get(f"{BASE}/cartographer/discards")
        tasks_after = await http.get(f"{BASE}/tasks")

        assert (
            renamed.status_code,
            map_after.status_code,
            map_after.json(),
            tree_after.status_code,
            tree_after.json(),
            discards_after.status_code,
            discards_after.json(),
            tasks_after.status_code,
            tasks_after.json(),
        ) == (
            200,
            200,
            map_before.json(),
            200,
            tree_before.json(),
            200,
            discards_before.json(),
            200,
            tasks_before.json(),
        )

    @pytest.mark.asyncio
    async def test_rows_stored_under_the_old_name_still_show_after_rename(
        self, client
    ):
        """A session renamed BEFORE this process started: the rows in its
        databases still carry the old name and every read shows them."""
        http, mgr = client
        await _create(http, "old-name")
        await _seed_cartographer(mgr, "old-name")

        await http.post(
            f"{BASE}/sessions/manage",
            json={"action": "rename", "name": "old-name", "new_name": "new-name"},
        )
        # The rows were never rewritten: they still carry the old name.
        engine = mgr.get_cartographer_engine()
        factory = async_sessionmaker(engine, expire_on_commit=False)
        async with factory() as session:
            stored = (
                await session.execute(text("SELECT session_id FROM cartographer_runs"))
            ).scalars().all()
        assert stored == ["old-name"]

        after = await http.get(f"{BASE}/cartographer/map", params={"section": "endpoints"})
        assert (after.status_code, after.json()["has_run"]) == (200, True)
        assert [e["path_template"] for e in after.json()["endpoints"]] == ["/api/panel"]

    @pytest.mark.asyncio
    async def test_running_task_answers_409_and_keeps_running(self, client):
        http, mgr = client
        await _create(http, "s1")
        task_id = await mgr.task_store.create("scan", {"url": "http://slow.example/"})
        await mgr.task_store.update(task_id, status="running")

        renamed = await http.post(
            f"{BASE}/sessions/manage",
            json={"action": "rename", "name": "s1", "new_name": "s2"},
        )

        task = await http.get(f"{BASE}/tasks/{task_id}")
        assert (
            renamed.status_code,
            "still running" in renamed.json()["detail"],
            task.json()["status"],
            mgr.active_name,
        ) == (409, True, "running", "s1")

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "body, expected_detail",
        [
            ({"name": "s1", "new_name": ".."}, "Session name cannot be '.' or '..'"),
            ({"name": "s1", "new_name": "CON"}, "Session name cannot be a reserved device name (CON) on Windows"),
            ({"name": "missing", "new_name": "x"}, "Session 'missing' not found"),
        ],
    )
    async def test_bad_names_answer_400(self, client, body, expected_detail):
        http, _mgr = client
        await _create(http, "s1")

        renamed = await http.post(f"{BASE}/sessions/manage", json={"action": "rename", **body})

        assert (renamed.status_code, renamed.json()) == (400, {"detail": expected_detail})

    @pytest.mark.asyncio
    async def test_filesystem_failure_answers_409_and_the_session_stays_usable(
        self, client, monkeypatch
    ):
        http, _mgr = client
        await _create(http, "s1")

        def _blocked(self: Path, target):  # Windows: the move is refused.
            raise PermissionError("the folder is in use by another process")

        with monkeypatch.context() as mp:
            mp.setattr(Path, "rename", _blocked)
            renamed = await http.post(
                f"{BASE}/sessions/manage",
                json={"action": "rename", "name": "s1", "new_name": "s2"},
            )

        active = await http.get(f"{BASE}/sessions/active")
        saved = await http.post(f"{BASE}/sessions/manage", json={"action": "save"})
        assert (
            renamed.status_code,
            active.json()["name"],
            saved.status_code,
        ) == (409, "s1", 200)


class TestDeleteActiveSessionOverHttp:
    @pytest.mark.asyncio
    async def test_delete_with_open_databases_answers_200(self, client):
        http, mgr = client
        await _create(http, "s1")
        factory = async_sessionmaker(mgr.get_traffic_engine(), expire_on_commit=False)
        async with factory() as session:
            session.add(
                FlowRecord(
                    method="GET",
                    url="https://gone.example/x",
                    request_headers={},
                    status_code=200,
                    response_headers={},
                )
            )
            await session.commit()

        deleted = await http.post(
            f"{BASE}/sessions/manage", json={"action": "delete", "name": "s1"}
        )

        active = await http.get(f"{BASE}/sessions/active")
        assert (deleted.status_code, mgr.has_active_session, active.json()["name"]) == (
            200,
            False,
            None,
        )

    @pytest.mark.asyncio
    async def test_failed_final_copy_answers_409_and_keeps_the_session(self, client, monkeypatch):
        http, mgr = client
        await _create(http, "s1")

        def _fail(*args, **kwargs):
            from pwnproxy.services.session.backup import BackupFailedError

            raise BackupFailedError("no space left on the backup folder")

        with monkeypatch.context() as mp:
            mp.setattr("pwnproxy.services.session.manager.backup_session", _fail)
            deleted = await http.post(
                f"{BASE}/sessions/manage", json={"action": "delete", "name": "s1"}
            )

        active = await http.get(f"{BASE}/sessions/active")
        saved = await http.post(f"{BASE}/sessions/manage", json={"action": "save"})
        assert (deleted.status_code, active.json()["name"], saved.status_code) == (
            409,
            "s1",
            200,
        )


class TestDeleteRevisionOverHttp:
    """The deletion review of 27-dic-2026 over HTTP: after deleting the
    ACTIVE session every read answers like the startup WITHOUT a session
    (flows 200 empty, tasks 503, cartographer 409 — never 500), the deleted
    folder is not recreated, and an active crawl refuses the delete."""

    @pytest.mark.asyncio
    async def test_reads_after_delete_answer_like_a_no_session_start(
        self, client_with_root
    ):
        http, mgr, root = client_with_root
        await _create(http, "s1")
        factory = async_sessionmaker(mgr.get_traffic_engine(), expire_on_commit=False)
        async with factory() as session:
            session.add(
                FlowRecord(
                    method="GET",
                    url="https://gone.example/x",
                    request_headers={},
                    status_code=200,
                    response_headers={},
                )
            )
            await session.commit()

        deleted = await http.post(
            f"{BASE}/sessions/manage", json={"action": "delete", "name": "s1"}
        )
        assert deleted.status_code == 200, deleted.text

        flows = await http.get(f"{BASE}/flows")
        tasks = await http.get(f"{BASE}/tasks")
        map_ = await http.get(f"{BASE}/cartographer/map", params={"section": "endpoints"})
        tree = await http.get(f"{BASE}/cartographer/tree")
        active = await http.get(f"{BASE}/sessions/active")

        # The engines are back at the process defaults (the temp home): the
        # flows read answers the empty default table — 200 [], never 500.
        assert (flows.status_code, flows.json()) == (200, [])
        # No task store without a session: the deterministic 503.
        assert (tasks.status_code, tasks.json()["detail"]) == (
            503,
            "Task store not available",
        )
        # The cartographer reads refuse without an active session (409, never 500).
        assert (map_.status_code, tree.status_code) == (409, 409)
        assert active.json()["name"] is None
        # The deleted folder was NOT recreated by any read...
        assert (root / "s1").exists() is False
        # ...and a new session can be created and used right after.
        await _create(http, "s2")
        created = await http.get(f"{BASE}/sessions/active")
        assert created.json()["name"] == "s2"
        assert (root / "s2").is_dir()

    @pytest.mark.asyncio
    async def test_active_crawl_answers_409_and_the_job_keeps_running(self, client):
        """An active crawl counts as a running task over HTTP: the delete
        answers 409 with the busy sentence and the job is never cut off."""
        http, mgr = client
        await _create(http, "s1")
        await _seed_crawl_job(mgr, "running")

        deleted = await http.post(
            f"{BASE}/sessions/manage", json={"action": "delete", "name": "s1"}
        )

        assert deleted.status_code == 409, deleted.text
        assert "still running" in deleted.json()["detail"]
        assert (
            await _crawl_job_statuses(mgr),
            mgr.active_name,
        ) == (["running"], "s1")