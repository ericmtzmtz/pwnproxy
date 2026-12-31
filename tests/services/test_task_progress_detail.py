"""Live progress detail of a task: in-memory only, cleared on every ending.

``TaskStore.progress_detail`` is the phase + counters a running cartographer
task reports (``GET /tasks/{id}`` → ``progress_detail``). It is NEVER
persisted: it lives in the store's memory, so it is ``None`` after a restart
(another process owns the row) and dropped the moment the task reaches a
terminal state or is deleted, whatever path did it.
"""

from __future__ import annotations

import asyncio

from pwnproxy.services.session.store import TaskStore
from pwnproxy.shared.task_model import TaskRecord, create_task_engine, init_task_db


async def _store(tmp_path) -> TaskStore:
    engine = create_task_engine(str(tmp_path))
    await init_task_db(engine)
    s = TaskStore(engine)
    await s.init()
    return s


async def _running_task(store: TaskStore, config: dict | None = None) -> str:
    task_id = await store.create("cartographer", config or {}, session_name="demo")
    await store.update(task_id, status="running", total=100)
    return task_id


def test_running_task_exposes_its_live_detail(tmp_path):
    async def _run():
        store = await _store(tmp_path)
        task_id = await _running_task(store)
        store.set_progress_detail(task_id, "slicing", 5, 20, 2)

        assert store.progress_detail(task_id) == {
            "phase": "slicing",
            "current": 5,
            "total": 20,
            "cached": 2,
        }
        row = await store.get(task_id)
        assert row is not None and row["progress_detail"] == {
            "phase": "slicing",
            "current": 5,
            "total": 20,
            "cached": 2,
        }

    asyncio.run(_run())


def test_detail_is_none_before_anything_is_reported(tmp_path):
    async def _run():
        store = await _store(tmp_path)
        task_id = await _running_task(store)
        row = await store.get(task_id)
        assert row is not None and row["progress_detail"] is None

    asyncio.run(_run())


def test_cleared_when_the_task_completes(tmp_path):
    async def _run():
        store = await _store(tmp_path)
        task_id = await _running_task(store)
        store.set_progress_detail(task_id, "saving", None, None, None)
        await store.update(task_id, status="completed", progress=100)

        row = await store.get(task_id)
        assert row is not None and row["progress_detail"] is None
        assert store.progress_detail(task_id) is None

    asyncio.run(_run())


def test_cleared_when_the_task_fails(tmp_path):
    async def _run():
        store = await _store(tmp_path)
        task_id = await _running_task(store)
        store.set_progress_detail(task_id, "slicing", 1, 2, 0)
        await store.update(task_id, status="failed", error="boom")

        row = await store.get(task_id)
        assert row is not None and row["progress_detail"] is None

    asyncio.run(_run())


def test_cleared_when_the_task_is_cancelled(tmp_path):
    async def _run():
        store = await _store(tmp_path)
        task_id = await _running_task(store)
        store.set_progress_detail(task_id, "slicing", 1, 2, 0)
        await store.cancel(task_id)

        row = await store.get(task_id)
        assert row is not None and row["progress_detail"] is None

    asyncio.run(_run())


def test_cleared_when_the_task_is_deleted(tmp_path):
    async def _run():
        store = await _store(tmp_path)
        task_id = await _running_task(store)
        store.set_progress_detail(task_id, "slicing", 1, 2, 0)
        assert await store.delete(task_id) is True

        assert store.progress_detail(task_id) is None
        assert await store.get(task_id) is None

    asyncio.run(_run())


def test_list_carries_the_detail_of_a_running_task(tmp_path):
    async def _run():
        store = await _store(tmp_path)
        task_id = await _running_task(store)
        store.set_progress_detail(task_id, "manifest", None, None, None)

        rows = await store.list(task_type="cartographer")
        assert [r["progress_detail"] for r in rows] == [
            {"phase": "manifest", "current": None, "total": None, "cached": None}
        ]

    asyncio.run(_run())


def test_never_persisted_so_a_fresh_store_answers_none(tmp_path):
    async def _run():
        engine = create_task_engine(str(tmp_path))
        await init_task_db(engine)
        first = TaskStore(engine)
        await first.init()
        task_id = await _running_task(first)
        first.set_progress_detail(task_id, "slicing", 3, 4, 1)
        assert first.progress_detail(task_id) is not None

        # A second store over the same database is "another process / restart":
        # the row is there, the in-memory detail is not.
        second = TaskStore(engine)
        await second.init()
        row = await second.get(task_id)
        assert row is not None
        assert row["progress_detail"] is None
        await engine.dispose()

    asyncio.run(_run())


def test_cancel_all_drops_every_live_detail(tmp_path):
    async def _run():
        store = await _store(tmp_path)
        task_id = await _running_task(store)
        store.set_progress_detail(task_id, "slicing", 1, 2, 0)

        await store.cancel_all()

        assert store.progress_detail(task_id) is None

    asyncio.run(_run())


def test_detail_does_not_grow_for_finished_tasks(tmp_path):
    async def _run():
        store = await _store(tmp_path)
        # Ten finished runs leave nothing behind in the live map.
        for _ in range(10):
            task_id = await _running_task(store)
            store.set_progress_detail(task_id, "slicing", 1, 2, 0)
            await store.update(task_id, status="completed", progress=100)
        assert store._progress_detail == {}

    asyncio.run(_run())


def test_stale_task_read_by_get_drops_its_detail(tmp_path):
    """A row marked failed as STALE must drop the leftover live detail."""
    from datetime import UTC, datetime, timedelta

    from pwnproxy.services.session.store import STALE_TIMEOUT

    async def _run():
        store = await _store(tmp_path)
        task_id = await _running_task(store)
        store.set_progress_detail(task_id, "slicing", 4, 9, 1)
        # Simulate an abandoned run: created long ago, no runner in this store.
        old = (datetime.now(UTC) - STALE_TIMEOUT - timedelta(minutes=1)).isoformat()
        async with store._session_factory() as s:
            record = await s.get(TaskRecord, task_id)
            record.created_at = old
            await s.commit()

        row = await store.get(task_id)
        assert row is not None
        assert (row["status"], row["progress_detail"], row["error"]) == (
            "failed",
            None,
            "Stale — task timed out",
        )
        assert store._progress_detail == {}

    asyncio.run(_run())


def test_stale_task_read_by_list_drops_its_detail(tmp_path):
    from datetime import UTC, datetime, timedelta

    from pwnproxy.services.session.store import STALE_TIMEOUT

    async def _run():
        store = await _store(tmp_path)
        task_id = await _running_task(store)
        store.set_progress_detail(task_id, "slicing", 4, 9, 1)
        old = (datetime.now(UTC) - STALE_TIMEOUT - timedelta(minutes=1)).isoformat()
        async with store._session_factory() as s:
            record = await s.get(TaskRecord, task_id)
            record.created_at = old
            await s.commit()

        rows = await store.list(task_type="cartographer")
        assert [(r["id"], r["status"], r["progress_detail"]) for r in rows] == [
            (task_id, "failed", None)
        ]
        assert store._progress_detail == {}

    asyncio.run(_run())


def test_a_terminal_row_never_returns_a_leftover_detail(tmp_path):
    """The single gate: even if a detail was written for a terminal row (a
    late report), get/list never return it and drop it."""
    async def _run():
        store = await _store(tmp_path)
        task_id = await _running_task(store)
        await store.update(task_id, status="cancelled")
        # Simulate a late report landing after the terminal transition.
        store._progress_detail[task_id] = {
            "phase": "slicing",
            "current": 1,
            "total": 2,
            "cached": 0,
        }
        row = await store.get(task_id)
        assert row is not None and row["progress_detail"] is None
        assert store.progress_detail(task_id) is None, "the gate must drop the entry too"
        rows = await store.list(task_type="cartographer")
        assert [r["progress_detail"] for r in rows] == [None]
        assert store._progress_detail == {}

    asyncio.run(_run())
