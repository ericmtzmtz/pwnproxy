"""TaskStore state machine: create queued, legal transitions, illegal rejected."""
import asyncio

import pytest

from pwnproxy.services.session.store import TaskStore
from pwnproxy.shared.task_model import create_task_engine, init_task_db


async def _store(tmp_path) -> TaskStore:
    engine = create_task_engine(str(tmp_path))
    await init_task_db(engine)
    s = TaskStore(engine)
    await s.init()
    return s


async def _mk(store, task_type="scan") -> str:
    return await store.create(task_type, {"url": "http://t/"}, session_name="t")


@pytest.mark.asyncio
async def test_create_starts_queued(tmp_path):
    store = await _store(tmp_path)
    try:
        tid = await _mk(store)
        task = await store.get(tid)
        assert task["status"] == "queued"
    finally:
        await store._engine.dispose()


@pytest.mark.asyncio
async def test_queued_to_running_to_completed_legal(tmp_path):
    store = await _store(tmp_path)
    try:
        tid = await _mk(store)
        await store.update(tid, status="running", progress=1, total=1)
        t = await store.get(tid)
        assert t["status"] == "running"
        assert t["progress"] == 1
        await store.update(tid, status="completed")
        t = await store.get(tid)
        assert t["status"] == "completed"
        assert t["completed_at"] is not None
    finally:
        await store._engine.dispose()


@pytest.mark.asyncio
async def test_illegal_completed_to_running_rejected(tmp_path):
    store = await _store(tmp_path)
    try:
        tid = await _mk(store)
        await store.update(tid, status="running")
        await store.update(tid, status="completed")
        # completed is terminal → running must be rejected without changing state.
        await store.update(tid, status="running", error="should not apply")
        t = await store.get(tid)
        assert t["status"] == "completed"
        assert t["error"] is None, "illegal transition must not write any fields"
    finally:
        await store._engine.dispose()


@pytest.mark.asyncio
async def test_running_to_cancelled_legal(tmp_path):
    store = await _store(tmp_path)
    try:
        tid = await _mk(store)
        await store.update(tid, status="running")
        ok = await store.cancel(tid)
        assert ok is True
        t = await store.get(tid)
        assert t["status"] == "cancelled"
    finally:
        await store._engine.dispose()


@pytest.mark.asyncio
async def test_queued_to_cancelled_legal(tmp_path):
    store = await _store(tmp_path)
    try:
        tid = await _mk(store)
        ok = await store.cancel(tid)
        assert ok is True
        t = await store.get(tid)
        assert t["status"] == "cancelled"
    finally:
        await store._engine.dispose()


@pytest.mark.asyncio
async def test_completed_cannot_be_cancelled(tmp_path):
    store = await _store(tmp_path)
    try:
        tid = await _mk(store)
        await store.update(tid, status="running")
        await store.update(tid, status="completed")
        ok = await store.cancel(tid)
        assert ok is True  # task exists; cancel is a no-op on terminal
        t = await store.get(tid)
        assert t["status"] == "completed"
    finally:
        await store._engine.dispose()


@pytest.mark.asyncio
async def test_transition_table(tmp_path):
    from pwnproxy.services.session.store import _task_transition_legal
    assert _task_transition_legal("queued", "failed") is True
    assert _task_transition_legal("running", "failed") is True
    assert _task_transition_legal("queued", "completed") is False
    assert _task_transition_legal("completed", "running") is False
    assert _task_transition_legal("failed", "cancelled") is False
    assert _task_transition_legal("running", "cancelled") is True
    assert _task_transition_legal("queued", "running") is True


@pytest.mark.asyncio
async def test_progress_update_without_status_ok(tmp_path):
    store = await _store(tmp_path)
    try:
        tid = await _mk(store)
        await store.update(tid, status="running", progress=10, total=100)
        # progress-only update keeps status unchanged and stays legal (no-op state)
        await store.update(tid, progress=25)
        t = await store.get(tid)
        assert t["status"] == "running"
        assert t["progress"] == 25
    finally:
        await store._engine.dispose()


# ── cancel_all waits (bounded) for cancelled runners to finish cleanup ──────


@pytest.mark.asyncio
async def test_cancel_all_waits_for_slow_cleanup(tmp_path):
    store = await _store(tmp_path)
    try:
        tid = await _mk(store)
        await store.update(tid, status="running")
        cleaned = asyncio.Event()

        async def slow_cleanup():
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                await asyncio.sleep(0.3)
                cleaned.set()
                raise

        store.track(tid, slow_cleanup())
        await asyncio.sleep(0.05)  # let it reach the wait
        await store.cancel_all()
        # With the old fire-and-forget cancel this was still unset here:
        # the runner's cleanup was still sleeping while cancel_all returned.
        assert cleaned.is_set()
        t = await store.get(tid)
        assert t["status"] == "cancelled"
    finally:
        await store._engine.dispose()


@pytest.mark.asyncio
async def test_cancel_all_does_not_hang_on_a_task_ignoring_cancellation(tmp_path, monkeypatch):
    import pwnproxy.services.session.store as store_module

    monkeypatch.setattr(store_module, "CANCEL_ALL_WAIT_S", 0.3)
    store = await _store(tmp_path)
    try:
        tid = await _mk(store)
        await store.update(tid, status="running")
        stubborn_done = asyncio.Event()

        async def stubborn():
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                pass  # ignore the cancellation request
            await asyncio.sleep(2.0)
            stubborn_done.set()

        store.track(tid, stubborn())
        await asyncio.sleep(0.05)
        loop = asyncio.get_running_loop()
        started = loop.time()
        await store.cancel_all()
        elapsed = loop.time() - started
        assert elapsed < 1.5  # gave up after the wait bound, not the 2 s cleanup
        assert not stubborn_done.is_set()
        t = await store.get(tid)
        assert t["status"] == "cancelled"
        # Let the stubborn task actually finish so nothing leaks past dispose.
        await asyncio.wait_for(stubborn_done.wait(), timeout=5)
    finally:
        await store._engine.dispose()


@pytest.mark.asyncio
async def test_cancel_all_one_tasks_failure_does_not_stop_the_rest(tmp_path):
    store = await _store(tmp_path)
    try:
        bad = await _mk(store)
        good = await _mk(store)
        await store.update(bad, status="running")
        await store.update(good, status="running")
        good_cleaned = asyncio.Event()

        async def bad_cleanup():
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                raise RuntimeError("cleanup boom")

        async def good_cleanup():
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                await asyncio.sleep(0.1)
                good_cleaned.set()
                raise

        store.track(bad, bad_cleanup())
        store.track(good, good_cleanup())
        await asyncio.sleep(0.05)
        await store.cancel_all()  # must not raise
        assert good_cleaned.is_set()
        assert (await store.get(bad))["status"] == "cancelled"
        assert (await store.get(good))["status"] == "cancelled"
    finally:
        await store._engine.dispose()


@pytest.mark.asyncio
async def test_cancel_all_from_inside_a_tracked_task_does_not_wait_on_itself(tmp_path):
    store = await _store(tmp_path)
    try:
        caller_id = await _mk(store, "caller")
        victim_id = await _mk(store, "victim")
        await store.update(caller_id, status="running")
        await store.update(victim_id, status="running")
        victim_cleaned = asyncio.Event()
        caller_done = asyncio.Event()

        async def victim():
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                victim_cleaned.set()
                raise

        async def caller():
            await store.cancel_all()
            caller_done.set()

        store.track(victim_id, victim())
        store.track(caller_id, caller())
        # Waiting on itself here would deadlock (cancel_all never returns).
        await asyncio.wait_for(caller_done.wait(), timeout=5)
        assert victim_cleaned.is_set()
        assert (await store.get(victim_id))["status"] == "cancelled"
    finally:
        await store._engine.dispose()
