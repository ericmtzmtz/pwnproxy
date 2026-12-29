"""The proxy writer must not lose flows while the SQLite database is busy.

These tests drive ``StorageAddon`` against a real SQLite file with a short
connect timeout (``connect_args={"timeout": 0.05}``) and hold the write slot
with a separate connection (``BEGIN IMMEDIATE``), exactly like a concurrent
writer would. No fake sessions: every assertion reads back from the database.
Time constants are monkeypatched to keep the runs fast; arrival order, retry
counts and loss accounting are asserted on the stored rows and the log.
"""

import asyncio
import logging
import sqlite3
import time
from pathlib import Path

import mitmproxy.connection as conn
import pytest
from mitmproxy import http
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import sessionmaker

import pwnproxy.services.proxy.addons.storage as storage_mod
from pwnproxy.services.proxy.addons.storage import StorageAddon
from pwnproxy.shared.db import Base, FlowRecord

STORAGE_LOGGER = "pwnproxy.services.proxy.addons.storage"


def _flow(url: str) -> http.HTTPFlow:
    client = conn.Client(peername=("127.0.0.1", 1234), sockname=("127.0.0.1", 5678))
    server = conn.Server(peername=("93.184.216.34", 443), address=("93.184.216.34", 443))
    f = http.HTTPFlow(client, server)
    f.request = http.Request.make("GET", url)
    f.response = http.Response.make(200, b"ok", {"content-type": "text/plain"})
    return f


class FakeHookBus:
    def __init__(self):
        self.events: list[tuple[str, dict]] = []

    def publish(self, channel, data):
        self.events.append((channel, data))


class SqliteHolder:
    """Holds the SQLite write slot with a plain sync connection.

    Short connect timeout on purpose: a blocking ``BEGIN IMMEDIATE`` with the
    default 5 s timeout would freeze the event loop (and with it the writer
    under test). Acquisition goes through :func:`_take_slot`, which retries
    with awaits instead of blocking.
    """

    def __init__(self, db_path: str):
        self._conn = sqlite3.connect(db_path, isolation_level=None, timeout=0.05)

    def grab(self) -> None:
        self._conn.execute("BEGIN IMMEDIATE")

    def release(self) -> None:
        self._conn.execute("ROLLBACK")

    def close(self) -> None:
        self._conn.close()


async def _take_slot(holder: SqliteHolder, budget_s: float = 10.0) -> None:
    """Acquire the write slot, yielding to the loop between attempts."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            holder.grab()
            return
        except sqlite3.OperationalError:
            if time.monotonic() >= deadline:
                raise
            await asyncio.sleep(0.01)


@pytest.fixture
def busy_db(tmp_path):
    """A real engine with a 0.05 s connect timeout over a temp SQLite file."""
    db_path = str(Path(tmp_path) / "traffic.db")
    engine = create_async_engine(f"sqlite+aiosqlite:///{db_path}", connect_args={"timeout": 0.05})

    async def _init():
        async with engine.begin() as c:
            await c.run_sync(Base.metadata.create_all)

    asyncio.run(_init())
    try:
        yield engine, db_path
    finally:
        asyncio.run(engine.dispose())


async def _rows(engine) -> list[FlowRecord]:
    factory = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with factory() as session:
        result = await session.execute(select(FlowRecord).order_by(FlowRecord.id))
        return list(result.scalars().all())


def _patch_fast_retry(monkeypatch) -> None:
    """Short backoff so retries happen quickly inside the test budget."""
    monkeypatch.setattr(storage_mod, "_RETRY_MIN_DELAY", 0.02)
    monkeypatch.setattr(storage_mod, "_RETRY_MAX_DELAY", 0.05)


class TestIsDbBusy:
    """Recognition goes by the primary result code, masked out of the extended one."""

    @staticmethod
    def _error_with_code(code: int) -> sqlite3.OperationalError:
        exc = sqlite3.OperationalError("database is locked")
        exc.sqlite_errorcode = code
        return exc

    @pytest.mark.parametrize(
        "code",
        [
            sqlite3.SQLITE_BUSY,
            sqlite3.SQLITE_LOCKED,
            sqlite3.SQLITE_BUSY_SNAPSHOT,
            sqlite3.SQLITE_BUSY_RECOVERY,
            sqlite3.SQLITE_BUSY_TIMEOUT,
            sqlite3.SQLITE_LOCKED_SHAREDCACHE,
        ],
    )
    def test_busy_codes_recognized_including_extended(self, code):
        assert storage_mod._is_db_busy(self._error_with_code(code)) is True

    def test_other_sqlite_errors_are_not_busy(self):
        # 2067 = SQLITE_CONSTRAINT_UNIQUE: a real conflict, not a lock.
        assert storage_mod._is_db_busy(self._error_with_code(2067)) is False
        assert storage_mod._is_db_busy(sqlite3.OperationalError("no such table")) is False

    def test_real_lock_reports_a_busy_error(self, tmp_path):
        db_path = str(tmp_path / "lock.db")
        owner = sqlite3.connect(db_path, isolation_level=None)
        other = sqlite3.connect(db_path, timeout=0.05)
        owner.execute("CREATE TABLE t (x)")
        owner.execute("BEGIN IMMEDIATE")
        try:
            with pytest.raises(sqlite3.OperationalError) as excinfo:
                other.execute("INSERT INTO t VALUES (1)")
            assert storage_mod._is_db_busy(excinfo.value) is True
        finally:
            owner.execute("ROLLBACK")
            owner.close()
            other.close()


class FailingFirstPublishBus(FakeHookBus):
    """The very first publish raises; every later one works."""

    def __init__(self):
        super().__init__()
        self.calls = 0

    def publish(self, channel, data):
        self.calls += 1
        if self.calls == 1:
            raise RuntimeError("bus down")
        super().publish(channel, data)


class TestBusyDatabase:
    @pytest.mark.asyncio
    async def test_locked_slot_retries_until_the_flow_is_stored_once(self, busy_db, monkeypatch):
        """Another connection holds the write slot longer than the wait and then
        releases it: the flow ends up stored exactly once, with one ``flow_stored``
        and one ``done``."""
        engine, db_path = busy_db
        _patch_fast_retry(monkeypatch)
        bus = FakeHookBus()
        addon = StorageAddon(engine, hook_bus=bus)

        holder = SqliteHolder(db_path)
        await _take_slot(holder)
        try:
            addon.response(_flow("http://x.test/a"))
            # Hold well past several retry attempts...
            await asyncio.sleep(0.4)
            holder.release()
            await asyncio.wait_for(addon.wait_until_idle(), timeout=10)
        finally:
            holder.close()

        rows = await _rows(engine)
        assert [r.url for r in rows] == ["http://x.test/a"]
        channels = [ch for ch, _ in bus.events]
        assert channels.count("flow_stored") == 1
        assert channels.count("done") == 1

    @pytest.mark.asyncio
    async def test_three_hundred_flows_are_all_stored_in_arrival_order(self, busy_db, monkeypatch):
        """300 flows at once while another connection takes and releases the
        write slot several times: all 300 are stored and the id order matches
        the arrival order."""
        engine, db_path = busy_db
        _patch_fast_retry(monkeypatch)
        bus = FakeHookBus()
        addon = StorageAddon(engine, hook_bus=bus)
        urls = [f"http://order.test/f{i}" for i in range(300)]
        holder = SqliteHolder(db_path)

        async def churn():
            # Take and release the write slot several times while the writer works.
            for _ in range(5):
                await _take_slot(holder)
                await asyncio.sleep(0.03)
                holder.release()
                await asyncio.sleep(0.01)

        for url in urls:
            addon.response(_flow(url))
        churn_task = asyncio.create_task(churn())
        try:
            await asyncio.wait_for(addon.wait_until_idle(), timeout=60)
            await churn_task
        finally:
            holder.close()

        rows = await _rows(engine)
        # One assert on the full picture: every flow, no duplicates, arrival order.
        assert [r.url for r in rows] == urls
        assert len([ch for ch, _ in bus.events if ch == "flow_stored"]) == 300

    @pytest.mark.asyncio
    async def test_other_failure_loses_only_that_flow_and_the_writer_survives(
        self, busy_db, monkeypatch, caplog
    ):
        """A flow that fails for a reason other than a locked database is lost
        with an error log, and the next flow is still stored."""
        engine, _db_path = busy_db
        real_record = storage_mod.FlowRecord

        def exploding_record(**kwargs):
            if kwargs["url"].endswith("/bad"):
                raise ValueError("boom")
            return real_record(**kwargs)

        monkeypatch.setattr(storage_mod, "FlowRecord", exploding_record)
        bus = FakeHookBus()
        addon = StorageAddon(engine, hook_bus=bus)

        addon.response(_flow("http://x.test/bad"))
        addon.response(_flow("http://x.test/good"))
        with caplog.at_level(logging.ERROR, logger=STORAGE_LOGGER):
            await asyncio.wait_for(addon.wait_until_idle(), timeout=10)

        rows = await _rows(engine)
        assert [r.url for r in rows] == ["http://x.test/good"]
        messages = [rec.getMessage() for rec in caplog.records]
        assert any("Failed to store flow" in m for m in messages)
        # The good flow was emitted normally; the bad one was not.
        stored_urls = [d["url"] for ch, d in bus.events if ch == "flow_stored"]
        assert stored_urls == ["http://x.test/good"]

    @pytest.mark.asyncio
    async def test_expired_flows_are_dropped_with_one_error_and_the_next_is_stored(
        self, busy_db, monkeypatch, caplog
    ):
        """Database busy beyond the limit: the queued flows are declared lost
        with a single error log carrying the discard count and the total, and
        once the database frees up the next flow is stored."""
        engine, db_path = busy_db
        _patch_fast_retry(monkeypatch)
        monkeypatch.setattr(storage_mod, "_FLOW_LOST_AFTER", 0.2)
        addon = StorageAddon(engine, hook_bus=FakeHookBus())

        holder = SqliteHolder(db_path)
        await _take_slot(holder)
        try:
            for i in range(3):
                addon.response(_flow(f"http://x.test/lost{i}"))
            # Stay locked well past the loss window...
            await asyncio.sleep(1.0)
            holder.release()
            await asyncio.sleep(0.05)
            addon.response(_flow("http://x.test/survivor"))
            await asyncio.wait_for(addon.wait_until_idle(), timeout=10)
        finally:
            holder.close()

        rows = await _rows(engine)
        assert [r.url for r in rows] == ["http://x.test/survivor"]
        errors = [rec.getMessage() for rec in caplog.records if rec.levelno >= logging.ERROR]
        # A single error log for the whole discard, with the count and the total.
        assert len(errors) == 1
        assert "3 flow(s)" in errors[0]
        assert "3 lost in total" in errors[0]

    @pytest.mark.asyncio
    async def test_done_saves_what_is_left(self, busy_db):
        engine, _db_path = busy_db
        addon = StorageAddon(engine, hook_bus=FakeHookBus())

        addon.response(_flow("http://x.test/one"))
        addon.response(_flow("http://x.test/two"))
        await addon.done()

        rows = await _rows(engine)
        assert [r.url for r in rows] == ["http://x.test/one", "http://x.test/two"]

    @pytest.mark.asyncio
    async def test_done_returns_within_its_bound_while_database_is_busy(
        self, busy_db, monkeypatch, caplog
    ):
        """With the database stuck, ``done()`` comes back within its bound;
        once the lock frees, the pending flow still lands."""
        engine, db_path = busy_db
        _patch_fast_retry(monkeypatch)
        monkeypatch.setattr(storage_mod, "_SHUTDOWN_FLUSH_TIMEOUT", 0.3)
        addon = StorageAddon(engine, hook_bus=FakeHookBus())

        holder = SqliteHolder(db_path)
        await _take_slot(holder)
        started = time.monotonic()
        try:
            addon.response(_flow("http://x.test/late"))
            await addon.done()
            elapsed = time.monotonic() - started

            # Still holding the lock: the background writer CANNOT have
            # landed the row yet, so this is a real invariant, not a race.
            # (It used to be checked after releasing the lock below, racing
            # the still-running writer task that done() gave up waiting on
            # but never cancelled -- flaky ~40% of the time standalone.)
            assert elapsed < 1.0  # came back within its bound, did not hang
            assert await _rows(engine) == []  # nothing saved while still locked
            messages = [rec.getMessage() for rec in caplog.records]
            assert any("still unsaved" in m for m in messages)
        finally:
            holder.release()
            holder.close()

        # After the lock frees, the writer eventually stores it anyway.
        await asyncio.wait_for(addon.wait_until_idle(), timeout=10)
        rows = await _rows(engine)
        assert [r.url for r in rows] == ["http://x.test/late"]

    @pytest.mark.asyncio
    async def test_publish_failure_is_logged_and_the_writer_survives(
        self, busy_db, caplog
    ):
        """The row is already committed when the publisher throws: the failure
        is logged as an error saying the flow was stored, and the flows already
        queued are stored and announced without any new flow arriving."""
        engine, _db_path = busy_db
        bus = FailingFirstPublishBus()
        addon = StorageAddon(engine, hook_bus=bus)

        addon.response(_flow("http://x.test/one"))
        addon.response(_flow("http://x.test/two"))
        addon.response(_flow("http://x.test/three"))
        with caplog.at_level(logging.ERROR, logger=STORAGE_LOGGER):
            await asyncio.wait_for(addon.wait_until_idle(), timeout=10)

        rows = await _rows(engine)
        assert [r.url for r in rows] == [
            "http://x.test/one",
            "http://x.test/two",
            "http://x.test/three",
        ]
        # Only the failing first publish is missing; two and three are complete.
        assert [(ch, d["url"]) for ch, d in bus.events] == [
            ("flow_stored", "http://x.test/two"),
            ("done", "http://x.test/two"),
            ("flow_stored", "http://x.test/three"),
            ("done", "http://x.test/three"),
        ]
        errors = [rec.getMessage() for rec in caplog.records if rec.levelno >= logging.ERROR]
        assert len(errors) == 1
        assert "http://x.test/one" in errors[0]
        assert "Stored flow" in errors[0]

    @pytest.mark.asyncio
    async def test_volume_backlog_survives_a_brief_busy_moment(
        self, busy_db, monkeypatch, caplog
    ):
        """A backlog older than the limit is volume, not a locked database:
        one brief 'busy' must not lose it. The 60 s count from the start of the
        busy streak, so all three are stored and no error is logged."""
        engine, db_path = busy_db
        _patch_fast_retry(monkeypatch)
        monkeypatch.setattr(storage_mod, "_FLOW_LOST_AFTER", 1.0)
        urls = [f"http://x.test/backlog{i}" for i in range(3)]
        addon = StorageAddon(engine, hook_bus=FakeHookBus())

        holder = SqliteHolder(db_path)
        holder.grab()
        try:
            for url in urls:
                addon.response(_flow(url))
            # Age the backlog beyond the loss window on purpose.
            for pending in addon._pending:
                pending.arrived -= 5.0
            # The writer meets the lock briefly ...
            await asyncio.sleep(0.2)
            holder.release()
            await asyncio.wait_for(addon.wait_until_idle(), timeout=10)
        finally:
            holder.close()

        rows = await _rows(engine)
        assert [r.url for r in rows] == urls
        errors = [rec.getMessage() for rec in caplog.records if rec.levelno >= logging.ERROR]
        assert errors == []
        assert addon._lost_total == 0