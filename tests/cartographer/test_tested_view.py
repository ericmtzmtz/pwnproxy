"""The published "tested" signal: pairing rules and read-side plumbing.

Values come from the contract, never
from what the code happens to return: a traffic row joins an annotation by
exact key, a JS-only mention follows the product matcher, ``UNKNOWN`` annotations
match any method, and the aggregate reports tools in publishing order with
the newest send deciding the status. The async part runs the REAL loaders
against real sqlite files under ``tmp_path`` — nothing touches the user's
``~/.pwnproxy``.
"""

from __future__ import annotations

import asyncio
import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from pwnproxy.services.cartographer.merge import MergeRecord
from pwnproxy.services.cartographer.route_tests import (
    RouteTestRecorder,
    create_route_test_tables,
)
from pwnproxy.services.cartographer.tested_view import (
    ProbeSignal,
    RecordedRouteTest,
    load_tested_meta,
    load_tested_rows,
    pair_tested,
    resolve_tested_overlay,
)

TS_A = "2026-01-01T00:00:00+00:00"
TS_B = "2026-01-02T00:00:00+00:00"


def _row(
    *,
    method: str = "GET",
    host: str = "api.test",
    path: str = "/x",
    operation_key: str = "",
    evidence: str | None = "confirmed",
    statuses: list[int] | None = None,
    candidate_hosts: list[str] | None = None,
    host_source: str = "literal",
    in_js: bool = False,
) -> dict[str, Any]:
    """One view row's data dict with the fields the pairing reads."""
    return {
        "method": method,
        "host": host,
        "path_template": path,
        "operation_key": operation_key,
        "evidence": evidence,
        "in_js": in_js,
        "observed_statuses": statuses or [],
        "candidate_hosts": candidate_hosts,
        "host_source": host_source,
    }


def _mention(**kwargs: Any) -> dict[str, Any]:
    """A JS-only row: evidence ``none``, mentioned by a script."""
    kwargs.setdefault("evidence", "none")
    kwargs.setdefault("in_js", True)
    return _row(**kwargs)


def _rec(
    tool: str = "scan",
    method: str = "GET",
    host: str = "api.test",
    path: str = "/x",
    operation_key: str = "",
    count: int = 1,
    status: int = 200,
    last_at: str = TS_A,
) -> RecordedRouteTest:
    return RecordedRouteTest(
        host=host,
        method=method,
        path_template=path,
        operation_key=operation_key,
        tool=tool,
        request_count=count,
        last_status=status,
        first_at=last_at,
        last_at=last_at,
    )


class TestTrafficRowsJoinByExactKey:
    def test_tested_post_does_not_mark_the_get_row(self):
        rows = [_row(method="GET"), _row(method="POST")]
        recorded = [_rec(method="POST", status=201)]
        signals = pair_tested(rows, recorded)
        assert signals[0] is None
        assert signals[1] == _sig(tools=("scan",), count=1, status=201, at=TS_A)

    def test_graphql_operations_are_isolated(self):
        """Probing ONE /graphql operation marks ITS row only."""
        rows = [
            _row(method="POST", path="/graphql", operation_key="GetUser"),
            _row(method="POST", path="/graphql", operation_key="ListPosts"),
        ]
        recorded = [_rec(tool="repeater", method="POST", path="/graphql", operation_key="GetUser")]
        signals = pair_tested(rows, recorded)
        assert signals[0] == _sig(tools=("repeater",), count=1, status=200, at=TS_A)
        assert signals[1] is None

    def test_operation_compares_by_its_last_dotted_part(self):
        """The slicer publishes ``sessions.signIn``, the extractor keeps
        ``signIn``: the tails compare equal and the row is marked."""
        rows = [_row(method="POST", path="/~backend/v3/sessions", operation_key="sessions.signIn")]
        recorded = [_rec(tool="repeater", method="POST", path="/~backend/v3/sessions", operation_key="signIn")]
        assert pair_tested(rows, recorded)[0] == _sig(tools=("repeater",), count=1, status=200, at=TS_A)

    def test_unknown_annotation_matches_any_method(self):
        rows = [_row(method="GET"), _row(method="POST"), _row(method="DELETE")]
        recorded = [_rec(method="UNKNOWN", status=200)]
        signals = pair_tested(rows, recorded)
        assert [s is not None for s in signals] == [True, True, True]

    def test_old_format_row_derives_its_evidence_from_statuses(self):
        """NULL evidence (old run): statuses [200] make it a traffic row."""
        rows = [_row(evidence=None, statuses=[200])]
        recorded = [_rec()]
        assert pair_tested(rows, recorded)[0] == _sig(tools=("scan",), count=1, status=200, at=TS_A)

    def test_nothing_recorded_leaves_every_row_null(self):
        rows = [_row(), _mention(path="/y")]
        assert pair_tested(rows, []) == [None, None]


class TestMentionRowsFollowTheMatcher:
    def test_mention_with_param_tested_with_an_id_is_marked(self):
        rows = [_mention(method="GET", path="/users/{param}/settings")]
        recorded = [_rec(path="/users/{id}/settings", status=200)]
        assert pair_tested(rows, recorded)[0] == _sig(tools=("scan",), count=1, status=200, at=TS_A)

    def test_a_404_on_a_foreign_host_marks_no_mention(self):
        rows = [_mention(host="api.test", path="/users/me/settings", host_source="literal")]
        recorded = [_rec(host="other.test", path="/users/me/settings", status=404)]
        assert pair_tested(rows, recorded)[0] is None

    def test_page_source_mention_joins_a_confirmed_foreign_route(self):
        rows = [
            _mention(path="/users/me/settings", host_source="page"),
        ]
        confirmed = [_rec(host="other.test", path="/users/me/settings", status=200)]
        denied = [_rec(host="other.test", path="/users/me/settings", status=404)]
        assert pair_tested(rows, confirmed)[0] is not None
        assert pair_tested(rows, denied)[0] is None

    def test_the_literal_mention_keeps_its_untested_route(self):
        """Specificity: the traffic of ``/users/123/settings`` confirms
        the ``{param}`` mention, NOT the literal one (no false trail)."""
        rows = [
            _mention(method="GET", path="/users/me/settings"),
            _mention(method="GET", path="/users/{param}/settings"),
        ]
        recorded = [_rec(path="/users/{id}/settings", status=200)]
        signals = pair_tested(rows, recorded)
        assert signals[0] is None
        assert signals[1] == _sig(tools=("scan",), count=1, status=200, at=TS_A)

    def test_grouped_mention_uses_its_candidate_hosts(self):
        rows = [
            _mention(
                path="/x/y",
                host="a.test",
                candidate_hosts=["a.test", "b.test"],
            ),
        ]
        on_candidate = [_rec(host="b.test", path="/x/y")]
        elsewhere = [_rec(host="c.test", path="/x/y")]
        assert pair_tested(rows, on_candidate)[0] is not None
        assert pair_tested(rows, elsewhere)[0] is None

    def test_pairing_reads_no_category_or_placement(self):
        """The pair rule itself never looks at category or discards: two
        mentions of the same shape mark identically wherever the view stores
        them (the REAL hiding/discarding guarantee is tested through
        ``CartographerStorage`` in ``tests/api/test_cartographer_tested.py``,
        where rows are genuinely hidden and discarded)."""
        rows = [
            _mention(method="GET", path="/shop/{param}/items", host_source="literal"),
            _mention(
                method="GET",
                path="/shop/me/items",
                host_source="literal",
                # a hidden-category row, as the view stores it
            ),
        ]
        rows[1]["category"] = "third_party"
        recorded = [_rec(path="/shop/{id}/items", status=200)]
        signals = pair_tested(rows, recorded)
        assert signals[0] == _sig(tools=("scan",), count=1, status=200, at=TS_A)
        assert signals[1] is None


class TestAggregateShape:
    def test_tools_publish_in_order_count_sums_and_newest_decides(self):
        rows = [_row(method="GET")]
        recorded = [
            _rec(tool="intruder", status=404, last_at=TS_A, count=1),
            _rec(tool="repeater", status=500, last_at=TS_B, count=2),
            _rec(tool="scan", status=200, last_at=TS_B, count=3),
        ]
        signal = pair_tested(rows, recorded)[0]
        assert signal == _sig(tools=("scan", "repeater", "intruder"), count=6, status=200, at=TS_B)

    def test_last_at_tie_goes_to_the_first_tool_of_the_order(self):
        rows = [_row(method="GET")]
        recorded = [
            _rec(tool="intruder", status=503, last_at=TS_B),
            _rec(tool="repeater", status=429, last_at=TS_B),
            _rec(tool="scan", status=200, last_at=TS_B),
        ]
        signal = pair_tested(rows, recorded)[0]
        assert signal == _sig(tools=("scan", "repeater", "intruder"), count=3, status=200, at=TS_B)

    def test_published_dict_has_exactly_the_contract_fields(self):
        signal = pair_tested([_row()], [_rec(tool="repeater", status=201)])[0]
        assert signal is not None
        assert signal.to_dict() == {
            "tools": ["repeater"],
            "count": 1,
            "last_status": 201,
            "last_at": TS_A,
        }


def _sig(*, tools: tuple[str, ...], count: int, status: int, at: str):
    return ProbeSignal(tools=tools, count=count, last_status=status, last_at=at)


# ---------------------------------------------------------------------------
# Read-side plumbing: real sqlite, real loaders, nothing writes
# ---------------------------------------------------------------------------


async def _engine_for(tmp_path: Path, name: str = "cartographer.db", *, tables: bool = True):
    engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / name).as_posix()}")
    if tables:
        await create_route_test_tables(engine)
    return engine


def _dump(db_path: Path) -> str:
    con = sqlite3.connect(db_path)
    try:
        return "\n".join(con.iterdump())
    finally:
        con.close()


class TestProbeMetaAndRows:
    @pytest.mark.asyncio
    async def test_reads_rows_and_meta(self, tmp_path):
        engine = await _engine_for(tmp_path)
        try:
            rec = RouteTestRecorder(lambda: engine)
            rec.record("scan", "GET", "https://api.test/users/123", 200)
            await rec.flush()
            factory = async_sessionmaker(engine, expire_on_commit=False)
            async with factory() as session:
                meta = await load_tested_meta(session)
                rows = await load_tested_rows(session)
            assert len(rows) == 1
            # The loader publishes RAW database rows (the pairing shapes them
            # in the worker thread): column order is the SELECT's.
            (host, method, path_template, operation_key, tool,
             request_count, last_status, first_at, last_at) = rows[0]
            assert (host, method, path_template, operation_key, tool,
                    request_count, last_status) == (
                "api.test", "GET", "/users/{id}", "", "scan", 1, 200
            )
            # One annotation: first and last are the SAME instant, and it is
            # a real ISO timestamp (the contract's clock, parsed not guessed).
            assert first_at == last_at
            datetime.fromisoformat(first_at)
            assert isinstance(meta.since, str) and datetime.fromisoformat(meta.since)
            assert meta.truncated is False
            assert isinstance(meta.version, int) and meta.version >= 1
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_old_database_without_tables_is_empty_not_an_error(self, tmp_path):
        engine = await _engine_for(tmp_path, tables=False)
        try:
            factory = async_sessionmaker(engine, expire_on_commit=False)
            async with factory() as session:
                meta = await load_tested_meta(session)
                rows = await load_tested_rows(session)
            assert meta.version is None
            assert meta.since is None
            assert meta.truncated is False
            assert rows == ()
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_reading_writes_nothing(self, tmp_path):
        engine = await _engine_for(tmp_path)
        db = tmp_path / "cartographer.db"
        try:
            rec = RouteTestRecorder(lambda: engine)
            rec.record("scan", "GET", "https://api.test/a", 200)
            await rec.flush()
            before = _dump(db)
            factory = async_sessionmaker(engine, expire_on_commit=False)
            async with factory() as session:
                rows = await load_tested_rows(session)
                records = [MergeRecord(data=_row(path="/a"), row_id=1, run_ordinal=0)]
                overlay = await resolve_tested_overlay(engine, ("view-key",), records, session)
            assert overlay.published[(1, 0)] == {
                "tools": ["scan"],
                "count": 1,
                "last_status": 200,
                "last_at": rows[0][8],
            }
            assert _dump(db) == before
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_two_sessions_never_mix(self, tmp_path):
        engine_a = await _engine_for(tmp_path, "a.db")
        engine_b = await _engine_for(tmp_path, "b.db")
        try:
            rec_a = RouteTestRecorder(lambda: engine_a)
            rec_a.record("scan", "GET", "https://a.test/only-a", 200)
            await rec_a.flush()
            rec_b = RouteTestRecorder(lambda: engine_b)
            rec_b.record("scan", "GET", "https://b.test/only-b", 200)
            await rec_b.flush()
            factory_a = async_sessionmaker(engine_a, expire_on_commit=False)
            factory_b = async_sessionmaker(engine_b, expire_on_commit=False)
            async with factory_a() as session_a, factory_b() as session_b:
                rows_a = await load_tested_rows(session_a)
                rows_b = await load_tested_rows(session_b)
            assert {(r[0], r[2]) for r in rows_a} == {("a.test", "/only-a")}
            assert {(r[0], r[2]) for r in rows_b} == {("b.test", "/only-b")}
        finally:
            await engine_a.dispose()
            await engine_b.dispose()


class TestOverlayCache:
    @pytest.mark.asyncio
    async def test_version_pins_the_cached_pairing(self, tmp_path):
        engine = await _engine_for(tmp_path)
        try:
            records = [
                MergeRecord(data=_row(path="/a", method="GET"), row_id=1, run_ordinal=0),
                MergeRecord(data=_row(path="/b", method="GET"), row_id=2, run_ordinal=0),
            ]
            factory = async_sessionmaker(engine, expire_on_commit=False)
            async with factory() as session:
                first = await resolve_tested_overlay(engine, ("vk",), records, session)
            assert first.published == {(1, 0): None, (2, 0): None}
            # Same version: the cached pairing comes back unchanged.
            async with factory() as session:
                again = await resolve_tested_overlay(engine, ("vk",), records, session)
            assert again.published == first.published
            # New annotation -> new version -> next read pairs it.
            rec = RouteTestRecorder(lambda: engine)
            rec.record("scan", "GET", "https://api.test/a", 200)
            await rec.flush()
            async with factory() as session:
                rows = await load_tested_rows(session)
                second = await resolve_tested_overlay(engine, ("vk",), records, session)
            assert second.published[(1, 0)] == {
                "tools": ["scan"],
                "count": 1,
                "last_status": 200,
                "last_at": rows[0][8],
            }
            assert second.published[(2, 0)] is None
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_different_view_keys_do_not_share_overlays(self, tmp_path):
        engine = await _engine_for(tmp_path)
        try:
            rec = RouteTestRecorder(lambda: engine)
            rec.record("scan", "GET", "https://api.test/a", 200)
            await rec.flush()
            records = [MergeRecord(data=_row(path="/a"), row_id=1, run_ordinal=0)]
            factory = async_sessionmaker(engine, expire_on_commit=False)
            async with factory() as session:
                overlay_one = await resolve_tested_overlay(engine, ("key-1",), records, session)
                overlay_two = await resolve_tested_overlay(engine, ("key-2",), records, session)
            assert overlay_one is not overlay_two
            assert overlay_one.published == overlay_two.published
        finally:
            await engine.dispose()


class _RacySession:
    """Wraps a real session and lands ONE write right before *trigger*.

    ``trigger`` names the table of the query that must see the write already
    committed: whatever the read order is, the write falls BETWEEN the meta
    read and the row read of :func:`resolve_tested_overlay`, which is exactly
    the race the loader must survive (it may never pin stale rows under a
    newer version).
    """

    def __init__(self, inner: Any, db_path: Path, trigger_table: str):
        self._inner = inner
        self._db_path = db_path
        self._trigger_table = trigger_table
        self.injected = False

    async def execute(self, statement: Any, *args: Any, **kwargs: Any):
        if not self.injected and self._trigger_table in str(statement):
            self.injected = True
            writer_engine = create_async_engine(
                f"sqlite+aiosqlite:///{self._db_path.as_posix()}"
            )
            try:
                writer = RouteTestRecorder(lambda: writer_engine)
                writer.record("repeater", "GET", "https://api.test/late", 200)
                await writer.flush()
            finally:
                await writer_engine.dispose()
        return await self._inner.execute(statement, *args, **kwargs)


class TestReadRaceAndLaziness:
    @pytest.mark.asyncio
    async def test_write_between_the_two_reads_is_not_pinned_forever(self, tmp_path):
        """A commit landing mid-read must NEVER hide an annotation later.

        The loader reads the record rows and the meta keys. A write committing
        between the two must not leave the cache holding OLD rows pinned
        under the NEW version — the very next read has to see it.
        """
        db_path = tmp_path / "cartographer.db"
        engine = await _engine_for(tmp_path)
        try:
            rec = RouteTestRecorder(lambda: engine)
            rec.record("scan", "GET", "https://api.test/a", 200)
            await rec.flush()
            records = [
                MergeRecord(data=_row(path="/a"), row_id=1, run_ordinal=0),
                MergeRecord(data=_row(path="/late"), row_id=2, run_ordinal=0),
            ]
            factory = async_sessionmaker(engine, expire_on_commit=False)
            async with factory() as session:
                racy = _RacySession(session, db_path, "cartographer_meta")
                await resolve_tested_overlay(engine, ("vk",), records, racy)
            assert racy.injected, "the write never landed mid-read"
            # Whatever THIS read concluded, the NEXT plain read must see the
            # late annotation (the cache must never pin it out forever).
            async with factory() as session:
                second = await resolve_tested_overlay(engine, ("vk",), records, session)
            signal = second.published[(2, 0)]
            assert signal is not None, "the late annotation is hidden forever"
            assert signal["tools"] == ["repeater"]
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_cached_resolve_does_not_read_the_rows_again(self, tmp_path, monkeypatch):
        """With the overlay cached, a read loads NO annotation rows.

        Only the (tiny) meta keys are read every time; the row table is
        touched on a miss alone — that is what keeps a warm read cheap no
        matter how many annotations the session accumulated. The row read
        happens over the pairing task's OWN session, so the counter wraps
        the loader itself instead of the caller's session.
        """
        from pwnproxy.services.cartographer import tested_view

        engine = await _engine_for(tmp_path)
        try:
            rec = RouteTestRecorder(lambda: engine)
            rec.record("scan", "GET", "https://api.test/a", 200)
            await rec.flush()
            records = [MergeRecord(data=_row(path="/a"), row_id=1, run_ordinal=0)]
            real_load = tested_view.load_tested_rows
            calls = {"n": 0}

            async def counted(session):
                calls["n"] += 1
                return await real_load(session)

            monkeypatch.setattr(tested_view, "load_tested_rows", counted)
            factory = async_sessionmaker(engine, expire_on_commit=False)
            async with factory() as session:
                first = await resolve_tested_overlay(engine, ("vk",), records, session)
            assert calls["n"] == 1, "the miss did not read the row table once"
            async with factory() as session:
                second = await resolve_tested_overlay(engine, ("vk",), records, session)
            assert calls["n"] == 1, f"a cached read still loaded rows ({calls['n']} reads)"
            assert second.published == first.published
            assert first.published[(1, 0)] is not None
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_concurrent_resolves_pair_once(self, tmp_path, monkeypatch):
        """Two simultaneous cold reads share ONE pairing, not two."""
        from pwnproxy.services.cartographer import tested_view

        engine = await _engine_for(tmp_path)
        try:
            rec = RouteTestRecorder(lambda: engine)
            rec.record("scan", "GET", "https://api.test/a", 200)
            await rec.flush()
            records = [MergeRecord(data=_row(path="/a"), row_id=1, run_ordinal=0)]
            calls = 0
            original = tested_view.pair_tested

            def counted(rows, recorded):
                nonlocal calls
                calls += 1
                return original(rows, recorded)

            monkeypatch.setattr(tested_view, "pair_tested", counted)
            factory = async_sessionmaker(engine, expire_on_commit=False)

            async def one() -> Any:
                async with factory() as session:
                    return await resolve_tested_overlay(engine, ("vk",), records, session)

            first, second = await asyncio.gather(one(), one())
            assert calls == 1, f"paired {calls} times for two concurrent reads"
            assert first.published == second.published
        finally:
            await engine.dispose()


# ---------------------------------------------------------------------------
# A failed or cancelled pairing must never poison the cache
# ---------------------------------------------------------------------------


def _last_at_of(db_path: Path) -> str:
    """The ``last_at`` the recorder stored (read straight from SQLite)."""
    con = sqlite3.connect(db_path)
    try:
        return con.execute(
            "SELECT last_at FROM cartographer_route_tests LIMIT 1"
        ).fetchone()[0]
    finally:
        con.close()


class TestFailedPairingLeavesTheCache:
    @pytest.mark.asyncio
    async def test_one_locked_read_does_not_break_every_later_read(
        self, tmp_path, monkeypatch, caplog
    ):
        """A single read failure ("database is locked" while a scan writes)
        must NOT stay cached under ``(view key, version)``: whoever waited
        gets the error and the NEXT read pairs again, with its signals. An
        orphaned failure also leaves no "Task exception was never retrieved"
        in the log."""
        from sqlalchemy.exc import OperationalError

        from pwnproxy.services.cartographer import tested_view

        engine = await _engine_for(tmp_path)
        db_path = tmp_path / "cartographer.db"
        try:
            rec = RouteTestRecorder(lambda: engine)
            rec.record("scan", "GET", "https://api.test/a", 200)
            await rec.flush()
            records = [MergeRecord(data=_row(path="/a"), row_id=1, run_ordinal=0)]
            real_load = tested_view.load_tested_rows
            state = {"calls": 0}

            async def flaky(session):
                state["calls"] += 1
                if state["calls"] == 1:
                    raise OperationalError(
                        "SELECT", {}, RuntimeError("database is locked")
                    )
                return await real_load(session)

            monkeypatch.setattr(tested_view, "load_tested_rows", flaky)
            factory = async_sessionmaker(engine, expire_on_commit=False)
            async with factory() as session:
                with pytest.raises(OperationalError):
                    await resolve_tested_overlay(engine, ("vk",), records, session)
            # The failed future left the cache AT THAT MOMENT: the next read
            # tries again instead of replaying the same error forever.
            async with factory() as session:
                second = await resolve_tested_overlay(engine, ("vk",), records, session)
            assert second.published[(1, 0)] == {
                "tools": ["scan"],
                "count": 1,
                "last_status": 200,
                "last_at": _last_at_of(db_path),
            }
            assert "never retrieved" not in caplog.text
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_an_orphaned_failure_is_retired_silently(
        self, tmp_path, monkeypatch, caplog
    ):
        """Every waiter gone and the shared task STILL fails afterwards: the
        failure leaves the cache and is retired without any asyncio warning;
        a later read pairs again."""
        from sqlalchemy.exc import OperationalError

        from pwnproxy.services.cartographer import tested_view

        engine = await _engine_for(tmp_path)
        try:
            rec = RouteTestRecorder(lambda: engine)
            rec.record("scan", "GET", "https://api.test/a", 200)
            await rec.flush()
            records = [MergeRecord(data=_row(path="/a"), row_id=1, run_ordinal=0)]
            real_load = tested_view.load_tested_rows
            started = asyncio.Event()

            async def fail_late(session):
                started.set()
                await asyncio.sleep(0.05)
                raise OperationalError("SELECT", {}, RuntimeError("database is locked"))

            monkeypatch.setattr(tested_view, "load_tested_rows", fail_late)
            factory = async_sessionmaker(engine, expire_on_commit=False)

            async def reader():
                async with factory() as session:
                    return await resolve_tested_overlay(engine, ("vk",), records, session)

            lone = asyncio.create_task(reader())
            await started.wait()
            lone.cancel()  # nobody will ever await the shared task again
            with pytest.raises(asyncio.CancelledError):
                await lone
            await asyncio.sleep(0.1)  # let the orphaned failure land
            assert "never retrieved" not in caplog.text
            # The cache is clean: a fresh read pairs (and succeeds) again.
            monkeypatch.setattr(tested_view, "load_tested_rows", real_load)
            async with factory() as session:
                fresh = await resolve_tested_overlay(engine, ("vk",), records, session)
            assert fresh.published[(1, 0)] is not None
        finally:
            await engine.dispose()


class TestCancelledWaiterKeepsThePairing:
    @pytest.mark.asyncio
    async def test_cancelling_the_sole_reader_does_not_restart_a_healthy_pairing(
        self, tmp_path, monkeypatch
    ):
        """A CANCELLED WAITER alone must NOT touch the cache: the shared
        pairing keeps running healthily for everyone else. The next reader
        JOINES that same pairing — :func:`pair_tested` runs ONCE — and gets
        the signals."""
        from pwnproxy.services.cartographer import tested_view

        engine = await _engine_for(tmp_path)
        try:
            rec = RouteTestRecorder(lambda: engine)
            rec.record("scan", "GET", "https://api.test/a", 200)
            await rec.flush()
            records = [MergeRecord(data=_row(path="/a"), row_id=1, run_ordinal=0)]
            calls = {"n": 0}
            real_pair = tested_view.pair_tested

            def counted(rows, recorded):
                calls["n"] += 1
                return real_pair(rows, recorded)

            monkeypatch.setattr(tested_view, "pair_tested", counted)
            real_load = tested_view.load_tested_rows
            started = asyncio.Event()
            release = asyncio.Event()

            async def slow(session):
                started.set()
                await release.wait()
                return await real_load(session)

            monkeypatch.setattr(tested_view, "load_tested_rows", slow)
            factory = async_sessionmaker(engine, expire_on_commit=False)

            async def reader():
                async with factory() as session:
                    return await resolve_tested_overlay(engine, ("vk",), records, session)

            first = asyncio.create_task(reader())
            await asyncio.wait_for(started.wait(), timeout=5)
            first.cancel()
            with pytest.raises(asyncio.CancelledError):
                await first
            # The pairing task survived its only waiter: a NEW reader joins
            # IT instead of starting a second pairing.
            second = asyncio.create_task(reader())
            release.set()
            overlay = await asyncio.wait_for(second, timeout=5)
            assert overlay.published[(1, 0)] is not None
            assert calls["n"] == 1, f"paired {calls['n']} times: a cancelled waiter threw away a healthy pairing"
        finally:
            await engine.dispose()


class TestSharedPairingOwnsItsSession:
    @pytest.mark.asyncio
    async def test_cancelling_the_first_reader_does_not_leak_its_connection(
        self, tmp_path, monkeypatch, caplog
    ):
        """The shared pairing task opens and closes its OWN session on the
        same engine: the READER's session only ever reads the meta keys, so
        cancelling the first reader mid-read (whose request ends and closes
        ITS session) must not strand a pooled connection nor break the
        second reader, which joins the SAME pairing."""
        from pwnproxy.services.cartographer import tested_view

        engine = await _engine_for(tmp_path)
        try:
            rec = RouteTestRecorder(lambda: engine)
            rec.record("scan", "GET", "https://api.test/a", 200)
            await rec.flush()
            records = [MergeRecord(data=_row(path="/a"), row_id=1, run_ordinal=0)]

            # Every session the READERS hold is recorded: a row-table query
            # over one of them is the shared pairing borrowing a reader.
            sessions: list[_RecordingSession] = []
            inner_factory = async_sessionmaker(engine, expire_on_commit=False)

            class Factory:
                def __call__(self):
                    wrapper = _RecordingSession(inner_factory(), sessions)
                    return wrapper

            factory = Factory()

            real_load = tested_view.load_tested_rows
            started = asyncio.Event()
            release = asyncio.Event()

            async def slow(session):
                started.set()
                await release.wait()
                return await real_load(session)

            monkeypatch.setattr(tested_view, "load_tested_rows", slow)
            # Joining the SAME future happens only after reader B's meta read
            # finished (that is when B looks the cache up): count them.
            real_meta = tested_view.load_tested_meta
            metas = {"n": 0}

            async def counted_meta(session):
                result = await real_meta(session)
                metas["n"] += 1
                return result

            monkeypatch.setattr(tested_view, "load_tested_meta", counted_meta)
            pair_calls = {"n": 0}
            real_pair = tested_view.pair_tested

            def counted_pair(rows, recorded):
                pair_calls["n"] += 1
                return real_pair(rows, recorded)

            monkeypatch.setattr(tested_view, "pair_tested", counted_pair)

            async def reader():
                async with factory() as session:
                    return await resolve_tested_overlay(engine, ("vk",), records, session)

            first = asyncio.create_task(reader())
            await asyncio.wait_for(started.wait(), timeout=5)
            second = asyncio.create_task(reader())
            # Wait for B to FINISH its meta read (sleep(0) does NOT guarantee
            # it joined anything yet).
            for _ in range(500):
                if metas["n"] >= 2:
                    break
                await asyncio.sleep(0.01)
            assert metas["n"] >= 2, "reader B never reached the cache lookup"
            first.cancel()
            release.set()
            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(first, timeout=5)
            overlay = await asyncio.wait_for(second, timeout=5)
            assert overlay.published[(1, 0)] is not None
            assert pair_calls["n"] == 1, f"paired {pair_calls['n']} times: one reader was enough"
            # THE contract: the readers' sessions read the meta ONLY — the
            # pairing read the annotation rows over its own session.
            borrowed = [
                sql
                for session in sessions
                for sql in session.sql
                if "cartographer_route_tests" in sql
            ]
            assert borrowed == [], "the shared pairing borrowed a reader's session"
            # Settle: every connection back in the pool, no cleanup warning.
            for _ in range(100):
                if engine.pool.checkedout() == 0:
                    break
                await asyncio.sleep(0.01)
            assert engine.pool.checkedout() == 0
            assert "non-checked-in" not in caplog.text
        finally:
            await engine.dispose()


class _RecordingSession:
    """Async-context-manager wrapper recording every SQL a session executes
    (delegates everything else to the inner session)."""

    def __init__(self, inner, registry: list):
        self._inner = inner
        self.sql: list[str] = []
        registry.append(self)

    def __getattr__(self, name):
        return getattr(self._inner, name)

    async def __aenter__(self):
        await self._inner.__aenter__()
        return self

    async def __aexit__(self, *exc_info):
        return await self._inner.__aexit__(*exc_info)

    async def execute(self, statement, *args, **kwargs):
        self.sql.append(str(statement))
        return await self._inner.execute(statement, *args, **kwargs)
