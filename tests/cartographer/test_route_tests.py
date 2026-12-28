"""Route-test recording: what the cartographer's "tested" signal accumulates.

The contract: one row per ``(host, method, path_template, operation_key,
tool)`` in the session's ``cartographer.db``, fed by the three
send sites that actually TESTED a route (scan replayer, Repeater, Intruder)
and by nothing else. These tests drive the real recorder against a real
sqlite database and the real engines against captured requests — no mock of
the piece under test.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import sqlite3
import sys
import threading
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import httpx
import pytest
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.services.cartographer import route_tests
from pwnproxy.services.cartographer.route_tests import (
    RouteTestRecorder,
    create_route_test_tables,
    flush_route_tests,
    install_route_tests_sink,
    shutdown_route_tests,
)
from pwnproxy.shared.tested_routes import get_sink, record_tested, set_sink

GRAPHQL_BODY = '{"operationName":"GetUser","query":"query GetUser {user{id}}"}'


def _rows(db_path: Path) -> list[tuple]:
    """Every route-test row as tuples, ordered for stable comparison."""
    con = sqlite3.connect(db_path)
    try:
        return con.execute(
            "SELECT host, method, path_template, operation_key, tool,"
            " request_count, last_status FROM cartographer_route_tests"
            " ORDER BY tool, method, host, operation_key"
        ).fetchall()
    finally:
        con.close()


def _meta(db_path: Path) -> dict[str, str]:
    con = sqlite3.connect(db_path)
    try:
        return dict(con.execute("SELECT key, value FROM cartographer_meta"))
    finally:
        con.close()


def _dump(db_path: Path) -> str:
    con = sqlite3.connect(db_path)
    try:
        return "\n".join(con.iterdump())
    finally:
        con.close()


async def _engine_for(tmp_path: Path, name: str = "cartographer.db", **kwargs):
    """A fresh session-shaped database with the route-test tables created."""
    db = tmp_path / name
    engine = create_async_engine(f"sqlite+aiosqlite:///{db}", **kwargs)
    await create_route_test_tables(engine)
    return engine, db


class AsyncIterator:
    """Minimal async iterator over a fixed list (the intruder's shape)."""

    def __init__(self, items):
        self._items = items

    def __aiter__(self):
        return self._iterate()

    async def _iterate(self):
        for item in self._items:
            yield item


@pytest.fixture
def unwire():
    """Guarantee no sink leaks between tests, whatever they installed."""
    yield
    set_sink(None)


# ---------------------------------------------------------------------------
# The recorder against a real database: what one annotation becomes
# ---------------------------------------------------------------------------


class TestRouteIdentity:
    @pytest.mark.asyncio
    async def test_same_route_different_ids_is_one_row(self, tmp_path, unwire):
        """Two ids of the same route sum into ONE row: the route is the identity."""
        engine, db = await _engine_for(tmp_path)
        rec = install_route_tests_sink(lambda: engine)
        try:
            rec.record("scan", "GET", "https://api.test/users/123/posts", 200)
            rec.record("scan", "GET", "https://api.test/users/456/posts", 404)
            await rec.flush()
            assert (_rows(db), rec.pending_count) == (
                [("api.test", "GET", "/users/{id}/posts", "", "scan", 2, 404)],
                0,
            )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_different_method_is_a_distinct_row(self, tmp_path, unwire):
        engine, db = await _engine_for(tmp_path)
        rec = install_route_tests_sink(lambda: engine)
        try:
            rec.record("scan", "GET", "https://api.test/users/123/posts", 200)
            rec.record("scan", "POST", "https://api.test/users/123/posts", 201)
            await rec.flush()
            assert _rows(db) == [
                ("api.test", "GET", "/users/{id}/posts", "", "scan", 1, 200),
                ("api.test", "POST", "/users/{id}/posts", "", "scan", 1, 201),
            ]
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_graphql_operations_are_separate_rows(self, tmp_path, unwire):
        """One /graphql route probed twice with two operations: two rows,
        each keyed by its operationName (the body never reaches the db)."""
        engine, db = await _engine_for(tmp_path)
        rec = install_route_tests_sink(lambda: engine)
        try:
            rec.record("repeater", "POST", "https://api.test/graphql", 200, body=GRAPHQL_BODY)
            other = GRAPHQL_BODY.replace("GetUser", "ListPosts")
            rec.record("repeater", "POST", "https://api.test/graphql", 200, body=other)
            await rec.flush()
            assert _rows(db) == [
                ("api.test", "POST", "/graphql", "GetUser", "repeater", 1, 200),
                ("api.test", "POST", "/graphql", "ListPosts", "repeater", 1, 200),
            ]
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_tool_is_part_of_the_identity(self, tmp_path, unwire):
        """The same route probed by two tools keeps two rows."""
        engine, db = await _engine_for(tmp_path)
        rec = install_route_tests_sink(lambda: engine)
        try:
            rec.record("scan", "GET", "https://api.test/a", 200)
            rec.record("repeater", "GET", "https://api.test/a", 200)
            await rec.flush()
            assert [(row[4], row[5]) for row in _rows(db)] == [("repeater", 1), ("scan", 1)]
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_host_shape_matches_traffic_rows(self, tmp_path, unwire):
        """Default port dropped, non-default kept: the host form is the very
        one the traffic rows carry, so pairing needs no re-normalization."""
        engine, db = await _engine_for(tmp_path)
        rec = install_route_tests_sink(lambda: engine)
        try:
            rec.record("scan", "GET", "https://api.test:443/x?a=secret-token", 200)
            rec.record("scan", "GET", "https://api.test:8443/x", 200)
            rec.record("scan", "GET", "http://api.test/y", 200)
            await rec.flush()
            assert _rows(db) == [
                ("api.test", "GET", "/x", "", "scan", 1, 200),
                ("api.test", "GET", "/y", "", "scan", 1, 200),
                ("api.test:8443", "GET", "/x", "", "scan", 1, 200),
            ]
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_no_query_or_secret_ever_lands_in_the_db(self, tmp_path, unwire):
        engine, db = await _engine_for(tmp_path)
        rec = install_route_tests_sink(lambda: engine)
        try:
            rec.record(
                "scan",
                "POST",
                "https://api.test/login?token=s3cr3t&next=/x",
                200,
                body='{"password":"hunter2"}',
            )
            await rec.flush()
            dump = _dump(db)
            assert ("s3cr3t" not in dump, "hunter2" not in dump, "token=" not in dump) == (
                True,
                True,
                True,
            )
            assert _rows(db) == [("api.test", "POST", "/login", "", "scan", 1, 200)]
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_url_without_host_records_nothing(self, tmp_path, unwire):
        engine, db = await _engine_for(tmp_path)
        rec = install_route_tests_sink(lambda: engine)
        try:
            rec.record("scan", "GET", "", 200)
            rec.record("scan", "GET", "not-a-url", 200)
            await rec.flush()
            assert (_rows(db), rec.pending_count) == ([], 0)
        finally:
            await engine.dispose()


# ---------------------------------------------------------------------------
# Recorder mechanics: timing, retries, caps, threads, sessions
# ---------------------------------------------------------------------------


class TestRecorderMechanics:
    @pytest.mark.asyncio
    async def test_first_annotation_schedules_the_write(self, tmp_path, monkeypatch, unwire):
        """No explicit flush: the delay elapses and the rows land anyway."""
        monkeypatch.setattr(route_tests, "FLUSH_DELAY_SECONDS", 0.05)
        engine, db = await _engine_for(tmp_path)
        rec = install_route_tests_sink(lambda: engine)
        try:
            rec.record("scan", "GET", "https://api.test/a", 200)
            assert rec.pending_count == 1
            await asyncio.sleep(0.3)
            assert (_rows(db), rec.pending_count) == (
                [("api.test", "GET", "/a", "", "scan", 1, 200)],
                0,
            )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_recording_from_a_thread_without_a_loop(self, tmp_path, unwire):
        """A worker thread has no event loop: the annotation still accumulates."""
        engine, db = await _engine_for(tmp_path)
        rec = install_route_tests_sink(lambda: engine)
        try:
            thread = threading.Thread(target=rec.record, args=("scan", "GET", "https://api.test/t", 200))
            thread.start()
            thread.join(timeout=5)
            assert rec.pending_count == 1
            await rec.flush()
            assert _rows(db) == [("api.test", "GET", "/t", "", "scan", 1, 200)]
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_locked_database_keeps_pending_and_retries(self, tmp_path, unwire):
        """A busy database: the flush fails, the annotations stay pending,
        the next flush lands them (nothing lost, nothing duplicated)."""
        engine, db = await _engine_for(tmp_path, connect_args={"timeout": 0.2})
        rec = install_route_tests_sink(lambda: engine)
        blocker = sqlite3.connect(db)
        try:
            # An EXCLUSIVE transaction locks the whole database for writers:
            # the recorder's write must fail fast and keep what it had.
            blocker.execute("BEGIN EXCLUSIVE")
            rec.record("scan", "GET", "https://api.test/a", 200)
            await rec.flush()  # must not raise; the write cannot happen
            assert rec.pending_count == 1
            assert _rows(db) == []  # nothing landed while the db was locked
            blocker.commit()
            blocker.close()
            await rec.flush()
            assert (_rows(db), rec.pending_count) == (
                [("api.test", "GET", "/a", "", "scan", 1, 200)],
                0,
            )
        finally:
            with contextlib.suppress(Exception):
                blocker.close()
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_flush_without_an_engine_keeps_pending(self, tmp_path, unwire):
        """No session right now: the annotations wait for the next write."""
        holder: list = [None]
        rec = install_route_tests_sink(lambda: holder[0])
        try:
            rec.record("scan", "GET", "https://api.test/a", 200)
            await rec.flush()
            assert rec.pending_count == 1  # nothing written anywhere, nothing lost
            engine, db = await _engine_for(tmp_path)
            holder[0] = engine
            try:
                await rec.flush()
                assert _rows(db) == [("api.test", "GET", "/a", "", "scan", 1, 200)]
            finally:
                await engine.dispose()
        finally:
            rec.shutdown()

    @pytest.mark.asyncio
    async def test_pending_cap_refuses_new_keys_and_says_so(self, tmp_path, monkeypatch, unwire):
        monkeypatch.setattr(route_tests, "MAX_PENDING_KEYS", 2)
        engine, db = await _engine_for(tmp_path)
        rec = install_route_tests_sink(lambda: engine)
        try:
            rec.record("scan", "GET", "https://api.test/a", 200)
            rec.record("scan", "GET", "https://api.test/b", 200)
            rec.record("scan", "GET", "https://api.test/c", 200)  # refused
            assert rec.pending_count == 2
            await rec.flush()
            assert _rows(db) == [
                ("api.test", "GET", "/a", "", "scan", 1, 200),
                ("api.test", "GET", "/b", "", "scan", 1, 200),
            ]
            assert _meta(db)["tested_truncated"] == "1"
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_session_cap_summing_existing_rows_refusing_new_ones(
        self, tmp_path, monkeypatch, unwire
    ):
        monkeypatch.setattr(route_tests, "MAX_SESSION_ROWS", 2)
        engine, db = await _engine_for(tmp_path)
        rec = install_route_tests_sink(lambda: engine)
        try:
            rec.record("scan", "GET", "https://api.test/a", 200)
            await rec.flush()
            rec.record("scan", "GET", "https://api.test/b", 200)
            await rec.flush()
            rec.record("scan", "GET", "https://api.test/a", 500)  # existing: sums
            rec.record("scan", "GET", "https://api.test/c", 200)  # new: refused
            await rec.flush()
            assert _rows(db) == [
                ("api.test", "GET", "/a", "", "scan", 2, 500),
                ("api.test", "GET", "/b", "", "scan", 1, 200),
            ]
            assert _meta(db)["tested_truncated"] == "1"
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_tested_since_is_set_once_and_never_moves(self, tmp_path, unwire):
        """Creating the tables seeds ``tested_since``; reopening must not move it."""
        engine, db = await _engine_for(tmp_path)
        first = _meta(db)["tested_since"]
        try:
            await create_route_test_tables(engine)  # reopen of the same db
            assert _meta(db)["tested_since"] == first
            assert (_meta(db)["tested_truncated"], _meta(db)["tested_version"]) == ("0", "0")
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_old_session_db_without_tables_gets_them(self, tmp_path, unwire):
        """A database predating route testing grows the tables on load."""
        db = tmp_path / "old.db"
        con = sqlite3.connect(db)
        con.execute("CREATE TABLE unrelated (x INTEGER)")
        con.execute("INSERT INTO unrelated VALUES (7)")
        con.commit()
        con.close()
        engine = create_async_engine(f"sqlite+aiosqlite:///{db}")
        try:
            await create_route_test_tables(engine)
            rec = RouteTestRecorder(lambda: engine)
            rec.record("scan", "GET", "https://api.test/a", 200)
            await rec.flush()
            con = sqlite3.connect(db)
            unrelated = con.execute("SELECT x FROM unrelated").fetchone()
            con.close()
            assert (unrelated[0], _rows(db)) == (7, [("api.test", "GET", "/a", "", "scan", 1, 200)])
            meta = _meta(db)
            assert bool(meta["tested_since"]) and meta["tested_truncated"] == "0"
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_two_sessions_do_not_mix(self, tmp_path, unwire):
        """Each session's annotations land in ITS database only."""
        holder: list = [None]
        rec = install_route_tests_sink(lambda: holder[0])
        engine_a, db_a = await _engine_for(tmp_path, "a.db")
        engine_b, db_b = await _engine_for(tmp_path, "b.db")
        try:
            holder[0] = engine_a
            rec.record("scan", "GET", "https://a.test/x", 200)
            await rec.flush()
            holder[0] = engine_b
            rec.record("scan", "GET", "https://b.test/y", 200)
            await rec.flush()
            assert (_rows(db_a), _rows(db_b)) == (
                [("a.test", "GET", "/x", "", "scan", 1, 200)],
                [("b.test", "GET", "/y", "", "scan", 1, 200)],
            )
        finally:
            rec.shutdown()
            await engine_a.dispose()
            await engine_b.dispose()

    @pytest.mark.asyncio
    async def test_install_unwires_previous_sink_and_shutdown_flushes(self, tmp_path, unwire):
        engine, db = await _engine_for(tmp_path)
        try:
            first = install_route_tests_sink(lambda: None)
            second = install_route_tests_sink(lambda: engine)
            second_sink = second.record
            # Bound methods are fresh objects per access: compare by identity
            # of instance + function (``==``), not object identity.
            assert (get_sink() == second_sink, get_sink() == first.record) == (True, False)
            second.record("scan", "GET", "https://api.test/z", 200)
            await shutdown_route_tests()
            assert (get_sink(), _rows(db)) == (None, [("api.test", "GET", "/z", "", "scan", 1, 200)])
            # A late timer from a previous recorder must not resurrect anything.
            await flush_route_tests()  # no-op: nothing installed anymore
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_flush_module_function_follows_the_installed_sink(self, tmp_path, unwire):
        """The session layer calls ``flush_route_tests()`` without knowing the sink."""
        engine, db = await _engine_for(tmp_path)
        try:
            install_route_tests_sink(lambda: engine)
            record_tested("scan", "GET", "https://api.test/w", 200)
            assert get_sink() is not None
            await flush_route_tests()
            assert _rows(db) == [("api.test", "GET", "/w", "", "scan", 1, 200)]
        finally:
            await engine.dispose()


# ---------------------------------------------------------------------------
# The floor: record_tested never breaks a send
# ---------------------------------------------------------------------------


class TestTestedRoutesFloor:
    def test_without_a_sink_it_is_a_no_op(self):
        set_sink(None)
        assert record_tested("scan", "GET", "https://api.test/a", 200) is None

    def test_a_raising_sink_is_swallowed(self):
        def broken(tool, method, url, status, body):
            raise RuntimeError("boom")

        set_sink(broken)
        assert record_tested("scan", "GET", "https://api.test/a", 200) is None
        set_sink(None)


# ---------------------------------------------------------------------------
# Intruder: describing the marked request
# ---------------------------------------------------------------------------


MARKED_PATH_REQUEST = (
    "POST /users/§123§/posts HTTP/1.1\r\n"
    "Host: api.test\r\n"
    "Content-Type: application/json\r\n"
    "\r\n"
    '{"id": "§123§", "note": "hi"}'
)


class TestDescribeMarkedRequest:
    def test_path_marker_becomes_a_param_segment(self):
        from pwnproxy.services.intruder.parser import describe_marked_request

        target = describe_marked_request(MARKED_PATH_REQUEST)
        assert target is not None and (target.method, target.url, target.body) == (
            "POST",
            "https://api.test/users/{param}/posts",
            '{"id": "123", "note": "hi"}',
        )

    def test_method_marker_leaves_method_unknown(self):
        from pwnproxy.services.intruder.parser import describe_marked_request

        raw = "§GE§T /a HTTP/1.1\r\nHost: api.test\r\n\r\n"
        target = describe_marked_request(raw)
        assert target is not None and target.method == "UNKNOWN"

    def test_host_label_marker_becomes_a_param_label(self):
        from pwnproxy.services.intruder.parser import describe_marked_request

        raw = "GET /a HTTP/1.1\r\nHost: §sub§.api.test:8443\r\n\r\n"
        target = describe_marked_request(raw)
        assert target is not None and target.url == "https://{param}.api.test:8443/a"

    def test_absolute_form_target_uses_its_own_host(self):
        from pwnproxy.services.intruder.parser import describe_marked_request

        raw = "GET https://api.test/§1§/x HTTP/1.1\r\nHost: spoofed.test\r\n\r\n"
        target = describe_marked_request(raw)
        assert target is not None and target.url == "https://api.test/{param}/x"

    def test_forwarded_proto_sets_the_scheme(self):
        from pwnproxy.services.intruder.parser import describe_marked_request

        raw = "GET /a HTTP/1.1\r\nHost: api.test\r\nX-Forwarded-Proto: http\r\n\r\n"
        target = describe_marked_request(raw)
        assert target is not None and target.url == "http://api.test/a"

    def test_no_host_at_all_records_nothing(self):
        from pwnproxy.services.intruder.parser import describe_marked_request

        raw = "GET /a HTTP/1.1\r\nAccept: */*\r\n\r\n"
        assert describe_marked_request(raw) is None

    def test_unreadable_request_line_records_nothing(self):
        from pwnproxy.services.intruder.parser import describe_marked_request

        assert describe_marked_request("") is None
        assert describe_marked_request("GARBAGE") is None
        assert describe_marked_request("* HTTP/1.1\r\nHost: api.test\r\n\r\n") is None


# ---------------------------------------------------------------------------
# Intruder: one annotation per attack, from the marked request
# ---------------------------------------------------------------------------


class _StubClient:
    """httpx-shaped client answering per URL (status + optional delay)."""

    def __init__(self, answers: dict[str, tuple[int, float]]):
        self._answers = answers

    async def request(self, method, url, headers=None, content=None):
        status, delay = self._answers.get(url, (200, 0.0))
        if delay:
            await asyncio.sleep(delay)
        return SimpleNamespace(status_code=status, text="ok", content=b"ok", headers={})


class TestIntruderRecording:
    @pytest.mark.asyncio
    async def test_attack_with_responses_records_once(self):
        calls: list[tuple] = []
        set_sink(lambda tool, method, url, status, body: calls.append((tool, method, url, status, body)))
        from pwnproxy.services.intruder.engine import IntruderEngine

        intruder = IntruderEngine(concurrency=1)
        with mock.patch.object(intruder, "_get_client") as get_client:
            get_client.return_value = _StubClient(
                {"https://api.test/users/1/posts": (200, 0.0), "https://api.test/users/2/posts": (200, 0.0)}
            )
            gen = AsyncIterator([
                ("1", "POST /users/1/posts HTTP/1.1\r\nHost: api.test\r\n\r\n"),
                ("2", "POST /users/2/posts HTTP/1.1\r\nHost: api.test\r\n\r\n"),
            ])
            results = [r async for r in intruder.execute(gen, 2, marked_request=MARKED_PATH_REQUEST)]
        assert len(results) == 2
        assert calls == [
            ("intruder", "POST", "https://api.test/users/{param}/posts", 200, '{"id": "123", "note": "hi"}')
        ]

    @pytest.mark.asyncio
    async def test_without_marked_request_nothing_is_recorded(self):
        calls: list[tuple] = []
        set_sink(lambda *args: calls.append(args))
        from pwnproxy.services.intruder.engine import IntruderEngine

        intruder = IntruderEngine(concurrency=1)
        with mock.patch.object(intruder, "_get_client") as get_client:
            get_client.return_value = _StubClient({})
            gen = AsyncIterator([("1", "POST /users/1/posts HTTP/1.1\r\nHost: api.test\r\n\r\n")])
            results = [r async for r in intruder.execute(gen, 1)]
        assert len(results) == 1
        assert calls == []

    @pytest.mark.asyncio
    async def test_attack_where_every_send_failed_records_nothing(self):
        calls: list[tuple] = []
        set_sink(lambda *args: calls.append(args))
        from pwnproxy.services.intruder.engine import IntruderEngine

        class DeadClient:
            async def request(self, **kwargs):
                raise httpx.ConnectError("refused")

        intruder = IntruderEngine(concurrency=1)
        with mock.patch.object(intruder, "_get_client") as get_client:
            get_client.return_value = DeadClient()
            gen = AsyncIterator([("1", "POST /users/1/posts HTTP/1.1\r\nHost: api.test\r\n\r\n")])
            results = [r async for r in intruder.execute(gen, 1, marked_request=MARKED_PATH_REQUEST)]
        assert [r.error is not None for r in results] == [True]
        assert calls == []

    @pytest.mark.asyncio
    async def test_cancelled_midway_records_what_answered(self):
        """Cancelled after one answered send: the attack still counts, once,
        with the status that arrived."""
        calls: list[tuple] = []
        set_sink(lambda *args: calls.append(args))
        from pwnproxy.services.intruder.engine import IntruderEngine

        intruder = IntruderEngine(concurrency=1)
        with mock.patch.object(intruder, "_get_client") as get_client:
            get_client.return_value = _StubClient(
                {
                    "https://api.test/users/1/posts": (200, 0.0),
                    "https://api.test/users/2/posts": (201, 0.3),
                }
            )
            gen = AsyncIterator([
                ("1", "POST /users/1/posts HTTP/1.1\r\nHost: api.test\r\n\r\n"),
                ("2", "POST /users/2/posts HTTP/1.1\r\nHost: api.test\r\n\r\n"),
            ])
            stream = intruder.execute(gen, 2, marked_request=MARKED_PATH_REQUEST)
            first = await stream.__anext__()  # payload 1 answered fast
            await stream.aclose()  # cancelled midway: the finally records
            await asyncio.sleep(0.4)  # let the pending send finish, quietly
        assert first.status_code == 200
        assert calls == [
            ("intruder", "POST", "https://api.test/users/{param}/posts", 200, '{"id": "123", "note": "hi"}')
        ]


# ---------------------------------------------------------------------------
# Repeater: standard send and raw wire probes
# ---------------------------------------------------------------------------


class TestRepeaterRecording:
    @pytest.mark.asyncio
    async def test_standard_send_records_the_url_httpx_got(self):
        calls: list[tuple] = []
        set_sink(lambda *args: calls.append(args))
        from pwnproxy.services.repeater.engine import RepeaterEngine

        engine = RepeaterEngine()
        response = SimpleNamespace(status_code=200)
        with mock.patch.object(engine, "_get_client") as get_client:
            client = mock.AsyncMock()
            client.request.return_value = response
            get_client.return_value = client
            sent = await engine.send(
                {
                    "method": "POST",
                    "path": "/api/items",
                    "headers": {"Host": "api.test"},
                    "body": '{"a": 1}',
                }
            )
        assert sent is response
        assert calls == [("repeater", "POST", "http://api.test/api/items", 200, '{"a": 1}')]

    @pytest.mark.asyncio
    async def test_raw_probe_uses_the_connection_host_not_the_spoofed_header(self):
        calls: list[tuple] = []
        set_sink(lambda *args: calls.append(args))
        from pwnproxy.services.repeater import engine as repeater_mod
        from pwnproxy.shared.wire import RawWireResponse, RawWireTarget

        target = RawWireTarget(scheme="https", host="real.test", port=8443)
        request = repeater_mod.RawWireRequest(
            raw_bytes=(
                b"GET /secret HTTP/1.1\r\nHost: victim.test\r\nConnection: close\r\n\r\n"
            )
        )

        class StubWire:
            def __init__(self, scope_checker, ssl_insecure=True):
                pass

            async def send_single(self, target_, request_):
                return RawWireResponse(
                    status_code=200, raw_headers=[], body=b"ok", ttfb_ms=1.0, total_ms=2.0
                )

        with mock.patch.object(repeater_mod, "RawHttp1Client", StubWire):
            engine = repeater_mod.RepeaterEngine()
            evidence = await engine.send_raw(target, request, scope_checker=lambda url: True)
        assert evidence["status_code"] == 200
        # Host header says victim.test; the socket went to real.test:8443.
        assert calls == [("repeater", "GET", "https://real.test:8443/secret", 200, None)]

    @pytest.mark.asyncio
    async def test_pair_records_only_the_first_request(self):
        calls: list[tuple] = []
        set_sink(lambda *args: calls.append(args))
        from pwnproxy.services.repeater import engine as repeater_mod
        from pwnproxy.shared.wire import RawWirePairResult, RawWireResponse, RawWireTarget

        target = RawWireTarget(scheme="https", host="api.test", port=443)
        first_req = repeater_mod.RawWireRequest(raw_bytes=b"GET /first HTTP/1.1\r\nHost: api.test\r\n\r\n")
        second_req = repeater_mod.RawWireRequest(raw_bytes=b"GET /second HTTP/1.1\r\nHost: api.test\r\n\r\n")

        answered = RawWireResponse(
            status_code=200, raw_headers=[], body=b"a", ttfb_ms=1.0, total_ms=2.0
        )

        class StubWire:
            def __init__(self, scope_checker, ssl_insecure=True):
                pass

            async def send_pair(self, target_, request_, follow_up, pause_ms=0):
                return RawWirePairResult(first=answered, second=answered, connection_reused=True)

        with mock.patch.object(repeater_mod, "RawHttp1Client", StubWire):
            engine = repeater_mod.RepeaterEngine()
            await engine.send_raw(
                target, first_req, follow_up=second_req, scope_checker=lambda url: True
            )
        assert calls == [("repeater", "GET", "https://api.test/first", 200, None)]

    @pytest.mark.asyncio
    async def test_response_without_status_line_records_nothing(self):
        """A connect timeout returns status None: nothing was tested."""
        calls: list[tuple] = []
        set_sink(lambda *args: calls.append(args))
        from pwnproxy.services.repeater import engine as repeater_mod
        from pwnproxy.shared.wire import RawWireResponse, RawWireTarget

        class StubWire:
            def __init__(self, scope_checker, ssl_insecure=True):
                pass

            async def send_single(self, target_, request_):
                return RawWireResponse(
                    status_code=None, raw_headers=[], body=b"", ttfb_ms=0.0, total_ms=0.0,
                    timed_out_stage="connect",
                )

        target = RawWireTarget(scheme="https", host="api.test", port=443)
        request = repeater_mod.RawWireRequest(raw_bytes=b"GET /x HTTP/1.1\r\nHost: api.test\r\n\r\n")
        with mock.patch.object(repeater_mod, "RawHttp1Client", StubWire):
            engine = repeater_mod.RepeaterEngine()
            await engine.send_raw(target, request, scope_checker=lambda url: True)
        assert calls == []


# ---------------------------------------------------------------------------
# Scan replayer: payload replays count, clean sends do not
# ---------------------------------------------------------------------------


def _point(url: str = "https://t.com/page?q=1") -> object:
    from pwnproxy.shared.scan.params import InjectionPoint

    return InjectionPoint(
        name="q",
        value="1",
        location="query",
        flow_id="f1",
        method="GET",
        url=url,
        host="t.com",
        path="/page",
        original_headers={},
        original_body=None,
    )


class TestScanReplayerRecording:
    @pytest.mark.asyncio
    async def test_answered_payload_replay_records_the_route(self):
        calls: list[tuple] = []
        set_sink(lambda *args: calls.append(args))
        from pwnproxy.shared.scan.replayer import RequestReplayer

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, text="ok")

        replayer = RequestReplayer()
        replaced = replayer._client
        replayer._client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        try:
            resp = await replayer.replay(_point("https://t.com/page?q=1"), "x")
        finally:
            await replayer.close()
            await replaced.aclose()
        assert resp is not None and resp.status_code == 200
        # The point's ORIGINAL url (payload injected inside it aside):
        assert calls == [("scan", "GET", "https://t.com/page?q=1", 200, None)]

    @pytest.mark.asyncio
    async def test_send_without_response_records_nothing(self):
        calls: list[tuple] = []
        set_sink(lambda *args: calls.append(args))
        from pwnproxy.shared.scan.replayer import RequestReplayer

        def handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("refused")

        replayer = RequestReplayer()
        replaced = replayer._client
        replayer._client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        try:
            resp = await replayer.replay(_point(), "x")
        finally:
            await replayer.close()
            await replaced.aclose()
        assert resp is None
        assert calls == []

    @pytest.mark.asyncio
    async def test_clean_send_is_not_a_test(self):
        """send_clean is the baseline probe: it never marks a route tested."""
        calls: list[tuple] = []
        set_sink(lambda *args: calls.append(args))
        from pwnproxy.shared.scan.replayer import RequestReplayer

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, text="ok")

        replayer = RequestReplayer()
        replaced = replayer._client
        replayer._client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        try:
            resp = await replayer.send_clean(_point())
        finally:
            await replayer.close()
            await replaced.aclose()
        assert resp is not None and resp.status_code == 200
        assert calls == []

    @pytest.mark.asyncio
    async def test_a_raising_sink_does_not_break_the_send(self):
        def broken(*args):
            raise RuntimeError("boom")

        set_sink(broken)
        from pwnproxy.shared.scan.replayer import RequestReplayer

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, text="ok")

        replayer = RequestReplayer()
        replaced = replayer._client
        replayer._client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        try:
            resp = await replayer.replay(_point(), "x")
        finally:
            await replayer.close()
            await replaced.aclose()
        assert resp is not None and resp.status_code == 200


# ---------------------------------------------------------------------------
# Session lifecycle: rename/delete/switch with pending annotations
# ---------------------------------------------------------------------------


@pytest.fixture
def sessions_root(monkeypatch, tmp_path):
    root = tmp_path / "sessions"
    root.mkdir()
    monkeypatch.setattr("pwnproxy.services.session.manager.SESSIONS_ROOT", root)
    monkeypatch.setattr(
        "pwnproxy.services.session.manager.LAST_SESSION_FILE", root / ".last_session"
    )
    return root


async def _make_manager(tmp_path: Path):
    from pwnproxy.services.session.manager import SessionManager
    from pwnproxy.services.session.storage import TokenStorage

    return SessionManager(
        traffic_engine=create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'traffic_root.db'}"),
        scanner_engine=create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'scanner_root.db'}"),
        token_storage=TokenStorage(db_path=str(tmp_path / "tokens_root.db")),
    )


async def _dispose_manager(mgr) -> None:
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


class TestSessionLifecycle:
    @pytest.mark.asyncio
    async def test_rename_flushes_pending_into_the_moved_session(
        self, sessions_root, tmp_path, unwire
    ):
        """Pending annotations belong to the session that made them: renaming
        moves the folder (and the flushed rows) together, and the new folder's
        database starts clean."""
        mgr = await _make_manager(tmp_path)
        try:
            await mgr.create("A")
            await mgr.create("B")
            await mgr.load("A")
            rec = install_route_tests_sink(mgr.get_cartographer_engine)
            rec.record("scan", "GET", "https://api.test/renamed-me", 200)
            assert rec.pending_count == 1

            await mgr.rename_session("A", "A2")

            moved = _rows(sessions_root / "A2" / "cartographer.db")
            assert moved == [("api.test", "GET", "/renamed-me", "", "scan", 1, 200)]
            # The old name no longer exists; B untouched.
            assert not (sessions_root / "A").exists()
            await mgr.load("B")
            assert _rows(sessions_root / "B" / "cartographer.db") == []
            assert rec.pending_count == 0
        finally:
            set_sink(None)
            await _dispose_manager(mgr)

    @pytest.mark.asyncio
    async def test_delete_with_pending_flushes_then_removes(
        self, sessions_root, tmp_path, unwire
    ):
        """Deleting a session flushes first (Windows refuses to remove a
        folder with an open database) and removes it without recreating it."""
        mgr = await _make_manager(tmp_path)
        try:
            await mgr.create("GONE")
            await mgr.load("GONE")
            rec = install_route_tests_sink(mgr.get_cartographer_engine)
            rec.record("scan", "GET", "https://api.test/doomed", 200)
            await mgr.delete("GONE")
            assert not (sessions_root / "GONE").exists()
            assert rec.pending_count == 0
        finally:
            set_sink(None)
            await _dispose_manager(mgr)

    @pytest.mark.asyncio
    async def test_switching_session_keeps_each_side_its_own(self, sessions_root, tmp_path, unwire):
        mgr = await _make_manager(tmp_path)
        try:
            await mgr.create("A")
            await mgr.create("B")
            await mgr.load("A")
            rec = install_route_tests_sink(mgr.get_cartographer_engine)
            rec.record("scan", "GET", "https://api.test/from-a", 200)
            await mgr.load("B")  # switch flushes A's pending into A's db
            rec.record("scan", "GET", "https://api.test/from-b", 200)
            await mgr.save()  # settles B's pending through the normal path
            await mgr.load("A")
            assert _rows(sessions_root / "A" / "cartographer.db") == [
                ("api.test", "GET", "/from-a", "", "scan", 1, 200)
            ]
            assert _rows(sessions_root / "B" / "cartographer.db") == [
                ("api.test", "GET", "/from-b", "", "scan", 1, 200)
            ]
        finally:
            set_sink(None)
            await _dispose_manager(mgr)


# ===========================================================================
# Review round: regressions found reading the code (red-first tests)
# ===========================================================================


class TestRestoreMerge:
    """Point 1: restoring after a failed write must merge, not overwrite."""

    @pytest.mark.asyncio
    async def test_restore_merges_count_oldest_first_newest_last(
        self, tmp_path, unwire
    ):
        """An annotation arriving DURING a failed write: the restore keeps
        the summed count, the OLDEST first_at and the NEWEST last_at (with
        its status) — the old pending entry must not overwrite the newer."""
        engine, db = await _engine_for(tmp_path, connect_args={"timeout": 0.2})
        rec = install_route_tests_sink(lambda: engine)
        blocker = sqlite3.connect(db)
        try:
            blocker.execute("BEGIN EXCLUSIVE")
            rec.record("scan", "GET", "https://api.test/a", 200)  # T1, status 200
            task = asyncio.create_task(rec.flush())
            await asyncio.sleep(0)  # the write is in flight: pending swapped out
            rec.record("scan", "GET", "https://api.test/a", 500)  # T2 > T1, status 500
            await task  # the write fails and restores
            blocker.commit()
            blocker.close()
            await rec.flush()
            rows = _rows(db)
            assert len(rows) == 1
            assert rows[0][5:7] == (2, 500)  # summed count, NEWEST status
            con = sqlite3.connect(db)
            first_at, last_at = con.execute(
                "SELECT first_at, last_at FROM cartographer_route_tests"
            ).fetchone()
            con.close()
            assert first_at < last_at  # oldest first, newest last
        finally:
            with contextlib.suppress(Exception):
                blocker.close()
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_restore_respects_pending_cap_and_flags_truncated(
        self, tmp_path, monkeypatch, unwire
    ):
        """Keys restored after a failed write do NOT slip past the pending
        cap: what does not fit is dropped, and the database is told the
        record is incomplete instead of silently over the cap."""
        monkeypatch.setattr(route_tests, "MAX_PENDING_KEYS", 2)
        engine, db = await _engine_for(tmp_path, connect_args={"timeout": 0.2})
        rec = install_route_tests_sink(lambda: engine)
        blocker = sqlite3.connect(db)
        try:
            blocker.execute("BEGIN EXCLUSIVE")
            rec.record("scan", "GET", "https://api.test/a", 200)  # in flight
            task = asyncio.create_task(rec.flush())
            await asyncio.sleep(0)
            rec.record("scan", "GET", "https://api.test/b", 200)  # pending 1
            rec.record("scan", "GET", "https://api.test/c", 200)  # pending 2 (full)
            await task  # restore: /a does not fit under the cap
            blocker.commit()
            blocker.close()
            await rec.flush()
            assert _rows(db) == [
                ("api.test", "GET", "/b", "", "scan", 1, 200),
                ("api.test", "GET", "/c", "", "scan", 1, 200),
            ]
            assert _meta(db)["tested_truncated"] == "1"
        finally:
            with contextlib.suppress(Exception):
                blocker.close()
            await engine.dispose()


class TestTruncationMarkSurvivesFailure:
    """Point 3: the truncation mark is cleared only after a COMMIT."""

    @pytest.mark.asyncio
    async def test_failed_write_keeps_the_truncation_mark(
        self, tmp_path, monkeypatch, unwire
    ):
        monkeypatch.setattr(route_tests, "MAX_PENDING_KEYS", 1)
        engine, db = await _engine_for(tmp_path, connect_args={"timeout": 0.2})
        rec = install_route_tests_sink(lambda: engine)
        blocker = sqlite3.connect(db)
        try:
            blocker.execute("BEGIN EXCLUSIVE")
            rec.record("scan", "GET", "https://api.test/a", 200)  # pending full
            rec.record("scan", "GET", "https://api.test/b", 200)  # refused -> mark
            await rec.flush()  # fails: the mark must SURVIVE the failed write
            blocker.commit()
            blocker.close()
            await rec.flush()  # succeeds: the mark must now land
            assert _meta(db)["tested_truncated"] == "1"
            assert [row[2] for row in _rows(db)] == ["/a"]
        finally:
            with contextlib.suppress(Exception):
                blocker.close()
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_dropped_annotations_do_not_mark_the_next_session(
        self, tmp_path, monkeypatch, unwire, caplog
    ):
        """The incomplete-record mark belongs to the session whose data was
        lost. When the closing session's database refuses every write and the
        pending annotations are dropped, the mark dies with them: the NEXT
        session opens with a complete record and must NOT be told otherwise."""
        monkeypatch.setattr(route_tests, "MAX_PENDING_KEYS", 1)
        monkeypatch.setattr(route_tests, "SESSION_CLOSE_FLUSH_RETRY_DELAY_S", 0.01)

        class UnwritableEngine:
            """Stands in for a locked/corrupt database: every write fails."""

            def begin(self):
                raise sqlite3.OperationalError("database is locked")

        holder: dict[str, object] = {"engine": UnwritableEngine()}
        rec = RouteTestRecorder(lambda: holder["engine"])  # type: ignore[arg-type]
        try:
            rec.record("scan", "GET", "https://api.test/a", 200)  # pending full
            rec.record("scan", "GET", "https://api.test/b", 200)  # refused -> mark
            with caplog.at_level(
                logging.WARNING, logger="pwnproxy.services.cartographer.route_tests"
            ):
                await rec.flush_for_session_close()
            assert rec.pending_count == 0
            assert "dropped" in caplog.text.lower()

            # Session switch: a healthy database for the NEW session.
            engine_b, db_b = await _engine_for(tmp_path, "cartographer-b.db")
            holder["engine"] = engine_b
            try:
                rec.record("scan", "GET", "https://other.test/ok", 200)
                await rec.flush()
                assert _rows(db_b) == [
                    ("other.test", "GET", "/ok", "", "scan", 1, 200)
                ]
                # RED before the fix: the mark of the lost session lands here.
                assert _meta(db_b)["tested_truncated"] == "0"
            finally:
                await engine_b.dispose()
        finally:
            set_sink(None)


class TestFlushCancellation:
    """Point 4: a cancelled flush restores what it took out and re-raises;
    the timer's flush task is referenced until it finishes."""

    @pytest.mark.asyncio
    async def test_cancelled_flush_restores_pending_and_reraises(
        self, tmp_path, unwire
    ):
        engine, db = await _engine_for(tmp_path, connect_args={"timeout": 2.0})
        rec = install_route_tests_sink(lambda: engine)
        blocker = sqlite3.connect(db)
        try:
            blocker.execute("BEGIN EXCLUSIVE")
            rec.record("scan", "GET", "https://api.test/a", 200)
            task = asyncio.create_task(rec.flush())
            await asyncio.sleep(0.05)  # the write is in flight, blocked on the lock
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            assert rec.pending_count == 1  # restored, not lost
            blocker.commit()
            blocker.close()
            await rec.flush()
            assert _rows(db) == [("api.test", "GET", "/a", "", "scan", 1, 200)]
        finally:
            with contextlib.suppress(Exception):
                blocker.close()
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_timer_flush_task_is_kept_until_it_finishes(
        self, tmp_path, monkeypatch, unwire
    ):
        monkeypatch.setattr(route_tests, "FLUSH_DELAY_SECONDS", 0.02)
        engine, db = await _engine_for(tmp_path, connect_args={"timeout": 3.0})
        rec = install_route_tests_sink(lambda: engine)
        blocker = sqlite3.connect(db)
        try:
            blocker.execute("BEGIN EXCLUSIVE")
            rec.record("scan", "GET", "https://api.test/a", 200)
            await asyncio.sleep(0.15)  # timer fired; the write is blocked on the lock
            task = rec._flush_task
            assert task is not None and not task.done()  # referenced while running
            blocker.commit()
            blocker.close()
            await asyncio.sleep(0.4)  # the write completes and drops the reference
            assert rec._flush_task is None
            assert _rows(db) == [("api.test", "GET", "/a", "", "scan", 1, 200)]
        finally:
            with contextlib.suppress(Exception):
                blocker.close()
            await engine.dispose()


class TestThreadSafety:
    """Point 5: record() from worker threads must never lose a count while
    flush() swaps the pending dict."""

    @pytest.mark.asyncio
    async def test_concurrent_record_never_loses_a_count(self, tmp_path, unwire):
        engine, db = await _engine_for(tmp_path)
        rec = install_route_tests_sink(lambda: engine)
        url = "https://api.test/hot"
        threads, ops = 8, 400
        previous_interval = sys.getswitchinterval()
        sys.setswitchinterval(1e-6)  # force frequent GIL switches: expose the race
        try:
            def worker():
                for _ in range(ops):
                    rec.record("scan", "GET", url, 200)

            runners = [threading.Thread(target=worker) for _ in range(threads)]
            for runner in runners:
                runner.start()
            for runner in runners:
                runner.join()
        finally:
            sys.setswitchinterval(previous_interval)
        await rec.flush()
        assert _rows(db) == [
            ("api.test", "GET", "/hot", "", "scan", threads * ops, 200)
        ]


class TestSessionCloseDropsUnwritable:
    """Point 2: at engine close, what cannot be written after a brief
    bounded retry is DROPPED with a warning — never handed to the next
    session. The failure below is a real sqlite failure (an unopenable
    database); only its cause (the path) is synthetic."""

    @pytest.mark.asyncio
    async def test_rename_with_unwritable_db_drops_not_reattributes(
        self, sessions_root, tmp_path, unwire, caplog
    ):
        mgr = await _make_manager(tmp_path)
        try:
            await mgr.create("A")
            await mgr.create("B")
            await mgr.load("A")
            rec = install_route_tests_sink(mgr.get_cartographer_engine)
            rec.record("scan", "GET", "https://api.test/pending", 200)
            broken = create_async_engine(
                f"sqlite+aiosqlite:///{tmp_path / 'no-such-dir' / 'broken.db'}"
            )
            await mgr.get_cartographer_engine().dispose()
            mgr._cartographer_engine = broken
            with caplog.at_level(
                logging.WARNING, logger="pwnproxy.services.cartographer.route_tests"
            ):
                await mgr.rename_session("A", "A2")
            assert rec.pending_count == 0  # dropped, not kept for the next session
            assert "dropped" in caplog.text.lower()
            # The annotations did NOT land in the renamed (or any other) db.
            assert _rows(sessions_root / "A2" / "cartographer.db") == []
        finally:
            set_sink(None)
            await _dispose_manager(mgr)

    @pytest.mark.asyncio
    async def test_delete_with_unwritable_db_drops_pending(
        self, sessions_root, tmp_path, unwire, caplog
    ):
        mgr = await _make_manager(tmp_path)
        try:
            await mgr.create("GONE")
            await mgr.load("GONE")
            rec = install_route_tests_sink(mgr.get_cartographer_engine)
            rec.record("scan", "GET", "https://api.test/doomed", 200)
            broken = create_async_engine(
                f"sqlite+aiosqlite:///{tmp_path / 'no-such-dir' / 'broken.db'}"
            )
            await mgr.get_cartographer_engine().dispose()
            mgr._cartographer_engine = broken
            with caplog.at_level(
                logging.WARNING, logger="pwnproxy.services.cartographer.route_tests"
            ):
                await mgr.delete("GONE")
            assert rec.pending_count == 0
            assert "dropped" in caplog.text.lower()
            assert not (sessions_root / "GONE").exists()
        finally:
            set_sink(None)
            await _dispose_manager(mgr)

    @pytest.mark.asyncio
    async def test_switch_with_unwritable_db_drops_not_moves(
        self, sessions_root, tmp_path, unwire, caplog
    ):
        mgr = await _make_manager(tmp_path)
        try:
            await mgr.create("A")
            await mgr.create("B")
            await mgr.load("A")
            rec = install_route_tests_sink(mgr.get_cartographer_engine)
            rec.record("scan", "GET", "https://api.test/pending", 200)
            broken = create_async_engine(
                f"sqlite+aiosqlite:///{tmp_path / 'no-such-dir' / 'broken.db'}"
            )
            await mgr.get_cartographer_engine().dispose()
            mgr._cartographer_engine = broken
            with caplog.at_level(
                logging.WARNING, logger="pwnproxy.services.cartographer.route_tests"
            ):
                await mgr.load("B")
            assert rec.pending_count == 0
            assert "dropped" in caplog.text.lower()
            assert _rows(sessions_root / "A" / "cartographer.db") == []
            assert _rows(sessions_root / "B" / "cartographer.db") == []
        finally:
            set_sink(None)
            await _dispose_manager(mgr)

    @pytest.mark.asyncio
    async def test_session_close_flush_retries_then_drops_with_a_warning(
        self, tmp_path, monkeypatch, unwire, caplog
    ):
        """Recorder-level: bounded retries, then drop + warning; the normal
        timer flush (same session open) keeps conserving (covered by
        ``test_locked_database_keeps_pending_and_retries``)."""
        monkeypatch.setattr(route_tests, "SESSION_CLOSE_FLUSH_ATTEMPTS", 3)
        monkeypatch.setattr(route_tests, "SESSION_CLOSE_FLUSH_RETRY_DELAY_S", 0.02)
        engine, db = await _engine_for(tmp_path, connect_args={"timeout": 0.2})
        rec = install_route_tests_sink(lambda: engine)
        blocker = sqlite3.connect(db)
        try:
            blocker.execute("BEGIN EXCLUSIVE")
            rec.record("scan", "GET", "https://api.test/a", 200)
            with caplog.at_level(
                logging.WARNING, logger="pwnproxy.services.cartographer.route_tests"
            ):
                await rec.flush_for_session_close()
            assert rec.pending_count == 0
            blocker.commit()
            blocker.close()
            await rec.flush()  # nothing left to write
            assert _rows(db) == []
            assert "dropped" in caplog.text.lower()
        finally:
            with contextlib.suppress(Exception):
                blocker.close()
            await engine.dispose()


class TestMarkedRequestWithSeparators:
    """Point 6: a base value carrying separators (?, /, ., :, space) must
    not cut a segment or a label in half: markers become one sentinel
    BEFORE any splitting."""

    def test_marker_spanning_path_segments(self):
        from pwnproxy.services.intruder.parser import describe_marked_request

        raw = "GET /f/§a/b/c§/x HTTP/1.1\r\nHost: api.test\r\n\r\n"
        target = describe_marked_request(raw)
        assert target is not None and target.url == "https://api.test/f/{param}/x"

    def test_marker_spanning_the_whole_host(self):
        from pwnproxy.services.intruder.parser import describe_marked_request

        raw = "GET /a HTTP/1.1\r\nHost: §www.api.test§\r\n\r\n"
        target = describe_marked_request(raw)
        assert target is not None and target.url == "https://{param}/a"

    def test_marker_base_with_question_mark(self):
        from pwnproxy.services.intruder.parser import describe_marked_request

        raw = "GET /a§x?y§b/c HTTP/1.1\r\nHost: api.test\r\n\r\n"
        target = describe_marked_request(raw)
        assert target is not None and target.url == "https://api.test/{param}/c"

    def test_marker_base_with_space(self):
        from pwnproxy.services.intruder.parser import describe_marked_request

        raw = "GET /a§x y§b/c HTTP/1.1\r\nHost: api.test\r\n\r\n"
        target = describe_marked_request(raw)
        assert target is not None and target.url == "https://api.test/{param}/c"

    def test_marker_in_the_port_does_not_raise(self):
        """A fuzzed port names no port: it is dropped, the readable host
        stays; nothing crashes."""
        from pwnproxy.services.intruder.parser import describe_marked_request

        raw = "GET /a HTTP/1.1\r\nHost: api.test:§80§\r\n\r\n"
        target = describe_marked_request(raw)
        assert target is not None and target.url == "https://api.test/a"

    def test_marker_in_the_absolute_form_port_does_not_raise(self):
        from pwnproxy.services.intruder.parser import describe_marked_request

        raw = "GET https://api.test:§p§/x HTTP/1.1\r\nHost: api.test\r\n\r\n"
        target = describe_marked_request(raw)
        assert target is not None and target.url == "https://api.test/x"

    def test_host_marker_with_real_port_keeps_the_port(self):
        from pwnproxy.services.intruder.parser import describe_marked_request

        raw = "GET /a HTTP/1.1\r\nHost: §h§.api.test:8443\r\n\r\n"
        target = describe_marked_request(raw)
        assert target is not None and target.url == "https://{param}.api.test:8443/a"