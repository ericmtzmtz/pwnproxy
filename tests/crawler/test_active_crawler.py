"""Tests for active crawler: storage, engine, fetcher, API, WS."""
import asyncio
import ipaddress
import json
import ssl
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.services.crawler.engine import CrawlConfig, CrawlEngine
from pwnproxy.services.crawler.fetcher import (
    Fetcher,
    RateLimiter,
    is_disallowed,
    parse_robots_disallow,
)
from pwnproxy.services.crawler.storage import DiscoveredURLStorage, JobStorage
from pwnproxy.services.crawler.wordlist import estimate_requests, resolve_wordlist
from pwnproxy.services.session.manager import ScopeConfig

# ── Helpers ──────────────────────────────────────────────────────────────


def _scope(patterns: list[str], out: list[str] | None = None) -> ScopeConfig:
    return ScopeConfig({
        "enabled": bool(patterns),
        "in_scope": patterns,
        "out_of_scope": out or [],
    })


#: Out-of-scope seed used by :func:`_wait_results_subscribed` as a probe: the
#: worker's scope is ``*://127.0.0.1*``/``*://localhost*`` (see
#: ``_spawn_worker``), so this URL is refused and the worker answers
#: ``crawl.blocked`` without touching its database or starting a crawl.
_SUBSCRIPTION_PROBE_SEED = "http://scope-probe.invalid/"


async def _wait_results_subscribed(
    proc, event_port, results: list[dict], timeout: float = 15.0
) -> dict:
    """Return once events published by the worker reach ``results``.

    ``TcpBridgeClient.start()`` only spawns a background task; neither the
    connect nor the server-side registration has happened when it returns
    (``TcpBridgeServer._on_connect`` registers the client in its own task).
    An event published before that registration is enqueued for *no* client
    and is lost for good — the worker's first ``crawl.started``/``crawler.flow``
    can vanish, which is the ``seed missing: set()`` failure seen in CI.

    The worker's bridge lives in a subprocess, so its ``clients`` count cannot
    be read from here. Instead of trusting a fixed sleep, prove the whole
    subscription path works by asking the worker to publish something and
    waiting for it: a ``crawl.start`` with an out-of-scope seed and
    ``job_id: None`` is refused by the target policy, which makes the worker
    publish ``crawl.blocked`` and nothing else (no job row: ``job_id`` is
    ``None``, no crawl task, no ``crawl.*`` start/complete events). That event
    is consumed as an acknowledgement and dropped from ``results``, so the
    caller's assertions see exactly the list they would have seen before.

    Raises ``AssertionError`` after ``timeout`` seconds — a subscription that
    never delivers is a failure, never a reason to continue silently.
    """
    assert proc.stdin is not None
    probe = {
        "topic": "crawl.start",
        "data": {
            "job_id": None,
            "config": {"seeds": [_SUBSCRIPTION_PROBE_SEED]},
        },
    }
    probe_line = json.dumps(probe).encode() + b"\n"

    # The probe is retried on a timer until one answers: a probe sent while
    # the client is still unregistered is itself lost (the very race this
    # helper covers), and the worker's reply says nothing about how many
    # clients it was published to. Every answered probe produces one
    # ``crawl.blocked``; all of them are removed from ``results`` so the
    # caller's assertions see the same list as before.
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    next_probe_at = 0.0
    entry: dict | None = None
    while entry is None:
        blocked = [i for i, e in enumerate(results) if e["topic"] == "crawl.blocked"]
        if blocked:
            entry = results[blocked[0]]
            for index in reversed(blocked):
                del results[index]
            break
        if loop.time() >= next_probe_at:
            proc.stdin.write(probe_line)
            await proc.stdin.drain()
            next_probe_at = loop.time() + 0.25
        assert loop.time() < deadline, (
            f"the worker's event bridge never delivered an event to "
            f"127.0.0.1:{event_port} in {timeout}s "
            f"(subscription not registered): received "
            f"{[r['topic'] for r in results]}"
        )
        await asyncio.sleep(0.01)
    # A probe written before the answer can still be queued behind the one
    # that answered: drain the acks it produces so nothing leaks into the
    # caller's ``results``.
    await asyncio.sleep(0.05)
    for index in reversed(range(len(results))):
        if results[index]["topic"] == "crawl.blocked":
            del results[index]
    return entry


async def _make_storage(tmpdir: str | None = None):
    if tmpdir:
        path = Path(tmpdir) / "crawler.db"
        url = f"sqlite+aiosqlite:///{path}"
    else:
        url = "sqlite+aiosqlite:///:memory:"
    engine = create_async_engine(url, echo=False)
    st = DiscoveredURLStorage(engine)
    await st.create_table()
    return engine, st


# ── 8.1 Storage: JobStorage ─────────────────────────────────────────────


class TestJobStorage:
    @pytest.mark.asyncio
    async def test_create_job(self):
        engine, _ = await _make_storage()
        try:
            js = JobStorage(engine)
            jid = await js.create(job_type="active", config={"seeds": ["https://x.com"]})
            assert jid >= 1
            job = await js.get(jid)
            assert job is not None
            assert job["type"] == "active"
            assert job["status"] == "queued"
            assert json.loads(job["config"])["seeds"] == ["https://x.com"]
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_update_status_running(self):
        engine, _ = await _make_storage()
        try:
            js = JobStorage(engine)
            jid = await js.create()
            await js.update_status(jid, "running")
            job = await js.get(jid)
            assert job["status"] == "running"
            assert job["started_at"] is not None
            assert job["finished_at"] is None
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_update_status_completed(self):
        engine, _ = await _make_storage()
        try:
            js = JobStorage(engine)
            jid = await js.create()
            await js.update_status(jid, "running")
            await js.update_status(jid, "completed")
            job = await js.get(jid)
            assert job["status"] == "completed"
            assert job["finished_at"] is not None
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_update_stats(self):
        engine, _ = await _make_storage()
        try:
            js = JobStorage(engine)
            jid = await js.create()
            await js.update_stats(jid, {"fetched": 42, "queued": 10, "discovered": 8, "errors": 0})
            job = await js.get(jid)
            stats = json.loads(job["stats"])
            assert stats["fetched"] == 42
            assert stats["discovered"] == 8
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_list_active(self):
        engine, _ = await _make_storage()
        try:
            js = JobStorage(engine)
            # Sequential on purpose: the single-active index forbids two
            # active jobs at once (the old version of this test held a
            # running and a queued job simultaneously).
            j1 = await js.create()
            await js.update_status(j1, "running")
            active = await js.list_active()
            assert len(active) == 1
            assert active[0]["id"] == j1

            await js.update_status(j1, "completed")
            j2 = await js.create()
            await js.update_status(j2, "completed")
            assert await js.list_active() == []
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_second_active_create_conflicts(self, tmp_path):
        """Single-active invariant (storage layer): while one job is active
        (queued/running) a second ``create()`` must raise ``ActiveJobConflict``
        instead of silently producing a second active job — this is the atomic
        backstop behind the API's 409, so two concurrent ``POST
        /crawler/start`` calls cannot both win. Once the active job reaches a
        terminal state the slot frees up."""
        from pwnproxy.services.crawler.storage import ActiveJobConflict

        path = tmp_path / "crawler.db"
        engine = create_async_engine(f"sqlite+aiosqlite:///{path}", echo=False)
        try:
            st = DiscoveredURLStorage(engine)
            await st.create_table()
            # Two JobStorage instances over one engine, like the API builds
            # per request.
            js1 = JobStorage(engine)
            js2 = JobStorage(engine)

            results = await asyncio.gather(
                js1.create(job_type="active", config={"seeds": ["https://x.com"]}),
                js2.create(job_type="active", config={"seeds": ["https://x.com"]}),
                return_exceptions=True,
            )
            winners = [r for r in results if isinstance(r, int)]
            conflicts = [r for r in results if isinstance(r, ActiveJobConflict)]
            assert len(winners) == 1, f"expected exactly one winner, got {results!r}"
            assert len(conflicts) == 1, f"expected exactly one conflict, got {results!r}"

            active = await js1.list_active()
            assert len(active) == 1
            assert active[0]["id"] == winners[0]

            # Terminal state frees the slot.
            await js1.update_status(winners[0], "completed")
            jid2 = await js2.create(job_type="active", config={"seeds": ["https://x.com"]})
            assert jid2 != winners[0]
            assert len(await js1.list_active()) == 1
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_activating_second_job_conflicts(self, tmp_path):
        """The invariant also guards ``update_status``: a non-active row
        (a clone in ``created``) cannot be moved to ``running`` while another
        job holds the active slot."""
        from pwnproxy.services.crawler.storage import ActiveJobConflict

        path = tmp_path / "crawler.db"
        engine = create_async_engine(f"sqlite+aiosqlite:///{path}", echo=False)
        try:
            st = DiscoveredURLStorage(engine)
            await st.create_table()
            js = JobStorage(engine)
            jid = await js.create(job_type="active", config={"seeds": ["https://x.com"]})
            await js.update_status(jid, "running")

            clone_id = await js.clone_job(jid)  # status "created": not active
            with pytest.raises(ActiveJobConflict):
                await js.update_status(clone_id, "running")

            clone = await js.get(clone_id)
            assert clone["status"] == "created"  # untouched by the refused write
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_mark_stale_running_failed(self):
        engine, _ = await _make_storage()
        try:
            js = JobStorage(engine)
            # Two phases: the single-active index forbids a running and a
            # queued job coexisting (the old version of this test created
            # both at once to prove the queued one is untouched).
            j1 = await js.create()
            await js.update_status(j1, "running")
            count = await js.mark_stale_running_failed()
            assert count == 1
            job1 = await js.get(j1)
            assert job1["status"] == "failed"
            assert job1["error"] == "worker restarted"

            # A queued job is not stale-running: untouched, count 0.
            j2 = await js.create()
            count = await js.mark_stale_running_failed()
            assert count == 0
            job2 = await js.get(j2)
            assert job2["status"] == "queued"
        finally:
            await engine.dispose()


# ── 8.2 Fetcher: rate limiter, robots, verify ───────────────────────────


class TestFetcher:
    @pytest.mark.asyncio
    async def test_rate_limiter_pacing(self):
        limiter = RateLimiter(rate=5.0)
        t0 = asyncio.get_event_loop().time()
        await limiter.acquire()
        await limiter.acquire()
        elapsed = asyncio.get_event_loop().time() - t0
        assert elapsed >= 0.15  # 2 requests at 5/s = min 0.2s interval, allow small margin

    def test_parse_robots_disallow(self):
        text = "User-agent: *\nDisallow: /admin\nDisallow: /private/\nAllow: /public"
        rules = parse_robots_disallow(text)
        assert "/admin" in rules
        assert "/private/" in rules
        assert len(rules) == 2

    def test_parse_robots_empty(self):
        assert parse_robots_disallow("") == []
        assert parse_robots_disallow(None) == []  # type: ignore[arg-type]

    def test_is_disallowed(self):
        assert is_disallowed("https://target.com/admin", ["/admin"]) is True
        assert is_disallowed("https://target.com/public", ["/admin"]) is False
        assert is_disallowed("https://target.com/admin/secret", ["/admin"]) is True


# ── 8.3 Engine unit: BFS, path-only dedup, visited, depth, max_urls, scope ──


class TestCrawlEngine:
    def _scope(self) -> ScopeConfig:
        return _scope(["*://target.com/*"])

    def test_path_only_dedup(self):
        engine = CrawlEngine(
            config=CrawlConfig(seeds=["https://target.com/"], depth=2),
            scope=self._scope(),
        )
        # /page and /page?x=1 share the same path
        assert engine._path_key("https://target.com/page") == "/page"
        assert engine._path_key("https://target.com/page?x=1") == "/page"
        # First visit succeeds
        engine._visited_paths.add("/page")
        assert engine._queue_candidate("https://target.com/page?x=1", 0) is False

    def test_visited_per_job(self):
        engine1 = CrawlEngine(
            config=CrawlConfig(seeds=["https://target.com/"], depth=1),
            scope=self._scope(),
        )
        engine2 = CrawlEngine(
            config=CrawlConfig(seeds=["https://target.com/"], depth=1),
            scope=self._scope(),
        )
        # Both engines mark their own seeds as visited (fresh job can re-crawl
        # what a previous job visited).
        assert "https://target.com/" in engine1._visited
        assert "https://target.com/" in engine2._visited
        # But visited state is per-job: engine1's discoveries don't leak.
        engine1._visited.add("https://target.com/page")
        engine1._visited_paths.add("/page")
        assert "https://target.com/page" not in engine2._visited
        assert "/page" not in engine2._visited_paths

    def test_depth_cap(self):
        engine = CrawlEngine(
            config=CrawlConfig(seeds=["https://target.com/"], depth=1),
            scope=self._scope(),
        )
        # depth=0 at seed, /a is depth 1 (ok), /b from /a would be depth 2 (exceeds)
        assert engine._queue_candidate("https://target.com/a", 0) is True  # depth 1 <= 1
        assert engine._queue_candidate("https://target.com/b", 1) is False  # depth 2 > 1

    def test_scope_filter(self):
        scope = _scope(["*://target.com/*"])
        engine = CrawlEngine(
            config=CrawlConfig(seeds=["https://target.com/"], depth=3),
            scope=scope,
        )
        assert engine._queue_candidate("https://evil.com/x", 0) is False

    def test_robots_respected(self):
        engine = CrawlEngine(
            config=CrawlConfig(seeds=["https://target.com/"], depth=3, respect_robots=True),
            scope=self._scope(),
        )
        engine._disallow_by_origin = {"https://target.com": ["/admin"]}
        assert engine._queue_candidate("https://target.com/admin", 0) is False
        assert engine._queue_candidate("https://target.com/public", 0) is True

    def test_stats(self):
        engine = CrawlEngine(
            config=CrawlConfig(seeds=["https://target.com/"], depth=1),
            scope=self._scope(),
        )
        assert engine.stats.fetched == 0
        assert engine.stats.to_dict()["fetched"] == 0


# ── 8.4 Worker E2E: crawl.start → fetches → crawl.completed ────────────


class TestWorkerCrawlE2E:
    @pytest.mark.asyncio
    async def test_crawl_start_and_complete(self):
        """Spawn worker, send crawl.start, verify crawl.completed event."""
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            from pwnproxy.shared.bus.transports.tcp_bridge import (
                TcpBridgeClient,
                TcpBridgeServer,
            )

            feed_server = TcpBridgeServer()
            await feed_server.start()

            db_path = str(Path(tmp) / "crawler.db")
            scope_json = json.dumps({"enabled": True, "in_scope": ["*://127.0.0.1*", "*://localhost*"]})
            import sys
            proc = await asyncio.create_subprocess_exec(
                sys.executable, "-m", "pwnproxy.services.crawler.crawler_worker",
                "--db-path", db_path,
                "--feed-port", str(feed_server.port),
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            assert proc.stdin is not None
            proc.stdin.write((json.dumps({"topic": "scope.updated", "data": json.loads(scope_json)}) + "\n").encode())
            await proc.stdin.drain()
            assert proc.stdout is not None
            line = await asyncio.wait_for(proc.stdout.readline(), timeout=30)
            raw = line.decode().strip()
            assert raw.startswith("EVENT_PORT=")
            event_port = int(raw.split("=")[1])

            # Connect results bridge
            results: list[dict] = []
            def _on_result(topic, data):
                results.append({"topic": topic, "data": data})
            results_bridge = TcpBridgeClient(host="127.0.0.1", port=event_port, on_event=_on_result)
            await results_bridge.start()
            await _wait_results_subscribed(proc, event_port, results)

            # Send crawl.start with a seed pointing to a local mock
            # We'll use a simple HTTP server to serve a page with links
            from aiohttp import web

            html_content = '<html><body><a href="/page2">link</a></body></html>'
            html2 = '<html><body>leaf</body></html>'

            app_handler = web.Application()
            app_handler.router.add_get("/", lambda r: web.Response(text=html_content, content_type="text/html"))
            app_handler.router.add_get("/page2", lambda r: web.Response(text=html2, content_type="text/html"))

            runner = web.AppRunner(app_handler)
            await runner.setup()
            site = web.TCPSite(runner, "127.0.0.1", 0)
            await site.start()
            port = site._server.sockets[0].getsockname()[1]

            crawl_config = {
                "seeds": [f"http://127.0.0.1:{port}/"],
                "depth": 2,
                "rate_limit": 50,
                "concurrency": 5,
                "max_urls": 10,
                "respect_robots": False,
                "include_discovered": False,
                "scan_while_crawl": False,
            }
            # Mimic the API: the main process creates the job row first.
            pre_engine = create_async_engine(f"sqlite+aiosqlite:///{db_path}", echo=False)
            st_pre = DiscoveredURLStorage(pre_engine)
            await st_pre.create_table()
            js_pre = JobStorage(pre_engine)
            job_id = await js_pre.create(job_type="active", config=crawl_config)
            await pre_engine.dispose()

            assert proc.stdin is not None
            proc.stdin.write((json.dumps({"topic": "crawl.start", "data": {"job_id": job_id, "config": crawl_config}}) + "\n").encode())
            await proc.stdin.drain()

            # Wait for crawl.completed or crawl.failed (up to 30s)
            found = False
            for _ in range(600):
                for r in results:
                    if r["topic"] in ("crawl.completed", "crawl.failed"):
                        found = True
                        break
                if found:
                    break
                await asyncio.sleep(0.05)

            await runner.cleanup()

            # Verify crawler.flow events were published
            flow_events = [r for r in results if r["topic"] == "crawler.flow"]
            assert len(flow_events) >= 1, f"Expected at least 1 crawler.flow, got {len(flow_events)}"

            # Verify BFS recursion: the seed AND the linked page were both fetched.
            flow_urls = {r["data"]["url"] for r in flow_events}
            assert f"http://127.0.0.1:{port}/" in flow_urls, f"seed not fetched, got {flow_urls}"
            assert f"http://127.0.0.1:{port}/page2" in flow_urls, f"linked page not fetched, got {flow_urls}"

            # Verify crawl.started was published
            assert any(r["topic"] == "crawl.started" for r in results)

            # Verify crawl.completed was published
            completed = [r for r in results if r["topic"] == "crawl.completed"]
            assert len(completed) >= 1

            # Clean up
            proc.kill()
            await proc.wait()
            await results_bridge.stop()
            await feed_server.stop()

    @pytest.mark.flaky
    @pytest.mark.asyncio
    async def test_crawl_stop(self):
        """Send crawl.stop after crawl.start, verify job is stopped.

        The seed is a local server whose handler sleeps, so the crawl stays in
        RUNNING (fetch in progress) when crawl.stop is sent — deterministic on
        any platform, unlike a dead port that fails instantly with
        ConnectionRefused and completes before the stop arrives.

        Known-intermittent only at full-suite scale (28-dic-2026): failed once
        on ``assert any(r["topic"] == "crawl.started" for r in results)`` inside
        a ~4800-test run, then passed 3/3 standalone (~35s each — this test
        spawns a real subprocess and waits on fixed sleeps for its first event
        over a TCP bridge). The file and every module it exercises
        (``crawler_worker.py``, ``tcp_bridge.py``) are untouched by the change
        that was landing when this was seen, so a slow subprocess start under
        full-suite load is the suspected cause, not a code regression. Marked
        ``flaky`` rather than guessed-fixed; keep running it in CI and
        re-open the investigation if it recurs.
        """
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            from pwnproxy.shared.bus.transports.tcp_bridge import (
                TcpBridgeClient,
                TcpBridgeServer,
            )

            feed_server = TcpBridgeServer()
            await feed_server.start()

            db_path = str(Path(tmp) / "crawler.db")

            # Mimic the API: the main process creates the job row.
            pre_engine = create_async_engine(f"sqlite+aiosqlite:///{db_path}", echo=False)
            st_pre = DiscoveredURLStorage(pre_engine)
            await st_pre.create_table()
            js_pre = JobStorage(pre_engine)
            job_id = await js_pre.create(job_type="active", config={"seeds": ["http://127.0.0.1:99999/"]})
            await pre_engine.dispose()

            scope_json = json.dumps({"enabled": True, "in_scope": ["*://127.0.0.1*", "*://localhost*"]})
            import sys
            proc = await asyncio.create_subprocess_exec(
                sys.executable, "-m", "pwnproxy.services.crawler.crawler_worker",
                "--db-path", db_path,
                "--feed-port", str(feed_server.port),
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            assert proc.stdin is not None
            proc.stdin.write((json.dumps({"topic": "scope.updated", "data": json.loads(scope_json)}) + "\n").encode())
            await proc.stdin.drain()
            assert proc.stdout is not None
            line = await asyncio.wait_for(proc.stdout.readline(), timeout=30)
            event_port = int(line.decode().strip().split("=")[1])

            results: list[dict] = []
            def _on_result(topic, data):
                results.append({"topic": topic, "data": data})
            results_bridge = TcpBridgeClient(host="127.0.0.1", port=event_port, on_event=_on_result)
            await results_bridge.start()
            await _wait_results_subscribed(proc, event_port, results)

            # Start a crawl against a LOCAL server whose handler sleeps, so the
            # fetch stays in progress (RUNNING) until we stop it.
            from aiohttp import web

            async def _slow_handler(_request):
                await asyncio.sleep(30)  # long enough to keep the crawl busy
                return web.Response(text="<html><body>done</body></html>", content_type="text/html")

            slow_app = web.Application()
            slow_app.router.add_get("/", _slow_handler)
            slow_runner = web.AppRunner(slow_app)
            await slow_runner.setup()
            slow_site = web.TCPSite(slow_runner, "127.0.0.1", 0)
            await slow_site.start()
            slow_port = slow_site._server.sockets[0].getsockname()[1]

            crawl_config = {
                "seeds": [f"http://127.0.0.1:{slow_port}/"],
                "depth": 1,
                "rate_limit": 1,
                "concurrency": 1,
                "max_urls": 100,
            }
            assert proc.stdin is not None
            proc.stdin.write((json.dumps({"topic": "crawl.start", "data": {"job_id": job_id, "config": crawl_config}}) + "\n").encode())
            await proc.stdin.drain()
            await asyncio.sleep(0.5)

            # Stop it
            proc.stdin.write((json.dumps({"topic": "crawl.stop", "data": {"job_id": job_id}}) + "\n").encode())
            await proc.stdin.drain()
            await asyncio.sleep(1.0)

            # Verify we got crawl.started
            assert any(r["topic"] == "crawl.started" for r in results)

            # User-initiated stop must NOT emit crawl.failed (it's not a failure).
            assert not any(r["topic"] == "crawl.failed" for r in results), \
                f"unexpected crawl.failed on user stop: {results}"

            # Verify the job transitioned to "cancelled" (state machine) in crawler.db.
            check_engine = create_async_engine(f"sqlite+aiosqlite:///{db_path}", echo=False)
            try:
                js = JobStorage(check_engine)
                for _ in range(40):
                    job = await js.get(job_id)
                    if job and job["status"] == "cancelled":
                        break
                    await asyncio.sleep(0.05)
                assert job is not None
                assert job["status"] == "cancelled", f"expected cancelled, got {job['status']}"
                assert job["finished_at"] is not None
            finally:
                await check_engine.dispose()

            proc.kill()
            await proc.wait()
            await results_bridge.stop()
            await feed_server.stop()
            await slow_runner.cleanup()


# ── 8.5 API: start 200/422/409, stop, status ───────────────────────────


class TestCrawlerAPI:
    @pytest.mark.asyncio
    async def test_start_without_seeds_422(self, api_client):
        from pwnproxy.transport.rest.app import app
        client = api_client(app, raise_server_exceptions=False)

        sm = MagicMock()
        sm.get_crawler_engine.return_value = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
        app.state.session_manager = sm

        crawler_mock = MagicMock()
        crawler_mock.running = True
        app.state.crawler_process = crawler_mock

        resp = client.post("/api/v1/crawler/start", json={"seeds": []})
        assert resp.status_code == 422

    @pytest.mark.asyncio
    async def test_start_no_active_job(self, api_client):
        from pwnproxy.transport.rest.app import app
        engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
        st = DiscoveredURLStorage(engine)
        await st.create_table()

        sm = MagicMock()
        sm.get_crawler_engine.return_value = engine
        # Target policy (10-dic-2026): start requires an on scope with rules
        # covering the seed; MagicMock would duck-type through nothing.
        sm.scope = ScopeConfig({"enabled": True, "in_scope": ["target.com"]})
        app.state.session_manager = sm

        crawler_mock = MagicMock()
        crawler_mock.running = True
        crawler_mock.send_to_worker.return_value = True
        app.state.crawler_process = crawler_mock

        client = api_client(app, raise_server_exceptions=False)
        resp = client.post("/api/v1/crawler/start", json={"seeds": ["https://target.com"]})
        assert resp.status_code == 200
        data = resp.json()
        assert "job_id" in data
        assert data["status"] == "running"
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_stop_no_active_job(self, api_client):
        from pwnproxy.transport.rest.app import app
        engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
        st = DiscoveredURLStorage(engine)
        await st.create_table()

        sm = MagicMock()
        sm.get_crawler_engine.return_value = engine
        app.state.session_manager = sm

        client = api_client(app, raise_server_exceptions=False)
        resp = client.post("/api/v1/crawler/stop")
        assert resp.status_code == 200
        # Idempotent: no active job = success
        assert resp.json()["stopped"] is True
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_status_shows_active_jobs(self, api_client):
        from pwnproxy.transport.rest.app import app
        engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
        st = DiscoveredURLStorage(engine)
        await st.create_table()

        js = JobStorage(engine)
        jid = await js.create(job_type="active", config={"seeds": ["https://x.com"]})
        await js.update_status(jid, "running")

        sm = MagicMock()
        sm.get_crawler_engine.return_value = engine
        app.state.session_manager = sm

        crawler_mock = MagicMock()
        crawler_mock.status.return_value = {"running": True, "pid": 1234}
        app.state.crawler_process = crawler_mock

        client = api_client(app, raise_server_exceptions=False)
        resp = client.get("/api/v1/crawler/status")
        data = resp.json()
        assert data["running"] is True
        assert len(data["active_jobs"]) == 1
        assert data["active_jobs"][0]["id"] == jid
        await engine.dispose()


# ── 8.6 Main re-publish: crawler.flow → traffic.db ─────────────────────


class TestCrawlRepublish:
    @pytest.mark.asyncio
    async def test_crawl_flow_persisted_as_flow_record(self):
        """Verify that _store_crawl_flow persists a FlowRecord to traffic.db."""
        from pwnproxy.shared.db import FlowRecord, init_db
        engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
        await init_db(engine)
        try:
            from sqlalchemy.ext.asyncio import AsyncSession
            from sqlalchemy.orm import sessionmaker


            sf = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
            body = b"<html>hello</html>"
            record = FlowRecord(
                method="GET",
                url="https://target.com/crawled",
                request_headers={},
                request_body=None,
                status_code=200,
                response_headers={"content-type": "text/html"},
                response_body=body,
                duration_ms=123.4,
                tls=True,
            )
            async with sf() as session:
                session.add(record)
                await session.commit()
                db_id = record.id

            async with sf() as session:
                from sqlalchemy import select
                result = await session.execute(select(FlowRecord).where(FlowRecord.id == db_id))
                row = result.scalar_one()
                assert row.url == "https://target.com/crawled"
                assert row.method == "GET"
                assert row.status_code == 200
                assert row.tls is True
                assert row.duration_ms == 123.4
        finally:
            await engine.dispose()


# ── 8.7 WS: crawl.* events reach /ws/events ─────────────────────────────


class TestCrawlWSEvents:
    @pytest.mark.asyncio
    async def test_crawl_completed_event_dispatched(self):
        """Verify crawl.completed is dispatched via hook_bus."""
        from pwnproxy.shared.hooks import HookBus
        hb = HookBus()
        q = hb.register("crawl.completed")
        hb.publish("crawl.completed", {"job_id": 1, "fetched": 5, "discovered": 3})
        payload = await asyncio.wait_for(q.get(), timeout=1.0)
        assert payload["job_id"] == 1
        assert payload["fetched"] == 5

    @pytest.mark.asyncio
    async def test_crawl_progress_event_dispatched(self):
        from pwnproxy.shared.hooks import HookBus
        hb = HookBus()
        q = hb.register("crawl.progress")
        hb.publish("crawl.progress", {"job_id": 1, "fetched": 10, "queued": 20})
        payload = await asyncio.wait_for(q.get(), timeout=1.0)
        assert payload["fetched"] == 10

    @pytest.mark.asyncio
    async def test_crawl_failed_event_dispatched(self):
        from pwnproxy.shared.hooks import HookBus
        hb = HookBus()
        q = hb.register("crawl.failed")
        hb.publish("crawl.failed", {"job_id": 1, "error": "timeout"})
        payload = await asyncio.wait_for(q.get(), timeout=1.0)
        assert payload["error"] == "timeout"

    @pytest.mark.asyncio
    async def test_crawl_started_event_dispatched(self):
        from pwnproxy.shared.hooks import HookBus
        hb = HookBus()
        q = hb.register("crawl.started")
        hb.publish("crawl.started", {"job_id": 1})
        payload = await asyncio.wait_for(q.get(), timeout=1.0)
        assert payload["job_id"] == 1


# ── 8.8 Engine run() end-to-end: BFS, depth, dedup, max_urls, robots ───────


class FakeFetcher:
    """In-memory fetcher serving canned pages from a dict."""

    def __init__(self, pages: dict[str, str], verify: bool = False, rate_limit: float = 10.0):
        self.pages = pages
        self.verify = verify
        self.rate_limit = rate_limit
        self.fetch_log: list[str] = []

    async def start(self) -> None:
        pass

    async def stop(self) -> None:
        pass

    async def fetch(self, url: str):
        self.fetch_log.append(url)
        body = self.pages.get(url)
        if body is None:
            return None
        return {
            "method": "GET",
            "url": url,
            "request_headers": {},
            "request_body": None,
            "response_headers": {"content-type": "text/html"},
            "response_body": body,
            "response_body_truncated": False,
            "status_code": 200,
            "duration_ms": 1.0,
            "tls": False,
        }


def _run_engine(engine: CrawlEngine, fetcher) -> list[dict]:
    async def _collect():
        out = []
        async for flow in engine.run(fetcher):
            out.append(flow)
        return out

    return asyncio.run(_collect())


class TestCrawlEngineRun:
    BASE = "https://target.com"

    def _scope(self) -> ScopeConfig:
        return _scope(["*://target.com/*"])

    def _pages(self, routes: dict[str, str]) -> dict[str, str]:
        return {f"{self.BASE}{path}": html for path, html in routes.items()}

    def _urls(self, flows: list[dict]) -> set[str]:
        return {f["url"] for f in flows}

    def test_fetches_seed_and_linked_pages(self):
        """Regression: BFS must recurse past the seeds."""
        pages = self._pages({
            "/": '<a href="/a">a</a>',
            "/a": '<a href="/b">b</a>',
            "/b": "leaf",
        })
        engine = CrawlEngine(
            config=CrawlConfig(seeds=[f"{self.BASE}/"], depth=3),
            scope=self._scope(),
        )
        fetcher = FakeFetcher(pages)
        flows = _run_engine(engine, fetcher)
        assert self._urls(flows) == {f"{self.BASE}/", f"{self.BASE}/a", f"{self.BASE}/b"}

    def test_depth_limit_stops_recursion(self):
        pages = self._pages({
            "/": '<a href="/a">a</a>',
            "/a": '<a href="/b">b</a>',
            "/b": "leaf",
        })
        engine = CrawlEngine(
            config=CrawlConfig(seeds=[f"{self.BASE}/"], depth=1),
            scope=self._scope(),
        )
        flows = _run_engine(engine, FakeFetcher(pages))
        assert self._urls(flows) == {f"{self.BASE}/", f"{self.BASE}/a"}

    def test_path_only_dedup_skips_query_variant(self):
        pages = self._pages({
            "/page": '<a href="/page?x=1">self</a> <a href="/other">o</a>',
            "/page?x=1": "dup",
            "/other": "ok",
        })
        engine = CrawlEngine(
            config=CrawlConfig(seeds=[f"{self.BASE}/page"], depth=2),
            scope=self._scope(),
        )
        fetcher = FakeFetcher(pages)
        flows = _run_engine(engine, fetcher)
        assert self._urls(flows) == {f"{self.BASE}/page", f"{self.BASE}/other"}
        assert f"{self.BASE}/page?x=1" not in fetcher.fetch_log

    def test_seed_backlink_not_refetched(self):
        pages = self._pages({
            "/": '<a href="/a">a</a>',
            "/a": '<a href="/">home</a>',
        })
        engine = CrawlEngine(
            config=CrawlConfig(seeds=[f"{self.BASE}/"], depth=3),
            scope=self._scope(),
        )
        fetcher = FakeFetcher(pages)
        flows = _run_engine(engine, fetcher)
        assert self._urls(flows) == {f"{self.BASE}/", f"{self.BASE}/a"}
        assert fetcher.fetch_log.count(f"{self.BASE}/") == 1

    def test_max_urls_backstop_marks_maxed(self):
        pages = self._pages({
            "/": '<a href="/a">a</a>',
            "/a": '<a href="/b">b</a>',
            "/b": "leaf",
        })
        engine = CrawlEngine(
            config=CrawlConfig(seeds=[f"{self.BASE}/"], depth=3, max_urls=1),
            scope=self._scope(),
        )
        fetcher = FakeFetcher(pages)
        flows = _run_engine(engine, fetcher)
        assert len(flows) == 1
        assert engine.stats.fetched == 1
        assert engine.stats.maxed is True
        assert engine.stats.to_dict()["maxed"] is True

    def test_max_urls_not_hit_when_queue_drains(self):
        pages = self._pages({"/": "no links"})
        engine = CrawlEngine(
            config=CrawlConfig(seeds=[f"{self.BASE}/"], depth=2, max_urls=100),
            scope=self._scope(),
        )
        _run_engine(engine, FakeFetcher(pages))
        assert engine.stats.fetched == 1
        assert engine.stats.maxed is False

    def test_out_of_scope_never_fetched(self):
        pages = self._pages({"/": '<a href="https://evil.com/x">evil</a>'})
        engine = CrawlEngine(
            config=CrawlConfig(seeds=[f"{self.BASE}/"], depth=2),
            scope=self._scope(),
        )
        fetcher = FakeFetcher(pages)
        flows = _run_engine(engine, fetcher)
        assert self._urls(flows) == {f"{self.BASE}/"}
        assert not any("evil.com" in u for u in fetcher.fetch_log)

    def test_robots_disallow_blocks_paths(self):
        pages = self._pages({
            "/": '<a href="/admin">a</a> <a href="/public">p</a>',
            "/admin": "secret",
            "/public": "ok",
        })
        engine = CrawlEngine(
            config=CrawlConfig(seeds=[f"{self.BASE}/"], depth=2, respect_robots=True),
            scope=self._scope(),
        )
        fetcher = FakeFetcher(pages)
        with patch(
            "pwnproxy.services.crawler.engine.fetch_robots",
            new=AsyncMock(return_value="User-agent: *\nDisallow: /admin\n"),
        ):
            flows = _run_engine(engine, fetcher)
        assert self._urls(flows) == {f"{self.BASE}/", f"{self.BASE}/public"}
        assert f"{self.BASE}/admin" not in fetcher.fetch_log

    def test_robots_per_origin_multi_seed(self):
        """Each seed origin respects its OWN robots.txt.

        Regression: robots used to be fetched once from the first seed and
        that single rule set applied to every origin — so b.com's ``/private``
        was crawled (its robots never read) while a.com's ``/admin`` rule
        wrongly blocked b.com/admin.
        """
        pages = {
            "https://a.com/": '<a href="/admin">a</a> <a href="/public">p</a>',
            "https://a.com/admin": "secret-a",
            "https://a.com/public": "ok-a",
            "https://b.com/": '<a href="/private">pr</a> <a href="/admin">adm</a>',
            "https://b.com/private": "secret-b",
            "https://b.com/admin": "ok-b-admin",
        }

        async def _robots_by_origin(url, verify=False):
            if "a.com" in url:
                return "User-agent: *\nDisallow: /admin\n"
            return "User-agent: *\nDisallow: /private\n"

        engine = CrawlEngine(
            config=CrawlConfig(
                seeds=["https://a.com/", "https://b.com/"], depth=2, respect_robots=True
            ),
            scope=_scope(["*://a.com/*", "*://b.com/*"]),
        )
        fetcher = FakeFetcher(pages)
        with patch(
            "pwnproxy.services.crawler.engine.fetch_robots",
            side_effect=_robots_by_origin,
        ):
            flows = _run_engine(engine, fetcher)
        assert self._urls(flows) == {
            "https://a.com/",
            "https://a.com/public",
            "https://b.com/",
            "https://b.com/admin",
        }
        assert "https://a.com/admin" not in fetcher.fetch_log
        assert "https://b.com/private" not in fetcher.fetch_log

    def test_run_uses_queue_candidate(self):
        """``run()`` enqueues candidates through ``_queue_candidate``.

        Regression/hygiene: the method used to be called only by tests while
        ``run()`` kept a second inline copy of the same dedup/depth/scope/
        robots logic — the two could drift apart silently. Counting calls on
        a subclass pins ``run()`` to the single implementation.
        """

        class CountingEngine(CrawlEngine):
            def __post_init__(self):
                super().__post_init__()
                self.queue_candidate_calls = 0

            def _queue_candidate(self, url, current_depth):
                self.queue_candidate_calls += 1
                return super()._queue_candidate(url, current_depth)

        pages = self._pages({
            "/": '<a href="/a">a</a>',
            "/a": "leaf",
        })
        engine = CountingEngine(
            config=CrawlConfig(seeds=[f"{self.BASE}/"], depth=2),
            scope=self._scope(),
        )
        flows = _run_engine(engine, FakeFetcher(pages))
        assert self._urls(flows) == {f"{self.BASE}/", f"{self.BASE}/a"}
        assert engine.queue_candidate_calls >= 1

    def test_failed_fetch_counts_error(self):
        engine = CrawlEngine(
            config=CrawlConfig(seeds=[f"{self.BASE}/missing"], depth=1),
            scope=self._scope(),
        )
        fetcher = FakeFetcher({})
        flows = _run_engine(engine, fetcher)
        assert flows == []
        assert engine.stats.errors == 1


# ── 8.9 Worker E2E: include_discovered + TLS verify wiring ─────────────────


class TestWorkerCrawlE2EExtended:
    async def _spawn_worker(self, tmp: str, feed_server, extra_args: list[str]):
        db_path = str(Path(tmp) / "crawler.db")
        scope_json = json.dumps({"enabled": True, "in_scope": ["*://127.0.0.1*", "*://localhost*"]})
        import sys
        proc = await asyncio.create_subprocess_exec(
            sys.executable, "-m", "pwnproxy.services.crawler.crawler_worker",
            "--db-path", db_path,
            "--feed-port", str(feed_server.port),
            *extra_args,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        assert proc.stdin is not None
        proc.stdin.write((json.dumps({"topic": "scope.updated", "data": json.loads(scope_json)}) + "\n").encode())
        await proc.stdin.drain()
        assert proc.stdout is not None
        line = await asyncio.wait_for(proc.stdout.readline(), timeout=30)
        raw = line.decode().strip()
        assert raw.startswith("EVENT_PORT="), f"unexpected worker output: {raw}"
        event_port = int(raw.split("=")[1])
        return proc, db_path, event_port

    async def _run_crawl(
        self,
        proc,
        results: list[dict],
        config: dict,
        timeout: float = 30.0,
        db_path: str | None = None,
    ) -> tuple[int, list[dict]]:
        """Create the job row (mimicking the API) then send crawl.start over
        the worker's stdin control channel. Returns (job_id, results)."""
        job_id = 1
        if db_path:
            engine = create_async_engine(f"sqlite+aiosqlite:///{db_path}", echo=False)
            try:
                st = DiscoveredURLStorage(engine)
                await st.create_table()
                js = JobStorage(engine)
                job_id = await js.create(job_type="active", config=config)
            finally:
                await engine.dispose()
        assert proc.stdin is not None
        proc.stdin.write((json.dumps({"topic": "crawl.start", "data": {"job_id": job_id, "config": config}}) + "\n").encode())
        await proc.stdin.drain()
        for _ in range(int(timeout * 20)):
            for r in results:
                if r["topic"] in ("crawl.completed", "crawl.failed"):
                    return job_id, results
            await asyncio.sleep(0.05)
        return job_id, results

    @pytest.mark.asyncio
    async def test_include_discovered_adds_seeds(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            from aiohttp import web

            from pwnproxy.shared.bus.transports.tcp_bridge import (
                TcpBridgeClient,
                TcpBridgeServer,
            )

            feed_server = TcpBridgeServer()
            await feed_server.start()

            # Local target with two pages.
            app_handler = web.Application()
            app_handler.router.add_get("/", lambda r: web.Response(text="root", content_type="text/html"))
            app_handler.router.add_get("/page2", lambda r: web.Response(text="leaf", content_type="text/html"))
            runner = web.AppRunner(app_handler)
            await runner.setup()
            site = web.TCPSite(runner, "127.0.0.1", 0)
            await site.start()
            port = site._server.sockets[0].getsockname()[1]

            # Pre-populate discovered_urls with /page2 (what the passive crawler saw).
            db_path = str(Path(tmp) / "crawler.db")
            pre_engine = create_async_engine(f"sqlite+aiosqlite:///{db_path}", echo=False)
            pre_storage = DiscoveredURLStorage(pre_engine)
            await pre_storage.create_table()
            await pre_storage.save(url=f"http://127.0.0.1:{port}/page2")
            await pre_engine.dispose()

            proc, _, event_port = await self._spawn_worker(tmp, feed_server, [])
            results: list[dict] = []
            results_bridge = TcpBridgeClient(
                host="127.0.0.1", port=event_port,
                on_event=lambda t, d: results.append({"topic": t, "data": d}),
            )
            await results_bridge.start()
            await _wait_results_subscribed(proc, event_port, results)

            try:
                _, results = await self._run_crawl(proc, results, {
                    "seeds": [f"http://127.0.0.1:{port}/"],
                    "depth": 2,
                    "rate_limit": 50,
                    "concurrency": 5,
                    "max_urls": 10,
                    "include_discovered": True,
                }, db_path=db_path)
                flows = [r for r in results if r["topic"] == "crawler.flow"]
                flow_urls = {r["data"]["url"] for r in flows}
                assert f"http://127.0.0.1:{port}/" in flow_urls, f"seed missing: {flow_urls}"
                assert f"http://127.0.0.1:{port}/page2" in flow_urls, \
                    f"discovered URL not included as seed: {flow_urls}"
            finally:
                await runner.cleanup()
                proc.kill()
                await proc.wait()
                await results_bridge.stop()
                await feed_server.stop()

    def _make_self_signed_cert(self, tmp: str) -> tuple[Path, Path]:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.now(UTC) - timedelta(days=1))
            .not_valid_after(datetime.now(UTC) + timedelta(days=30))
            .add_extension(
                x509.SubjectAlternativeName([x509.IPAddress(ipaddress.IPv4Address("127.0.0.1"))]),
                critical=False,
            )
            .sign(key, hashes.SHA256())
        )
        cert_path = Path(tmp) / "cert.pem"
        key_path = Path(tmp) / "key.pem"
        cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        key_path.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption(),
            )
        )
        return cert_path, key_path

    @pytest.mark.asyncio
    async def test_tls_ssl_insecure_disables_verification(self):
        """Regression: --ssl-insecure must result in verify=False (insecure).

        Before the fix, ssl_insecure was passed AS verify, inverting the
        semantics and breaking fetches against self-signed targets.
        """
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            from aiohttp import web

            from pwnproxy.shared.bus.transports.tcp_bridge import (
                TcpBridgeClient,
                TcpBridgeServer,
            )

            cert_path, key_path = self._make_self_signed_cert(tmp)

            feed_server = TcpBridgeServer()
            await feed_server.start()

            app_handler = web.Application()
            app_handler.router.add_get("/", lambda r: web.Response(text="secure", content_type="text/html"))
            runner = web.AppRunner(app_handler)
            await runner.setup()
            ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ssl_ctx.load_cert_chain(str(cert_path), str(key_path))
            site = web.TCPSite(runner, "127.0.0.1", 0, ssl_context=ssl_ctx)
            await site.start()
            port = site._server.sockets[0].getsockname()[1]

            proc, db_path, event_port = await self._spawn_worker(tmp, feed_server, ["--ssl-insecure"])
            results: list[dict] = []
            results_bridge = TcpBridgeClient(
                host="127.0.0.1", port=event_port,
                on_event=lambda t, d: results.append({"topic": t, "data": d}),
            )
            await results_bridge.start()
            await _wait_results_subscribed(proc, event_port, results)

            try:
                _, results = await self._run_crawl(proc, results, {
                    "seeds": [f"https://127.0.0.1:{port}/"],
                    "depth": 1,
                    "rate_limit": 50,
                    "concurrency": 1,
                    "max_urls": 10,
                }, db_path=db_path)
                completed = [r for r in results if r["topic"] == "crawl.completed"]
                assert completed, f"crawl did not complete: {[r['topic'] for r in results]}"
                assert completed[0]["data"]["fetched"] >= 1, \
                    f"TLS fetch failed despite --ssl-insecure: {completed[0]['data']}"
            finally:
                await runner.cleanup()
                proc.kill()
                await proc.wait()
                await results_bridge.stop()
                await feed_server.stop()

    @pytest.mark.asyncio
    async def test_tls_without_ssl_insecure_verifies(self):
        """Without --ssl-insecure the self-signed fetch must fail (verify=True)."""
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            from aiohttp import web

            from pwnproxy.shared.bus.transports.tcp_bridge import (
                TcpBridgeClient,
                TcpBridgeServer,
            )

            cert_path, key_path = self._make_self_signed_cert(tmp)

            feed_server = TcpBridgeServer()
            await feed_server.start()

            app_handler = web.Application()
            app_handler.router.add_get("/", lambda r: web.Response(text="secure", content_type="text/html"))
            runner = web.AppRunner(app_handler)
            await runner.setup()
            ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ssl_ctx.load_cert_chain(str(cert_path), str(key_path))
            site = web.TCPSite(runner, "127.0.0.1", 0, ssl_context=ssl_ctx)
            await site.start()
            port = site._server.sockets[0].getsockname()[1]

            proc, db_path, event_port = await self._spawn_worker(tmp, feed_server, [])
            results: list[dict] = []
            results_bridge = TcpBridgeClient(
                host="127.0.0.1", port=event_port,
                on_event=lambda t, d: results.append({"topic": t, "data": d}),
            )
            await results_bridge.start()
            await _wait_results_subscribed(proc, event_port, results)

            try:
                _, results = await self._run_crawl(proc, results, {
                    "seeds": [f"https://127.0.0.1:{port}/"],
                    "depth": 1,
                    "rate_limit": 50,
                    "concurrency": 1,
                    "max_urls": 10,
                }, db_path=db_path)
                completed = [r for r in results if r["topic"] == "crawl.completed"]
                assert completed, f"crawl did not complete: {[r['topic'] for r in results]}"
                assert completed[0]["data"]["fetched"] == 0, \
                    "self-signed fetch should have failed with verification on"
                assert completed[0]["data"]["errors"] >= 1
            finally:
                await runner.cleanup()
                proc.kill()
                await proc.wait()
                await results_bridge.stop()
                await feed_server.stop()


# ── 8.10 API: 409 conflict + stop transition ──────────────────────────────


class TestCrawlerAPIConflict:
    @pytest.mark.asyncio
    async def test_start_conflict_409(self, api_client):
        from pwnproxy.transport.rest.app import app
        engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
        st = DiscoveredURLStorage(engine)
        await st.create_table()

        js = JobStorage(engine)
        jid = await js.create(job_type="active", config={"seeds": ["https://x.com"]})
        await js.update_status(jid, "running")

        sm = MagicMock()
        sm.get_crawler_engine.return_value = engine
        # Scope must allow the seed so the 409 tested here is the busy-slot
        # one, not the target-policy refusal (10-dic-2026).
        sm.scope = ScopeConfig({"enabled": True, "in_scope": ["target.com"]})
        app.state.session_manager = sm

        crawler_mock = MagicMock()
        crawler_mock.running = True
        app.state.crawler_process = crawler_mock

        client = api_client(app, raise_server_exceptions=False)
        resp = client.post("/api/v1/crawler/start", json={"seeds": ["https://target.com"]})
        assert resp.status_code == 409
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_concurrent_starts_exactly_one_wins(
        self, tmp_path, test_api_token, monkeypatch
    ):
        """Simultaneous ``POST /crawler/start``: exactly one creates the
        job (200, and the worker is told once), all others always get 409 —
        never two 200s, never a 500 from the race.

        The old ``list_active()`` → ``create()`` sequence was not atomic, so
        requests that all passed the check before any inserted each created
        a job. The storage layer now enforces a single active job; the
        losers surface as the same 409 the busy-slot check returns.

        ``list_active`` is delayed after returning its (real) result purely
        to widen the check-then-act window deterministically — without it
        the four handlers on one event loop serialise and even the old code
        passes by timing luck. The insert/index/409 path under test is the
        real one.
        """
        # importlib on purpose: ``pwnproxy.transport.rest.__init__`` binds
        # the name ``crawler`` to the router, shadowing the submodule for
        # every ``import ... crawler`` spelling.
        import importlib

        import httpx

        crawler_api = importlib.import_module("pwnproxy.transport.rest.crawler")
        from pwnproxy.transport.rest.app import app

        class SlowCheckStorage(JobStorage):
            async def list_active(self):
                rows = await super().list_active()
                await asyncio.sleep(0.3)
                return rows

        monkeypatch.setattr(crawler_api, "JobStorage", SlowCheckStorage)

        engine = create_async_engine(
            f"sqlite+aiosqlite:///{tmp_path / 'crawler.db'}", echo=False
        )
        st = DiscoveredURLStorage(engine)
        await st.create_table()

        sm = MagicMock()
        sm.get_crawler_engine.return_value = engine
        sm.scope = ScopeConfig({"enabled": True, "in_scope": ["target.com"]})
        app.state.session_manager = sm

        crawler_mock = MagicMock()
        crawler_mock.running = True
        crawler_mock.send_to_worker.return_value = True
        app.state.crawler_process = crawler_mock

        try:
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://testserver",
                headers={"Authorization": f"Bearer {test_api_token}"},
                timeout=30.0,
            ) as client:
                responses = await asyncio.gather(
                    *(
                        client.post(
                            "/api/v1/crawler/start", json={"seeds": ["https://target.com"]}
                        )
                        for _ in range(4)
                    )
                )
            assert sorted(r.status_code for r in responses) == [200, 409, 409, 409]

            js = JobStorage(engine)
            assert len(await js.list_all()) == 1
            assert len(await js.list_active()) == 1
            assert crawler_mock.send_to_worker.call_count == 1
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_stop_sends_intent_when_worker_alive(self, api_client):
        """Ownership: with the worker alive the API only sends the stop
        intent; the worker owns the RUNNING→STOPPING→CANCELLED transition."""
        from pwnproxy.transport.rest.app import app
        engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
        st = DiscoveredURLStorage(engine)
        await st.create_table()

        js = JobStorage(engine)
        jid = await js.create(job_type="active", config={"seeds": ["https://x.com"]})
        await js.update_status(jid, "running")

        sm = MagicMock()
        sm.get_crawler_engine.return_value = engine
        app.state.session_manager = sm

        crawler_mock = MagicMock()
        crawler_mock.running = True
        crawler_mock.send_to_worker.return_value = True
        app.state.crawler_process = crawler_mock

        client = api_client(app, raise_server_exceptions=False)
        resp = client.post("/api/v1/crawler/stop")
        assert resp.status_code == 200
        assert resp.json()["stopped"] is True
        assert resp.json()["job_id"] == jid
        # Intent response: no invented state, worker owns the transition.
        assert resp.json()["accepted"] is True
        assert "state" not in resp.json()

        # API must NOT write the state: the worker is the owner.
        job = await js.get(jid)
        assert job["status"] == "running"
        crawler_mock.send_to_worker.assert_called_once_with("crawl.stop", {"job_id": jid})
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_stop_transitions_job_when_worker_dead(self, api_client):
        """Ownership fallback: with the worker dead the API transitions the
        job itself so it never stays RUNNING forever."""
        from pwnproxy.transport.rest.app import app
        engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
        st = DiscoveredURLStorage(engine)
        await st.create_table()

        js = JobStorage(engine)
        jid = await js.create(job_type="active", config={"seeds": ["https://x.com"]})
        await js.update_status(jid, "running")

        sm = MagicMock()
        sm.get_crawler_engine.return_value = engine
        app.state.session_manager = sm

        crawler_mock = MagicMock()
        crawler_mock.running = False
        app.state.crawler_process = crawler_mock

        client = api_client(app, raise_server_exceptions=False)
        resp = client.post("/api/v1/crawler/stop")
        assert resp.status_code == 200
        assert resp.json()["state"] == "cancelled"

        job = await js.get(jid)
        assert job["status"] == "cancelled"
        assert job["finished_at"] is not None
        await engine.dispose()


# ── 8.11 Re-publish: persist_crawl_flow → traffic.db + flow_stored/done ────


class TestPersistCrawlFlow:
    def _payload(self, **overrides) -> dict:
        payload = {
            "method": "GET",
            "url": "https://target.com/crawled",
            "request_headers": {},
            "request_body": None,
            "response_headers": {"content-type": "text/html"},
            "response_body": "<html>hi</html>",
            "response_body_truncated": False,
            "status_code": 200,
            "duration_ms": 5.0,
            "tls": False,
            "_scan_while_crawl": False,
        }
        payload.update(overrides)
        return payload

    async def _make_engine(self):
        from pwnproxy.shared.db import init_db
        engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
        await init_db(engine)
        return engine

    @pytest.mark.asyncio
    async def test_writes_record_and_publishes_flow_stored(self):
        from pwnproxy.services.crawler.republish import persist_crawl_flow
        from pwnproxy.shared.hooks import HookBus

        engine = await self._make_engine()
        hb = HookBus()
        q_stored = hb.register("flow_stored")
        q_done = hb.register("done")
        try:
            db_id = await persist_crawl_flow(engine, hb, self._payload())
            assert db_id is not None

            stored = await asyncio.wait_for(q_stored.get(), timeout=1.0)
            assert stored["id"] == db_id
            assert stored["url"] == "https://target.com/crawled"

            # scan_while_crawl false → NO done event.
            with pytest.raises(asyncio.TimeoutError):
                await asyncio.wait_for(q_done.get(), timeout=0.2)

            from sqlalchemy import select
            from sqlalchemy.ext.asyncio import AsyncSession
            from sqlalchemy.orm import sessionmaker

            from pwnproxy.shared.db import FlowRecord
            factory = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
            async with factory() as session:
                row = (await session.execute(
                    select(FlowRecord).where(FlowRecord.id == db_id)
                )).scalar_one()
                assert row.url == "https://target.com/crawled"
                assert row.response_body == b"<html>hi</html>"
                assert row.status_code == 200
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_publishes_done_when_scan_while_crawl(self):
        from pwnproxy.services.crawler.republish import persist_crawl_flow
        from pwnproxy.services.session.manager import ScopeConfig
        from pwnproxy.shared.flow_filter import FlowFilter
        from pwnproxy.shared.hooks import HookBus

        engine = await self._make_engine()
        hb = HookBus()
        q_done = hb.register("done")
        # The auto-scan delivery needs a scope that authorises it: without a
        # gate (or with the scope off) the crawl still stores, but nothing is
        # handed to the scanners. Negative cases live in
        # tests/proxy/test_auto_scan_gate.py::TestCrawlRepublishGate.
        gate = FlowFilter(ScopeConfig({"enabled": True, "in_scope": ["target.com"]}))
        try:
            db_id = await persist_crawl_flow(
                engine, hb, self._payload(_scan_while_crawl=True), scan_gate=gate
            )
            assert db_id is not None

            done = await asyncio.wait_for(q_done.get(), timeout=1.0)
            assert done["id"] == str(db_id)
            assert done["url"] == "https://target.com/crawled"
            assert done["status_code"] == 200
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_returns_none_on_db_error(self):
        from pwnproxy.services.crawler.republish import persist_crawl_flow
        from pwnproxy.shared.hooks import HookBus

        engine = await self._make_engine()
        hb = HookBus()
        await engine.dispose()
        db_id = await persist_crawl_flow(engine, hb, self._payload())
        assert db_id is None

# ── 9.1 Bruteforce feature tests ────────────────────────────────────────────────

class TestBruteforceWordlist:
    def test_resolve_medium_builtin(self):
        words = resolve_wordlist("medium")
        assert len(words) > 3000
        assert all(isinstance(w, str) for w in words)

    def test_resolve_small_builtin(self):
        words = resolve_wordlist("small")
        assert len(words) >= 360

    def test_resolve_large_builtin(self):
        words = resolve_wordlist("large")
        assert len(words) >= 7000

    def test_resolve_custom_inline(self):
        words = resolve_wordlist(["admin", "login", "backup"])
        assert words == ["admin", "login", "backup"]

    def test_resolve_empty_list_raises(self):
        with pytest.raises((ValueError, TypeError)):
            resolve_wordlist([])

    def test_resolve_unknown_name_raises(self):
        with pytest.raises((ValueError, TypeError)):
            resolve_wordlist("nonexistent_wordlist_name")

    def test_estimate_requests_simple(self):
        words = ["admin", "login"]
        est = estimate_requests(words, extensions=[], base_urls=["https://x.com"])
        assert est == 2

    def test_estimate_requests_with_extensions(self):
        words = ["admin", "login"]
        est = estimate_requests(words, extensions=[".php", ".html"], base_urls=["https://x.com"])
        assert est == 6

    def test_estimate_requests_multiple_bases(self):
        words = ["admin"]
        est = estimate_requests(words, extensions=[".php"], base_urls=["https://a.com", "https://b.com"])
        assert est == 4


class TestBruteforceProbeBaseline:
    @pytest.mark.asyncio
    async def test_probe_returns_status_and_length(self):
        import httpx

        pages = {
            "https://target.com/admin": (200, b"<html>admin</html>"),
            "https://target.com/secret": (403, b"forbidden"),
        }

        async def _mock_get(url, **kwargs):
            if url in pages:
                status, body = pages[url]
                return httpx.Response(status_code=status, content=body, request=httpx.Request("GET", url))
            return httpx.Response(status_code=404, content=b"not found", request=httpx.Request("GET", url))

        fetcher = Fetcher.__new__(Fetcher)
        fetcher._client = AsyncMock()
        fetcher._client.get = _mock_get
        fetcher._limiter = AsyncMock()
        fetcher._limiter.acquire = AsyncMock()
        fetcher._timeout = 10
        fetcher._max_retries = 1
        fetcher._ssl_insecure = True

        result = await fetcher.probe("https://target.com/admin")
        assert result is not None
        status, length, ctype = result
        assert status == 200
        assert length > 0

    @pytest.mark.asyncio
    async def test_learn_baseline_discovers_firmas(self):
        import httpx

        from pwnproxy.services.crawler.fetcher import learn_baseline

        async def _mock_get(url, **kwargs):
            path = str(url).split("target.com")[-1]
            if path.startswith("/__nonexistent_"):
                return httpx.Response(status_code=200, content=b"<html>Custom 404</html>", request=httpx.Request("GET", url))
            return httpx.Response(status_code=404, content=b"Not Found", request=httpx.Request("GET", url))

        fetcher = Fetcher.__new__(Fetcher)
        fetcher._client = AsyncMock()
        fetcher._client.get = _mock_get
        fetcher._limiter = AsyncMock()
        fetcher._limiter.acquire = AsyncMock()
        fetcher._timeout = 10
        fetcher._max_retries = 1
        fetcher._ssl_insecure = True

        baseline = await learn_baseline(fetcher, "https://target.com", n=5)
        assert len(baseline) >= 1
        assert any(s == 200 for s, _ in baseline)


class TestBruteforceFilterAndURLs:
    def test_url_construction_with_extensions(self):
        words = ["admin", "login"]
        exts = [".php", ".html"]
        bases = ["https://target.com/"]
        urls = []
        for base in bases:
            for w in words:
                urls.append(f"{base}{w}")
                for ext in exts:
                    urls.append(f"{base}{w}{ext}")
        assert urls == [
            "https://target.com/admin",
            "https://target.com/admin.php",
            "https://target.com/admin.html",
            "https://target.com/login",
            "https://target.com/login.php",
            "https://target.com/login.html",
        ]

    def test_status_filter_default(self):
        default_filter = [200, 204, 301, 302, 307, 401, 403]
        assert 200 in default_filter
        assert 404 not in default_filter
        assert 500 not in default_filter

    def test_soft404_baseline_exclusion(self):
        baseline = {(200, 1234), (302, 0)}
        assert (200, 1234) in baseline
        assert (200, 9999) not in baseline
        assert (404, 0) not in baseline


class FakeBruteFetcher:
    """Fetcher double for bruteforce E2E: canned (status, length) per URL.

    Any URL not in ``responses`` gets ``default`` — models a server whose
    404 page is a custom 200 page of fixed size (soft-404 scenario).
    Class-level state so tests can configure it before the worker
    constructs its own instance inside _run_bruteforce.
    """

    default = (404, 13)
    responses: dict[str, tuple[int, int]] = {}
    last_instance = None

    def __init__(self, rate_limit: float = 10.0, verify: bool = False):
        self.calls: list[str] = []
        self.stop_called = False
        FakeBruteFetcher.last_instance = self

    async def start(self) -> None:
        pass

    async def stop(self) -> None:
        self.stop_called = True

    async def probe(self, url: str):
        self.calls.append(url)
        status, length = FakeBruteFetcher.responses.get(url, FakeBruteFetcher.default)
        return (status, length, "text/html")

    async def fetch(self, url: str):
        return None


def _make_brute_worker(storage, job_storage):
    """Build a CrawlerWorker via __new__ with test doubles injected."""
    from pwnproxy.services.crawler.crawler_worker import CrawlerWorker
    from pwnproxy.services.crawler.events import EventPublisher

    w = CrawlerWorker.__new__(CrawlerWorker)
    w._scope = _scope(["*target.com*"])
    w._ssl_insecure = False
    w._bridge = MagicMock()
    w._bridge.publish = AsyncMock()
    w._storage = storage
    w._job_storage = job_storage
    w._state = {"active_task": None, "active_job_id": None, "stop_requested": False}
    w._events = EventPublisher(w._bridge)
    return w


def _published_topics(worker) -> list[str]:
    return [c.args[0] for c in worker._bridge.publish.call_args_list]


class TestScopeUpdatedDuringActiveCrawl:
    """Regression (review blocker): a live scope.updated must affect an ACTIVE
    crawl — the engine holds a reference to the worker's scope object, so the
    update must mutate in place and new candidates must respect the new scope."""

    BASE = "https://target.com"

    @pytest.mark.asyncio
    async def test_scope_update_filters_candidates_mid_crawl(self, monkeypatch):
        import pwnproxy.services.crawler.crawler_worker as cw_mod
        from pwnproxy.services.crawler.crawler_worker import CrawlConfig

        engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
        st = DiscoveredURLStorage(engine)
        await st.create_table()
        js = JobStorage(engine)
        jid = await js.create(job_type="active")
        await js.transition_status(jid, "running")

        gate = asyncio.Event()
        base = self.BASE
        pages = {
            f"{base}/": '<a href="/a">a</a>',
            f"{base}/a": '<a href="/b">b</a> <a href="/c">c</a>',
            f"{base}/b": "b page",
            f"{base}/c": "c page",
        }

        class GatedFetcher:
            """Fetches canned pages; /a blocks on a gate so the test can
            inject the scope.updated between discovery of /a and its links."""

            def __init__(self):
                self.fetch_log: list[str] = []

            async def start(self):
                pass

            async def stop(self):
                pass

            async def fetch(self, url: str):
                self.fetch_log.append(url)
                if url == f"{base}/a":
                    await gate.wait()
                body = pages.get(url)
                if body is None:
                    return None
                return {
                    "method": "GET",
                    "url": url,
                    "request_headers": {},
                    "request_body": None,
                    "response_headers": {"content-type": "text/html"},
                    "response_body": body,
                    "response_body_truncated": False,
                    "status_code": 200,
                    "duration_ms": 1.0,
                    "tls": False,
                }

        fetcher = GatedFetcher()
        monkeypatch.setattr(cw_mod, "Fetcher", lambda **kw: fetcher)

        worker = _make_brute_worker(st, js)
        worker._scope = _scope(["*target.com*"])

        config = CrawlConfig(seeds=[f"{self.BASE}/"], depth=3, concurrency=1, rate_limit=1000.0)
        task = asyncio.create_task(worker._run_crawl(jid, config))

        # Wait until the seed was fetched and /a is parked on the gate.
        for _ in range(500):
            if f"{self.BASE}/a" in fetcher.fetch_log:
                break
            await asyncio.sleep(0.01)
        assert f"{self.BASE}/a" in fetcher.fetch_log, "fetch of /a never started"

        # Live scope update: exclude /b while the crawl is RUNNING.
        worker._on_parent_message("scope.updated", {
            "in_scope": ["*target.com*"],
            "out_of_scope": [f"{self.BASE}/b*"],
            "enabled": True,
        })
        gate.set()
        await asyncio.wait_for(task, timeout=10)

        fetched = set(fetcher.fetch_log)
        assert f"{self.BASE}/b" not in fetched, (
            f"/b was fetched despite live scope exclusion; fetched={fetched}"
        )
        assert f"{self.BASE}/c" in fetched, f"/c missing (still in scope); fetched={fetched}"

        job = await js.get(jid)
        assert job["status"] == "completed"
        await engine.dispose()


class TestBruteforceWorkerE2E:
    @pytest.mark.asyncio
    async def test_bruteforce_completes_cleanly_when_nothing_found(self, monkeypatch):
        """All-404 target: job completes with zero hits and clean stats."""
        import pwnproxy.services.crawler.crawler_worker as cw_mod
        from pwnproxy.services.crawler.crawler_worker import BruteforceConfig

        engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
        st = DiscoveredURLStorage(engine)
        await st.create_table()
        js = JobStorage(engine)
        jid = await js.create(job_type="bruteforce", config={"base_urls": ["https://target.com"]})
        try:
            fake = FakeBruteFetcher
            fake.default = (404, 13)
            fake.responses = {}
            monkeypatch.setattr(cw_mod, "Fetcher", fake)

            worker = _make_brute_worker(st, js)
            config = BruteforceConfig(
                base_urls=["https://target.com"],
                wordlist=["admin", "login", "soft404x"],
                extensions=[],
                detect_soft404=True,
                rate_limit=1000.0,
            )
            # Mimic _handle_bruteforce_start: job must be running first.
            await js.transition_status(jid, "running")
            await worker._run_bruteforce(jid, config)

            topics = _published_topics(worker)
            assert "bruteforce.completed" in topics
            assert "bruteforce.failed" not in topics

            completed = [c.args[1] for c in worker._bridge.publish.call_args_list if c.args[0] == "bruteforce.completed"][-1]
            assert completed["found"] == 0
            assert completed["probed"] == 3
            assert completed["errors"] == 0
            assert completed["maxed"] is False
            job = await js.get(jid)
            assert job["status"] == "completed"
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_bruteforce_soft404_filtered_and_hits_persisted(self, monkeypatch):
        """Custom 404 page (200 + fixed size): hits kept, soft-404 filtered out."""
        import pwnproxy.services.crawler.crawler_worker as cw_mod
        from pwnproxy.services.crawler.crawler_worker import BruteforceConfig

        engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
        st = DiscoveredURLStorage(engine)
        await st.create_table()
        js = JobStorage(engine)
        jid = await js.create(job_type="bruteforce", config={})
        try:
            fake = FakeBruteFetcher
            fake.default = (200, 500)  # every unknown path → custom 404 page
            fake.responses = {
                "https://target.com/admin": (200, 800),  # real hit (distinct size)
                "https://target.com/login": (403, 50),   # real hit, 403 in filter
                # soft404x keeps default → matches baseline → filtered
            }
            monkeypatch.setattr(cw_mod, "Fetcher", fake)

            worker = _make_brute_worker(st, js)
            config = BruteforceConfig(
                base_urls=["https://target.com"],
                wordlist=["admin", "login", "soft404x"],
                extensions=[],
                detect_soft404=True,
                rate_limit=1000.0,
            )
            FakeBruteFetcher.last_instance = None
            await js.transition_status(jid, "running")
            await worker._run_bruteforce(jid, config)

            completed = [c.args[1] for c in worker._bridge.publish.call_args_list if c.args[0] == "bruteforce.completed"][-1]
            assert completed["probed"] == 3
            assert completed["found"] == 2          # admin (200,800) + login (403,50)
            assert completed["soft404_filtered"] == 1  # soft404x matches baseline sig
            assert completed["skipped"] == 0
            assert completed["errors"] == 0

            rows = await st.list(limit=10)
            hit_urls = {r["url"] for r in rows}
            assert hit_urls == {"https://target.com/admin", "https://target.com/login"}
            assert all(r["source"] == "bruteforce" for r in rows)
            assert all(r["base_url"] == "https://target.com/" for r in rows)

            crawler_urls = [c.args[1] for c in worker._bridge.publish.call_args_list if c.args[0] == "crawler.url"]
            assert len(crawler_urls) == 2

            job = await js.get(jid)
            assert job["status"] == "completed"
            stats = json.loads(job["stats"])
            assert stats["found"] == 2
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_bruteforce_max_requests_backstop(self, monkeypatch):
        """max_requests truncates the queue and marks maxed=true (spec 3.6)."""
        import pwnproxy.services.crawler.crawler_worker as cw_mod
        from pwnproxy.services.crawler.crawler_worker import BruteforceConfig

        engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
        st = DiscoveredURLStorage(engine)
        await st.create_table()
        js = JobStorage(engine)
        jid = await js.create(job_type="bruteforce", config={})
        try:
            fake = FakeBruteFetcher
            fake.default = (404, 13)
            fake.responses = {}
            monkeypatch.setattr(cw_mod, "Fetcher", fake)

            worker = _make_brute_worker(st, js)
            config = BruteforceConfig(
                base_urls=["https://target.com"],
                wordlist=["a", "b", "c", "d", "e"],
                extensions=[".php"],          # 5 × 2 = 10 planned
                detect_soft404=False,
                max_requests=3,
                rate_limit=1000.0,
            )
            await js.transition_status(jid, "running")
            await worker._run_bruteforce(jid, config)

            completed = [c.args[1] for c in worker._bridge.publish.call_args_list if c.args[0] == "bruteforce.completed"][-1]
            assert completed["total_planned"] == 3
            assert len(fake.last_instance.calls) == 3   # only 3 probes actually sent
            assert completed["maxed"] is True
            assert completed["probed"] <= 3
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_bruteforce_out_of_scope_skipped_not_errors(self, monkeypatch):
        """Out-of-scope URLs count as skipped, NOT as errors."""
        import pwnproxy.services.crawler.crawler_worker as cw_mod
        from pwnproxy.services.crawler.crawler_worker import BruteforceConfig

        engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
        st = DiscoveredURLStorage(engine)
        await st.create_table()
        js = JobStorage(engine)
        jid = await js.create(job_type="bruteforce", config={})
        try:
            fake = FakeBruteFetcher
            fake.default = (200, 500)
            fake.responses = {}
            monkeypatch.setattr(cw_mod, "Fetcher", fake)

            worker = _make_brute_worker(st, js)
            config = BruteforceConfig(
                base_urls=["https://target.com", "https://other.com"],  # other.com fuera de scope
                wordlist=["admin"],
                extensions=[],
                detect_soft404=False,
                rate_limit=1000.0,
            )
            await js.transition_status(jid, "running")
            await worker._run_bruteforce(jid, config)

            completed = [c.args[1] for c in worker._bridge.publish.call_args_list if c.args[0] == "bruteforce.completed"][-1]
            assert completed["probed"] == 1
            assert completed["skipped"] == 1
            assert completed["errors"] == 0
            # Only the in-scope probe was actually sent.
            assert all("other.com" not in u for u in fake.last_instance.calls)
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_bruteforce_cooperative_stop_publishes_no_completed(self, monkeypatch):
        """Cooperative stop: no completed/failed events; fetcher still closed."""
        import pwnproxy.services.crawler.crawler_worker as cw_mod
        from pwnproxy.services.crawler.crawler_worker import BruteforceConfig

        engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
        st = DiscoveredURLStorage(engine)
        await st.create_table()
        try:
            fake = FakeBruteFetcher
            fake.default = (200, 500)
            fake.responses = {}
            monkeypatch.setattr(cw_mod, "Fetcher", fake)

            worker = _make_brute_worker(st, None)
            worker._state["stop_requested"] = True  # user already asked to stop
            config = BruteforceConfig(
                base_urls=["https://target.com"],
                wordlist=["admin", "login"],
                extensions=[],
                rate_limit=1000.0,
            )
            await worker._run_bruteforce(None, config)

            topics = _published_topics(worker)
            assert "bruteforce.completed" not in topics
            assert "bruteforce.failed" not in topics
            assert all(t.startswith("bruteforce.progress") for t in topics)
            assert fake.last_instance.stop_called is True
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_handle_bruteforce_stop_cancels_active_task(self):
        """Real stop handler: sets flag, cancels task, clears slot."""
        from pwnproxy.services.crawler.crawler_worker import CrawlerWorker

        engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
        st = DiscoveredURLStorage(engine)
        await st.create_table()
        try:
            js = JobStorage(engine)
            jid = await js.create(job_type="bruteforce", config={})

            worker = CrawlerWorker.__new__(CrawlerWorker)
            worker._job_storage = js
            worker._state = {"active_task": None, "active_job_id": None, "stop_requested": False}

            started = asyncio.Event()
            finished = asyncio.Event()

            async def _dummy():
                started.set()
                try:
                    await asyncio.sleep(30)
                except asyncio.CancelledError:
                    finished.set()
                    raise

            worker._state["active_task"] = asyncio.create_task(_dummy())
            task_ref = worker._state["active_task"]
            await asyncio.wait_for(started.wait(), timeout=1.0)

            worker._handle_bruteforce_stop({"job_id": jid})

            with pytest.raises(asyncio.CancelledError):
                await task_ref
            assert finished.is_set() is True
            assert worker._state["active_task"] is None
            assert worker._state["stop_requested"] is True

            # Give the fire-and-forget DB update a moment.
            await asyncio.sleep(0.05)
            job = await js.get(jid)
            assert job["status"] == "cancelled"
        finally:
            await engine.dispose()


class TestBruteforceAPICrossStop:
    @pytest.mark.asyncio
    async def test_bruteforce_stop_does_not_stop_crawl_job(self, api_client):
        """POST /bruteforce/stop must not touch a running crawl job."""
        from pwnproxy.transport.rest.app import app
        engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
        st = DiscoveredURLStorage(engine)
        await st.create_table()

        js = JobStorage(engine)
        crawl_jid = await js.create(job_type="active", config={"seeds": ["https://x.com"]})
        await js.update_status(crawl_jid, "running")

        sm = MagicMock()
        sm.get_crawler_engine.return_value = engine
        app.state.session_manager = sm
        app.state.crawler_process = MagicMock(running=True)

        client = api_client(app, raise_server_exceptions=False)
        resp = client.post("/api/v1/bruteforce/stop")
        assert resp.status_code == 200
        # Idempotent: no bruteforce job = success (crawl job untouched)
        assert resp.json()["stopped"] is True

        job = await js.get(crawl_jid)
        assert job["status"] == "running"  # untouched
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_crawl_stop_does_not_stop_bruteforce_job(self, api_client):
        """POST /crawler/stop must not touch a running bruteforce job."""
        from pwnproxy.transport.rest.app import app
        engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
        st = DiscoveredURLStorage(engine)
        await st.create_table()

        js = JobStorage(engine)
        bf_jid = await js.create(job_type="bruteforce", config={"base_urls": ["https://x.com"]})
        await js.update_status(bf_jid, "running")

        sm = MagicMock()
        sm.get_crawler_engine.return_value = engine
        app.state.session_manager = sm
        app.state.crawler_process = MagicMock(running=True)

        client = api_client(app, raise_server_exceptions=False)
        resp = client.post("/api/v1/crawler/stop")
        assert resp.status_code == 200
        # Idempotent: no crawl job = success (bruteforce job untouched)
        assert resp.json()["stopped"] is True

        job = await js.get(bf_jid)
        assert job["status"] == "running"
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_bruteforce_stop_sends_intent_when_worker_alive(self, api_client):
        """Ownership: worker alive → API sends intent, worker writes state."""
        from pwnproxy.transport.rest.app import app
        engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
        st = DiscoveredURLStorage(engine)
        await st.create_table()

        js = JobStorage(engine)
        bf_jid = await js.create(job_type="bruteforce", config={"base_urls": ["https://x.com"]})
        await js.update_status(bf_jid, "running")

        sm = MagicMock()
        sm.get_crawler_engine.return_value = engine
        app.state.session_manager = sm

        crawler_mock = MagicMock()
        crawler_mock.running = True
        app.state.crawler_process = crawler_mock

        client = api_client(app, raise_server_exceptions=False)
        resp = client.post("/api/v1/bruteforce/stop")
        assert resp.status_code == 200
        data = resp.json()
        assert data["stopped"] is True
        assert data["job_id"] == bf_jid
        assert data["accepted"] is True
        assert "state" not in data
        crawler_mock.send_to_worker.assert_called_once()
        topic = crawler_mock.send_to_worker.call_args.args[0]
        assert topic == "bruteforce.stop"

        # API must NOT write the state.
        job = await js.get(bf_jid)
        assert job["status"] == "running"
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_bruteforce_stop_transitions_job_when_worker_dead(self, api_client):
        """Ownership fallback: worker dead → API cancels the job itself."""
        from pwnproxy.transport.rest.app import app
        engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
        st = DiscoveredURLStorage(engine)
        await st.create_table()

        js = JobStorage(engine)
        bf_jid = await js.create(job_type="bruteforce", config={"base_urls": ["https://x.com"]})
        await js.update_status(bf_jid, "running")

        sm = MagicMock()
        sm.get_crawler_engine.return_value = engine
        app.state.session_manager = sm
        app.state.crawler_process = MagicMock(running=False)

        client = api_client(app, raise_server_exceptions=False)
        resp = client.post("/api/v1/bruteforce/stop")
        assert resp.status_code == 200
        assert resp.json()["state"] == "cancelled"

        job = await js.get(bf_jid)
        assert job["status"] == "cancelled"
        await engine.dispose()


class TestWordlistLazyLoading:
    def test_builtin_sizes_lazy_and_cached(self):
        from pwnproxy.services.crawler import wordlist as wl

        wl._sizes_cache = None
        sizes = wl.builtin_sizes()
        assert set(sizes.keys()) == {"small", "medium", "large"}
        assert sizes["small"] >= 360
        # Second call served from cache (same dict object).
        assert wl.builtin_sizes() is sizes

    def test_resolve_unknown_name_still_rejected_without_loading(self):
        from pwnproxy.services.crawler.wordlist import resolve_wordlist
        with pytest.raises(ValueError):
            resolve_wordlist("no_such_wordlist")


class TestBruteforceAPI:
    @pytest.mark.asyncio
    async def test_start_422_no_base_urls(self, api_client):
        from pwnproxy.transport.rest.app import app
        engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
        st = DiscoveredURLStorage(engine)
        await st.create_table()
        sm = MagicMock()
        sm.get_crawler_engine.return_value = engine
        sm.scope = ScopeConfig({"enabled": False, "in_scope": [], "out_of_scope": []})
        app.state.session_manager = sm
        crawler_mock = MagicMock()
        crawler_mock.running = True
        app.state.crawler_process = crawler_mock
        client = api_client(app, raise_server_exceptions=False)
        resp = client.post("/api/v1/bruteforce/start", json={"base_urls": []})
        assert resp.status_code == 422
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_start_409_job_already_active(self, api_client):
        from pwnproxy.transport.rest.app import app
        engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
        st = DiscoveredURLStorage(engine)
        await st.create_table()
        js = JobStorage(engine)
        await js.create(job_type="active", config={"seeds": ["https://x.com"]})
        await js.update_status(1, "running")
        sm = MagicMock()
        sm.get_crawler_engine.return_value = engine
        # Scope must allow the base URL so the 409 tested here is the busy-slot
        # one, not the target-policy refusal (10-dic-2026).
        sm.scope = ScopeConfig({"enabled": True, "in_scope": ["target.com"]})
        app.state.session_manager = sm
        crawler_mock = MagicMock()
        crawler_mock.running = True
        app.state.crawler_process = crawler_mock
        client = api_client(app, raise_server_exceptions=False)
        resp = client.post("/api/v1/bruteforce/start", json={"base_urls": ["https://target.com"]})
        assert resp.status_code == 409
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_start_200_success(self, api_client):
        from pwnproxy.transport.rest.app import app
        engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
        st = DiscoveredURLStorage(engine)
        await st.create_table()
        sm = MagicMock()
        sm.get_crawler_engine.return_value = engine
        # Target policy (10-dic-2026): the 200 path requires an on scope with
        # rules covering the base URL; this test used to run with the scope
        # disabled and a partial per-URL check that let it through.
        sm.scope = ScopeConfig({"enabled": True, "in_scope": ["target.com"]})
        app.state.session_manager = sm
        crawler_mock = MagicMock()
        crawler_mock.running = True
        crawler_mock.send_to_worker.return_value = True
        app.state.crawler_process = crawler_mock
        client = api_client(app, raise_server_exceptions=False)
        resp = client.post("/api/v1/bruteforce/start", json={"base_urls": ["https://target.com"]})
        assert resp.status_code == 200
        data = resp.json()
        assert "job_id" in data
        assert data["status"] == "running"
        assert data["total_estimated"] > 0
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_stop_no_active(self, api_client):
        from pwnproxy.transport.rest.app import app
        engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
        st = DiscoveredURLStorage(engine)
        await st.create_table()
        sm = MagicMock()
        sm.get_crawler_engine.return_value = engine
        app.state.session_manager = sm
        client = api_client(app, raise_server_exceptions=False)
        resp = client.post("/api/v1/bruteforce/stop")
        assert resp.status_code == 200
        # Idempotent: no active job = success
        assert resp.json()["stopped"] is True
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_wordlists_endpoint(self, api_client):
        from pwnproxy.transport.rest.app import app
        client = api_client(app, raise_server_exceptions=False)
        resp = client.get("/api/v1/bruteforce/wordlists")
        assert resp.status_code == 200
        data = resp.json()
        names = [w["name"] for w in data["wordlists"]]
        assert "small" in names
        assert "medium" in names
        assert "large" in names

    @pytest.mark.asyncio
    async def test_status_shows_bruteforce_job(self, api_client):
        from pwnproxy.transport.rest.app import app
        engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
        st = DiscoveredURLStorage(engine)
        await st.create_table()
        js = JobStorage(engine)
        jid = await js.create(job_type="bruteforce", config={"base_urls": ["https://x.com"]})
        await js.update_status(jid, "running")
        sm = MagicMock()
        sm.get_crawler_engine.return_value = engine
        app.state.session_manager = sm
        crawler_mock = MagicMock()
        crawler_mock.status.return_value = {"running": True, "pid": 1234}
        app.state.crawler_process = crawler_mock
        client = api_client(app, raise_server_exceptions=False)
        resp = client.get("/api/v1/crawler/status")
        data = resp.json()
        assert data["running"] is True
        assert len(data["active_jobs"]) == 1
        assert data["active_jobs"][0]["type"] == "bruteforce"
        await engine.dispose()


class TestBruteforceWSEvents:
    @pytest.mark.asyncio
    async def test_bruteforce_completed_dispatched(self):
        from pwnproxy.shared.hooks import HookBus
        hb = HookBus()
        q = hb.register("bruteforce.completed")
        hb.publish("bruteforce.completed", {"job_id": 1, "hits": 5, "tested": 100})
        payload = await asyncio.wait_for(q.get(), timeout=1.0)
        assert payload["job_id"] == 1
        assert payload["hits"] == 5

    @pytest.mark.asyncio
    async def test_bruteforce_started_dispatched(self):
        from pwnproxy.shared.hooks import HookBus
        hb = HookBus()
        q = hb.register("bruteforce.started")
        hb.publish("bruteforce.started", {"job_id": 1})
        payload = await asyncio.wait_for(q.get(), timeout=1.0)
        assert payload["job_id"] == 1

    @pytest.mark.asyncio
    async def test_bruteforce_progress_dispatched(self):
        from pwnproxy.shared.hooks import HookBus
        hb = HookBus()
        q = hb.register("bruteforce.progress")
        hb.publish("bruteforce.progress", {"job_id": 1, "tested": 500, "hits": 3})
        payload = await asyncio.wait_for(q.get(), timeout=1.0)
        assert payload["tested"] == 500

    @pytest.mark.asyncio
    async def test_bruteforce_failed_dispatched(self):
        from pwnproxy.shared.hooks import HookBus
        hb = HookBus()
        q = hb.register("bruteforce.failed")
        hb.publish("bruteforce.failed", {"error": "timeout"})
        payload = await asyncio.wait_for(q.get(), timeout=1.0)
        assert payload["error"] == "timeout"

