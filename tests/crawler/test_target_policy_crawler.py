"""Target policy inside the crawler: engine, worker refusals, live scope, redirects.

Second and third layer of defence (Eric, 10-dic-2026): even behind the REST
gate, the engine must never fetch a seed outside the scope, redirect Location
candidates go through the same filter, the worker re-verifies on
``crawl.start`` / ``bruteforce.start`` (refusing with ``crawl.blocked`` and a
failed job row instead of ``*.started``), a live ``scope.updated`` that closes
the gate stops the running job with the policy reason, and passive discovery
persists nothing while the gate is closed.

Every case here fails against the pre-change code: those layers had no notion
of the global gate and fetched/refused according to ``is_in_scope`` alone
(which returns True for everything when the scope is off or rule-less).
"""

import asyncio
from unittest.mock import AsyncMock, MagicMock

import pytest
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.services.crawler.crawler_worker import CrawlerWorker
from pwnproxy.services.crawler.engine import CrawlConfig, CrawlEngine
from pwnproxy.services.crawler.events import EventPublisher
from pwnproxy.services.crawler.storage import DiscoveredURLStorage, JobStorage
from pwnproxy.services.crawler.strategies.passive import extract_and_persist
from pwnproxy.services.session.manager import ScopeConfig

OFF_MSG_CRAWL = (
    "Crawl not started: the scope is off. Turn the scope on and add at least one target."
)
OFF_MSG_BRUTE = (
    "Brute force not started: the scope is off. Turn the scope on and add at least one target."
)


def _scope(in_scope: list[str], out: list[str] | None = None, enabled: bool = True) -> ScopeConfig:
    return ScopeConfig({"enabled": enabled, "in_scope": in_scope, "out_of_scope": out or []})


class FakeFetcher:
    """In-memory fetcher: canned body/headers per URL, logs every fetch."""

    def __init__(self, pages: dict[str, dict], verify: bool = False, rate_limit: float = 10.0):
        self.pages = pages  # url -> {"body": str|None, "headers": dict}
        self.verify = verify
        self.rate_limit = rate_limit
        self.fetch_log: list[str] = []

    async def start(self) -> None:
        pass

    async def stop(self) -> None:
        pass

    async def fetch(self, url: str):
        self.fetch_log.append(url)
        page = self.pages.get(url)
        if page is None:
            return None
        return {
            "method": "GET",
            "url": url,
            "request_headers": {},
            "request_body": None,
            "response_headers": page.get("headers") or {"content-type": "text/html"},
            "response_body": page.get("body"),
            "response_body_truncated": False,
            "status_code": page.get("status", 200),
            "duration_ms": 1.0,
            "tls": False,
        }


def _run_engine(engine: CrawlEngine, fetcher: FakeFetcher) -> list[dict]:
    async def _collect():
        out = []
        async for flow in engine.run(fetcher):
            out.append(flow)
        return out

    return asyncio.run(_collect())


# ── Engine: seeds are gated, not just enqueued ────────────────────────────


class TestEngineSeedFilter:
    def test_out_of_scope_seed_is_never_fetched(self):
        """The audit case: a loopback seed under a host-restricted scope."""
        engine = CrawlEngine(
            config=CrawlConfig(seeds=["http://127.0.0.1:8000/admin"], depth=1),
            scope=_scope(["*://allowed.example/*"]),
        )
        # Pinned at construction too: the seed must never enter the queue or
        # the visited set, not merely be skipped at dequeue time (a mutated
        # ``__post_init__`` would still pass a fetch-log-only assertion).
        assert (engine._queue.qsize(), "http://127.0.0.1:8000/admin" in engine._visited) == (
            0, False
        )
        fetcher = FakeFetcher({"http://127.0.0.1:8000/admin": {"body": "x"}})

        flows = _run_engine(engine, fetcher)

        assert (flows, fetcher.fetch_log) == ([], [])

    def test_closed_gate_skips_seeds_that_would_otherwise_match(self):
        """Scope off makes is_in_scope pass everything — the gate must not."""
        engine = CrawlEngine(
            config=CrawlConfig(seeds=["https://target.com/"], depth=1),
            scope=_scope(["*://target.com/*"], enabled=False),
        )
        assert engine._queue.qsize() == 0
        fetcher = FakeFetcher({"https://target.com/": {"body": "<a href='/a'>a</a>"}})

        flows = _run_engine(engine, fetcher)

        assert (flows, fetcher.fetch_log) == ([], [])

    def test_mixed_seeds_fetch_only_the_in_scope_ones(self):
        engine = CrawlEngine(
            config=CrawlConfig(
                seeds=["https://target.com/", "http://127.0.0.1:8000/admin"], depth=1
            ),
            scope=_scope(["*://target.com/*"]),
        )
        assert engine._queue.qsize() == 1
        fetcher = FakeFetcher({
            "https://target.com/": {"body": "leaf"},
            "http://127.0.0.1:8000/admin": {"body": "admin"},
        })

        flows = _run_engine(engine, fetcher)

        assert fetcher.fetch_log == ["https://target.com/"]
        assert [f["url"] for f in flows] == ["https://target.com/"]


class TestRedirectLocationGoesThroughTheGate:
    """Redirections decision (design): the fetcher never follows redirects;
    Location headers become candidates that pass the SAME target-policy
    filter as any other link. A Location pointing out of scope is therefore
    never downloaded."""

    BASE = "https://target.com"

    def test_location_header_out_of_scope_is_not_followed(self):
        engine = CrawlEngine(
            config=CrawlConfig(seeds=[f"{self.BASE}/"], depth=2),
            scope=_scope(["*://target.com/*"]),
        )
        fetcher = FakeFetcher({
            f"{self.BASE}/": {
                "status": 302,
                "headers": {
                    "content-type": "text/html",
                    "location": "http://evil.example/phish",
                },
                "body": '<a href="/ok">ok</a>',
            },
            "http://evil.example/phish": {"body": "phish"},
            f"{self.BASE}/ok": {"body": "ok page"},
        })

        flows = _run_engine(engine, fetcher)

        assert fetcher.fetch_log == [f"{self.BASE}/", f"{self.BASE}/ok"]
        assert {f["url"] for f in flows} == {f"{self.BASE}/", f"{self.BASE}/ok"}

    def test_location_header_in_scope_is_enqueued_and_fetched(self):
        """Control: the filter skips offenders only, it does not skip all."""
        engine = CrawlEngine(
            config=CrawlConfig(seeds=[f"{self.BASE}/"], depth=2),
            scope=_scope(["*://target.com/*"]),
        )
        fetcher = FakeFetcher({
            f"{self.BASE}/": {
                "status": 302,
                "headers": {
                    "content-type": "text/html",
                    "location": f"{self.BASE}/moved",
                },
                "body": "",
            },
            f"{self.BASE}/moved": {"body": "moved page"},
        })

        flows = _run_engine(engine, fetcher)

        assert sorted(fetcher.fetch_log) == sorted([f"{self.BASE}/", f"{self.BASE}/moved"])
        assert {f["url"] for f in flows} == {f"{self.BASE}/", f"{self.BASE}/moved"}


# ── Worker: re-verification on crawl.start / bruteforce.start ─────────────


def _make_worker(scope: ScopeConfig):
    """Build a CrawlerWorker via __new__ with doubles (repo test pattern)."""
    w = CrawlerWorker.__new__(CrawlerWorker)
    w._scope = scope
    w._ssl_insecure = False
    w._bridge = MagicMock()
    w._bridge.publish = AsyncMock()
    w._storage = None
    w._job_storage = None
    w._lifecycle_obj = None
    w._running = False
    w._state = {
        "active_task": None,
        "active_job_id": None,
        "active_job_type": None,
        "stop_requested": False,
    }
    w._events = EventPublisher(w._bridge)
    return w


def _published(worker) -> list[tuple[str, dict]]:
    return [(c.args[0], c.args[1]) for c in worker._bridge.publish.call_args_list]


async def _wait_until(
    condition, timeout: float = 5.0, interval: float = 0.01
) -> None:
    """Poll ``condition`` (async, returns bool) until true or the deadline.

    On timeout it simply returns: the assertions that follow fail with their
    own message instead of a generic timeout error.
    """
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while True:
        if await condition():
            return
        if loop.time() >= deadline:
            return
        await asyncio.sleep(interval)


class TestWorkerRefusesStartsOutsidePolicy:
    @pytest.mark.asyncio
    async def test_crawl_start_with_scope_off_fails_the_job_and_publishes_blocked(self):
        engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
        await DiscoveredURLStorage(engine).create_table()
        js = JobStorage(engine)
        jid = await js.create(job_type="active", config={"seeds": ["https://target.com/"]})
        w = _make_worker(ScopeConfig({"enabled": False}))
        w._job_storage = js
        try:
            await w._handle_crawl_start(
                {"job_id": jid, "config": {"seeds": ["https://target.com/"]}}
            )

            job = await js.get(jid)
            assert (job["status"], job["error"]) == ("failed", OFF_MSG_CRAWL)
            assert _published(w) == [("crawl.blocked", {
                "job_type": "crawl",
                "reason": "scope_off",
                "message": OFF_MSG_CRAWL,
                "urls": [],
                "job_id": jid,
            })]
            assert w._state["active_task"] is None
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_bruteforce_start_with_seed_out_of_scope_lists_it_in_the_event(self):
        engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
        await DiscoveredURLStorage(engine).create_table()
        js = JobStorage(engine)
        jid = await js.create(job_type="bruteforce", config={})
        w = _make_worker(_scope(["*://allowed.example/*"]))
        w._job_storage = js
        bad = "http://127.0.0.1:8000/admin"
        try:
            await w._handle_bruteforce_start(
                {"job_id": jid, "config": {"base_urls": [bad]}}
            )

            message = (
                "Brute force not started: out of scope: " + bad +
                ". Add them to the scope or remove them."
            )
            job = await js.get(jid)
            assert (job["status"], job["error"]) == ("failed", message)
            assert _published(w) == [("crawl.blocked", {
                "job_type": "bruteforce",
                "reason": "out_of_scope",
                "message": message,
                "urls": [bad],
                "job_id": jid,
            })]
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_refusal_never_publishes_started(self):
        """No crawl.started story at all: consumers hear only crawl.blocked."""
        w = _make_worker(ScopeConfig({"enabled": True, "in_scope": []}))
        await w._handle_crawl_start({"job_id": None, "config": {"seeds": ["https://x/"]}})

        assert [topic for topic, _ in _published(w)] == ["crawl.blocked"]


# ── Worker: live scope update closing the gate mid-job ────────────────────


class TestLiveScopeCloseBlocksRunningJob:
    @pytest.mark.asyncio
    async def test_scope_off_mid_job_fails_with_policy_reason_and_stops_task(self):
        engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
        await DiscoveredURLStorage(engine).create_table()
        js = JobStorage(engine)
        jid = await js.create(job_type="active", config={"seeds": ["https://target.com/"]})
        await js.transition_status(jid, "running")
        w = _make_worker(_scope(["*://target.com/*"]))
        w._job_storage = js
        # A job "in flight": a task that blocks until cancelled.
        blocked = asyncio.create_task(asyncio.Event().wait())
        w._state["active_task"] = blocked
        w._state["active_job_id"] = jid
        w._state["active_job_type"] = "crawl"
        try:
            w._on_parent_message(
                "scope.updated",
                {"enabled": False, "in_scope": ["*://target.com/*"], "out_of_scope": []},
            )
            # The block runs as its own task; wait until everything the test
            # checks is in place: ``crawl.blocked`` published (after safe_fail
            # and task.cancel) AND ``blocked`` actually finished — ``cancel()``
            # only schedules it, so the publish can land first.
            async def _block_finished() -> bool:
                return blocked.done() and "crawl.blocked" in [
                    topic for topic, _ in _published(w)
                ]

            await _wait_until(_block_finished)

            topics = [topic for topic, _ in _published(w)]
            assert topics == ["crawl.blocked"]
            event_payload = _published(w)[0][1]
            assert (event_payload["reason"], event_payload["job_id"]) == ("scope_off", jid)
            assert event_payload["message"] == (
                "Crawl not started: the scope is off. Turn the scope on "
                "and add at least one target."
            )
            job = await js.get(jid)
            assert job["status"] == "failed"
            assert job["error"] == event_payload["message"]
            assert blocked.cancelled() or blocked.done()
            assert w._state["stop_requested"] is True
            # No generic failure noise: the single crawl.blocked story stands.
            assert "crawl.failed" not in topics
        finally:
            if not blocked.done():
                blocked.cancel()
            await engine.dispose()


# ── Passive discovery: the global gate silences extraction entirely ───────


class TestPassiveDiscoveryRespectsGate:
    @pytest.mark.asyncio
    async def test_gate_closed_extracts_and_persists_nothing(self):
        engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
        await DiscoveredURLStorage(engine).create_table()
        st = DiscoveredURLStorage(engine)
        bridge = MagicMock()
        bridge.publish = AsyncMock()
        events = EventPublisher(bridge)
        flow = {
            "url": "https://target.com/page",
            "method": "GET",
            "response_headers": {"content-type": "text/html"},
            "response_body": '<a href="/secret">s</a>',
        }

        await extract_and_persist(flow, ScopeConfig({"enabled": False}), st, events)

        assert (await st.count(), bridge.publish.call_count) == (0, 0)

    @pytest.mark.asyncio
    async def test_gate_open_persists_in_scope_links(self):
        """Control: the gate does not disable discovery when open."""
        engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
        await DiscoveredURLStorage(engine).create_table()
        st = DiscoveredURLStorage(engine)
        bridge = MagicMock()
        bridge.publish = AsyncMock()
        events = EventPublisher(bridge)
        flow = {
            "url": "https://target.com/page",
            "method": "GET",
            "response_headers": {"content-type": "text/html"},
            "response_body": '<a href="/secret">s</a>',
        }

        await extract_and_persist(flow, _scope(["*://target.com/*"]), st, events)

        rows = await st.list(limit=10)
        assert [r["url"] for r in rows] == ["https://target.com/secret"]
