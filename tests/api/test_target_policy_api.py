"""API gate of the target policy: refusals, structured detail and events.

Contract (Eric, 10-dic-2026): ``POST /crawler/start`` and
``POST /bruteforce/start`` refuse — **before creating any job row** — when the
scope is off or has no include rules (``409``) or when some target URL is out
of scope (``422``). The ``detail`` is structured
(``{"reason", "message", "urls"}``, sentence owned by the server) and each
refusal publishes ``crawl.blocked`` on the hook bus with
``{job_type, reason, message, urls, session_id?}`` so every consumer hears it.

Every case here fails against the pre-change code: those endpoints had no
global gate at all (only a partial per-URL text check in bruteforce), created
the job row first, published no event, and answered plain-text details.
"""

from unittest.mock import MagicMock

import pytest
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.services.crawler.storage import DiscoveredURLStorage, JobStorage
from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.shared.hooks import HookBus, _HookChannelQueue
from pwnproxy.transport.rest.app import app

# ── Contract sentences (verbatim from build_target_blocked_message) ────────


def _off(job: str) -> dict:
    return {
        "reason": "scope_off",
        "message": f"{job} not started: the scope is off. "
                   "Turn the scope on and add at least one target.",
        "urls": [],
    }


def _no_rules(job: str) -> dict:
    return {
        "reason": "scope_no_rules",
        "message": f"{job} not started: the scope has no include rules. "
                   "Add at least one target.",
        "urls": [],
    }


def _out_of_scope(job: str, *urls: str) -> dict:
    joined = ", ".join(urls)
    return {
        "reason": "out_of_scope",
        "message": f"{job} not started: out of scope: {joined}. "
                   "Add them to the scope or remove them.",
        "urls": list(urls),
    }


def _event(detail: dict, job_type: str) -> dict:
    """The crawl.blocked payload for a refusal: detail fields + job_type."""
    return {"job_type": job_type, **detail, "session_id": "demo"}


BAD_IP = "http://127.0.0.1:8000/admin"


@pytest.fixture
def harness(api_client):
    """Mount a controlled session manager + real HookBus on the API app."""

    async def build(scope) -> tuple[object, object, _HookChannelQueue, JobStorage]:
        engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
        await DiscoveredURLStorage(engine).create_table()

        sm = MagicMock()
        sm.active_name = "demo"
        sm.scope = scope
        sm.get_crawler_engine.return_value = engine
        sm.get_proxy_engine.return_value = None
        app.state.session_manager = sm

        bus = HookBus()
        queue = bus.register("crawl.blocked")  # subscribe BEFORE publishing
        app.state.hook_bus = bus

        crawler_mock = MagicMock()
        crawler_mock.running = True
        crawler_mock.send_to_worker.return_value = True
        app.state.crawler_process = crawler_mock

        client = api_client(app, raise_server_exceptions=False)
        return client, engine, queue, JobStorage(engine)

    yield build

    for attribute in ("session_manager", "hook_bus", "crawler_process"):
        if hasattr(app.state, attribute):
            delattr(app.state, attribute)


def _drain(queue: _HookChannelQueue) -> list[dict]:
    """Drain the subscriber queue synchronously (publish is sync)."""
    out = []
    while True:
        try:
            out.append(queue.get_nowait())
        except Exception:
            return out


class TestCrawlStartGate:
    @pytest.mark.asyncio
    async def test_scope_off_is_409_and_leaves_no_job_row(self, harness):
        client, engine, queue, storage = await harness(
            ScopeConfig({"enabled": False, "in_scope": ["allowed.example"]})
        )
        try:
            resp = client.post(
                "/api/v1/crawler/start", json={"seeds": ["https://allowed.example/"]}
            )
            assert (resp.status_code, resp.json()) == (409, {"detail": _off("Crawl")})
            assert _drain(queue) == [_event(_off("Crawl"), "crawl")]
            assert await storage.list_active() == []
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_scope_on_without_rules_is_409(self, harness):
        client, engine, queue, storage = await harness(
            ScopeConfig({"enabled": True, "in_scope": []})
        )
        try:
            resp = client.post(
                "/api/v1/crawler/start", json={"seeds": ["https://anything.example/"]}
            )
            assert (resp.status_code, resp.json()) == (409, {"detail": _no_rules("Crawl")})
            assert _drain(queue) == [_event(_no_rules("Crawl"), "crawl")]
            assert await storage.list_active() == []
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_seed_out_of_scope_is_422_listing_only_the_offender(self, harness):
        client, engine, queue, storage = await harness(
            ScopeConfig({"enabled": True, "in_scope": ["*://allowed.example/*"]})
        )
        try:
            resp = client.post(
                "/api/v1/crawler/start",
                json={"seeds": ["https://allowed.example/", BAD_IP]},
            )
            expected = _out_of_scope("Crawl", BAD_IP)
            assert (resp.status_code, resp.json()) == (422, {"detail": expected})
            assert _drain(queue) == [_event(expected, "crawl")]
            assert await storage.list_active() == []
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_unreadable_scope_fails_closed_with_409(self, harness):
        """A stand-in scope must not duck-type its way through the gate."""
        client, engine, queue, storage = await harness(MagicMock())
        try:
            resp = client.post("/api/v1/crawler/start", json={"seeds": [BAD_IP]})
            assert (resp.status_code, resp.json()) == (409, {"detail": _off("Crawl")})
            assert await storage.list_active() == []
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_in_scope_seed_starts_and_publishes_no_event(self, harness):
        client, engine, queue, storage = await harness(
            ScopeConfig({"enabled": True, "in_scope": ["*://target.com/*"]})
        )
        try:
            resp = client.post(
                "/api/v1/crawler/start", json={"seeds": ["https://target.com/app"]}
            )
            body = resp.json()
            assert (resp.status_code, body["status"]) == (200, "running")
            assert isinstance(body["job_id"], int)
            assert _drain(queue) == []
        finally:
            await engine.dispose()


class TestBruteForceStartGate:
    @pytest.mark.asyncio
    async def test_scope_off_is_409(self, harness):
        client, engine, queue, storage = await harness(
            ScopeConfig({"enabled": False, "in_scope": ["allowed.example"]})
        )
        try:
            resp = client.post(
                "/api/v1/bruteforce/start",
                json={"base_urls": ["https://allowed.example/"], "wordlist": "small"},
            )
            assert (resp.status_code, resp.json()) == (409, {"detail": _off("Brute force")})
            assert _drain(queue) == [_event(_off("Brute force"), "bruteforce")]
            assert await storage.list_active() == []
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_base_url_out_of_scope_is_422_not_a_text_detail(self, harness):
        client, engine, queue, storage = await harness(
            ScopeConfig({"enabled": True, "in_scope": ["*://allowed.example/*"]})
        )
        try:
            resp = client.post(
                "/api/v1/bruteforce/start",
                json={"base_urls": [BAD_IP], "wordlist": "small"},
            )
            expected = _out_of_scope("Brute force", BAD_IP)
            assert (resp.status_code, resp.json()) == (422, {"detail": expected})
            assert _drain(queue) == [_event(expected, "bruteforce")]
            assert await storage.list_active() == []
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_in_scope_base_url_starts_and_publishes_no_event(self, harness):
        client, engine, queue, storage = await harness(
            ScopeConfig({"enabled": True, "in_scope": ["*://target.com/*"]})
        )
        try:
            resp = client.post(
                "/api/v1/bruteforce/start",
                json={"base_urls": ["https://target.com/"], "wordlist": "small"},
            )
            body = resp.json()
            assert (resp.status_code, body["status"]) == (200, "running")
            assert isinstance(body["job_id"], int)
            assert _drain(queue) == []
        finally:
            await engine.dispose()
