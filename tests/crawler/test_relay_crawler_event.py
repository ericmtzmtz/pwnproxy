"""``relay_crawler_event``: what a crawler worker reports lands in the active session.

The callback used to live inside ``pwnproxy start`` and passed the traffic
engine the process captured at startup, so after switching sessions the crawled
flows were written to the previous session's ``traffic.db``. The relay now asks
the session manager for the engine on every event (the startup engine is only a
fallback for callers without a session manager) and the startup wiring is
pinned so it cannot go back to the local variable.
"""

from __future__ import annotations

import ast
import asyncio
import inspect
from pathlib import Path

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import sessionmaker

from pwnproxy.services.crawler.republish import relay_crawler_event
from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.shared.db import Base, FlowRecord
from pwnproxy.shared.flow_filter import FlowFilter
from pwnproxy.shared.hooks import HookBus


async def _engine_at(db_path: Path):
    engine = create_async_engine(f"sqlite+aiosqlite:///{db_path}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    return engine


async def _flow_urls(engine) -> list[str]:
    factory = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with factory() as session:
        rows = (await session.execute(select(FlowRecord.url))).scalars().all()
    return list(rows)


async def _drain() -> None:
    """Let the task ``relay_crawler_event`` scheduled finish."""
    current = asyncio.current_task()
    pending = [t for t in asyncio.all_tasks() if t is not current]
    if pending:
        await asyncio.gather(*pending, return_exceptions=True)


def _payload(**overrides) -> dict:
    data = {
        "method": "GET",
        "url": "http://b.test/x",
        "request_headers": {"host": "b.test"},
        "status_code": 200,
        "response_headers": {},
        "response_body": "ok",
    }
    data.update(overrides)
    return data


class _ManagerStub:
    """Only what the relay asks: the active name and the live traffic engine."""

    def __init__(self, active_name: str | None, engine):
        self.active_name = active_name
        self._engine = engine

    def get_traffic_engine(self):
        return self._engine


class TestRelayCrawlerEvent:
    @pytest.mark.asyncio
    async def test_flow_goes_to_the_engine_the_manager_holds_right_now(self, tmp_path):
        engine_new = await _engine_at(tmp_path / "new.db")
        engine_old = await _engine_at(tmp_path / "old.db")
        try:
            hook_bus = HookBus()
            stored = hook_bus.register("flow_stored")
            payload = _payload()

            relay_crawler_event(
                "crawler.flow",
                payload,
                hook_bus=hook_bus,
                session_manager=_ManagerStub("B", engine_new),
                traffic_engine=engine_old,
                scan_gate=None,
            )
            await _drain()

            assert (
                await _flow_urls(engine_new),
                await _flow_urls(engine_old),
                stored.get_nowait()["session_id"],
                payload["session_id"],
            ) == (["http://b.test/x"], [], "B", "B")
        finally:
            await engine_new.dispose()
            await engine_old.dispose()

    @pytest.mark.asyncio
    async def test_without_a_session_manager_the_given_engine_is_used(self, tmp_path):
        engine = await _engine_at(tmp_path / "only.db")
        try:
            hook_bus = HookBus()
            stored = hook_bus.register("flow_stored")
            payload = _payload()

            relay_crawler_event(
                "crawler.flow",
                payload,
                hook_bus=hook_bus,
                session_manager=None,
                traffic_engine=engine,
                scan_gate=None,
            )
            await _drain()

            assert (
                await _flow_urls(engine),
                stored.get_nowait(),
                payload.get("session_id"),
            ) == (["http://b.test/x"], {"id": 1, "method": "GET", "url": "http://b.test/x", "status_code": 200}, None)
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_other_topics_are_forwarded_with_the_session_tag(self):
        hook_bus = HookBus()
        progress = hook_bus.register("crawl.progress")
        payload = {"done": 3, "total": 10}

        relay_crawler_event(
            "crawl.progress",
            payload,
            hook_bus=hook_bus,
            session_manager=_ManagerStub("B", None),
            traffic_engine=None,
            scan_gate=None,
        )
        await _drain()

        assert progress.get_nowait() == {"done": 3, "total": 10, "session_id": "B"}

    @pytest.mark.asyncio
    async def test_the_writer_keeps_its_own_session_tag(self):
        hook_bus = HookBus()
        progress = hook_bus.register("crawl.progress")
        payload = {"done": 1, "session_id": "writer"}

        relay_crawler_event(
            "crawl.progress",
            payload,
            hook_bus=hook_bus,
            session_manager=_ManagerStub("B", None),
            traffic_engine=None,
            scan_gate=None,
        )
        await _drain()

        assert progress.get_nowait() == {"done": 1, "session_id": "writer"}

    @pytest.mark.asyncio
    async def test_done_is_published_only_when_the_scan_gate_allows_it(self, tmp_path):
        engine = await _engine_at(tmp_path / "gate.db")
        try:
            allowed_gate = FlowFilter(ScopeConfig({"enabled": True, "in_scope": ["http://b.test/*"]}))
            blocked_gate = FlowFilter(ScopeConfig({"enabled": True, "in_scope": ["http://other.test/*"]}))
            results = []
            for gate in (allowed_gate, blocked_gate, None):
                hook_bus = HookBus()
                done = hook_bus.register("done")
                relay_crawler_event(
                    "crawler.flow",
                    _payload(_scan_while_crawl=True),
                    hook_bus=hook_bus,
                    session_manager=_ManagerStub("B", engine),
                    traffic_engine=None,
                    scan_gate=gate,
                )
                await _drain()
                results.append((gate is None, done.has_data))
            assert results == [(False, True), (False, False), (True, False)]
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_a_broken_subscriber_never_raises_into_the_worker(self):
        class _BrokenBus:
            def publish(self, topic, data):
                raise RuntimeError("no subscribers")

        relay_crawler_event(
            "crawl.completed",
            {"job_id": "1"},
            hook_bus=_BrokenBus(),
            session_manager=_ManagerStub("B", None),
            traffic_engine=None,
            scan_gate=None,
        )
        await _drain()
        assert True


class TestStartWiring:
    """``pwnproxy start`` must hand the session manager to the relay."""

    def test_crawler_callback_calls_the_relay_with_the_session_manager(self):
        import importlib

        start_mod = importlib.import_module("apps.terminal.cli.start")
        tree = ast.parse(inspect.getsource(start_mod))
        callback = next(
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.AsyncFunctionDef | ast.FunctionDef)
            and node.name == "_on_crawler_event"
        )
        calls = [
            node
            for node in ast.walk(callback)
            if isinstance(node, ast.Call)
            and ast.unparse(node.func).endswith("relay_crawler_event")
        ]
        keywords = sorted({kw.arg for call in calls for kw in call.keywords if kw.arg})
        source = ast.unparse(callback)

        # ``bus`` is the plugin bus the crawled flow must reach (scan while
        # crawling used to publish only on the HookBus, where no scanner
        # listens).
        assert (
            len(calls),
            keywords,
            "persist_crawl_flow" in source,
        ) == (
            1,
            ["bus", "hook_bus", "scan_gate", "session_manager", "traffic_engine"],
            False,
        )

    def test_the_relay_is_bound_in_the_start_module(self):
        import importlib

        start_mod = importlib.import_module("apps.terminal.cli.start")
        assert callable(getattr(start_mod, "relay_crawler_event", None))
