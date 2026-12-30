"""Worker-wiring contract tests (D.4, task 5.4): ``install_pwnagent_worker_wiring``.

The production wiring in ``apps/api/server.py`` builds the pwnagent
worker once per process but must REbuild it per session, because
``PwnAgentService``/``HuntService`` capture their engine at construction
and a session switch disposes/recreates it. And the manager's change
hook must be WRAPPED, never replaced: the terminal CLI's crawler hook
lives there too.

The fake task store closes the tracked coroutine instead of scheduling
it: this file pins the wiring decisions (rebuild per session, previous
hook preserved, a turn queued in session A is invisible to the worker
of session B), not the poll loop, which ``tests/pwnagent/test_worker.py``
already covers against a real ``TaskStore``.
"""

from __future__ import annotations

import asyncio

from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.services.agents.storage import AgentsStorage
from pwnproxy.services.hunt.service import HuntService
from pwnproxy.services.hunt.storage import HuntStorage
from pwnproxy.services.pwnagent.service import PwnAgentService
from pwnproxy.services.pwnagent.storage import PwnAgentStorage
from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.transport.rest.app import app


class _NoopTaskStore:
    """TaskStore double: accepts the worker's tracked coroutine and closes it."""

    def track(self, task_id: str, coro) -> None:  # noqa: ANN001 - mirrors TaskStore.track
        coro.close()


class _FakeManager:
    """Just the surface the wiring touches: active session + its engines."""

    def __init__(self, engines: dict[str, object]) -> None:
        self._engines = engines
        self.active_name: str | None = "a"
        self.has_active_session = True
        self.scope = ScopeConfig({"enabled": True, "in_scope": ["*"]})
        self.task_store = _NoopTaskStore()
        self._on_session_change = None

    def get_hunt_engine(self):
        return self._engines[self.active_name]


class _RecordingBus:
    def __init__(self) -> None:
        self.published: list[tuple[str, dict]] = []

    def publish(self, channel: str, data: dict) -> None:
        self.published.append((channel, data))


def test_worker_is_rebuilt_per_session_and_previous_hook_survives(tmp_path, monkeypatch):
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(tmp_path / "cfg"))
    (tmp_path / "cfg").mkdir(parents=True, exist_ok=True)

    async def scenario() -> None:
        from apps.api.server import install_pwnagent_worker_wiring

        engine_a = create_async_engine(
            f"sqlite+aiosqlite:///{(tmp_path / 'a.db').as_posix()}"
        )
        engine_b = create_async_engine(
            f"sqlite+aiosqlite:///{(tmp_path / 'b.db').as_posix()}"
        )
        agents_engine = create_async_engine(
            f"sqlite+aiosqlite:///{(tmp_path / 'agents.db').as_posix()}"
        )
        manager = _FakeManager({"a": engine_a, "b": engine_b})
        hook_calls: list[str | None] = []

        async def previous_hook(name: str | None) -> None:
            hook_calls.append(name)

        manager._on_session_change = previous_hook
        app.state.agents_storage = AgentsStorage(agents_engine)
        worker_b = None
        try:
            for engine in (engine_a, engine_b):
                await HuntStorage(engine).create_table()
                await PwnAgentStorage(engine).create_table()

            worker_a = await install_pwnagent_worker_wiring(
                manager, hook_bus=_RecordingBus(), llm=object()
            )
            assert worker_a is not None
            assert app.state.pwnagent_worker is worker_a

            # A queued turn in session A (worker A is stopped right below,
            # before its poll loop could claim it: the noop store never
            # schedules the loop at all).
            run_a = await HuntService(engine_a).create_run()
            run_a_id = str(run_a.item["id"])
            await PwnAgentService(engine_a).enqueue_turn(run_a_id, trigger="kickoff")

            # Session switch A -> B, exactly like _point_engines + notify.
            manager.active_name = "b"
            manager.task_store = _NoopTaskStore()
            await manager._on_session_change("b")

            worker_b = app.state.pwnagent_worker
            run_b = await HuntService(engine_b).create_run()
            run_b_id = str(run_b.item["id"])
            turns_b_seen_from_b = await worker_b._service.list_turns(run_b_id)
            turns_a_seen_from_b = await worker_b._service.list_turns(run_a_id)
            turns_a_still_queued = await PwnAgentService(engine_a).list_turns(run_a_id)

            # Installing twice must not double-wrap or rebuild.
            again = await install_pwnagent_worker_wiring(
                manager, hook_bus=_RecordingBus(), llm=object()
            )

            assert (
                hook_calls,
                worker_b is not worker_a,
                worker_a._stop.is_set(),
                turns_b_seen_from_b.item,
                turns_a_seen_from_b.item,
                [(t["trigger"], t["state"]) for t in turns_a_still_queued.item["turns"]],
                again is worker_b,
            ) == (
                ["b"],
                True,
                True,
                {"turns": []},
                {"turns": []},
                [("kickoff", "queued")],
                True,
            )
        finally:
            if worker_b is not None:
                await worker_b.stop()
            for attribute in ("pwnagent_worker", "pwnagent_api", "agents_storage"):
                if hasattr(app.state, attribute):
                    delattr(app.state, attribute)
            for engine in (engine_a, engine_b, agents_engine):
                await engine.dispose()

    asyncio.run(scenario())


def test_install_pwnagent_worker_wiring_leaves_catalog_empty(tmp_path, monkeypatch):
    """Real startup must NOT auto-seed the role catalog: it starts empty.

    Unlike the test above, this deliberately does NOT pre-assign
    ``app.state.agents_storage``: the wiring must build it itself via
    ``default_agents_engine()`` (which resolves ``PWNPROXY_CONFIG_DIR``),
    because a pre-assignment would hide a regression in that branch.

    The catalog starts empty on purpose (Eric's decision): the user
    creates their real roles, with their real private prompts, from
    ``POST /api/v1/agents`` (the roles tab). ``seed_default_agents()``
    still exists unchanged in ``pwnproxy/services/agents/seeds.py``
    (approved in D11, covered by ``tests/agents/test_seeds.py``); it
    simply has no production caller now.
    """
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(tmp_path / "cfg"))
    (tmp_path / "cfg").mkdir(parents=True, exist_ok=True)

    async def scenario() -> None:
        from apps.api.server import install_pwnagent_worker_wiring

        if hasattr(app.state, "agents_storage"):
            delattr(app.state, "agents_storage")
        manager = _FakeManager({})
        manager.has_active_session = False
        manager.active_name = None
        storage = None
        try:
            await install_pwnagent_worker_wiring(
                manager, hook_bus=_RecordingBus(), llm=object()
            )
            storage = app.state.agents_storage
            assert await storage.list_agents() == []
        finally:
            for attribute in ("pwnagent_worker", "pwnagent_api", "agents_storage"):
                if hasattr(app.state, attribute):
                    delattr(app.state, attribute)
            if storage is not None:
                await storage.engine.dispose()

    asyncio.run(scenario())
