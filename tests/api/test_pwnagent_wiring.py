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

#: Acceptance every create_task action carries (tasks.md 2.2: it is required).
_ACC = [{"id": "c1", "text": "the answer is recorded"}]


class _NoopTaskStore:
    """TaskStore double: accepts the worker's tracked coroutine and closes it."""

    def track(self, task_id: str, coro) -> None:  # noqa: ANN001 - mirrors TaskStore.track
        coro.close()


class _FakeManager:
    """Just the surface the wiring touches: active session + its engines."""

    def __init__(self, engines: dict[str, object], scanner_engines: dict[str, object] | None = None) -> None:
        self._engines = engines
        self._scanner_engines = scanner_engines
        self.active_name: str | None = "a"
        self.has_active_session = True
        self.scope = ScopeConfig({"enabled": True, "in_scope": ["*"]})
        self.task_store = _NoopTaskStore()
        self._on_session_change = None

    def get_scope(self) -> ScopeConfig:
        return self.scope

    def get_hunt_engine(self):
        return self._engines[self.active_name]

    def get_scanner_engine(self):
        # F8: the wiring builds a FindingStorage on the session's scanner
        # engine. This double shares the hunt engine by default; the digest
        # reads an empty finding list from it (the table is only created
        # when a scan runs, and the read failure is swallowed by design).
        if self._scanner_engines is not None:
            return self._scanner_engines[self.active_name]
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


def test_policies_storage_uses_the_injected_catalog_engine(tmp_path, monkeypatch):
    """Point 2: policies share the injected ``agents_storage`` engine.

    The wiring must NOT build a second engine via ``default_agents_engine()``:
    with ``app.state.agents_storage`` injected over a temp DB, the policies
    storage must read that SAME file and create no other ``agents.db``.
    """
    cfg = tmp_path / "cfg"
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(cfg))
    cfg.mkdir(parents=True, exist_ok=True)

    async def scenario() -> None:
        from apps.api.server import install_pwnagent_worker_wiring

        engine = create_async_engine(
            f"sqlite+aiosqlite:///{(tmp_path / 'agents.db').as_posix()}"
        )
        hunt_engine = create_async_engine(
            f"sqlite+aiosqlite:///{(tmp_path / 'hunt.db').as_posix()}"
        )
        agents = AgentsStorage(engine)
        manager = _FakeManager({"a": hunt_engine})
        worker = None
        try:
            await HuntStorage(hunt_engine).create_table()
            await PwnAgentStorage(hunt_engine).create_table()
            app.state.agents_storage = agents
            worker = await install_pwnagent_worker_wiring(
                manager, hook_bus=_RecordingBus(), llm=object()
            )
            assert worker is not None
            policies_storage = app.state.agent_policies_storage
            assert policies_storage.engine is engine
        finally:
            if worker is not None:
                await worker.stop()
            for attribute in (
                "pwnagent_worker",
                "pwnagent_api",
                "agents_storage",
                "agent_policies_storage",
            ):
                if hasattr(app.state, attribute):
                    delattr(app.state, attribute)
            await engine.dispose()
            await hunt_engine.dispose()

    asyncio.run(scenario())
    # No second agents.db was created in the config dir.
    assert list(cfg.glob("*.db")) == []


async def _run_worker_turn(worker, engine, run_id: str, actions: list[dict]) -> None:
    """Drive one real turn through the wired worker's ``_execute_turn``.

    Real ``run_turn`` + ``run_orchestrator_turn`` over the wired services and
    deps; the LLM answers *actions* as the orchestrator's JSON. Uses an
    already-claimed turn row so the cancel observer can read it.
    """
    import json

    from pwnproxy.ai.llm.testing import FakeLLMClient

    worker._llm = FakeLLMClient([json.dumps({"actions": actions})])
    await PwnAgentService(engine).enqueue_turn(run_id, trigger="manual")
    claimed = await PwnAgentService(engine).claim_turn()
    assert claimed is not None
    turn_id = int(claimed.item["id"])
    result, error, _state = await worker._execute_turn(
        turn_id=turn_id, run_id=run_id, trigger="manual", trigger_ref=None, session_name="a"
    )
    assert (result is None, error) == (False, None)
    # What _run_claimed_turn does right after: close the turn row, so the
    # next turn of the same run can be enqueued (one active turn per run).
    await PwnAgentService(engine).finish_turn(
        turn_id,
        state="failed" if result.failed else "done",
        cost=result.cost_usd,
        cost_unknown_calls=result.cost_unknown_calls,
        model=result.model,
        error=result.error,
    )


def test_host_excluded_mid_run_rejects_the_next_decision_without_restarting(tmp_path, monkeypatch):
    """Task 0.7/0.9: the worker built by the real wiring reads the LIVE scope.

    Same worker object and deps across both turns (nothing restarted): the
    person replaces the manager's scope (``SessionManager.update_scope``
    replaces the instance), and the very next orchestrator decision sees it.
    A copy taken at wiring time would still accept the now-excluded host.
    """
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(tmp_path / "cfg"))
    (tmp_path / "cfg").mkdir(parents=True, exist_ok=True)

    async def scenario() -> None:
        from apps.api.server import install_pwnagent_worker_wiring

        engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'a.db').as_posix()}")
        agents_engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'agents.db').as_posix()}")
        manager = _FakeManager({"a": engine})
        # The scope the person had when everything started: *.example.com in.
        manager.scope = ScopeConfig(
            {"enabled": True, "in_scope": ["*.example.com"], "out_of_scope": []}
        )
        agents = AgentsStorage(agents_engine)
        app.state.agents_storage = agents
        worker = None
        try:
            await HuntStorage(engine).create_table()
            await PwnAgentStorage(engine).create_table()
            await agents.create_table()
            await agents.create_agent("api-audit", name="API Audit", description="checks APIs", enabled=True)
            await agents.create_agent("orchestrator", name="Orchestrator", description="coord", enabled=True)
            worker = await install_pwnagent_worker_wiring(manager, hook_bus=_RecordingBus(), llm=object())
            assert worker is not None
            run_id = str((await HuntService(engine).create_run()).item["id"])

            # Turn 1: the orchestrator proposes a task for a host in scope.
            await _run_worker_turn(
                worker,
                engine,
                run_id,
                [
                    {
                        "action": "create_task", "acceptance": _ACC,
                        "role": "api-audit",
                        "title": "before exclusion",
                        "host": "api.example.com",
                    }
                ],
            )
            tasks_1 = (await PwnAgentService(engine).list_tasks(run_id)).item["tasks"]

            # The person excludes the host while the run is live: the manager
            # replaces its scope instance, exactly like update_scope does.
            manager.scope = ScopeConfig(
                {
                    "enabled": True,
                    "in_scope": ["*.example.com"],
                    "out_of_scope": ["api.example.com"],
                }
            )

            # Turn 2: same worker, same deps, no restart -> the host is refused.
            await _run_worker_turn(
                worker,
                engine,
                run_id,
                [
                    {
                        "action": "create_task", "acceptance": _ACC,
                        "role": "api-audit",
                        "title": "after exclusion",
                        "host": "api.example.com",
                    }
                ],
            )
            tasks_2 = (await PwnAgentService(engine).list_tasks(run_id)).item["tasks"]
            events = (await HuntService(engine).list_events(run_id=run_id, limit=1000)).item["events"]

            assert [(t["title"], t["host"]) for t in tasks_1] == [("before exclusion", "api.example.com")]
            assert [(t["title"], t["host"]) for t in tasks_2] == [("before exclusion", "api.example.com")]
            assert any(
                "orchestrator_rejected" in str(e.get("payload") or "")
                and "host out of scope (out_of_scope)" in str(e.get("payload") or "")
                for e in events
            )
        finally:
            if worker is not None:
                await worker.stop()
            for attribute in ("pwnagent_worker", "pwnagent_api", "agents_storage"):
                if hasattr(app.state, attribute):
                    delattr(app.state, attribute)
            for eng in (engine, agents_engine):
                await eng.dispose()

    asyncio.run(scenario())


def test_session_switch_reads_the_new_sessions_scope(tmp_path, monkeypatch):
    """After the switch the rebuilt worker judges hosts by the NEW session's scope."""
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(tmp_path / "cfg"))
    (tmp_path / "cfg").mkdir(parents=True, exist_ok=True)

    async def scenario() -> None:
        from apps.api.server import install_pwnagent_worker_wiring

        engine_a = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'a.db').as_posix()}")
        engine_b = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'b.db').as_posix()}")
        agents_engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'agents.db').as_posix()}")
        manager = _FakeManager({"a": engine_a, "b": engine_b})
        manager.scope = ScopeConfig({"enabled": True, "in_scope": ["a.example.com"], "out_of_scope": []})
        agents = AgentsStorage(agents_engine)
        app.state.agents_storage = agents
        worker_b = None
        try:
            for eng in (engine_a, engine_b):
                await HuntStorage(eng).create_table()
                await PwnAgentStorage(eng).create_table()
            await agents.create_table()
            await agents.create_agent("api-audit", name="API Audit", description="checks APIs", enabled=True)
            await agents.create_agent("orchestrator", name="Orchestrator", description="coord", enabled=True)
            worker_a = await install_pwnagent_worker_wiring(manager, hook_bus=_RecordingBus(), llm=object())
            assert worker_a is not None

            # Switch to session B, whose scope is a different host.
            manager.active_name = "b"
            manager.task_store = _NoopTaskStore()
            manager.scope = ScopeConfig({"enabled": True, "in_scope": ["b.example.com"], "out_of_scope": []})
            await manager._on_session_change("b")
            worker_b = app.state.pwnagent_worker
            run_b = str((await HuntService(engine_b).create_run()).item["id"])

            # In session B, b.example.com is in scope and a.example.com is not.
            await _run_worker_turn(
                worker_b,
                engine_b,
                run_b,
                [
                    {
                        "action": "create_task", "acceptance": _ACC,
                        "role": "api-audit",
                        "title": "b host",
                        "host": "b.example.com",
                    },
                    {
                        "action": "create_task", "acceptance": _ACC,
                        "role": "api-audit",
                        "title": "a host",
                        "host": "a.example.com",
                    },
                ],
            )
            tasks = (await PwnAgentService(engine_b).list_tasks(run_b)).item["tasks"]
            events = (await HuntService(engine_b).list_events(run_id=run_b, limit=1000)).item["events"]
            assert [(t["title"], t["host"]) for t in tasks] == [("b host", "b.example.com")]
            assert any("host out of scope (out_of_scope)" in str(e.get("payload") or "") for e in events)
        finally:
            if worker_b is not None:
                await worker_b.stop()
            for attribute in ("pwnagent_worker", "pwnagent_api", "agents_storage"):
                if hasattr(app.state, attribute):
                    delattr(app.state, attribute)
            for eng in (engine_a, engine_b, agents_engine):
                await eng.dispose()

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


def test_shutdown_stops_the_pwnagent_background_tasks_with_no_orphan(tmp_path, monkeypatch):
    """Connection 8: after shutdown no pwnagent loop is left pending.

    The worker (poll + notification loops) and the schedule clock are tracked
    in the active session's ``TaskStore``. At shutdown the stop event alone
    only ASKS them to end; ``shutdown_pwnagent_runtime`` must cancel and wait
    for them so the event loop is not torn down with them still pending.
    """
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(tmp_path / "cfg"))
    (tmp_path / "cfg").mkdir(parents=True, exist_ok=True)

    async def scenario() -> None:
        from apps.api.server import install_pwnagent_worker_wiring, shutdown_pwnagent_runtime
        from pwnproxy.services.session.store import TaskStore

        engine = create_async_engine(
            f"sqlite+aiosqlite:///{(tmp_path / 'a.db').as_posix()}"
        )
        agents_engine = create_async_engine(
            f"sqlite+aiosqlite:///{(tmp_path / 'agents.db').as_posix()}"
        )
        task_store = TaskStore(engine)
        await task_store.init()
        manager = _FakeManager({"a": engine})
        manager.task_store = task_store
        app.state.agents_storage = AgentsStorage(agents_engine)
        app.state.session_manager = manager

        try:
            await HuntStorage(engine).create_table()
            await PwnAgentStorage(engine).create_table()
            worker = await install_pwnagent_worker_wiring(
                manager, hook_bus=_RecordingBus(), llm=object()
            )
            assert worker is not None
            tracked = dict(task_store._running_tasks)  # noqa: SLF001 - the tracked map
            assert set(tracked) == {
                "pwnagent-worker",
                "pwnagent-notifications",
                "pwnagent-schedule-clock",
            }
            loops = [tracked[name] for name in sorted(tracked)]
            assert [task.done() for task in loops] == [False, False, False]

            await shutdown_pwnagent_runtime(app)

            # Every tracked loop ended and the store no longer holds them.
            assert [task.done() for task in loops] == [True, True, True]
            assert task_store._running_tasks == {}  # noqa: SLF001 - the tracked map
            assert worker._running is False
        finally:
            await shutdown_pwnagent_runtime(app)
            for attribute in ("pwnagent_worker", "pwnagent_api", "agents_storage", "session_manager"):
                if hasattr(app.state, attribute):
                    delattr(app.state, attribute)
            for eng in (engine, agents_engine):
                await eng.dispose()

    asyncio.run(scenario())


def test_a_broken_notifications_db_does_not_block_wiring_or_kill_the_loop(tmp_path, monkeypatch):
    """Connection 8: an optional component down never blocks app startup.

    ``notifications.db`` cannot be opened here (a directory sits on its path),
    so every settings read of the delivery loop fails. The wiring must still
    build and start the worker, the loop must survive its failed rounds, and
    shutdown must stay clean.
    """
    import pwnproxy.services.pwnagent.notification_settings as nsmod

    cfg = tmp_path / "cfg"
    cfg.mkdir()
    (cfg / "notifications.db").mkdir()  # a directory where sqlite expects a file
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(cfg))
    nsmod._ENGINE = None  # noqa: SLF001 - test reset
    nsmod._ENGINE_PATH = ""  # noqa: SLF001 - test reset

    async def scenario() -> None:
        from apps.api.server import install_pwnagent_worker_wiring, shutdown_pwnagent_runtime
        from pwnproxy.services.session.store import TaskStore

        engine = create_async_engine(
            f"sqlite+aiosqlite:///{(tmp_path / 'a.db').as_posix()}"
        )
        agents_engine = create_async_engine(
            f"sqlite+aiosqlite:///{(tmp_path / 'agents.db').as_posix()}"
        )
        task_store = TaskStore(engine)
        await task_store.init()
        manager = _FakeManager({"a": engine})
        manager.task_store = task_store
        app.state.agents_storage = AgentsStorage(agents_engine)
        app.state.session_manager = manager
        try:
            await HuntStorage(engine).create_table()
            await PwnAgentStorage(engine).create_table()
            # Must not raise: startup continues with the notifications db down.
            worker = await install_pwnagent_worker_wiring(
                manager, hook_bus=_RecordingBus(), llm=object()
            )
            assert worker is not None
            notifications_loop = manager.task_store._running_tasks[  # noqa: SLF001
                "pwnagent-notifications"
            ]
            # Let a few rounds fail on the broken settings db.
            await asyncio.sleep(0.3)
            # The loop is still alive: a failed round is logged, never fatal.
            assert notifications_loop.done() is False
            await shutdown_pwnagent_runtime(app)
            assert notifications_loop.done() is True
        finally:
            await shutdown_pwnagent_runtime(app)
            for attribute in ("pwnagent_worker", "pwnagent_api", "agents_storage", "session_manager"):
                if hasattr(app.state, attribute):
                    delattr(app.state, attribute)
            for eng in (engine, agents_engine):
                await eng.dispose()

    asyncio.run(scenario())



def test_wired_worker_digest_reads_a_stored_finding_from_the_scanner_engine(tmp_path, monkeypatch):
    """F8: the real wiring hands the worker a reader of the session's scanner
    engine, and the digest built with that reader contains the stored finding.

    Uses a real FindingStorage table on a temporary SQLite scanner engine and
    ``collect_digest_inputs`` + ``build_digest``: what production does every
    orchestrator turn. Fails if the wiring passes the wrong reader (e.g.
    ``FindingStorage.list``: the limit lands in ``scanner`` and the digest is
    always empty).
    """
    import json

    from pwnproxy.services.pwnagent.orchestrator import (
        OrchestratorDeps,
        build_digest,
        collect_digest_inputs,
    )
    from pwnproxy.shared.findings.storage import FindingORM, FindingStorage

    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(tmp_path / "cfg"))
    (tmp_path / "cfg").mkdir(parents=True, exist_ok=True)

    async def scenario() -> None:
        from apps.api.server import install_pwnagent_worker_wiring, shutdown_pwnagent_runtime

        engine = create_async_engine(
            f"sqlite+aiosqlite:///{(tmp_path / 'hunt.db').as_posix()}"
        )
        agents_engine = create_async_engine(
            f"sqlite+aiosqlite:///{(tmp_path / 'agents.db').as_posix()}"
        )
        scanner_engine = create_async_engine(
            f"sqlite+aiosqlite:///{(tmp_path / 'scanner_results.db').as_posix()}"
        )
        scanner_storage = FindingStorage(scanner_engine)
        await scanner_storage.create_table()
        async with scanner_storage._factory() as session:
            session.add(FindingORM(
                scanner="sqli",
                url="https://example.com/api/orders?token=SECRET-QUERY",
                method="GET",
                severity="critical",
                confidence="confirmed",
                triage_verdict="true_positive",
                payload="SECRET-PAYLOAD",
                evidence="SECRET-EVIDENCE",
                fingerprint="fp-confirmed-1",
            ))
            await session.commit()

        manager = _FakeManager({"a": engine}, scanner_engines={"a": scanner_engine})
        app.state.agents_storage = AgentsStorage(agents_engine)
        worker = None
        try:
            await HuntStorage(engine).create_table()
            await PwnAgentStorage(engine).create_table()
            worker = await install_pwnagent_worker_wiring(
                manager, hook_bus=_RecordingBus(), llm=object()
            )
            assert worker is not None
            run_id = str((await HuntService(engine).create_run()).item["id"])
            deps = OrchestratorDeps(
                pwnagent=PwnAgentService(engine),
                hunt=HuntService(engine),
                agents=app.state.agents_storage,
                get_scope=lambda: manager.scope,
                list_findings=worker._list_findings,  # noqa: SLF001 - the reader the worker got
            )
            inputs = await collect_digest_inputs(
                deps, run_id=run_id, trigger="manual", trigger_ref=None, max_parallel_tasks=3
            )
            parsed = json.loads(build_digest(inputs))

            assert [(r["scanner"], r["url"], r["confidence"], r["triage_verdict"])
                    for r in parsed["findings"]] == [
                ("sqli", "https://example.com/api/orders", "confirmed", "true_positive"),
            ]
            assert "SECRET-QUERY" not in build_digest(inputs)
            assert "SECRET-PAYLOAD" not in build_digest(inputs)
            assert "SECRET-EVIDENCE" not in build_digest(inputs)
            assert "omitted_findings" not in parsed
        finally:
            await shutdown_pwnagent_runtime(app)
            for attribute in ("pwnagent_worker", "pwnagent_api", "agents_storage", "session_manager"):
                if hasattr(app.state, attribute):
                    delattr(app.state, attribute)
            for eng in (engine, agents_engine, scanner_engine):
                await eng.dispose()

    asyncio.run(scenario())


def test_background_job_recorder_uses_the_activated_sessions_task_store(tmp_path, monkeypatch):
    """Point 8: after a session switch the background-job recorder installed by
    the wiring points at the NEW session's ``task_store``, not the boot one.

    A run in session B is paused and records a task through the recorder the
    wiring installed on the switch: the task must be cancelled in B's store
    (and A's store must be untouched)."""
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(tmp_path / "cfg"))
    (tmp_path / "cfg").mkdir(parents=True, exist_ok=True)

    async def scenario() -> None:
        from apps.api.server import install_pwnagent_worker_wiring
        from pwnproxy.services.hunt.contracts import HuntRunOrigin
        from pwnproxy.services.pwnagent import autonomy as autonomy_module
        from pwnproxy.services.session.store import TaskStore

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
        store_a = TaskStore(engine_a)
        store_b = TaskStore(engine_b)
        await store_a.init()
        await store_b.init()
        manager.task_store = store_a  # the BOOT store
        app.state.agents_storage = AgentsStorage(agents_engine)
        worker = None
        try:
            for engine in (engine_a, engine_b):
                await HuntStorage(engine).create_table()
                await PwnAgentStorage(engine).create_table()
            await install_pwnagent_worker_wiring(
                manager, hook_bus=_RecordingBus(), llm=object()
            )
            # The switch A -> B: _point_engines already set B's TaskStore,
            # then the change hook re-activates the wiring.
            manager.active_name = "b"
            manager.task_store = store_b
            await manager._on_session_change("b")
            worker = app.state.pwnagent_worker
            assert worker is not None

            run = (await HuntService(engine_b).create_run(origin=HuntRunOrigin.PWNAGENT)).item
            run_b = str(run["id"])
            await HuntService(engine_b).pause_run(
                run_b, pause_by="person", pause_reason="requested"
            )
            task_b = await store_b.create("scan", {"url": "https://example.com/b"})
            await store_b.update(task_b, status="running")
            task_a = await store_a.create("scan", {"url": "https://example.com/a"})
            await store_a.update(task_a, status="running")

            await autonomy_module.record_launched_task(run_b, task_b)

            assert (
                (await store_b.get(task_b))["status"],
                (await store_a.get(task_a))["status"],
            ) == ("cancelled", "running")
        finally:
            if worker is not None:
                await worker.stop()
            for attribute in ("pwnagent_worker", "pwnagent_api", "agents_storage"):
                if hasattr(app.state, attribute):
                    delattr(app.state, attribute)
            await store_a.cancel_all()
            await store_b.cancel_all()
            for engine in (engine_a, engine_b, agents_engine):
                await engine.dispose()

    asyncio.run(scenario())
