"""Pause mechanics tests (pwnagent-autonomy, part A: task 1.2).

Covers the worker cut for a paused run (task kept ``in_progress``, a "run
paused" system notice instead of "turn cancelled"), the paused-run turn
claim skip, the restart heal (``pausing`` -> ``paused``), the background-job
registry (record + cancel only that run's tasks) and the loop's pause check
for an in-flight request (10 s grace to record its response).
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass

import pytest
import pytest_asyncio
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from pwnproxy.ai.llm.testing import FakeLLMClient
from pwnproxy.services.agents.storage import AgentsStorage
from pwnproxy.services.hunt.contracts import HuntRunOrigin
from pwnproxy.services.hunt.service import HuntService
from pwnproxy.services.hunt.storage import HuntStorage, utc_now_iso
from pwnproxy.services.pwnagent import autonomy as autonomy_module
from pwnproxy.services.pwnagent import turn as turn_module
from pwnproxy.services.pwnagent.config import PwnAgentConfig
from pwnproxy.services.pwnagent.loop import LoopOutcome, LoopResult, SpecialistLoop
from pwnproxy.services.pwnagent.orchestrator import OrchestratorTurnResult
from pwnproxy.services.pwnagent.service import PwnAgentService
from pwnproxy.services.pwnagent.storage import HuntTurnORM, PwnAgentStorage
from pwnproxy.services.pwnagent.tool_contract import ToolContext, ToolDefinition, ToolResult
from pwnproxy.services.pwnagent.worker import PwnAgentWorker
from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.services.session.store import TaskStore

ROLE = "api-audit"


class FakeSessionManager:
    def __init__(self, engine, name: str = "session-a") -> None:
        self._engine = engine
        self._name = name

    @property
    def active_name(self) -> str | None:
        return self._name

    def get_hunt_engine(self):
        return self._engine


@dataclass
class _Env:
    service: PwnAgentService
    hunt: HuntService
    engine: object
    agents: AgentsStorage
    agents_engine: object
    task_store: TaskStore
    run_id: str

    async def dispose(self) -> None:
        await self.task_store.cancel_all()
        await self.engine.dispose()
        await self.agents_engine.dispose()


class _HangingLoop:
    """Specialist loop double: records the kwargs, then sleeps until cancelled
    (an in-flight LLM call that the pause cut cancels)."""

    instances: list[_HangingLoop] = []

    def __init__(self, **kwargs) -> None:
        self.kwargs = kwargs
        self.started = asyncio.Event()
        self.cancelled = asyncio.Event()
        type(self).instances.append(self)

    async def run(self, task_id: str, *, resume=None) -> LoopResult:
        self.started.set()
        try:
            await asyncio.sleep(30.0)
        except asyncio.CancelledError:
            self.cancelled.set()
            # Let the pause route observe the still-running turn (derived
            # ``pausing``) before the cut lands.
            await asyncio.sleep(0.3)
            raise
        return LoopResult(outcome=LoopOutcome(kind="done"), cost_usd=0.0)


def _install_fake_orchestrator(monkeypatch) -> list[tuple[str, str | None, int]]:
    """The orchestrator double of test_worker.py: the in_progress task is
    dispatched by the loop's scan (rule 1 of scan_tasks_to_run), so the fake
    only has to answer an empty, successful turn."""
    calls: list[tuple[str, str | None, int]] = []

    async def fake(deps, llm, *, run_id, trigger, trigger_ref, max_parallel_tasks):
        calls.append((trigger, trigger_ref, max_parallel_tasks))
        return OrchestratorTurnResult(
            applied=(),
            rejected=(),
            dispatched_task_ids=(),
            responses=(),
            failed=False,
            error=None,
        )

    monkeypatch.setattr(turn_module, "run_orchestrator_turn", fake)
    return calls


async def _make_env(tmp_path) -> _Env:
    engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'hunt.db').as_posix()}")
    await HuntStorage(engine).create_table()
    await PwnAgentStorage(engine).create_table()
    await TaskStore(engine).init()
    hunt = HuntService(engine)
    run_id = (await hunt.create_run(origin=HuntRunOrigin.PWNAGENT)).item["id"]
    store = TaskStore(engine)
    await store.init()
    agents_engine = create_async_engine(
        f"sqlite+aiosqlite:///{(tmp_path / 'agents.db').as_posix()}"
    )
    agents = AgentsStorage(agents_engine)
    await agents.create_table()
    return _Env(
        service=PwnAgentService(engine),
        hunt=hunt,
        engine=engine,
        agents=agents,
        agents_engine=agents_engine,
        task_store=store,
        run_id=run_id,
    )


@pytest_asyncio.fixture
async def env(tmp_path):
    created = await _make_env(tmp_path)
    yield created
    await created.dispose()


def _make_worker(env: _Env, **config_kwargs) -> PwnAgentWorker:
    config_kwargs.setdefault("max_cost_per_run_usd", 1000.0)
    config_kwargs.setdefault("max_turns_without_human", 1000)
    scope = ScopeConfig({"enabled": True, "in_scope": ["example.com"], "out_of_scope": []})
    return PwnAgentWorker(
        service=env.service,
        hunt=env.hunt,
        agents=env.agents,
        get_scope=lambda: scope,
        llm=FakeLLMClient([]),
        config=PwnAgentConfig(**config_kwargs),
        task_store=env.task_store,
        session_manager=FakeSessionManager(env.engine),  # type: ignore[arg-type]
        poll_interval_s=0.02,
    )


async def _in_progress_task(env: _Env, title: str = "t") -> str:
    change = await env.service.create_task(
        env.run_id,
        title=title,
        role=ROLE,
        created_by="agent:orchestrator",
        host="example.com",
        question="q?",
    )
    await env.service.patch_task(change.item["id"], status="in_progress")
    return change.item["id"]


async def _wait_until(predicate, timeout: float = 10.0) -> None:
    deadline = asyncio.get_running_loop().time() + timeout
    while asyncio.get_running_loop().time() < deadline:
        if await predicate():
            return
        await asyncio.sleep(0.02)
    raise AssertionError("condition not reached in time")


async def _turn_state(env: _Env, turn_id: int) -> str | None:
    try:
        return (await env.service.get_turn(turn_id)).item["state"]
    except Exception:
        return None


@pytest.mark.asyncio
async def test_pause_cuts_the_turn_keeps_the_task_and_lands_in_paused(env, monkeypatch):
    """A pause cuts the in-flight turn, keeps the task ``in_progress`` for the
    resume, posts a "run paused" system notice, cancels the run's background
    tasks (only its own) and settles the derived state at ``paused``."""
    _HangingLoop.instances = []
    monkeypatch.setattr(turn_module, "SpecialistLoop", _HangingLoop)
    _install_fake_orchestrator(monkeypatch)
    task_id = await _in_progress_task(env)
    other_run = (await env.hunt.create_run()).item["id"]
    own_id = await env.task_store.create("scan", {"url": "https://example.com/"})
    other_id = await env.task_store.create("scan", {"url": "https://example.com/x"})
    await env.task_store.update(own_id, status="running")
    await env.task_store.update(other_id, status="running")
    await autonomy_module.record_background_job(env.engine, env.run_id, own_id)
    await autonomy_module.record_background_job(env.engine, other_run, other_id)

    worker = _make_worker(env, turn_timeout_s=60.0)
    turn_id = (await env.service.enqueue_turn(env.run_id, trigger="kickoff")).item["id"]

    await worker.start()
    try:
        await _wait_until(lambda: _loop_started())
        outcome = await autonomy_module.pause_run(
            env.engine,
            env.run_id,
            by="person",
            reason="requested",
            task_store=env.task_store,
            service=env.service,
        )
        # The turn is still running while it is being cut: derived ``pausing``.
        assert outcome["run"]["autonomy"]["state"] == "pausing"
        await _wait_until(lambda: _turn_state_is(env, turn_id, "cancelled"))
    finally:
        await worker.stop()

    turn = (await env.service.get_turn(turn_id)).item
    task = (await env.service.get_task(task_id)).item
    assert (turn["state"], turn["error"], task["status"]) == (
        "cancelled",
        "run paused",
        "in_progress",
    )
    assert _HangingLoop.instances[0].cancelled.is_set() is True
    assert (await env.task_store.get(own_id))["status"] == "cancelled"
    assert (await env.task_store.get(other_id))["status"] != "cancelled"
    system_bodies = [
        m["body"]
        for m in (await env.service.list_messages(run_id=env.run_id)).item["messages"]
        if m["author_kind"] == "system"
    ]
    assert any("run paused" in body for body in system_bodies)
    settled = await autonomy_module.autonomy_for_run(
        env.engine, (await env.hunt.get_run(env.run_id)).item
    )
    assert settled["state"] == "paused"


async def _loop_started() -> bool:
    return bool(_HangingLoop.instances) and _HangingLoop.instances[-1].started.is_set()


async def _turn_state_is(env: _Env, turn_id: int, state: str) -> bool:
    return (await _turn_state(env, turn_id)) == state


@pytest.mark.asyncio
async def test_claim_turn_skips_a_paused_runs_queued_turn(env):
    """A paused run executes nothing: its queued turn is left ``queued`` and
    another run's queued turn is claimed instead."""
    other_run = (await env.hunt.create_run()).item["id"]
    await env.hunt.pause_run(env.run_id, pause_by="person", pause_reason="requested")
    paused_turn = (await env.service.enqueue_turn(env.run_id, trigger="kickoff")).item["id"]
    other_turn = (await env.service.enqueue_turn(other_run, trigger="kickoff")).item["id"]

    claimed = await env.service.claim_turn()
    assert claimed is not None and claimed.item["id"] == other_turn
    assert (await env.service.get_turn(paused_turn)).item["state"] == "queued"


@pytest.mark.asyncio
async def test_claim_turn_returns_none_when_only_a_paused_run_has_work(env):
    await env.hunt.pause_run(env.run_id, pause_by="person", pause_reason="requested")
    await env.service.enqueue_turn(env.run_id, trigger="kickoff")
    assert await env.service.claim_turn() is None


@pytest.mark.asyncio
async def test_recover_interrupted_heals_pausing_to_paused_and_keeps_tasks(env):
    """Restart during ``pausing``: the running turn is failed by the recovery
    (the derived state becomes ``paused``) and the in_progress task is NOT
    released (the resume continues it)."""
    task_id = await _in_progress_task(env)
    factory = async_sessionmaker(env.engine, expire_on_commit=False)
    async with factory() as session:
        now = utc_now_iso()
        session.add(
            HuntTurnORM(
                run_id=env.run_id,
                state="running",
                trigger="kickoff",
                created_at=now,
                started_at=now,
            )
        )
        await session.commit()
    await env.hunt.pause_run(env.run_id, pause_by="person", pause_reason="requested")
    await env.service.recover_interrupted()
    async with factory() as session:
        queens = (await session.execute(select(HuntTurnORM))).scalars().all()
    task = (await env.service.get_task(task_id)).item
    autonomy = await autonomy_module.autonomy_for_run(
        env.engine, (await env.hunt.get_run(env.run_id)).item
    )
    assert (
        [(t.state, t.error) for t in queens],
        task["status"],
        autonomy["state"],
    ) == ([("failed", "interrupted by restart")], "in_progress", "paused")


@pytest.mark.asyncio
async def test_background_job_registry_records_once_and_lists_in_order(env):
    await autonomy_module.record_background_job(env.engine, env.run_id, "task-b")
    await autonomy_module.record_background_job(env.engine, env.run_id, "task-a")
    await autonomy_module.record_background_job(env.engine, env.run_id, "task-b")
    ids = await autonomy_module.list_background_job_ids(env.engine, env.run_id)
    assert ids == ["task-b", "task-a"]


@pytest.mark.asyncio
async def test_run_tool_grace_records_the_response_of_an_in_flight_request(monkeypatch):
    """An already-sent request gets up to PAUSE_REQUEST_GRACE_S to finish: the
    handler completes, its RESULT is returned (so it enters the history and a
    resume never sends the request again) and the turn stops afterwards."""
    from pwnproxy.services.pwnagent import loop as loop_module

    monkeypatch.setattr(loop_module, "PAUSE_REQUEST_GRACE_S", 0.25)
    finished = asyncio.Event()

    class _Args(BaseModel):
        url: str = "https://example.com/"

    async def _handler(ctx: ToolContext, args: BaseModel) -> ToolResult:
        await asyncio.sleep(0.1)
        finished.set()
        return ToolResult(ok=True, content="recorded")

    definition = ToolDefinition(
        name="repeater_send",
        description="d",
        tool_class="request",
        args_model=_Args,
        handler=_handler,
        server_judged="url class",
    )

    paused = {"on": False}

    async def _paused() -> bool:
        return paused["on"]

    loop = object.__new__(SpecialistLoop)
    loop._pause_requested = _paused
    task = asyncio.ensure_future(
        loop._run_tool(definition, _Args(), "task-1", "run-1", ROLE)
    )
    await asyncio.sleep(0.02)
    # The pause lands while the request is in flight: the turn is cut.
    paused["on"] = True
    task.cancel()
    content, ok, raw = await task
    assert (finished.is_set(), ok, "recorded" in content, raw) == (True, True, True, "recorded")


@pytest.mark.asyncio
async def test_run_tool_cancels_an_in_flight_request_past_the_grace(monkeypatch):
    """Past the grace the request handler is cancelled, and no result is kept."""
    from pwnproxy.services.pwnagent import loop as loop_module

    monkeypatch.setattr(loop_module, "PAUSE_REQUEST_GRACE_S", 0.05)
    finished = asyncio.Event()

    class _Args(BaseModel):
        url: str = "https://example.com/"

    async def _handler(ctx: ToolContext, args: BaseModel) -> ToolResult:
        await asyncio.sleep(5.0)
        finished.set()
        return ToolResult(ok=True, content="late")

    definition = ToolDefinition(
        name="repeater_send",
        description="d",
        tool_class="request",
        args_model=_Args,
        handler=_handler,
        server_judged="url class",
    )

    paused = {"on": False}

    async def _paused() -> bool:
        return paused["on"]

    loop = object.__new__(SpecialistLoop)
    loop._pause_requested = _paused
    task = asyncio.ensure_future(
        loop._run_tool(definition, _Args(), "task-1", "run-1", ROLE)
    )
    await asyncio.sleep(0.02)
    paused["on"] = True
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert finished.is_set() is False


@pytest.mark.asyncio
async def test_run_tool_plain_stop_does_not_wait_the_grace(monkeypatch):
    """A stop that is not a pause (no pause requested) cancels the handler at
    once: the grace is never waited out, even with a long grace."""
    from pwnproxy.services.pwnagent import loop as loop_module

    monkeypatch.setattr(loop_module, "PAUSE_REQUEST_GRACE_S", 30.0)
    finished = asyncio.Event()

    class _Args(BaseModel):
        url: str = "https://example.com/"

    async def _handler(ctx: ToolContext, args: BaseModel) -> ToolResult:
        await asyncio.sleep(5.0)
        finished.set()
        return ToolResult(ok=True, content="late")

    definition = ToolDefinition(
        name="repeater_send",
        description="d",
        tool_class="request",
        args_model=_Args,
        handler=_handler,
        server_judged="url class",
    )

    async def _paused() -> bool:
        return False

    loop = object.__new__(SpecialistLoop)
    loop._pause_requested = _paused
    task = asyncio.ensure_future(
        loop._run_tool(definition, _Args(), "task-1", "run-1", ROLE)
    )
    await asyncio.sleep(0.02)
    started = asyncio.get_running_loop().time()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    elapsed = asyncio.get_running_loop().time() - started
    assert (finished.is_set(), elapsed < 1.0) == (False, True)


def test_build_autonomy_parts_a_fields():
    """The autonomy object shape of contract section 1 (part A: part-B fields
    published as null), plus the derived states."""
    run = {
        "id": "r",
        "origin": "pwnagent",
        "status": "paused",
        "pause_by": "person",
        "pause_reason": "requested",
        "pause_since": "2026-12-31T00:00:00+00:00",
    }
    assert autonomy_module.build_autonomy(run, state="paused") == {
        "state": "paused",
        "state_label": "Paused: Paused by a person",
        "can_pause": False,
        "can_resume": True,
        "resume_blocked_reason": None,
        "pause": {
            "by": "person",
            "reason": "requested",
            "text": "Paused by a person",
            "since": "2026-12-31T00:00:00+00:00",
        },
        "end_reason": None,
        "mode": None,
        "next_attempt": None,
        "limits": None,
        "usage": None,
    }
    # ``usage`` is ``None`` only when the caller did not measure the run;
    # when given, it is the ``RunUsage`` object plus the two unmeasured keys.
    assert autonomy_module.derive_state("running", running_turn=False) == "running"
    assert autonomy_module.derive_state("awaiting_approval", running_turn=False) == "waiting"
    assert autonomy_module.derive_state("paused", running_turn=True) == "pausing"
    assert autonomy_module.derive_state("paused", running_turn=False) == "paused"
    assert autonomy_module.derive_state("completed", running_turn=False) == "closed"


@pytest.mark.asyncio
async def test_queued_turn_survives_pause_and_is_claimed_after_resume(env):
    """A person's message that queued a turn is not lost by a pause: the turn
    stays ``queued`` while paused and the resume claims it."""
    await env.service.post_message(
        env.run_id, author_kind="human", author="eric", kind="text", body="check /admin"
    )
    queued = (await env.service.enqueue_turn(env.run_id, trigger="human_message")).item["id"]
    await autonomy_module.pause_run(
        env.engine, env.run_id, by="person", reason="requested", service=env.service
    )
    assert (await env.service.get_turn(queued)).item["state"] == "queued"
    assert await env.service.claim_turn() is None

    await autonomy_module.resume_run(env.engine, env.run_id, service=env.service)
    claimed = await env.service.claim_turn()
    assert claimed is not None and claimed.item["id"] == queued


@pytest.mark.asyncio
async def test_resume_landing_during_the_cut_keeps_the_tasks(env, monkeypatch):
    """A resume that lands while the pause cut is still in flight leaves the
    tasks ``in_progress``: the cut must not release them to ``proposed``."""
    _HangingLoop.instances = []
    monkeypatch.setattr(turn_module, "SpecialistLoop", _HangingLoop)
    _install_fake_orchestrator(monkeypatch)
    task_id = await _in_progress_task(env)
    worker = _make_worker(env, turn_timeout_s=60.0)
    turn_id = (await env.service.enqueue_turn(env.run_id, trigger="kickoff")).item["id"]

    await worker.start()
    try:
        await _wait_until(lambda: _loop_started())
        await autonomy_module.pause_run(
            env.engine, env.run_id, by="person", reason="requested", service=env.service
        )
        # Resume while the cut is still in flight: wait for the cut to have
        # started first (the loop takes 0.3s to stop), or the resume lands
        # before the watcher even notices the pause and leaves the turn running.
        await asyncio.wait_for(_HangingLoop.instances[0].cancelled.wait(), 10)
        await autonomy_module.resume_run(env.engine, env.run_id, service=env.service)
        await _wait_until(lambda: _turn_state_is(env, turn_id, "cancelled"))
    finally:
        await worker.stop()

    task = (await env.service.get_task(task_id)).item
    assert task["status"] == "in_progress"


@pytest.mark.asyncio
async def test_pausing_run_a_does_not_cancel_run_b_background_jobs(env):
    """The registry is keyed by run id: a pause cancels only its own tasks."""
    other_run = (await env.hunt.create_run()).item["id"]
    own_id = await env.task_store.create("scan", {"url": "https://example.com/a"})
    other_id = await env.task_store.create("scan", {"url": "https://example.com/b"})
    await env.task_store.update(own_id, status="running")
    await env.task_store.update(other_id, status="running")
    await autonomy_module.record_background_job(env.engine, env.run_id, own_id)
    await autonomy_module.record_background_job(env.engine, other_run, other_id)

    await autonomy_module.pause_run(
        env.engine,
        env.run_id,
        by="person",
        reason="requested",
        task_store=env.task_store,
        service=env.service,
    )
    assert (
        (await env.task_store.get(own_id))["status"],
        (await env.task_store.get(other_id))["status"],
    ) == ("cancelled", "running")


@pytest.mark.asyncio
async def test_a_job_recorded_while_paused_is_cancelled_at_once(env):
    """A tool that launches background work while its run is already paused:
    the recorder cancels that task right away (the pause's own sweep already
    ran before the job existed)."""
    await autonomy_module.pause_run(
        env.engine, env.run_id, by="person", reason="requested", service=env.service
    )
    late_id = await env.task_store.create("scan", {"url": "https://example.com/late"})
    await env.task_store.update(late_id, status="running")
    recorder = autonomy_module.recorder_for(env.engine, env.task_store)
    await recorder(env.run_id, late_id)
    assert (
        (await env.task_store.get(late_id))["status"],
        await autonomy_module.list_background_job_ids(env.engine, env.run_id),
    ) == ("cancelled", [late_id])


@pytest.mark.asyncio
async def test_recorder_keeps_a_job_of_a_run_that_is_not_paused(env):
    recorder = autonomy_module.recorder_for(env.engine, env.task_store)
    live_id = await env.task_store.create("scan", {"url": "https://example.com/ok"})
    await env.task_store.update(live_id, status="running")
    await recorder(env.run_id, live_id)
    assert (await env.task_store.get(live_id))["status"] == "running"


@pytest.mark.asyncio
async def test_timeout_cut_while_paused_keeps_its_reason_and_the_tasks(env):
    """A timeout is not the pause's cut: the notice says "turn timeout" (not
    "run paused"), yet the run's tasks are still kept for the resume."""
    from pwnproxy.services.pwnagent.worker import MeteredLLM

    task_id = await _in_progress_task(env)
    worker = _make_worker(env)
    turn_id = (await env.service.enqueue_turn(env.run_id, trigger="kickoff")).item["id"]
    claimed = await env.service.claim_turn()
    assert claimed is not None and int(claimed.item["id"]) == turn_id
    await env.hunt.pause_run(env.run_id, pause_by="person", pause_reason="requested")

    await worker._cut_turn(
        env.run_id, turn_id, "turn timeout", "failed",
        MeteredLLM(FakeLLMClient([]), cap_usd=1000.0),
    )

    turn = (await env.service.get_turn(turn_id)).item
    task = (await env.service.get_task(task_id)).item
    assert (turn["state"], turn["error"], task["status"]) == (
        "failed",
        "turn timeout",
        "in_progress",
    )


@pytest.mark.asyncio
async def test_cancel_requested_cut_while_paused_is_relabelled_run_paused(env, monkeypatch):
    """The pause's own cut (the ``cancel_requested`` flag raised by the pause)
    is the one relabelled "run paused"; other cuts keep their own reason."""
    _HangingLoop.instances = []
    monkeypatch.setattr(turn_module, "SpecialistLoop", _HangingLoop)
    _install_fake_orchestrator(monkeypatch)
    task_id = await _in_progress_task(env)
    worker = _make_worker(env, turn_timeout_s=60.0)
    turn_id = (await env.service.enqueue_turn(env.run_id, trigger="kickoff")).item["id"]

    await worker.start()
    try:
        await _wait_until(lambda: _loop_started())
        await env.hunt.pause_run(env.run_id, pause_by="person", pause_reason="requested")
        await env.service.request_turn_cancel(env.run_id)
        await _wait_until(lambda: _turn_state_is(env, turn_id, "cancelled"))
    finally:
        await worker.stop()

    turn = (await env.service.get_turn(turn_id)).item
    task = (await env.service.get_task(task_id)).item
    assert (turn["error"], task["status"]) == ("run paused", "in_progress")


@pytest.mark.asyncio
async def test_flag_seen_on_an_unpaused_run_and_cleared_before_the_next_poll_keeps_the_turn(
    env, monkeypatch
):
    """A resume clears the pause's ``cancel_requested`` flag right after it
    sets the run back to ``running``. A watcher that reads the flag in that
    gap waits one poll; the flag is gone by then, so the turn keeps running
    and the tasks stay ``in_progress``."""
    _HangingLoop.instances = []
    monkeypatch.setattr(turn_module, "SpecialistLoop", _HangingLoop)
    _install_fake_orchestrator(monkeypatch)
    task_id = await _in_progress_task(env)
    worker = _make_worker(env, turn_timeout_s=60.0)
    original_get_turn = worker._service.get_turn
    flag_reads = 0
    cleared = asyncio.Event()

    async def flag_then_cleared_on_first_read(turn_id: int):
        # A resume in progress: the run is already ``running`` while the
        # turn's flag is still set (it is cleared right after). The real
        # watcher is the first reader that sees the flag on an unpaused run.
        nonlocal flag_reads
        change = await original_get_turn(turn_id)
        if flag_reads == 0 and await _loop_started():
            flag_reads = 1
            await env.service.request_turn_cancel(env.run_id)
            assert (await env.hunt.resume_run(env.run_id)).item["status"] == "running"
            own = await original_get_turn(turn_id)
            own.item["cancel_requested"] = True
            await env.service.clear_turn_cancel_request(env.run_id)
            cleared.set()
            return own
        return change

    monkeypatch.setattr(worker._service, "get_turn", flag_then_cleared_on_first_read)
    turn_id = (await env.service.enqueue_turn(env.run_id, trigger="kickoff")).item["id"]

    await worker.start()
    try:
        await _wait_until(lambda: _loop_started())
        await asyncio.wait_for(cleared.wait(), 10)
        # Several polls after the flag was cleared: the turn is still running
        # and its loop was never cancelled.
        await asyncio.sleep(0.5)
    finally:
        await worker.stop()

    turn = (await env.service.get_turn(turn_id)).item
    task = (await env.service.get_task(task_id)).item
    assert (
        turn["state"],
        turn["error"],
        task["status"],
        _HangingLoop.instances[0].cancelled.is_set(),
    ) == (
        "running",
        None,
        "in_progress",
        False,
    )


@pytest.mark.asyncio
async def test_manual_cancel_whose_flag_stays_set_ends_turn_cancelled_and_releases(env, monkeypatch):
    """A manual cancel on an unpaused run: the flag stays set on the next
    poll, so the turn ends ``cancelled`` with the "turn cancelled" reason and
    the tasks are released to ``proposed``."""
    _HangingLoop.instances = []
    monkeypatch.setattr(turn_module, "SpecialistLoop", _HangingLoop)
    _install_fake_orchestrator(monkeypatch)
    task_id = await _in_progress_task(env)
    worker = _make_worker(env, turn_timeout_s=60.0)
    turn_id = (await env.service.enqueue_turn(env.run_id, trigger="kickoff")).item["id"]

    await worker.start()
    try:
        await _wait_until(lambda: _loop_started())
        await env.service.request_turn_cancel(env.run_id)
        await _wait_until(lambda: _turn_state_is(env, turn_id, "cancelled"))
    finally:
        await worker.stop()

    turn = (await env.service.get_turn(turn_id)).item
    task = (await env.service.get_task(task_id)).item
    assert (turn["state"], turn["error"], task["status"]) == (
        "cancelled",
        "turn cancelled",
        "proposed",
    )


class _PauseBoundaryLoop:
    """Specialist loop double: its first instance waits for the test's signal,
    then behaves like the loop at its pause boundary -- raises
    ``CancelledError`` itself (nobody cancelled the task from outside); later
    instances answer a plain successful turn."""

    instances: list[_PauseBoundaryLoop] = []

    def __init__(self, **kwargs) -> None:
        self.kwargs = kwargs
        self.started = asyncio.Event()
        self.raised = asyncio.Event()
        self.raise_pause_cut = len(type(self).instances) == 0
        type(self).instances.append(self)

    async def run(self, task_id: str, *, resume=None) -> LoopResult:
        self.started.set()
        if not self.raise_pause_cut:
            return LoopResult(outcome=LoopOutcome(kind="done"), cost_usd=0.0)
        await self.raised.wait()
        raise asyncio.CancelledError()


@pytest.mark.asyncio
async def test_loop_raised_pause_cut_after_a_resume_keeps_the_tasks(env, monkeypatch):
    """B: the loop raised ``CancelledError`` at its pause boundary, then a
    resume landed before the worker handled it. The turn is a pause cut (nobody
    cancelled the task from outside), so the tasks stay ``in_progress`` and the
    worker keeps processing the next queued turn."""
    _PauseBoundaryLoop.instances = []
    monkeypatch.setattr(turn_module, "SpecialistLoop", _PauseBoundaryLoop)
    _install_fake_orchestrator(monkeypatch)
    task_id = await _in_progress_task(env)
    worker = _make_worker(env, turn_timeout_s=60.0)
    turn_id = (await env.service.enqueue_turn(env.run_id, trigger="kickoff")).item["id"]

    await worker.start()
    try:
        await _wait_until(_boundary_loop_started)
        loop = _PauseBoundaryLoop.instances[0]
        await autonomy_module.pause_run(
            env.engine, env.run_id, by="person", reason="requested", service=env.service
        )
        await autonomy_module.resume_run(env.engine, env.run_id, service=env.service)
        loop.raised.set()
        await _wait_until(lambda: _turn_state_is(env, turn_id, "cancelled"))
    finally:
        await worker.stop()

    turn = (await env.service.get_turn(turn_id)).item
    task = (await env.service.get_task(task_id)).item
    assert (turn["state"], turn["error"], task["status"]) == (
        "cancelled",
        "run paused",
        "in_progress",
    )


async def _boundary_loop_started() -> bool:
    return bool(_PauseBoundaryLoop.instances) and _PauseBoundaryLoop.instances[0].started.is_set()
