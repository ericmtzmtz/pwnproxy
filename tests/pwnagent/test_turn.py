"""Contract tests for :mod:`pwnproxy.services.pwnagent.turn` (C2).

Real temporary SQLite for the board (``hunt.db``) and the role catalog
(``agents.db``); the orchestrator and the specialist loop are doubles
returning fabricated ``OrchestratorTurnResult``/``LoopResult`` values, so
what is proven here is run_turn's own decisions: skip rule, re-scans,
stale-result drops, result application and cost accounting.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import Any

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncEngine, async_sessionmaker, create_async_engine

from pwnproxy.ai.llm.models import LLMResponse
from pwnproxy.ai.llm.testing import FakeLLMClient
from pwnproxy.services.agents.storage import AgentsStorage
from pwnproxy.services.hunt.service import HuntService
from pwnproxy.services.hunt.storage import HuntStorage
from pwnproxy.services.pwnagent import notification_settings as ns
from pwnproxy.services.pwnagent import turn
from pwnproxy.services.pwnagent.events_bus import publish_hunt_events
from pwnproxy.services.pwnagent.loop import (
    LoopLimits,
    LoopOutcome,
    LoopProgress,
    LoopResult,
    PendingApproval,
    ResumeInput,
)
from pwnproxy.services.pwnagent.notifications import HuntNotificationORM, NotificationStorage
from pwnproxy.services.pwnagent.orchestrator import OrchestratorDeps, OrchestratorTurnResult
from pwnproxy.services.pwnagent.resume import APPROVAL_QUEUE_BUSY_SUMMARY
from pwnproxy.services.pwnagent.resume import scan_tasks_to_run as real_scan
from pwnproxy.services.pwnagent.service import PwnAgentService
from pwnproxy.services.pwnagent.storage import PwnAgentStorage
from pwnproxy.services.session.manager import ScopeConfig

ROLE = "api-audit"


class RecordingBus:
    """``HookBus`` double: records every ``(topic, payload)`` published."""

    def __init__(self) -> None:
        self.published: list[tuple[str, dict[str, Any]]] = []

    def publish(self, topic: str, payload: dict[str, Any]) -> None:
        self.published.append((topic, payload))


class ExplodingBus:
    """``HookBus`` double whose ``publish`` always raises."""

    def publish(self, topic: str, payload: dict[str, Any]) -> None:
        raise RuntimeError("bus is down")


@dataclass
class _Env:
    service: PwnAgentService
    hunt: HuntService
    deps: OrchestratorDeps
    run_id: str
    engines: tuple[AsyncEngine, ...] = ()
    bus: Any = None

    async def dispose(self) -> None:
        for engine in self.engines:
            await engine.dispose()


async def _make_env(
    tmp_path, *, subdir: str = "env", bus: Any = None, run_mode: str | None = None
) -> _Env:
    base = tmp_path / subdir
    base.mkdir(parents=True, exist_ok=True)
    engine = create_async_engine(f"sqlite+aiosqlite:///{(base / 'hunt.db').as_posix()}")
    await HuntStorage(engine).create_table()
    await PwnAgentStorage(engine).create_table()
    await NotificationStorage(engine).create_table()
    agents_engine = create_async_engine(f"sqlite+aiosqlite:///{(base / 'agents.db').as_posix()}")
    agents = AgentsStorage(agents_engine)
    await agents.create_table()
    hunt = HuntService(engine)
    service = PwnAgentService(engine)
    run_id = (await hunt.create_run(run_mode=run_mode)).item["id"]
    scope = ScopeConfig({"enabled": True, "in_scope": ["example.com"], "out_of_scope": []})
    publisher = (
        None
        if bus is None
        else (lambda events: publish_hunt_events(bus, session_id="demo", events=events))
    )
    deps = OrchestratorDeps(
        pwnagent=service,
        hunt=hunt,
        agents=agents,
        get_scope=lambda: scope,
        publish_hunt_event=publisher,
    )
    return _Env(
        service=service,
        hunt=hunt,
        deps=deps,
        run_id=run_id,
        engines=(engine, agents_engine),
        bus=bus,
    )


@pytest_asyncio.fixture
async def configured_notifications(monkeypatch, tmp_path):
    """Point the global notification settings at a temp ``notifications.db``.

    A notice is only recorded when a channel is enabled (``sending_channels``),
    so the outbox tests need a webhook configured. ``PWNPROXY_CONFIG_DIR`` is
    redirected to a folder under ``tmp_path`` before the settings module reads
    anything, so the real ``~/.pwnproxy`` is never touched.
    """
    config = tmp_path / "config"
    config.mkdir()
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(config))
    ns._ENGINE = None  # noqa: SLF001 - test reset
    ns._ENGINE_PATH = ""  # noqa: SLF001 - test reset
    await ns.save_patch(
        {
            "enabled": True,
            "events": {name: True for name in ns.EVENT_NAMES},
            "channels": {
                "webhook": {"enabled": True, "url": "https://alert.example.test/notify"},
            },
        }
    )
    yield config
    ns._ENGINE = None  # noqa: SLF001 - test reset
    ns._ENGINE_PATH = ""  # noqa: SLF001 - test reset


@pytest_asyncio.fixture
async def make_env(tmp_path):
    created: list[_Env] = []

    async def factory(**kwargs) -> _Env:
        env = await _make_env(tmp_path, **kwargs)
        created.append(env)
        return env

    yield factory
    for env in created:
        await env.dispose()


@dataclass
class FakeLoop:
    """Class-level fake SpecialistLoop: per-task fabricated behaviors."""

    behaviors: dict[str, dict] = field(default_factory=dict)
    runs: list[tuple[str, ResumeInput | None]] = field(default_factory=list)
    concurrent: int = 0
    max_concurrent: int = 0
    #: The ``external_provider`` each loop was constructed with (by identity).
    external_providers: list[object] = field(default_factory=list)
    #: The ``on_self_cleanup`` callback and ``self_cleanup`` object each loop
    #: was constructed with, captured verbatim.
    on_self_cleanups: list[object] = field(default_factory=list)
    self_cleanups: list[object] = field(default_factory=list)

    def __init__(
        self,
        *,
        service,
        agents,
        get_scope,
        llm,
        registry,
        limits,
        on_progress=None,
        on_scope_refused=None,
        on_role_snapshot_missing=None,
        get_dns_domain=None,
        get_policies=None,
        on_permission_hardened=None,
        on_self_cleanup=None,
        self_cleanup=None,
        get_cartographer_map=None,
        get_past_block=None,
        external_provider=None,
        llm_settings=None,
        model_catalog=None,
        pinned_model_fallback=False,
        pause_requested=None,
    ):
        self._on_progress = on_progress
        self._on_scope_refused = on_scope_refused
        self._on_role_snapshot_missing = on_role_snapshot_missing
        self._get_dns_domain = get_dns_domain
        self._get_policies = get_policies
        self._on_permission_hardened = on_permission_hardened
        self._on_self_cleanup = on_self_cleanup
        type(self).on_self_cleanups.append(on_self_cleanup)
        self.self_cleanup = self_cleanup
        type(self).self_cleanups.append(self_cleanup)
        self._get_cartographer_map = get_cartographer_map
        self._get_past_block = get_past_block
        self.external_provider = external_provider
        type(self).external_providers.append(external_provider)
        self.get_scope = get_scope
        self.limits = limits
        self.registry = registry

    async def run(self, task_id: str, *, resume: ResumeInput | None = None) -> LoopResult:
        cls = type(self)
        cls.runs.append((task_id, resume))
        behavior = cls.behaviors[task_id]
        cls.concurrent += 1
        cls.max_concurrent = max(cls.max_concurrent, cls.concurrent)
        try:
            if self._on_progress is not None:
                for progress in behavior.get("progress", ()):
                    await self._on_progress(progress)
            if self._on_role_snapshot_missing is not None:
                for missing in behavior.get("missing_snapshot", ()):
                    await self._on_role_snapshot_missing(missing)
            if behavior.get("during") is not None:
                await behavior["during"]()
            if behavior.get("sleep"):
                await asyncio.sleep(behavior["sleep"])
            return behavior["result"]
        finally:
            cls.concurrent -= 1


def _install_fake_loop(monkeypatch) -> type[FakeLoop]:
    FakeLoop.behaviors = {}
    FakeLoop.runs = []
    FakeLoop.concurrent = 0
    FakeLoop.max_concurrent = 0
    FakeLoop.external_providers = []
    FakeLoop.on_self_cleanups = []
    FakeLoop.self_cleanups = []
    monkeypatch.setattr(turn, "SpecialistLoop", FakeLoop)
    return FakeLoop


def _resp(*, cost=None, model="fake-1") -> LLMResponse:
    return LLMResponse(text="", provider="fake", model=model, cost_usd=cost)


def _install_fake_orchestrator(monkeypatch, *, failed=False, error=None, responses=(), during=None):
    calls: list[tuple[str, str | None, int]] = []

    async def fake(deps, llm, *, run_id, trigger, trigger_ref, max_parallel_tasks):
        calls.append((trigger, trigger_ref, max_parallel_tasks))
        if during is not None:
            await during()
        return OrchestratorTurnResult(
            applied=(),
            rejected=(),
            dispatched_task_ids=(),
            responses=tuple(responses),
            failed=failed,
            error=error,
        )

    monkeypatch.setattr(turn, "run_orchestrator_turn", fake)
    return calls


async def _task(env: _Env, *, host: str | None = "example.com", role: str = ROLE) -> str:
    change = await env.service.create_task(
        env.run_id, title="t", role=role, created_by="agent:orchestrator", host=host, question="can I?"
    )
    return change.item["id"]


async def _in_progress(env: _Env, task_id: str, *, pending_kind: str | None = None) -> None:
    await env.service.patch_task(task_id, status="in_progress")
    if pending_kind is not None:
        await env.service.patch_task(
            task_id,
            agent_state={
                "pending": {
                    "kind": pending_kind,
                    "call": {"id": "c1", "name": "repeater_send", "arguments": {}},
                }
            },
        )


async def _question(env: _Env, task_id: str | None, *, payload=None) -> int:
    change = await env.service.post_message(
        env.run_id,
        author_kind="agent",
        author=ROLE,
        kind="question",
        body="what should I do?",
        payload=payload,
        task_id=task_id,
    )
    return change.item["id"]


async def _answer(env: _Env, question_id: int, *, body: str = "the staging creds") -> int:
    change = await env.service.post_message(
        env.run_id,
        author_kind="human",
        author="tester",
        kind="text",
        body=body,
        in_reply_to=question_id,
    )
    return change.item["id"]


async def _awaiting_approval(env: _Env, task_id: str) -> int:
    await _in_progress(env, task_id, pending_kind="approval")
    approval = await env.hunt.create_approval(env.run_id, action={"method": "repeater_send"})
    await _question(env, task_id, payload={"approval_id": approval.item["id"], "task_id": task_id})
    await env.service.patch_task(task_id, status="awaiting_human")
    return approval.item["id"]


async def _notification_rows(env: _Env) -> list[Any]:
    """Every outbox row of this env's shared ``hunt.db``, oldest first."""
    factory = async_sessionmaker(env.engines[0], expire_on_commit=False)
    async with factory() as session:
        return list(
            (
                await session.execute(
                    select(HuntNotificationORM).order_by(HuntNotificationORM.id)
                )
            )
            .scalars()
            .all()
        )


def _done(summary: str = "all clean", **kwargs) -> LoopResult:
    return LoopResult(outcome=LoopOutcome.DONE, status="clean", summary=summary, **kwargs)


async def _run(
    env: _Env,
    *,
    trigger="manual",
    trigger_ref=None,
    max_parallel_tasks=3,
    turn_id=None,
    external_provider=None,
):
    return await turn.run_turn(
        env.deps,
        FakeLLMClient([]),
        run_id=env.run_id,
        trigger=trigger,
        trigger_ref=trigger_ref,
        limits=LoopLimits(),
        max_parallel_tasks=max_parallel_tasks,
        turn_id=turn_id,
        external_provider=external_provider,
    )


async def _messages(env: _Env) -> list[dict]:
    return (await env.service.list_messages(run_id=env.run_id, limit=1000)).item["messages"]


class TestOrchestratorSkip:
    @pytest.mark.asyncio
    async def test_approval_decided_with_resume_skips_orchestrator(self, make_env, monkeypatch):
        _install_fake_loop(monkeypatch)
        orch_calls = _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        task_id = await _task(env)
        approval_id = await _awaiting_approval(env, task_id)
        await env.hunt.decide_approval(
            approval_id, decision="approved", decided_by="tester", decision_reason="go"
        )
        FakeLoop.behaviors[task_id] = {"result": _done()}

        result = await _run(env, trigger="approval_decided", trigger_ref=str(approval_id))

        assert orch_calls == []
        assert [(t, r.kind if r else None) for t, r in FakeLoop.runs] == [(task_id, "approved")]
        assert result.failed is False
        assert result.ended_task_ids == (task_id,)

    @pytest.mark.asyncio
    async def test_human_answer_to_task_question_skips_orchestrator(self, make_env, monkeypatch):
        _install_fake_loop(monkeypatch)
        orch_calls = _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        task_id = await _task(env)
        await _in_progress(env, task_id, pending_kind="human")
        answer_id = await _answer(env, await _question(env, task_id))
        FakeLoop.behaviors[task_id] = {"result": _done()}

        result = await _run(env, trigger="human_message", trigger_ref=str(answer_id))

        assert orch_calls == []
        assert [(t, r.kind if r else None) for t, r in FakeLoop.runs] == [(task_id, "answer")]
        assert result.ended_task_ids == (task_id,)

    @pytest.mark.asyncio
    async def test_free_human_message_does_not_skip(self, make_env, monkeypatch):
        _install_fake_loop(monkeypatch)
        orch_calls = _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        task_id = await _task(env)
        await _in_progress(env, task_id)
        free = await env.service.post_message(
            env.run_id, author_kind="human", author="tester", kind="text", body="new idea"
        )
        FakeLoop.behaviors[task_id] = {"result": _done()}

        await _run(env, trigger="human_message", trigger_ref=str(free.item["id"]))

        assert orch_calls == [("human_message", str(free.item["id"]), 3)]

    @pytest.mark.asyncio
    async def test_human_answer_to_taskless_question_does_not_skip(self, make_env, monkeypatch):
        _install_fake_loop(monkeypatch)
        orch_calls = _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        task_id = await _task(env)
        await _in_progress(env, task_id)
        answer_id = await _answer(env, await _question(env, None))
        FakeLoop.behaviors[task_id] = {"result": _done()}

        await _run(env, trigger="human_message", trigger_ref=str(answer_id))

        assert orch_calls == [("human_message", str(answer_id), 3)]

    @pytest.mark.asyncio
    async def test_kickoff_never_skips(self, make_env, monkeypatch):
        _install_fake_loop(monkeypatch)
        orch_calls = _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        task_id = await _task(env)
        await _in_progress(env, task_id)
        FakeLoop.behaviors[task_id] = {"result": _done()}

        await _run(env, trigger="kickoff", max_parallel_tasks=2)

        assert orch_calls == [("kickoff", None, 2)]

    @pytest.mark.asyncio
    async def test_review_is_dispatched_even_when_the_orchestrator_is_skipped(
        self, make_env, monkeypatch
    ):
        """Point 4 (Lot 2): the review step runs before the final scan even
        when the skip rule skips the orchestrator."""
        from pwnproxy.services.pwnagent.verification import create_review_task

        loop = _install_fake_loop(monkeypatch)
        orch_calls = _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        task_id = await _task(env)
        await _in_progress(env, task_id, pending_kind="human")
        answer_id = await _answer(env, await _question(env, task_id))
        loop.behaviors[task_id] = {"result": _done()}

        # An enabled reviewer role exists, so the review is created ``proposed``.
        await env.deps.agents.create_agent(
            "reviewer", name="Reviewer", system_prompt="review", enabled=True, version=1
        )
        # A work task already closed ``candidate`` with a ``proposed`` review.
        parent = (
            await env.service.create_task(
                env.run_id,
                title="closed work",
                role=ROLE,
                created_by="agent:orchestrator",
                host="example.com",
            )
        ).item
        await env.service.patch_task(parent["id"], status="in_progress")
        closed = (
            await env.service.patch_task(
                parent["id"], status="done", summary="found", result="candidate"
            )
        ).item
        review, created = await create_review_task(
            env.service, parent_task=closed, agents=env.deps.agents
        )
        assert (created, review["status"]) == (True, "proposed")
        loop.behaviors[review["id"]] = {"result": _done(summary="reviewed", verdict="upheld")}

        result = await _run(env, trigger="human_message", trigger_ref=str(answer_id))

        assert orch_calls == []
        after = (await env.service.get_task(review["id"])).item
        assert (after["status"], after["verdict"]) == ("done", "upheld")
        assert set(result.ended_task_ids) == {task_id, review["id"]}

    @pytest.mark.asyncio
    async def test_nothing_to_resume_does_not_skip(self, make_env, monkeypatch):
        _install_fake_loop(monkeypatch)
        orch_calls = _install_fake_orchestrator(monkeypatch)
        env = await make_env()

        result = await _run(env, trigger="approval_decided", trigger_ref="999")

        assert orch_calls == [("approval_decided", "999", 3)]
        assert result.any_task_ended is False


class TestRunTurn:
    @pytest.mark.asyncio
    async def test_orchestrator_failure_charges_and_runs_no_loops(self, make_env, monkeypatch):
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(
            monkeypatch, failed=True, error="x" * 500, responses=[_resp(cost=0.02, model="orch-1")]
        )
        env = await make_env()
        task_id = await _task(env)
        await _in_progress(env, task_id)
        FakeLoop.behaviors[task_id] = {"result": _done()}

        result = await _run(env)

        assert FakeLoop.runs == []
        assert result.failed is True
        assert result.error == "x" * 200
        assert result.cost_usd == 0.02
        assert result.model == "orch-1"
        assert result.any_task_ended is False

    @pytest.mark.asyncio
    async def test_orchestrator_dispatch_is_picked_up_by_the_rescan(self, make_env, monkeypatch):
        _install_fake_loop(monkeypatch)
        env = await make_env()
        task_id = await _task(env)
        dispatched = await _task(env)

        async def during():
            await _in_progress(env, dispatched)

        _install_fake_orchestrator(monkeypatch, during=during)
        FakeLoop.behaviors[task_id] = {}
        FakeLoop.behaviors[dispatched] = {"result": _done()}

        result = await _run(env)

        assert [t for t, _ in FakeLoop.runs if t == dispatched] == [dispatched]
        assert result.ended_task_ids == (dispatched,)

    @pytest.mark.asyncio
    async def test_task_closed_between_scan_and_launch_is_skipped(self, make_env, monkeypatch):
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        task_id = await _task(env)
        await _in_progress(env, task_id, pending_kind="human")
        qid = await _question(env, task_id)
        await _answer(env, qid)
        FakeLoop.behaviors[task_id] = {"result": _done()}

        async def closing_scan(service, hunt, *, run_id):
            found = await real_scan(service, hunt, run_id=run_id)
            await service.patch_task(task_id, status="discarded")
            return found

        monkeypatch.setattr(turn, "scan_tasks_to_run", closing_scan)

        result = await _run(env, trigger="human_message", trigger_ref=str(qid + 1))

        assert FakeLoop.runs == []
        assert result.any_task_ended is False
        assert (await env.service.get_task(task_id)).item["status"] == "discarded"

    @pytest.mark.asyncio
    async def test_result_of_task_closed_mid_loop_is_dropped(self, make_env, monkeypatch):
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        task_id = await _task(env)
        await _in_progress(env, task_id)

        async def close_it():
            await env.service.patch_task(task_id, status="done", summary="closed by human")

        FakeLoop.behaviors[task_id] = {
            "during": close_it,
            "result": _done("loop says done", cost_usd=0.05, model="loop-1"),
        }

        result = await _run(env)

        item = (await env.service.get_task(task_id)).item
        assert (item["status"], item["summary"]) == ("done", "closed by human")
        bodies = [m["body"] for m in await _messages(env)]
        assert "loop says done" not in bodies
        assert result.any_task_ended is False
        assert result.ended_task_ids == ()
        assert result.cost_usd == 0.05  # the spend still counts

    @pytest.mark.asyncio
    async def test_max_parallel_tasks_bounds_concurrency_not_the_turn(self, make_env, monkeypatch):
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        task_ids = []
        for _ in range(3):
            tid = await _task(env)
            await _in_progress(env, tid)
            FakeLoop.behaviors[tid] = {"result": _done(), "sleep": 0.25}
            task_ids.append(tid)

        result = await _run(env, max_parallel_tasks=2)

        assert FakeLoop.max_concurrent == 2
        assert sorted(t for t, _ in FakeLoop.runs) == sorted(task_ids)
        assert sorted(result.ended_task_ids) == sorted(task_ids)

    @pytest.mark.asyncio
    async def test_all_unknown_cost_stays_none(self, make_env, monkeypatch):
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch, responses=[_resp(cost=None)])
        env = await make_env()
        task_id = await _task(env)
        await _in_progress(env, task_id)
        FakeLoop.behaviors[task_id] = {
            "result": LoopResult(outcome=LoopOutcome.DONE, summary="s", cost_usd=None, cost_unknown_calls=2)
        }

        result = await _run(env)

        assert result.cost_usd is None
        assert result.cost_unknown_calls == 3


class TestSiblingCancellation:
    @pytest.mark.asyncio
    async def test_a_raising_sibling_cancels_and_waits_for_the_others(self, make_env, monkeypatch):
        """One loop raises: the sibling still running is cancelled, finished
        (``cancelled`` recorded BEFORE the turn ends) and the original
        exception is what reaches the caller."""
        from pwnproxy.services.pwnagent.metering import RunLimitReached

        loop_cls = _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        raising = await _task(env, role="api-audit")
        sibling = await _task(env, role="web-vulns")
        await _in_progress(env, raising)
        await _in_progress(env, sibling)

        sibling_started = asyncio.Event()
        sibling_state = {"cancelled": False, "finished": False}

        async def runaway_sibling() -> None:
            sibling_started.set()
            try:
                await asyncio.sleep(30.0)
            except asyncio.CancelledError:
                sibling_state["cancelled"] = True
                raise
            finally:
                sibling_state["finished"] = True

        async def raise_limit() -> None:
            await sibling_started.wait()
            raise RunLimitReached("llm_calls", "Model call limit reached")

        loop_cls.behaviors[raising] = {"result": _done(), "during": raise_limit}
        loop_cls.behaviors[sibling] = {"result": _done(), "during": runaway_sibling}

        with pytest.raises(RunLimitReached) as caught:
            await _run(env, max_parallel_tasks=2)

        assert str(caught.value) == "Model call limit reached"
        # The sibling was cancelled and settled before run_turn returned: no
        # loop of the turn outlives it.
        assert (sibling_state["cancelled"], sibling_state["finished"]) == (True, True)

    @pytest.mark.asyncio
    async def test_cancelling_the_turn_cancels_and_waits_for_its_loops(
        self, make_env, monkeypatch
    ):
        """A loop already in its pause grace is NOT cancelled a second time.

        ``grace`` has been cancelled once (the observer's ``turn_task.cancel``
        reached its own task) and is inside the loop's pause grace step when
        the sibling raises ``RunLimitReached``: the turn then cancels the
        running siblings, and it must leave a task that is already cancelling
        alone -- a second cancel would cut the grace short. Recorded: the
        grace step finished and there was exactly one cancel of it.
        """
        from pwnproxy.services.pwnagent.metering import RunLimitReached

        loop_cls = _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        grace = await _task(env, role="api-audit")
        raiser = await _task(env, role="web-vulns")
        await _in_progress(env, grace)
        await _in_progress(env, raiser)
        state = {"cancels": 0, "grace_done": 0, "finished": 0, "raising": False}
        grace_cancelled = asyncio.Event()
        release_raiser = asyncio.Event()

        async def grace_step() -> None:
            # The loop's own pause cut: it cancels its OWN task, runs the
            # grace step (a real request would be finishing), then settles.
            asyncio.current_task().cancel()
            try:
                await asyncio.sleep(30.0)
            except asyncio.CancelledError:
                state["cancels"] += 1
                grace_cancelled.set()
                try:
                    await asyncio.sleep(0.25)  # the loop's pause grace
                except asyncio.CancelledError:
                    state["cancels"] += 1  # a second cancel cut the grace
                    raise
                state["grace_done"] += 1
                raise
            finally:
                state["finished"] += 1

        async def raise_after_grace_started() -> None:
            await grace_cancelled.wait()
            await release_raiser.wait()
            state["raising"] = True
            raise RunLimitReached("llm_calls", "Model call limit reached")

        loop_cls.behaviors[grace] = {"result": _done(), "during": grace_step}
        loop_cls.behaviors[raiser] = {
            "result": _done(),
            "during": raise_after_grace_started,
        }

        # The grace loop is inside its grace step when the sibling raises: the
        # turn's sibling-cancellation loop must not cancel that task again.
        turn_task = asyncio.create_task(_run(env, max_parallel_tasks=2))
        await asyncio.wait_for(grace_cancelled.wait(), timeout=10.0)
        release_raiser.set()
        with pytest.raises(RunLimitReached):
            await asyncio.wait_for(turn_task, timeout=10.0)
        assert state["raising"] is True
        assert (state["cancels"], state["grace_done"], state["finished"]) == (1, 1, 1)


class TestApplyResult:
    @pytest.mark.asyncio
    async def test_done_patches_and_posts_summary(self, make_env, monkeypatch):
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        task_id = await _task(env)
        await _in_progress(env, task_id)
        FakeLoop.behaviors[task_id] = {"result": _done("report ready")}

        result = await _run(env)

        item = (await env.service.get_task(task_id)).item
        assert (item["status"], item["summary"]) == ("done", "report ready")
        texts = [m for m in await _messages(env) if m["kind"] == "text" and m["task_id"] == task_id]
        assert [(m["author_kind"], m["author"], m["body"]) for m in texts] == [
            ("agent", ROLE, "report ready")
        ]
        assert result.ended_task_ids == (task_id,)

    @pytest.mark.asyncio
    async def test_blocked_patches_and_posts_system_line(self, make_env, monkeypatch):
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        task_id = await _task(env)
        await _in_progress(env, task_id)
        FakeLoop.behaviors[task_id] = {
            "result": LoopResult(outcome=LoopOutcome.BLOCKED, reason="budget exhausted")
        }

        result = await _run(env)

        item = (await env.service.get_task(task_id)).item
        assert (item["status"], item["summary"]) == ("blocked", "budget exhausted")
        texts = [m for m in await _messages(env) if m["task_id"] == task_id]
        assert [(m["author_kind"], m["body"]) for m in texts] == [
            ("system", f"{ROLE}: blocked — budget exhausted")
        ]
        assert result.ended_task_ids == (task_id,)

    @pytest.mark.asyncio
    async def test_needs_approval_creates_approval_question_then_pauses(self, make_env, monkeypatch):
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        task_id = await _task(env)
        await _in_progress(env, task_id)
        from pwnproxy.ai.llm.models import LLMToolCall

        FakeLoop.behaviors[task_id] = {
            "result": LoopResult(
                outcome=LoopOutcome.NEEDS_APPROVAL,
                pending_call=LLMToolCall(id="c9", name="repeater_send", arguments={"url": "https://x/"}),
            )
        }

        result = await _run(env)

        approvals = (await env.hunt.list_approvals(env.run_id)).item["approvals"]
        assert len(approvals) == 1
        assert approvals[0]["status"] == "pending"
        assert approvals[0]["action"]["method"] == "REPEATER_SEND"  # hunt normalizes
        questions = [m for m in await _messages(env) if m["kind"] == "question"]
        assert len(questions) == 1
        payload = questions[0]["payload"]
        assert payload["approval_id"] == approvals[0]["id"]
        assert payload["task_id"] == task_id
        assert payload["tool"] == "repeater_send"
        assert questions[0]["body"] == "Needs approval: repeater_send on example.com"
        item = (await env.service.get_task(task_id)).item
        assert item["status"] == "awaiting_human"
        assert result.any_task_ended is False

    @pytest.mark.asyncio
    async def test_needs_approval_conflict_blocks_as_queue_busy(self, make_env, monkeypatch):
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        task_id = await _task(env)
        await _in_progress(env, task_id)
        await env.hunt.create_approval(env.run_id, action={"method": "other_tool"})
        from pwnproxy.ai.llm.models import LLMToolCall

        FakeLoop.behaviors[task_id] = {
            "result": LoopResult(
                outcome=LoopOutcome.NEEDS_APPROVAL,
                pending_call=LLMToolCall(id="c9", name="repeater_send", arguments={}),
            )
        }

        result = await _run(env)

        item = (await env.service.get_task(task_id)).item
        assert (item["status"], item["summary"]) == ("blocked", APPROVAL_QUEUE_BUSY_SUMMARY)
        questions = [m for m in await _messages(env) if m["kind"] == "question"]
        assert questions == []
        assert result.any_task_ended is False

    @pytest.mark.asyncio
    async def test_needs_approval_publishes_hunt_event_once_in_order(
        self, make_env, monkeypatch
    ):
        """D14: the approval's mirrored ``awaiting_approval`` row reaches
        ``hunt.event`` exactly once, after the approval exists and before
        the ``pwnagent.message`` question that names its id and the board's
        ``awaiting_human`` wait publish."""
        from pwnproxy.ai.llm.models import LLMToolCall

        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        bus = RecordingBus()
        env = await make_env(bus=bus)
        task_id = await _task(env)
        await _in_progress(env, task_id)
        # The service publishes its own board/message changes through
        # ``on_change`` (as the wiring does); attach it here so the whole
        # publication order of one approval pause is captured on the bus.
        from pwnproxy.transport.rest.pwnagent import make_pwnagent_on_change

        listener = make_pwnagent_on_change(bus, "demo")
        original_notify = env.service._notify  # noqa: SLF001 - test seam

        async def _notify(kind, change):  # noqa: ANN001 - mirrors ChangeListener
            await original_notify(kind, change)
            await listener(kind, change)

        monkeypatch.setattr(env.service, "_notify", _notify)
        FakeLoop.behaviors[task_id] = {
            "result": LoopResult(
                outcome=LoopOutcome.NEEDS_APPROVAL,
                pending_call=LLMToolCall(
                    id="c9", name="repeater_send", arguments={"url": "https://x/"}
                ),
            )
        }
        bus.published.clear()

        result = await _run(env)

        approvals = (await env.hunt.list_approvals(env.run_id)).item["approvals"]
        assert len(approvals) == 1
        approval_id = approvals[0]["id"]
        questions = [m for m in await _messages(env) if m["kind"] == "question"]
        assert len(questions) == 1
        summary = [
            (
                topic,
                payload.get("event_type")
                if topic == "hunt.event"
                else payload["kind"]
                if topic == "pwnagent.message"
                else payload["status"],
            )
            for topic, payload in bus.published
        ]
        # 1) the approval's own event, once and first; 2) the question naming
        # its id; 3) the board patch that leaves the task awaiting_human.
        assert summary == [
            ("hunt.event", "awaiting_approval"),
            ("pwnagent.message", "question"),
            ("pwnagent.board", "awaiting_human"),
        ]
        assert (
            bus.published[0][1]["session_id"],
            bus.published[0][1]["payload"],
        ) == ("demo", {"approval_id": approval_id, "run_id": env.run_id})
        assert bus.published[1][1]["payload"]["approval_id"] == approval_id
        assert bus.published[2][1]["id"] == task_id
        assert result.any_task_ended is False

    @pytest.mark.asyncio
    async def test_needs_approval_bus_failure_still_pauses_the_task(
        self, make_env, monkeypatch
    ):
        """A bus that raises never fails the turn: the approval, the
        question and the ``awaiting_human`` wait all still land."""
        from pwnproxy.ai.llm.models import LLMToolCall

        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env(bus=ExplodingBus())
        task_id = await _task(env)
        await _in_progress(env, task_id)
        FakeLoop.behaviors[task_id] = {
            "result": LoopResult(
                outcome=LoopOutcome.NEEDS_APPROVAL,
                pending_call=LLMToolCall(id="c9", name="repeater_send", arguments={}),
            )
        }

        result = await _run(env)

        item = (await env.service.get_task(task_id)).item
        assert (item["status"], item["waiting"]["kind"]) == ("awaiting_human", "approval")
        approvals = (await env.hunt.list_approvals(env.run_id)).item["approvals"]
        assert [a["status"] for a in approvals] == ["pending"]
        questions = [m for m in await _messages(env) if m["kind"] == "question"]
        assert [m["payload"]["approval_id"] for m in questions] == [approvals[0]["id"]]
        assert result.failed is False
        assert result.any_task_ended is False

    @pytest.mark.asyncio
    async def test_needs_approval_conflict_publishes_nothing(self, make_env, monkeypatch):
        """When ``create_approval`` conflicts no approval was created, so
        nothing reaches the bus."""
        from pwnproxy.ai.llm.models import LLMToolCall

        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        bus = RecordingBus()
        env = await make_env(bus=bus)
        task_id = await _task(env)
        await _in_progress(env, task_id)
        await env.hunt.create_approval(env.run_id, action={"method": "other_tool"})
        bus.published.clear()
        FakeLoop.behaviors[task_id] = {
            "result": LoopResult(
                outcome=LoopOutcome.NEEDS_APPROVAL,
                pending_call=LLMToolCall(id="c9", name="repeater_send", arguments={}),
            )
        }

        result = await _run(env)

        item = (await env.service.get_task(task_id)).item
        assert (item["status"], item["summary"]) == ("blocked", APPROVAL_QUEUE_BUSY_SUMMARY)
        assert bus.published == []
        assert result.any_task_ended is False

    @pytest.mark.asyncio
    async def test_needs_approval_without_publisher_publishes_nothing(self, make_env, monkeypatch):
        """Hand-built deps with no publisher (``None``): the pause still
        happens and nothing is published anywhere."""
        from pwnproxy.ai.llm.models import LLMToolCall

        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        assert env.deps.publish_hunt_event is None
        task_id = await _task(env)
        await _in_progress(env, task_id)
        FakeLoop.behaviors[task_id] = {
            "result": LoopResult(
                outcome=LoopOutcome.NEEDS_APPROVAL,
                pending_call=LLMToolCall(id="c9", name="repeater_send", arguments={}),
            )
        }

        await _run(env)

        item = (await env.service.get_task(task_id)).item
        assert (item["status"], item["waiting"]["kind"]) == ("awaiting_human", "approval")

    @pytest.mark.asyncio
    async def test_needs_human_posts_question_then_pauses(self, make_env, monkeypatch):
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        task_id = await _task(env)
        await _in_progress(env, task_id)
        FakeLoop.behaviors[task_id] = {
            "result": LoopResult(outcome=LoopOutcome.NEEDS_HUMAN, question="which env?")
        }

        result = await _run(env)

        questions = [m for m in await _messages(env) if m["kind"] == "question"]
        assert [(m["body"], m["task_id"]) for m in questions] == [("which env?", task_id)]
        assert (await env.service.get_task(task_id)).item["status"] == "awaiting_human"
        assert result.any_task_ended is False

    @pytest.mark.asyncio
    async def test_on_progress_reports_deltas_and_posts_progress(self, make_env, monkeypatch):
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        hosted = await _task(env)
        await _in_progress(env, hosted)
        hostless = await _task(env, host=None)
        await _in_progress(env, hostless)

        events: list[dict] = []
        real_add = env.hunt.add_client_event

        async def recording_add(run_id, **kwargs):
            events.append(kwargs)
            return await real_add(run_id, **kwargs)

        monkeypatch.setattr(env.hunt, "add_client_event", recording_add)

        def prog(task_id, step, total):
            return LoopProgress(
                task_id=task_id, role=ROLE, step=step, tools=("search_flows",), request_calls=total
            )

        FakeLoop.behaviors[hosted] = {
            "progress": [prog(hosted, 1, 3), prog(hosted, 2, 5)],
            "result": _done(),
        }
        FakeLoop.behaviors[hostless] = {"progress": [prog(hostless, 1, 4)], "result": _done()}

        await _run(env)

        deltas = [(e["role"], e["event_type"], e["target_host"], e["request_count"]) for e in events]
        assert deltas == [
            ("checker", "progress", "example.com", 3),  # api-audit -> hunt role
            ("checker", "progress", "example.com", 2),
        ]
        progress_bodies = sorted(
            m["body"] for m in await _messages(env) if m["kind"] == "progress"
        )
        assert progress_bodies == ["step 1: search_flows", "step 1: search_flows", "step 2: search_flows"]

    @pytest.mark.asyncio
    async def test_external_provider_reaches_the_loop_by_identity(self, make_env, monkeypatch):
        """D12/D13: ``run_turn`` hands the provider straight to ``SpecialistLoop``."""
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        task_id = await _task(env)
        await _in_progress(env, task_id)
        FakeLoop.behaviors[task_id] = {"result": _done()}

        async def provider():
            return {}

        await _run(env, external_provider=provider)

        assert len(FakeLoop.external_providers) == 1
        assert FakeLoop.external_providers[0] is provider

    @pytest.mark.asyncio
    async def test_self_cleanup_reaches_the_loop_by_identity(self, make_env, monkeypatch):
        """``run_turn`` hands ``deps.self_cleanup`` and its audit callback to the loop."""
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        task_id = await _task(env)
        await _in_progress(env, task_id)
        FakeLoop.behaviors[task_id] = {"result": _done()}

        memory = object()
        object.__setattr__(env.deps, "self_cleanup", memory)

        await _run(env)

        assert len(FakeLoop.self_cleanups) == 1
        assert FakeLoop.self_cleanups[0] is memory
        assert len(FakeLoop.on_self_cleanups) == 1
        assert FakeLoop.on_self_cleanups[0] is not None

@pytest.mark.asyncio
async def test_role_snapshot_missing_records_a_hunt_error_event(make_env, monkeypatch):
    """Design D3 (task 1.6): a task that ran without its snapshot leaves a
    hunt ``error`` event naming the role and the role_version it carried."""
    from pwnproxy.services.pwnagent.loop import RoleSnapshotMissing

    _install_fake_loop(monkeypatch)
    _install_fake_orchestrator(monkeypatch)
    env = await make_env()
    task_id = await _task(env)
    await _in_progress(env, task_id)

    FakeLoop.behaviors[task_id] = {
        "missing_snapshot": [
            RoleSnapshotMissing(task_id=task_id, role=ROLE, role_version=None)
        ],
        "result": _done(),
    }

    await _run(env)

    change = await env.hunt.list_events(run_id=env.run_id, limit=1000)
    errors = [
        e for e in change.item["events"] if e.get("event_type") == "error"
    ]
    assert [(e["role"], e["payload"]) for e in errors] == [
        (
            "checker",
            {
                "error": "role_snapshot_missing",
                "role": ROLE,
                "role_version": None,
            },
        )
    ]


class TestWaitingKind:
    @pytest.mark.asyncio
    async def test_approval_pause_publishes_waiting_kind_approval(self, make_env, monkeypatch):
        """Board contract section 2: a task waiting for an approval is
        ``waiting.kind = "approval"`` (not ``question``), and an approval has
        no message to answer: ``message_id`` may be null -- but the message
        that asks for it still carries the approval id in its payload."""
        from pwnproxy.ai.llm.models import LLMToolCall

        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        task_id = await _task(env)
        await _in_progress(env, task_id)
        FakeLoop.behaviors[task_id] = {
            "result": LoopResult(
                outcome=LoopOutcome.NEEDS_APPROVAL,
                pending_call=LLMToolCall(
                    id="c9", name="repeater_send", arguments={"url": "https://x/"}
                ),
            )
        }

        await _run(env)

        item = (await env.service.get_task(task_id)).item
        questions = [m for m in await _messages(env) if m["kind"] == "question"]
        assert len(questions) == 1
        assert (item["status"], item["waiting"]) == (
            "awaiting_human",
            {
                "kind": "approval",
                "text": "Needs approval: repeater_send on example.com",
                "message_id": questions[0]["id"],
                "since": questions[0]["ts"],
            },
        )
        assert questions[0]["payload"]["approval_id"] == (
            (await env.hunt.list_approvals(env.run_id)).item["approvals"][0]["id"]
        )

    @pytest.mark.asyncio
    async def test_legacy_question_with_approval_id_in_payload_reads_approval(
        self, make_env, monkeypatch
    ):
        """A row written before the column existed: the latest question's
        payload carries ``approval_id`` and no ``waiting_kind`` column -> the
        board still reads ``approval``."""
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        task_id = await _task(env)
        approval_id = await _awaiting_approval(env, task_id)

        item = (await env.service.get_task(task_id)).item
        assert item["waiting"]["kind"] == "approval"
        assert item["waiting"]["message_id"] is not None
        assert (await _messages(env))[-1]["payload"]["approval_id"] == approval_id

    @pytest.mark.asyncio
    async def test_explicit_approval_kind_without_any_message_is_published_with_null_message_id(
        self, make_env, monkeypatch
    ):
        """Contract section 2: with ``approval``, ``message_id`` may be null.
        The task has an explicit kind and no question message at all: the
        board still publishes the wait."""
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        task_id = await _task(env)
        await _in_progress(env, task_id)
        await env.service.patch_task(task_id, status="awaiting_human", waiting_kind="approval")

        item = (await env.service.get_task(task_id)).item
        assert item["waiting"] == {
            "kind": "approval",
            "text": None,
            "message_id": None,
            "since": item["updated_at"],
        }

    @pytest.mark.asyncio
    async def test_legacy_awaiting_row_with_no_message_and_no_kind_stays_null(
        self, make_env, monkeypatch
    ):
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        task_id = await _task(env)
        await _in_progress(env, task_id)
        await env.service.patch_task(task_id, status="awaiting_human")

        item = (await env.service.get_task(task_id)).item
        assert (item["status"], item["waiting"]) == ("awaiting_human", None)

    @pytest.mark.asyncio
    async def test_waiting_kind_follows_each_wait_and_is_cleared_between_them(
        self, make_env, monkeypatch
    ):
        """account -> answered (in_progress, waiting null) -> plain question
        (``question``) -> answered -> approval (``approval``) -> answered;
        the kind of one wait never sticks to the next."""
        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        task_id = await _task(env)
        await _in_progress(env, task_id)

        def _waiting(item: dict) -> tuple:
            wait = item["waiting"]
            if wait is None:
                return (item["status"], None)
            return (item["status"], (wait["kind"], wait["text"], wait["message_id"] is not None))

        # 1. account wait from the loop result.
        FakeLoop.behaviors[task_id] = {
            "result": LoopResult(
                outcome=LoopOutcome.NEEDS_HUMAN,
                question="Log in with a second account",
                waiting_kind="account",
            )
        }
        await _run(env)
        first = (await env.service.get_task(task_id)).item
        assert _waiting(first) == ("awaiting_human", ("account", "Log in with a second account", True))

        # 2. the person answers: the task resumes, the wait is gone.
        answer_id = await _answer(env, first["waiting"]["message_id"])
        resumed = (await env.service.get_task(task_id)).item
        assert (resumed["status"], resumed["waiting"]) == ("in_progress", None)

        # 3. a plain question: kind is ``question``, never the stale ``account``.
        FakeLoop.behaviors[task_id] = {
            "result": LoopResult(outcome=LoopOutcome.NEEDS_HUMAN, question="staging or prod?")
        }
        await _run(env, trigger="human_message", trigger_ref=str(answer_id))
        second = (await env.service.get_task(task_id)).item
        assert _waiting(second) == ("awaiting_human", ("question", "staging or prod?", True))

        # 4. answered again -> in_progress, waiting null.
        answer_id = await _answer(env, second["waiting"]["message_id"])
        resumed = (await env.service.get_task(task_id)).item
        assert (resumed["status"], resumed["waiting"]) == ("in_progress", None)

        # 5. an approval pause: ``approval``.
        from pwnproxy.ai.llm.models import LLMToolCall

        FakeLoop.behaviors[task_id] = {
            "result": LoopResult(
                outcome=LoopOutcome.NEEDS_APPROVAL,
                pending_call=LLMToolCall(id="c9", name="repeater_send", arguments={"url": "https://x/"}),
            )
        }
        await _run(env, trigger="human_message", trigger_ref=str(answer_id))
        third = (await env.service.get_task(task_id)).item
        assert _waiting(third) == (
            "awaiting_human",
            ("approval", "Needs approval: repeater_send on example.com", True),
        )

        # 6. the approval is decided and the approval_decided turn runs: the
        # task resumes, waiting null again and the approval kind gone.
        # The real loop saves the approval pending checkpoint in agent_state
        # when it pauses; the fake loop does not, so store it here (the turn
        # only resumes an awaiting_human task whose pending kind is approval).
        approval_message_id = third["waiting"]["message_id"]
        questions = [m for m in await _messages(env) if m["id"] == approval_message_id]
        await env.service.patch_task(
            task_id,
            agent_state={
                "pending": {
                    "kind": "approval",
                    "call": {"id": "c9", "name": "repeater_send", "arguments": {}},
                }
            },
        )
        await env.hunt.decide_approval(
            questions[0]["payload"]["approval_id"],
            decision="approved",
            decided_by="tester",
            decision_reason="go",
        )
        FakeLoop.behaviors[task_id] = {"result": _done()}
        await _run(
            env,
            trigger="approval_decided",
            trigger_ref=str(questions[0]["payload"]["approval_id"]),
        )
        after = (await env.service.get_task(task_id)).item
        assert (after["status"], after["waiting"]) == ("done", None)

class TestOrchestratorDecidesApproval:
    """A specialist's ``ask`` call is decided by the orchestrator (D8)."""

    @pytest.mark.asyncio
    async def test_approve_end_to_end(self, make_env, monkeypatch):
        """Orchestrator approves: row approved, run running, one message, cost added."""
        import json as _json

        from pwnproxy.ai.llm.models import LLMToolCall

        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env(run_mode="ask_me")
        task_id = await _task(env)
        await _in_progress(env, task_id)
        FakeLoop.behaviors[task_id] = {
            "result": LoopResult(
                outcome=LoopOutcome.NEEDS_APPROVAL,
                pending_call=LLMToolCall(
                    id="c9", name="repeater_send", arguments={"url": "https://example.com/x"}
                ),
                pending_approval=PendingApproval(
                    requires_person=False, method="POST", url="https://example.com/x"
                ),
            )
        }
        reply = _json.dumps({"decision": "approve", "reason": "Proportionate to the task."})
        telemetry = LLMResponse(text=reply, provider="fake", model="fake-1", cost_usd=0.25)
        llm = FakeLLMClient([telemetry])
        result = await turn.run_turn(
            env.deps, llm, run_id=env.run_id, trigger="manual", trigger_ref=None,
            limits=LoopLimits(), max_parallel_tasks=3,
        )
        approvals = (await env.hunt.list_approvals(env.run_id)).item["approvals"]
        assert [(a["status"], a["decider"], a["decided_by"]) for a in approvals] == [
            ("approved", "orchestrator", "orchestrator")
        ]
        assert approvals[0]["decision_reason"] == "Proportionate to the task."
        run = (await env.hunt.get_run(env.run_id)).item
        assert run["status"] == "running"
        msgs = [m for m in await _messages(env) if m["kind"] == "text" and m["task_id"] == task_id]
        assert [(m["author_kind"], m["author"], m["body"]) for m in msgs] == [
            ("agent", "orchestrator", "Approved: repeater_send on example.com -- Proportionate to the task.")
        ]
        # The decision's own LLM call is counted in the turn's cost (rule 8).
        assert (result.cost_usd, result.cost_unknown_calls, result.model) == (
            0.25,
            0,
            "fake-1",
        )
        assert [c["operation"] for c in llm.call_kwargs] == ["approval_decision"]

    @pytest.mark.asyncio
    async def test_reject_end_to_end(self, make_env, monkeypatch):
        import json as _json

        from pwnproxy.ai.llm.models import LLMToolCall

        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env(run_mode="ask_me")
        task_id = await _task(env)
        await _in_progress(env, task_id)
        FakeLoop.behaviors[task_id] = {
            "result": LoopResult(
                outcome=LoopOutcome.NEEDS_APPROVAL,
                pending_call=LLMToolCall(id="c9", name="repeater_send", arguments={}),
                pending_approval=PendingApproval(requires_person=False),
            )
        }
        llm = FakeLLMClient([_json.dumps({"decision": "reject", "reason": "Deletes data of others."})])
        await turn.run_turn(
            env.deps, llm, run_id=env.run_id, trigger="manual", trigger_ref=None,
            limits=LoopLimits(), max_parallel_tasks=3,
        )
        approvals = (await env.hunt.list_approvals(env.run_id)).item["approvals"]
        assert [(a["status"], a["decided_by"], a["decision_reason"]) for a in approvals] == [
            ("rejected", "orchestrator", "Deletes data of others.")
        ]
        msgs = [m for m in await _messages(env) if m["kind"] == "text" and m["task_id"] == task_id]
        assert [m["body"] for m in msgs] == [
            "Rejected: repeater_send on example.com -- Deletes data of others."
        ]

    @pytest.mark.asyncio
    async def test_person_hands_over_and_stays_pending(
        self, make_env, monkeypatch, configured_notifications
    ):
        import json as _json

        from pwnproxy.ai.llm.models import LLMToolCall

        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env(run_mode="ask_me")
        task_id = await _task(env)
        await _in_progress(env, task_id)
        FakeLoop.behaviors[task_id] = {
            "result": LoopResult(
                outcome=LoopOutcome.NEEDS_APPROVAL,
                pending_call=LLMToolCall(id="c9", name="repeater_send", arguments={}),
                pending_approval=PendingApproval(requires_person=False),
            )
        }
        llm = FakeLLMClient([_json.dumps({"decision": "person", "reason": "Needs the owner's judgment."})])
        await turn.run_turn(
            env.deps, llm, run_id=env.run_id, trigger="manual", trigger_ref=None,
            limits=LoopLimits(), max_parallel_tasks=3,
        )
        approvals = (await env.hunt.list_approvals(env.run_id)).item["approvals"]
        assert [
            (a["status"], a["decider"], a["decider_reason"], a["decided_by"]) for a in approvals
        ] == [("pending", "person", "Needs the owner's judgment.", None)]
        item = (await env.service.get_task(task_id)).item
        assert (item["status"], item["waiting"]["kind"]) == ("awaiting_human", "approval")
        # The hand-over is announced to a person: exactly one approval_pending
        # notice for this approval, recorded by the turn itself (not a test
        # calling notify_approval_handed_over directly).
        approval_id = int(approvals[0]["id"])
        rows = await _notification_rows(env)
        assert [(r.event_type, r.event_key) for r in rows] == [
            ("approval_pending", f"approval_pending:{env.run_id}:{approval_id}")
        ]

    @pytest.mark.asyncio
    async def test_disabled_orchestrator_hands_over_and_notifies(
        self, make_env, monkeypatch, configured_notifications
    ):
        """The orchestrator role is unusable (disabled): in ``ask_me`` the
        request goes to a person without calling any model, and the hand-over
        records exactly one ``approval_pending`` notice.

        This is the other ``hand_over_approval`` site in
        ``_decide_with_orchestrator`` (the ``builder is None`` branch), reached
        through ``run_turn`` itself.
        """
        from pwnproxy.ai.llm.models import LLMToolCall

        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env(run_mode="ask_me")
        # Rule 4: a role that exists but is disabled is not usable.
        await env.deps.agents.create_agent(
            "orchestrator",
            name="Orchestrator",
            description="decides approvals",
            system_prompt="you decide",
            enabled=False,
        )
        task_id = await _task(env)
        await _in_progress(env, task_id)
        FakeLoop.behaviors[task_id] = {
            "result": LoopResult(
                outcome=LoopOutcome.NEEDS_APPROVAL,
                pending_call=LLMToolCall(id="c9", name="repeater_send", arguments={}),
                pending_approval=PendingApproval(requires_person=False),
            )
        }
        llm = FakeLLMClient([])
        await turn.run_turn(
            env.deps, llm, run_id=env.run_id, trigger="manual", trigger_ref=None,
            limits=LoopLimits(), max_parallel_tasks=3,
        )
        approvals = (await env.hunt.list_approvals(env.run_id)).item["approvals"]
        assert [
            (a["status"], a["decider"], a["decider_reason"], a["decided_by"]) for a in approvals
        ] == [
            (
                "pending",
                "person",
                "the orchestrator role is disabled",
                None,
            )
        ]
        assert llm.calls == []
        approval_id = int(approvals[0]["id"])
        rows = await _notification_rows(env)
        assert [(r.event_type, r.event_key) for r in rows] == [
            ("approval_pending", f"approval_pending:{env.run_id}:{approval_id}")
        ]

    @pytest.mark.asyncio
    async def test_yolo_invalid_reply_is_rejected_and_never_approved(self, make_env, monkeypatch):
        from pwnproxy.ai.llm.models import LLMToolCall

        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env(run_mode="yolo")
        task_id = await _task(env)
        await _in_progress(env, task_id)
        FakeLoop.behaviors[task_id] = {
            "result": LoopResult(
                outcome=LoopOutcome.NEEDS_APPROVAL,
                pending_call=LLMToolCall(id="c9", name="repeater_send", arguments={}),
                pending_approval=PendingApproval(requires_person=False),
            )
        }
        # Two invalid replies: the model is asked at most twice, then rejected.
        llm = FakeLLMClient(["not json", '{"decision": "maybe", "reason": "x"}'])
        await turn.run_turn(
            env.deps, llm, run_id=env.run_id, trigger="manual", trigger_ref=None,
            limits=LoopLimits(), max_parallel_tasks=3,
        )
        approvals = (await env.hunt.list_approvals(env.run_id)).item["approvals"]
        assert [(a["status"], a["decided_by"]) for a in approvals] == [("rejected", "orchestrator")]
        assert len(llm.calls) == 2


class TestApprovalDeciderRules:
    """Rules 1-3 for who decides an approval, and brake propagation (rule 9)."""

    @pytest.mark.asyncio
    async def test_ask_me_requires_person_goes_to_person_and_model_not_called(
        self, make_env, monkeypatch
    ):
        from pwnproxy.ai.llm.models import LLMToolCall

        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env(run_mode="ask_me")
        task_id = await _task(env)
        await _in_progress(env, task_id)
        FakeLoop.behaviors[task_id] = {
            "result": LoopResult(
                outcome=LoopOutcome.NEEDS_APPROVAL,
                pending_call=LLMToolCall(id="c9", name="repeater_send", arguments={}),
                pending_approval=PendingApproval(
                    requires_person=True, reason="policy asks a person first"
                ),
            )
        }
        llm = FakeLLMClient([])
        await turn.run_turn(
            env.deps, llm, run_id=env.run_id, trigger="manual", trigger_ref=None,
            limits=LoopLimits(), max_parallel_tasks=3,
        )
        approvals = (await env.hunt.list_approvals(env.run_id)).item["approvals"]
        assert [
            (a["status"], a["decider"], a["decider_reason"]) for a in approvals
        ] == [("pending", "person", "policy asks a person first")]
        assert llm.calls == []
        questions = [m for m in await _messages(env) if m["kind"] == "question"]
        assert [m["payload"]["decider"] for m in questions] == ["person"]

    @pytest.mark.asyncio
    async def test_yolo_requires_person_is_rejected_without_calling_the_model(
        self, make_env, monkeypatch
    ):
        from pwnproxy.ai.llm.models import LLMToolCall

        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env(run_mode="yolo")
        task_id = await _task(env)
        await _in_progress(env, task_id)
        FakeLoop.behaviors[task_id] = {
            "result": LoopResult(
                outcome=LoopOutcome.NEEDS_APPROVAL,
                pending_call=LLMToolCall(id="c9", name="repeater_send", arguments={}),
                pending_approval=PendingApproval(
                    requires_person=True, reason="policy asks a person first"
                ),
            )
        }
        llm = FakeLLMClient([])
        await turn.run_turn(
            env.deps, llm, run_id=env.run_id, trigger="manual", trigger_ref=None,
            limits=LoopLimits(), max_parallel_tasks=3,
        )
        approvals = (await env.hunt.list_approvals(env.run_id)).item["approvals"]
        assert [
            (a["status"], a["decider"], a["decided_by"], a["decision_reason"]) for a in approvals
        ] == [
            (
                "rejected",
                "orchestrator",
                "orchestrator",
                "This request needs a person's approval and no person is available in this "
                "mode: policy asks a person first",
            )
        ]
        assert llm.calls == []

    @pytest.mark.asyncio
    async def test_run_mode_none_keeps_todays_behaviour(self, make_env, monkeypatch):
        """An old run (no run_mode) is decided by a person exactly as before.

        ``requires_person=False`` is the case that distinguishes the two
        behaviours: an ``ask_me`` run hands this one to the orchestrator, a run
        with no mode must still hand it to a person.
        """
        from pwnproxy.ai.llm.models import LLMToolCall

        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env()
        assert (await env.hunt.get_run(env.run_id)).item["run_mode"] is None
        task_id = await _task(env)
        await _in_progress(env, task_id)
        FakeLoop.behaviors[task_id] = {
            "result": LoopResult(
                outcome=LoopOutcome.NEEDS_APPROVAL,
                pending_call=LLMToolCall(id="c9", name="repeater_send", arguments={}),
                pending_approval=PendingApproval(requires_person=False),
            )
        }
        llm = FakeLLMClient([])
        await turn.run_turn(
            env.deps, llm, run_id=env.run_id, trigger="manual", trigger_ref=None,
            limits=LoopLimits(), max_parallel_tasks=3,
        )
        approvals = (await env.hunt.list_approvals(env.run_id)).item["approvals"]
        assert [
            (a["status"], a["decider"], a["decider_reason"], a["decided_by"]) for a in approvals
        ] == [
            (
                "pending",
                "person",
                "this run has no mode that lets the orchestrator decide",
                None,
            )
        ]
        assert llm.calls == []

    @pytest.mark.asyncio
    async def test_unreadable_run_mode_goes_to_a_person_and_never_calls_the_model(
        self, make_env, monkeypatch
    ):
        """A run whose mode cannot be read is never treated as autonomous."""
        from pwnproxy.ai.llm.models import LLMToolCall

        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env(run_mode="ask_me")
        task_id = await _task(env)
        await _in_progress(env, task_id)
        FakeLoop.behaviors[task_id] = {
            "result": LoopResult(
                outcome=LoopOutcome.NEEDS_APPROVAL,
                pending_call=LLMToolCall(id="c9", name="repeater_send", arguments={}),
                pending_approval=PendingApproval(requires_person=False),
            )
        }

        async def broken_get_run(_run_id: str):
            raise RuntimeError("run row unreadable")

        monkeypatch.setattr(env.deps.hunt, "get_run", broken_get_run)
        llm = FakeLLMClient([])
        await turn.run_turn(
            env.deps, llm, run_id=env.run_id, trigger="manual", trigger_ref=None,
            limits=LoopLimits(), max_parallel_tasks=3,
        )
        approvals = (await env.hunt.list_approvals(env.run_id)).item["approvals"]
        assert [
            (a["status"], a["decider"], a["decider_reason"], a["decided_by"]) for a in approvals
        ] == [
            (
                "pending",
                "person",
                "this run has no mode that lets the orchestrator decide",
                None,
            )
        ]
        assert llm.calls == []

    @pytest.mark.asyncio
    async def test_run_limit_during_the_decision_applies_the_sibling_and_raises(
        self, make_env, monkeypatch
    ):
        """``RunLimitReached`` from the decision must leave run_turn: the
        sibling's DONE result is still applied, the approval stays pending
        with decider=orchestrator, and the exception propagates."""
        from pwnproxy.ai.llm.models import LLMToolCall
        from pwnproxy.services.pwnagent.metering import RunLimitReached

        _install_fake_loop(monkeypatch)
        _install_fake_orchestrator(monkeypatch)
        env = await make_env(run_mode="yolo")
        decider_task = await _task(env, role="api-audit")
        sibling = await _task(env, role="web-vulns")
        await _in_progress(env, decider_task)
        await _in_progress(env, sibling)
        FakeLoop.behaviors[decider_task] = {
            "result": LoopResult(
                outcome=LoopOutcome.NEEDS_APPROVAL,
                pending_call=LLMToolCall(id="c9", name="repeater_send", arguments={}),
                pending_approval=PendingApproval(requires_person=False),
            )
        }
        FakeLoop.behaviors[sibling] = {"result": _done("sibling clean")}
        llm = FakeLLMClient([RunLimitReached("llm_calls", "Model call limit reached")])
        with pytest.raises(RunLimitReached):
            await turn.run_turn(
                env.deps, llm, run_id=env.run_id, trigger="manual", trigger_ref=None,
                limits=LoopLimits(), max_parallel_tasks=3,
            )
        sibling_item = (await env.service.get_task(sibling)).item
        assert (sibling_item["status"], sibling_item["summary"]) == ("done", "sibling clean")
        approvals = (await env.hunt.list_approvals(env.run_id)).item["approvals"]
        assert [(a["status"], a["decider"]) for a in approvals] == [
            ("pending", "orchestrator")
        ]
