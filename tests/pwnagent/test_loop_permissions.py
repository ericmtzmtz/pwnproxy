"""The effective-permission gate inside the specialist loop (tasks 3.3 + 3.4).

A real temporary SQLite for both stores (hunt board + global ``agents.db`` with
``agent_policies``), a scripted ``FakeLLMClient`` and fake tools: no network,
no real model, never ``~/.pwnproxy``.

Expected values come from the spec ``agent-lifecycle-policies``:

* a policy ``deny`` answers the model with a tool message carrying the policy's
  reason and the tool never runs;
* a policy ``ask`` pauses for approval (NEEDS_APPROVAL) with no execution;
* a policy created WHILE a call waits for approval is honoured when it resumes:
  a human approval does not rescue a call that is now ``deny``;
* a ``pre_tool`` hook that refuses is ``deny``;
* a policy read that raises is ``deny`` (fail closed);
* the loop records a ``hunt_events`` row naming what hardened a call (3.4).
"""

from __future__ import annotations

from dataclasses import dataclass, field

import pytest
import pytest_asyncio
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from pwnproxy.ai.llm.models import LLMResponse, LLMToolCall
from pwnproxy.ai.llm.testing import FakeLLMClient
from pwnproxy.services.agents.storage import AgentsStorage
from pwnproxy.services.hunt.service import HuntService
from pwnproxy.services.hunt.storage import HuntStorage
from pwnproxy.services.pwnagent import lifecycle
from pwnproxy.services.pwnagent.loop import (
    LoopLimits,
    LoopOutcome,
    LoopResult,
    PendingApproval,
    ResumeInput,
    SpecialistLoop,
)
from pwnproxy.services.pwnagent.orchestrator import OrchestratorDeps
from pwnproxy.services.pwnagent.permissions import (
    AgentPoliciesStorage,
    EffectivePermission,
    validate_policy,
)
from pwnproxy.services.pwnagent.service import PwnAgentService
from pwnproxy.services.pwnagent.storage import PwnAgentStorage
from pwnproxy.services.pwnagent.tool_contract import (
    AskHumanArgs,
    FinishTaskArgs,
    RequestTarget,
    ToolContext,
    ToolDefinition,
    ToolResult,
)
from pwnproxy.services.pwnagent.turn import _make_on_permission_hardened
from pwnproxy.services.session.manager import ScopeConfig

ROLE = "api-audit"


class _UrlArgs(BaseModel):
    url: str = Field(min_length=1)


class _HostArgs(BaseModel):
    host: str = Field(min_length=1)


@dataclass
class _Env:
    service: PwnAgentService
    hunt: HuntService
    agents: AgentsStorage
    policies: AgentPoliciesStorage
    run_id: str
    task_id: str
    recorder: list[tuple[str, ToolContext, BaseModel]] = field(default_factory=list)
    hardened: list[EffectivePermission] = field(default_factory=list)
    engines: tuple[AsyncEngine, ...] = ()

    async def dispose(self) -> None:
        for engine in self.engines:
            await engine.dispose()

    async def stored_state(self):
        return (await self.service.get_task(self.task_id)).item["agent_state"]


async def _make_env(tmp_path, *, subdir: str, modes: dict[str, str] | None = None) -> _Env:
    base = tmp_path / subdir
    base.mkdir(parents=True, exist_ok=True)
    hunt_engine = create_async_engine(f"sqlite+aiosqlite:///{(base / 'hunt.db').as_posix()}")
    await HuntStorage(hunt_engine).create_table()
    await PwnAgentStorage(hunt_engine).create_table()
    agents_engine = create_async_engine(f"sqlite+aiosqlite:///{(base / 'agents.db').as_posix()}")
    agents = AgentsStorage(agents_engine)
    await agents.create_table()
    await agents.create_agent(ROLE, name="API Audit", system_prompt="You are a specialist.", model="fake/model-1")
    merged = {name: "allow" for name in ("repeater_send", "search_flows", "ask_human", "finish_task")}
    merged.update(modes or {})
    for tool, mode in merged.items():
        await agents.set_tool(ROLE, tool, mode)  # type: ignore[arg-type]
    policies = AgentPoliciesStorage(agents_engine)
    await policies.create_table()
    hunt = HuntService(hunt_engine)
    service = PwnAgentService(hunt_engine)
    run_id = (await hunt.create_run()).item["id"]
    task_id = (
        (
            await service.create_task(
                run_id,
                title="Check the users endpoint",
                role=ROLE,
                created_by="agent:orchestrator",
                host="example.com",
                question="Is /api/users reachable without auth?",
                budget=5,
            )
        )
        .item["id"]
    )
    return _Env(
        service=service,
        hunt=hunt,
        agents=agents,
        policies=policies,
        run_id=run_id,
        task_id=task_id,
        engines=(hunt_engine, agents_engine),
    )


@pytest_asyncio.fixture
async def make_env(tmp_path):
    created: list[_Env] = []

    async def factory(**kwargs) -> _Env:
        subdir = kwargs.pop("subdir", f"env-{len(created)}")
        env = await _make_env(tmp_path, subdir=subdir, **kwargs)
        created.append(env)
        return env

    yield factory
    for env in created:
        await env.dispose()


def _handler(recorder, name):
    async def handler(ctx: ToolContext, args: BaseModel) -> ToolResult:
        recorder.append((name, ctx, args))
        return ToolResult(ok=True, content=f"{name} ok")

    return handler


def _registry(recorder) -> dict[str, ToolDefinition]:
    return {
        "search_flows": ToolDefinition(
            name="search_flows", description="Search flows.", tool_class="local",
            args_model=_HostArgs, handler=_handler(recorder, "search_flows"),
        ),
        "repeater_send": ToolDefinition(
            name="repeater_send", description="Send a request.", tool_class="request",
            args_model=_UrlArgs, handler=_handler(recorder, "repeater_send"),
            targets=lambda model: (RequestTarget(url=model.url),),
        ),
        "ask_human": ToolDefinition(
            name="ask_human", description="Ask a person.", tool_class="local", args_model=AskHumanArgs,
        ),
        "finish_task": ToolDefinition(
            name="finish_task", description="Close the task.", tool_class="local",
            args_model=FinishTaskArgs,
        ),
    }


def _test_llm_settings():
    """``[ai]`` settings that route the fixture's ``fake/model-1`` pin through the
    OpenAI-compatible service (D1 row 4: unknown prefix + own base_url + prefixed
    ids -> openai with the full id). The ``FakeLLMClient`` never talks to the
    network, so the base_url is a placeholder.
    """
    from pwnproxy.ai.llm.config import LLMSettings, ProviderSettings

    return LLMSettings(
        provider=None,
        fallback_chain=[],
        openai=ProviderSettings(
            model="fake-1",
            api_key="sk-test-openai-0000000000",
            base_url="https://fake.invalid/api/v1",
            model_ids="prefixed",
        ),
        anthropic=ProviderSettings(model="claude-3-5-haiku-latest", api_key=None),
        ollama=ProviderSettings(model="llama3.2"),
    )


def _loop(env: _Env, fake: FakeLLMClient, *, get_policies=None, registry=None):
    # The REAL production recorder from turn.py: the same callback the worker
    # wires, so these tests cover the hunt_events contract end to end.
    deps = OrchestratorDeps(
        pwnagent=env.service,
        hunt=env.hunt,
        agents=env.agents,
        get_scope=lambda: ScopeConfig(
            {"enabled": True, "in_scope": ["example.com"], "out_of_scope": []}
        ),
    )
    record_hardened = _make_on_permission_hardened(deps, env.run_id, ROLE)

    async def on_hardened(permission: EffectivePermission) -> None:
        env.hardened.append(permission)
        await record_hardened(permission)

    return SpecialistLoop(
        service=env.service,
        agents=env.agents,
        get_scope=lambda: ScopeConfig(
            {"enabled": True, "in_scope": ["example.com"], "out_of_scope": []}
        ),
        llm=fake,
        registry=registry if registry is not None else _registry(env.recorder),
        limits=LoopLimits(),
        get_policies=get_policies if get_policies is not None else (
            lambda: env.policies.list_policies(enabled_only=True)
        ),
        on_permission_hardened=on_hardened,
        llm_settings=_test_llm_settings(),
    )


def _call(cid: str, name: str, arguments: dict) -> LLMToolCall:
    return LLMToolCall(id=cid, name=name, arguments=arguments)


def _resp(*, calls=(), cost=None, model="fake-1"):
    return LLMResponse(text="", provider="fake", model=model, tool_calls=list(calls), cost_usd=cost)


def _finish(cid="c_finish", status="clean", summary="nothing found"):
    return _call(
        cid,
        "finish_task",
        {"status": status, "summary": summary, "evidence": [], "requests": []},
    )


def _executed(env: _Env) -> list[str]:
    return [name for name, _ctx, _args in env.recorder]


def _tool_messages(messages):
    return {m.tool_call_id: m for m in messages if m.role == "tool" and m.tool_call_id}


async def _events(env: _Env) -> list[dict]:
    change = await env.hunt.list_events(run_id=env.run_id, limit=1000)
    return change.item["events"]


@pytest.fixture(autouse=True)
def _clean_lifecycle():
    lifecycle.reset()
    yield
    lifecycle.reset()


# ── Fresh calls ──────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_policy_deny_answers_with_reason_and_never_executes(make_env):
    env = await make_env(subdir="deny")
    await env.policies.create_policy(
        validate_policy(
            tool="repeater_send", effect="deny", reason="POSTs to the target are frozen"
        )
    )
    fake = FakeLLMClient(
        [
            _resp(calls=[_call("c1", "repeater_send", {"url": "https://example.com/a"})]),
            _resp(calls=[_finish()]),
        ]
    )
    result = await _loop(env, fake).run(env.task_id)
    # The denied call never ran, the model kept going and finished the task.
    assert _executed(env) == []
    assert result.outcome is LoopOutcome.DONE

    # The model's SECOND step receives the denial tool message naming the reason.
    messages = _tool_messages(fake.calls[1].messages)
    assert messages["c1"].content == (
        "error: repeater_send was denied: POSTs to the target are frozen"
    )


@pytest.mark.asyncio
async def test_policy_ask_pauses_for_approval_without_executing(make_env):
    env = await make_env(subdir="ask")
    await env.policies.create_policy(
        validate_policy(
            tool="repeater_send", effect="ask", reason="confirm each send"
        )
    )
    fake = FakeLLMClient([_resp(calls=[_call("c1", "repeater_send", {"url": "https://example.com/a"})])])
    result = await _loop(env, fake).run(env.task_id)
    assert result == LoopResult(
        outcome=LoopOutcome.NEEDS_APPROVAL,
        pending_call=_call("c1", "repeater_send", {"url": "https://example.com/a"}),
        pending_approval=PendingApproval(
            requires_person=False,
            reason="confirm each send",
            method=None,
            url="https://example.com/a",
        ),
        steps=1,
        cost_unknown_calls=1,
        model="fake-1",
    )
    assert _executed(env) == []


@pytest.mark.asyncio
async def test_pre_tool_hook_refusal_denies_and_never_executes(make_env):
    env = await make_env(subdir="hook")
    lifecycle.subscribe("freeze-hook", lifecycle.PRE_TOOL, lambda e: "deny")
    fake = FakeLLMClient(
        [
            _resp(calls=[_call("c1", "repeater_send", {"url": "https://example.com/a"})]),
            _resp(calls=[_finish()]),
        ]
    )
    result = await _loop(env, fake).run(env.task_id)
    assert _executed(env) == []
    messages = _tool_messages(fake.calls[1].messages)
    assert messages["c1"].content == "error: repeater_send was denied: pre_tool hook freeze-hook refused"
    assert result.outcome is LoopOutcome.DONE


@pytest.mark.asyncio
async def test_a_raising_policy_reader_denies_the_call(make_env):
    env = await make_env(subdir="reader-raise")

    async def broken_reader():
        raise RuntimeError("policies table unreadable")

    fake = FakeLLMClient(
        [
            _resp(calls=[_call("c1", "repeater_send", {"url": "https://example.com/a"})]),
            _resp(calls=[_finish()]),
        ]
    )
    result = await _loop(env, fake, get_policies=broken_reader).run(env.task_id)
    assert _executed(env) == []
    messages = _tool_messages(fake.calls[1].messages)
    assert messages["c1"].content == (
        "error: repeater_send was denied: could not read the agent policies"
    )
    assert result.outcome is LoopOutcome.DONE


# ── Resume after approval: the approval does NOT rescue a deny ────────────────


@pytest.mark.asyncio
async def test_policy_created_while_pending_blocks_the_approved_call(make_env):
    env = await make_env(subdir="resume-deny", modes={"repeater_send": "ask"})
    fake1 = FakeLLMClient([_resp(calls=[_call("c1", "repeater_send", {"url": "https://example.com/a"})])])
    first = await _loop(env, fake1).run(env.task_id)
    assert first.outcome is LoopOutcome.NEEDS_APPROVAL
    assert _executed(env) == []

    # A person creates a deny policy for the tool WHILE the call waits.
    await env.policies.create_policy(
        validate_policy(
            tool="repeater_send", effect="deny", reason="the endpoint was frozen"
        )
    )

    # The human approves; the call is re-judged by the SAME function and does
    # NOT run: an approval already given does not rescue a call that is deny now.
    fake2 = FakeLLMClient([_resp(calls=[_finish()])])
    second = await _loop(env, fake2).run(env.task_id, resume=ResumeInput(kind="approved"))
    assert _executed(env) == []
    messages = _tool_messages(fake2.calls[0].messages)
    assert messages["c1"].content == "error: repeater_send was denied: the endpoint was frozen"
    assert second.outcome is LoopOutcome.DONE


@pytest.mark.asyncio
async def test_approved_call_runs_when_no_policy_or_hook_refuses_it(make_env):
    env = await make_env(subdir="resume-allow", modes={"repeater_send": "ask"})
    fake1 = FakeLLMClient([_resp(calls=[_call("c1", "repeater_send", {"url": "https://example.com/a"})])])
    first = await _loop(env, fake1).run(env.task_id)
    assert first.outcome is LoopOutcome.NEEDS_APPROVAL

    fake2 = FakeLLMClient([_resp(calls=[_finish()])])
    second = await _loop(env, fake2).run(env.task_id, resume=ResumeInput(kind="approved"))
    assert _executed(env) == ["repeater_send"]
    assert second.outcome is LoopOutcome.DONE


@pytest.mark.asyncio
async def test_resume_of_an_ask_does_not_record_a_second_hardened(make_env):
    """Point 8: an approved call that is STILL ``ask`` is not a new hardening.

    The policy asks on the fresh call (recorded once); when the human approves
    and the same call is re-judged as ``ask`` again, no second
    ``permission_hardened`` event is written. Only a now-``deny`` is new.
    """
    env = await make_env(subdir="resume-still-ask")
    await env.policies.create_policy(
        validate_policy(tool="repeater_send", effect="ask", reason="confirm each send")
    )
    fake1 = FakeLLMClient([_resp(calls=[_call("c1", "repeater_send", {"url": "https://example.com/a"})])])
    first = await _loop(env, fake1).run(env.task_id)
    assert first.outcome is LoopOutcome.NEEDS_APPROVAL
    hardened_after_first = [
        e for e in (await _events(env)) if e.get("payload", {}).get("error") == "permission_hardened"
    ]
    assert len(hardened_after_first) == 1

    fake2 = FakeLLMClient([_resp(calls=[_finish()])])
    second = await _loop(env, fake2).run(env.task_id, resume=ResumeInput(kind="approved"))
    assert second.outcome is LoopOutcome.DONE
    assert _executed(env) == ["repeater_send"]
    hardened_after_resume = [
        e for e in (await _events(env)) if e.get("payload", {}).get("error") == "permission_hardened"
    ]
    assert len(hardened_after_resume) == 1


# ── Task 3.4: hunt_events records what hardened a call ───────────────────────


@pytest.mark.asyncio
async def test_policy_hardening_is_recorded_in_hunt_events(make_env):
    env = await make_env(subdir="event-policy")
    await env.policies.create_policy(
        validate_policy(
            tool="repeater_send", effect="deny", reason="frozen endpoint"
        )
    )
    fake = FakeLLMClient([_resp(calls=[_call("c1", "repeater_send", {"url": "https://example.com/a"}), _finish()])])
    await _loop(env, fake).run(env.task_id)

    events = await _events(env)
    hardened = [
        e for e in events if e.get("payload", {}).get("error") == "permission_hardened"
    ]
    assert len(hardened) == 1
    payload = hardened[0]["payload"]
    assert payload["decision"] == "deny"
    assert payload["source"] == "policy"
    assert payload["policy_id"] == 1
    assert payload["reason"] == "frozen endpoint"
    # Ids and the decision only: no URL / argument value travels.
    assert "example.com" not in str(payload)
    # The callback collection also saw the hardening.
    assert env.hardened and env.hardened[0].policy_id == 1


@pytest.mark.asyncio
async def test_hook_hardening_is_recorded_in_hunt_events(make_env):
    env = await make_env(subdir="event-hook")
    lifecycle.subscribe("freeze-hook", lifecycle.PRE_TOOL, lambda e: "deny")
    fake = FakeLLMClient([_resp(calls=[_call("c1", "repeater_send", {"url": "https://example.com/a"}), _finish()])])
    await _loop(env, fake).run(env.task_id)

    hardened = [
        e for e in (await _events(env)) if e.get("payload", {}).get("error") == "permission_hardened"
    ]
    assert len(hardened) == 1
    payload = hardened[0]["payload"]
    assert (payload["decision"], payload["source"], payload["hook"]) == (
        "deny",
        "hook",
        "freeze-hook",
    )


@pytest.mark.asyncio
async def test_role_only_decision_is_not_recorded_as_hardened(make_env):
    env = await make_env(subdir="event-role-only")
    fake = FakeLLMClient([_resp(calls=[_call("c1", "repeater_send", {"url": "https://example.com/a"}), _finish()])])
    await _loop(env, fake).run(env.task_id)

    assert _executed(env) == ["repeater_send"]
    hardened = [
        e for e in (await _events(env)) if e.get("payload", {}).get("error") == "permission_hardened"
    ]
    assert hardened == []
    assert env.hardened == []


# ── What the approver needs (pending_approval) ────────────────────────────────


def _replay_registry(recorder, flow: dict) -> dict[str, ToolDefinition]:
    """`_registry` plus a ``replay_flow`` whose stored flow is *flow*."""
    from pwnproxy.services.pwnagent.tools import ReplayFlowArgs, replay_flow_targets

    registry = _registry(recorder)
    registry["replay_flow"] = ToolDefinition(
        name="replay_flow",
        description="Replay a stored flow.",
        tool_class="request",
        args_model=ReplayFlowArgs,
        handler=_handler(recorder, "replay_flow"),
        targets=replay_flow_targets,
        server_judged="replays a stored flow: without url the destination is server-owned",
        flow_reader=lambda flow_id: flow if int(flow_id) == 7 else None,
    )
    return registry


@pytest.mark.asyncio
async def test_ask_person_policy_pauses_with_requires_person_and_reason(make_env):
    env = await make_env(subdir="ask-person")
    await env.policies.create_policy(
        validate_policy(tool="repeater_send", effect="ask_person", reason="a person confirms this send")
    )
    fake = FakeLLMClient([_resp(calls=[_call("c1", "repeater_send", {"url": "https://example.com/a"})])])
    result = await _loop(env, fake).run(env.task_id)
    assert result == LoopResult(
        outcome=LoopOutcome.NEEDS_APPROVAL,
        pending_call=_call("c1", "repeater_send", {"url": "https://example.com/a"}),
        pending_approval=PendingApproval(
            requires_person=True,
            reason="a person confirms this send",
            method=None,
            url="https://example.com/a",
        ),
        steps=1,
        cost_unknown_calls=1,
        model="fake-1",
    )
    assert _executed(env) == []


@pytest.mark.asyncio
async def test_normal_ask_replay_flow_reports_the_stored_flows_method_and_url(make_env):
    """A replay_flow without method/url args: the approver sees the flow's own."""
    env = await make_env(subdir="ask-replay", modes={"replay_flow": "ask"})
    flow = {
        "method": "POST",
        "url": "https://shop.example.test/api/cart",
        "request_headers": {"Host": "shop.example.test", "Content-Type": "application/json"},
        "request_body": '{"qty": 1}',
    }
    fake = FakeLLMClient([_resp(calls=[_call("c1", "replay_flow", {"flow_id": 7})])])
    result = await _loop(
        env, fake, registry=_replay_registry(env.recorder, flow)
    ).run(env.task_id)
    assert result == LoopResult(
        outcome=LoopOutcome.NEEDS_APPROVAL,
        pending_call=_call("c1", "replay_flow", {"flow_id": 7}),
        pending_approval=PendingApproval(
            requires_person=False,
            reason=None,
            method="POST",
            url="https://shop.example.test/api/cart",
        ),
        steps=1,
        cost_unknown_calls=1,
        model="fake-1",
    )
    assert _executed(env) == []


@pytest.mark.asyncio
async def test_checkpoint_round_trip_keeps_pending_approval(make_env):
    env = await make_env(subdir="approval-round-trip")
    await env.policies.create_policy(
        validate_policy(tool="repeater_send", effect="ask_person", reason="a person confirms this send")
    )
    fake = FakeLLMClient([_resp(calls=[_call("c1", "repeater_send", {"url": "https://example.com/a"})])])
    first = await _loop(env, fake).run(env.task_id)
    assert first.pending_approval == PendingApproval(
        requires_person=True,
        reason="a person confirms this send",
        method=None,
        url="https://example.com/a",
    )
    # The checkpoint the loop wrote holds the same values, and an approval wait
    # reloaded from it (no resume) returns the same pending_approval.
    saved = await env.stored_state()
    assert saved["pending"]["pending_approval"] == {
        "requires_person": True,
        "reason": "a person confirms this send",
        "method": None,
        "url": "https://example.com/a",
    }
    again = await _loop(env, FakeLLMClient([])).run(env.task_id)
    assert again.pending_approval == first.pending_approval


@pytest.mark.asyncio
async def test_an_old_approval_checkpoint_decodes_to_requires_person(make_env):
    """A checkpoint saved before ``pending_approval`` existed: a person decides."""
    env = await make_env(subdir="old-checkpoint", modes={"repeater_send": "ask"})
    fake = FakeLLMClient([_resp(calls=[_call("c1", "repeater_send", {"url": "https://example.com/a"})])])
    first = await _loop(env, fake).run(env.task_id)
    assert first.outcome is LoopOutcome.NEEDS_APPROVAL

    saved = await env.stored_state()
    saved["pending"].pop("pending_approval")
    await env.service.patch_task(env.task_id, agent_state=saved)

    again = await _loop(env, FakeLLMClient([])).run(env.task_id)
    assert again.pending_approval == PendingApproval(
        requires_person=True, reason=None, method=None, url=None
    )


@pytest.mark.asyncio
async def test_resume_not_by_person_of_a_now_ask_person_call_never_executes(make_env):
    env = await make_env(subdir="resume-by-person-false", modes={"repeater_send": "ask"})
    fake1 = FakeLLMClient([_resp(calls=[_call("c1", "repeater_send", {"url": "https://example.com/a"})])])
    first = await _loop(env, fake1).run(env.task_id)
    assert first.outcome is LoopOutcome.NEEDS_APPROVAL
    # While it waits, the verdict turns into one that needs a person.
    await env.policies.create_policy(
        validate_policy(tool="repeater_send", effect="ask_person", reason="a person confirms this send")
    )
    fake2 = FakeLLMClient([_resp(calls=[_finish()])])
    second = await _loop(env, fake2).run(
        env.task_id, resume=ResumeInput(kind="approved", by_person=False)
    )
    assert _executed(env) == []
    messages = _tool_messages(fake2.calls[0].messages)
    assert messages["c1"].content == "error: this request needs a person's approval; not executed"
    assert second.outcome is LoopOutcome.DONE


@pytest.mark.asyncio
async def test_resume_by_person_executes_a_now_ask_person_call(make_env):
    env = await make_env(subdir="resume-by-person-true", modes={"repeater_send": "ask"})
    fake1 = FakeLLMClient([_resp(calls=[_call("c1", "repeater_send", {"url": "https://example.com/a"})])])
    first = await _loop(env, fake1).run(env.task_id)
    assert first.outcome is LoopOutcome.NEEDS_APPROVAL
    await env.policies.create_policy(
        validate_policy(tool="repeater_send", effect="ask_person", reason="a person confirms this send")
    )
    fake2 = FakeLLMClient([_resp(calls=[_finish()])])
    second = await _loop(env, fake2).run(env.task_id, resume=ResumeInput(kind="approved"))
    assert _executed(env) == ["repeater_send"]
    assert second.outcome is LoopOutcome.DONE
