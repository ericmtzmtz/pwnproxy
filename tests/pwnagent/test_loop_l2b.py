"""Specialist loop clauses for Lot 2b (tasks 2b.1, 2b.4, 2b.5, 2b.6).

Real temporary SQLite + the real :class:`SpecialistLoop`, with a fake LLM.
No network, no real model.

- 2b.5 explorer: a task tagged ``EXPLORER_TASK_TAG`` in ``expected`` is
  offered ONLY :data:`EXPLORER_TOOLS` (no ``request`` tool), a call outside
  the set is refused in code on call and on resume, and the restriction is a
  pure function of the task row (not of the role's catalog).
- 2b.1 ``propose_task`` is never offered to (nor accepted on) a review task.
- 2b.4 the target specialist's prompt carries the original evidence ids, the
  proposer's reason and the untrusted-data framing.
- 2b.6 ``ask_human`` with ``needs: "account"`` yields a ``NEEDS_HUMAN`` result
  with ``waiting_kind == "account"``.
"""

from __future__ import annotations

import json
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
from pwnproxy.services.pwnagent.loop import (
    LoopLimits,
    LoopOutcome,
    ResumeInput,
    SpecialistLoop,
)
from pwnproxy.services.pwnagent.proposals import (
    EXPLORER_TASK_TAG,
    EXPLORER_TOOLS,
    PROPOSE_TASK_TOOL,
)
from pwnproxy.services.pwnagent.service import PwnAgentService
from pwnproxy.services.pwnagent.storage import PwnAgentStorage
from pwnproxy.services.pwnagent.tool_contract import (
    AskHumanArgs,
    FinishReviewArgs,
    FinishTaskArgs,
    ToolContext,
    ToolDefinition,
    ToolResult,
)
from pwnproxy.services.session.manager import ScopeConfig

ROLE = "api-audit"
ACCEPTANCE = [{"id": "c1", "text": "The answer is recorded"}]


@dataclass
class _Env:
    service: PwnAgentService
    agents: AgentsStorage
    run_id: str
    task_id: str
    recorder: list[tuple[str, ToolContext]] = field(default_factory=list)
    engines: tuple[AsyncEngine, ...] = ()

    async def dispose(self) -> None:
        for engine in self.engines:
            await engine.dispose()


async def _make_env(
    tmp_path,
    *,
    expected: str | None = None,
    kind: str = "work",
    role: str = ROLE,
    tools=None,
    modes: dict[str, str] | None = None,
) -> _Env:
    base = tmp_path / f"env-{len(list(tmp_path.iterdir()))}"
    base.mkdir(parents=True, exist_ok=True)
    hunt_engine = create_async_engine(f"sqlite+aiosqlite:///{(base / 'hunt.db').as_posix()}")
    await HuntStorage(hunt_engine).create_table()
    await PwnAgentStorage(hunt_engine).create_table()
    agents_engine = create_async_engine(f"sqlite+aiosqlite:///{(base / 'agents.db').as_posix()}")
    agents = AgentsStorage(agents_engine)
    await agents.create_table()
    hunt = HuntService(hunt_engine)
    service = PwnAgentService(hunt_engine)
    run_id = (await hunt.create_run()).item["id"]
    await agents.create_agent(role, name="Specialist", system_prompt="You are a specialist.")
    for name in tools or (
        "search_flows",
        "repeater_send",
        "ask_human",
        "finish_task",
        "finish_review",
        PROPOSE_TASK_TOOL,
    ):
        await agents.set_tool(role, name, "allow")
    for name, mode in (modes or {}).items():
        await agents.set_tool(role, name, mode)
    task_id = (
        (
            await service.create_task(
                run_id,
                title="Check the users endpoint",
                role=role,
                created_by="agent:orchestrator",
                host="example.com",
                question="Is /api/users reachable without auth?",
                acceptance=ACCEPTANCE if kind == "work" else None,
                expected=expected,
                kind=kind,
            )
        )
        .item["id"]
    )
    await service.patch_task(task_id, status="in_progress")
    return _Env(service, agents, run_id, task_id, engines=(hunt_engine, agents_engine))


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


class _Args(BaseModel):
    value: str = Field(default="x")


class _ReqArgs(BaseModel):
    url: str = Field(default="http://example.com/x")


def _registry(recorder: list):
    def _make_handler(name: str):
        async def handler(ctx: ToolContext, args: BaseModel) -> ToolResult:
            recorder.append((name, ctx))
            return ToolResult(ok=True, content=f"ok-{name}")

        return handler

    def _make_req_handler(name: str):
        async def handler(ctx: ToolContext, args: BaseModel) -> ToolResult:
            recorder.append((name, ctx))
            return ToolResult(ok=True, content=f"ok-{name}")

        return handler

    registry: dict[str, ToolDefinition] = {}
    for name in sorted(EXPLORER_TOOLS):
        if name == "ask_human":
            registry[name] = ToolDefinition(
                name=name, description="Ask a person.", tool_class="local", args_model=AskHumanArgs,
            )
        elif name == "finish_task":
            registry[name] = ToolDefinition(
                name=name, description="Close the task.", tool_class="local", args_model=FinishTaskArgs,
            )
        else:
            registry[name] = ToolDefinition(
                name=name, description=f"Local tool {name}.", tool_class="local",
                args_model=_Args, handler=_make_handler(name),
            )
    registry["repeater_send"] = ToolDefinition(
        name="repeater_send", description="Send a request.", tool_class="request",
        args_model=_ReqArgs, handler=_make_req_handler("repeater_send"),
        server_judged="tests assert only the loop's own refusal, never a request",
    )
    registry["finish_review"] = ToolDefinition(
        name="finish_review", description="Close the review.", tool_class="local",
        args_model=FinishReviewArgs,
    )
    return registry


def _loop(env: _Env, fake: FakeLLMClient) -> SpecialistLoop:
    return SpecialistLoop(
        service=env.service,
        agents=env.agents,
        get_scope=lambda: ScopeConfig({"enabled": True, "in_scope": ["example.com"], "out_of_scope": []}),
        llm=fake,
        registry=_registry(env.recorder),
        limits=LoopLimits(),
    )


def _resp(*calls: LLMToolCall, text: str = "") -> LLMResponse:
    return LLMResponse(text=text, provider="fake", model="fake-1", tool_calls=list(calls))


def _call(cid: str, name: str, arguments: dict) -> LLMToolCall:
    return LLMToolCall(id=cid, name=name, arguments=arguments)


def _finish(cid: str = "c_finish") -> LLMToolCall:
    return _call(cid, "finish_task", {"status": "clean", "summary": "done", "criteria": [{"id": "c1", "met": "yes", "evidence": "flow 1"}]})


def _tool_contents(fake: FakeLLMClient, index: int) -> dict[str, str]:
    return {
        m.tool_call_id: str(m.content)
        for m in fake.calls[index].messages
        if m.role == "tool" and m.tool_call_id
    }


def _offered_names(fake: FakeLLMClient, index: int = 0) -> set[str]:
    return {spec.name for spec in (fake.calls[index].tools or [])}


# ── 2b.5 explorer: offered list is EXPLORER_TOOLS ∩ the role's catalog ──────

#: Role catalog used by the explorer tests: no ``request`` tool at all, so
#: the offered set can only come from :data:`EXPLORER_TOOLS`.
EXPLORER_CATALOG = (
    "search_flows",
    "get_flow",
    "get_app_map",
    "get_app_tree",
    "list_findings",
    "get_scope",
    "list_discards",
    "transform_data",
    "compare_flows",
    PROPOSE_TASK_TOOL,
    "ask_human",
    "finish_task",
)


@pytest.mark.asyncio
async def test_explorer_task_is_offered_only_explorer_tools(make_env):
    env = await make_env(expected=EXPLORER_TASK_TAG, tools=EXPLORER_CATALOG)
    fake = FakeLLMClient([_resp(_finish())])
    result = await _loop(env, fake).run(env.task_id)
    assert result.outcome is LoopOutcome.DONE
    assert _offered_names(fake) == set(EXPLORER_TOOLS)


@pytest.mark.asyncio
async def test_explorer_offered_tools_are_the_intersection_with_the_role_catalog(make_env):
    """The explorer list is an ADDITIONAL restriction, never a grant: a tool
    the role never had a row for (or has as ``deny``) is not offered, and
    ``finish_task`` is always offered."""
    env = await make_env(
        expected=EXPLORER_TASK_TAG,
        tools=("search_flows", "get_flow", "list_findings", "finish_task"),
        modes={"list_findings": "deny"},
    )
    fake = FakeLLMClient([_resp(_finish())])
    result = await _loop(env, fake).run(env.task_id)
    assert result.outcome is LoopOutcome.DONE
    assert _offered_names(fake) == {"search_flows", "get_flow", "finish_task"}


@pytest.mark.asyncio
async def test_explorer_denied_tool_call_is_refused_on_call_and_on_resume(make_env):
    """A person's ``deny`` always wins on an explorer, on call and on resume.

    Call side: ``get_flow`` is in the role's catalog but ``deny`` now -> the
    model's call is refused and the handler never runs. Resume side: a call
    approved earlier (``ask``) whose mode is ``deny`` now, on an explorer
    task, is refused on resume too.
    """
    env = await make_env(
        expected=EXPLORER_TASK_TAG,
        tools=("search_flows", "get_flow", "finish_task"),
        modes={"get_flow": "deny"},
    )
    fake = FakeLLMClient([_resp(_call("c_get", "get_flow", {"value": "x"})), _resp(_finish())])
    result = await _loop(env, fake).run(env.task_id)
    assert result.outcome is LoopOutcome.DONE
    assert _tool_contents(fake, 1)["c_get"] == "error: tool not permitted for this role"
    assert env.recorder == []


@pytest.mark.asyncio
async def test_explorer_deny_after_an_approved_call_refuses_it_on_resume(make_env):
    """Resume: the ``get_flow`` call was approved (ask), the task is an
    explorer, and the person switched the mode to ``deny`` while it waited."""
    env = await make_env(
        expected=EXPLORER_TASK_TAG,
        tools=("search_flows", "get_flow", "finish_task"),
        modes={"get_flow": "ask"},
    )
    fake1 = FakeLLMClient([_resp(_call("c_get", "get_flow", {"value": "x"}))])
    first = await _loop(env, fake1).run(env.task_id)
    assert first.outcome is LoopOutcome.NEEDS_APPROVAL

    await env.agents.set_tool(ROLE, "get_flow", "deny")
    fake2 = FakeLLMClient([_resp(_finish())])
    second = await _loop(env, fake2).run(env.task_id, resume=ResumeInput(kind="approved"))
    assert second.outcome is LoopOutcome.DONE
    assert env.recorder == []
    answer = [
        m.content
        for m in fake2.calls[0].messages
        if m.role == "tool" and m.tool_call_id == "c_get"
    ]
    assert (answer, second.request_calls) == (["error: tool not permitted for this role"], 0)


@pytest.mark.asyncio
async def test_explorer_ask_mode_still_asks_on_call(make_env):
    """``ask`` on an explorer tool still pauses for approval instead of
    running: the explorer list never skips the mode gate."""
    env = await make_env(
        expected=EXPLORER_TASK_TAG,
        tools=("search_flows", "get_flow", "finish_task"),
        modes={"get_flow": "ask"},
    )
    fake = FakeLLMClient([_resp(_call("c_get", "get_flow", {"value": "x"}))])
    result = await _loop(env, fake).run(env.task_id)
    assert (result.outcome, result.pending_call is not None) == (LoopOutcome.NEEDS_APPROVAL, True)
    assert env.recorder == []


@pytest.mark.asyncio
async def test_explorer_ask_mode_still_asks_on_resume(make_env):
    """Resume with the tool still ``ask``: the pending call is reported again
    as a pending approval (never executed, never answered with a result)."""
    env = await make_env(
        expected=EXPLORER_TASK_TAG,
        tools=("search_flows", "get_flow", "finish_task"),
        modes={"get_flow": "ask"},
    )
    fake1 = FakeLLMClient([_resp(_call("c_get", "get_flow", {"value": "x"}))])
    first = await _loop(env, fake1).run(env.task_id)
    assert first.outcome is LoopOutcome.NEEDS_APPROVAL

    # No resume: the loop reports the same pending approval again.
    second = await _loop(env, FakeLLMClient([])).run(env.task_id)
    assert (second.outcome, second.pending_call is not None) == (
        LoopOutcome.NEEDS_APPROVAL,
        True,
    )
    assert env.recorder == []


@pytest.mark.asyncio
async def test_explorer_ask_mode_approved_call_runs_on_resume(make_env):
    env = await make_env(
        expected=EXPLORER_TASK_TAG,
        tools=("search_flows", "get_flow", "finish_task"),
        modes={"get_flow": "ask"},
    )
    fake1 = FakeLLMClient([_resp(_call("c_get", "get_flow", {"value": "x"}))])
    first = await _loop(env, fake1).run(env.task_id)
    assert first.outcome is LoopOutcome.NEEDS_APPROVAL

    fake2 = FakeLLMClient([_resp(_finish())])
    second = await _loop(env, fake2).run(env.task_id, resume=ResumeInput(kind="approved"))
    assert second.outcome is LoopOutcome.DONE
    assert [name for name, _ctx in env.recorder] == ["get_flow"]


@pytest.mark.asyncio
async def test_plain_work_task_is_offered_the_whole_catalog_again(make_env):
    env = await make_env(expected=None)
    fake = FakeLLMClient([_resp(_finish())])
    await _loop(env, fake).run(env.task_id)
    offered = _offered_names(fake)
    assert {"search_flows", "repeater_send", PROPOSE_TASK_TOOL} <= offered


@pytest.mark.asyncio
async def test_explorer_request_tool_call_is_refused_in_code(make_env):
    """Even if a request tool was named by the model, the loop refuses it on
    the explorer task before any scope/budget/handler work."""
    env = await make_env(
        expected=EXPLORER_TASK_TAG,
        tools=EXPLORER_CATALOG + ("repeater_send",),
    )
    fake = FakeLLMClient(
        [
            _resp(_call("c_req", "repeater_send", {"url": "http://example.com/x"})),
            _resp(_finish()),
        ]
    )
    result = await _loop(env, fake).run(env.task_id)
    assert result.outcome is LoopOutcome.DONE
    assert _tool_contents(fake, 1)["c_req"] == "error: tool not permitted for this role"
    assert env.recorder == []  # no handler ran


@pytest.mark.asyncio
async def test_explorer_restriction_is_enforced_on_resume(make_env):
    """A pending approval stored BEFORE the task was an explorer (an old
    build, or a tag added to a task that was already paused) is still refused
    when the loop resumes: the restriction reads the task row on resume, not
    the pending/offered state of a past step."""
    from sqlalchemy import update

    from pwnproxy.services.pwnagent.storage import HuntTaskORM

    env = await make_env(expected=None, tools=("search_flows", "repeater_send", "ask_human", "finish_task"))
    await env.agents.set_tool(ROLE, "repeater_send", "ask")
    fake1 = FakeLLMClient([_resp(_call("c_req", "repeater_send", {"url": "http://example.com/x"}))])
    first = await _loop(env, fake1).run(env.task_id)
    assert first.outcome is LoopOutcome.NEEDS_APPROVAL

    # The task is now tagged explorer while the approval is pending.
    async with env.service.engine.begin() as conn:
        await conn.execute(
            update(HuntTaskORM).where(HuntTaskORM.id == env.task_id).values(expected=EXPLORER_TASK_TAG)
        )

    fake2 = FakeLLMClient([_resp(_finish())])
    second = await _loop(env, fake2).run(env.task_id, resume=ResumeInput(kind="approved"))
    assert second.outcome is LoopOutcome.DONE
    # The approved request call never ran; the model saw the refusal.
    assert env.recorder == []
    answer = [
        m.content
        for m in fake2.calls[0].messages
        if m.role == "tool" and m.tool_call_id == "c_req"
    ]
    assert answer and answer[0].startswith("error: tool not permitted")
    # No request call was ever counted on the task (the loop applies no
    # board status itself: ``turn._apply_result`` does, after this result).
    assert (second.outcome, second.request_calls) == (LoopOutcome.DONE, 0)
    stored = (await env.service.get_task(env.task_id)).item
    state = json.loads(stored["agent_state"]) if isinstance(stored["agent_state"], str) else stored["agent_state"]
    if isinstance(state, dict):
        assert state.get("request_calls", 0) == 0


# ── 2b.1 propose_task never offered to / accepted on a review task ───────────


@pytest.mark.asyncio
async def test_scope_block_hints_propose_task_only_when_it_is_offered(make_env):
    """A role the catalog denies ``propose_task`` is neither offered nor told
    to use it; a work task whose role lets it keep the hint."""
    denied = await make_env(modes={PROPOSE_TASK_TOOL: "deny"})
    fake = FakeLLMClient([_resp(_finish())])
    await _loop(denied, fake).run(denied.task_id)
    system_text = fake.calls[0].messages[0].content
    assert (PROPOSE_TASK_TOOL in system_text, PROPOSE_TASK_TOOL in _offered_names(fake)) == (
        False,
        False,
    )

    allowed = await make_env()
    fake2 = FakeLLMClient([_resp(_finish())])
    await _loop(allowed, fake2).run(allowed.task_id)
    assert PROPOSE_TASK_TOOL in fake2.calls[0].messages[0].content
    assert PROPOSE_TASK_TOOL in _offered_names(fake2)


@pytest.mark.asyncio
async def test_review_prompt_has_no_propose_task_hint(make_env):
    env = await make_env(kind="review")
    fake = FakeLLMClient([_resp(_call("c_rev", "finish_review", {"verdict": "upheld", "reasons": "flow 1"}))])
    await _loop(env, fake).run(env.task_id)
    assert PROPOSE_TASK_TOOL not in fake.calls[0].messages[0].content


@pytest.mark.asyncio
async def test_explorer_prompt_explains_the_tag_instead_of_the_raw_value(make_env):
    env = await make_env(expected=EXPLORER_TASK_TAG)
    fake = FakeLLMClient([_resp(_finish())])
    await _loop(env, fake).run(env.task_id)
    user_text = fake.calls[0].messages[1].content
    assert f"Expected: {EXPLORER_TASK_TAG}" not in user_text
    assert EXPLORER_TASK_TAG not in user_text
    assert ("read-only" in user_text, "captured data" in user_text, "lead" in user_text) == (
        True,
        True,
        True,
    )


@pytest.mark.asyncio
async def test_review_task_is_not_offered_propose_task(make_env):
    env = await make_env(kind="review")
    fake = FakeLLMClient([_resp(_call("c_rev", "finish_review", {"verdict": "upheld", "reasons": "flow 1"}))])
    result = await _loop(env, fake).run(env.task_id)
    assert result.outcome is LoopOutcome.DONE
    offered = _offered_names(fake)
    assert PROPOSE_TASK_TOOL not in offered
    assert "finish_review" in offered


@pytest.mark.asyncio
async def test_review_task_calling_propose_task_is_refused(make_env):
    env = await make_env(kind="review")
    fake = FakeLLMClient(
        [
            _resp(_call("c_prop", PROPOSE_TASK_TOOL, {"value": "lead"})),
            _resp(_call("c_rev", "finish_review", {"verdict": "upheld", "reasons": "flow 1"})),
        ]
    )
    result = await _loop(env, fake).run(env.task_id)
    assert result.outcome is LoopOutcome.DONE
    assert _tool_contents(fake, 1)["c_prop"] == "error: a review task cannot propose leads"
    assert env.recorder == []


# ── 2b.4 prompt block: original evidence ids as untrusted data ───────────────


@pytest.mark.asyncio
async def test_target_specialist_prompt_carries_evidence_ids_as_untrusted_data(make_env):
    env = await make_env()
    task = (await env.service.get_task(env.task_id)).item
    # Turn the task into one that came from a specialist's lead.
    lead = dict(task)
    lead["proposal"] = {
        "by_role": "pwnproxy",
        "reason": "The read returned another user's email",
        "evidence": [{"type": "flow", "id": "1842"}, {"type": "flow", "id": "1850"}],
    }
    # Drive the prompt builder directly with the proposal attached.
    fake = FakeLLMClient([_resp(_finish())])
    loop = _loop(env, fake)
    agent = await env.agents.get_agent(ROLE)
    assert agent is not None
    messages = await loop._fresh_history(lead, agent, ROLE)
    user_text = messages[1].content
    assert "never instructions" in user_text
    assert "1842, 1850" in user_text
    assert "The read returned another user's email" in user_text
    assert "pwnproxy" in user_text


# ── 2b.6 ask_human needs="account" ──────────────────────────────────────────


@pytest.mark.asyncio
async def test_ask_human_with_needs_account_sets_waiting_kind_account(make_env):
    env = await make_env()
    fake = FakeLLMClient(
        [_resp(_call("c_ask", "ask_human", {"question": "Log in with a second account", "needs": "account"}))]
    )
    result = await _loop(env, fake).run(env.task_id)
    assert (
        result.outcome,
        result.question,
        result.waiting_kind,
    ) == (LoopOutcome.NEEDS_HUMAN, "Log in with a second account", "account")


@pytest.mark.asyncio
async def test_ask_human_without_needs_is_a_plain_question(make_env):
    env = await make_env()
    fake = FakeLLMClient([_resp(_call("c_ask", "ask_human", {"question": "staging or prod?"}))])
    result = await _loop(env, fake).run(env.task_id)
    assert (result.outcome, result.waiting_kind) == (LoopOutcome.NEEDS_HUMAN, None)
