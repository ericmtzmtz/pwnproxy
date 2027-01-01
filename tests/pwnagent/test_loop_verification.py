"""Loop tests for Lot 2 verification clauses (spec ``agent-verification``).

- 2.3 ``criteria`` validation in ``finish_task``: missing/duplicate/unknown
  ids, ``yes`` without evidence, ``unknown`` outside ``partial``; a second
  invalid close closes the task ``partial`` with a summary naming the
  criterion; a valid close returns the criteria so the caller stores them.
- 2.5 ``finish_review``: only a ``kind = "review"`` task closes with it; a
  work task is refused; the result carries the verdict and reasons.
"""

from __future__ import annotations

from dataclasses import dataclass, field

import pytest
import pytest_asyncio
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from pwnproxy.ai.llm.models import LLMMessage, LLMResponse, LLMToolCall
from pwnproxy.ai.llm.testing import FakeLLMClient
from pwnproxy.services.agents.storage import AgentsStorage
from pwnproxy.services.hunt.service import HuntService
from pwnproxy.services.hunt.storage import HuntStorage
from pwnproxy.services.pwnagent.loop import (
    LoopLimits,
    LoopOutcome,
    LoopResult,
    SpecialistLoop,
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

ROLE = "reviewer"
WORK_ROLE = "api-audit"
ACCEPTANCE = [
    {"id": "c1", "text": "A second account reads the record"},
    {"id": "c2", "text": "The read is logged"},
]


@dataclass
class _Env:
    service: PwnAgentService
    hunt: HuntService
    agents: AgentsStorage
    run_id: str
    task_id: str
    recorder: list[tuple[str, ToolContext, BaseModel]] = field(default_factory=list)
    engines: tuple[AsyncEngine, ...] = ()

    async def dispose(self) -> None:
        for engine in self.engines:
            await engine.dispose()


async def _make_env(tmp_path, *, subdir: str = "env", kind: str = "work", budget: int = 3) -> _Env:
    base = tmp_path / f"{subdir}-{kind}-{len(list(tmp_path.iterdir()))}"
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
    role = ROLE if kind == "review" else WORK_ROLE
    await agents.create_agent(
        role, name="Specialist", system_prompt="You are a specialist.", model="fake/model-1"
    )
    for tool in ("search_flows", "ask_human", "finish_task", "finish_review"):
        await agents.set_tool(role, tool, "allow")
    task_id = (
        (
            await service.create_task(
                run_id,
                title="Check the users endpoint",
                role=role,
                created_by="agent:orchestrator",
                host="example.com",
                question="Is /api/users reachable without auth?",
                hypothesis="Missing auth check on the handler.",
                budget=budget if kind == "work" else 0,
                acceptance=ACCEPTANCE,
                kind=kind,
                review_requested=False,
            )
        )
        .item["id"]
    )
    await service.patch_task(task_id, status="in_progress")
    return _Env(
        service=service,
        hunt=hunt,
        agents=agents,
        run_id=run_id,
        task_id=task_id,
        engines=(hunt_engine, agents_engine),
    )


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


def _registry(recorder, *, role: str = WORK_ROLE, task_id: str = ""):
    async def handler(ctx: ToolContext, args: BaseModel) -> ToolResult:
        recorder.append(("search_flows", ctx, args))
        return ToolResult(ok=True, content="search_flows result")

    async def verify_handler(ctx: ToolContext, args: BaseModel) -> ToolResult:
        recorder.append(("verify_host", ctx, args))
        return ToolResult(ok=True, content="verify_host result")

    return {
        "search_flows": ToolDefinition(
            name="search_flows", description="Search flows.", tool_class="local",
            args_model=_HostArgs, handler=handler,
        ),
        "verify_host": ToolDefinition(
            name="verify_host", description="Verify a host.", tool_class="local",
            args_model=_HostArgs, handler=verify_handler,
        ),
        "ask_human": ToolDefinition(
            name="ask_human", description="Ask a person.", tool_class="local", args_model=AskHumanArgs,
        ),
        "finish_task": ToolDefinition(
            name="finish_task", description="Close the task.", tool_class="local",
            args_model=FinishTaskArgs,
        ),
        "finish_review": ToolDefinition(
            name="finish_review", description="Close a review.", tool_class="local",
            args_model=FinishReviewArgs,
        ),
    }


class _HostArgs(BaseModel):
    host: str = Field(min_length=1)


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


def _loop(env: _Env, fake: FakeLLMClient, *, role: str):
    return SpecialistLoop(
        service=env.service,
        agents=env.agents,
        get_scope=lambda: ScopeConfig({"enabled": True, "in_scope": ["example.com"], "out_of_scope": []}),
        llm=fake,
        registry=_registry(env.recorder, role=role),
        limits=LoopLimits(),
        llm_settings=_test_llm_settings(),
    )


def _resp(*, calls=(), cost=None):
    return LLMResponse(
        text="", provider="fake", model="fake-1", tool_calls=list(calls), cost_usd=cost
    )


def _call(cid: str, name: str, arguments: dict) -> LLMToolCall:
    return LLMToolCall(id=cid, name=name, arguments=arguments)


def _finish(cid="c_finish", status="clean", summary="nothing found", criteria=None, candidate_id=None):
    arguments: dict = {"status": status, "summary": summary}
    if criteria is not None:
        arguments["criteria"] = criteria
    if candidate_id is not None:
        arguments["candidate_id"] = candidate_id
    return _call(cid, "finish_task", arguments)


def _review(cid="c_review", verdict="upheld", reasons="the evidence holds"):
    return _call(cid, "finish_review", {"verdict": verdict, "reasons": reasons})


def _tool_messages(messages) -> dict[str, LLMMessage]:
    return {m.tool_call_id: m for m in messages if m.role == "tool" and m.tool_call_id}


# ── 2.3 criteria answers ─────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_valid_criteria_answer_travels_in_the_result(make_env):
    env = await make_env()
    answer = [
        {"id": "c1", "met": "yes", "evidence": "flow 41"},
        {"id": "c2", "met": "no", "evidence": "flow 42 404"},
    ]
    fake = FakeLLMClient([_resp(calls=[_finish(status="candidate", criteria=answer)], cost=0.0)])
    result = await _loop(env, fake, role=WORK_ROLE).run(env.task_id)
    assert result == LoopResult(
        outcome=LoopOutcome.DONE,
        status="candidate",
        summary="nothing found",
        evidence=(),
        requests=(),
        criteria=tuple(answer),
        steps=1,
        request_calls=0,
        cost_usd=0.0,
        model="fake-1",
    )


@pytest.mark.asyncio
async def test_finish_task_without_criteria_is_an_invalid_close_naming_the_rule(make_env):
    env = await make_env()
    good = [
        {"id": "c1", "met": "yes", "evidence": "flow 41"},
        {"id": "c2", "met": "no", "evidence": "n/a"},
    ]
    fake = FakeLLMClient([_resp(calls=[_finish()]), _resp(calls=[_finish(criteria=good)])])
    result = await _loop(env, fake, role=WORK_ROLE).run(env.task_id)
    assert result.outcome is LoopOutcome.DONE
    error = _tool_messages(fake.calls[1].messages)["c_finish"].content
    assert error.startswith(
        "error: invalid close: criteria is required: answer every acceptance criterion"
    )
    assert result.status == "clean"


@pytest.mark.asyncio
async def test_unknown_criterion_on_clean_errors_and_names_the_criterion(make_env):
    env = await make_env()
    first = _finish(
        status="clean",
        criteria=[
            {"id": "c1", "met": "yes", "evidence": "flow 41"},
            {"id": "c2", "met": "unknown", "evidence": ""},
        ],
    )
    second = _finish(
        status="clean",
        criteria=[
            {"id": "c1", "met": "yes", "evidence": "flow 41"},
            {"id": "c2", "met": "no", "evidence": "n/a"},
        ],
    )
    fake = FakeLLMClient([_resp(calls=[first]), _resp(calls=[second])])
    result = await _loop(env, fake, role=WORK_ROLE).run(env.task_id)
    assert result.outcome is LoopOutcome.DONE
    message = _tool_messages(fake.calls[1].messages)["c_finish"].content
    assert "c2 is unknown: status must be partial" in message
    assert result.criteria == (
        {"id": "c1", "met": "yes", "evidence": "flow 41"},
        {"id": "c2", "met": "no", "evidence": "n/a"},
    )


@pytest.mark.parametrize(
    ("criteria", "expected_fragment"),
    [
        (
            [{"id": "c1", "met": "yes", "evidence": "e"}],
            "missing criterion id: c2",
        ),
        (
            [
                {"id": "c1", "met": "yes", "evidence": "e"},
                {"id": "c1", "met": "no", "evidence": "e"},
                {"id": "c2", "met": "no", "evidence": "e"},
            ],
            "repeated criterion id: c1",
        ),
        (
            [
                {"id": "c1", "met": "yes", "evidence": "e"},
                {"id": "c9", "met": "no", "evidence": "e"},
            ],
            "unknown criterion id: c9",
        ),
        (
            [
                {"id": "c1", "met": "yes", "evidence": ""},
                {"id": "c2", "met": "no", "evidence": "e"},
            ],
            "c1 is yes without evidence",
        ),
    ],
)
@pytest.mark.asyncio
async def test_each_invalid_answer_is_refused_and_the_task_stays_open(
    make_env, criteria, expected_fragment
):
    env = await make_env()
    good = [
        {"id": "c1", "met": "yes", "evidence": "flow 41"},
        {"id": "c2", "met": "no", "evidence": "n/a"},
    ]
    fake = FakeLLMClient(
        [
            _resp(calls=[_finish(status="candidate", criteria=criteria)]),
            _resp(calls=[_finish(status="clean", summary="fixed", criteria=good)]),
        ]
    )
    result = await _loop(env, fake, role=WORK_ROLE).run(env.task_id)
    message = _tool_messages(fake.calls[1].messages)["c_finish"].content
    assert expected_fragment in message
    assert result.status == "clean"


@pytest.mark.asyncio
async def test_second_invalid_close_forces_partial_naming_the_criterion(make_env):
    env = await make_env()
    bad = [{"id": "c1", "met": "yes", "evidence": "e"}]
    fake = FakeLLMClient(
        [
            _resp(calls=[_finish(status="candidate", criteria=bad)]),
            _resp(calls=[_finish(status="candidate", criteria=bad)]),
        ]
    )
    result = await _loop(env, fake, role=WORK_ROLE).run(env.task_id)
    assert result.outcome is LoopOutcome.DONE
    assert result.status == "partial"
    assert result.summary is not None
    assert "Closed partial after repeated invalid criteria answers" in result.summary
    assert "missing criterion id: c2" in result.summary
    assert "Criterion c2 was not answered correctly." in result.summary
    assert result.criteria is None


@pytest.mark.asyncio
async def test_task_without_acceptance_closes_without_criteria(make_env):
    """A human task (no acceptance) is unaffected: no criteria to answer."""
    env = await make_env()
    human_task = (
        await env.service.create_task(
            env.run_id,
            title="human task",
            role=WORK_ROLE,
            created_by="human:tester",
            host="example.com",
        )
    ).item["id"]
    await env.service.patch_task(human_task, status="in_progress")
    fake = FakeLLMClient([_resp(calls=[_finish(status="clean", summary="fine")], cost=0.0)])
    result = await _loop(env, fake, role=WORK_ROLE).run(human_task)
    assert (result.outcome, result.status, result.criteria) == (
        LoopOutcome.DONE,
        "clean",
        None,
    )


# ── 2.5 finish_review ────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_review_task_is_offered_finish_review_and_closes_with_verdict(make_env):
    env = await make_env(kind="review")
    fake = FakeLLMClient(
        [_resp(calls=[_review(verdict="refuted", reasons="the flow shows a 403")], cost=0.0)]
    )
    result = await _loop(env, fake, role=ROLE).run(env.task_id)
    assert result == LoopResult(
        outcome=LoopOutcome.DONE,
        status=None,
        summary="the flow shows a 403",
        verdict="refuted",
        verdict_reasons="the flow shows a 403",
        steps=1,
        request_calls=0,
        cost_usd=0.0,
        model="fake-1",
    )
    # The offered toolset carries finish_review and no finish_task.
    offered = {spec.name for spec in (fake.calls[0].tools or [])}
    assert "finish_review" in offered
    assert "finish_task" not in offered
    # The user prompt has the review shape and never the author's summary.
    user = [m for m in fake.calls[0].messages if m.role == "user"][0]
    assert "finish_review {verdict: upheld|refuted|inconclusive, reasons}" in user.content
    assert "Acceptance criteria" in user.content
    # Lot 2 fix: a reviewer is told to JUDGE and close with finish_review, not
    # to answer criteria with finish_task.
    assert "judge each one against the criteria answer below; close with finish_review" in user.content
    assert "answer each one in finish_task criteria" not in user.content


# ── Lot 2 round-2 fixes: candidate_id, free-text review close ───────────────


@pytest.mark.asyncio
async def test_candidate_id_with_non_candidate_status_is_refused(make_env):
    env = await make_env()
    good = [
        {"id": "c1", "met": "yes", "evidence": "flow 41"},
        {"id": "c2", "met": "no", "evidence": "n/a"},
    ]
    bad_argument = _call(
        "c_bad",
        "finish_task",
        {"status": "clean", "summary": "nothing", "criteria": good, "candidate_id": 7},
    )
    fake = FakeLLMClient(
        [
            _resp(calls=[bad_argument]),
            _resp(calls=[_finish(status="candidate", summary="found", criteria=good, candidate_id=7)]),
        ]
    )
    result = await _loop(env, fake, role=WORK_ROLE).run(env.task_id)
    error = _tool_messages(fake.calls[1].messages)["c_bad"].content
    assert error == "error: candidate_id is only valid when status is candidate; the task stays open"
    assert (result.outcome, result.status, result.candidate_id) == (
        LoopOutcome.DONE,
        "candidate",
        7,
    )


@pytest.mark.asyncio
async def test_review_closing_with_free_text_becomes_inconclusive(make_env):
    """Normal close path (no tool call, text answer -> not a close with verdict)."""
    env = await make_env(kind="review")
    fake = FakeLLMClient(
        [LLMResponse(text="could not decide from the flows", provider="fake", model="fake-1", cost_usd=0.0)]
    )
    result = await _loop(env, fake, role=ROLE).run(env.task_id)
    assert result == LoopResult(
        outcome=LoopOutcome.DONE,
        status=None,
        summary="could not decide from the flows",
        verdict="inconclusive",
        verdict_reasons="could not decide from the flows",
        steps=1,
        request_calls=0,
        cost_usd=0.0,
        model="fake-1",
    )


@pytest.mark.asyncio
async def test_review_closing_with_free_text_on_cost_cap_is_inconclusive(make_env):
    """Cost-cap path: the crossing call is plain text, no finish_review."""
    env = await make_env(kind="review")
    fake = FakeLLMClient(
        [
            LLMResponse(
                text="ran out of budget before deciding",
                provider="fake",
                model="fake-1",
                cost_usd=0.5,
            )
        ]
    )
    loop = SpecialistLoop(
        service=env.service,
        agents=env.agents,
        get_scope=lambda: ScopeConfig({"enabled": True, "in_scope": ["example.com"], "out_of_scope": []}),
        llm=fake,
        registry=_registry(env.recorder, role=ROLE),
        limits=LoopLimits(max_cost_usd=0.1),
        llm_settings=_test_llm_settings(),
    )
    result = await loop.run(env.task_id)
    assert result == LoopResult(
        outcome=LoopOutcome.DONE,
        status=None,
        summary="ran out of budget before deciding",
        verdict="inconclusive",
        verdict_reasons="ran out of budget before deciding",
        steps=1,
        request_calls=0,
        cost_usd=0.5,
        model="fake-1",
    )


@pytest.mark.asyncio
async def test_work_task_free_text_close_stays_partial(make_env):
    """The review rule does not leak to a work task: plain text still partial."""
    env = await make_env(kind="work")
    fake = FakeLLMClient(
        [LLMResponse(text="partially done", provider="fake", model="fake-1", cost_usd=0.0)]
    )
    result = await _loop(env, fake, role=WORK_ROLE).run(env.task_id)
    assert (result.outcome, result.status, result.verdict) == (
        LoopOutcome.DONE,
        "partial",
        None,
    )


@pytest.mark.asyncio
async def test_work_task_cannot_close_with_finish_review(make_env):
    env = await make_env(kind="work")
    good = [
        {"id": "c1", "met": "yes", "evidence": "e"},
        {"id": "c2", "met": "no", "evidence": "e"},
    ]
    fake = FakeLLMClient(
        [_resp(calls=[_review()], cost=0.0), _resp(calls=[_finish(status="clean", criteria=good)], cost=0.0)]
    )
    result = await _loop(env, fake, role=WORK_ROLE).run(env.task_id)
    assert _tool_messages(fake.calls[1].messages)["c_review"].content == (
        "error: finish_review only closes a review task"
    )
    assert result.outcome is LoopOutcome.DONE


@pytest.mark.asyncio
async def test_review_task_cannot_close_with_finish_task(make_env):
    env = await make_env(kind="review")
    fake = FakeLLMClient(
        [
            _resp(calls=[_finish(status="clean", summary="done")], cost=0.0),
            _resp(calls=[_review()], cost=0.0),
        ]
    )
    result = await _loop(env, fake, role=ROLE).run(env.task_id)
    assert _tool_messages(fake.calls[1].messages)["c_finish"].content == (
        "error: a review task closes with finish_review, not finish_task"
    )
    assert result.verdict == "upheld"
