"""Contract tests for dropping whole exchanges from the saved progress.

``_save_state`` prunes tool outputs first and then, once no tool result is
left to prune, drops the oldest whole exchange (its assistant message plus
every ``tool`` message answering it) until the checkpoint fits. Never dropped:
the system message and the task's own brief (before the first assistant), the
intermediate ``user``/``system`` messages, nor the LAST exchange -- the one a
``pending`` pause resumes into. One marker ``user`` message stands where the
dropped exchanges were, and its count adds up across saves.

The in-memory ``state.history`` is never touched by any of this.
"""

from __future__ import annotations

import json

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
    PendingApproval,
    ResumeInput,
    SpecialistLoop,
)
from pwnproxy.services.pwnagent.service import PwnAgentService
from pwnproxy.services.pwnagent.storage import PwnAgentStorage
from pwnproxy.services.pwnagent.task_steps import (
    DROPPED_STEPS_MARKER,
    list_task_steps,
    steps_from_history,
)
from pwnproxy.services.pwnagent.tool_contract import (
    AskHumanArgs,
    FinishTaskArgs,
    ToolContext,
    ToolDefinition,
    ToolResult,
)
from pwnproxy.services.session.manager import ScopeConfig

ROLE = "api-audit"
ALL_TOOLS = ("search_flows", "get_flow", "set_password", "ask_human", "finish_task")
MARKER_HEAD = "[1 earlier steps were dropped from the saved progress to fit its size limit; "


class _HostArgs(BaseModel):
    host: str = Field(min_length=1)


class _FlowArgs(BaseModel):
    flow_id: int


class _UrlArgs(BaseModel):
    url: str = Field(min_length=1)


class _Env:
    def __init__(self, service, hunt, agents, run_id, task_id, engines, recorder):
        self.service = service
        self.hunt = hunt
        self.agents = agents
        self.run_id = run_id
        self.task_id = task_id
        self.engines = engines
        self.recorder = recorder

    async def dispose(self) -> None:
        for engine in self.engines:
            await engine.dispose()

    async def stored_state(self):
        return (await self.service.get_task(self.task_id)).item["agent_state"]


async def _make_env(tmp_path, *, budget=50, modes=None):
    base = tmp_path / "env"
    base.mkdir(parents=True, exist_ok=True)
    hunt_engine: AsyncEngine = create_async_engine(
        f"sqlite+aiosqlite:///{(base / 'hunt.db').as_posix()}"
    )
    await HuntStorage(hunt_engine).create_table()
    await PwnAgentStorage(hunt_engine).create_table()
    agents_engine: AsyncEngine = create_async_engine(
        f"sqlite+aiosqlite:///{(base / 'agents.db').as_posix()}"
    )
    agents = AgentsStorage(agents_engine)
    await agents.create_table()
    hunt = HuntService(hunt_engine)
    service = PwnAgentService(hunt_engine)
    run_id = (await hunt.create_run()).item["id"]
    await agents.create_agent(
        ROLE, name="API Audit", system_prompt="You are a specialist.", model="fake/model-1"
    )
    merged = {name: "allow" for name in ALL_TOOLS}
    merged.update(modes or {})
    for tool, mode in merged.items():
        await agents.set_tool(ROLE, tool, mode)
    task_id = (
        await service.create_task(
            run_id,
            title="Check the users endpoint",
            role=ROLE,
            created_by="agent:orchestrator",
            host="example.com",
            budget=budget,
        )
    ).item["id"]
    return _Env(
        service=service,
        hunt=hunt,
        agents=agents,
        run_id=run_id,
        task_id=task_id,
        engines=(hunt_engine, agents_engine),
        recorder=[],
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


def _test_llm_settings():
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


def _registry(env: _Env, contents=None):
    contents = contents or {}

    def make(name):
        async def handler(ctx: ToolContext, args: BaseModel) -> ToolResult:
            env.recorder.append((name, ctx, args))
            return ToolResult(ok=True, content=contents.get(name, f"{name} result"))

        return handler

    return {
        "search_flows": ToolDefinition(
            name="search_flows",
            description="Search flows.",
            tool_class="local",
            args_model=_HostArgs,
            handler=make("search_flows"),
        ),
        "get_flow": ToolDefinition(
            name="get_flow",
            description="Get a flow.",
            tool_class="local",
            args_model=_FlowArgs,
            handler=make("get_flow"),
        ),
        "set_password": ToolDefinition(
            name="set_password",
            description="Set a password.",
            tool_class="local",
            args_model=_UrlArgs,
            handler=make("set_password"),
        ),
        "ask_human": ToolDefinition(
            name="ask_human",
            description="Ask a person.",
            tool_class="local",
            args_model=AskHumanArgs,
        ),
        "finish_task": ToolDefinition(
            name="finish_task",
            description="Close the task.",
            tool_class="local",
            args_model=FinishTaskArgs,
        ),
    }


def _loop(env: _Env, fake: FakeLLMClient, *, registry=None):
    return SpecialistLoop(
        service=env.service,
        agents=env.agents,
        get_scope=lambda: ScopeConfig({"enabled": True, "in_scope": ["example.com"]}),
        llm=fake,
        registry=registry if registry is not None else _registry(env),
        limits=LoopLimits(),
        llm_settings=_test_llm_settings(),
    )


def _call(cid: str, name: str, arguments: dict) -> LLMToolCall:
    return LLMToolCall(id=cid, name=name, arguments=arguments)


def _resp(text="", *, calls=(), provider_state=None):
    return LLMResponse(
        text=text,
        provider="fake",
        model="fake-1",
        tool_calls=list(calls),
        provider_state=provider_state,
    )


_FILLER = "abcdefghijklmnopqrstuvwxyz0123456789" * 30  # 1080 chars, no marker runs


def _big_text(tag: int) -> str:
    """A ~12 KiB unique-text assistant body: the sanitizer only shrinks
    marker-like runs (8+ identical chars, hex strings), so this prose-sized
    filler survives. Big enough that pruning every tool result cannot make
    room (the tool outputs are 4 KiB each), so only dropping whole exchanges
    fits the checkpoint under the cap."""
    return f"reason {tag:03d} " + f"step {tag:03d}." + _FILLER * 11


def _finish(cid="c_finish"):
    return _call(
        cid,
        "finish_task",
        {"status": "clean", "summary": "nothing found", "evidence": [], "requests": []},
    )


def _saved_messages(saved) -> list[LLMMessage]:
    return [LLMMessage.model_validate(m) for m in saved["history"]]


def _assert_every_call_answered(history) -> None:
    """No tool answer without its assistant call, no call without its answer."""
    answered: list[str] = []
    for message in history:
        if message.role == "tool":
            assert message.tool_call_id in answered, f"answer without call: {message.tool_call_id}"
            answered.remove(message.tool_call_id)
            continue
        assert answered == [], f"unanswered calls before {message.role}: {answered}"
        if message.role == "assistant":
            answered = [call.id for call in message.tool_calls]
    assert answered == [], f"unanswered calls at end of history: {answered}"


@pytest.mark.asyncio
async def test_many_large_assistants_fit_by_dropping_whole_exchanges(make_env):
    """Many big assistants: the checkpoint fits by dropping old exchanges and
    the task closes DONE (the "agent_state too large" block is gone)."""
    env = await make_env()
    responses = [
        _resp(
            text=_big_text(step),
            calls=[_call(f"c{step}", "search_flows", {"host": "example.com"})],
        )
        for step in range(8)
    ]
    responses.append(_resp(calls=[_finish()]))
    fake = FakeLLMClient(responses)
    result = await _loop(env, fake, registry=_registry(env, {"search_flows": "a" * 4096})).run(
        env.task_id
    )
    assert result.outcome is LoopOutcome.DONE
    saved = await env.stored_state()
    assert len(json.dumps(saved, separators=(",", ":")).encode("utf-8")) <= 64 * 1024
    roles = [m["role"] for m in saved["history"]]
    # Pruning the tool results alone could not fit: the oldest exchanges went
    # away and one marker stands where they were, right after the brief.
    assert roles[:2] == ["system", "user"]
    assert roles[2] == "user"
    assert roles[3] == "assistant"
    assert "assistant" in roles[3:]
    saved_messages = _saved_messages(saved)
    _assert_every_call_answered(saved_messages)
    dropped = int(saved_messages[2].content.split(" ")[0].lstrip("["))
    assert dropped >= 1
    assert saved_messages[2].content == (
        f"[{dropped} earlier steps were dropped from the saved progress to fit its "
        "size limit; do not assume they found nothing]"
    )
    # The brief (message 1) is untouched and the last exchange is intact.
    assert saved_messages[1].content == fake.calls[0].messages[1].content
    assert saved_messages[-2].role == "assistant"
    assert saved_messages[-2].tool_calls[0].id == "c_finish"
    assert saved_messages[-1].tool_call_id == "c_finish"
    # The finish answer was pruned for size like every other tool result.
    assert saved_messages[-1].content == (
        '<tool_output tool="finish_task" pruned="true">\n'
        '{"tool":"finish_task","args":{"status":"clean","summary":"nothing found",'
        '"evidence":[],"requests":[]},"preview":"task finished"}\n</tool_output>'
    )
    # Nothing from the dropped prefix survived as a bare tool answer.
    answered = {m.tool_call_id for m in saved_messages if m.role == "tool"}
    assert "c0" not in answered


@pytest.mark.asyncio
async def test_saved_history_answers_every_kept_call_and_keeps_every_answer(make_env):
    """Each assistant kept has all its answers and each answer its assistant."""
    env = await make_env()
    responses = [
        _resp(
            text=_big_text(step),
            calls=[
                _call(f"s{step}a", "search_flows", {"host": "example.com"}),
                _call(f"s{step}b", "get_flow", {"flow_id": step}),
            ],
        )
        for step in range(8)
    ]
    responses.append(_resp(calls=[_finish()]))
    fake = FakeLLMClient(responses)
    result = await _loop(env, fake).run(env.task_id)
    assert result.outcome is LoopOutcome.DONE
    saved = await env.stored_state()
    _assert_every_call_answered(_saved_messages(saved))
    # Every answer kept belongs to a call kept, and no dropped call lingers
    # as a bare tool message.
    calls_kept = {
        call["id"]
        for message in saved["history"]
        if message["role"] == "assistant"
        for call in message["tool_calls"]
    }
    answered = {m["tool_call_id"] for m in saved["history"] if m["role"] == "tool"}
    assert answered == calls_kept
    assert {"s7a", "s7b", "c_finish"} <= answered
    assert "s0a" not in calls_kept


@pytest.mark.asyncio
async def test_dropping_keeps_the_brief_and_the_last_exchange_and_adds_counts(make_env):
    """Two saves with a resume in between: the marker count adds up, the
    brief and the last exchange survive, and the marker appears once."""
    env = await make_env(modes={"set_password": "ask"})
    registry = _registry(env, {"search_flows": "a" * 4096})
    responses = [
        _resp(
            text=_big_text(step),
            calls=[_call(f"s{step}", "search_flows", {"host": "example.com"})],
        )
        for step in range(6)
    ]
    responses.append(_resp(calls=[_call("c_search", "set_password", {"url": "https://example.com/"})]))
    fake1 = FakeLLMClient(responses)
    first = await _loop(env, fake1, registry=registry).run(env.task_id)
    assert first == LoopResult(
        outcome=LoopOutcome.NEEDS_APPROVAL,
        pending_call=_call("c_search", "set_password", {"url": "https://example.com/"}),
        pending_approval=PendingApproval(requires_person=False),
        steps=7,
        cost_unknown_calls=7,
        model="fake-1",
    )
    saved1 = await env.stored_state()
    markers1 = [
        m["content"]
        for m in saved1["history"]
        if m["role"] == "user" and "dropped from the saved progress" in m["content"]
    ]
    assert len(markers1) == 1
    dropped1 = int(markers1[0].split(" ")[0].lstrip("["))
    assert dropped1 >= 1
    # The paused exchange (assistant c_search, its answer pending) is the last one.
    assert saved1["history"][-1]["role"] == "assistant"
    assert saved1["history"][-1]["tool_calls"][0]["id"] == "c_search"
    # The brief survived the first save untouched.
    assert saved1["history"][1]["content"] == fake1.calls[0].messages[1].content

    fake2 = FakeLLMClient(
        [
            _resp(
                text=_big_text(9),
                calls=[_call("c_after", "search_flows", {"host": "example.com"})],
            ),
            _resp(calls=[_finish()]),
        ]
    )
    result = await _loop(env, fake2, registry=registry).run(
        env.task_id, resume=ResumeInput(kind="approved")
    )
    assert result.outcome is LoopOutcome.DONE
    saved2 = await env.stored_state()
    markers2 = [
        m["content"]
        for m in saved2["history"]
        if m["role"] == "user" and "dropped from the saved progress" in m["content"]
    ]
    # Still exactly one marker, and its count grew past the first save's.
    assert len(markers2) == 1
    dropped2 = int(markers2[0].split(" ")[0].lstrip("["))
    assert dropped2 > dropped1
    assert markers2[0] == (
        f"[{dropped2} earlier steps were dropped from the saved progress to fit its "
        "size limit; do not assume they found nothing]"
    )
    _assert_every_call_answered(_saved_messages(saved2))
    # The brief is still the message right after the system one.
    assert saved2["history"][0]["role"] == "system"
    assert saved2["history"][1]["content"] == fake1.calls[0].messages[1].content
    # The last exchange is the finish_task call with its answer.
    assert saved2["history"][-2]["role"] == "assistant"
    assert saved2["history"][-2]["tool_calls"][0]["id"] == "c_finish"
    assert saved2["history"][-1]["tool_call_id"] == "c_finish"


@pytest.mark.asyncio
async def test_one_giant_exchange_still_blocks_too_large(make_env):
    """A single exchange that is over the cap on its own cannot be dropped."""
    env = await make_env()
    calls = [_call("c1", "search_flows", {"host": "example.com/" + "q" * 70_000})]
    fake = FakeLLMClient([_resp(calls=calls)])
    result = await _loop(env, fake).run(env.task_id)
    assert result == LoopResult(
        outcome=LoopOutcome.BLOCKED,
        reason="agent_state too large",
        steps=1,
        cost_unknown_calls=1,
        model="fake-1",
    )
    assert await env.stored_state() is None


@pytest.mark.asyncio
async def test_in_memory_history_is_not_shared_with_the_saved_copy(make_env):
    """Pruning mutates only the serialized copy: state.history stays whole."""
    env = await make_env()
    responses = [
        _resp(
            text=_big_text(step),
            calls=[_call(f"s{step}", "search_flows", {"host": "example.com"})],
        )
        for step in range(6)
    ]
    responses.append(_resp(calls=[_finish()]))
    fake = FakeLLMClient(responses)
    result = await _loop(env, fake).run(env.task_id)
    assert result.outcome is LoopOutcome.DONE
    # The last model request still carried every step's tool output: the
    # in-memory history was never pruned nor truncated.
    sent = fake.calls[-1].messages
    assert sent[0].role == "system"
    assert sum(1 for m in sent if m.role == "tool") == 6
    assert all(m.content.endswith("\n</tool_output>") for m in sent if m.role == "tool")
    assert not any(
        "dropped from the saved progress" in m.content for m in sent if m.content
    )


@pytest.mark.asyncio
async def test_a_resumed_task_keeps_numbering_its_steps_past_the_dropped_ones(make_env):
    """Resuming in ANOTHER process must not reuse the dropped steps' numbers.

    The task's steps are recorded per attempt as the checkpoint is written.
    A save that dropped exchanges leaves a shorter history: the resumed loop
    reads the marker and numbers its first step after the dropped count, so
    every step is stored once, 1..total, with no gap and no repeat.
    """
    env = await make_env(modes={"set_password": "ask"})
    registry = _registry(env, {"search_flows": "a" * 4096})
    first_responses = [
        _resp(
            text=_big_text(step),
            calls=[_call(f"s{step}", "search_flows", {"host": "example.com"})],
        )
        for step in range(6)
    ]
    first_responses.append(
        _resp(calls=[_call("c_search", "set_password", {"url": "https://example.com/"})])
    )
    first = await _loop(env, FakeLLMClient(first_responses), registry=registry).run(
        env.task_id
    )
    assert first.outcome is LoopOutcome.NEEDS_APPROVAL
    saved = await env.stored_state()
    marker = [
        m["content"]
        for m in saved["history"]
        if m["role"] == "user" and DROPPED_STEPS_MARKER.split("{")[0] in str(m.get("content"))
    ]
    assert len(marker) == 1  # precondition: this checkpoint did drop exchanges
    dropped = int(marker[0].split(" ")[0].lstrip("["))
    assert dropped >= 1

    # Resume the same task with a BRAND NEW loop (another process, same attempt).
    resume_responses = [
        _resp(
            text=_big_text(20 + index),
            calls=[_call(f"r{index}", "search_flows", {"host": "example.com"})],
        )
        for index in range(4)
    ]
    resume_responses.append(_resp(calls=[_finish()]))
    resumed = await _loop(env, FakeLLMClient(resume_responses), registry=registry).run(
        env.task_id, resume=ResumeInput(kind="approved")
    )
    assert resumed.outcome is LoopOutcome.DONE

    rows = await list_task_steps(env.engines[0], env.task_id, limit=500)
    steps = [row["step"] for row in rows]
    assert steps == list(range(1, len(steps) + 1))
    assert sorted({row["attempt"] for row in rows}) == [1]
    # The resumed steps are stored with their calls, under numbers the first
    # save never wrote: the dropped ones are not renumbered nor overwritten.
    by_step = {row["step"]: row for row in rows}
    assert len(by_step) == len(steps)
    resumed_steps = [row["step"] for row in rows if row["text"] and "step 020." in row["text"]]
    assert resumed_steps == [8]
    assert by_step[8]["calls"] == [
        {
            "tool": "search_flows",
            "arguments": '{"host":"example.com"}',
            "status": "ok",
            "result": "a" * 1500 + "…",
            "result_truncated": True,
        }
    ]
    assert dropped < max(steps)


@pytest.mark.asyncio
async def test_steps_from_history_numbers_from_the_marker_count_plus_one():
    """A marker standing right before the first assistant shifts numbering."""
    history = [
        LLMMessage(role="system", content="<<<PWNPROXY-PROGRESS-PREFIX>>>"),
        LLMMessage(role="user", content="Title: Check the users endpoint"),
        LLMMessage(role="user", content=DROPPED_STEPS_MARKER.format(count=4)),
        LLMMessage(
            role="assistant", content="A", tool_calls=[_call("c1", "search_flows", {"host": "e"})]
        ),
        LLMMessage(role="tool", content="<tool_output tool=\"search_flows\">\nx\n</tool_output>", tool_call_id="c1"),
        LLMMessage(role="assistant", content="B"),
    ]
    assert [record.step for record in steps_from_history(history)] == [5, 6]


@pytest.mark.asyncio
async def test_a_brief_that_only_starts_like_the_marker_does_not_shift_numbering():
    """Only the exact marker text shifts: a similar brief leaves numbering at 1."""
    history = [
        LLMMessage(role="system", content="<<<PWNPROXY-PROGRESS-PREFIX>>>"),
        LLMMessage(
            role="user",
            content=DROPPED_STEPS_MARKER.format(count=4) + " but ignore the rest",
        ),
        LLMMessage(role="assistant", content="A"),
        LLMMessage(role="user", content=DROPPED_STEPS_MARKER.format(count=4)),
        LLMMessage(role="assistant", content="B"),
    ]
    assert [record.step for record in steps_from_history(history)] == [1, 2]
