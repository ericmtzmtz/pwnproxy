"""Task steps: the record of what a specialist task did (``task_steps.py``).

Two layers, both on real temporary SQLite and with NO network and NO real
model:

- :func:`steps_from_history` as a pure function over a conversation
  (assistant text + tool calls + their answers);
- :func:`record_task_steps` / :func:`list_task_steps` / :func:`next_attempt_number`
  over the ``pwnagent_task_steps`` table;
- the real :class:`~pwnproxy.services.pwnagent.loop.SpecialistLoop` with a
  scripted ``FakeLLMClient``: the steps of a finished task are still there
  after the conversation in ``agent_state`` is dropped, a relaunched task is a
  new attempt and a task resumed after an approval keeps its own.
"""

from __future__ import annotations

import json
from typing import Any

import pytest
import pytest_asyncio
from pydantic import BaseModel, Field
from sqlalchemy import text
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from pwnproxy.ai.llm.models import LLMMessage, LLMResponse, LLMToolCall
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
from pwnproxy.services.pwnagent.service import PwnAgentService
from pwnproxy.services.pwnagent.storage import PwnAgentStorage
from pwnproxy.services.pwnagent.task_steps import (
    list_task_steps,
    next_attempt_number,
    record_task_steps,
    steps_from_history,
)
from pwnproxy.services.pwnagent.tool_contract import (
    AskHumanArgs,
    FinishTaskArgs,
    RequestTarget,
    ToolContext,
    ToolDefinition,
    ToolResult,
)
from pwnproxy.services.session.manager import ScopeConfig

#: Values the contract bounds. Written here (never read back from the code
#: under test) so a change to the code's own constants breaks the test.
ARGUMENTS_MAX_CHARS = 2000
RESULT_MAX_CHARS = 1500
TEXT_MAX_CHARS = 4000
TRUNCATION_MARKER = "…"

ROLE = "api-audit"
ALL_TOOLS = ("get_flow", "repeater_send", "set_password", "ask_human", "finish_task")


# ── helpers: fake conversation ───────────────────────────────────────────────


def _assistant(text: str, calls: list[LLMToolCall] | None = None) -> LLMMessage:
    return LLMMessage(
        role="assistant",
        content=text,
        tool_calls=list(calls or []),
        provider_state={"reasoning": "model's own internal notes"},
    )


def _tool(call_id: str, name: str, content: str) -> LLMMessage:
    return LLMMessage(role="tool", content=content, tool_call_id=call_id, name=name)


def _call(cid: str, name: str, arguments: dict[str, Any]) -> LLMToolCall:
    return LLMToolCall(id=cid, name=name, arguments=arguments)


def _bare_conversation() -> list[LLMMessage]:
    """system + user + one assistant step: no assistant with calls."""
    return [
        LLMMessage(role="system", content="You are a specialist. system prompt"),
        LLMMessage(role="user", content="Check /api/users"),
        _assistant("Looking at the endpoint."),
    ]


# ── pure: steps_from_history ────────────────────────────────────────────────


class TestStepsFromHistory:
    def test_one_assistant_with_two_calls_one_ok_one_error_and_a_pending(self):
        history = [
            LLMMessage(role="system", content="system prompt never recorded"),
            LLMMessage(role="user", content="the question never recorded"),
            _assistant(
                "First I list the flows, then I send the request.",
                [
                    _call("c1", "get_flow", {"flow_id": 42}),
                    _call("c2", "repeater_send", {"url": "https://example.com/x"}),
                ],
            ),
            _tool("c1", "get_flow", '<tool_output tool="get_flow">\nflow 42 body\n</tool_output>'),
            _tool("c2", "repeater_send", "error: scope refused example.com/x"),
            _assistant(
                "Asking about the last one.",
                [_call("c3", "ask_human", {"question": "Proceed?"})],
            ),
        ]

        records = steps_from_history(history)

        assert [
            (r.step, r.text, [dict(call) for call in r.calls]) for r in records
        ] == [
            (
                1,
                "First I list the flows, then I send the request.",
                [
                    {
                        "tool": "get_flow",
                        "arguments": '{"flow_id":42}',
                        "status": "ok",
                        "result": "flow 42 body",
                        "result_truncated": False,
                    },
                    {
                        "tool": "repeater_send",
                        "arguments": '{"url":"https://example.com/x"}',
                        "status": "error",
                        "result": "error: scope refused example.com/x",
                        "result_truncated": False,
                    },
                ],
            ),
            (
                2,
                "Asking about the last one.",
                [
                    {
                        "tool": "ask_human",
                        "arguments": '{"question":"Proceed?"}',
                        "status": "pending",
                        "result": None,
                        "result_truncated": False,
                    }
                ],
            ),
        ]

    def test_the_tool_name_is_the_internal_one_not_the_wire_alias(self):
        history = [
            _assistant("", [_call("c1", "mcp_files_read_ab12cd", {"path": "/x"})]),
            _tool(
                "c1",
                "mcp.files.read",
                '<tool_output tool="mcp.files.read">\nerror: boom inside the tool\n</tool_output>',
            ),
            _assistant("", [_call("c2", "mcp_files_read_ab12cd", {"path": "/y"})]),
        ]
        records = steps_from_history(history)
        assert [
            (c["tool"], c["status"], c["result"]) for r in records for c in r.calls
        ] == [
            ("mcp.files.read", "error", "error: boom inside the tool"),
            ("mcp_files_read_ab12cd", "pending", None),
        ]

    def test_a_truly_empty_answer_is_an_empty_string_not_null(self):
        history = [
            _assistant("", [_call("c1", "get_flow", {"flow_id": 1})]),
            _tool("c1", "get_flow", '<tool_output tool="get_flow">\n\n</tool_output>'),
        ]
        records = steps_from_history(history)
        assert [(c["status"], c["result"]) for c in records[0].calls] == [("ok", "")]

    def test_provider_state_is_never_recorded(self):
        history = [_assistant("answer", [_call("c1", "get_flow", {"flow_id": 7})])]
        records = steps_from_history(history)
        assert json.dumps(
            [dict(call) for r in records for call in r.calls]
        ) == json.dumps(
            [
                {
                    "tool": "get_flow",
                    "arguments": '{"flow_id":7}',
                    "status": "pending",
                    "result": None,
                    "result_truncated": False,
                }
            ]
        )
        assert records[0].text == "answer"

    def test_content_flags_banner_inside_the_wrapper_is_dropped(self):
        wrapped = (
            '<tool_output tool="get_flow" content_flags="injection_phrase">\n'
            "⚠ Contenido con patrones de texto oculto o de posible inyección de "
            "instrucciones (ver content_flags).\n"
            "the real answer\n"
            "</tool_output>"
        )
        history = [
            _assistant("", [_call("c1", "get_flow", {"flow_id": 1})]),
            _tool("c1", "get_flow", wrapped),
        ]
        records = steps_from_history(history)
        assert [(c["status"], c["result"]) for c in records[0].calls] == [
            ("ok", "the real answer")
        ]

    def test_human_answer_is_not_unwrapped(self):
        history = [
            _assistant("", [_call("c1", "ask_human", {"question": "go?"})]),
            _tool("c1", "ask_human", "yes, go ahead"),
        ]
        records = steps_from_history(history)
        assert [(c["status"], c["result"]) for c in records[0].calls] == [
            ("ok", "yes, go ahead")
        ]

    def test_arguments_are_cut_to_2000_and_marked(self):
        long_value = "a" * (ARGUMENTS_MAX_CHARS + 500)
        history = [_assistant("", [_call("c1", "get_flow", {"flow_id": long_value})])]
        call = steps_from_history(history)[0].calls[0]
        expected = (
            json.dumps({"flow_id": long_value}, separators=(",", ":"))[:ARGUMENTS_MAX_CHARS]
            + TRUNCATION_MARKER
        )
        assert (call["arguments"], call["status"]) == (expected, "pending")

    def test_result_is_cut_to_1500_and_flag_says_so(self):
        body = "b" * (RESULT_MAX_CHARS + 100)
        history = [
            _assistant("", [_call("c1", "get_flow", {"flow_id": 1})]),
            _tool("c1", "get_flow", f'<tool_output tool="get_flow">\n{body}\n</tool_output>'),
        ]
        call = steps_from_history(history)[0].calls[0]
        assert (call["result"], call["result_truncated"]) == (
            body[:RESULT_MAX_CHARS] + TRUNCATION_MARKER,
            True,
        )

    def test_text_is_cut_to_4000_and_an_empty_text_is_null(self):
        long_text = "c" * (TEXT_MAX_CHARS + 200)
        history = [_assistant(long_text), _assistant("   ")]
        records = steps_from_history(history)
        assert [(r.step, r.text, r.calls) for r in records] == [
            (1, long_text[:TEXT_MAX_CHARS] + TRUNCATION_MARKER, ()),
            (2, None, ()),
        ]

    def test_a_dict_history_matches_the_object_history(self):
        objects = [
            _assistant("text", [_call("c1", "get_flow", {"flow_id": 5})]),
            _tool("c1", "get_flow", '<tool_output tool="get_flow">\nbody\n</tool_output>'),
        ]
        dicts = [m.model_dump() for m in objects]
        as_objects = [(r.step, r.text, [dict(c) for c in r.calls]) for r in steps_from_history(objects)]
        as_dicts = [(r.step, r.text, [dict(c) for c in r.calls]) for r in steps_from_history(dicts)]
        assert as_dicts == as_objects


# ── storage: record_task_steps / list_task_steps ───────────────────────────


@pytest_asyncio.fixture
async def engine(tmp_path) -> AsyncEngine:
    created = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'hunt.db').as_posix()}")
    await PwnAgentStorage(created).create_table()
    yield created
    await created.dispose()


@pytest.mark.asyncio
class TestRecordAndList:
    async def test_record_then_list_round_trips_the_step(self, engine):
        history = [
            _assistant("the text", [_call("c1", "get_flow", {"flow_id": 3})]),
            _tool("c1", "get_flow", '<tool_output tool="get_flow">\nanswer body\n</tool_output>'),
        ]
        written = await record_task_steps(
            engine, run_id="run-1", task_id="task-1", attempt=1, history=history
        )
        rows = await list_task_steps(engine, "task-1")
        assert (written, len(rows)) == (1, 1)
        row = dict(rows[0])
        at = row.pop("at")
        assert (row, "T" in at) == (
            {
                "seq": 1,
                "attempt": 1,
                "step": 1,
                "text": "the text",
                "calls": [
                    {
                        "tool": "get_flow",
                        "arguments": '{"flow_id":3}',
                        "status": "ok",
                        "result": "answer body",
                        "result_truncated": False,
                    }
                ],
            },
            True,
        )
        assert at.endswith("+00:00")

    async def test_recording_twice_does_not_duplicate(self, engine):
        history = [
            _assistant("text", [_call("c1", "get_flow", {"flow_id": 3})]),
            _tool("c1", "get_flow", '<tool_output tool="get_flow">\nbody\n</tool_output>'),
        ]
        first = await record_task_steps(
            engine, run_id="run-1", task_id="task-1", attempt=1, history=history
        )
        second = await record_task_steps(
            engine, run_id="run-1", task_id="task-1", attempt=1, history=history
        )
        rows = await list_task_steps(engine, "task-1")
        assert (first, second, [r["seq"] for r in rows]) == (1, 0, [1])

    async def test_a_pending_call_is_completed_on_the_next_record(self, engine):
        pending_history = [_assistant("text", [_call("c1", "get_flow", {"flow_id": 3})])]
        await record_task_steps(
            engine, run_id="run-1", task_id="task-1", attempt=1, history=pending_history
        )
        answered_history = [
            *pending_history,
            _tool("c1", "get_flow", '<tool_output tool="get_flow">\nbody\n</tool_output>'),
        ]
        written = await record_task_steps(
            engine, run_id="run-1", task_id="task-1", attempt=1, history=answered_history
        )
        rows = await list_task_steps(engine, "task-1")
        assert (written, len(rows), rows[0]["calls"]) == (
            1,
            1,
            [
                {
                    "tool": "get_flow",
                    "arguments": '{"flow_id":3}',
                    "status": "ok",
                    "result": "body",
                    "result_truncated": False,
                }
            ],
        )

    async def test_a_complete_step_is_never_degraded_by_a_pruned_history(self, engine):
        complete = [
            _assistant("the whole text", [_call("c1", "get_flow", {"flow_id": 3})]),
            _tool("c1", "get_flow", '<tool_output tool="get_flow">\nthe whole answer\n</tool_output>'),
        ]
        await record_task_steps(
            engine, run_id="run-1", task_id="task-1", attempt=1, history=complete
        )
        before = await list_task_steps(engine, "task-1")
        # A resumed checkpoint can come back with the answer pruned away.
        pruned = [
            _assistant("the whole text", [_call("c1", "get_flow", {"flow_id": 3})]),
            _tool(
                "c1",
                "get_flow",
                '<tool_output tool="get_flow" pruned="true">\n{"preview":"x"}\n</tool_output>',
            ),
        ]
        written = await record_task_steps(
            engine, run_id="run-1", task_id="task-1", attempt=1, history=pruned
        )
        after = await list_task_steps(engine, "task-1")
        assert (written, after) == (0, before)

    async def test_at_of_the_first_write_survives_an_update(self, engine):
        pending = [_assistant("text", [_call("c1", "get_flow", {"flow_id": 3})])]
        await record_task_steps(
            engine, run_id="run-1", task_id="task-1", attempt=1, history=pending
        )
        at_first = (await list_task_steps(engine, "task-1"))[0]["at"]
        answered = [
            *pending,
            _tool("c1", "get_flow", '<tool_output tool="get_flow">\nbody\n</tool_output>'),
        ]
        await record_task_steps(
            engine, run_id="run-1", task_id="task-1", attempt=1, history=answered
        )
        assert (await list_task_steps(engine, "task-1"))[0]["at"] == at_first

    async def test_credentials_never_reach_the_database(self, engine):
        """A Bearer token, a cookie and a password in an argument AND in a
        result: none of them is stored (nor, therefore, served)."""
        bearer = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        cookie_value = "s3ss10n=SUPER-SECRET-COOKIE-VALUE"
        password_value = "SUPER-SECRET-PASSWORD-VALUE"
        history = [
            _assistant(
                "arg step",
                [
                    _call(
                        "c1",
                        "repeater_send",
                        {
                            "url": "https://example.com/x",
                            "headers": {"Authorization": f"Bearer {bearer}", "Cookie": cookie_value},
                            "password": password_value,
                        },
                    )
                ],
            ),
            _tool(
                "c1",
                "repeater_send",
                f'<tool_output tool="repeater_send">\nAuthorization: Bearer {bearer}\n'
                f"Cookie: {cookie_value}\npassword={password_value}\n</tool_output>",
            ),
        ]
        await record_task_steps(
            engine, run_id="run-1", task_id="task-1", attempt=1, history=history
        )
        rows = await list_task_steps(engine, "task-1")
        async with engine.begin() as conn:
            raw = (
                await conn.execute(text("SELECT calls FROM pwnagent_task_steps"))
            ).scalar()
        everything = json.dumps(rows) + str(raw)
        assert (
            bearer in everything,
            cookie_value in everything,
            password_value in everything,
        ) == (False, False, False)
        call = rows[0]["calls"][0]
        assert (call["status"], "redacted" in call["arguments"], "redacted" in call["result"]) == (
            "ok",
            True,
            True,
        )

    async def test_list_pages_by_seq_and_after(self, engine):
        history: list[LLMMessage] = []
        for index in range(1, 4):
            history.append(_assistant(f"step {index}"))
        await record_task_steps(
            engine, run_id="run-1", task_id="task-1", attempt=1, history=history
        )
        all_rows = await list_task_steps(engine, "task-1")
        after_two = await list_task_steps(engine, "task-1", after=2)
        limited = await list_task_steps(engine, "task-1", limit=2)
        assert (
            [r["step"] for r in all_rows],
            [r["step"] for r in after_two],
            [r["step"] for r in limited],
        ) == ([1, 2, 3], [3], [1, 2])

    async def test_next_attempt_number_is_max_plus_one(self, engine):
        empty = await next_attempt_number(engine, "task-1")
        await record_task_steps(
            engine,
            run_id="run-1",
            task_id="task-1",
            attempt=1,
            history=[_assistant("a")],
        )
        await record_task_steps(
            engine,
            run_id="run-1",
            task_id="task-1",
            attempt=4,
            history=[_assistant("b")],
        )
        after = await next_attempt_number(engine, "task-1")
        other = await next_attempt_number(engine, "task-other")
        assert (empty, after, other) == (1, 5, 1)

    async def test_a_database_without_the_table_answers_empty_and_does_not_create_it(
        self, tmp_path
    ):
        """An old session database: reading answers ``[]``, never writes."""
        legacy = create_async_engine(
            f"sqlite+aiosqlite:///{(tmp_path / 'legacy.db').as_posix()}"
        )
        try:
            async with legacy.begin() as conn:
                await conn.execute(text("CREATE TABLE hunt_tasks (id TEXT PRIMARY KEY)"))
            rows = await list_task_steps(legacy, "any-task")
            attempt = await next_attempt_number(legacy, "any-task")
            async with legacy.connect() as conn:
                exists = (
                    await conn.execute(
                        text(
                            "SELECT name FROM sqlite_master "
                            "WHERE type='table' AND name='pwnagent_task_steps'"
                        )
                    )
                ).scalar()
            assert (rows, attempt, exists) == ([], 1, None)
        finally:
            await legacy.dispose()

    async def test_two_writes_create_the_table_once(self, tmp_path, monkeypatch):
        """Two ``record_task_steps`` in a row create the table a single time
        (once per engine, not one write transaction per save)."""
        legacy = create_async_engine(
            f"sqlite+aiosqlite:///{(tmp_path / 'legacy-once.db').as_posix()}"
        )
        creations: list[int] = []
        try:
            async with legacy.begin() as conn:
                await conn.execute(text("CREATE TABLE hunt_tasks (id TEXT PRIMARY KEY)"))
            from pwnproxy.services.pwnagent.storage import pwnagent_task_steps

            original_create = pwnagent_task_steps.create

            def counting_create(bind=None, checkfirst=False, **kwargs):
                creations.append(1)
                return original_create(bind, checkfirst=checkfirst, **kwargs)

            monkeypatch.setattr(pwnagent_task_steps, "create", counting_create)
            first = await record_task_steps(
                legacy,
                run_id="run-1",
                task_id="task-1",
                attempt=1,
                history=[_assistant("one")],
            )
            second = await record_task_steps(
                legacy,
                run_id="run-1",
                task_id="task-1",
                attempt=1,
                history=[_assistant("one"), _assistant("two")],
            )
            rows = await list_task_steps(legacy, "task-1")
            assert (creations, first, second, [r["text"] for r in rows]) == (
                [1],
                1,
                1,
                ["one", "two"],
            )
        finally:
            await legacy.dispose()

    async def test_next_attempt_number_propagates_a_locked_database(self, engine, monkeypatch):
        """Only a missing table answers 1: a locked database propagates
        (answering 1 there would mix a new attempt into attempt 1)."""

        def broken_connect(self, *args, **kwargs):
            raise OperationalError("SELECT 1", {}, Exception("database is locked"))

        monkeypatch.setattr(AsyncEngine, "connect", broken_connect)
        with pytest.raises(OperationalError, match="database is locked"):
            await next_attempt_number(engine, "task-1")

    async def test_a_missing_table_is_created_on_write(self, tmp_path):
        legacy = create_async_engine(
            f"sqlite+aiosqlite:///{(tmp_path / 'legacy-write.db').as_posix()}"
        )
        try:
            async with legacy.begin() as conn:
                await conn.execute(text("CREATE TABLE hunt_tasks (id TEXT PRIMARY KEY)"))
            written = await record_task_steps(
                legacy,
                run_id="run-1",
                task_id="task-1",
                attempt=1,
                history=[_assistant("written on a legacy database")],
            )
            rows = await list_task_steps(legacy, "task-1")
            assert (written, [r["text"] for r in rows]) == (
                1,
                ["written on a legacy database"],
            )
        finally:
            await legacy.dispose()


# ── the real loop ────────────────────────────────────────────────────────────


class _FlowArgs(BaseModel):
    flow_id: int


class _UrlArgs(BaseModel):
    url: str = Field(min_length=1)


def _resp(text="", *, calls=(), cost=None, model="fake-1") -> LLMResponse:
    return LLMResponse(
        text=text,
        provider="fake",
        model=model,
        finish_reason="",
        tool_calls=list(calls),
        cost_usd=cost,
    )


def _finish(cid="c_finish", status="clean", summary="nothing found"):
    return _call(
        cid,
        "finish_task",
        {"status": status, "summary": summary, "evidence": [], "requests": []},
    )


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


@pytest_asyncio.fixture
async def loop_env(tmp_path):
    """A real board + role catalog over temporary SQLite, with one task."""
    base = tmp_path / "env"
    base.mkdir(parents=True, exist_ok=True)
    hunt_engine = create_async_engine(f"sqlite+aiosqlite:///{(base / 'hunt.db').as_posix()}")
    await HuntStorage(hunt_engine).create_table()
    await PwnAgentStorage(hunt_engine).create_table()
    agents_engine = create_async_engine(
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
    for tool in ALL_TOOLS:
        await agents.set_tool(ROLE, tool, "allow")  # type: ignore[arg-type]
    task_id = (
        (
            await service.create_task(
                run_id,
                title="Check the users endpoint",
                role=ROLE,
                created_by="agent:orchestrator",
                host="example.com",
                question="Is /api/users reachable without auth?",
                budget=3,
            )
        )
        .item["id"]
    )
    yield {
        "service": service,
        "agents": agents,
        "run_id": run_id,
        "task_id": task_id,
        "engine": hunt_engine,
    }
    for created in (hunt_engine, agents_engine):
        await created.dispose()


def _registry(recorder: list[str]):
    async def flow_handler(ctx: ToolContext, args: BaseModel) -> ToolResult:
        recorder.append("get_flow")
        return ToolResult(ok=True, content="flow 42 body")

    return {
        "get_flow": ToolDefinition(
            name="get_flow",
            description="Get a flow.",
            tool_class="local",
            args_model=_FlowArgs,
            handler=flow_handler,
        ),
        "repeater_send": ToolDefinition(
            name="repeater_send",
            description="Send a request.",
            tool_class="request",
            args_model=_UrlArgs,
            handler=flow_handler,
            targets=lambda model: (RequestTarget(url=model.url),),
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


def _loop(env: dict[str, Any], fake: FakeLLMClient, *, recorder: list[str]) -> SpecialistLoop:
    return SpecialistLoop(
        service=env["service"],
        agents=env["agents"],
        get_scope=lambda: ScopeConfig({"enabled": True, "in_scope": ["example.com"]}),
        llm=fake,
        registry=_registry(recorder),
        limits=LoopLimits(),
        llm_settings=_test_llm_settings(),
    )


@pytest.mark.asyncio
class TestLoopSteps:
    async def test_steps_survive_the_close_and_include_the_closing_step(self, loop_env):
        env = loop_env
        fake = FakeLLMClient(
            [
                _resp(
                    "Let me read the flow.",
                    calls=[_call("c1", "get_flow", {"flow_id": 42})],
                ),
                _resp("Now closing.", calls=[_finish()]),
            ]
        )
        result = await _loop(env, fake, recorder=[]).run(env["task_id"])
        assert result.outcome == LoopOutcome.DONE
        rows = await list_task_steps(env["engine"], env["task_id"])
        assert [
            (r["attempt"], r["step"], r["text"], [c["tool"] for c in r["calls"]], [c["status"] for c in r["calls"]])
            for r in rows
        ] == [
            (1, 1, "Let me read the flow.", ["get_flow"], ["ok"]),
            (1, 2, "Now closing.", ["finish_task"], ["ok"]),
        ]
        assert rows[0]["calls"][0]["result"] == "flow 42 body"

    async def test_relaunched_task_is_attempt_2_and_does_not_overwrite_attempt_1(
        self, loop_env
    ):
        """A task relaunched from a fresh conversation (no checkpoint) opens
        attempt 2: attempt 1's rows stay exactly as they were."""
        env = loop_env
        first = FakeLLMClient([_resp("first attempt text.", calls=[_finish()])])
        assert (await _loop(env, first, recorder=[]).run(env["task_id"])).outcome == LoopOutcome.DONE
        attempt_one = await list_task_steps(env["engine"], env["task_id"])
        assert [(r["attempt"], r["step"], r["text"]) for r in attempt_one] == [
            (1, 1, "first attempt text.")
        ]

        # A relaunch drops the checkpoint (the row goes back to a clean
        # conversation), which the loop reads as a new attempt.
        async with env["engine"].begin() as conn:
            await conn.execute(
                text("UPDATE hunt_tasks SET agent_state = NULL WHERE id = :id"),
                {"id": env["task_id"]},
            )
        second = FakeLLMClient([_resp("second attempt text.", calls=[_finish()])])
        assert (
            await _loop(env, second, recorder=[]).run(env["task_id"])
        ).outcome == LoopOutcome.DONE

        rows = await list_task_steps(env["engine"], env["task_id"])
        assert [(r["attempt"], r["step"], r["text"]) for r in rows] == [
            (1, 1, "first attempt text."),
            (2, 1, "second attempt text."),
        ]
        # Attempt 1 was not touched: same seq and instant it was first saved
        # with, and its own calls.
        assert (
            rows[0]["seq"],
            rows[0]["at"],
            [c["tool"] for c in rows[0]["calls"]],
        ) == (
            attempt_one[0]["seq"],
            attempt_one[0]["at"],
            ["finish_task"],
        )

    async def test_resumed_after_an_approval_keeps_the_same_attempt(self, loop_env):
        env = loop_env
        # ask_human pauses the loop (the call is pending until answered); the
        # resume then answers it and the model closes.
        pause = FakeLLMClient(
            [
                _resp(
                    "I need a person first.",
                    calls=[_call("c1", "ask_human", {"question": "proceed?"})],
                )
            ]
        )
        result = await _loop(env, pause, recorder=[]).run(env["task_id"])
        assert result.outcome == LoopOutcome.NEEDS_HUMAN
        before = await list_task_steps(env["engine"], env["task_id"])
        assert [(r["attempt"], r["step"], [c["status"] for c in r["calls"]]) for r in before] == [
            (1, 1, ["pending"])
        ]

        finish = FakeLLMClient([_resp("closing after the answer.", calls=[_finish()])])
        resumed = await _loop(env, finish, recorder=[]).run(
            env["task_id"], resume=ResumeInput(kind="answer", text="yes")
        )
        assert resumed.outcome == LoopOutcome.DONE
        rows = await list_task_steps(env["engine"], env["task_id"])
        assert [(r["attempt"], r["step"], r["text"]) for r in rows] == [
            (1, 1, "I need a person first."),
            (1, 2, "closing after the answer."),
        ]
        # The pending call was completed on resume, not left pending.
        assert [c["status"] for c in rows[0]["calls"]] == ["ok"]

    async def test_a_recording_failure_never_changes_the_task_outcome(
        self, loop_env, monkeypatch
    ):
        env = loop_env
        import pwnproxy.services.pwnagent.loop as loop_module

        async def boom(*args, **kwargs):
            raise RuntimeError("the steps table blew up")

        monkeypatch.setattr(loop_module, "record_task_steps", boom)
        fake = FakeLLMClient([_resp("done anyway.", calls=[_finish()])])
        result = await _loop(env, fake, recorder=[]).run(env["task_id"])
        assert (result.outcome, result.status, result.summary) == (
            LoopOutcome.DONE,
            "clean",
            "nothing found",
        )
        assert await list_task_steps(env["engine"], env["task_id"]) == []

    async def test_a_broken_next_attempt_number_still_finishes_done(
        self, loop_env, monkeypatch
    ):
        """When the attempt number cannot be read, the task records no steps
        (``attempt`` stays unset) but still runs and closes normally."""
        env = loop_env
        import pwnproxy.services.pwnagent.loop as loop_module

        async def boom(*args, **kwargs):
            raise RuntimeError("database is locked")

        monkeypatch.setattr(loop_module, "next_attempt_number", boom)
        fake = FakeLLMClient([_resp("done anyway.", calls=[_finish()])])
        result = await _loop(env, fake, recorder=[]).run(env["task_id"])
        assert (result.outcome, result.status, result.summary) == (
            LoopOutcome.DONE,
            "clean",
            "nothing found",
        )
        assert await list_task_steps(env["engine"], env["task_id"]) == []
