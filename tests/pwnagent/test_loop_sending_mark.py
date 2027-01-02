"""The ``sending`` mark: a normal ``request`` call in the air at a crash.

A call of class ``request`` is checkpointed (``pending.kind == "sending"``,
its budget already counted) BEFORE its handler runs. If the app dies inside
the handler, a resume repeats the call exactly once when its method was proven
a read (GET/HEAD/OPTIONS) and answers it with the interrupted-call text
otherwise -- and the rest of the step follows its normal course, every call of
the step answered.
"""

from __future__ import annotations

import asyncio
import json

import pytest
from pydantic import BaseModel, Field
from sqlalchemy import select

from pwnproxy.ai.llm.testing import FakeLLMClient
from pwnproxy.services.pwnagent import loop as loop_module
from pwnproxy.services.pwnagent.loop import LoopOutcome
from pwnproxy.services.pwnagent.task_steps import pwnagent_task_steps
from pwnproxy.services.pwnagent.tool_contract import (
    RequestTarget,
    ToolContext,
    ToolDefinition,
    ToolResult,
)
from tests.pwnagent.test_loop import (  # noqa: F401  -- fixture used by pytest
    _call,
    _finish,
    _loop,
    _registry,
    _resp,
    _tool_messages,
    assert_history_complete,
)

# The ``make_env`` fixture is re-exported so pytest resolves it in this module.
from tests.pwnagent.test_loop import make_env as make_env  # noqa: F401,PLC0414

POST_URL = "https://example.com/write"
GET_URL = "https://example.com/read"


class _MethodUrlArgs(BaseModel):
    """Arguments of a ``request`` tool that names its method and URL."""

    method: str = Field(default="GET", min_length=1)
    url: str = Field(min_length=1)


class _NoMethodArgs(BaseModel):
    """Arguments of a ``request`` tool whose method cannot be known."""

    url: str = Field(min_length=1)


def _counting_handler(counter: list[str], *, cancel: bool) -> object:
    async def handler(ctx: ToolContext, args: BaseModel) -> ToolResult:
        counter.append(args.url)  # type: ignore[attr-defined]
        if cancel:
            raise asyncio.CancelledError()
        return ToolResult(ok=True, content=f"sent {args.url}")  # type: ignore[attr-defined]

    return handler


def _method_registry(
    counter: list[str], *, cancel: bool, blind: bool = False
) -> dict[str, ToolDefinition]:
    """A registry with a method-carrying ``request`` tool and the locals.

    With *blind*, the ``request`` tool is server-judged: its targets extractor
    returns nothing, so the permission view cannot prove any method.
    """
    registry = _registry([])
    if blind:
        registry["repeater_send"] = ToolDefinition(
            name="repeater_send",
            description="Send a request with no known destination.",
            tool_class="request",
            args_model=_NoMethodArgs,
            handler=_counting_handler(counter, cancel=cancel),  # type: ignore[arg-type]
            targets=lambda model: (),
            server_judged="the destination is the server's",
        )
    else:
        registry["repeater_send"] = ToolDefinition(
            name="repeater_send",
            description="Send a request with a method.",
            tool_class="request",
            args_model=_MethodUrlArgs,
            handler=_counting_handler(counter, cancel=cancel),  # type: ignore[arg-type]
            targets=lambda model: (RequestTarget(url=model.url),),
        )
    return registry


async def _step_rows(env) -> list[dict]:
    """The steps stored for this task attempt, oldest first."""
    async with env.service.engine.connect() as conn:
        rows = (
            await conn.execute(
                select(
                    pwnagent_task_steps.c.seq,
                    pwnagent_task_steps.c.calls,
                )
                .where(pwnagent_task_steps.c.task_id == env.task_id)
                .order_by(pwnagent_task_steps.c.seq.asc())
            )
        ).all()
    return [{"seq": int(row[0]), "calls": json.loads(str(row[1]))} for row in rows]


@pytest.mark.asyncio
async def test_interrupted_post_is_not_repeated_and_gets_the_interrupted_text(make_env):
    """A POST in the air at a crash is never sent again; the model is told so."""
    env = await make_env(budget=5)
    counter: list[str] = []
    crashing = _method_registry(counter, cancel=True)
    fake1 = FakeLLMClient(
        [
            _resp(
                calls=[
                    _call("c1", "repeater_send", {"method": "POST", "url": POST_URL}),
                ]
            )
        ]
    )
    with pytest.raises(asyncio.CancelledError):
        await _loop(env, fake1, registry=crashing).run(env.task_id)
    saved = await env.stored_state()
    assert (
        saved["pending"]["kind"],
        saved["pending"]["sending"],
        saved["pending"]["read_only"],
        saved["request_calls"],
    ) == ("sending", True, False, 1)
    assert counter == [POST_URL]

    # Resume with a brand-new loop: the POST must NOT be sent again.
    fake2 = FakeLLMClient([_resp(calls=[_finish(summary="stopped after the crash")])])
    result = await _loop(env, fake2, registry=_method_registry(counter, cancel=False)).run(
        env.task_id
    )
    assert (result.outcome, result.request_calls, counter) == (
        LoopOutcome.DONE,
        1,
        [POST_URL],
    )
    sent = _tool_messages(fake2.calls[0].messages)
    assert sent["c1"].content == loop_module.INTERRUPTED_CALL_ERROR
    assert_history_complete(fake2.calls[0].messages)


@pytest.mark.asyncio
async def test_interrupted_get_is_repeated_once_without_counting_it_twice(make_env):
    """A proven read in the air at a crash runs once more; its budget is spent once."""
    env = await make_env(budget=5)
    counter: list[str] = []
    crashing = _method_registry(counter, cancel=True)
    fake1 = FakeLLMClient(
        [
            _resp(
                calls=[
                    _call("c1", "repeater_send", {"method": "GET", "url": GET_URL}),
                ]
            )
        ]
    )
    with pytest.raises(asyncio.CancelledError):
        await _loop(env, fake1, registry=crashing).run(env.task_id)
    saved = await env.stored_state()
    assert (
        saved["pending"]["sending"],
        saved["pending"]["read_only"],
        saved["request_calls"],
    ) == (True, True, 1)
    assert counter == [GET_URL]

    fake2 = FakeLLMClient([_resp(calls=[_finish(summary="read done")])])
    result = await _loop(env, fake2, registry=_method_registry(counter, cancel=False)).run(
        env.task_id
    )
    assert (result.outcome, result.request_calls, counter) == (
        LoopOutcome.DONE,
        1,
        [GET_URL, GET_URL],
    )
    sent = _tool_messages(fake2.calls[0].messages)
    assert sent["c1"].content == (
        '<tool_output tool="repeater_send">\nsent https://example.com/read\n</tool_output>'
    )
    assert_history_complete(fake2.calls[0].messages)


@pytest.mark.asyncio
async def test_interrupted_request_with_unknown_method_is_not_repeated(make_env):
    """A server-judged request (no provable method) is never sent again."""
    env = await make_env(budget=5)
    counter: list[str] = []
    crashing = _method_registry(counter, cancel=True, blind=True)
    fake1 = FakeLLMClient([_resp(calls=[_call("c1", "repeater_send", {"url": GET_URL})])])
    with pytest.raises(asyncio.CancelledError):
        await _loop(env, fake1, registry=crashing).run(env.task_id)
    saved = await env.stored_state()
    assert (
        saved["pending"]["sending"],
        saved["pending"]["read_only"],
        saved["request_calls"],
    ) == (True, False, 1)

    fake2 = FakeLLMClient([_resp(calls=[_finish(summary="nothing to repeat")])])
    result = await _loop(
        env, fake2, registry=_method_registry(counter, cancel=False, blind=True)
    ).run(env.task_id)
    assert (result.outcome, result.request_calls, counter) == (
        LoopOutcome.DONE,
        1,
        [GET_URL],
    )
    sent = _tool_messages(fake2.calls[0].messages)
    assert sent["c1"].content == loop_module.INTERRUPTED_CALL_ERROR
    assert_history_complete(fake2.calls[0].messages)


@pytest.mark.asyncio
async def test_step_with_two_calls_answers_every_call_after_a_crash(make_env):
    """A step of two calls: the crashed one and its sibling both get answers."""
    env = await make_env(budget=5)
    counter: list[str] = []
    crashing = _method_registry(counter, cancel=True)
    fake1 = FakeLLMClient(
        [
            _resp(
                calls=[
                    _call("c1", "repeater_send", {"method": "POST", "url": POST_URL}),
                    _call("c2", "get_flow", {"flow_id": 7}),
                ]
            )
        ]
    )
    with pytest.raises(asyncio.CancelledError):
        await _loop(env, fake1, registry=crashing).run(env.task_id)

    fake2 = FakeLLMClient([_resp(calls=[_finish(summary="sibling answered")])])
    result = await _loop(env, fake2, registry=_method_registry(counter, cancel=False)).run(
        env.task_id
    )
    assert (result.outcome, counter) == (LoopOutcome.DONE, [POST_URL])
    sent = _tool_messages(fake2.calls[0].messages)
    assert (sent["c1"].content, sent["c2"].content) == (
        loop_module.INTERRUPTED_CALL_ERROR,
        "<tool_output tool=\"get_flow\">\nget_flow result\n</tool_output>",
    )
    assert_history_complete(fake2.calls[0].messages)


@pytest.mark.asyncio
async def test_a_local_tool_never_writes_a_sending_mark(make_env):
    """A tool that is not of class ``request`` executes without the mark."""
    env = await make_env(budget=5)
    counter: list[str] = []
    registry = _method_registry(counter, cancel=False)
    fake = FakeLLMClient(
        [
            _resp(calls=[_call("c1", "get_flow", {"flow_id": 1})]),
            _resp(calls=[_finish(summary="local done")]),
        ]
    )
    result = await _loop(env, fake, registry=registry).run(env.task_id)
    assert result.outcome is LoopOutcome.DONE
    saved = await env.stored_state()
    assert (saved["pending"], saved["request_calls"], counter) == (None, 0, [])


@pytest.mark.asyncio
async def test_old_checkpoint_without_the_mark_still_loads(make_env):
    """A pre-mark checkpoint (no ``sending``/``read_only`` keys) loads unchanged."""
    env = await make_env(budget=5)
    counter: list[str] = []
    crashing = _method_registry(counter, cancel=True)
    fake1 = FakeLLMClient(
        [
            _resp(
                calls=[
                    _call("c1", "repeater_send", {"method": "POST", "url": POST_URL}),
                ]
            )
        ]
    )
    with pytest.raises(asyncio.CancelledError):
        await _loop(env, fake1, registry=crashing).run(env.task_id)
    saved = await env.stored_state()
    # Strip the new keys: the shape a checkpoint saved BEFORE the mark has (an
    # approved call already started, which is what that old code wrote).
    old_pending = dict(saved["pending"])
    old_pending.pop("sending", None)
    old_pending.pop("read_only", None)
    old_pending["kind"] = "approval"
    old_pending["started"] = True
    old_state = dict(saved)
    old_state["pending"] = old_pending
    await env.service.patch_task(env.task_id, agent_state=old_state)

    fake2 = FakeLLMClient([_resp(calls=[_finish(summary="old checkpoint")])])
    result = await _loop(env, fake2, registry=_method_registry(counter, cancel=False)).run(
        env.task_id
    )
    assert (result.outcome, counter, result.request_calls) == (
        LoopOutcome.DONE,
        [POST_URL],
        1,
    )
    sent = _tool_messages(fake2.calls[0].messages)
    assert sent["c1"].content == loop_module.INTERRUPTED_CALL_ERROR
    assert_history_complete(fake2.calls[0].messages)


@pytest.mark.asyncio
async def test_task_steps_store_the_sending_call_as_pending_then_with_its_result(make_env):
    """The steps record keeps the call pending while it is sent, then its
    result in the same ``seq`` (never duplicated, never lost)."""
    env = await make_env(budget=5)
    counter: list[str] = []
    crashing = _method_registry(counter, cancel=True)
    fake1 = FakeLLMClient(
        [
            _resp(
                calls=[
                    _call("c1", "repeater_send", {"method": "POST", "url": POST_URL}),
                ]
            )
        ]
    )
    with pytest.raises(asyncio.CancelledError):
        await _loop(env, fake1, registry=crashing).run(env.task_id)
    # While the request was in the air: the step is stored with a pending call.
    rows = await _step_rows(env)
    assert (len(rows), [(c["tool"], c["status"]) for c in rows[0]["calls"]]) == (
        1,
        [("repeater_send", "pending")],
    )
    seq_before = rows[0]["seq"]

    # After the crash and the resume: the same step, same seq, now answered.
    fake2 = FakeLLMClient([_resp(calls=[_finish(summary="answered")])])
    result = await _loop(env, fake2, registry=_method_registry(counter, cancel=False)).run(
        env.task_id
    )
    assert result.outcome is LoopOutcome.DONE
    rows_after = await _step_rows(env)
    assert [row["seq"] for row in rows_after] == [seq_before, seq_before + 1]
    assert [(c["tool"], c["status"]) for c in rows_after[0]["calls"]] == [
        ("repeater_send", "error")
    ]
    assert len(rows_after[0]["calls"]) == 1  # never duplicated


# ── resumed steps also save the sending mark (point 1) ───────────────────────


@pytest.mark.asyncio
async def test_two_posts_in_one_step_each_send_exactly_once_across_two_crashes(make_env):
    """c1 POST crashes; resume sends c2 POST and crashes inside it; resume again:
    each URL was sent exactly once and both calls carry the interrupted text."""
    env = await make_env(budget=5)
    counter: list[str] = []
    crashing = _method_registry(counter, cancel=True)
    fake1 = FakeLLMClient(
        [
            _resp(
                calls=[
                    _call("c1", "repeater_send", {"method": "POST", "url": POST_URL}),
                    _call("c2", "repeater_send", {"method": "POST", "url": POST_URL + "2"}),
                ]
            )
        ]
    )
    with pytest.raises(asyncio.CancelledError):
        await _loop(env, fake1, registry=crashing).run(env.task_id)
    assert counter == [POST_URL]
    saved = await env.stored_state()
    assert saved["pending"]["call"]["id"] == "c1"

    # Resume: c1 is answered as interrupted, c2 is sent and dies inside it.
    with pytest.raises(asyncio.CancelledError):
        await _loop(env, fake1, registry=crashing).run(env.task_id)
    assert counter == [POST_URL, POST_URL + "2"]
    saved = await env.stored_state()
    assert (
        saved["pending"]["kind"],
        saved["pending"]["sending"],
        saved["pending"]["read_only"],
        saved["pending"]["call"]["id"],
    ) == ("sending", True, False, "c2")

    # Second resume: c2 is answered as interrupted too; neither POST repeats.
    fake3 = FakeLLMClient([_resp(calls=[_finish(summary="done after two crashes")])])
    result = await _loop(env, fake3, registry=_method_registry(counter, cancel=False)).run(
        env.task_id
    )
    assert (result.outcome, result.request_calls, counter) == (
        LoopOutcome.DONE,
        2,
        [POST_URL, POST_URL + "2"],
    )
    sent = _tool_messages(fake3.calls[0].messages)
    assert (sent["c1"].content, sent["c2"].content) == (
        loop_module.INTERRUPTED_CALL_ERROR,
        loop_module.INTERRUPTED_CALL_ERROR,
    )
    assert_history_complete(fake3.calls[0].messages)


@pytest.mark.asyncio
async def test_resumed_step_saves_the_mark_for_the_requests_it_sends(make_env):
    """A step resumed after a human answer saves the sending mark before each
    request it sends: a crash inside it leaves a sending pending."""
    env = await make_env(budget=5)
    counter: list[str] = []
    crashing = _method_registry(counter, cancel=True)
    fake1 = FakeLLMClient(
        [
            _resp(calls=[_call("c1", "ask_human", {"question": "which host?"})]),
        ]
    )
    first = await _loop(env, fake1, registry=crashing).run(env.task_id)
    assert first.outcome is LoopOutcome.NEEDS_HUMAN

    fake2 = FakeLLMClient(
        [
            _resp(calls=[_call("c2", "repeater_send", {"method": "POST", "url": POST_URL})]),
        ]
    )
    from pwnproxy.services.pwnagent.loop import ResumeInput

    with pytest.raises(asyncio.CancelledError):
        await _loop(env, fake2, registry=crashing).run(
            env.task_id, resume=ResumeInput(kind="answer", text="host is example.com")
        )
    saved = await env.stored_state()
    assert (
        saved["pending"]["kind"],
        saved["pending"]["sending"],
        saved["pending"]["call"]["id"],
        saved["request_calls"],
    ) == ("sending", True, "c2", 1)


# ── interrupted answer comes before every gate (point 2) ─────────────────────


@pytest.mark.asyncio
async def test_interrupted_post_with_budget_spent_gets_the_interrupted_text_not_blocked(make_env):
    """An interrupted POST must not be reported as 'request budget exhausted'."""
    env = await make_env(budget=1)
    counter: list[str] = []
    crashing = _method_registry(counter, cancel=True)
    fake1 = FakeLLMClient(
        [_resp(calls=[_call("c1", "repeater_send", {"method": "POST", "url": POST_URL})])]
    )
    with pytest.raises(asyncio.CancelledError):
        await _loop(env, fake1, registry=crashing).run(env.task_id)
    saved = await env.stored_state()
    assert saved["request_calls"] == 1  # the budget is spent by the crashed call

    fake2 = FakeLLMClient([_resp(calls=[_finish(summary="checked after interruption")])])
    result = await _loop(env, fake2, registry=_method_registry(counter, cancel=False)).run(
        env.task_id
    )
    assert (result.outcome, result.request_calls, counter) == (
        LoopOutcome.DONE,
        1,
        [POST_URL],
    )
    sent = _tool_messages(fake2.calls[0].messages)
    assert sent["c1"].content == loop_module.INTERRUPTED_CALL_ERROR
    assert_history_complete(fake2.calls[0].messages)


@pytest.mark.asyncio
async def test_interrupted_post_whose_permission_is_now_ask_is_not_re_asked(make_env):
    """An interrupted POST is never re-asked for approval: the model gets the
    interrupted text, no approval pause and no execution."""
    env = await make_env(budget=5)
    counter: list[str] = []
    crashing = _method_registry(counter, cancel=True)
    fake1 = FakeLLMClient(
        [_resp(calls=[_call("c1", "repeater_send", {"method": "POST", "url": POST_URL})])]
    )
    with pytest.raises(asyncio.CancelledError):
        await _loop(env, fake1, registry=crashing).run(env.task_id)

    # The role now demands approval for repeater_send.
    await env.agents.set_tool("api-audit", "repeater_send", "ask")
    fake2 = FakeLLMClient([_resp(calls=[_finish(summary="checked after interruption")])])
    result = await _loop(env, fake2, registry=_method_registry(counter, cancel=False)).run(
        env.task_id
    )
    assert (result.outcome, result.pending_call, counter) == (
        LoopOutcome.DONE,
        None,
        [POST_URL],
    )
    sent = _tool_messages(fake2.calls[0].messages)
    assert sent["c1"].content == loop_module.INTERRUPTED_CALL_ERROR
    assert_history_complete(fake2.calls[0].messages)


# ── a repeated read passes the budget that already counted it (point 3) ──────


@pytest.mark.asyncio
async def test_repeated_get_runs_with_budget_of_one(make_env):
    """The budget already counted the read before the crash: repeating it does
    not get it refused as 'request budget exhausted'."""
    env = await make_env(budget=1)
    counter: list[str] = []
    crashing = _method_registry(counter, cancel=True)
    fake1 = FakeLLMClient(
        [_resp(calls=[_call("c1", "repeater_send", {"method": "GET", "url": GET_URL})])]
    )
    with pytest.raises(asyncio.CancelledError):
        await _loop(env, fake1, registry=crashing).run(env.task_id)
    assert counter == [GET_URL]

    fake2 = FakeLLMClient([_resp(calls=[_finish(summary="read repeated")])])
    result = await _loop(env, fake2, registry=_method_registry(counter, cancel=False)).run(
        env.task_id
    )
    assert (result.outcome, result.request_calls, counter) == (
        LoopOutcome.DONE,
        1,
        [GET_URL, GET_URL],
    )
    sent = _tool_messages(fake2.calls[0].messages)
    assert sent["c1"].content == (
        '<tool_output tool="repeater_send">\nsent https://example.com/read\n</tool_output>'
    )
    assert_history_complete(fake2.calls[0].messages)


# ── only one-request tools repeat, and every target must be a read (point 4) ─


@pytest.mark.asyncio
async def test_a_get_of_a_multi_request_tool_is_never_repeated(make_env):
    """A scan/intruder-like request tool with GET sends many and creates a job:
    it is not repeated after a crash, whatever its method."""
    env = await make_env(budget=5)
    counter: list[str] = []
    crashing = _method_registry(counter, cancel=True)
    # A request tool that is NOT one of the repeatable one-request tools.
    crashing["trigger_scan"] = ToolDefinition(
        name="trigger_scan",
        description="Trigger a scan.",
        tool_class="request",
        args_model=_MethodUrlArgs,
        handler=_counting_handler(counter, cancel=True),  # type: ignore[arg-type]
        targets=lambda model: (RequestTarget(url=model.url),),
    )
    (await env.agents.set_tool("api-audit", "trigger_scan", "allow"))
    fake1 = FakeLLMClient(
        [_resp(calls=[_call("c1", "trigger_scan", {"method": "GET", "url": GET_URL})])]
    )
    with pytest.raises(asyncio.CancelledError):
        await _loop(env, fake1, registry=crashing).run(env.task_id)
    saved = await env.stored_state()
    assert (saved["pending"]["sending"], saved["pending"]["read_only"]) == (True, False)
    assert counter == [GET_URL]

    registry = _method_registry(counter, cancel=False)
    registry["trigger_scan"] = ToolDefinition(
        name="trigger_scan",
        description="Trigger a scan.",
        tool_class="request",
        args_model=_MethodUrlArgs,
        handler=_counting_handler(counter, cancel=False),  # type: ignore[arg-type]
        targets=lambda model: (RequestTarget(url=model.url),),
    )
    fake2 = FakeLLMClient([_resp(calls=[_finish(summary="never repeated")])])
    result = await _loop(env, fake2, registry=registry).run(env.task_id)
    assert (result.outcome, counter) == (LoopOutcome.DONE, [GET_URL])
    sent = _tool_messages(fake2.calls[0].messages)
    assert sent["c1"].content == loop_module.INTERRUPTED_CALL_ERROR


@pytest.mark.asyncio
async def test_a_repeatable_tool_with_one_write_target_is_not_read_only(make_env, monkeypatch):
    """ALL resolved targets must be reads: a GET target plus a POST target is
    not a read (the view is judged target by target)."""

    class _TwoTargets(BaseModel):
        url: str = Field(min_length=1)
        mirror: str = Field(min_length=1)

    def _two_targets(model: _TwoTargets):
        return (
            RequestTarget(url=model.url),
            RequestTarget(url=model.mirror),
        )

    definition = ToolDefinition(
        name="repeater_send",
        description="Send to two targets.",
        tool_class="request",
        args_model=_TwoTargets,
        targets=_two_targets,
    )
    from pwnproxy.services.pwnagent import loop as loop_mod
    from pwnproxy.services.pwnagent.permissions import ToolCallTarget, _CallView

    async def _view_with_two_methods(*_args, **_kwargs):
        return _CallView(
            targets=(
                ToolCallTarget(url=GET_URL, method="GET"),
                ToolCallTarget(url=POST_URL, method="POST"),
            ),
            blindness="known",
            method="GET",
        )

    monkeypatch.setattr(loop_mod, "_resolve_call_view", _view_with_two_methods)
    loop = object.__new__(
        loop_mod.SpecialistLoop
    )
    assert await loop._sending_read_only(
        definition, _TwoTargets(url=GET_URL, mirror=POST_URL)
    ) is False

    async def _view_with_reads(*_args, **_kwargs):
        return _CallView(
            targets=(
                ToolCallTarget(url=GET_URL, method="GET"),
                ToolCallTarget(url=GET_URL + "2", method="GET"),
            ),
            blindness="known",
            method="GET",
        )

    monkeypatch.setattr(loop_mod, "_resolve_call_view", _view_with_reads)
    assert await loop._sending_read_only(
        definition, _TwoTargets(url=GET_URL, mirror=GET_URL + "2")
    ) is True
