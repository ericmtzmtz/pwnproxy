"""Contract tests for the orchestrator answering the person (1-ene-2027).

Real temporary SQLite databases and the real services, with the LLM replaced
by :class:`~pwnproxy.ai.llm.testing.FakeLLMClient` (the same arrangement as
``test_orchestrator.py``). Covered here: the ``person_waiting`` section of the
digest, the ``reply`` action (published shape, one answer for every waiting
message, a reply to a question not waiting, a reply with nobody waiting
rejected, the UUID scrub) and the extra ``reply``-only call made when the
model answered nothing -- also when it fails, and when a person message sits
beyond the first page of a long run.
"""

from __future__ import annotations

import pytest
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.ai.llm.errors import LLMError
from pwnproxy.ai.llm.models import LLMResponse
from pwnproxy.ai.llm.testing import FakeLLMClient
from pwnproxy.services.agents.storage import AgentsStorage
from pwnproxy.services.hunt.service import HuntService
from pwnproxy.services.hunt.storage import HuntStorage
from pwnproxy.services.pwnagent.contracts import ACTION_NAMES
from pwnproxy.services.pwnagent.orchestrator import (
    REPLY_NO_PENDING_REJECTED,
    AppliedAction,
    OrchestratorDeps,
    OrchestratorTurnResult,
    RejectedAction,
    collect_digest_inputs,
    run_orchestrator_turn,
)
from pwnproxy.services.pwnagent.person_replies import pending_person_messages, scrub_ids
from pwnproxy.services.pwnagent.service import PwnAgentService
from pwnproxy.services.pwnagent.storage import PwnAgentStorage
from pwnproxy.services.session.manager import ScopeConfig

SCOPE = ScopeConfig({"in_scope": ["*.example.com"], "out_of_scope": [], "enabled": True})


class _Env:
    """One temporary hunt.db + agents.db with real services on top."""

    def __init__(self, pwnagent, hunt, agents_store, hunt_engine, agents_engine):
        self.pwnagent = pwnagent
        self.hunt = hunt
        self.agents_store = agents_store
        self.hunt_engine = hunt_engine
        self.agents_engine = agents_engine
        self.deps = OrchestratorDeps(
            pwnagent=pwnagent, hunt=hunt, agents=agents_store, get_scope=self._scope
        )

    def _scope(self):
        return SCOPE

    async def close(self) -> None:
        await self.hunt_engine.dispose()
        await self.agents_engine.dispose()

    async def make_run(self, **kwargs) -> str:
        return (await self.hunt.create_run(**kwargs)).item["id"]


async def _seed_agents(storage: AgentsStorage) -> None:
    await storage.create_agent(
        "orchestrator",
        name="Orchestrator",
        description="coordinates the run",
        system_prompt="ORCHESTRATOR-PROMPT-MARKER",
        enabled=True,
        version=1,
    )
    await storage.create_agent(
        "api-audit", name="API Audit", description="checks APIs", enabled=True, version=7
    )


async def _make_env(tmp_path) -> _Env:
    hunt_engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'hunt.db').as_posix()}")
    await HuntStorage(hunt_engine).create_table()
    await PwnAgentStorage(hunt_engine).create_table()
    agents_engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'agents.db').as_posix()}")
    agents_store = AgentsStorage(agents_engine)
    await agents_store.create_table()
    await _seed_agents(agents_store)
    return _Env(
        PwnAgentService(hunt_engine), HuntService(hunt_engine), agents_store, hunt_engine, agents_engine
    )


def _actions_payload(actions: list) -> str:
    import json

    return json.dumps({"actions": actions})


async def _turn(env: _Env, llm, run_id: str, trigger: str = "human_message", trigger_ref=None):
    return await run_orchestrator_turn(
        env.deps, llm, run_id=run_id, trigger=trigger, trigger_ref=trigger_ref, max_parallel_tasks=3
    )


async def _db_messages(env: _Env, run_id: str) -> list[dict]:
    return (await env.pwnagent.list_messages(run_id=run_id, limit=500)).item["messages"]


async def _say(env: _Env, run_id: str, text: str, *, participant: str = "eric") -> dict:
    """One person text message, posted without enqueuing anything else."""
    return (
        await env.pwnagent.post_message(
            run_id, author_kind="human", author=participant, kind="text", body=text
        )
    ).item


def _expected_result(reply: str, applied=(), rejected=(), failed=False, error=None):
    return OrchestratorTurnResult(
        applied=tuple(applied),
        rejected=tuple(rejected),
        dispatched_task_ids=(),
        responses=(LLMResponse(text=reply, provider="fake", model="fake-1"),),
        failed=failed,
        error=error,
    )


class TestPendingPersonMessages:
    """The pure rule: which person messages are still waiting."""

    def test_a_reply_to_the_newest_answers_every_older_one(self):
        messages = [
            {"id": 1, "author_kind": "human", "author": "eric", "kind": "text", "body": "one", "in_reply_to": None, "task_id": None},
            {"id": 2, "author_kind": "human", "author": "eric", "kind": "text", "body": "two", "in_reply_to": None, "task_id": None},
            {"id": 3, "author_kind": "human", "author": "eric", "kind": "text", "body": "three", "in_reply_to": None, "task_id": None},
            {"id": 4, "author_kind": "agent", "author": "orchestrator", "kind": "text", "body": "answer", "in_reply_to": 2, "task_id": None},
        ]
        assert pending_person_messages(messages) == [messages[2]]

    def test_a_person_answer_to_a_question_is_already_an_answer(self):
        messages = [
            {"id": 1, "author_kind": "agent", "author": "orchestrator", "kind": "question", "body": "which account?", "in_reply_to": None, "task_id": None},
            {"id": 2, "author_kind": "human", "author": "eric", "kind": "text", "body": "the customer one", "in_reply_to": 1, "task_id": None},
        ]
        assert pending_person_messages(messages) == []

    def test_an_orchestrator_card_or_task_note_is_not_a_reply(self):
        messages = [
            {"id": 1, "author_kind": "human", "author": "eric", "kind": "text", "body": "what now?", "in_reply_to": None, "task_id": None},
            {"id": 2, "author_kind": "agent", "author": "orchestrator", "kind": "card", "body": "card", "in_reply_to": 1, "task_id": None},
            {"id": 3, "author_kind": "agent", "author": "orchestrator", "kind": "text", "body": "on a task", "in_reply_to": 1, "task_id": "t-1"},
            {"id": 4, "author_kind": "agent", "author": "api-audit", "kind": "text", "body": "from audit", "in_reply_to": 1, "task_id": None},
        ]
        assert pending_person_messages(messages) == [messages[0]]


class TestScrubIds:
    def test_a_uuid_and_the_pairs_it_leaves_empty_are_removed(self):
        text = (
            'The login endpoint (7f3e9c2a-1b4d-4e8f-9a2b-5c6d7e8f9a0b) is open, '
            'and "D21F8C4E-9A3B-4C5D-8E7F-1A2B3C4D5E6F" too... sorry, nothing else.'
        )
        assert scrub_ids(text) == (
            "The login endpoint is open, and too... sorry, nothing else."
        )

    def test_text_without_a_uuid_is_left_identical(self):
        text = "Call alert() in the console:\n    fetch('/x', {})"
        assert scrub_ids(text) == text

    def test_a_uuid_in_parentheses_leaves_an_alert_paren_intact(self):
        text = "Call alert() now (7f3e9c2a-1b4d-4e8f-9a2b-5c6d7e8f9a0b) or later alert()"
        assert scrub_ids(text) == "Call alert() now or later alert()"


class TestReplyAction:
    @pytest.mark.asyncio
    async def test_reply_is_published_with_the_newest_waiting_message_as_in_reply_to(
        self, tmp_path
    ):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            # The run's own goal is a person message too: one reply answers it
            # along with the newer message (the reply points at the newest).
            await _say(env, run_id, "check the login host")
            follow = await _say(env, run_id, "and tell me what you find")
            reply = _actions_payload(
                [{"action": "reply", "text": "Looking at the login host now; I will report back."}]
            )
            llm = FakeLLMClient([reply])
            result = await _turn(env, llm, run_id, trigger_ref=str(follow["id"]))
            messages = await _db_messages(env, run_id)
            assert (len(llm.calls), llm.call_kwargs) == (
                1,
                [{"workflow": "pwnagent", "operation": "orchestrator_turn", "agent": "orchestrator"}],
            )
            assert result == _expected_result(
                reply, applied=(AppliedAction(0, "reply", str(messages[2]["id"])),)
            )
            assert (
                messages[2]["author_kind"],
                messages[2]["author"],
                messages[2]["kind"],
                messages[2]["body"],
                messages[2]["in_reply_to"],
                messages[2]["task_id"],
            ) == (
                "agent",
                "orchestrator",
                "text",
                "Looking at the login host now; I will report back.",
                follow["id"],
                None,
            )
            assert pending_person_messages(await _db_messages(env, run_id)) == []
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_a_person_answer_to_a_question_is_not_waiting_and_reply_is_rejected(
        self, tmp_path
    ):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            # The asking turn: the orchestrator asks the person a question
            # (no task on it), the person answers it -- that answer already
            # answered something, so it is not a waiting message.
            asking = _actions_payload(
                [{"action": "ask_human", "question": "which account should I use?"}]
            )
            await _turn(env, FakeLLMClient([asking]), run_id, trigger="manual")
            messages = await _db_messages(env, run_id)
            question = messages[0]
            assert (question["kind"], question["task_id"], question["body"]) == (
                "question",
                None,
                "which account should I use?",
            )
            answer = (
                await env.pwnagent.post_message(
                    run_id,
                    author_kind="human",
                    author="eric",
                    kind="text",
                    body="the customer one, it is already in the scope",
                    in_reply_to=question["id"],
                )
            ).item
            assert pending_person_messages(messages + [answer]) == []
            # Nobody waits, so a reply is rejected with the literal reason; the
            # turn makes its one correction call (nothing applied, something
            # rejected) and that call's answer is rejected the same way.
            reply = _actions_payload(
                [{"action": "reply", "text": "Got it, I will use the customer account."}]
            )
            llm = FakeLLMClient([reply, reply])
            result = await _turn(env, llm, run_id, trigger_ref=str(answer["id"]))
            assert llm.call_kwargs == [
                {"workflow": "pwnagent", "operation": "orchestrator_turn", "agent": "orchestrator"},
                {"workflow": "pwnagent", "operation": "orchestrator_correction", "agent": "orchestrator"},
            ]
            assert result == OrchestratorTurnResult(
                applied=(),
                rejected=(
                    RejectedAction(0, "reply", REPLY_NO_PENDING_REJECTED),
                    RejectedAction(1, "reply", REPLY_NO_PENDING_REJECTED),
                ),
                dispatched_task_ids=(),
                responses=(
                    LLMResponse(text=reply, provider="fake", model="fake-1"),
                    LLMResponse(text=reply, provider="fake", model="fake-1"),
                ),
                failed=True,
                error="all actions rejected",
            )
            assert [message["id"] for message in (await _db_messages(env, run_id))] == [
                question["id"],
                answer["id"],
            ]
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_reply_with_no_person_waiting_is_rejected_with_the_literal_reason(
        self, tmp_path
    ):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            reply = _actions_payload([{"action": "reply", "text": "nothing to answer"}])
            llm = FakeLLMClient([reply])
            result = await _turn(env, llm, run_id, trigger="manual")
            assert result == _expected_result(
                reply,
                rejected=(RejectedAction(0, "reply", REPLY_NO_PENDING_REJECTED),),
                failed=True,
                error="all actions rejected",
            )
            assert REPLY_NO_PENDING_REJECTED == "no person message is waiting for a reply; use note"
            assert await _db_messages(env, run_id) == []
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_reply_scrubs_the_complete_uuid_before_publishing(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            await _say(env, run_id, "is the task done?")
            reply = _actions_payload(
                [
                    {
                        "action": "reply",
                        "text": "Still running (7f3e9c2a-1b4d-4e8f-9a2b-5c6d7e8f9a0b); I will report back.",
                    }
                ]
            )
            llm = FakeLLMClient([reply])
            result = await _turn(env, llm, run_id)
            messages = await _db_messages(env, run_id)
            assert result == _expected_result(
                reply, applied=(AppliedAction(0, "reply", str(messages[1]["id"])),)
            )
            assert messages[1]["body"] == "Still running; I will report back."
            assert pending_person_messages(messages) == []
        finally:
            await env.close()


class TestReplyExtraCall:
    @pytest.mark.asyncio
    async def test_a_model_that_omits_reply_gets_one_extra_call_and_the_reply_is_published(
        self, tmp_path
    ):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            asked = await _say(env, run_id, "what are you working on?")
            first = _actions_payload([{"action": "note", "text": "working the board"}])
            extra = _actions_payload([{"action": "reply", "text": "I am testing the login host."}])
            llm = FakeLLMClient([first, extra])
            result = await _turn(env, llm, run_id, trigger_ref=str(asked["id"]))
            messages = await _db_messages(env, run_id)
            assert llm.call_kwargs == [
                {"workflow": "pwnagent", "operation": "orchestrator_turn", "agent": "orchestrator"},
                {"workflow": "pwnagent", "operation": "orchestrator_reply", "agent": "orchestrator"},
            ]
            assert result == OrchestratorTurnResult(
                applied=(
                    AppliedAction(0, "note", str(messages[1]["id"])),
                    AppliedAction(1, "reply", str(messages[2]["id"])),
                ),
                rejected=(),
                dispatched_task_ids=(),
                responses=(
                    LLMResponse(text=first, provider="fake", model="fake-1"),
                    LLMResponse(text=extra, provider="fake", model="fake-1"),
                ),
                failed=False,
                error=None,
            )
            assert (
                messages[2]["author_kind"],
                messages[2]["author"],
                messages[2]["kind"],
                messages[2]["body"],
                messages[2]["in_reply_to"],
                messages[2]["task_id"],
            ) == (
                "agent",
                "orchestrator",
                "text",
                "I am testing the login host.",
                asked["id"],
                None,
            )
            assert pending_person_messages(messages) == []
            assert llm.calls[1].messages[-1].content == (
                "The person messages below were still waiting for an answer and your last reply "
                "did not answer them:\n"
                f"- message {asked['id']}: what are you working on?\n"
                'Reply with a JSON object {"actions": [...]} carrying ONLY ONE "reply" action that '
                "answers them: what they asked, in the language they wrote in, in 1 to 4 sentences, "
                "with no ids, UUIDs or internal tool names. No other action is used from this reply."
            )
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_the_extra_call_failing_does_not_fail_the_turn_and_what_applied_stays(
        self, tmp_path
    ):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            await _say(env, run_id, "what are you working on?")
            first = _actions_payload([{"action": "note", "text": "working the board"}])
            llm = FakeLLMClient([first, LLMError("provider down")])
            result = await _turn(env, llm, run_id)
            messages = await _db_messages(env, run_id)
            assert llm.call_kwargs == [
                {"workflow": "pwnagent", "operation": "orchestrator_turn", "agent": "orchestrator"},
                {"workflow": "pwnagent", "operation": "orchestrator_reply", "agent": "orchestrator"},
            ]
            assert result == _expected_result(
                first, applied=(AppliedAction(0, "note", str(messages[1]["id"])),)
            )
            assert [
                (message["author_kind"], message["author"], message["kind"], message["body"])
                for message in messages[1:]
            ] == [("agent", "orchestrator", "text", "working the board")]
            assert [message["id"] for message in pending_person_messages(messages)] == [
                messages[0]["id"]
            ]
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_any_action_other_than_reply_in_the_extra_call_is_ignored(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            asked = await _say(env, run_id, "what are you working on?")
            first = _actions_payload([{"action": "note", "text": "working the board"}])
            extra = _actions_payload(
                [
                    {"action": "note", "text": "should be ignored"},
                    {"action": "explode"},
                    {"action": "reply", "text": "I am testing the login host."},
                ]
            )
            llm = FakeLLMClient([first, extra])
            result = await _turn(env, llm, run_id)
            messages = await _db_messages(env, run_id)
            assert result == OrchestratorTurnResult(
                applied=(
                    AppliedAction(0, "note", str(messages[1]["id"])),
                    AppliedAction(3, "reply", str(messages[2]["id"])),
                ),
                rejected=(),
                dispatched_task_ids=(),
                responses=(
                    LLMResponse(text=first, provider="fake", model="fake-1"),
                    LLMResponse(text=extra, provider="fake", model="fake-1"),
                ),
                failed=False,
                error=None,
            )
            assert [
                (message["body"], message["in_reply_to"]) for message in messages[1:]
            ] == [("working the board", None), ("I am testing the login host.", asked["id"])]
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_the_extra_call_lists_only_the_five_newest_waiting_messages(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            said = [await _say(env, run_id, f"question {number}") for number in range(7)]
            first = _actions_payload([{"action": "note", "text": "working the board"}])
            extra = _actions_payload([{"action": "reply", "text": "Answering the last five."}])
            llm = FakeLLMClient([first, extra])
            result = await _turn(env, llm, run_id, trigger_ref=str(said[-1]["id"]))
            messages = await _db_messages(env, run_id)
            assert result == OrchestratorTurnResult(
                applied=(
                    AppliedAction(0, "note", str(messages[7]["id"])),
                    AppliedAction(1, "reply", str(messages[8]["id"])),
                ),
                rejected=(),
                dispatched_task_ids=(),
                responses=(
                    LLMResponse(text=first, provider="fake", model="fake-1"),
                    LLMResponse(text=extra, provider="fake", model="fake-1"),
                ),
                failed=False,
                error=None,
            )
            assert (messages[8]["body"], messages[8]["in_reply_to"]) == (
                "Answering the last five.",
                said[6]["id"],
            )
            assert llm.calls[1].messages[-1].content == (
                "The person messages below were still waiting for an answer and your last reply "
                "did not answer them:\n"
                + "".join(
                    f"- message {message['id']}: question {number}\n"
                    for number, message in zip(range(2, 7), said[2:], strict=True)
                )
                + 'Reply with a JSON object {"actions": [...]} carrying ONLY ONE "reply" action that '
                "answers them: what they asked, in the language they wrote in, in 1 to 4 sentences, "
                "with no ids, UUIDs or internal tool names. No other action is used from this reply."
            )
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_the_extra_call_still_applies_its_reply_after_eight_notes_fill_the_cap(
        self, tmp_path
    ):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            asked = await _say(env, run_id, "what are you working on?")
            first = _actions_payload(
                [{"action": "note", "text": f"n{number}"} for number in range(8)]
            )
            extra = _actions_payload([{"action": "reply", "text": "I am testing the login host."}])
            llm = FakeLLMClient([first, extra])
            result = await _turn(env, llm, run_id, trigger_ref=str(asked["id"]))
            messages = await _db_messages(env, run_id)
            assert llm.call_kwargs == [
                {"workflow": "pwnagent", "operation": "orchestrator_turn", "agent": "orchestrator"},
                {"workflow": "pwnagent", "operation": "orchestrator_reply", "agent": "orchestrator"},
            ]
            assert result == OrchestratorTurnResult(
                applied=(
                    *(
                        AppliedAction(number, "note", str(messages[number + 1]["id"]))
                        for number in range(8)
                    ),
                    AppliedAction(8, "reply", str(messages[9]["id"])),
                ),
                rejected=(),
                dispatched_task_ids=(),
                responses=(
                    LLMResponse(text=first, provider="fake", model="fake-1"),
                    LLMResponse(text=extra, provider="fake", model="fake-1"),
                ),
                failed=False,
                error=None,
            )
            assert (messages[9]["body"], messages[9]["in_reply_to"]) == (
                "I am testing the login host.",
                asked["id"],
            )
            assert pending_person_messages(messages) == []
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_a_new_person_message_beyond_the_first_page_is_shown_in_the_digest(
        self, tmp_path
    ):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            for number in range(1100):
                await env.pwnagent.post_message(
                    run_id,
                    author_kind="agent",
                    author="api-audit",
                    kind="progress",
                    body=f"step {number}",
                )
            asked = await _say(env, run_id, "are you still there?")
            inputs = await collect_digest_inputs(
                env.deps, run_id=run_id, trigger="human_message", trigger_ref=str(asked["id"]), max_parallel_tasks=3
            )
            assert [(row["id"], row["body"]) for row in inputs.person_waiting] == [
                (asked["id"], "are you still there?")
            ]
            first = _actions_payload([{"action": "note", "text": "still here"}])
            extra = _actions_payload([{"action": "reply", "text": "Yes, still here."}])
            llm = FakeLLMClient([first, extra])
            result = await _turn(env, llm, run_id, trigger_ref=str(asked["id"]))
            tail = (await env.pwnagent.list_recent_messages(run_id, limit=2)).item["messages"]
            assert (len(llm.calls), llm.call_kwargs[1]["operation"]) == (2, "orchestrator_reply")
            assert result.applied == (
                AppliedAction(0, "note", str(tail[0]["id"])),
                AppliedAction(1, "reply", str(tail[1]["id"])),
            )
            assert (
                tail[1]["body"],
                tail[1]["in_reply_to"],
                tail[1]["author_kind"],
                tail[1]["author"],
                tail[1]["kind"],
                tail[1]["task_id"],
            ) == ("Yes, still here.", asked["id"], "agent", "orchestrator", "text", None)
            assert llm.calls[1].messages[-1].content == (
                "The person messages below were still waiting for an answer and your last reply "
                "did not answer them:\n"
                f"- message {asked['id']}: are you still there?\n"
                'Reply with a JSON object {"actions": [...]} carrying ONLY ONE "reply" action that '
                "answers them: what they asked, in the language they wrote in, in 1 to 4 sentences, "
                "with no ids, UUIDs or internal tool names. No other action is used from this reply."
            )
        finally:
            await env.close()


def test_reply_is_part_of_the_action_vocabulary():
    assert "reply" in ACTION_NAMES
