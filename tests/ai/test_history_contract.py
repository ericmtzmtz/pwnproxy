"""History contract an agent loop relies on (pwnagent lot B0).

Covers: ``LLMResponse.as_message()`` (the assistant turn that goes back into
the history), the ``FakeLLMClient`` scripting the agent tests use, and the
``agent`` label travelling from ``UnifiedLLMClient.generate`` to every ledger
row - the successful call, the failed one and the rate-limited attempt.
"""

from __future__ import annotations

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.ai.llm.client import UnifiedLLMClient
from pwnproxy.ai.llm.errors import LLMRateLimited, LLMUnavailable
from pwnproxy.ai.llm.models import LLMMessage, LLMRequest, LLMResponse, LLMToolCall
from pwnproxy.ai.llm.testing import FakeLLMClient, RecordingProvider
from pwnproxy.ai.llm.usage import UsageLedger


def _req() -> LLMRequest:
    return LLMRequest(messages=[LLMMessage(role="user", content="look at /api/users")])


def _tool_response() -> LLMResponse:
    return LLMResponse(
        text="checking",
        provider="openai",
        model="m",
        finish_reason="tool_calls",
        tool_calls=[
            LLMToolCall(id="call_1", name="get_flow", arguments={"flow_id": 7, "parts": ["body"]}),
            LLMToolCall(id="call_2", name="get_scope", arguments={}),
        ],
        provider_state={"reasoning_details": [{"type": "reasoning.text", "text": "why"}]},
    )


class TestAsMessage:
    def test_copies_text_tool_calls_and_provider_state(self):
        assert _tool_response().as_message().model_dump() == {
            "role": "assistant",
            "content": "checking",
            "tool_call_id": None,
            "name": None,
            "tool_calls": [
                {"id": "call_1", "name": "get_flow", "arguments": {"flow_id": 7, "parts": ["body"]}},
                {"id": "call_2", "name": "get_scope", "arguments": {}},
            ],
            "provider_state": {"reasoning_details": [{"type": "reasoning.text", "text": "why"}]},
        }

    def test_plain_answer_has_no_calls_and_no_state(self):
        message = LLMResponse(text="done", provider="openai", model="m").as_message()

        assert message == LLMMessage(role="assistant", content="done", tool_calls=[], provider_state=None)

    def test_editing_the_history_does_not_alter_the_response(self):
        response = _tool_response()
        message = response.as_message()

        message.tool_calls[0].arguments["parts"].append("headers")
        assert message.provider_state is not None
        message.provider_state["reasoning_details"][0]["text"] = "edited"

        assert response == _tool_response()

    def test_a_response_without_cost_is_unknown_not_free(self):
        assert LLMResponse(text="", provider="openai", model="m").cost_usd is None


class TestFakeLLMClient:
    @pytest.mark.asyncio
    async def test_returns_a_queued_response_as_is(self):
        scripted = _tool_response()

        assert await FakeLLMClient([scripted]).generate(_req()) is scripted

    @pytest.mark.asyncio
    async def test_records_the_keyword_arguments_of_every_call(self):
        fake = FakeLLMClient(["first", "second", LLMUnavailable("p", "down")])

        await fake.generate(_req(), workflow="pwnagent", operation="task", agent="api-audit")
        await fake.generate(_req())
        with pytest.raises(LLMUnavailable):
            await fake.generate(_req(), agent="orchestrator")

        assert fake.call_kwargs == [
            {"workflow": "pwnagent", "operation": "task", "agent": "api-audit"},
            {"workflow": "", "operation": "", "agent": ""},
            {"workflow": "", "operation": "", "agent": "orchestrator"},
        ]
        assert len(fake.calls) == 3


class TestAgentReachesTheLedger:
    @staticmethod
    async def _rows(engine) -> list[tuple]:
        async with engine.connect() as conn:
            result = await conn.execute(
                text("SELECT provider, status, workflow, operation, agent FROM ai_usage ORDER BY id")
            )
            return [tuple(row) for row in result.fetchall()]

    @staticmethod
    def _provider(name: str, outcomes: list) -> RecordingProvider:
        provider = RecordingProvider(outcomes=outcomes)
        provider.name = name
        return provider

    @pytest.mark.asyncio
    async def test_on_the_failed_call_and_on_the_fallback_that_answers(self, tmp_path):
        engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'usage.db'}")
        client = UnifiedLLMClient(
            providers={
                "p1": self._provider("p1", [LLMUnavailable("p1", "down")]),
                "p2": self._provider("p2", ["ok"]),
            },
            chain=["p1", "p2"],
            ledger=UsageLedger(engine),
        )

        await client.generate(_req(), workflow="pwnagent", operation="task", agent="api-audit")

        assert await self._rows(engine) == [
            ("p1", "error", "pwnagent", "task", "api-audit"),
            ("p2", "ok", "pwnagent", "task", "api-audit"),
        ]
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_on_a_rate_limited_attempt(self, tmp_path):
        engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'usage.db'}")
        client = UnifiedLLMClient(
            providers={"p1": self._provider("p1", [LLMRateLimited("p1", "429", retry_after_s=0.01), "ok"])},
            chain=["p1"],
            ledger=UsageLedger(engine),
        )

        await client.generate(_req(), workflow="pwnagent", operation="turn", agent="orchestrator")

        assert await self._rows(engine) == [
            ("p1", "rate_limit", "pwnagent", "turn", "orchestrator"),
            ("p1", "ok", "pwnagent", "turn", "orchestrator"),
        ]
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_a_call_without_agent_stores_null(self, tmp_path):
        engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'usage.db'}")
        client = UnifiedLLMClient(
            providers={"p1": self._provider("p1", ["ok"])}, chain=["p1"], ledger=UsageLedger(engine)
        )

        await client.generate(_req(), workflow="report", operation="analyze")

        assert await self._rows(engine) == [("p1", "ok", "report", "analyze", None)]
        await engine.dispose()
