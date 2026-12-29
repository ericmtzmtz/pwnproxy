"""UnifiedLLMClient + tool calling (pwnagent lote A1, task 1.3).

Covers: ``generate()`` accepts ``LLMRequest.tools`` and returns
``LLMResponse.tool_calls`` unchanged through the fallback chain and circuit
breaker (both already operate on the whole ``LLMRequest``/``LLMResponse``, so
nothing provider-specific is needed here); and ``generate_structured()``
strips any inherited ``tools`` before forcing ``json_mode=True``, since the
two are mutually exclusive by contract and ``model_copy`` does not re-run
``LLMRequest``'s validator.
"""

from __future__ import annotations

import pytest
from pydantic import BaseModel

from pwnproxy.ai.llm.client import UnifiedLLMClient
from pwnproxy.ai.llm.errors import LLMUnavailable
from pwnproxy.ai.llm.models import LLMMessage, LLMRequest, LLMResponse, LLMToolCall, LLMToolSpec

WEATHER_TOOL = LLMToolSpec(
    name="get_weather",
    description="Get the current weather for a city",
    parameters={"type": "object", "properties": {"city": {"type": "string"}}},
)


class Answer(BaseModel):
    answer: int


class ScriptedProvider:
    """Duck-typed provider double returning scripted responses verbatim; records requests.

    Unlike ``pwnproxy.ai.llm.testing.RecordingProvider`` (whose ``str``
    outcomes are wrapped into a fresh ``LLMResponse`` using the provider's
    OWN name — a shape other existing tests rely on), every outcome here is
    an ``LLMResponse`` or ``Exception`` returned/raised exactly as scripted,
    so a response's ``tool_calls``/``provider``/``finish_reason`` reach the
    caller unchanged. Mirrors the identically-named double in
    ``test_output_cap.py``.
    """

    def __init__(self, name: str, responses: list[LLMResponse | Exception]):
        self.name = name
        self.responses = list(responses)
        self.requests: list[LLMRequest] = []

    async def generate(self, request: LLMRequest, http) -> LLMResponse:  # noqa: ANN001 - client contract
        self.requests.append(request)
        item = self.responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


def _req(tools: list[LLMToolSpec] | None = None) -> LLMRequest:
    return LLMRequest(messages=[LLMMessage(role="user", content="weather in tokyo?")], tools=tools)


class TestGeneratePassesToolsThrough:
    @pytest.mark.asyncio
    async def test_tool_calls_come_back_on_the_response(self):
        scripted = LLMResponse(
            text="",
            provider="p1",
            model="m",
            finish_reason="tool_calls",
            tool_calls=[LLMToolCall(id="call_1", name="get_weather", arguments={"city": "Tokyo"})],
        )
        p1 = ScriptedProvider("p1", [scripted])
        client = UnifiedLLMClient(providers={"p1": p1}, chain=["p1"])

        resp = await client.generate(_req(tools=[WEATHER_TOOL]))

        assert resp.finish_reason == "tool_calls"
        assert resp.tool_calls == scripted.tool_calls
        # The request the provider actually received carries the tools too —
        # generate() forwards the whole LLMRequest object unmodified.
        assert p1.requests[0].tools == [WEATHER_TOOL]

    @pytest.mark.asyncio
    async def test_tools_survive_fallback_to_the_second_provider(self):
        p1 = ScriptedProvider("p1", [LLMUnavailable("p1", "down")])
        scripted = LLMResponse(
            text="",
            provider="p2",
            model="m",
            tool_calls=[LLMToolCall(id="call_1", name="get_weather", arguments={"city": "Tokyo"})],
        )
        p2 = ScriptedProvider("p2", [scripted])
        client = UnifiedLLMClient(providers={"p1": p1, "p2": p2}, chain=["p1", "p2"])

        resp = await client.generate(_req(tools=[WEATHER_TOOL]))

        assert resp.tool_calls == scripted.tool_calls
        assert p1.requests[0].tools == [WEATHER_TOOL]
        assert p2.requests[0].tools == [WEATHER_TOOL]

    @pytest.mark.asyncio
    async def test_no_tools_still_returns_empty_tool_calls(self):
        # Circuit breaker / fallback / _validate path with no tools involved
        # at all must behave exactly as before this change.
        p1 = ScriptedProvider("p1", [LLMResponse(text="plain answer", provider="p1", model="m")])
        client = UnifiedLLMClient(providers={"p1": p1}, chain=["p1"])

        resp = await client.generate(_req())

        assert resp.text == "plain answer"
        assert resp.tool_calls == []


class TestGenerateStructuredStripsTools:
    @pytest.mark.asyncio
    async def test_tools_are_stripped_before_forcing_json_mode(self):
        p1 = ScriptedProvider(
            "p1", [LLMResponse(text='{"answer": 5}', provider="p1", model="m")]
        )
        client = UnifiedLLMClient(providers={"p1": p1}, chain=["p1"])

        parsed, resp = await client.generate_structured(_req(tools=[WEATHER_TOOL]), Answer)

        assert parsed.answer == 5
        sent = p1.requests[0]
        assert sent.json_mode is True
        assert sent.tools is None
        assert resp.tool_calls == []
