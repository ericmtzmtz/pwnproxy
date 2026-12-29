"""Tool calling contract (pwnagent lote A1, tasks 1.1-1.2).

Covers: ``LLMRequest.tools`` / ``LLMResponse.tool_calls`` / ``LLMMessage``'s
``"tool"`` role on the generic model (task 1.1); and, per provider, the wire
payload sent when ``tools`` is set, parsing ``tool_calls`` out of a mocked
response into ``LLMToolCall``, and the ``finish_reason`` each provider
normalizes to ``"tool_calls"`` (task 1.2, ``httpx.MockTransport`` only — no
real network).
"""

from __future__ import annotations

import httpx
import pytest

from pwnproxy.ai.llm.errors import LLMConfigError
from pwnproxy.ai.llm.models import LLMMessage, LLMRequest, LLMToolSpec, response_hit_cap
from pwnproxy.ai.llm.providers.anthropic import AnthropicProvider
from pwnproxy.ai.llm.providers.ollama import OllamaProvider
from pwnproxy.ai.llm.providers.openai import OpenAIProvider

WEATHER_TOOL = LLMToolSpec(
    name="get_weather",
    description="Get the current weather for a city",
    parameters={"type": "object", "properties": {"city": {"type": "string"}}, "required": ["city"]},
)


def _req(messages: list[LLMMessage] | None = None, *, tools: list[LLMToolSpec] | None = None) -> LLMRequest:
    return LLMRequest(
        messages=messages
        or [LLMMessage(role="system", content="be brief"), LLMMessage(role="user", content="weather in tokyo?")],
        tools=tools,
    )


def _http_with(payload: dict) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.MockTransport(lambda req: httpx.Response(200, json=payload)))


class TestModelsContract:
    """Task 1.1: the generic, provider-agnostic shape."""

    def test_json_mode_and_tools_together_is_a_config_error(self):
        with pytest.raises(LLMConfigError):
            LLMRequest(messages=[LLMMessage(role="user", content="hi")], json_mode=True, tools=[WEATHER_TOOL])

    def test_tools_alone_is_fine(self):
        req = _req(tools=[WEATHER_TOOL])
        assert req.tools == [WEATHER_TOOL]
        assert req.json_mode is False

    def test_json_mode_alone_is_fine(self):
        req = LLMRequest(messages=[LLMMessage(role="user", content="hi")], json_mode=True)
        assert req.tools is None

    def test_empty_tools_list_does_not_conflict_with_json_mode(self):
        # An empty list is "no tools", not "tools requested" — never rejected.
        req = LLMRequest(messages=[LLMMessage(role="user", content="hi")], json_mode=True, tools=[])
        assert req.json_mode is True
        assert req.tools == []

    def test_tool_role_message_carries_call_id_and_name(self):
        msg = LLMMessage(role="tool", content="72F and sunny", tool_call_id="call_1", name="get_weather")
        assert msg.role == "tool"
        assert msg.tool_call_id == "call_1"
        assert msg.name == "get_weather"

    def test_response_tool_calls_defaults_to_empty_list_not_none(self):
        from pwnproxy.ai.llm.models import LLMResponse

        resp = LLMResponse(text="", provider="p", model="m")
        assert resp.tool_calls == []

    def test_response_hit_cap_ignores_tool_calls_finish_reason(self):
        from pwnproxy.ai.llm.models import LLMResponse, LLMToolCall

        resp = LLMResponse(
            text="",
            provider="p",
            model="m",
            finish_reason="tool_calls",
            output_tokens=2048,
            tool_calls=[LLMToolCall(id="call_1", name="get_weather", arguments={"city": "Tokyo"})],
        )
        # A tool-call stop at exactly the token cap must never read as a
        # truncation: the model stopped on purpose to call a tool, not
        # because it ran out of room.
        assert response_hit_cap(resp, 2048) is False


class TestOpenAIToolCalling:
    @pytest.mark.asyncio
    async def test_tools_sent_in_openai_wire_shape(self):
        seen = {}

        def handler(request: httpx.Request) -> httpx.Response:
            import json

            seen["payload"] = json.loads(request.content)
            return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}], "usage": {}})

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            await OpenAIProvider(api_key="k").generate(_req(tools=[WEATHER_TOOL]), http)
        assert seen["payload"]["tools"] == [
            {
                "type": "function",
                "function": {
                    "name": "get_weather",
                    "description": "Get the current weather for a city",
                    "parameters": WEATHER_TOOL.parameters,
                },
            }
        ]

    @pytest.mark.asyncio
    async def test_no_tools_key_when_tools_not_requested(self):
        import json

        seen = {}

        def handler(request: httpx.Request) -> httpx.Response:
            seen["payload"] = json.loads(request.content)
            return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}], "usage": {}})

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            await OpenAIProvider(api_key="k").generate(_req(), http)
        assert "tools" not in seen["payload"]

    @pytest.mark.asyncio
    async def test_parses_tool_calls_with_well_formed_json_arguments(self):
        http = _http_with(
            {
                "choices": [
                    {
                        "message": {
                            "content": None,
                            "tool_calls": [
                                {
                                    "id": "call_abc",
                                    "type": "function",
                                    "function": {"name": "get_weather", "arguments": '{"city": "Tokyo"}'},
                                }
                            ],
                        },
                        "finish_reason": "tool_calls",
                    }
                ],
                "usage": {},
            }
        )
        resp = await OpenAIProvider(api_key="k").generate(_req(tools=[WEATHER_TOOL]), http)
        assert resp.finish_reason == "tool_calls"
        assert len(resp.tool_calls) == 1
        call = resp.tool_calls[0]
        assert call.id == "call_abc"
        assert call.name == "get_weather"
        assert call.arguments == {"city": "Tokyo"}
        await http.aclose()

    @pytest.mark.asyncio
    async def test_malformed_arguments_keep_the_call_with_parse_error(self):
        # Documented decision (docs/sesiones/ai.md): a parse failure never
        # drops the call the model asked for; it is kept with a marked dict
        # instead of raising and losing the whole response.
        http = _http_with(
            {
                "choices": [
                    {
                        "message": {
                            "content": None,
                            "tool_calls": [
                                {
                                    "id": "call_bad",
                                    "function": {"name": "get_weather", "arguments": "{not json"},
                                }
                            ],
                        },
                        "finish_reason": "tool_calls",
                    }
                ],
                "usage": {},
            }
        )
        resp = await OpenAIProvider(api_key="k").generate(_req(tools=[WEATHER_TOOL]), http)
        assert len(resp.tool_calls) == 1
        call = resp.tool_calls[0]
        assert call.id == "call_bad"
        assert call.name == "get_weather"
        assert "_parse_error" in call.arguments
        assert call.arguments["_raw_arguments"] == "{not json"
        await http.aclose()

    @pytest.mark.asyncio
    async def test_tool_role_message_renders_tool_call_id_not_name(self):
        import json

        seen = {}

        def handler(request: httpx.Request) -> httpx.Response:
            seen["payload"] = json.loads(request.content)
            return httpx.Response(200, json={"choices": [{"message": {"content": "done"}}], "usage": {}})

        messages = [
            LLMMessage(role="user", content="weather in tokyo?"),
            LLMMessage(role="tool", content="72F and sunny", tool_call_id="call_abc", name="get_weather"),
        ]
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            await OpenAIProvider(api_key="k").generate(_req(messages), http)
        tool_message = seen["payload"]["messages"][-1]
        assert tool_message == {"role": "tool", "content": "72F and sunny", "tool_call_id": "call_abc"}
        assert "name" not in tool_message


class TestAnthropicToolCalling:
    @pytest.mark.asyncio
    async def test_tools_sent_in_anthropic_wire_shape(self):
        import json

        seen = {}

        def handler(request: httpx.Request) -> httpx.Response:
            seen["payload"] = json.loads(request.content)
            return httpx.Response(200, json={"content": [{"type": "text", "text": "ok"}], "usage": {}})

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            await AnthropicProvider(api_key="k").generate(_req(tools=[WEATHER_TOOL]), http)
        assert seen["payload"]["tools"] == [
            {
                "name": "get_weather",
                "description": "Get the current weather for a city",
                "input_schema": WEATHER_TOOL.parameters,
            }
        ]

    @pytest.mark.asyncio
    async def test_parses_tool_use_blocks_and_normalizes_finish_reason(self):
        http = _http_with(
            {
                "content": [
                    {"type": "text", "text": ""},
                    {"type": "tool_use", "id": "toolu_1", "name": "get_weather", "input": {"city": "Tokyo"}},
                ],
                "stop_reason": "tool_use",
                "usage": {},
            }
        )
        resp = await AnthropicProvider(api_key="k").generate(_req(tools=[WEATHER_TOOL]), http)
        assert resp.finish_reason == "tool_calls"
        assert len(resp.tool_calls) == 1
        call = resp.tool_calls[0]
        assert call.id == "toolu_1"
        assert call.name == "get_weather"
        assert call.arguments == {"city": "Tokyo"}
        await http.aclose()

    @pytest.mark.asyncio
    async def test_text_extraction_ignores_tool_use_blocks(self):
        http = _http_with(
            {
                "content": [
                    {"type": "tool_use", "id": "toolu_1", "name": "get_weather", "input": {}},
                    {"type": "text", "text": "checking the weather"},
                ],
                "stop_reason": "tool_use",
                "usage": {},
            }
        )
        resp = await AnthropicProvider(api_key="k").generate(_req(tools=[WEATHER_TOOL]), http)
        assert resp.text == "checking the weather"
        await http.aclose()

    @pytest.mark.asyncio
    async def test_consecutive_tool_messages_merge_into_one_user_turn(self):
        import json

        seen = {}

        def handler(request: httpx.Request) -> httpx.Response:
            seen["payload"] = json.loads(request.content)
            return httpx.Response(200, json={"content": [{"type": "text", "text": "ok"}], "usage": {}})

        messages = [
            LLMMessage(role="user", content="weather in tokyo and osaka?"),
            LLMMessage(role="tool", content="Tokyo: sunny", tool_call_id="toolu_1"),
            LLMMessage(role="tool", content="Osaka: rainy", tool_call_id="toolu_2"),
        ]
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            await AnthropicProvider(api_key="k").generate(_req(messages, tools=[WEATHER_TOOL]), http)
        rendered = seen["payload"]["messages"]
        # The plain user turn stays its own entry; both tool results land on
        # ONE merged user turn afterwards (never two consecutive user turns,
        # which Anthropic's Messages API rejects).
        assert len(rendered) == 2
        assert rendered[0] == {"role": "user", "content": "weather in tokyo and osaka?"}
        assert rendered[1]["role"] == "user"
        assert rendered[1]["content"] == [
            {"type": "tool_result", "tool_use_id": "toolu_1", "content": "Tokyo: sunny"},
            {"type": "tool_result", "tool_use_id": "toolu_2", "content": "Osaka: rainy"},
        ]


class TestOllamaToolCalling:
    @pytest.mark.asyncio
    async def test_tools_sent_in_ollama_wire_shape(self):
        import json

        seen = {}

        def handler(request: httpx.Request) -> httpx.Response:
            seen["payload"] = json.loads(request.content)
            return httpx.Response(200, json={"message": {"content": "ok"}})

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            await OllamaProvider().generate(_req(tools=[WEATHER_TOOL]), http)
        assert seen["payload"]["tools"] == [
            {
                "type": "function",
                "function": {
                    "name": "get_weather",
                    "description": "Get the current weather for a city",
                    "parameters": WEATHER_TOOL.parameters,
                },
            }
        ]

    @pytest.mark.asyncio
    async def test_parses_tool_calls_with_dict_arguments_and_synthesized_id(self):
        http = _http_with(
            {
                "model": "llama3.2",
                "message": {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [{"function": {"name": "get_weather", "arguments": {"city": "Tokyo"}}}],
                },
                "done": True,
                "done_reason": "stop",
            }
        )
        resp = await OllamaProvider().generate(_req(tools=[WEATHER_TOOL]), http)
        assert len(resp.tool_calls) == 1
        call = resp.tool_calls[0]
        assert call.id == "call_0"
        assert call.name == "get_weather"
        assert call.arguments == {"city": "Tokyo"}
        await http.aclose()

    @pytest.mark.asyncio
    async def test_finish_reason_normalized_to_tool_calls_despite_done_reason_stop(self):
        # Ollama's own done_reason says "stop" even when tool_calls is
        # present — the provider must override it so every caller sees the
        # same cross-provider "tool_calls" signal OpenAI/Anthropic give.
        http = _http_with(
            {
                "message": {
                    "content": "",
                    "tool_calls": [{"function": {"name": "get_weather", "arguments": {"city": "Tokyo"}}}],
                },
                "done_reason": "stop",
            }
        )
        resp = await OllamaProvider().generate(_req(tools=[WEATHER_TOOL]), http)
        assert resp.finish_reason == "tool_calls"
        await http.aclose()

    @pytest.mark.asyncio
    async def test_no_tool_calls_keeps_native_done_reason(self):
        http = _http_with({"message": {"content": "hola"}, "done_reason": "stop"})
        resp = await OllamaProvider().generate(_req(), http)
        assert resp.finish_reason == "stop"
        assert resp.tool_calls == []
        await http.aclose()

    @pytest.mark.asyncio
    async def test_tool_role_message_renders_tool_name_not_call_id(self):
        import json

        seen = {}

        def handler(request: httpx.Request) -> httpx.Response:
            seen["payload"] = json.loads(request.content)
            return httpx.Response(200, json={"message": {"content": "done"}})

        messages = [
            LLMMessage(role="user", content="weather in tokyo?"),
            LLMMessage(role="tool", content="72F and sunny", tool_call_id="call_0", name="get_weather"),
        ]
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            await OllamaProvider().generate(_req(messages), http)
        tool_message = seen["payload"]["messages"][-1]
        assert tool_message == {"role": "tool", "content": "72F and sunny", "tool_name": "get_weather"}
        assert "tool_call_id" not in tool_message
