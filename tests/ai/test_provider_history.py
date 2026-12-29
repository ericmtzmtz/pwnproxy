"""Provider history replay (pwnagent lot B0, commit 2).

Covers, per provider and only through ``httpx.MockTransport`` (no network):

- a three-turn conversation with tools: assistant ``tool_calls`` go back on
  the wire paired with their ``tool`` results (two calls in one turn; on
  Anthropic both results land on ONE ``user`` turn), with ``arguments`` as a
  JSON string (OpenAI-compatible) or as an object (Anthropic, Ollama);
- provider reasoning state round-trips identically, including on assistant
  turns that asked for no tool (``reasoning_details`` / ``reasoning_content``
  on OpenAI-compatible, ``thinking`` / ``redacted_thinking`` blocks on
  Anthropic, ``thinking`` on Ollama);
- the identity negative: another provider, ``base_url`` or model means the
  stored reasoning is NOT sent back;
- a call kept with ``_parse_error`` arguments replays without breaking JSON;
- ``LLMRequest.timeout_s`` reaches httpx, overriding the provider default.
"""

from __future__ import annotations

import copy
import json

import httpx
import pytest

from pwnproxy.ai.llm.models import LLMMessage, LLMRequest, LLMToolCall, LLMToolSpec
from pwnproxy.ai.llm.providers.anthropic import AnthropicProvider
from pwnproxy.ai.llm.providers.ollama import OllamaProvider
from pwnproxy.ai.llm.providers.openai import OpenAIProvider

WEATHER_TOOL = LLMToolSpec(
    name="get_weather",
    description="Get the current weather for a city",
    parameters={"type": "object", "properties": {"city": {"type": "string"}}, "required": ["city"]},
)


class _Capture:
    """MockTransport handler: replays queued responses, records payloads."""

    def __init__(self, responses: list[dict]) -> None:
        self._responses = list(responses)
        self.payloads: list[dict] = []
        self.read_timeouts: list[object] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.payloads.append(json.loads(request.content))
        timeout = request.extensions.get("timeout") or {}
        self.read_timeouts.append(timeout.get("read"))
        return httpx.Response(200, json=self._responses.pop(0))

    def client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=httpx.MockTransport(self.handler))


def _openai_response(
    *, content: str | None, tool_calls: list | None = None, reasoning_details=None,
    reasoning_content=None, model: str = "vendor/test-model",
) -> dict:
    message: dict = {"role": "assistant", "content": content}
    if tool_calls is not None:
        message["tool_calls"] = tool_calls
    if reasoning_details is not None:
        message["reasoning_details"] = reasoning_details
    if reasoning_content is not None:
        message["reasoning_content"] = reasoning_content
    return {
        "model": model,
        "choices": [{
            "message": message,
            "finish_reason": "tool_calls" if tool_calls else "stop",
        }],
        "usage": {"prompt_tokens": 10, "completion_tokens": 5},
    }


def _wire_call(call_id: str, arguments: str) -> dict:
    return {
        "id": call_id,
        "type": "function",
        "function": {"name": "get_weather", "arguments": arguments},
    }


class TestOpenAICompatibleHistory:
    @pytest.mark.asyncio
    async def test_reasoning_details_roundtrip_over_three_turns(self):
        details_1 = [{"type": "reasoning.text", "text": "check both cities", "index": 0}]
        details_2 = [{"type": "reasoning.summary", "summary": "sunny arrays", "index": 0}]
        capture = _Capture([
            # The provider reports a dated model id; the state must keep the
            # model that was REQUESTED (payload model), not the reported one.
            _openai_response(
                content="checking both",
                tool_calls=[
                    _wire_call("call_1", json.dumps({"city": "Tokyo"})),
                    _wire_call("call_2", json.dumps({"city": "Osaka"})),
                ],
                reasoning_details=details_1,
                reasoning_content="must not be stored next to details",
                model="vendor/test-model-2026-01-01",
            ),
            _openai_response(content="done", reasoning_details=details_2),
            _openai_response(content="final"),
        ])
        provider = OpenAIProvider(
            model="vendor/test-model", api_key="k", base_url="https://openrouter.ai/api/v1",
        )
        messages = [LLMMessage(role="user", content="weather in tokyo and osaka?")]
        async with capture.client() as http:
            resp1 = await provider.generate(
                LLMRequest(messages=messages, tools=[WEATHER_TOOL]), http,
            )
            assert resp1.provider_state == {
                "provider": "openai",
                "base_url": "https://openrouter.ai/api/v1",
                "model": "vendor/test-model",
                "reasoning_details": details_1,
            }
            messages.append(resp1.as_message())
            messages.append(LLMMessage(
                role="tool", content="sunny", tool_call_id="call_1", name="get_weather",
            ))
            messages.append(LLMMessage(
                role="tool", content="rainy", tool_call_id="call_2", name="get_weather",
            ))
            resp2 = await provider.generate(
                LLMRequest(messages=messages, tools=[WEATHER_TOOL]), http,
            )
            messages.append(resp2.as_message())
            messages.append(LLMMessage(role="user", content="and the scope?"))
            await provider.generate(LLMRequest(messages=messages, tools=[WEATHER_TOOL]), http)

        assert capture.payloads[2]["messages"] == [
            {"role": "user", "content": "weather in tokyo and osaka?"},
            {
                "role": "assistant",
                "content": "checking both",
                "tool_calls": [
                    {"id": "call_1", "type": "function", "function": {
                        "name": "get_weather", "arguments": json.dumps({"city": "Tokyo"}),
                    }},
                    {"id": "call_2", "type": "function", "function": {
                        "name": "get_weather", "arguments": json.dumps({"city": "Osaka"}),
                    }},
                ],
                "reasoning_details": details_1,
            },
            {"role": "tool", "content": "sunny", "tool_call_id": "call_1"},
            {"role": "tool", "content": "rainy", "tool_call_id": "call_2"},
            {
                "role": "assistant",
                "content": "done",
                "reasoning_details": details_2,
            },
            {"role": "user", "content": "and the scope?"},
        ]

    @pytest.mark.asyncio
    async def test_deepseek_reasoning_content_roundtrip_on_every_turn(self):
        capture = _Capture([
            _openai_response(
                content="",
                tool_calls=[_wire_call("call_1", "{}")],
                reasoning_details=[],  # empty details must not shadow the content
                reasoning_content="need the date first",
                model="deepseek-chat",
            ),
            _openai_response(
                content="tomorrow is 2026-01-02", reasoning_content="plain turn kept",
                model="deepseek-chat",
            ),
            _openai_response(content="final", model="deepseek-chat"),
        ])
        provider = OpenAIProvider(
            model="deepseek-chat", api_key="k", base_url="https://api.deepseek.com",
        )
        messages = [LLMMessage(role="user", content="weather tomorrow?")]
        async with capture.client() as http:
            resp1 = await provider.generate(
                LLMRequest(messages=messages, tools=[WEATHER_TOOL]), http,
            )
            assert resp1.provider_state == {
                "provider": "openai",
                "base_url": "https://api.deepseek.com",
                "model": "deepseek-chat",
                "reasoning_content": "need the date first",
            }
            messages.append(resp1.as_message())
            messages.append(LLMMessage(
                role="tool", content="2026-01-02", tool_call_id="call_1", name="get_weather",
            ))
            resp2 = await provider.generate(
                LLMRequest(messages=messages, tools=[WEATHER_TOOL]), http,
            )
            messages.append(resp2.as_message())
            messages.append(LLMMessage(role="user", content="thanks"))
            await provider.generate(LLMRequest(messages=messages, tools=[WEATHER_TOOL]), http)

        assert capture.payloads[2]["messages"] == [
            {"role": "user", "content": "weather tomorrow?"},
            {
                "role": "assistant",
                "content": None,
                "tool_calls": [
                    {"id": "call_1", "type": "function", "function": {
                        "name": "get_weather", "arguments": "{}",
                    }},
                ],
                "reasoning_content": "need the date first",
            },
            {"role": "tool", "content": "2026-01-02", "tool_call_id": "call_1"},
            {
                "role": "assistant",
                "content": "tomorrow is 2026-01-02",
                "reasoning_content": "plain turn kept",
            },
            {"role": "user", "content": "thanks"},
        ]

    @pytest.mark.asyncio
    async def test_no_reasoning_in_response_means_no_provider_state(self):
        capture = _Capture([_openai_response(content="plain")])
        provider = OpenAIProvider(api_key="k", base_url="https://api.deepseek.com")
        async with capture.client() as http:
            resp = await provider.generate(
                LLMRequest(messages=[LLMMessage(role="user", content="hi")]), http,
            )
        assert resp.provider_state is None

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "mutated",
        [
            {"provider": "anthropic"},
            {"base_url": "https://api.openai.com/v1"},
            {"model": "vendor/other-model"},
        ],
    )
    async def test_reasoning_is_not_sent_under_a_different_identity(self, mutated):
        state = {
            "provider": "openai",
            "base_url": "https://openrouter.ai/api/v1",
            "model": "vendor/test-model",
            "reasoning_details": [{"type": "reasoning.text", "text": "why"}],
        }
        state.update(mutated)
        capture = _Capture([_openai_response(content="done")])
        provider = OpenAIProvider(
            model="vendor/test-model", api_key="k", base_url="https://openrouter.ai/api/v1",
        )
        messages = [
            LLMMessage(role="user", content="weather?"),
            LLMMessage(
                role="assistant", content="checking", provider_state=state,
                tool_calls=[LLMToolCall(
                    id="call_1", name="get_weather", arguments={"city": "Tokyo"},
                )],
            ),
            LLMMessage(role="tool", content="sunny", tool_call_id="call_1", name="get_weather"),
        ]
        async with capture.client() as http:
            await provider.generate(LLMRequest(messages=messages, tools=[WEATHER_TOOL]), http)

        assert capture.payloads[0]["messages"][1] == {
            "role": "assistant",
            "content": "checking",
            "tool_calls": [
                {"id": "call_1", "type": "function", "function": {
                    "name": "get_weather", "arguments": json.dumps({"city": "Tokyo"}),
                }},
            ],
        }

    @pytest.mark.asyncio
    async def test_parse_error_call_replays_as_valid_json_text(self):
        capture = _Capture([
            _openai_response(content="", tool_calls=[_wire_call("call_bad", "{not json")]),
            _openai_response(content="done"),
        ])
        provider = OpenAIProvider(api_key="k", base_url="https://api.deepseek.com")
        messages = [LLMMessage(role="user", content="weather?")]
        async with capture.client() as http:
            resp1 = await provider.generate(
                LLMRequest(messages=messages, tools=[WEATHER_TOOL]), http,
            )
            messages.append(resp1.as_message())
            messages.append(LLMMessage(
                role="tool", content="?", tool_call_id="call_bad", name="get_weather",
            ))
            await provider.generate(LLMRequest(messages=messages, tools=[WEATHER_TOOL]), http)

        replayed = capture.payloads[1]["messages"][1]["tool_calls"][0]["function"]["arguments"]
        assert isinstance(replayed, str)
        assert json.loads(replayed) == resp1.tool_calls[0].arguments
        assert json.loads(replayed)["_raw_arguments"] == "{not json"


class TestAnthropicHistory:
    @staticmethod
    def _response(content: list, stop_reason: str) -> dict:
        return {
            "content": content,
            "stop_reason": stop_reason,
            "usage": {"input_tokens": 10, "output_tokens": 5},
        }

    @pytest.mark.asyncio
    async def test_thinking_blocks_roundtrip_over_three_turns(self):
        thinking_1 = {"type": "thinking", "thinking": "check both", "signature": "sig-1"}
        redacted = {"type": "redacted_thinking", "data": "blob-1"}
        thinking_2 = {"type": "thinking", "thinking": "plain turn", "signature": "sig-2"}
        capture = _Capture([
            self._response([
                thinking_1,
                redacted,
                {"type": "text", "text": ""},
                {"type": "tool_use", "id": "toolu_1", "name": "get_weather",
                 "input": {"city": "Tokyo"}},
                {"type": "tool_use", "id": "toolu_2", "name": "get_weather",
                 "input": {"city": "Osaka"}},
            ], "tool_use"),
            self._response([
                thinking_2,
                {"type": "text", "text": "done"},
            ], "end_turn"),
            self._response([{"type": "text", "text": "final"}], "end_turn"),
        ])
        provider = AnthropicProvider(
            model="claude-test", api_key="k", base_url="https://api.anthropic.test",
        )
        messages = [LLMMessage(role="user", content="weather in tokyo and osaka?")]
        async with capture.client() as http:
            resp1 = await provider.generate(
                LLMRequest(messages=messages, tools=[WEATHER_TOOL]), http,
            )
            assert resp1.provider_state is not None
            assert resp1.provider_state["provider"] == "anthropic"
            assert resp1.provider_state["base_url"] == "https://api.anthropic.test"
            assert resp1.provider_state["model"] == "claude-test"
            messages.append(resp1.as_message())
            messages.append(LLMMessage(
                role="tool", content="sunny", tool_call_id="toolu_1", name="get_weather",
            ))
            messages.append(LLMMessage(
                role="tool", content="rainy", tool_call_id="toolu_2", name="get_weather",
            ))
            resp2 = await provider.generate(
                LLMRequest(messages=messages, tools=[WEATHER_TOOL]), http,
            )
            messages.append(resp2.as_message())
            messages.append(LLMMessage(role="user", content="and the scope?"))
            await provider.generate(LLMRequest(messages=messages, tools=[WEATHER_TOOL]), http)

        assert capture.payloads[1]["messages"] == [
            {"role": "user", "content": "weather in tokyo and osaka?"},
            {"role": "assistant", "content": [
                thinking_1,
                redacted,
                {"type": "tool_use", "id": "toolu_1", "name": "get_weather",
                 "input": {"city": "Tokyo"}},
                {"type": "tool_use", "id": "toolu_2", "name": "get_weather",
                 "input": {"city": "Osaka"}},
            ]},
            # Both results land on ONE user turn with two tool_result blocks.
            {"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "toolu_1", "content": "sunny"},
                {"type": "tool_result", "tool_use_id": "toolu_2", "content": "rainy"},
            ]},
        ]
        assert capture.payloads[2]["messages"][3] == {
            "role": "assistant",
            "content": [thinking_2, {"type": "text", "text": "done"}],
        }

    @pytest.mark.asyncio
    async def test_thinking_keeps_its_original_position_between_blocks(self):
        thinking = {"type": "thinking", "thinking": "mid", "signature": "sig"}
        capture = _Capture([
            self._response([
                {"type": "text", "text": "checking"},
                thinking,
                {"type": "tool_use", "id": "toolu_1", "name": "get_weather",
                 "input": {"city": "Tokyo"}},
            ], "tool_use"),
            self._response([{"type": "text", "text": "done"}], "end_turn"),
        ])
        provider = AnthropicProvider(model="claude-test", api_key="k")
        messages = [LLMMessage(role="user", content="weather?")]
        async with capture.client() as http:
            resp1 = await provider.generate(
                LLMRequest(messages=messages, tools=[WEATHER_TOOL]), http,
            )
            messages.append(resp1.as_message())
            messages.append(LLMMessage(
                role="tool", content="sunny", tool_call_id="toolu_1", name="get_weather",
            ))
            await provider.generate(LLMRequest(messages=messages, tools=[WEATHER_TOOL]), http)

        assert capture.payloads[1]["messages"][1] == {
            "role": "assistant",
            "content": [
                {"type": "text", "text": "checking"},
                thinking,
                {"type": "tool_use", "id": "toolu_1", "name": "get_weather",
                 "input": {"city": "Tokyo"}},
            ],
        }

    @pytest.mark.asyncio
    async def test_thinking_is_not_sent_under_another_model(self):
        capture = _Capture([self._response([{"type": "text", "text": "done"}], "end_turn")])
        provider = AnthropicProvider(model="claude-test", api_key="k")
        state = {
            "provider": "anthropic",
            "base_url": "https://api.anthropic.com",
            "model": "claude-other",
            "thinking_blocks": [
                {"index": 0, "block": {
                    "type": "thinking", "thinking": "whose?", "signature": "sig",
                }},
            ],
        }
        messages = [
            LLMMessage(role="user", content="weather?"),
            LLMMessage(
                role="assistant", content="checking", provider_state=state,
                tool_calls=[LLMToolCall(
                    id="toolu_1", name="get_weather", arguments={"city": "Tokyo"},
                )],
            ),
            LLMMessage(role="tool", content="sunny", tool_call_id="toolu_1", name="get_weather"),
        ]
        async with capture.client() as http:
            await provider.generate(LLMRequest(messages=messages, tools=[WEATHER_TOOL]), http)

        assert capture.payloads[0]["messages"][1] == {
            "role": "assistant",
            "content": [
                {"type": "text", "text": "checking"},
                {"type": "tool_use", "id": "toolu_1", "name": "get_weather",
                 "input": {"city": "Tokyo"}},
            ],
        }

    @pytest.mark.asyncio
    async def test_no_thinking_blocks_means_no_provider_state(self):
        capture = _Capture([
            self._response([{"type": "text", "text": "plain"}], "end_turn"),
        ])
        provider = AnthropicProvider(api_key="k")
        async with capture.client() as http:
            resp = await provider.generate(
                LLMRequest(messages=[LLMMessage(role="user", content="hi")]), http,
            )
        assert resp.provider_state is None


class TestOllamaHistory:
    @staticmethod
    def _response(message: dict) -> dict:
        return {
            "model": "qwen3-test",
            "message": message,
            "done": True,
            "done_reason": "stop",
            "prompt_eval_count": 10,
            "eval_count": 5,
        }

    @pytest.mark.asyncio
    async def test_thinking_and_tool_calls_roundtrip_over_three_turns(self):
        # Ollama's official tool-calling doc (docs.ollama.com/capabilities/
        # tool-calling) appends the whole assistant message — thinking
        # included — before the tool results, so `thinking` goes back too.
        capture = _Capture([
            self._response({
                "role": "assistant",
                "content": "",
                "thinking": "check both cities",
                "tool_calls": [
                    {"function": {"name": "get_weather", "arguments": {"city": "Tokyo"}}},
                    {"function": {"name": "get_weather", "arguments": {"city": "Osaka"}}},
                ],
            }),
            self._response({
                "role": "assistant", "content": "done", "thinking": "plain turn kept",
            }),
            self._response({"role": "assistant", "content": "final"}),
        ])
        provider = OllamaProvider(model="qwen3-test")
        messages = [LLMMessage(role="user", content="weather in tokyo and osaka?")]
        async with capture.client() as http:
            resp1 = await provider.generate(
                LLMRequest(messages=messages, tools=[WEATHER_TOOL]), http,
            )
            assert resp1.provider_state == {
                "provider": "ollama",
                "base_url": "http://127.0.0.1:11434",
                "model": "qwen3-test",
                "thinking": "check both cities",
            }
            assert [call.id for call in resp1.tool_calls] == ["call_0", "call_1"]
            messages.append(resp1.as_message())
            messages.append(LLMMessage(
                role="tool", content="sunny", tool_call_id="call_0", name="get_weather",
            ))
            messages.append(LLMMessage(
                role="tool", content="rainy", tool_call_id="call_1", name="get_weather",
            ))
            resp2 = await provider.generate(
                LLMRequest(messages=messages, tools=[WEATHER_TOOL]), http,
            )
            messages.append(resp2.as_message())
            messages.append(LLMMessage(role="user", content="and the scope?"))
            await provider.generate(LLMRequest(messages=messages, tools=[WEATHER_TOOL]), http)

        assert capture.payloads[2]["messages"] == [
            {"role": "user", "content": "weather in tokyo and osaka?"},
            {
                "role": "assistant",
                "content": "",
                "thinking": "check both cities",
                "tool_calls": [
                    {"function": {"name": "get_weather", "arguments": {"city": "Tokyo"}}},
                    {"function": {"name": "get_weather", "arguments": {"city": "Osaka"}}},
                ],
            },
            {"role": "tool", "content": "sunny", "tool_name": "get_weather"},
            {"role": "tool", "content": "rainy", "tool_name": "get_weather"},
            {
                "role": "assistant",
                "content": "done",
                "thinking": "plain turn kept",
            },
            {"role": "user", "content": "and the scope?"},
        ]

    @pytest.mark.asyncio
    async def test_thinking_is_not_sent_under_another_model(self):
        capture = _Capture([self._response({"role": "assistant", "content": "done"})])
        provider = OllamaProvider(model="qwen3-test")
        messages = [
            LLMMessage(role="user", content="weather?"),
            LLMMessage(
                role="assistant", content="checking",
                provider_state={
                    "provider": "ollama",
                    "base_url": "http://127.0.0.1:11434",
                    "model": "other-model",
                    "thinking": "whose?",
                },
                tool_calls=[LLMToolCall(
                    id="call_0", name="get_weather", arguments={"city": "Tokyo"},
                )],
            ),
            LLMMessage(role="tool", content="sunny", tool_call_id="call_0", name="get_weather"),
        ]
        async with capture.client() as http:
            await provider.generate(LLMRequest(messages=messages, tools=[WEATHER_TOOL]), http)

        assert capture.payloads[0]["messages"][1] == {
            "role": "assistant",
            "content": "checking",
            "tool_calls": [
                {"function": {"name": "get_weather", "arguments": {"city": "Tokyo"}}},
            ],
        }

    @pytest.mark.asyncio
    async def test_no_thinking_in_response_means_no_provider_state(self):
        capture = _Capture([self._response({"role": "assistant", "content": "plain"})])
        provider = OllamaProvider()
        async with capture.client() as http:
            resp = await provider.generate(
                LLMRequest(messages=[LLMMessage(role="user", content="hi")]), http,
            )
        assert resp.provider_state is None

    @pytest.mark.asyncio
    async def test_parse_error_arguments_replay_as_an_object(self):
        capture = _Capture([self._response({"role": "assistant", "content": "done"})])
        provider = OllamaProvider(model="qwen3-test")
        bad_arguments = {"_parse_error": "boom", "_raw_arguments": "{not json"}
        messages = [
            LLMMessage(role="user", content="weather?"),
            LLMMessage(
                role="assistant", content="", tool_calls=[LLMToolCall(
                    id="call_0", name="get_weather", arguments=copy.deepcopy(bad_arguments),
                )],
            ),
            LLMMessage(role="tool", content="?", tool_call_id="call_0", name="get_weather"),
        ]
        async with capture.client() as http:
            await provider.generate(LLMRequest(messages=messages, tools=[WEATHER_TOOL]), http)

        assert capture.payloads[0]["messages"][1]["tool_calls"] == [
            {"function": {"name": "get_weather", "arguments": bad_arguments}},
        ]


class TestPerRequestTimeout:
    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "make_provider,response",
        [
            (lambda: OpenAIProvider(api_key="k", timeout_s=5.0), _openai_response(content="ok")),
            (
                lambda: AnthropicProvider(api_key="k", timeout_s=5.0),
                {"content": [{"type": "text", "text": "ok"}], "usage": {}},
            ),
            (
                lambda: OllamaProvider(timeout_s=5.0),
                {"message": {"content": "ok"}, "done_reason": "stop"},
            ),
        ],
        ids=["openai-compatible", "anthropic", "ollama"],
    )
    async def test_request_timeout_overrides_the_provider_default(self, make_provider, response):
        capture = _Capture([response, response])
        provider = make_provider()
        async with capture.client() as http:
            await provider.generate(
                LLMRequest(
                    messages=[LLMMessage(role="user", content="hi")], timeout_s=7.5,
                ),
                http,
            )
            await provider.generate(
                LLMRequest(messages=[LLMMessage(role="user", content="hi")]), http,
            )

        assert capture.read_timeouts == [7.5, 5.0]
