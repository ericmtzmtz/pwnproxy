"""Contract between the tool registry and the specialist loop (pwnagent lot B0)."""

from __future__ import annotations

from typing import Literal

import pytest
from pydantic import BaseModel, Field, ValidationError

from pwnproxy.ai.llm.models import LLMToolSpec
from pwnproxy.services.pwnagent.tool_contract import AskHumanArgs, FinishTaskArgs, ToolDefinition


class _SearchFlowsArgs(BaseModel):
    """Arguments of a made-up tool."""

    host: str = Field(min_length=1, description="Exact host name.")
    method: Literal["GET", "POST"] = "GET"


class TestToolDefinitionSpec:
    def test_describes_the_tool_with_the_schema_of_its_args_model(self):
        definition = ToolDefinition(
            name="search_flows",
            description="Search captured flows.",
            tool_class="local",
            args_model=_SearchFlowsArgs,
        )

        assert definition.spec() == LLMToolSpec(
            name="search_flows",
            description="Search captured flows.",
            parameters={
                "type": "object",
                "title": "_SearchFlowsArgs",
                "description": "Arguments of a made-up tool.",
                "properties": {
                    "host": {
                        "type": "string",
                        "title": "Host",
                        "minLength": 1,
                        "description": "Exact host name.",
                    },
                    "method": {
                        "type": "string",
                        "title": "Method",
                        "enum": ["GET", "POST"],
                        "default": "GET",
                    },
                },
                "required": ["host"],
            },
        )

    def test_a_tool_without_handler_is_a_signal_for_the_loop(self):
        definition = ToolDefinition(
            name="ask_human", description="Ask a person.", tool_class="local", args_model=AskHumanArgs
        )

        assert definition.handler is None


class TestSignalArguments:
    def test_finish_task_needs_only_status_and_summary(self):
        assert FinishTaskArgs.model_validate({"status": "clean", "summary": "nothing found"}).model_dump() == {
            "status": "clean",
            "summary": "nothing found",
            "evidence": [],
            "requests": [],
            "criteria": [],
            "candidate_id": None,
        }

    @pytest.mark.parametrize(
        ("model", "arguments", "field"),
        [
            (AskHumanArgs, {}, "question"),
            (AskHumanArgs, {"question": ""}, "question"),
            (AskHumanArgs, {"question": "x" * 2001}, "question"),
            (AskHumanArgs, {"question": "q", "needs": "password"}, "needs"),
            (AskHumanArgs, {"question": "q", "needs": None}, "needs"),
            (FinishTaskArgs, {"status": "vulnerable", "summary": "s"}, "status"),
            (FinishTaskArgs, {"summary": "s"}, "status"),
            (FinishTaskArgs, {"status": "clean", "summary": ""}, "summary"),
            (FinishTaskArgs, {"status": "clean", "summary": "x" * 8001}, "summary"),
            (FinishTaskArgs, {"status": "clean", "summary": "s", "evidence": ["f"] * 51}, "evidence"),
            (FinishTaskArgs, {"status": "clean", "summary": "s", "requests": ["r"] * 51}, "requests"),
            (
                FinishTaskArgs,
                {"status": "clean", "summary": "s", "criteria": [{"id": "c1", "met": "yes", "evidence": "e"}] * 7},
                "criteria",
            ),
            (FinishTaskArgs, {"status": "candidate", "summary": "s", "candidate_id": 0}, "candidate_id"),
            (FinishTaskArgs, {"status": "candidate", "summary": "s", "candidate_id": "abc"}, "candidate_id"),
        ],
    )
    def test_rejects_arguments_out_of_contract(self, model, arguments, field):
        with pytest.raises(ValidationError) as caught:
            model.model_validate(arguments)

        assert [error["loc"] for error in caught.value.errors()] == [(field,)]

    def test_finish_task_criteria_rejects_nested_field_and_unknown_key(self):
        with pytest.raises(ValidationError) as caught:
            FinishTaskArgs.model_validate(
                {"status": "clean", "summary": "s", "criteria": [{"id": "c1", "met": "maybe"}]}
            )
        assert [error["loc"] for error in caught.value.errors()] == [("criteria", 0, "met")]

        with pytest.raises(ValidationError) as caught:
            FinishTaskArgs.model_validate(
                {"status": "clean", "summary": "s", "criteria": [{"id": "c1", "met": "yes", "extra": 1}]}
            )
        assert [error["loc"] for error in caught.value.errors()] == [("criteria", 0, "extra")]

    @pytest.mark.parametrize(
        ("model", "arguments"),
        [
            (AskHumanArgs, {"question": "x" * 2000, "needs": "answer"}),
            (
                FinishTaskArgs,
                {
                    "status": "partial",
                    "summary": "x" * 8000,
                    "evidence": ["f"] * 50,
                    "requests": ["r"] * 50,
                    "criteria": [{"id": "c1", "met": "yes", "evidence": "e"}] * 6,
                    "candidate_id": 7,
                },
            ),
        ],
    )
    def test_accepts_arguments_at_the_limit(self, model, arguments):
        assert model.model_validate(arguments).model_dump() == arguments
