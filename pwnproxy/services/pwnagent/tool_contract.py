"""What the tool registry (``tools.py``) hands to the specialist loop (``loop.py``)."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Literal, Protocol

from pydantic import BaseModel, Field

from pwnproxy.ai.llm.models import LLMRequest, LLMResponse, LLMToolSpec

#: ``local`` never reaches the target; ``request`` does and counts against the task budget.
ToolClass = Literal["local", "request"]


@dataclass(frozen=True)
class ToolContext:
    """Which task is calling. Built by the loop, never taken from the model."""

    run_id: str
    task_id: str
    role: str


@dataclass(frozen=True)
class ToolResult:
    """What a tool answered.

    ``content`` is the raw text: the loop redacts it, marks it as data and truncates it.
    """

    ok: bool
    content: str


ToolHandler = Callable[[ToolContext, BaseModel], Awaitable[ToolResult]]


@dataclass(frozen=True)
class ToolDefinition:
    """One tool of the closed registry."""

    name: str
    description: str
    tool_class: ToolClass
    args_model: type[BaseModel]
    #: ``None`` for the two signals the loop handles itself: ``ask_human`` and ``finish_task``.
    handler: ToolHandler | None = None

    def spec(self) -> LLMToolSpec:
        """Describe the tool to the model."""
        return LLMToolSpec(
            name=self.name,
            description=self.description,
            parameters=self.args_model.model_json_schema(),
        )


class AskHumanArgs(BaseModel):
    """Arguments of ``ask_human``."""

    question: str = Field(min_length=1, max_length=2000)


class FinishTaskArgs(BaseModel):
    """Arguments of ``finish_task``."""

    status: Literal["clean", "candidate", "partial"]
    summary: str = Field(min_length=1, max_length=8000)
    evidence: list[str] = Field(
        default_factory=list,
        max_length=50,
        description="Flow ids, finding ids or URLs that support the summary, one per item.",
    )
    requests: list[str] = Field(
        default_factory=list,
        max_length=50,
        description="What was sent to the target, one short line per item.",
    )


class AgentLLM(Protocol):
    """The part of ``UnifiedLLMClient`` the agents use."""

    async def generate(
        self,
        request: LLMRequest,
        *,
        workflow: str = "",
        operation: str = "",
        agent: str = "",
    ) -> LLMResponse: ...
