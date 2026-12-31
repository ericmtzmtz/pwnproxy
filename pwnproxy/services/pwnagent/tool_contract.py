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
class RequestTarget:
    """One destination a ``request`` tool call will reach, read from its arguments.

    The specialist loop judges each target before spending the request budget,
    asking for approval or executing the call (Capa 1 of design D0). ``url`` is
    the connection target, ``host_header`` the literal ``Host`` value the request
    will carry when it differs from the URL's host (``None`` otherwise).
    """

    url: str
    host_header: str | None = None


#: Extracts the targets a call reaches from its validated arguments. Returning
#: an empty tuple means the arguments do not say where the call goes; that is
#: only valid when ``server_judged`` explains which layer does know.
TargetExtractor = Callable[[BaseModel], tuple[RequestTarget, ...]]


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
    """One tool of the closed registry.

    A ``request`` tool MUST declare at least one of ``targets`` and
    ``server_judged`` (design D0, Capa 1): the loop has to be able to judge
    where the call goes before spending budget, asking a person or running it.
    ``targets`` extracts the destinations from the validated arguments;
    ``server_judged`` is the written reason why only the server knows them
    (the target is not in the arguments). Both may be given: ``targets``
    returns an empty tuple when the arguments do not name the destination,
    and ``server_judged`` covers exactly that case. A ``local`` tool carries
    neither: it never reaches the target.
    """

    name: str
    description: str
    tool_class: ToolClass
    args_model: type[BaseModel]
    #: ``None`` for the two signals the loop handles itself: ``ask_human`` and ``finish_task``.
    handler: ToolHandler | None = None
    #: Destinations read from the validated arguments (``request`` tools only).
    targets: TargetExtractor | None = None
    #: Why only the server judges the destination (``request`` tools only).
    server_judged: str | None = None

    def __post_init__(self) -> None:
        if self.tool_class == "request":
            if self.targets is None and not (self.server_judged and self.server_judged.strip()):
                raise ValueError(
                    f"request tool {self.name!r} must declare targets or a non-empty server_judged reason"
                )
            return
        if self.targets is not None or self.server_judged is not None:
            raise ValueError(
                f"local tool {self.name!r} must not declare targets or server_judged"
            )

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
