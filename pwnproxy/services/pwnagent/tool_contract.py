"""What the tool registry (``tools.py``) hands to the specialist loop (``loop.py``)."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any, Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field

from pwnproxy.ai.llm.models import LLMRequest, LLMResponse, LLMToolSpec

__all__ = [
    "AskHumanArgs",
    "AgentLLM",
    "ExternalToolMode",
    "FinishTaskArgs",
    "RequestTarget",
    "TargetExtractor",
    "ToolClass",
    "ToolContext",
    "ToolDefinition",
    "ToolHandler",
    "ToolResult",
    "wire_alias",
]

#: ``local`` never reaches the target; ``request`` does and counts against the
#: task budget; ``external`` leaves the process to a third party (an MCP server
#: or a web search) and counts against the per-task external ceiling (D12/D13).
ToolClass = Literal["local", "request", "external"]

#: The most a permission for a tool of class ``external`` may ever be: an
#: untrusted external server caps at ``ask`` (``allow`` needs ``trusted = true``
#: on its server) and ``web_search`` never leaves ``deny``/``ask`` by itself.
ExternalToolMode = Literal["ask", "deny"]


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

    An ``external`` tool (D12/D13) leaves the process to a third party: it
    carries no ``targets`` (there is no target to judge, the destination is
    fixed by the operator's config: an MCP server or a search provider) and
    declares ``max_mode`` — the ceiling its permission can ever reach. The
    loop passes it to the single effective-permission fold
    (``permissions.calculate_effective_permission(..., max_mode=definition.max_mode)``),
    which caps an ``allow`` verdict to ``ask`` and reports the source as
    ``"ceiling"``.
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
    #: Highest mode a permission for an ``external`` tool may reach.
    #: ``"ask"`` for an untrusted MCP server (D12), ``"ask"`` for ``web_search``
    #: (D13: ``deny`` of factory, a person may grant ``ask`` — never ``allow``).
    #: ``"allow"`` is only ever a TRUSTED MCP server (``trusted = true`` in
    #: ``config.toml``, D12; the registry default 422s ``allow`` without it).
    max_mode: Literal["allow", "ask"] = "allow"
    #: JSON Schema served by an external server (bypasses pydantic: the schema
    #: is third-party data validated at call time, D12). ``None`` for the
    #: closed registry, whose ``args_model`` gives the schema.
    json_schema: dict[str, Any] | None = None
    #: Whether this external tool's operator explicitly trusted its server
    #: (``[pwnagent.mcp_servers.<name>] trusted = true``). ``allow`` needs it;
    #: without it the ceiling is ``ask`` even if the role says ``allow`` (D12).
    trusted: bool = False
    #: Server-side reader for the stored flow a ``replay_flow`` call names
    #: (design D8): ``flow_id -> flow mapping | None``, sync or async. Filled by
    #: ``build_tool_registry`` so the policy fold judges the method and URL the
    #: template really sends. Server-side only: never published by the tool
    #: catalog and never sent to the model (``spec`` builds from ``args_model``
    #: only).
    flow_reader: Callable[[Any], Any] | None = None

    def __post_init__(self) -> None:
        if self.tool_class == "request":
            if self.targets is None and not (self.server_judged and self.server_judged.strip()):
                raise ValueError(
                    f"request tool {self.name!r} must declare targets or a non-empty server_judged reason"
                )
            return
        if self.tool_class == "external":
            if self.targets is not None or self.server_judged is not None:
                raise ValueError(
                    f"external tool {self.name!r} must not declare targets or server_judged"
                )
            if self.max_mode == "allow" and not self.trusted:
                # D12: only a trusted server's tool may ever reach allow.
                raise ValueError(
                    f"external tool {self.name!r} must declare max_mode 'ask' unless trusted"
                )
            return
        if self.max_mode != "allow" or self.json_schema is not None:
            raise ValueError(
                f"local tool {self.name!r} must not declare max_mode or json_schema"
            )
        if self.targets is not None or self.server_judged is not None:
            raise ValueError(
                f"local tool {self.name!r} must not declare targets or server_judged"
            )

    def wire_name(self) -> str:
        """The name the providers receive for this tool (OpenAI/Anthropic).

        Those APIs accept only ``[a-zA-Z0-9_-]{1,64}``. An internal name that
        already fits (every closed tool, ``web_search``) is used as-is. An MCP
        tool's internal name is ``mcp.<server>.<tool>`` — kept for permissions,
        the API and the logs — and posted under a deterministic alias: the
        internal name with every illegal character replaced by ``_``, cut to
        64 chars, plus a short hash of the FULL internal name when it had to
        be changed or cut (so two names can never collapse into one).
        """
        return wire_alias(self.name)

    def spec(self) -> LLMToolSpec:
        """Describe the tool to the model (under its :meth:`wire_name`)."""
        name = self.wire_name()
        if self.tool_class == "external" and self.json_schema is not None:
            return LLMToolSpec(
                name=name,
                description=self.description,
                parameters=self.json_schema,
            )
        return LLMToolSpec(
            name=name,
            description=self.description,
            parameters=self.args_model.model_json_schema(),
        )


#: What OpenAI and Anthropic accept as a tool name.
_WIRE_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_WIRE_MAX = 64


def wire_alias(name: str) -> str:
    """Provider-legal alias of a tool name (deterministic, collision-free).

    A name that already matches ``[A-Za-z0-9_-]{1,64}`` is returned unchanged.
    Anything else gets an underscore-for-illegal-character form, cut to fit
    with a short sha256 suffix of the ORIGINAL name: two different names never
    produce the same alias, and the same name always produces the same one.
    """
    if _WIRE_NAME_RE.fullmatch(name):
        return name
    digest = hashlib.sha256(name.encode("utf-8")).hexdigest()[:10]
    safe = re.sub(r"[^A-Za-z0-9_-]", "_", name)
    if not safe:
        safe = "tool"
    room = _WIRE_MAX - len(digest) - 1
    return f"{safe[:room]}_{digest}"


class AskHumanArgs(BaseModel):
    """Arguments of ``ask_human``.

    ``needs`` says what the wait is about (Lot 2b, task 2b.6): ``answer``
    (default) is an ordinary question; ``account`` marks «needs your
    account» -- the validation cannot continue until the person logs in with
    a second account of their own. The board paints an ``awaiting_human``
    task with ``waiting.kind = "account"`` and the task is never counted as
    discarded nor as confirmed.
    """

    question: str = Field(min_length=1, max_length=2000)
    needs: Literal["answer", "account"] = Field(
        default="answer",
        description=(
            "What the wait is about: 'answer' for a question, 'account' when the task "
            "needs the person to log in with a second account of their own."
        ),
    )


class CriteriaAnswerArgs(BaseModel):
    """One ``criteria`` answer inside ``finish_task`` (design D4)."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1, max_length=120, description="Acceptance criterion id, as given to the task.")
    met: Literal["yes", "no", "unknown"] = Field(description="Whether the criterion was met.")
    evidence: str | None = Field(
        default=None,
        max_length=1200,
        description="Flow id, finding id or URL supporting this answer. Required when met is yes.",
    )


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
    criteria: list[CriteriaAnswerArgs] = Field(
        default_factory=list,
        max_length=6,
        description=(
            "One answer per acceptance criterion given to the task: met (yes|no|unknown) "
            "and evidence. Required whenever the task carries acceptance criteria."
        ),
    )
    candidate_id: int | None = Field(
        default=None,
        ge=1,
        description=(
            "Chain candidate id returned by propose_chain_candidate. Only valid when "
            "status is candidate."
        ),
    )


class FinishReviewArgs(BaseModel):
    """Arguments of ``finish_review`` (design D5): the reviewer's verdict."""

    verdict: Literal["upheld", "refuted", "inconclusive"]
    reasons: str = Field(min_length=1, max_length=8000)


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
