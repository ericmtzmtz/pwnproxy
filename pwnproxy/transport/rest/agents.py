"""REST surface of the native role catalog (D11/D13): ``/api/v1/agents``.

Eight routes over the GLOBAL ``agents.db`` (not per-session):
:class:`~pwnproxy.services.agents.storage.AgentsStorage` over
:func:`~pwnproxy.services.agents.storage.default_agents_engine`, cached
on ``app.state.agents_storage`` at first use (and pre-seeded by the
worker wiring in ``apps/api/server.py``). Unlike pwnagent's own routes
there is no session gate here -- the catalog is account-wide.

Reads accept any token; writes need ``full``. Error order mirrors the
siblings: body ``422`` (via the prevalidation dependency, so a
malformed body beats the scope ``403``) -> scope ``403`` -> ``404``
unknown role/skill -> ``409`` duplicate key / skill-count cap /
``422`` unknown tool.

Validation (D11): a created role's ``key`` is a slug
(``[a-z][a-z0-9-]{0,63}`` -- lowercase letters, digits and hyphens,
starting with a letter, 1-64 chars); ``system_prompt`` <= 32 KB; ``model`` empty (stored
as ``NULL``, the ``[ai]`` default) or ``provider/model[#effort]`` parsed
by :func:`~pwnproxy.ai.llm.config.split_model_effort`; at most 10
skills per role, each <= 16 KB; a tool name must exist in the real
registry (:func:`~pwnproxy.services.pwnagent.tools.build_tool_registry`)
and its mode in ``VALID_TOOL_MODES``.

Versioning: only ``PUT /{key}`` bumps the version (after applying the
edit, so the snapshot records the new state -- the order
:meth:`AgentsStorage.bump_version`'s docstring mandates). Skill and
tool edits do not bump: D13 attaches the version row to the role
``PUT`` alone, and a bump per skill keystroke would flood the history.
"""

from __future__ import annotations

import json
import logging
from email.message import Message
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from pwnproxy.ai.llm.config import split_model_effort
from pwnproxy.ai.llm.errors import LLMConfigError
from pwnproxy.services.agents.storage import (
    UNSET,
    VALID_TOOL_MODES,
    AgentNotFoundError,
    AgentRecord,
    AgentSkillRecord,
    AgentsStorage,
    ToolMode,
    default_agents_engine,
)
from pwnproxy.services.pwnagent.api_client import ApiReply
from pwnproxy.services.pwnagent.tool_catalog import build_tool_catalog
from pwnproxy.services.pwnagent.tools import build_tool_registry
from pwnproxy.transport.rest.auth import require_scope

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1/agents", tags=["agents"])

_MAX_SYSTEM_PROMPT_BYTES = 32 * 1024
_MAX_SKILL_BYTES = 16 * 1024
_MAX_SKILLS_PER_ROLE = 10
_SKILL_CAP_DETAIL = "A role carries at most 10 skills"
_UNKNOWN_TOOL_DETAIL = "Unknown tool"
_COUNTED_MODES: frozenset[str] = frozenset({"ask", "allow"})
#: Role keys that are already a path under ``/api/v1/agents``: a role with one
#: of these names would be unreachable (its routes are shadowed by the more
#: specific prefix, e.g. ``/api/v1/agents/policies``), so creating it is ``422``.
#: Other lots adding a sub-prefix here just extend this set.
RESERVED_ROLE_KEYS: frozenset[str] = frozenset({"policies"})
_RESERVED_ROLE_KEY_DETAIL = "Role key is reserved"


# ── Request bodies (D13) ─────────────────────────────────────────────────────


def _check_utf8_size(field: str, value: str | None, limit: int) -> None:
    """``422``-tier byte cap (D11 sizes are bytes, not characters)."""
    if value is not None and len(value.encode("utf-8")) > limit:
        raise ValueError(f"{field} exceeds {limit} bytes")


def _validated_model(value: str | None) -> str | None:
    """Normalize/validate a role ``model`` pin (D11).

    ``""`` (and ``None``) mean "no pin" -> ``None``. Otherwise the value
    must be ``provider/model`` with an optional ``#effort`` suffix,
    parsed by ``split_model_effort``; the stored form is the normalized
    ``base[#effort]`` split_model_effort returns.
    """
    if value is None or value == "":
        return None
    if any(ch.isspace() for ch in value):
        raise ValueError(f"invalid model {value!r}: whitespace is not allowed")
    try:
        base, effort = split_model_effort(value)
    except LLMConfigError as exc:
        raise ValueError(str(exc)) from None
    provider, sep, model_name = base.partition("/")
    if not sep or not provider or not model_name:
        raise ValueError(f"invalid model {value!r}: expected 'provider/model[#effort]'")
    return f"{base}#{effort}" if effort is not None else base


class AgentCreateRequest(BaseModel):
    """Body of ``POST /``: create a new role in the catalog.

    ``key`` is a slug (lowercase letters, digits and hyphens, starting
    with a letter, 1-64 characters) so a created role reads like the
    12 native keys (``pentest-discovery``, ``web-vulns``, ...).
    """

    model_config = ConfigDict(extra="forbid")

    key: str = Field(pattern=r"^[a-z][a-z0-9-]{0,63}$")
    name: str = Field(min_length=1)
    description: str = ""
    system_prompt: str = ""
    model: str | None = None

    @model_validator(mode="after")
    def _check_sizes_and_model(self) -> AgentCreateRequest:
        """D11 caps: prompt bytes and the model shape (``422``)."""
        if self.key in RESERVED_ROLE_KEYS:
            raise ValueError(
                f"{_RESERVED_ROLE_KEY_DETAIL}: {self.key!r} (already a path under /api/v1/agents)"
            )
        _check_utf8_size("system_prompt", self.system_prompt, _MAX_SYSTEM_PROMPT_BYTES)
        self.model = _validated_model(self.model)
        return self


class AgentUpdateRequest(BaseModel):
    """Body of ``PUT /{key}`` (D13): every field optional, only the given
    ones change. ``model: ""`` clears the pin back to the ``[ai]`` default."""

    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1)
    description: str | None = None
    system_prompt: str | None = None
    model: str | None = None
    enabled: bool | None = None

    @model_validator(mode="after")
    def _check_sizes_and_model(self) -> AgentUpdateRequest:
        """D11 caps: prompt bytes and the model shape (``422``)."""
        _check_utf8_size("system_prompt", self.system_prompt, _MAX_SYSTEM_PROMPT_BYTES)
        # Assign ONLY when the body carried ``model``: even a
        # ``self.model = self.model`` self-assignment marks the field as
        # set in Pydantic v2, and the route would then clear a pin the
        # caller never mentioned.
        if "model" in self.model_fields_set:
            self.model = _validated_model(self.model)
        return self


class SkillCreateRequest(BaseModel):
    """Body of ``POST /{key}/skills`` (D13)."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1)
    content: str = Field(min_length=1)
    position: int = 0

    @model_validator(mode="after")
    def _check_content_size(self) -> SkillCreateRequest:
        """D11: one skill carries at most 16 KB (``422``)."""
        _check_utf8_size("content", self.content, _MAX_SKILL_BYTES)
        return self


class SkillUpdateRequest(BaseModel):
    """Body of ``PUT /{key}/skills/{id}`` (D13): every field optional."""

    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1)
    content: str | None = None
    enabled: bool | None = None
    position: int | None = None

    @model_validator(mode="after")
    def _check_content_size(self) -> SkillUpdateRequest:
        """D11: one skill carries at most 16 KB (``422``)."""
        _check_utf8_size("content", self.content, _MAX_SKILL_BYTES)
        return self


class ToolGrantRequest(BaseModel):
    """One ``{tool, mode}`` entry of ``PUT /{key}/tools`` (D13)."""

    model_config = ConfigDict(extra="forbid")

    tool: str = Field(min_length=1)
    mode: Literal["allow", "ask", "deny"]


# ── Shared dependencies ──────────────────────────────────────────────────────


def _resolve_agents_storage(request: Request) -> AgentsStorage:
    """The global catalog storage: ``app.state`` first, else build+cached.

    The worker wiring pre-seeds ``app.state.agents_storage`` with the
    same instance it hands the worker; route tests set it to a storage
    over a temporary engine. Building it here keeps the routes usable
    on an app nobody wired (standalone API).
    """
    storage = getattr(request.app.state, "agents_storage", None)
    if storage is None:
        storage = AgentsStorage(default_agents_engine())
        request.app.state.agents_storage = storage
    return storage


def _invalid_body_error(payload: Any) -> dict[str, Any]:
    """FastAPI's ``model_attributes_type`` error for a wrong-shaped body."""
    return {
        "type": "model_attributes_type",
        "loc": ("body",),
        "msg": "Input should be a valid dictionary or object to extract fields from",
        "input": payload,
    }


def _is_json_content_type(content_type: str | None) -> bool:
    """Whether FastAPI would parse this body as JSON (same test it uses)."""
    if not content_type:
        return True
    message = Message()
    message["content-type"] = content_type
    if message.get_content_maintype() != "application":
        return False
    subtype = message.get_content_subtype()
    return subtype == "json" or subtype.endswith("+json")


def _prevalidated_body(model: type[BaseModel]):
    """Dependency: body ``422`` BEFORE the scope dependency (mirrors hunt.py)."""

    async def dependency(request: Request) -> None:
        raw = await request.body()
        if not raw:
            raise RequestValidationError(
                [{"type": "missing", "loc": ("body",), "msg": "Field required", "input": None}]
            )
        if not _is_json_content_type(request.headers.get("content-type")):
            raise RequestValidationError([_invalid_body_error(raw)])
        try:
            data = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError):
            return  # FastAPI already answered 422 (json_invalid)
        if not isinstance(data, dict):
            raise RequestValidationError([_invalid_body_error(data)])
        try:
            model.model_validate(data)
        except ValidationError as exc:
            raise RequestValidationError(
                [
                    {**error, "loc": ("body", *error["loc"])}
                    for error in exc.errors(include_url=False)
                ]
            ) from None

    return dependency


def _prevalidated_list_body(item_model: type[BaseModel]):
    """``_prevalidated_body`` for a JSON-array body (``PUT /{key}/tools``)."""

    async def dependency(request: Request) -> None:
        raw = await request.body()
        if not raw:
            raise RequestValidationError(
                [{"type": "missing", "loc": ("body",), "msg": "Field required", "input": None}]
            )
        if not _is_json_content_type(request.headers.get("content-type")):
            raise RequestValidationError([_invalid_body_error(raw)])
        try:
            data = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError):
            return
        if not isinstance(data, list):
            raise RequestValidationError(
                [
                    {
                        "type": "model_type",
                        "loc": ("body",),
                        "msg": "Input should be a valid list",
                        "input": data,
                    }
                ]
            )
        errors: list[dict[str, Any]] = []
        for index, entry in enumerate(data):
            try:
                item_model.model_validate(entry)
            except ValidationError as exc:
                errors.extend(
                    {**error, "loc": ("body", index, *error["loc"])}
                    for error in exc.errors(include_url=False)
                )
        if errors:
            raise RequestValidationError(errors)

    return dependency


class _NamesOnlyApi:
    """``AgentApi`` double that only exists so the registry can be built
    for its tool NAMES (D6 validation); no handler is ever invoked."""

    async def call(
        self,
        method: str,
        path: str,
        *,
        params: Any = None,
        json: Any = None,
    ) -> ApiReply:
        raise AssertionError("tool registry built for names only")


def _known_tool_names(request: Request | None = None) -> frozenset[str]:
    """Every tool name a role may be granted: the closed registry + external.

    The closed registry (D6) is built over a stub API for its NAMES. The
    external names are added from the live external surface: ``web_search``
    when a provider is configured, and every ``mcp.<server>.<tool>`` whose
    fingerprint is accepted and whose server is available (the same rule the
    loop uses, so a grant is only accepted for a tool that can be offered).
    """
    registry: dict[str, Any] = build_tool_registry(_NamesOnlyApi())
    names = set(registry)
    names.update(_external_tool_names(request))
    return frozenset(names)


def _external_tool_names(request: Request | None) -> set[str]:
    """Names of the external tools that may be granted right now.

    ``web_search`` exists whenever a provider is configured; an ``mcp.*`` tool
    exists when its manager has it available and its fingerprint accepted.
    Without a manager (no server declared) there are none.
    """
    from pwnproxy.services.pwnagent.external_config import load_external_config

    names: set[str] = set()
    external = load_external_config()
    if external.web_search.configured:
        names.add("web_search")
    manager = getattr(request.app.state, "mcp_manager", None) if request is not None else None
    if manager is not None:
        for server in manager.tools.values():
            if not server.available:
                continue
            for remote in server.tools:
                if remote.offered:
                    names.add(remote.full_name)
    return names


def _external_tool_ceiling(tool: str) -> str:
    """Highest mode an external tool's permission may reach (D12/D13).

    ``"ask"`` for ``web_search`` (D13: born deny; ask is the most a person can
    grant) and for every ``mcp.<server>.<tool>`` whose server is NOT declared
    ``trusted = true`` in ``config.toml`` (D12: ``allow`` needs the operator's
    trust). ``"allow"`` otherwise (a trusted MCP server, and every closed tool).
    A tool whose server is not declared reads as untrusted by default.
    """
    if tool == "web_search":
        return "ask"
    if not tool.startswith("mcp."):
        return "allow"
    _, _, rest = tool.partition("mcp.")
    server, _, _name = rest.partition(".")
    if not server:
        return "ask"
    from pwnproxy.services.pwnagent.external_config import load_external_config

    external = load_external_config()
    declared = external.mcp_servers.get(server)
    if declared is not None and declared.trusted:
        return "allow"
    return "ask"


def _configurable_tool_names() -> frozenset[str]:
    """Names the catalog publishes as configurable (the roles' grantable set)."""
    catalog = build_tool_catalog(build_tool_registry(_NamesOnlyApi()))
    return frozenset(tool.name for tool in catalog.tools if tool.configurable)


def _counted_tools(tools: dict[str, str], configurable: frozenset[str]) -> int:
    """Grants of `GET /` that count: configurable tools in ``ask`` or ``allow``.

    A ``deny`` row means "no tool" (D13): it is stored, but it neither offers
    the tool to the role nor counts as one of its tools. A name the catalog does
    not publish as configurable cannot be activated from the UI, so it does not
    count either.
    """
    return sum(
        1 for tool, mode in tools.items() if tool in configurable and mode in _COUNTED_MODES
    )


# ── Serializers ──────────────────────────────────────────────────────────────


def _agent_item(record: AgentRecord) -> dict[str, Any]:
    """Detail shape of one role (without skills/tools)."""
    return {
        "key": record.key,
        "name": record.name,
        "description": record.description,
        "system_prompt": record.system_prompt,
        "model": record.model,
        "enabled": record.enabled,
        "version": record.version,
        "updated_at": record.updated_at,
    }


def _skill_item(record: AgentSkillRecord) -> dict[str, Any]:
    """Published shape of one skill row."""
    return {
        "id": record.id,
        "agent_key": record.agent_key,
        "name": record.name,
        "content": record.content,
        "enabled": record.enabled,
        "position": record.position,
    }


async def _agent_detail(storage: AgentsStorage, record: AgentRecord) -> dict[str, Any]:
    """``{...agent, skills, tools}`` (D13 detail shape)."""
    skills = await storage.list_skills(record.key)
    tools = await storage.list_tools(record.key)
    return {**_agent_item(record), "skills": [_skill_item(s) for s in skills], "tools": tools}


async def _require_agent(storage: AgentsStorage, key: str) -> AgentRecord:
    """The role under *key*, else ``404``."""
    record = await storage.get_agent(key)
    if record is None:
        raise HTTPException(status_code=404, detail=f"No agent with key {key!r}")
    return record


# ── Catalog reads ────────────────────────────────────────────────────────────


@router.get("")
async def list_agents(request: Request):
    """Every role with its tool count (D13). Any token may read."""
    storage = _resolve_agents_storage(request)
    configurable = _configurable_tool_names()
    items = []
    for record in await storage.list_agents():
        items.append(
            {
                "key": record.key,
                "name": record.name,
                "enabled": record.enabled,
                "model": record.model,
                "version": record.version,
                "tools_count": _counted_tools(await storage.list_tools(record.key), configurable),
            }
        )
    return {"data": items}


@router.get("/{key}")
async def get_agent(request: Request, key: str):
    """One role with its skills and tool grants (D13); ``404`` if unknown."""
    storage = _resolve_agents_storage(request)
    return await _agent_detail(storage, await _require_agent(storage, key))


@router.get("/{key}/versions")
async def list_agent_versions(request: Request, key: str):
    """Snapshot history of one role (D13): ``{data}``; ``404`` if unknown."""
    storage = _resolve_agents_storage(request)
    await _require_agent(storage, key)
    versions = await storage.list_versions(key)
    return {
        "data": [
            {"version": v.version, "created_at": v.created_at, "created_by": v.created_by}
            for v in versions
        ]
    }


# ── Role creation ────────────────────────────────────────────────────────────


@router.post("", status_code=201)
async def create_agent_route(
    request: Request,
    body: AgentCreateRequest,
    _shape: None = Depends(_prevalidated_body(AgentCreateRequest)),
    _full: None = Depends(require_scope("full")),
):
    """Create a role in the catalog (``201`` with its detail).

    ``409`` when *key* already exists -- checked up front so the caller
    gets a clean conflict instead of a raw primary-key failure from the
    insert-only :meth:`AgentsStorage.create_agent`.
    """
    storage = _resolve_agents_storage(request)
    if await storage.get_agent(body.key) is not None:
        raise HTTPException(
            status_code=409, detail=f"Agent with key {body.key!r} already exists"
        )
    await storage.create_agent(
        body.key,
        name=body.name,
        description=body.description,
        system_prompt=body.system_prompt,
        model=body.model,
    )
    return await _agent_detail(storage, await _require_agent(storage, body.key))


# ── Role edit (PUT bumps the version, D11) ───────────────────────────────────


@router.put("/{key}")
async def update_agent(
    request: Request,
    key: str,
    body: AgentUpdateRequest,
    _shape: None = Depends(_prevalidated_body(AgentUpdateRequest)),
    _full: None = Depends(require_scope("full")),
):
    """Edit a role's fields, then bump its version (D13, D11).

    The bump runs AFTER the edit is applied -- the order
    :meth:`AgentsStorage.bump_version` mandates -- so the recorded
    snapshot is the new state. Answers the refreshed detail, whose
    ``version`` is the new one. ``404`` for an unknown role.
    """
    storage = _resolve_agents_storage(request)
    await _require_agent(storage, key)
    fields = body.model_fields_set
    try:
        await storage.update_agent(
            key,
            name=body.name if "name" in fields else None,
            description=body.description if "description" in fields else None,
            system_prompt=body.system_prompt if "system_prompt" in fields else None,
            model=body.model if "model" in fields else UNSET,
            enabled=body.enabled if "enabled" in fields else None,
        )
        await storage.bump_version(key, created_by=getattr(request.state, "scope", None) or "full")
    except AgentNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return await _agent_detail(storage, await _require_agent(storage, key))


# ── Skills ───────────────────────────────────────────────────────────────────


@router.post("/{key}/skills", status_code=201)
async def create_skill(
    request: Request,
    key: str,
    body: SkillCreateRequest,
    _shape: None = Depends(_prevalidated_body(SkillCreateRequest)),
    _full: None = Depends(require_scope("full")),
):
    """Attach a skill to a role (D13). ``409`` at the 10-skill cap (D11);
    ``404`` for an unknown role."""
    storage = _resolve_agents_storage(request)
    await _require_agent(storage, key)
    if len(await storage.list_skills(key)) >= _MAX_SKILLS_PER_ROLE:
        raise HTTPException(status_code=409, detail=_SKILL_CAP_DETAIL)
    record = await storage.add_skill(key, body.name, body.content, position=body.position)
    return _skill_item(record)


@router.put("/{key}/skills/{skill_id}")
async def update_skill(
    request: Request,
    key: str,
    skill_id: int,
    body: SkillUpdateRequest,
    _shape: None = Depends(_prevalidated_body(SkillUpdateRequest)),
    _full: None = Depends(require_scope("full")),
):
    """Edit one skill of a role (D13); ``404`` if role or skill unknown."""
    storage = _resolve_agents_storage(request)
    await _require_agent(storage, key)
    fields = body.model_fields_set
    record = await storage.update_skill(
        key,
        skill_id,
        name=body.name if "name" in fields else None,
        content=body.content if "content" in fields else None,
        enabled=body.enabled if "enabled" in fields else None,
        position=body.position if "position" in fields else None,
    )
    if record is None:
        raise HTTPException(status_code=404, detail="Skill not found")
    return _skill_item(record)


@router.delete("/{key}/skills/{skill_id}", status_code=204)
async def delete_skill(
    request: Request,
    key: str,
    skill_id: int,
    _full: None = Depends(require_scope("full")),
):
    """Delete one skill of a role (D13): ``204``, or ``404`` if unknown."""
    storage = _resolve_agents_storage(request)
    await _require_agent(storage, key)
    if not await storage.delete_skill(key, skill_id):
        raise HTTPException(status_code=404, detail="Skill not found")
    return Response(status_code=204)


# ── Tool grants ──────────────────────────────────────────────────────────────


@router.put("/{key}/tools")
async def set_agent_tools(
    request: Request,
    key: str,
    body: list[ToolGrantRequest],
    _shape: None = Depends(_prevalidated_list_body(ToolGrantRequest)),
    _full: None = Depends(require_scope("full")),
):
    """Replace the given tool grants of a role (D13): one ``set_tool`` per
    entry. Every tool must exist in the real registry (D6, ``422``
    otherwise) and every mode already validated against
    ``VALID_TOOL_MODES`` by the body model. ``404`` for an unknown role."""
    storage = _resolve_agents_storage(request)
    await _require_agent(storage, key)
    known = _known_tool_names(request)
    for grant in body:
        if grant.tool not in known:
            raise HTTPException(status_code=422, detail=f"{_UNKNOWN_TOOL_DETAIL}: {grant.tool!r}")
        if grant.mode not in VALID_TOOL_MODES:
            raise HTTPException(  # unreachable through the body model; kept explicit
                status_code=422, detail=f"Invalid tool mode {grant.mode!r}"
            )
        if grant.mode == "allow" and _external_tool_ceiling(grant.tool) != "allow":
            # D12/D13: ``allow`` is only accepted on a trusted MCP server; a
            # web_search or untrusted-server grant caps at ``ask`` (422 here,
            # nothing changed — the loop also caps at ask when it calls).
            raise HTTPException(
                status_code=422,
                detail=(
                    "allow needs a trusted server (trusted = true in config.toml); "
                    f"max mode for {grant.tool!r} is ask"
                ),
            )
    for grant in body:
        mode: ToolMode = grant.mode
        await storage.set_tool(key, grant.tool, mode)
    return {"key": key, "tools": await storage.list_tools(key)}
