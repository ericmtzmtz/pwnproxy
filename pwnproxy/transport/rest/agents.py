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

Versioning (contract ``role-versions-api.md`` v2): ``PUT /{key}`` always
bumps its version. A skill or tool write creates ONE version only when
something really changed, in the same transaction as the change (a
no-op save writes nothing); creating a role records its version-1
snapshot. ``GET /{key}/versions/diff`` and
``POST /{key}/versions/{version}/restore`` expose the history: the diff
publishes ``state``/``restorable`` and the restore writes under
``expected_state`` (``409 role_changed`` when the role moved on,
``409 nothing_to_restore`` when it would change nothing).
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

from pwnproxy.services.agents import role_validation as _role_validation
from pwnproxy.services.agents.storage import (
    UNSET,
    AgentNotFoundError,
    AgentRecord,
    AgentSkillRecord,
    AgentsStorage,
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
#: The all-null ``llm`` object (contract §0): every field inherits.
_EMPTY_LLM: dict[str, str | None] = {
    "provider": None,
    "model": None,
    "effort": None,
    "thinking": None,
}


# ── Request bodies (D13) ─────────────────────────────────────────────────────


class _ConflictFieldsError(ValueError):
    """``llm`` + old ``model`` in one body (contract §3 ``conflicting_fields``):
    raised as ``ValueError`` from the body validator so the shape check stays
    a 422; the prevalidation dependency maps it to the contract's dict detail."""


class LlmBody(BaseModel):
    """The ``llm`` object a role write may carry (contract §0/§3).

    All four fields are required and may be ``null``; ``effort`` and
    ``thinking`` are validated by value here (an unknown one is FastAPI's
    normal 422), and the cross-field contract rules
    (``incomplete_model``, ``unsupported_value``, ``conflicting_reasoning``)
    are enforced by :func:`pwnproxy.services.agents.llm_validation.validate_llm_write`
    so their ``detail`` is the contract's ``{reason, field, message}`` dict.
    """

    model_config = ConfigDict(extra="forbid")

    provider: str | None = None
    model: str | None = None
    effort: Literal["none", "minimal", "low", "medium", "high", "xhigh"] | None = None
    thinking: Literal["on", "off"] | None = None

    @model_validator(mode="after")
    def _check_provider_value(self) -> LlmBody:
        # Contract §3: llm is replaced whole -- all four fields are required
        # on write (missing one is a shape 422 with the normal list detail).
        missing = [name for name in ("provider", "model", "effort", "thinking") if name not in self.model_fields_set]
        if missing:
            raise ValueError(
                "llm is replaced whole: provider, model, effort and thinking are all required (send null for the default)"
            )
        if self.provider is not None and self.provider not in ("openai", "anthropic", "ollama"):
            raise ValueError("provider must be one of openai, anthropic, ollama or null")
        return self


class AgentCreateRequest(BaseModel):
    """Body of ``POST /``: create a new role in the catalog.

    ``key`` is a slug (lowercase letters, digits and hyphens, starting
    with a letter, 1-64 characters) so a created role reads like the
    12 native keys (``pentest-discovery``, ``web-vulns``, ...).

    ``llm`` (contract §3) is optional; omitted it means the four fields in
    ``null`` (everything inherits). Sending both ``llm`` and the transition
    field ``model`` is ``conflicting_fields``.
    """

    model_config = ConfigDict(extra="forbid")

    key: str = Field(pattern=r"^[a-z][a-z0-9-]{0,63}$")
    name: str = Field(min_length=1)
    description: str = ""
    system_prompt: str = ""
    model: str | None = None
    llm: LlmBody | None = None

    @model_validator(mode="after")
    def _check_sizes_and_model(self) -> AgentCreateRequest:
        """D11 caps: prompt bytes and the model shape (``422``)."""
        if self.key in RESERVED_ROLE_KEYS:
            raise ValueError(
                f"{_RESERVED_ROLE_KEY_DETAIL}: {self.key!r} (already a path under /api/v1/agents)"
            )
        _role_validation.check_utf8_size("system_prompt", self.system_prompt, _role_validation.MAX_SYSTEM_PROMPT_BYTES)
        # Contract §3 `conflicting_fields`: llm and the old model field in the
        # same body is rejected. Check BEFORE the assignment below marks
        # `model` as set. A body carrying `model: null` explicitly is an
        # old-client write, not a conflict, only if `llm` is absent; when both
        # keys appear we refuse so the intent is unambiguous.
        both_given = "llm" in self.model_fields_set and "model" in self.model_fields_set
        self.model = _role_validation.validated_model(self.model)
        if both_given:
            raise _ConflictFieldsError("Send either llm or the old model field, not both")
        return self


class AgentUpdateRequest(BaseModel):
    """Body of ``PUT /{key}`` (D13): every field optional, only the given
    ones change. ``model: ""`` clears the pin back to the ``[ai]`` default.

    ``llm`` (contract §3) replaces the stored object whole (all four fields);
    omitted, nothing about the model changes. Sending both ``llm`` and ``model``
    in the same body is ``conflicting_fields``.
    """

    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1)
    description: str | None = None
    system_prompt: str | None = None
    model: str | None = None
    llm: LlmBody | None = None
    enabled: bool | None = None

    @model_validator(mode="after")
    def _check_sizes_and_model(self) -> AgentUpdateRequest:
        """D11 caps: prompt bytes and the model shape (``422``)."""
        _role_validation.check_utf8_size("system_prompt", self.system_prompt, _role_validation.MAX_SYSTEM_PROMPT_BYTES)
        # Assign ONLY when the body carried ``model``: even a
        # ``self.model = self.model`` self-assignment marks the field as
        # set in Pydantic v2, and the route would then clear a pin the
        # caller never mentioned.
        if "model" in self.model_fields_set:
            self.model = _role_validation.validated_model(self.model)
        if "llm" in self.model_fields_set and "model" in self.model_fields_set:
            raise _ConflictFieldsError("Send either llm or the old model field, not both")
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
        _role_validation.check_utf8_size("content", self.content, _role_validation.MAX_SKILL_BYTES)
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
        _role_validation.check_utf8_size("content", self.content, _role_validation.MAX_SKILL_BYTES)
        return self


class ToolGrantRequest(BaseModel):
    """One ``{tool, mode}`` entry of ``PUT /{key}/tools`` (D13)."""

    model_config = ConfigDict(extra="forbid")

    tool: str = Field(min_length=1)
    mode: Literal["allow", "ask", "deny"]


class RestoreRequest(BaseModel):
    """Body of ``POST /{key}/versions/{version}/restore`` (contract §2).

    ``expected_state`` is the opaque ``state`` the caller sampled when it
    compared: it is mandatory so a stale restore can never overwrite a change
    that landed in between.
    """

    model_config = ConfigDict(extra="forbid")

    expected_state: str = Field(min_length=1)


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


def _prevalidated_body(model: type[BaseModel], *, post=None):
    """Dependency: body ``422`` BEFORE the scope dependency (mirrors hunt.py).

    *post*, when given, is called with ``(request, data)`` after the shape
    passed and may raise a ``422`` (contract ``unsupported_value``, which needs
    the model catalog).
    """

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
            # Contract §3: the contract-specific rejections (incomplete_model,
            # unsupported_value, conflicting_reasoning, conflicting_fields)
            # answer `detail = {reason, field, message}`; every other shape
            # error keeps FastAPI's normal list detail.
            contract = _contract_rejection(data)
            if contract is not None:
                raise _Contract422(contract) from None
            raise RequestValidationError(
                [
                    {**error, "loc": ("body", *error["loc"])}
                    for error in exc.errors(include_url=False)
                ]
            ) from None
        if post is not None:
            post(request, data)

    return dependency


def _llm_capability_post(request: Request, data: dict[str, Any]) -> None:
    """Contract §3 ``unsupported_value``, offline, as part of the 422 tier.

    Runs after the shape model accepted the body and before the scope gate, so
    a body rejection keeps beating ``403``. ``unknown`` never blocks; an
    unconfigured provider or an unlisted model still saves (``model_route``
    warns). Only role-chosen values are rejected.
    """
    from pwnproxy.ai.llm.config import load_llm_config
    from pwnproxy.services.agents.llm_validation import (
        LlmViolation,
        check_capabilities,
        validate_llm_write,
    )

    llm = data.get("llm")
    if not isinstance(llm, dict):
        return
    try:
        write = validate_llm_write(llm, allow_legacy_model=True)
    except LlmViolation as exc:
        # Contract §3: incomplete_model / conflicting_reasoning are body 422s,
        # which beat the scope 403 for ANY token (an `agent` token must get
        # the contract detail, not 403). The shape model already accepted the
        # body, so only the contract rules can fire here.
        raise _Contract422(exc.detail()) from None
    except Exception:  # noqa: BLE001 - already validated by the shape model
        return
    violation = check_capabilities(
        write, catalog=_catalog_of(request), settings=load_llm_config()
    )
    if violation is not None:
        raise _Contract422(violation.detail())


class _Contract422(HTTPException):
    """``422`` with the contract's ``detail = {"reason", "field", "message"}``."""

    def __init__(self, detail: dict[str, str]) -> None:
        super().__init__(status_code=422, detail=detail)


def _contract_rejection(data: dict[str, Any]) -> dict[str, str] | None:
    """The contract §3 rejection for a body that pydantic refused, or ``None``.

    Runs on a body that already failed the shape model so a contract reason
    (e.g. ``incomplete_model`` or ``conflicting_reasoning``) is reported as the
    dict detail instead of the list. Shape errors that are not contract ones
    (wrong type, unknown field, bad enum) return ``None`` -> the list detail.
    """
    from pwnproxy.services.agents.llm_validation import (
        LlmViolation,
        check_conflicting_fields,
        check_reasoning_conflict,
    )

    if not isinstance(data, dict):
        return None
    llm = data.get("llm") if isinstance(data.get("llm"), dict) else None
    has_llm = "llm" in data
    has_legacy = "model" in data
    conflict = check_conflicting_fields(has_llm=has_llm, has_legacy_model=has_legacy)
    if conflict is not None:
        return conflict.detail()
    if llm is None:
        return None
    # Shape checks that would have been rejected anyway: only report a
    # contract reason when the four fields are present and well-typed enough.
    for name in ("provider", "model", "effort", "thinking"):
        if name not in llm:
            return None
    provider, model = llm.get("provider"), llm.get("model")
    effort, thinking = llm.get("effort"), llm.get("thinking")
    if effort is not None and effort not in ("none", "minimal", "low", "medium", "high", "xhigh"):
        return None
    if thinking is not None and thinking not in ("on", "off"):
        return None
    if provider is not None and provider not in ("openai", "anthropic", "ollama"):
        return None
    if (provider is None) != (model is None):
        return LlmViolation(
            "incomplete_model",
            "model" if model is None else "provider",
            "Provider and model go together: set both or leave both in Default",
        ).detail()
    reasoning = check_reasoning_conflict(effort, thinking)
    if reasoning is not None:
        return reasoning.detail()
    return None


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

    Delegates to :func:`pwnproxy.services.agents.role_validation.external_tool_ceiling`
    so ``PUT /{key}/tools``, the role import and the version restore all compare
    against the same ceiling.
    """
    return _role_validation.external_tool_ceiling(tool)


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


def _published_model_fields(
    record: AgentRecord, settings=None
) -> tuple[dict[str, Any], str | None]:
    """The published ``llm`` and ``legacy_pin`` of one role (contract §3/§5).

    The ONE function both ``GET /agents`` (list) and ``GET /agents/{key}``
    (detail) call, so the two reads can never disagree:

    - ``legacy_pin``: the old ``model`` text, only when the role has no
      ``llm`` provider/model of its own AND the pin cannot be translated.
    - ``llm``: the stored object, or the D1 translation of the legacy pin;
      an untranslatable pin leaves the four ``null``.

    The transition field ``model`` (the raw text) stays on the record; it is
    published separately.
    """
    stored: dict[str, Any] = dict(
        getattr(record, "llm", None)
        or {
            "provider": None,
            "model": None,
            "effort": None,
            "thinking": None,
        }
    )
    has_llm_model = _llm_has_model(stored)
    pin = record.model if record.model and not has_llm_model else None
    if pin is None:
        return stored, None
    translated = _translated_legacy_llm(pin, stored, settings)
    if _llm_has_model(translated):
        # Contract §5: a pin that translates carries no `legacy_pin` text; the
        # UI only shows that field (and asks for another model) when the pin
        # cannot be translated.
        return translated, None
    return translated, pin


def _agent_item(record: AgentRecord, settings=None) -> dict[str, Any]:
    """Detail shape of one role (without skills/tools).

    Contract §3: adds the stored ``llm`` object (four fields, all-null when
    never saved), the ``legacy_pin`` (the old ``model`` text when the role
    never saved an ``llm``) and the computed ``model_route``. The transition
    field ``model`` stays. ``model_route`` is filled by :func:`_model_route_for`
    in the route.

    Contract §5: a legacy pin that translates (D1) is translated on read --
    ``llm`` shows the translated provider/model/effort; an untranslatable one
    keeps the four null and the text in ``legacy_pin``.
    """
    published_llm, legacy_pin = _published_model_fields(record, settings)
    return {
        "key": record.key,
        "name": record.name,
        "description": record.description,
        "system_prompt": record.system_prompt,
        "model": record.model,
        "llm": published_llm,
        "legacy_pin": legacy_pin,
        "enabled": record.enabled,
        "version": record.version,
        "updated_at": record.updated_at,
    }


def _translated_legacy_llm(legacy_pin: str, stored_llm: dict[str, Any], settings=None) -> dict[str, Any]:
    """``llm`` for a role with only a legacy pin: the D1 translation (§5).

    A pin is *translatable* when the D1 table gives it a provider: the result
    carries that ``provider``/``model`` (even when the provider is not
    configured -- ``model_route.usable`` is false with its reason, the pin is
    not lost). When the pin cannot be translated (no D1 row: unknown prefix
    with no own base_url, or a pin without ``/``) the four fields stay null
    and the caller publishes the original text as ``legacy_pin``.
    Effort/thinking saved in the role's ``llm`` object (the role could have
    set them before pinning) win over the pin's own fields.
    """
    from pwnproxy.ai.llm.config import load_llm_config
    from pwnproxy.services.agents.model_routing import route_legacy_pin

    settings = settings if settings is not None else load_llm_config()
    try:
        route = route_legacy_pin(legacy_pin, settings)
    except Exception:  # noqa: BLE001 - defensive: malformed pin stays untranslated
        route = None
    empty = {"provider": None, "model": None, "effort": None, "thinking": None}
    if route is None or route.provider is None:
        return {
            **empty,
            "effort": stored_llm.get("effort"),
            "thinking": stored_llm.get("thinking"),
        }
    return {
        "provider": route.provider,
        "model": route.model,
        "effort": stored_llm.get("effort") if stored_llm.get("effort") is not None else route.effort,
        "thinking": stored_llm.get("thinking"),
    }


def _llm_has_model(llm: dict[str, Any]) -> bool:
    return bool(llm.get("provider") or llm.get("model"))


def _model_route_for(request: Request, record: AgentRecord, defaults_llm: dict[str, str | None]):
    """Compute ``model_route`` (contract §3) for one role, offline.

    Uses the SAME function the specialist loop/orchestrator use
    (:func:`~pwnproxy.ai.llm.model_catalog`-backed
    :func:`~pwnproxy.services.agents.model_routing.build_model_route`), so what
    the Web paints is what the loop will send.
    """
    from pwnproxy.ai.llm.config import load_llm_config
    from pwnproxy.services.agents.model_routing import build_model_route, normalize_llm

    catalog = _catalog_of(request)
    route = build_model_route(
        llm=normalize_llm(record.llm),
        legacy_pin=record.model if record.model and not _llm_has_model(record.llm or {}) else None,
        defaults=normalize_llm(defaults_llm),
        settings=load_llm_config(),
        catalog=catalog,
    )
    return route.as_dict()


def _catalog_of(request: Request):
    """The app's model catalog (test override when present, else process one)."""
    from pwnproxy.ai.llm.model_catalog import ModelCatalog, default_catalog

    override = getattr(request.app.state, "model_catalog", None)
    if isinstance(override, ModelCatalog):
        return override
    return default_catalog()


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


async def _agent_detail(
    storage: AgentsStorage,
    record: AgentRecord,
    request: Request | None = None,
) -> dict[str, Any]:
    """``{...agent, skills, tools}`` (D13 detail shape) plus ``model_route`` §3."""
    skills = await storage.list_skills(record.key)
    tools = await storage.list_tools(record.key)
    detail = {**_agent_item(record), "skills": [_skill_item(s) for s in skills], "tools": tools}
    if request is not None:
        defaults_llm = await storage.get_agent_llm_defaults()
        detail["model_route"] = _model_route_for(request, record, defaults_llm)
    return detail


async def _require_agent(storage: AgentsStorage, key: str) -> AgentRecord:
    """The role under *key*, else ``404``."""
    record = await storage.get_agent(key)
    if record is None:
        raise HTTPException(status_code=404, detail=f"No agent with key {key!r}")
    return record


# ── Catalog reads ────────────────────────────────────────────────────────────


@router.get("")
async def list_agents(request: Request):
    """Every role with its tool count (D13). Any token may read.

    Contract §3: each entry also carries ``llm``, ``legacy_pin`` and
    ``model_route`` (computed by the same resolution the loop uses).
    """
    storage = _resolve_agents_storage(request)
    configurable = _configurable_tool_names()
    defaults_llm = await storage.get_agent_llm_defaults()
    items = []
    for record in await storage.list_agents():
        # Same helper as the detail route (§3): list and detail must publish
        # the same `llm`, `legacy_pin` and `model_route` for one role.
        llm, legacy_pin = _published_model_fields(record)
        item = {
            "key": record.key,
            "name": record.name,
            "enabled": record.enabled,
            "model": record.model,
            "llm": llm,
            "legacy_pin": legacy_pin,
            "version": record.version,
            "tools_count": _counted_tools(await storage.list_tools(record.key), configurable),
            "model_route": _model_route_for(request, record, defaults_llm),
        }
        items.append(item)
    return {"data": items}


@router.get("/{key}")
async def get_agent(request: Request, key: str):
    """One role with its skills and tool grants (D13); ``404`` if unknown."""
    storage = _resolve_agents_storage(request)
    return await _agent_detail(storage, await _require_agent(storage, key), request)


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


# ── Compare and restore (contract role-versions-api v2) ──────────────────────


def _parse_version_token(value: str | None, *, allow_current: bool) -> int | None:
    """``from``/``to`` query values: a positive integer, or ``current``."""
    if value is None or (allow_current and value == "current"):
        return None
    if not value.isdigit() or int(value) <= 0:
        raise HTTPException(
            status_code=422,
            detail={"reason": "invalid_version", "message": f"invalid version {value!r}"},
        )
    return int(value)


async def _version_state(storage: AgentsStorage, key: str, version: int) -> Any:
    """The normalized state of one stored snapshot; ``404`` when missing."""
    from pwnproxy.services.agents.versions import state_from_snapshot

    record = await storage.get_version(key, version)
    if record is None:
        raise HTTPException(
            status_code=404, detail={"reason": "version_not_found", "message": f"No version {version}"}
        )
    try:
        snapshot = json.loads(record.snapshot)
    except (ValueError, TypeError) as exc:  # pragma: no cover - corrupt row
        raise HTTPException(status_code=404, detail=f"No version {version}") from exc
    return state_from_snapshot(snapshot if isinstance(snapshot, dict) else {})


async def _validate_restored_version(
    request: Request, storage: AgentsStorage, key: str, version: int
) -> None:
    """Validate the content of version *version* as if it were a ``PUT`` body.

    Contract §2: "El contenido pasa por la misma validación que ``PUT``. Si ya
    no la cumple, ``422`` y no se escribe nada."  A missing version is left for
    the storage to answer ``404``; everything else here raises ``_Contract422``
    (the contract dict detail) or a plain 422.
    """
    from pwnproxy.services.agents.versions import state_from_snapshot

    record = await storage.get_version(key, version)
    if record is None:
        return
    try:
        snapshot = json.loads(record.snapshot)
    except (ValueError, TypeError):
        return
    state = state_from_snapshot(snapshot if isinstance(snapshot, dict) else {})
    # Fields: the same caps/shape the PUT body model enforces.
    try:
        _role_validation.check_utf8_size("system_prompt", state.system_prompt, _role_validation.MAX_SYSTEM_PROMPT_BYTES)
        _role_validation.validated_model(state.model)
    except ValueError as exc:
        raise _Contract422(
            {"reason": "invalid_value", "field": "model", "message": str(exc)}
        ) from None
    if state.name == "":
        raise _Contract422(
            {"reason": "invalid_value", "field": "name", "message": "name is required"}
        )
    # Skills: count cap and per-skill byte cap from D11.
    if len(state.skills) > _role_validation.MAX_SKILLS_PER_ROLE:
        raise HTTPException(status_code=422, detail=_role_validation.SKILL_CAP_DETAIL)
    for skill in state.skills:
        try:
            _role_validation.check_utf8_size("content", skill["content"], _role_validation.MAX_SKILL_BYTES)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from None
    # llm: the contract §3 validation, as a PUT body would carry it.
    try:
        llm_body = LlmBody.model_validate(dict(state.llm))
    except (ValidationError, ValueError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    await _validated_llm_body(request, llm_body)
    # Tools: the same known set and the same external ceiling as PUT /{key}/tools.
    # A version that grants ``allow`` to a tool now capped at ``ask`` (web_search,
    # an untrusted MCP server) no longer passes the PUT validation: 422, nothing
    # written.  Tools that simply vanished from the registry are left to the
    # restore's skipped_tools rule; the ceiling only judges a grant that is
    # still applicable (a tool the registry knows).
    known = _known_tool_names(request)
    for tool, mode in state.tools.items():
        if tool not in known:
            continue
        detail = _role_validation.tool_grants_violation(tool, mode, ceiling=_external_tool_ceiling)
        if detail is not None:
            raise HTTPException(status_code=422, detail=detail)


@router.get("/{key}/versions/diff")
async def diff_agent_versions(request: Request, key: str):
    """Compare two versions of a role (contract §1); any token may read.

    ``from`` is a version number, ``to`` a number or ``current`` (default).
    ``state`` always identifies the role's CURRENT content, whatever ``to``
    is, so it is what the Web sends back when it calls restore.  The root
    ``restorable`` is computed against the current role too: it answers "would
    restoring ``from`` change anything right now?".
    """
    from pwnproxy.services.agents.versions import diff_states, restore_plan, state_hash

    storage = _resolve_agents_storage(request)
    record = await _require_agent(storage, key)
    from_param = request.query_params.get("from")
    to_param = request.query_params.get("to", "current")
    from_version = _parse_version_token(from_param, allow_current=False)
    if from_version is None:
        raise HTTPException(
            status_code=422,
            detail={"reason": "invalid_version", "message": "from is required"},
        )
    to_version = _parse_version_token(to_param, allow_current=True)
    current_state = await storage.live_state(key)
    assert current_state is not None  # _require_agent already proved it exists
    from_state = await _version_state(storage, key, from_version)
    to_state = (
        current_state
        if to_version is None
        else await _version_state(storage, key, to_version)
    )
    known = _known_tool_names(request)
    diff = diff_states(
        from_state,
        to_state,
        current=current_state,
        known_tools=known,
        ceiling=_external_tool_ceiling,
        from_label=str(from_version),
        to_label="current" if to_version is None else str(to_version),
    )
    plan = restore_plan(
        from_state,
        current_state,
        known_tools=known,
        ceiling=_external_tool_ceiling,
    )
    return {
        "key": key,
        "from": from_version,
        "to": "current" if to_version is None else to_version,
        "current_version": record.version,
        "identical": diff.identical,
        "state": state_hash(current_state),
        "restorable": plan.restorable,
        "fields": [entry.as_dict() for entry in diff.fields],
        "skills": [entry.as_dict() for entry in diff.skills],
        "tools": [entry.as_dict() for entry in diff.tools],
    }


@router.post("/{key}/versions/{version}/restore")
async def restore_agent_version(
    request: Request,
    key: str,
    version: int,
    body: RestoreRequest,
    _shape: None = Depends(_prevalidated_body(RestoreRequest)),
    _full: None = Depends(require_scope("full")),
):
    """Restore a role to the content of one version (contract §2).

    ``expected_state`` is the ``state`` the caller sampled when comparing; if
    anything of the role changed since (skills and tool grants included),
    ``409 role_changed`` and nothing is written.  The storage does the whole
    restore in one transaction: it saves the content being replaced as its own
    version when that was not already the last photo (``saved_current_as``),
    refuses ``409 nothing_to_restore`` when nothing would change, and returns
    the fresh role detail plus ``restored_from``, ``tools_changed`` and
    ``skipped_tools``.
    """
    from pwnproxy.services.agents.storage import (
        NothingToRestoreError,
        RoleChangedError,
        VersionNotFoundError,
    )

    storage = _resolve_agents_storage(request)
    await _require_agent(storage, key)
    # Contract §2: the content being restored goes through the same validation
    # as ``PUT`` -- if the old version no longer passes it, 422 and nothing is
    # written.  Checked before the storage touches anything.
    await _validate_restored_version(request, storage, key, version)
    try:
        result = await storage.restore_version(
            key,
            version,
            expected_state=body.expected_state,
            known_tools=_known_tool_names(request),
            ceiling=_role_validation.external_tool_ceiling,
            created_by=getattr(request.state, "scope", None) or "full",
        )
    except VersionNotFoundError as exc:
        raise HTTPException(
            status_code=404,
            detail={"reason": "version_not_found", "message": str(exc)},
        ) from exc
    except RoleChangedError as exc:
        raise HTTPException(
            status_code=409,
            detail={"reason": "role_changed", "message": str(exc)},
        ) from exc
    except NothingToRestoreError as exc:
        raise HTTPException(
            status_code=409,
            detail={"reason": "nothing_to_restore", "message": str(exc)},
        ) from exc
    detail = await _agent_detail(storage, await _require_agent(storage, key), request)
    detail.update(
        {
            "restored_from": result.restored_from,
            "saved_current_as": result.saved_current_as,
            "tools_changed": [entry.as_dict() for entry in result.tools_changed],
            "skipped_tools": list(result.skipped_tools),
        }
    )
    return detail


# ── Role creation ────────────────────────────────────────────────────────────


@router.post("", status_code=201)
async def create_agent_route(
    request: Request,
    body: AgentCreateRequest,
    _shape: None = Depends(_prevalidated_body(AgentCreateRequest, post=_llm_capability_post)),
    _full: None = Depends(require_scope("full")),
):
    """Create a role in the catalog (``201`` with its detail).

    ``409`` when *key* already exists -- checked up front so the caller
    gets a clean conflict instead of a raw primary-key failure from the
    insert-only :meth:`AgentsStorage.create_agent`. ``llm`` (contract §3)
    omitted means the four fields in ``null``; sent, it is validated with
    the same rules as ``PUT`` (contract 422s, ``unsupported_value`` checked
    offline against the model catalog).
    """
    storage = _resolve_agents_storage(request)
    llm_write = await _validated_llm_body(request, body.llm)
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
        llm=llm_write.as_dict() if llm_write is not None else None,
    )
    return await _agent_detail(storage, await _require_agent(storage, body.key), request)


# ── Role edit (PUT bumps the version, D11) ───────────────────────────────────


async def _validated_llm_body(request: Request, llm: LlmBody | None) -> Any:
    """Apply contract §3 to a body's ``llm``: shape, conflict, capabilities.

    Returns the validated :class:`~pwnproxy.services.agents.llm_validation.LlmWrite`
    or ``None`` when the body carried no ``llm`` (an update keeps the stored
    one; a create stores all-null). ``unsupported_value`` is checked offline
    against the model catalog (``unknown`` never blocks; an unconfigured
    provider or an unlisted model still saves, ``model_route`` warns).
    """
    from pwnproxy.ai.llm.config import load_llm_config
    from pwnproxy.services.agents.llm_validation import (
        LlmViolation,
        check_capabilities,
        validate_llm_write,
    )

    if llm is None:
        return None
    raw = llm.model_dump()
    try:
        write = validate_llm_write(raw, allow_legacy_model=True)
    except LlmViolation as exc:
        raise _Contract422(exc.detail()) from None
    except ValueError as exc:
        raise _Contract422(
            {"reason": "invalid_value", "field": "llm", "message": str(exc)}
        ) from None
    violation = check_capabilities(
        write, catalog=_catalog_of(request), settings=load_llm_config()
    )
    if violation is not None:
        raise _Contract422(violation.detail())
    return write


@router.put("/{key}")
async def update_agent(
    request: Request,
    key: str,
    body: AgentUpdateRequest,
    _shape: None = Depends(_prevalidated_body(AgentUpdateRequest, post=_llm_capability_post)),
    _full: None = Depends(require_scope("full")),
):
    """Edit a role's fields, then bump its version (D13, D11).

    The bump runs AFTER the edit is applied -- the order
    :meth:`AgentsStorage.bump_version` mandates -- so the recorded
    snapshot is the new state. Answers the refreshed detail, whose
    ``version`` is the new one. ``404`` for an unknown role.

    ``llm`` (contract §3) replaces the stored object whole; omitted, the
    model is untouched (``model`` on its own keeps working for the old UI).
    """
    storage = _resolve_agents_storage(request)
    await _require_agent(storage, key)
    llm_write = await _validated_llm_body(request, body.llm)
    fields = body.model_fields_set
    try:
        await storage.update_agent(
            key,
            name=body.name if "name" in fields else None,
            description=body.description if "description" in fields else None,
            system_prompt=body.system_prompt if "system_prompt" in fields else None,
            model=body.model if "model" in fields else UNSET,
            llm=llm_write.as_dict() if llm_write is not None else UNSET,
            enabled=body.enabled if "enabled" in fields else None,
            bump=True,
            created_by=getattr(request.state, "scope", None) or "full",
        )
    except AgentNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return await _agent_detail(storage, await _require_agent(storage, key), request)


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
    if len(await storage.list_skills(key)) >= _role_validation.MAX_SKILLS_PER_ROLE:
        raise HTTPException(status_code=409, detail=_role_validation.SKILL_CAP_DETAIL)
    record = await storage.add_skill(
        key,
        body.name,
        body.content,
        position=body.position,
        bump=True,
        created_by=getattr(request.state, "scope", None) or "full",
    )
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
        bump=True,
        created_by=getattr(request.state, "scope", None) or "full",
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
    if not await storage.delete_skill(
        key,
        skill_id,
        bump=True,
        created_by=getattr(request.state, "scope", None) or "full",
    ):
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
    """Replace the given tool grants of a role (D13): one transaction, one
    version if anything changed (contract §0). Every tool must exist in the
    real registry (D6, ``422`` otherwise) and every mode already validated
    against ``VALID_TOOL_MODES`` by the body model. ``404`` for an unknown
    role."""
    storage = _resolve_agents_storage(request)
    await _require_agent(storage, key)
    known = _known_tool_names(request)
    ceiling = _external_tool_ceiling
    for grant in body:
        detail = _role_validation.tool_grants_violation(
            grant.tool, grant.mode, known=known, ceiling=ceiling
        )
        if detail is not None:
            # ``None`` means the entry is a valid grant: a known tool and, for
            # ``allow``, a tool whose ceiling is ``allow`` (D12/D13: web_search
            # and an untrusted MCP server cap at ``ask``).  Every entry is
            # checked BEFORE writing, so a refused request changes nothing.
            raise HTTPException(status_code=422, detail=detail)
    await storage.set_tools(
        key,
        [(grant.tool, grant.mode) for grant in body],
        bump=True,
        created_by=getattr(request.state, "scope", None) or "full",
    )
    return {"key": key, "tools": await storage.list_tools(key)}
