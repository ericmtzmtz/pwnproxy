"""Role content validation shared by the REST routes and the ``agents`` CLI (8.2).

The API (``pwnproxy.transport.rest.agents``) and ``pwnproxy agents import``
(docs: contract ``role-versions-api.md``) must reject the same things with the
same messages.  Everything they share lives here:

- the D11 caps (prompt bytes, skill bytes, skills per role) and
  :func:`check_utf8_size`;
- :func:`validated_model`, the ``provider/model[#effort]`` shape check (``""
  and ``None`` mean "no pin");
- :func:`validate_role_content`, the whole content check (name, prompt caps,
  model shape, skills caps, the ``llm`` object through
  :func:`~pwnproxy.services.agents.llm_validation.validate_llm_write`).

:class:`RoleValidationError` carries the same ``(status, detail)`` the API
answers, so a caller that is not FastAPI (the CLI) prints the same message the
API would have returned and the routes keep their exact responses.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from typing import Any

from pwnproxy.ai.llm.config import split_model_effort
from pwnproxy.ai.llm.errors import LLMConfigError
from pwnproxy.services.agents.llm_validation import LlmViolation, validate_llm_write

__all__ = [
    "MAX_SKILLS_PER_ROLE",
    "MAX_SKILL_BYTES",
    "MAX_SYSTEM_PROMPT_BYTES",
    "MODE_RANK",
    "SKILL_CAP_DETAIL",
    "UNKNOWN_TOOL_DETAIL",
    "RoleValidationError",
    "ToolCeiling",
    "check_utf8_size",
    "enforce_tool_grant",
    "external_tool_ceiling",
    "tool_grants_violation",
    "validate_role_content",
    "validated_model",
]

#: D11 byte caps for the role prompt and one skill.
MAX_SYSTEM_PROMPT_BYTES = 32 * 1024
MAX_SKILL_BYTES = 16 * 1024
#: D11 cap of skills per role.
MAX_SKILLS_PER_ROLE = 10
SKILL_CAP_DETAIL = "A role carries at most 10 skills"
UNKNOWN_TOOL_DETAIL = "Unknown tool"

_LLM_FIELDS: tuple[str, ...] = ("provider", "model", "effort", "thinking")


class RoleValidationError(ValueError):
    """A role content rejection with the API's ``(status, detail)``.

    ``status`` is 422 for everything today; ``detail`` is exactly what the
    route answers (a contract dict for the ``llm`` reasons, a plain string for
    the D11 caps and the model shape), so the CLI can print the same words.
    """

    def __init__(self, detail: Any, *, status: int = 422) -> None:
        message = detail.get("message") if isinstance(detail, Mapping) else str(detail)
        super().__init__(message)
        self.detail = detail
        self.status = status


def check_utf8_size(field: str, value: str | None, limit: int) -> None:
    """``422``-tier byte cap (D11 sizes are bytes, not characters)."""
    if value is not None and len(value.encode("utf-8")) > limit:
        raise ValueError(f"{field} exceeds {limit} bytes")


#: Tool modes ordered from least to most permissive.  The rank is what the
#: external-tool ceiling compares against (``deny`` < ``ask`` < ``allow``).
MODE_RANK: Mapping[str, int] = {"deny": 0, "ask": 1, "allow": 2}

#: Highest mode a tool's permission may reach.  Called with a tool name, returns
#: ``"allow"``, ``"ask"`` or ``"deny"``; the REST layer supplies the live
#: external ceiling (``web_search`` / untrusted ``mcp.<server>.<tool>`` cap at
#: ``ask``), everything else may reach ``allow``.
ToolCeiling = Callable[[str], str]


def external_tool_ceiling(tool: str) -> str:
    """Highest mode an external tool's permission may reach (D12/D13).

    ``"ask"`` for ``web_search`` (D13: born deny; ask is the most a person can
    grant) and for every ``mcp.<server>.<tool>`` whose server is NOT declared
    ``trusted = true`` in ``config.toml`` (D12: ``allow`` needs the operator's
    trust). ``"allow"`` otherwise (a trusted MCP server, and every closed tool).
    A tool whose server is not declared reads as untrusted by default.  This is
    the ONE ceiling every write path uses: ``PUT /{key}/tools``, the version
    restore, the role import (CLI and REST, through :func:`validate_role_content`)
    and the loop's last line of defence.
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


def tool_grants_violation(
    tool: str,
    mode: str,
    *,
    known: Iterable[str] | None = None,
    ceiling: ToolCeiling | None = None,
) -> str | None:
    """Why ``(tool, mode)`` is not a valid grant, or ``None`` when it is.

    The ONE rule every write path applies (``PUT /{key}/tools``, the role
    import, the version restore): a tool must be in *known* when that set is
    given (``Unknown tool: '...'``), and ``allow`` must not exceed the tool's
    ceiling (*ceiling*, default the external ceiling; a tool capped at ``ask``
    cannot be granted ``allow``).  Returns the exact detail text the API
    answers, so the routes keep their 422 messages and the CLI prints them.
    """
    known_set = set(known) if known is not None else None
    if known_set is not None and tool not in known_set:
        return f"{UNKNOWN_TOOL_DETAIL}: {tool!r}"
    if mode not in MODE_RANK:
        return f"Invalid tool mode {mode!r}"
    limit = (ceiling or external_tool_ceiling)(tool)
    if MODE_RANK.get(mode, 99) > MODE_RANK.get(limit, 0):
        return (
            "allow needs a trusted server (trusted = true in config.toml); "
            f"max mode for {tool!r} is {limit}"
        )
    return None


def enforce_tool_grant(
    tool: str,
    mode: str,
    *,
    known: Iterable[str] | None = None,
    ceiling: ToolCeiling | None = None,
) -> None:
    """Raise :class:`RoleValidationError` when ``(tool, mode)`` is refused."""
    detail = tool_grants_violation(tool, mode, known=known, ceiling=ceiling)
    if detail is not None:
        raise RoleValidationError(detail)


def validated_model(value: str | None) -> str | None:
    """Normalize/validate a role ``model`` pin (D11).

    ``""`` (and ``None``) mean "no pin" -> ``None``. Otherwise the value must
    be ``provider/model`` with an optional ``#effort`` suffix, parsed by
    ``split_model_effort``; the stored form is the normalized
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


def validate_role_content(
    content: Mapping[str, Any],
    *,
    known_tools: Iterable[str] | None = None,
    ceiling: ToolCeiling | None = None,
) -> dict[str, Any]:
    """Validate one role's whole content; return the normalized content.

    *content* is a dict with ``name``, ``description``, ``system_prompt``,
    ``model``, ``llm`` (the four-field object), ``skills`` (``{name, content,
    enabled, position}``) and ``tools`` (``tool -> mode``).  The same checks
    the API body models and the restore path apply, with the API's own errors:

    1. ``name`` is required (``min_length=1`` on every API body);
    2. ``system_prompt`` <= 32 KB;
    3. ``model`` shape via :func:`validated_model`;
    4. each skill content <= 16 KB and at most 10 skills;
    5. the ``llm`` object through
       :func:`~pwnproxy.services.agents.llm_validation.validate_llm_write`
       (``incomplete_model`` / ``conflicting_reasoning`` 422 dicts, unknown
       enum values as the plain shape message);
    6. every tool mode in ``VALID_TOOL_MODES`` and, when *known_tools* is
       given, every tool name in that registry (``Unknown tool: '...'``);
    7. every grant against the external-tool ceiling (:func:`tool_grants_violation`,
       *ceiling* when given, else :func:`external_tool_ceiling`): an ``allow``
       on ``web_search`` or on an untrusted ``mcp.*`` tool is refused exactly
       like ``PUT /{key}/tools`` refuses it.

    Raises:
        RoleValidationError: the first rejection, with the API's ``detail``.
    """
    name = content.get("name")
    if not isinstance(name, str) or name == "":
        raise RoleValidationError(
            {"reason": "invalid_value", "field": "name", "message": "name is required"}
        )
    system_prompt = content.get("system_prompt") or ""
    try:
        check_utf8_size("system_prompt", str(system_prompt), MAX_SYSTEM_PROMPT_BYTES)
        model = validated_model(content.get("model"))
    except ValueError as exc:
        raise RoleValidationError(str(exc)) from None

    skills = content.get("skills") or []
    if len(skills) > MAX_SKILLS_PER_ROLE:
        raise RoleValidationError(SKILL_CAP_DETAIL)
    normalized_skills: list[dict[str, Any]] = []
    for position, skill in enumerate(skills):
        entry = skill if isinstance(skill, Mapping) else {}
        content_text = entry.get("content")
        try:
            check_utf8_size("content", str(content_text or ""), MAX_SKILL_BYTES)
        except ValueError as exc:
            raise RoleValidationError(str(exc)) from None
        normalized_skills.append(
            {
                "name": str(entry.get("name", "")),
                "content": str(content_text or ""),
                "enabled": bool(entry.get("enabled", True)),
                "position": int(entry.get("position", position)),
            }
        )

    raw_llm = content.get("llm")
    llm_input = raw_llm if isinstance(raw_llm, Mapping) else {}
    raw_llm_dict: dict[str, Any] = {field: llm_input.get(field) for field in _LLM_FIELDS}
    try:
        llm_write = validate_llm_write(raw_llm_dict, allow_legacy_model=True)
    except LlmViolation as exc:
        raise RoleValidationError(exc.detail()) from None
    except ValueError as exc:
        raise RoleValidationError(str(exc)) from None

    tools = content.get("tools") or {}
    known = set(known_tools) if known_tools is not None else None
    normalized_tools: dict[str, str] = {}
    if isinstance(tools, Mapping):
        for tool, mode in tools.items():
            detail = tool_grants_violation(
                str(tool), str(mode), known=known, ceiling=ceiling
            )
            if detail is not None:
                raise RoleValidationError(detail)
            normalized_tools[str(tool)] = str(mode)

    return {
        "name": name,
        "description": str(content.get("description") or ""),
        "system_prompt": str(system_prompt),
        "model": model,
        "llm": llm_write.as_dict(),
        "enabled": bool(content.get("enabled", True)),
        "skills": normalized_skills,
        "tools": normalized_tools,
    }
