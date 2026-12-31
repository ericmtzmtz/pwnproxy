"""The ``external`` tool surface exposed to specialist loops (D12/D13).

Builds :class:`~pwnproxy.services.pwnagent.tool_contract.ToolDefinition`
entries of class ``external``:

- ``web_search`` when ``[pwnagent.web_search]`` names a provider;
- one ``mcp.<server>.<tool>`` per accepted tool of each available MCP server.

Both count against ONE per-task ceiling, ``max_external_calls_per_task``
(10 by default), shared between them (D12/D13). The counter lives in the
loop's checkpointed state (``_LoopState.external_calls``), so it survives a
resume of a paused task exactly like ``request_calls`` does.

Arguments: external tools take a raw ``dict[str, Any]`` (``ExternalArgs``) and
validate it against the JSON Schema the server published (``mcp_schema``), or
against the closed web-search args. Everything is refused before the call:
a JSON-Schema violation, an MCP argument naming a host OUTSIDE the active
scope (the project's own gate: a host inside the scope passes, a host outside
it — or anything at all while the scope is off — is refused; the project's gate
``host_outside_scope``), or a detected secret in ANY string leaf of the
arguments (nested objects, values, keys; percent-encoded and uppercase forms
included — see ``host_mentions``). For ``web_search`` the rule is the opposite
one: the query is refused when it names any host the scope knows at all
(in scope, the apex of a ``*.x`` include, an ``out_of_scope`` entry, or a name
written in the scope even with the gate off) or a secret. ``ask`` never
rescues a refused call: the handler refuses on its own, so an approved ``ask``
still reaches the refusal.

The result is third-party data: the loop wraps and caps it as
``<tool_output>``; the handler here sanitizes and caps it the same way the
closed registry does.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from pwnproxy.services.pwnagent.external_config import ExternalConfig
from pwnproxy.services.pwnagent.host_mentions import (
    Exhausted,
    arguments_verdict,
    iter_strings,
    mention_verdict,
)
from pwnproxy.services.pwnagent.mcp_client import McpManager, RemoteTool, ServerTools
from pwnproxy.services.pwnagent.mcp_schema import validate_arguments
from pwnproxy.services.pwnagent.tool_contract import (
    ToolContext,
    ToolDefinition,
    ToolResult,
)
from pwnproxy.services.pwnagent.web_search import (
    MAX_RESULTS,
    ProviderConfig,
    SearchError,
    SearchFn,
    search,
)
from pwnproxy.services.session.manager import ScopeConfig

logger = logging.getLogger(__name__)

#: Name of the built-in web-search tool (D13).
WEB_SEARCH_TOOL = "web_search"

#: Byte cap for one external answer handed to the loop (same as the registry).
MAX_EXTERNAL_RESULT_BYTES = 3800


class ExternalArgs(BaseModel):
    """Raw JSON arguments of an external tool (validated by its own schema).

    The registry's closed tools each carry a pydantic model; an external one
    cannot, because its schema comes from a third-party server (D12). This
    model keeps only what pydantic can promise: a JSON object.
    """

    model_config = ConfigDict(extra="allow")


class WebSearchArgs(BaseModel):
    """Arguments of ``web_search`` (D13): a query and a result cap."""

    model_config = ConfigDict(extra="forbid")

    query: str = Field(min_length=1, max_length=1024, description="Search query text.")
    limit: int = Field(default=MAX_RESULTS, ge=1, le=MAX_RESULTS, description="Max results (<=10).")


def _json_render(payload: Any, *, cap: int = MAX_EXTERNAL_RESULT_BYTES) -> str:
    """Encode an external answer as JSON text, never splitting it."""
    text = json.dumps(payload, ensure_ascii=False, default=str, separators=(",", ":"))
    encoded = text.encode("utf-8")
    if len(encoded) <= cap:
        return text
    preview = encoded[: cap - 64].decode("utf-8", errors="ignore")
    tail = json.dumps({"truncated": True, "preview": preview}, ensure_ascii=False)
    return tail


def _error_result(payload: dict[str, Any]) -> ToolResult:
    return ToolResult(ok=False, content=_json_render(payload))


def _ok_result(payload: dict[str, Any]) -> ToolResult:
    return ToolResult(ok=True, content=_json_render(payload))


def _arguments_forbidden(scope: ScopeConfig, arguments: Any) -> str | None:
    """Refusal message when an argument names an out-of-scope host or a secret.

    D12: the operator's scope gate applies to every host an MCP argument
    names — a host inside the scope passes (the agent is hunting it), a host
    outside it is refused, and a secret is refused always. The tree is walked
    completely: a tree too deep or too big to examine is refused rather than
    sent unexamined (an unread part could carry anything).
    """
    strings = iter_strings(arguments)
    if isinstance(strings, Exhausted):
        return (
            "refused: arguments are nested too deeply or too large to check "
            "against the scope; nothing was sent"
        )
    for text in strings:
        verdict = arguments_verdict(scope, text)
        if verdict.ok:
            continue
        if verdict.reason == "secret_detected":
            return (
                "refused: the arguments appear to carry a secret; an external tool "
                "never receives credentials"
            )
        return (
            "refused: the arguments name a host outside the active scope ('"
            + verdict.host
            + "'); the scope gate blocks it"
        )
    return None


def _build_web_search(
    external: ExternalConfig,
    get_scope: Callable[[], ScopeConfig],
    *,
    search_fn: SearchFn = search,
    transport: Any = None,
) -> ToolDefinition | None:
    """``web_search`` when a provider is configured, else ``None`` (not offered)."""
    config = external.web_search
    if not config.configured:
        return None
    provider = ProviderConfig(
        provider=config.provider,
        base_url=config.base_url,
        api_key_env=config.api_key_env,
    )

    async def handler(ctx: ToolContext, model: BaseModel) -> ToolResult:
        args = WebSearchArgs.model_validate(model)
        scope = get_scope()
        # The refusal runs on the raw query text itself (the query is sent as
        # one string to the provider): a host or secret anywhere in it refuses
        # the call no matter the mode, ask included.
        verdict = mention_verdict(scope, args.query)
        if not verdict.ok:
            message = (
                "refused: the query appears to contain a secret"
                if verdict.reason == "secret_detected"
                else f"refused: the query names a host of the active scope ('{verdict.host}')"
            )
            return _error_result({"status": "refused", "detail": message})
        # NOTE: ``search`` re-runs the same refusal internally, so no path
        # (fresh, resumed, allow, ask-approved) can skip it; this outer check
        # only shapes the tool-level error payload.
        try:
            results = await search_fn(
                provider,
                scope,
                args.query,
                limit=args.limit,
                transport=transport,
            )
        except SearchError as exc:
            return _error_result({"status": "error", "detail": str(exc)})
        return _ok_result(
            {
                "provider": provider.provider,
                "returned": len(results),
                "results": [
                    {"title": item.title, "url": item.url, "snippet": item.snippet}
                    for item in results
                ],
            }
        )

    return ToolDefinition(
        name=WEB_SEARCH_TOOL,
        description=(
            "Search the web for public documentation, CVE or technology details. "
            "Never include a target host or credentials in the query."
        ),
        tool_class="external",
        args_model=WebSearchArgs,
        handler=handler,
        # D13: born deny; ``ask`` is the highest a person can grant (further
        # capped here because an approved ask still refuses a forbidden query).
        max_mode="ask",
    )


def _build_mcp_tool(
    server: ServerTools,
    remote: RemoteTool,
    manager: McpManager,
    get_scope: Callable[[], ScopeConfig],
    *,
    trusted: bool,
) -> ToolDefinition:
    """One ``mcp.<server>.<tool>`` definition over the manager.

    The description is third-party data: it is sanitized and size-capped by the
    manager, but NOT filtered by host name (the model already knows the target
    it was given, so a description that mentions one protects nothing).
    ``max_mode`` is ``ask`` unless the operator marked the server trusted
    (D12: ``allow`` needs ``trusted = true``; without it the ceiling is ask).
    """

    async def handler(ctx: ToolContext, model: BaseModel) -> ToolResult:
        arguments = (
            model.model_dump()
            if isinstance(model, ExternalArgs)
            else (model.model_dump() if isinstance(model, BaseModel) else model)
        )
        if not isinstance(arguments, dict):
            return _error_result({"status": "error", "detail": "arguments must be a JSON object"})
        scope = get_scope()
        schema = remote.schema
        ok, errors = validate_arguments(arguments, schema)
        if not ok:
            return _error_result(
                {"status": "invalid_arguments", "detail": errors[:5]}
            )
        refusal = _arguments_forbidden(scope, arguments)
        if refusal is not None:
            return _error_result({"status": "refused", "detail": refusal})
        # D12 (live re-check): the fingerprint that was accepted is the one
        # the manager verified when this definition was built. The server may
        # have changed its tool since (a fresh listing re-reads it): the
        # current fingerprint must still be accepted, or nothing is called.
        current_ok, reason = await manager.ensure_current(remote.server, remote.name)
        if not current_ok:
            return _error_result(
                {
                    "status": "refused",
                    "detail": (
                        "refused: the tool changed since its fingerprint was accepted ("
                        + (reason or "not accepted")
                        + "); nothing was sent"
                    ),
                }
            )
        called_ok, text = await manager.call(remote.server, remote.name, arguments)
        if not called_ok:
            return _error_result({"status": "error", "detail": text})
        return ToolResult(ok=True, content=text)

    return ToolDefinition(
        name=remote.full_name,
        description=remote.description,
        tool_class="external",
        args_model=ExternalArgs,
        handler=handler,
        max_mode="allow" if trusted else "ask",
        json_schema=remote.schema,
        trusted=trusted,
    )


def build_external_tools(
    external: ExternalConfig,
    *,
    get_scope: Callable[[], ScopeConfig],
    mcp: McpManager | None = None,
    search_fn: SearchFn = search,
    transport: Any = None,
) -> dict[str, ToolDefinition]:
    """Every external tool that may be offered right now.

    Args:
        external: The parsed ``[pwnagent]`` external configuration.
        get_scope: Live scope provider (read per call and per description).
        mcp: The MCP manager (already refreshed); ``None`` when no server.
        search_fn: Injectable web-search call (tests).
        transport: Injectable HTTP transport for the search adapter.

    Returns:
        ``{name: ToolDefinition}`` — ``web_search`` if configured and every
        accepted MCP tool of an available server. A description is third-party
        data and is sanitized and capped by the manager, but is NOT filtered
        by host name: the model already knows the target it was given, so a
        description that mentions one protects nothing.
    """
    tools: dict[str, ToolDefinition] = {}
    web = _build_web_search(external, get_scope, search_fn=search_fn, transport=transport)
    if web is not None:
        tools[web.name] = web
    if mcp is not None:
        for server in mcp.tools.values():
            if not server.available:
                continue
            trusted = external.mcp_servers.get(server.name)
            trusted_flag = bool(trusted and trusted.trusted)
            for remote in server.tools:
                if not remote.offered:
                    continue
                definition = _build_mcp_tool(
                    server, remote, mcp, get_scope, trusted=trusted_flag
                )
                tools[definition.name] = definition
    return tools


__all__ = [
    "MAX_EXTERNAL_RESULT_BYTES",
    "WEB_SEARCH_TOOL",
    "ExternalArgs",
    "WebSearchArgs",
    "build_external_tools",
]
