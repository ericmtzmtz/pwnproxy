"""REST surface of the external tools (contract ``external-tools-api.md``).

Two routes under ``/api/v1/pwnagent/external-tools``:

- ``GET  ""``                any token; reports what is in memory only (never
                             starts or queries a server);
- ``POST "/accept"``         full token; accepts one tool's current fingerprint
                             (``200`` / ``404`` / ``409``), idempotent.

There is deliberately NO route that creates or edits an MCP server: the
servers live only in ``[pwnagent.mcp_servers.<name>]`` of ``config.toml``
(D12). Accepting a fingerprint gives no role any permission — that is
``PUT /api/v1/agents/{key}/tools``.
"""

from __future__ import annotations

import logging
from collections.abc import Mapping
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field

from pwnproxy.services.pwnagent.external_config import load_external_config
from pwnproxy.transport.rest.agents import _prevalidated_body
from pwnproxy.transport.rest.auth import require_scope

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1/pwnagent/external-tools", tags=["pwnagent"])


class AcceptBody(BaseModel):
    """Body of ``POST /accept``: which tool and which fingerprint was reviewed."""

    model_config = ConfigDict(extra="forbid")

    tool: str = Field(min_length=1, max_length=200)
    fingerprint: str = Field(min_length=1, max_length=128)


def _manager(request: Request) -> Any:
    """The process's :class:`McpManager`, or ``None`` when nothing is declared."""
    return getattr(request.app.state, "mcp_manager", None)


def _acceptances(request: Request) -> Any:
    """The :class:`AcceptanceStore` the manager holds (``app.state`` first)."""
    store = getattr(request.app.state, "acceptance_store", None)
    if store is not None:
        return store
    manager = _manager(request)
    if manager is not None:
        return getattr(manager, "_acceptances", None)
    return None


def _web_search_item() -> dict[str, Any]:
    """The ``web_search`` block of the GET answer (memory only)."""
    external = load_external_config()
    config = external.web_search
    if config.configured:
        return {"configured": True, "provider": config.provider, "reason": None}
    return {
        "configured": False,
        "provider": config.provider or None,
        "reason": (None if config.provider else "no provider configured"),
    }


def _status_for(remote: Any, accepted: set[str]) -> str:
    """``accepted`` / ``new`` / ``changed`` of one remote tool (contract §1)."""
    if remote.fingerprint in accepted:
        return "accepted"
    return "changed" if accepted else "new"


def _unmanaged_reason() -> str:
    """Why a declared server has no manager behind it in this process.

    Two cases, each with its own wording:

    - the optional ``mcp`` SDK is not installed (``sdk_available()`` false);
    - the server was declared in ``config.toml`` AFTER pwnproxy started and the
      manager was built (or never built because nothing was declared at boot):
      a restart is needed to read it.
    """
    from pwnproxy.services.pwnagent.mcp_client import (
        MCP_SDK_MISSING,
        sdk_available,
    )

    if not sdk_available():
        return MCP_SDK_MISSING
    return "restart pwnproxy to load a server added to config.toml after start"


@router.get("")
async def list_external_tools(request: Request) -> dict[str, Any]:
    """Report the external surface from what is already in memory (contract §1).

    Any token. Never starts or queries a server: a server that is still
    starting reads ``available: false, reason: "starting"``. A declared server
    with no manager behind it says why (SDK missing, or the config was edited
    after start and a restart is needed) instead of reporting "starting"
    forever.
    """
    external = load_external_config()
    manager = _manager(request)
    acceptances = _acceptances(request)
    servers_out: list[dict[str, Any]] = []
    configured = external.mcp_servers
    seen: set[str] = set()
    if manager is not None:
        for name, server in manager.tools.items():
            seen.add(name)
            servers_out.append(await _server_item(name, server, configured, acceptances))
    # A server declared in config but not yet in the manager's map: say why.
    reason = _unmanaged_reason()
    for name, server_config in configured.items():
        if name in seen:
            continue
        servers_out.append(
            {
                "name": name,
                "available": False,
                "reason": reason,
                "trusted": bool(server_config.trusted),
                "tools": [],
            }
        )
    return {
        "web_search": _web_search_item(),
        "servers": servers_out,
        "max_calls_per_task": external.max_external_calls_per_task,
    }


async def _server_item(
    name: str,
    server: Any,
    configured: Mapping[str, Any],
    acceptances: Any,
) -> dict[str, Any]:
    """One server row of the GET answer (tools carry their status)."""
    config = configured.get(name)
    trusted = bool(config.trusted) if config is not None else False
    tools_out: list[dict[str, Any]] = []
    for remote in server.tools:
        accepted: set[str] = set()
        if acceptances is not None:
            accepted = await acceptances.accepted_fingerprints(remote.full_name)
        status = _status_for(remote, accepted)
        tools_out.append(
            {
                "tool": remote.full_name,
                "description": remote.description,
                "fingerprint": remote.fingerprint,
                "status": status,
                "max_mode": "allow" if trusted else "ask",
            }
        )
    return {
        "name": name,
        "available": bool(server.available),
        "reason": server.reason,
        "trusted": trusted,
        "tools": tools_out,
    }


@router.post("/accept")
async def accept_external_tool(
    request: Request,
    _shape: None = Depends(_prevalidated_body(AcceptBody)),
    _full: None = Depends(require_scope("full")),
) -> dict[str, Any]:
    """Accept one tool's current fingerprint (contract §2).

    Responses: ``200`` with the ``tools`` element already ``status: "accepted"``
    (repeating it is the same), ``404`` when the tool or its server is not
    available, ``409`` when the fingerprint is no longer the current one.
    """
    body = AcceptBody.model_validate(await request.json())
    manager = _manager(request)
    acceptances = _acceptances(request)
    if manager is None or acceptances is None:
        raise HTTPException(status_code=404, detail="external MCP tool not found")
    parts = body.tool.split(".")
    if len(parts) != 3 or parts[0] != "mcp" or not parts[1] or not parts[2]:
        raise HTTPException(status_code=404, detail="external MCP tool not found")
    _prefix, server_name, remote_name = parts
    server = manager.tools.get(server_name)
    if server is None or not server.available:
        raise HTTPException(status_code=404, detail="external MCP tool not found")
    remote = next((t for t in server.tools if t.name == remote_name), None)
    if remote is None:
        raise HTTPException(status_code=404, detail="external MCP tool not found")
    if remote.fingerprint != body.fingerprint:
        raise HTTPException(
            status_code=409,
            detail="fingerprint is not the current one; read the tool again and review it",
        )
    # ``McpManager.accept`` is the ONE place that persists and offers the tool,
    # and it persists the REVIEWED fingerprint: it re-checks the tool's
    # current fingerprint and persists/offers only if it still matches (a
    # listing that moved between the check above and the write answers 409,
    # nothing persisted).
    updated = await manager.accept(server_name, remote_name, fingerprint=body.fingerprint)
    if updated is None:
        raise HTTPException(
            status_code=409,
            detail="fingerprint is not the current one; read the tool again and review it",
        )
    config = load_external_config().mcp_servers.get(server_name)
    trusted = bool(config.trusted) if config is not None else False
    logger.info("external tool %s accepted", remote.full_name)
    return {
        "tool": remote.full_name,
        "description": remote.description,
        "fingerprint": remote.fingerprint,
        "status": "accepted",
        "max_mode": "allow" if trusted else "ask",
    }
