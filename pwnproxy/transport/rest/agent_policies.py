"""REST surface of the pwnagent hardening policies: ``/api/v1/agents/policies``.

Policies are data rows in the global ``agents.db`` (``agent_policies``, next
to the role catalog -- see :mod:`pwnproxy.services.pwnagent.permissions`):
``{role?, tool?, host_glob?, method?, except_methods?, effect, reason,
enabled}`` with ``effect`` in ``ask`` / ``ask_person`` / ``deny``. They only
ever HARDEN a call: a policy can never allow what the role denies.

Five routes; reads accept any token, writes need ``full`` (the same token
split as the role catalog). Error order, same as the siblings: body ``422``
(a malformed body beats the scope error) -> scope ``403`` -> ``404`` unknown
policy id. A body with **no filter at all** (no role, tool, host_glob, method
or except_methods) is ``422``, and so is ``effect: allow``. ``tool`` must be a
real tool of the registry and ``role`` a role of the catalog (``422`` naming
the value) -- a policy that names something that never matches would make the
author believe the target is protected.

``except_methods`` (design D8) is a NON-EMPTY list of HTTP method tokens,
exclusive with ``method``; it covers every call whose method is not in the
list or cannot be determined. ``ask_person`` always asks a person, even in an
autonomous run (the loop receives ``decision="ask"`` with
``requires_person=True``).

The storage shares the role catalog's engine (``app.state.agents_storage``):
policies live in the SAME ``agents.db`` file, never in a second one.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, model_validator

from pwnproxy.services.pwnagent.permissions import (
    AgentPoliciesStorage,
    AgentPolicyRecord,
    PolicyInput,
    PolicyValidationError,
    validate_policy,
)
from pwnproxy.transport.rest.agents import (
    _UNKNOWN_TOOL_DETAIL,
    _known_tool_names,
    _prevalidated_body,
    _resolve_agents_storage,
)
from pwnproxy.transport.rest.auth import require_scope

router = APIRouter(prefix="/api/v1/agents/policies", tags=["agents"])

_UNKNOWN_ROLE_DETAIL = "Unknown role"


# ── Request body ─────────────────────────────────────────────────────────────


class PolicyRequest(BaseModel):
    """Body of ``POST`` and of ``PUT /{id}`` (a full replace).

    Only the shape lives here (types and lengths); every rule -- at least one
    filter, ``effect`` in ``ask``/``deny``, the ``method`` token, the
    ``host_glob`` being host-only -- is enforced in
    :func:`~pwnproxy.services.pwnagent.permissions.validate_policy`, so the
    REST layer, the service and the tests read the same rules once. The model
    validator calls that SAME function so a bad body is ``422`` before the
    scope dependency runs (``_prevalidated_body`` validates the model).
    """

    model_config = ConfigDict(extra="forbid")

    role: str | None = Field(default=None, max_length=60)
    tool: str | None = Field(default=None, max_length=120)
    host_glob: str | None = Field(default=None, max_length=253)
    method: str | None = Field(default=None, max_length=16)
    #: Design D8: every method EXCEPT these (non-empty, exclusive with
    #: ``method``). Each item is validated like ``method``.
    except_methods: list[str] | None = Field(default=None)
    effect: str = Field(default="deny")
    reason: str = Field(default="", max_length=500)
    enabled: bool = True

    @model_validator(mode="after")
    def _check_policy_rules(self) -> PolicyRequest:
        try:
            validate_policy(
                role=self.role,
                tool=self.tool,
                host_glob=self.host_glob,
                method=self.method,
                except_methods=self.except_methods,
                effect=self.effect,
                reason=self.reason,
                enabled=self.enabled,
            )
        except PolicyValidationError as exc:
            raise ValueError(str(exc)) from None
        return self


def _policy_input(body: PolicyRequest) -> PolicyInput:
    """Turn a validated request body into the storage-layer ``PolicyInput``."""
    try:
        return validate_policy(
            role=body.role,
            tool=body.tool,
            host_glob=body.host_glob,
            method=body.method,
            except_methods=body.except_methods,
            effect=body.effect,
            reason=body.reason,
            enabled=body.enabled,
        )
    except PolicyValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None


# ── Shared dependencies ──────────────────────────────────────────────────────


def _resolve_policies_storage(request: Request) -> AgentPoliciesStorage:
    """The policies storage, over the role catalog's own engine.

    Uses the engine of ``_resolve_agents_storage`` (``app.state.agents_storage``
    when wired, a cached default otherwise) so the ``agent_policies`` table is
    created in the SAME ``agents.db`` as the role catalog -- never in a second
    file. A re-resolve is cheap and idempotent; the storage is cached per
    engine on ``app.state``.
    """
    agents_storage = _resolve_agents_storage(request)
    engine = agents_storage.engine
    storage = getattr(request.app.state, "agent_policies_storage", None)
    if storage is None or storage.engine is not engine:
        storage = AgentPoliciesStorage(engine)
        request.app.state.agent_policies_storage = storage
    return storage


def _policy_item(record: AgentPolicyRecord) -> dict[str, Any]:
    """Published shape of one policy row."""
    return record.as_dict()


async def _require_policy(storage: AgentPoliciesStorage, policy_id: int) -> AgentPolicyRecord:
    record = await storage.get_policy(policy_id)
    if record is None:
        raise HTTPException(status_code=404, detail=f"No policy with id {policy_id}")
    return record


async def _validate_references(request: Request, body: PolicyRequest) -> None:
    """``422`` when ``tool`` is not a registry tool or ``role`` is not a role."""
    if body.tool is not None and body.tool.strip():
        tool = body.tool.strip()
        if tool not in _known_tool_names(request):
            raise HTTPException(status_code=422, detail=f"{_UNKNOWN_TOOL_DETAIL}: {tool!r}")
    if body.role is not None and body.role.strip():
        role = body.role.strip()
        if await _resolve_agents_storage(request).get_agent(role) is None:
            raise HTTPException(status_code=422, detail=f"{_UNKNOWN_ROLE_DETAIL}: {role!r}")


# ── Routes ───────────────────────────────────────────────────────────────────


@router.get("")
async def list_policies(request: Request):
    """Every hardening policy, ordered by id. Any token may read."""
    storage = _resolve_policies_storage(request)
    rows = await storage.list_policies()
    return {"data": [_policy_item(row) for row in rows]}


@router.post("", status_code=201)
async def create_policy_route(
    request: Request,
    body: PolicyRequest,
    _shape: None = Depends(_prevalidated_body(PolicyRequest)),
    _full: None = Depends(require_scope("full")),
):
    """Create one hardening policy (``201`` with the stored row)."""
    policy = _policy_input(body)
    await _validate_references(request, body)
    storage = _resolve_policies_storage(request)
    record = await storage.create_policy(policy)
    return _policy_item(record)


@router.get("/{policy_id}")
async def get_policy(request: Request, policy_id: int):
    """One policy by id; ``404`` if unknown. Any token may read."""
    storage = _resolve_policies_storage(request)
    return _policy_item(await _require_policy(storage, policy_id))


@router.put("/{policy_id}")
async def update_policy_route(
    request: Request,
    policy_id: int,
    body: PolicyRequest,
    _shape: None = Depends(_prevalidated_body(PolicyRequest)),
    _full: None = Depends(require_scope("full")),
):
    """Replace one policy; ``404`` if unknown, ``200`` with the stored row."""
    policy = _policy_input(body)
    await _validate_references(request, body)
    storage = _resolve_policies_storage(request)
    record = await storage.update_policy(policy_id, policy)
    if record is None:
        raise HTTPException(status_code=404, detail=f"No policy with id {policy_id}")
    return _policy_item(record)


@router.delete("/{policy_id}", status_code=204)
async def delete_policy_route(
    request: Request,
    policy_id: int,
    _full: None = Depends(require_scope("full")),
):
    """Delete one policy; ``404`` if unknown, ``204`` when removed."""
    storage = _resolve_policies_storage(request)
    if not await storage.delete_policy(policy_id):
        raise HTTPException(status_code=404, detail=f"No policy with id {policy_id}")
    return None


__all__ = [
    "PolicyRequest",
    "router",
]
