"""REST surface of the five PwnAgent run limits and the run mode.

Two routes under ``/api/v1/pwnagent``:

- ``GET /limits`` — any token. The current mode, the two modes and the five
  limits in catalogue order, each with its effective value (saved, else the
  factory value), the factory default, its bounds and the modes that require
  it.
- ``PUT /limits`` — ``full`` token only. Body ``{"mode"?, "limits"?: {key:
  number | null}}``: only what is sent changes, ``null`` restores the factory
  value of that limit, and the answer is the same body as ``GET``. An invalid
  field (unknown key, unknown mode, out of range, boolean, ``NaN``) answers
  ``422`` naming the field and its range and saves nothing.

Nothing enforces these values yet. Both routes work without an active session:
the limits live in the global ``agents.db`` (``agent_run_limits`` row) and the
factory values come from ``config.toml`` plus the catalogue in
:mod:`pwnproxy.services.pwnagent.run_limits`.
"""

from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from fastapi.exceptions import RequestValidationError

from pwnproxy.services.pwnagent.run_limits import (
    DEFAULT_MODE,
    LimitViolation,
    factory_values,
    limit_entries,
    modes_entries,
    validate_patch,
)
from pwnproxy.transport.rest.auth import require_scope

router = APIRouter(prefix="/api/v1/pwnagent", tags=["pwnagent"])


def _agents_storage(request: Request) -> Any:
    """The global role-catalog storage (``agents.db``), same resolution as ``/api/v1/agents``."""
    from pwnproxy.services.agents.storage import AgentsStorage, default_agents_engine

    storage = getattr(request.app.state, "agents_storage", None)
    if storage is None:
        storage = AgentsStorage(default_agents_engine())
        request.app.state.agents_storage = storage
    return storage


async def _answer(request: Request) -> dict[str, Any]:
    """The GET body: the saved mode/limits over the factory values."""
    storage = _agents_storage(request)
    saved = await storage.get_run_limits()
    factory = factory_values()
    # An unknown saved mode (a hand-edited row) reads as the factory mode.
    saved_mode = saved["mode"]
    mode = saved_mode if saved_mode in {m["id"] for m in modes_entries()} else DEFAULT_MODE
    return {
        "mode": mode,
        "modes": modes_entries(),
        "limits": limit_entries(saved["limits"], factory),
    }


@router.get("/limits")
async def get_limits(request: Request) -> dict[str, Any]:
    """The run limits and mode (any token). Works without an active session."""
    return await _answer(request)


@router.put("/limits")
async def put_limits(request: Request) -> dict[str, Any]:
    """Change the run mode and/or the limits (``full`` token only).

    Only what the body sends changes; ``null`` restores the factory value of
    that limit. ``422`` naming the field and its range for an unknown key or
    mode, a value out of range, a boolean or ``NaN``; an invalid field saves
    nothing.
    """
    raw = await request.body()
    if not raw:
        raise RequestValidationError(
            [{"type": "missing", "loc": ("body",), "msg": "Field required", "input": None}]
        )
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise RequestValidationError(
            [{"type": "json_invalid", "loc": ("body",), "msg": "JSON decode error", "input": None}]
        ) from None
    try:
        patch = validate_patch(data)
    except LimitViolation as exc:
        raise HTTPException(
            status_code=422, detail={"field": exc.field, "message": exc.message}
        ) from None

    # Scope gate after the body check so a 422 beats the 403, like the role routes.
    require_scope("full")(request)

    storage = _agents_storage(request)
    saved = await storage.get_run_limits()
    mode = saved["mode"]
    limits: dict[str, float | int] = dict(saved["limits"])
    if patch.mode is not None:
        mode = patch.mode
    for key, value in patch.values.items():
        if value is None:
            limits.pop(key, None)
        else:
            limits[key] = value
    await storage.set_run_limits({"mode": mode, "limits": limits})
    return await _answer(request)


__all__ = ["router"]
