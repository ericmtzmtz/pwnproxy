"""AI providers routes: which providers are configured and the model list each one publishes.

Backs the role model picker (``contracts/role-models-api.md`` §1-2):

- ``GET /api/v1/ai/providers`` — the three providers (``openai``, ``anthropic``,
  ``ollama``) in fixed order, with ``service`` = host[:port], ``configured`` and
  ``reason``. Never touches the network: only config values.
- ``GET /api/v1/ai/providers/{provider}/models?refresh=false`` — the provider's
  model list (cached 10 min in the server), with ``effort``/``thinking``
  ``{support, values}`` per model, ``fetched_at``, ``stale``, ``error`` and
  ``manual_capabilities``. A provider failure is still ``200`` with ``error``;
  only an unknown provider id is ``404``.

Both routes accept **any token** (reads, like the rest of the catalog); the
auth middleware already rejects a request without a token. All logic lives in
:mod:`pwnproxy.ai.llm.model_catalog`.
"""

from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from fastapi.exceptions import RequestValidationError

from pwnproxy.ai.llm.model_catalog import (
    ModelCatalog,
    default_catalog,
    describe_providers,
)

router = APIRouter(prefix="/api/v1/ai", tags=["ai"])

#: ``app.state.model_catalog`` override so tests can install a mock transport.
_CATALOG_STATE_ATTR = "model_catalog"


def _catalog(request: Request) -> ModelCatalog:
    """The catalog of this app: the test override when present, else the process one."""
    override = getattr(request.app.state, _CATALOG_STATE_ATTR, None)
    if isinstance(override, ModelCatalog):
        return override
    return default_catalog()


@router.get(
    "/providers",
    summary="AI providers and whether each one is configured",
    description=(
        "The three providers the role model picker offers, always in this order: "
        "openai (the OpenAI-compatible service of [ai.openai]), anthropic and ollama. "
        "service is host[:port] only — never the full URL, credentials or a key. "
        "Reads config.toml only: no network request."
    ),
)
async def list_providers() -> dict[str, Any]:
    """Return ``{providers: [{id, label, service, configured, reason}]}``."""
    return {"providers": describe_providers()}


@router.get(
    "/providers/{provider}/models",
    summary="Model list published by one provider",
    description=(
        "The provider's own model list, sorted by id and complete (not paginated), "
        "cached for 10 minutes. refresh=true bypasses the cache with a minimum of "
        "10 s between real fetches. A provider failure still answers 200 with "
        "error.reason one of not_configured / unauthorized / unreachable / "
        "unsupported / invalid_response and the last known list (stale: true) or an "
        "empty one. manual_capabilities is always present. 404 when provider is not "
        "one of the three."
    ),
)
async def provider_models(
    provider: str,
    request: Request,
    refresh: bool = False,
) -> dict[str, Any]:
    """Return the model list answer (contract §2) or ``404`` for an unknown provider."""
    catalog = _catalog(request)
    try:
        return await catalog.list_models(provider, refresh=refresh)
    except KeyError:
        raise HTTPException(
            status_code=404, detail=f"Unknown provider '{provider}'"
        ) from None


# ---------------------------------------------------------------------------
# PwnAgent role defaults (contract §4)
# ---------------------------------------------------------------------------


def _agents_storage(request: Request) -> Any:
    """The global role catalog storage (same resolution as ``/api/v1/agents``)."""
    from pwnproxy.services.agents.storage import AgentsStorage, default_agents_engine

    storage = getattr(request.app.state, "agents_storage", None)
    if storage is None:
        storage = AgentsStorage(default_agents_engine())
        request.app.state.agents_storage = storage
    return storage


@router.get(
    "/agent-defaults",
    summary="PwnAgent-wide role model defaults",
    description=(
        "The defaults every PwnAgent role inherits after its own llm: llm is what "
        "was saved from the UI (null = use [ai]); effective is what a role with "
        "everything in Default would get; sources names the winner per field "
        "(agent_default, ai_config or none); usable/reason say whether the "
        "effective provider is configured. Stored in agents.db, never config.toml. "
        "Any token may read."
    ),
)
async def get_agent_defaults(request: Request) -> dict[str, Any]:
    """Return the ``agent-defaults`` object (contract §4)."""
    from pwnproxy.services.agents.model_routing import agent_defaults_from_storage

    storage = _agents_storage(request)
    defaults = await agent_defaults_from_storage(storage, catalog=_catalog(request))
    return defaults.as_dict()


@router.put(
    "/agent-defaults",
    summary="Save the PwnAgent-wide role model defaults",
    description=(
        "Body is the llm object itself: provider, model, effort and thinking, all "
        "four required (null = default). Same 422s as the role write routes "
        "({reason, field, message}) minus conflicting_fields: incomplete_model, "
        "unsupported_value, conflicting_reasoning. Needs a full token; answers the "
        "same body as GET."
    ),
)
async def put_agent_defaults(request: Request) -> dict[str, Any]:
    """Save the ``agent-defaults`` llm (contract §4); ``422`` on rejection."""
    from pwnproxy.services.agents.llm_validation import (
        LlmViolation,
        check_capabilities,
        validate_llm_write,
    )
    from pwnproxy.services.agents.model_routing import agent_defaults_from_storage
    from pwnproxy.transport.rest.auth import require_scope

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
    if not isinstance(data, dict):
        raise RequestValidationError(
            [
                {
                    "type": "model_attributes_type",
                    "loc": ("body",),
                    "msg": "Input should be a valid dictionary or object to extract fields from",
                    "input": data,
                }
            ]
        )
    extra = sorted(set(data) - {"provider", "model", "effort", "thinking"})
    if extra:
        raise RequestValidationError(
            [
                {
                    "type": "extra_forbidden",
                    "loc": ("body", name),
                    "msg": "Extra inputs are not permitted",
                    "input": data.get(name),
                }
                for name in extra
            ]
        )
    try:
        write = validate_llm_write(data, allow_legacy_model=False)
    except LlmViolation as exc:
        # Contract §4: same 422s minus `conflicting_fields`, dict detail.
        raise HTTPException(status_code=422, detail=exc.detail()) from None
    except ValueError as exc:
        raise RequestValidationError(
            [{"type": "value_error", "loc": ("body",), "msg": str(exc), "input": data}]
        ) from None

    # Offline capability check against the model catalog (`unknown` never blocks).
    from pwnproxy.ai.llm.config import load_llm_config

    catalog = _catalog(request)
    violation = check_capabilities(write, catalog=catalog, settings=load_llm_config())
    if violation is not None:
        raise HTTPException(status_code=422, detail=violation.detail())

    # Scope gate last so a body rejection (422) beats the 403, like the role routes.
    require_scope("full")(request=request)

    storage = _agents_storage(request)
    await storage.set_agent_llm_defaults(write.as_dict())
    defaults = await agent_defaults_from_storage(storage, catalog=catalog)
    return defaults.as_dict()


__all__ = ["router"]
