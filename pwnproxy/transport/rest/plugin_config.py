"""HTTP routes for a plugin's configuration (schema, settings, collections, actions).

Eight routes under ``/api/v1/plugins/{name}``, all of them behind the local API
token, that publish nothing of their own: the schema comes from the plugin, the
values are validated by ``plugins/core/config_schema.py`` and the write is done
by the plugin through ``plugins/core/config_service.py``. This module is only the
transport: request bodies, response shapes, error codes and the **scope matrix**.

Two rules shape it:

* **The scope is enforced here, not in the service** (design D8). A token with
  scope ``agent`` (the MCP) reads anything but may not write a declared ``secret``
  field nor run an action that requires ``full``. The decision depends on the
  body and on the schema, so a ``Depends(require_scope("full"))`` does not fit:
  the same route accepts ``agent`` without secrets and refuses it with secrets.
* **The ``403`` comes before any validation.** The secret keys are looked up in
  the body *before* the service validates the values, so an ``agent`` write that
  carries a secret is refused without a ``422`` that could describe it. The
  exceptions are the body with **nothing to write** (``values`` empty and no
  extra top-level keys to name) and an action body carrying keys outside
  ``parameters``: both are refused with a ``422`` first, because there is no
  (valid) field for the scope matrix to look at.

The scope comes from ``request.state.scope`` (set by the auth middleware) and an
absent scope is treated as insufficient: this module fails closed.
"""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Mapping, Sequence
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, ConfigDict, Field

from pwnproxy.plugins.core.config_schema import (
    SECRET_WRITE_REQUIRES_FULL_DETAIL,
    ActionSpec,
    FieldSpec,
    PluginValidationError,
    SchemaViolation,
    action_scope,
    secret_keys,
)
from pwnproxy.plugins.core.config_service import (
    PluginConfigError,
    PluginConfigService,
    error_response,
)
from pwnproxy.shared.api_token import SCOPE_FULL
from pwnproxy.transport.rest.auth import FORBIDDEN_SCOPE_DETAIL, WWW_AUTHENTICATE

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1/plugins", tags=["plugin-config"])

# --------------------------------------------------------------------- models


class PluginSchemaResponse(BaseModel):
    """What the plugin declares: settings, collections and actions."""

    plugin: str
    schema_version: int
    settings: list[dict[str, Any]] = Field(default_factory=list)
    collections: list[dict[str, Any]] = Field(default_factory=list)
    actions: list[dict[str, Any]] = Field(default_factory=list)


class PluginSettingsResponse(BaseModel):
    """Settings rendered as ``{"value": …}`` / ``{"set": bool}`` (never a secret).

    A stored value that no longer fits the schema is repaired on read (see
    ``config_schema.render_values``): its entry then carries the declared
    default plus a ``warning``, or only the ``warning`` when no default is
    declared.
    """

    plugin: str
    schema_version: int
    values: dict[str, dict[str, Any]] = Field(default_factory=dict)


class PluginItemResponse(BaseModel):
    """One collection item: its id plus the same ``value``/``set`` shape."""

    id: str
    values: dict[str, dict[str, Any]] = Field(default_factory=dict)


class PluginCollectionResponse(BaseModel):
    """A whole collection, with ``max_items`` so a client can show ``n/max``."""

    plugin: str
    collection: str
    schema_version: int
    max_items: int
    items: list[PluginItemResponse] = Field(default_factory=list)


class PluginActionResponse(BaseModel):
    """Outcome of an action: inline (``200``) or via the task store (``202``)."""

    plugin: str
    action: str
    status: str
    task_id: str | None = None
    result: Any = None


class ValuesPayload(BaseModel):
    """Body of a settings or collection write.

    ``values`` is deliberately an untyped mapping: the schema of the plugin —not
    pydantic— decides whether a key is valid, and the transport has to be able to
    look at the keys *before* any validation runs (scope rule).

    Extra top-level keys are **kept** (``extra="allow"``) instead of dropped: a
    body like ``{"label": "x"}`` —the fields sent one level too high— is
    otherwise silently discarded, the write becomes empty and the route answers
    ``200`` without writing or auditing anything. :func:`_reject_empty_write`
    names those keys in its ``422`` (names only, never values) so the client sees
    what went wrong instead of a "success" that changed nothing.
    """

    model_config = ConfigDict(extra="allow")

    values: dict[str, Any] = Field(default_factory=dict)

    @property
    def top_level_keys(self) -> list[str]:
        """Names of the extra top-level keys, sorted (never their values)."""
        return sorted(str(key) for key in (self.model_extra or {}))


class ParametersPayload(BaseModel):
    """Body of an action call; same reasoning as :class:`ValuesPayload`.

    Extra top-level keys are **kept** (``extra="allow"``) instead of dropped: a
    body like ``{"name": "x"}`` —the parameters sent one level too high— is
    otherwise silently discarded, the action receives ``{}`` and either answers
    a misleading ``422`` about a missing required parameter or runs with no
    parameters at all (and audits it). :func:`_reject_stray_top_level_keys`
    names those keys in its ``422`` (names only, never values) before the
    plugin is consulted, so no call happens and no audit line is written.
    """

    model_config = ConfigDict(extra="allow")

    parameters: dict[str, Any] = Field(default_factory=dict)

    @property
    def top_level_keys(self) -> list[str]:
        """Names of the extra top-level keys, sorted (never their values)."""
        return sorted(str(key) for key in (self.model_extra or {}))


#: ``responses`` blocks, one per group of routes, so ``/docs`` says what fails.
_NOT_FOUND = {404: {"description": "The plugin, the collection or the action is not declared"}}
_CANNOT_SERVE = {
    409: {
        "description": (
            "The plugin cannot serve this now: broken package, invalid schema, "
            "full collection, or an action on a plugin that is not loaded"
        )
    }
}
_READ_ERRORS = {**_NOT_FOUND, **_CANNOT_SERVE}
_FORBIDDEN = {
    403: {"description": "The token's scope cannot write secrets or run this action"}
}
_VALIDATION = {
    422: {
        "description": (
            "The values break the declared schema, or the body carries nothing "
            "to write (`values` empty or the fields sent outside `values`): "
            "`detail` is `{\"field\": …, \"message\": …}` and a write with "
            "nothing to write is refused before the plugin is called and leaves "
            "no audit line"
        )
    }
}
_WRITE_ERRORS = {**_READ_ERRORS, **_FORBIDDEN, **_VALIDATION}
_ACTION_ERRORS = {
    **_WRITE_ERRORS,
    503: {"description": "No task store in this process for a long-running action"},
}

#: Message of the ``422`` for a body that has nothing to write.
NOTHING_TO_CHANGE = 'Nothing to change: send the fields to write inside "values".'

#: Same message when the fields arrived at the top level instead of inside
#: ``values``; the names are appended (never their values).
NOTHING_TO_CHANGE_TOP_LEVEL = (
    'Nothing to change: send the fields to write inside "values" '
    "(received at the top level: {keys})."
)

#: Message of the ``422`` for an action body carrying keys outside
#: ``parameters``; the names are appended (never their values).
UNEXPECTED_TOP_LEVEL_KEYS = (
    'Unexpected top-level keys: send the action parameters inside '
    '"parameters" (received at the top level: {keys}).'
)


# --------------------------------------------------------------- write guard


def _reject_empty_write(payload: ValuesPayload, *, require_extras: bool = False) -> None:
    """Refuse a write whose body has nothing to write, before touching the plugin.

    A ``PATCH`` that carries no value would otherwise reach the plugin with ``{}``
    and answer ``200``: the plugin writes nothing, the audit line says
    ``changed=[]`` and the client believes it saved. The check runs **first** in
    the route — before the schema is read and before the scope matrix — so a
    refused body neither calls the plugin nor leaves an audit line.

    Args:
        payload: The body of the write.
        require_extras: ``True`` for a create, where an empty ``values`` is a
            legal body (the plugin's schema decides whether every field is
            optional, and its own ``422`` is the documented answer); the refusal
            then only applies to the clearly-wrong body that sends the fields at
            the top level.

    Raises:
        HTTPException: ``422`` with ``field`` ``values`` and the contract's
            message, naming the extra top-level keys when there were any.
    """
    if payload.values:
        return
    extras = payload.top_level_keys
    if not extras and require_extras:
        return
    message = (
        NOTHING_TO_CHANGE_TOP_LEVEL.format(keys=", ".join(extras))
        if extras
        else NOTHING_TO_CHANGE
    )
    raise HTTPException(status_code=422, detail={"field": "values", "message": message})


def _reject_stray_top_level_keys(payload: ParametersPayload) -> None:
    """Refuse an action body carrying keys outside ``parameters``, before the plugin.

    An empty ``parameters`` is a legal body (an action may declare no
    parameter, and a missing required one is the schema's own ``422``), so —
    unlike :func:`_reject_empty_write` — only the stray keys are refused, and
    any stray key refuses the call even alongside a well-formed ``parameters``.
    The check runs **first** in the route, before the schema is read, so a
    refused body neither calls the plugin nor leaves an audit line.

    Args:
        payload: The body of the action call.

    Raises:
        HTTPException: ``422`` with ``field`` ``parameters`` and the contract's
            message, naming the extra top-level keys (never their values).
    """
    extras = payload.top_level_keys
    if extras:
        raise HTTPException(
            status_code=422,
            detail={
                "field": "parameters",
                "message": UNEXPECTED_TOP_LEVEL_KEYS.format(keys=", ".join(extras)),
            },
        )


# ----------------------------------------------------------------- dependency


def get_config_service(request: Request) -> PluginConfigService:
    """Build the configuration service for ``request`` from ``app.state``.

    Args:
        request: The incoming request.

    Returns:
        A service over the process' plugin loader, task store and event bus. The
        loader is required (``503`` otherwise, the same criterion ``POST
        /plugins/{name}/toggle`` uses); the store and the bus are optional —
        only a long action needs the first one and only the audit trail the
        second one.

    Raises:
        HTTPException: ``503`` when the process has no plugin loader.
    """
    loader = getattr(request.app.state, "plugin_loader", None)
    if loader is None:
        raise HTTPException(status_code=503, detail="plugin_loader not available")
    manager = getattr(request.app.state, "session_manager", None)
    store = getattr(manager, "task_store", None) if manager is not None else getattr(request.app.state, "task_store", None)
    return PluginConfigService(
        loader, task_store=store, hook_bus=getattr(request.app.state, "hook_bus", None)
    )


# -------------------------------------------------------------- scope matrix


def _scope(request: Request) -> str:
    """Return the scope of the token that authenticated ``request``.

    ``""`` when the middleware did not set one: an unknown scope is treated as
    insufficient by both checks below (fail closed).
    """
    return str(getattr(request.state, "scope", "") or "")


def _forbidden(detail: str) -> HTTPException:
    """Build the ``403`` of the scope matrix (same challenge header as auth)."""
    return HTTPException(
        status_code=403, detail=detail, headers={"WWW-Authenticate": WWW_AUTHENTICATE}
    )


def _check_secret_scope(
    request: Request, fields: Sequence[FieldSpec], values: Mapping[str, Any]
) -> None:
    """Refuse an ``agent`` write that carries a declared secret field.

    Runs **before** the service validates the body: with an ``agent`` token the
    request is rejected without looking at the values, so no ``422`` can describe
    a secret. The message is the specific one from ``config_schema`` — not the
    generic scope body — because the schema is public (the field *is* secret) and
    "use the Web UI or the CLI" is the fix the client needs.

    Args:
        request: Incoming request (its ``state.scope`` is the caller's scope).
        fields: Declared fields of the object being written.
        values: Whatever the body carried.

    Raises:
        HTTPException: ``403`` with ``SECRET_WRITE_REQUIRES_FULL_DETAIL``.
    """
    if secret_keys(fields, values) and _scope(request) != SCOPE_FULL:
        raise _forbidden(SECRET_WRITE_REQUIRES_FULL_DETAIL)


def _check_action_scope(request: Request, spec: ActionSpec) -> None:
    """Refuse an action that requires ``full`` when the token is ``agent``.

    Args:
        request: Incoming request (its ``state.scope`` is the caller's scope).
        spec: The declared action.

    Raises:
        HTTPException: ``403`` with the generic ``FORBIDDEN_SCOPE_DETAIL`` — the
            specific secret message would be misleading here, no field is being
            written.
    """
    if action_scope(spec) == SCOPE_FULL and _scope(request) != SCOPE_FULL:
        raise _forbidden(FORBIDDEN_SCOPE_DETAIL)


# ---------------------------------------------------------------- translation


async def _call(name: str, operation: Awaitable[Any]) -> Any:
    """Await a service call, translating its errors to the contract's codes.

    The mapping itself lives in ``config_service.error_response`` (one site); this
    wrapper only turns it into an ``HTTPException``. Anything the plugin raised
    that the contract does not know becomes the fixed ``500`` body, with the
    traceback **only** in the log.

    Args:
        name: Plugin name (the ``500`` body quotes it).
        operation: Coroutine of the service.

    Returns:
        Whatever the service returned.
    """
    try:
        return await operation
    except (PluginConfigError, SchemaViolation, PluginValidationError) as exc:
        status_code, detail = error_response(exc, plugin=name)
        raise HTTPException(status_code=status_code, detail=detail) from None
    except Exception:  # boundary: plugin code, never a 500 with a trace in the body
        logger.exception("plugin '%s' failed while handling a configuration request", name)
        raise HTTPException(status_code=500, detail=f"plugin '{name}' failed") from None


# -------------------------------------------------------------------- schema


@router.get(
    "/{name}/schema",
    response_model=PluginSchemaResponse,
    summary="Configuration schema the plugin declares",
    description=(
        "Empty lists when the plugin declares no configuration (a `200`, never a "
        "`404`: clients have one code path). The schema is public and never "
        "contains a secret value."
    ),
    responses=_READ_ERRORS,
)
async def get_plugin_schema(
    name: str, service: PluginConfigService = Depends(get_config_service)
) -> dict[str, Any]:
    """Return the schema of plugin ``name``."""
    return await _call(name, service.schema(name))


# ------------------------------------------------------------------ settings


@router.get(
    "/{name}/settings",
    response_model=PluginSettingsResponse,
    summary="Read the plugin's settings (secrets as `set`/`unset`)",
    responses=_READ_ERRORS,
)
async def get_plugin_settings(
    name: str, service: PluginConfigService = Depends(get_config_service)
) -> dict[str, Any]:
    """Return the settings rendered as ``{"value"}/{"set"}``."""
    return await _call(name, service.read_settings(name))


@router.patch(
    "/{name}/settings",
    response_model=PluginSettingsResponse,
    summary="Write some settings (partial)",
    description=(
        "Only the keys sent are written; a key that is not sent is not touched. "
        "Writing a `secret` field needs a token of scope `full`: with an `agent` "
        "token the answer is `403` **before** the body is validated. A body with "
        "nothing to write (`{\"values\": {}}`, or the fields sent outside "
        "`values`) is a `422`, not a silent `200`: the plugin is not called and "
        "no audit line is written."
    ),
    responses=_WRITE_ERRORS,
)
async def patch_plugin_settings(
    name: str,
    payload: ValuesPayload,
    request: Request,
    service: PluginConfigService = Depends(get_config_service),
) -> dict[str, Any]:
    """Write the settings present in the body and return the settings again."""
    _reject_empty_write(payload)
    declared = await _call(name, service.declared_schema(name))
    _check_secret_scope(request, declared.settings, payload.values)
    return await _call(
        name, service.write_settings(name, payload.values, scope=_scope(request))
    )


# --------------------------------------------------------------- collections


@router.get(
    "/{name}/collections/{collection}",
    response_model=PluginCollectionResponse,
    summary="Read one collection of the plugin",
    responses=_READ_ERRORS,
)
async def get_plugin_collection(
    name: str,
    collection: str,
    service: PluginConfigService = Depends(get_config_service),
) -> dict[str, Any]:
    """Return the items of ``collection`` with their ``max_items``."""
    return await _call(name, service.list_items(name, collection))


@router.post(
    "/{name}/collections/{collection}",
    response_model=PluginItemResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create one item in a collection",
    description=(
        "`409` when the collection already holds `max_items` items (the server "
        "checks it without asking the plugin); the plugin's own rules still "
        "answer `422` with its message. A `secret` field needs scope `full`. An "
        "empty `values` is left to the schema (a field may be optional); the "
        "clearly-wrong body that sends the fields at the top level is a `422` "
        "that names them and calls no plugin."
    ),
    responses=_WRITE_ERRORS,
)
async def post_plugin_collection_item(
    name: str,
    collection: str,
    payload: ValuesPayload,
    request: Request,
    service: PluginConfigService = Depends(get_config_service),
) -> dict[str, Any]:
    """Create one item and return it rendered."""
    _reject_empty_write(payload, require_extras=True)
    declared = await _call(name, service.declared_schema(name))
    spec = declared.collection(collection)
    if spec is not None:  # undeclared: the service answers the documented 404
        _check_secret_scope(request, spec.item, payload.values)
    return await _call(
        name,
        service.create_item(name, collection, payload.values, scope=_scope(request)),
    )


@router.patch(
    "/{name}/collections/{collection}/{item_id}",
    response_model=PluginItemResponse,
    summary="Change some fields of one item (partial)",
    description=(
        "Only the keys sent are written; a key that is not sent is not touched. "
        "A body with nothing to write (`{\"values\": {}}`, or the fields sent "
        "outside `values`) is a `422` that names the extra keys: the plugin is "
        "not called and no audit line is written. A `secret` field needs scope "
        "`full`."
    ),
    responses=_WRITE_ERRORS,
)
async def patch_plugin_collection_item(
    name: str,
    collection: str,
    item_id: str,
    payload: ValuesPayload,
    request: Request,
    service: PluginConfigService = Depends(get_config_service),
) -> dict[str, Any]:
    """Write the fields present in the body and return the item rendered."""
    _reject_empty_write(payload)
    declared = await _call(name, service.declared_schema(name))
    spec = declared.collection(collection)
    if spec is not None:
        _check_secret_scope(request, spec.item, payload.values)
    return await _call(
        name,
        service.update_item(name, collection, item_id, payload.values, scope=_scope(request)),
    )


@router.delete(
    "/{name}/collections/{collection}/{item_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    response_model=None,
    summary="Delete one item",
    responses=_READ_ERRORS,
)
async def delete_plugin_collection_item(
    name: str,
    collection: str,
    item_id: str,
    request: Request,
    service: PluginConfigService = Depends(get_config_service),
) -> None:
    """Delete ``item_id`` from ``collection`` (``404`` when it is already gone)."""
    await _call(name, service.delete_item(name, collection, item_id, scope=_scope(request)))


# ------------------------------------------------------------------- actions


@router.post(
    "/{name}/actions/{action}",
    response_model=PluginActionResponse,
    response_model_exclude_none=True,
    summary="Run one action the plugin declares",
    description=(
        "`200` with the result when the action is short; `202` with a `task_id` "
        "when it declares `long_running` (the result then lands in "
        "`GET /api/v1/tasks/{task_id}`). An action that requires the `full` scope "
        "answers `403` to an `agent` token, and no action runs on a plugin that "
        "is not loaded (`409`). A body carrying keys outside `parameters` is a "
        "`422` that names them: the plugin is not called and no audit line is "
        "written."
    ),
    responses=_ACTION_ERRORS,
)
async def post_plugin_action(
    name: str,
    action: str,
    payload: ParametersPayload,
    request: Request,
    response: Response,
    service: PluginConfigService = Depends(get_config_service),
) -> dict[str, Any]:
    """Run ``action`` and report whether it completed or is running."""
    _reject_stray_top_level_keys(payload)
    declared = await _call(name, service.declared_schema(name))
    spec = declared.action(action)
    if spec is not None:  # undeclared: the service answers the documented 404
        _check_action_scope(request, spec)
    result = await _call(
        name,
        service.run_action(name, action, payload.parameters, scope=_scope(request)),
    )
    if result.get("status") == "running":
        response.status_code = status.HTTP_202_ACCEPTED
    return result


__all__ = [
    "NOTHING_TO_CHANGE",
    "NOTHING_TO_CHANGE_TOP_LEVEL",
    "UNEXPECTED_TOP_LEVEL_KEYS",
    "ParametersPayload",
    "PluginActionResponse",
    "PluginCollectionResponse",
    "PluginItemResponse",
    "PluginSchemaResponse",
    "PluginSettingsResponse",
    "ValuesPayload",
    "get_config_service",
    "router",
]
