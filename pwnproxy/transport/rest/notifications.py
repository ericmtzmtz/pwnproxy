"""REST surface of pwnagent notifications (D10; ``contracts/notifications-api.md``).

Three routes under ``/api/v1/pwnagent/notifications``:

- ``GET /settings`` (any token): the configuration with every secret folded to
  ``{"set": true|false}``. Never returns a token or a webhook URL, not even part
  of one.
- ``PATCH /settings`` (token ``full``; ``agent`` gets ``403``): a partial, atomic
  update; absent fields keep their stored value, ``null`` clears a secret,
  ``""`` is ``422``. The answer is the shape of ``GET``.
- ``POST /test`` (token ``full``): sends one trial notification through every
  active channel (or the one named in the body) and answers per channel.
  ``429`` with ``Retry-After`` when repeated too fast.

The validation error of a field (``422``) names the field and never repeats the
submitted value: that value is the secret. FastAPI's own ``422`` would echo the
body back in ``detail[].input`` -- the request models below declare
``extra="forbid"`` and a custom exception handler in this module redacts any
``input`` that could carry a secret before the response leaves.
"""

from __future__ import annotations

import logging
import time
from dataclasses import replace
from typing import Any

from fastapi import APIRouter, Body, Depends, HTTPException, Request
from fastapi.exception_handlers import (
    request_validation_exception_handler,
)
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict

from pwnproxy.services.pwnagent.notification_settings import (
    CHANNEL_NAMES,
    NotificationSettings,
    NotificationSettingsError,
    read_settings,
    save_patch,
    settings_payload,
)
from pwnproxy.services.pwnagent.notifications import (
    Notifier,
    build_body,
)
from pwnproxy.transport.rest.auth import require_scope

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1/pwnagent", tags=["pwnagent"])

#: One trial message per this many seconds, per process (task 5.4).
_TEST_MIN_INTERVAL_S = 1.0

#: Fixed answer when the test route is called too fast.
_RATE_LIMITED_DETAIL = "Too many notification tests; wait a second and try again"

#: Prefix of the three notification routes; the 422 redaction applies only here.
NOTIFICATIONS_PREFIX = "/api/v1/pwnagent/notifications/"


class NotificationSettingsPatch(BaseModel):
    """Body of ``PATCH /settings``: absent fields keep their stored value.

    ``extra="forbid"`` so an unknown key is a ``422`` naming that key instead of
    being silently dropped; every field is optional so a partial patch is valid.
    The nested channel objects are validated field by field in
    :mod:`pwnproxy.services.pwnagent.notification_settings`, which is where the
    field-name errors and the secret rules live.
    """

    model_config = ConfigDict(extra="forbid")

    enabled: bool | None = None
    include_details: bool | None = None
    events: dict[str, bool] | None = None
    channels: dict[str, dict[str, Any]] | None = None


class NotificationTestRequest(BaseModel):
    """Body of ``POST /test``: optionally name one channel."""

    model_config = ConfigDict(extra="forbid")

    channel: str | None = None


def _last_test_epoch() -> float:
    """Module-level last-test timestamp, reset-able by tests."""
    return getattr(router, "_notifications_last_test", 0.0)


def _set_last_test_epoch(value: float) -> None:
    setattr(router, "_notifications_last_test", value)  # noqa: B010 - test hook


def _rate_limit_gate(now: float | None = None) -> float:
    """Raise ``429`` (with ``Retry-After``) when a test was sent too recently.

    Returns:
        The wait, in seconds, before the next test is allowed.
    """
    current = time.monotonic() if now is None else now
    previous = _last_test_epoch()
    if previous and current - previous < _TEST_MIN_INTERVAL_S:
        wait = max(0.0, _TEST_MIN_INTERVAL_S - (current - previous))
        raise HTTPException(
            status_code=429,
            detail=_RATE_LIMITED_DETAIL,
            headers={"Retry-After": str(int(wait) + 1)},
        )
    _set_last_test_epoch(current)
    return _TEST_MIN_INTERVAL_S


def _empty_patch(body: NotificationSettingsPatch) -> dict[str, Any]:
    """The submitted fields only (absent keys stay absent = keep the value)."""
    raw = body.model_dump(exclude_unset=True)
    return {key: value for key, value in raw.items() if value is not None}


@router.get("/notifications/settings")
async def get_settings() -> dict[str, Any]:
    """The stored notification settings, with every secret as ``{"set": bool}``.

    Any token may read (the contract says so) and the auth middleware already
    gates every route; no secret ever leaves because the shape comes from
    :func:`settings_payload`, which only reports presence.
    """
    settings = await read_settings()
    return settings_payload(settings)


@router.patch("/notifications/settings")
async def patch_settings(
    body: NotificationSettingsPatch,
    _full: None = Depends(require_scope("full")),
) -> dict[str, Any]:
    """Apply a partial, atomic update to the notification settings.

    One invalid field rejects the whole patch with ``422`` naming the field and
    never echoing the sent value; nothing is stored in that case. With the
    ``agent`` token the route answers ``403`` before the body is looked at.
    """
    patch = _empty_patch(body)
    try:
        saved = await save_patch(patch)
    except NotificationSettingsError as exc:
        raise HTTPException(status_code=422, detail=exc.detail()) from None
    logger.info(
        "notification settings updated (enabled=%s, channels=%s)",
        saved.enabled,
        ",".join(name for name in CHANNEL_NAMES if saved.channels[name].enabled) or "none",
    )
    return settings_payload(saved)


@router.post("/notifications/test")
async def test_notifications(
    body: NotificationTestRequest | None = Body(default=None),
    _full: None = Depends(require_scope("full")),
) -> dict[str, Any]:
    """Send one trial notification through the active channels (D10).

    ``403`` for an ``agent`` token, ``429`` with ``Retry-After`` when called too
    fast. The configuration is global, so no active session is required
    (contract section 3 names none). With ``channel`` the named channel is
    tested even when it is switched off; without it, every active channel is.
    Each result is ``{channel, ok, error}`` -- never a secret. Uses the STORED
    settings (save first, then test).
    """
    _rate_limit_gate()
    settings = await read_settings()
    wanted = body.channel if body is not None else None
    if wanted is not None and wanted not in CHANNEL_NAMES:
        raise HTTPException(
            status_code=422,
            detail={
                "reason": "unknown_channel",
                "field": "channel",
                "message": "Unknown channel",
            },
        )
    names = [wanted] if wanted is not None else [
        name for name in CHANNEL_NAMES if settings.channels[name].enabled
    ]
    notifier = Notifier()
    try:
        results: list[dict[str, Any]] = []
        for name in names:
            channel = settings.channels[name]
            ready, reason = channel.ready()
            if not ready:
                results.append({"channel": name, "ok": False, "error": reason})
                continue
            settings_for_channel = _with_single_channel(settings, name)
            body_model = build_body(
                settings_for_channel, event_type="run_closed", event_id="test"
            )
            body_model = replace(body_model, is_test=True)
            result = await notifier.send_single(
                settings_for_channel.channels[name], body_model, settings_for_channel
            )
            error = None if result.ok else settings.redact(result.error or "send failed")
            results.append({"channel": name, "ok": bool(result.ok), "error": error})
    finally:
        await notifier.aclose()
    return {"results": results}


def _with_single_channel(
    settings: NotificationSettings, name: str
) -> NotificationSettings:
    """*settings* forced to send through *name* only (for the test route)."""
    channels = dict(settings.channels)
    channels[name] = replace(channels[name], enabled=True)
    return replace(settings, enabled=True, channels=channels)


# ── 422 must never echo a secret ─────────────────────────────────────────────


async def notification_request_validation_error(
    request: Request, exc: Exception
) -> JSONResponse:
    """Turn a notifications request-body ``422`` into a ``422`` that redacts secrets.

    Only the notifications routes are affected: every other route keeps
    FastAPI's own ``422`` (they never carry a secret in a request body), so for
    any other path this delegates to :func:`fastapi.exception_handlers.request_validation_exception_handler`.
    For this prefix the pydantic ``detail`` list loses every ``input`` entry
    (``contracts/notifications-api.md`` section 4) -- a value from a
    notification request is never safe to echo, whatever field it belonged to.
    The detail of our own validation (``{"reason", "field", "message"}``) never
    contains a value either.
    """
    if not request.url.path.startswith(NOTIFICATIONS_PREFIX):
        return await request_validation_exception_handler(request, exc)  # type: ignore[arg-type]
    errors = _validation_errors(exc)
    safe: list[dict[str, Any]] = []
    for error in errors:
        safe.append({key: value for key, value in error.items() if key != "input"})
    return JSONResponse(status_code=422, content={"detail": safe})


def _validation_errors(exc: Exception) -> list[dict[str, Any]]:
    """The pydantic error list of *exc*, or ``[]`` when it has none."""
    detail = getattr(exc, "errors", None)
    if not callable(detail):
        return []
    raw = detail()
    if not isinstance(raw, list):
        return []
    return [error for error in raw if isinstance(error, dict)]


__all__ = [
    "NotificationSettingsPatch",
    "NotificationTestRequest",
    "notification_request_validation_error",
    "router",
]
