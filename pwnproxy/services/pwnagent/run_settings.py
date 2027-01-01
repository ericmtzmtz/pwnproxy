"""The mode and limits a PwnAgent run keeps as its own copy, resolved at launch.

A run freezes the mode and the five limits when it is opened: a later change
of the saved defaults never reaches a run that already exists. This module is
the single resolver used by every launcher (``POST /pwnagent/kick`` and the
scheduled kick), so they cannot disagree.

Precedence, per field:

1. the value the caller sent explicitly (a kick body), validated;
2. the value saved with ``AgentsStorage.get_run_limits()`` (``agents.db``),
   validated -- a hand-edited row that is no longer valid falls back to the
   factory value instead of failing the launch;
3. the factory value (:func:`~pwnproxy.services.pwnagent.run_limits.default_limits`
   and :func:`~pwnproxy.services.pwnagent.run_limits.default_mode`).

``None`` given explicitly is a value the caller wrote: a ``mode`` of ``null``,
or a ``limits`` key mapped to ``null``, raises
:class:`~pwnproxy.services.pwnagent.run_limits.LimitViolation` (the sentinel
:data:`UNSET` is what means "not given"). An unknown key in ``limits`` also
raises. The returned mapping always carries exactly the five catalogue keys.

A missing agents storage (``None``, e.g. a session-less test) means the factory
values.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from pwnproxy.services.pwnagent.run_limits import (
    LIMITS,
    LIMITS_BY_KEY,
    LimitViolation,
    default_limits,
    default_mode,
    validate_mode,
    validate_value,
)

#: Sentinel for "the caller did not send this field" (``None`` is a value).
UNSET: Any = object()


def _validated_mode(raw: Any) -> str | None:
    """*raw* as a valid mode id, or ``None`` when it is not one.

    A malformed saved mode (a hand-edited row) must not break the launch, so
    the default read path uses this quieter check; the explicit path calls
    :func:`validate_mode` and raises.
    """
    try:
        return validate_mode(raw)
    except LimitViolation:
        return None


def _validated_value(key: str, raw: Any) -> float | int | None:
    """*raw* as a valid value for *key*, or ``None`` when it is not one."""
    spec = LIMITS_BY_KEY[key]
    try:
        return validate_value(spec, raw)
    except LimitViolation:
        return None


def _explicit_limits(limits: Mapping[str, Any]) -> dict[str, float | int]:
    """Validate the ``limits`` a launch body sent explicitly.

    Every key must be in the catalogue and every value a valid number
    (``null`` included: it is refused, not "restore default").
    """
    values: dict[str, float | int] = {}
    for key, raw in limits.items():
        spec = LIMITS_BY_KEY.get(key)
        if spec is None:
            raise LimitViolation(f"limits.{key}", f"Unknown limit {key!r}")
        if raw is None:
            raise LimitViolation(
                f"limits.{key}",
                f"{key} must be a number between {spec.minimum} and {spec.maximum} {spec.unit}",
            )
        values[key] = validate_value(spec, raw)
    return values


async def resolve_run_settings(
    agents_storage: Any,
    *,
    mode: Any = UNSET,
    limits: Any = UNSET,
) -> tuple[str, dict[str, float | int]]:
    """The ``(mode, limits)`` a new run keeps, resolved field by field.

    Args:
        agents_storage: The global role-catalog storage (``agents.db``), or
            ``None`` for factory values.
        mode: Explicit mode id, or :data:`UNSET` to read the saved default.
        limits: Explicit mapping of limit key to value (only the keys given
            override), or :data:`UNSET` to read the saved defaults.

    Returns:
        ``(mode, limits)`` where ``limits`` carries all five catalogue keys.

    Raises:
        LimitViolation: An explicit value that is ``null``, an unknown key,
            an unknown mode or an out-of-range number.
    """
    explicit_mode: str | None = None
    if mode is not UNSET:
        explicit_mode = validate_mode(mode)

    explicit_values: dict[str, float | int] = {}
    if limits is not UNSET:
        if not isinstance(limits, Mapping):
            raise LimitViolation("limits", "limits must be an object of limit key to number")
        explicit_values = _explicit_limits(limits)

    factory = default_limits()
    saved_mode: str | None = None
    saved_limits: dict[str, float | int] = {}
    if agents_storage is not None:
        stored = await agents_storage.get_run_limits()
        saved_mode = _validated_mode(stored.get("mode"))
        raw_saved_limits = stored.get("limits") or {}
        if isinstance(raw_saved_limits, Mapping):
            for key, raw in raw_saved_limits.items():
                if key not in LIMITS_BY_KEY:
                    continue
                value = _validated_value(key, raw)
                if value is not None:
                    saved_limits[key] = value

    resolved_mode = (
        explicit_mode
        if explicit_mode is not None
        else (saved_mode if saved_mode is not None else default_mode())
    )
    resolved_limits: dict[str, float | int] = {}
    for spec in LIMITS:
        if spec.key in explicit_values:
            resolved_limits[spec.key] = explicit_values[spec.key]
        elif spec.key in saved_limits:
            resolved_limits[spec.key] = saved_limits[spec.key]
        else:
            resolved_limits[spec.key] = factory[spec.key]
    return resolved_mode, resolved_limits


__all__ = ["UNSET", "resolve_run_settings"]
