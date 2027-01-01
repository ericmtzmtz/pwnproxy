"""The five PwnAgent run limits: one catalogue, one validated read model.

Nothing enforces these values yet: this module is the single place that names
them, their factory values, their bounds and the two modes the UI offers
(``ask_me`` — the factory default, ask before every brake — and ``yolo``), and
that validates what a write may carry.

Factory values
--------------
Four of the five are the constants below. Two are *configurable* through
``[pwnagent]`` in ``config.toml``:

* ``cost_usd`` -> ``max_cost_per_run_usd``
* ``idle_turns`` -> ``max_turns_without_human``

The config value replaces the factory value **only when the user wrote it
explicitly** and it is in range; an out-of-range (or otherwise unusable) value
falls back to the factory value with a log warning. A key that is absent is not
a value: the factory constant stands.

Precedence when a limit is read for the API: the value saved in ``agents.db``
first (:class:`~pwnproxy.services.agents.storage.AgentsStorage`), then this
factory.

Rules
-----
* Only ``cost_usd`` accepts decimals; every other limit is a whole number.
* Booleans are never numbers, and ``NaN``/infinite are refused.
* Every limit has the same value in both modes, so its ``required_in`` lists
  both modes.
"""

from __future__ import annotations

import logging
import math
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Literal

from pwnproxy.services.pwnagent.config import _section
from pwnproxy.shared.config_dir import config_dir as shared_config_dir

logger = logging.getLogger(__name__)

#: Mode ids, in the order the UI shows them. ``ask_me`` is the factory default.
MODE_ASK_ME = "ask_me"
MODE_YOLO = "yolo"
DEFAULT_MODE = MODE_ASK_ME

#: ``(id, label)`` of every mode, in display order.
MODES: tuple[tuple[str, str], ...] = (
    (MODE_ASK_ME, "Ask me"),
    (MODE_YOLO, "YOLO"),
)

#: Every mode id a write may set.
MODE_IDS: frozenset[str] = frozenset(mode_id for mode_id, _ in MODES)

#: Modes in which every limit is required (all of them, in both modes).
REQUIRED_IN: tuple[str, ...] = (MODE_ASK_ME, MODE_YOLO)

#: A limit's value kind: only ``float`` accepts decimals.
Kind = Literal["float", "int"]


@dataclass(frozen=True)
class LimitSpec:
    """One limit of the catalogue: key, label, unit, factory value and bounds."""

    key: str
    label: str
    unit: str
    default: float | int
    minimum: float | int
    maximum: float | int
    kind: Kind
    #: ``[pwnagent]`` key in ``config.toml`` that may replace :attr:`default`
    #: when the user wrote it explicitly, or ``None`` when it is fixed.
    config_key: str | None = None

    def out_of_range(self, value: float | int) -> bool:
        return value < self.minimum or value > self.maximum


#: The five limits, in display order.
LIMITS: tuple[LimitSpec, ...] = (
    LimitSpec(
        key="cost_usd",
        label="Cost",
        unit="usd",
        default=5,
        minimum=0.5,
        maximum=500,
        kind="float",
        config_key="max_cost_per_run_usd",
    ),
    LimitSpec(
        key="duration_s",
        label="Duration",
        unit="seconds",
        default=14400,
        minimum=600,
        maximum=259200,
        kind="int",
    ),
    LimitSpec(
        key="llm_calls",
        label="Model calls",
        unit="calls",
        default=1000,
        minimum=10,
        maximum=50000,
        kind="int",
    ),
    LimitSpec(
        key="requests_per_host",
        label="Requests per host",
        unit="requests",
        default=1000,
        minimum=1,
        maximum=100000,
        kind="int",
    ),
    LimitSpec(
        key="idle_turns",
        label="Turns without progress",
        unit="turns",
        default=5,
        minimum=1,
        maximum=50,
        kind="int",
        config_key="max_turns_without_human",
    ),
)

#: ``key -> spec``, for lookups without scanning the tuple.
LIMITS_BY_KEY: Mapping[str, LimitSpec] = {spec.key: spec for spec in LIMITS}


def _config_override(spec: LimitSpec, section: Mapping[str, Any]) -> float | int:
    """The value ``config.toml`` sets for *spec*, or its factory value.

    Only a key the user wrote explicitly counts. A raw value that is not a
    number of the right kind, is a boolean, is ``NaN``/infinite, or falls
    outside ``[minimum, maximum]`` logs one warning and yields the factory
    value.
    """
    if spec.config_key is None or spec.config_key not in section:
        return spec.default
    raw = section[spec.config_key]
    usable = (
        isinstance(raw, (int, float))
        and not isinstance(raw, bool)
        and math.isfinite(float(raw))
        and not spec.out_of_range(raw)
        and (spec.kind == "float" or float(raw) == int(raw))
    )
    if not usable:
        logger.warning(
            "invalid [pwnagent] %s=%r for limit %s; using factory value %r",
            spec.config_key,
            raw,
            spec.key,
            spec.default,
        )
        return spec.default
    if spec.kind == "int":
        return int(raw)
    return float(raw) if isinstance(raw, float) else raw


def factory_values(config_dir: Any = None) -> dict[str, float | int]:
    """The factory value of every limit, in catalogue order.

    Args:
        config_dir: Folder holding ``config.toml``; ``None`` resolves the
            shared configuration directory (honouring ``PWNPROXY_CONFIG_DIR``).
    """
    section = _section(config_dir or shared_config_dir())
    return {spec.key: _config_override(spec, section) for spec in LIMITS}


def default_mode() -> str:
    """The factory default mode."""
    return DEFAULT_MODE


def default_limits(config_dir: Any = None) -> dict[str, float | int]:
    """Alias of :func:`factory_values` (the factory defaults of every limit)."""
    return factory_values(config_dir)


class LimitViolation(ValueError):
    """A write body that names an unknown field, mode or an out-of-range value.

    ``field`` is the dotted path the caller wrote (``"mode"``,
    ``"limits.cost_usd"``, ``"limits.paused"``); the message names the range
    when the value was out of bounds.
    """

    def __init__(self, field: str, message: str) -> None:
        super().__init__(message)
        self.field = field
        self.message = message


def validate_mode(raw: Any) -> str:
    """Validate one mode id (``422``-ready :class:`LimitViolation` otherwise)."""
    if not isinstance(raw, str) or raw not in MODE_IDS:
        allowed = ", ".join(mode_id for mode_id, _ in MODES)
        raise LimitViolation("mode", f"Unknown mode {raw!r}; expected one of: {allowed}")
    return raw


def validate_value(spec: LimitSpec, raw: Any) -> float | int:
    """Validate one limit value against *spec*'s kind and range."""
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        raise LimitViolation(
            f"limits.{spec.key}",
            f"{spec.key} must be a number between {spec.minimum} and {spec.maximum} {spec.unit}",
        )
    numeric = float(raw)
    if not math.isfinite(numeric):
        raise LimitViolation(
            f"limits.{spec.key}",
            f"{spec.key} must be a finite number between {spec.minimum} "
            f"and {spec.maximum} {spec.unit}",
        )
    if spec.kind == "int" and numeric != int(numeric):
        raise LimitViolation(
            f"limits.{spec.key}",
            f"{spec.key} must be a whole number between {spec.minimum} "
            f"and {spec.maximum} {spec.unit}",
        )
    if spec.out_of_range(numeric):
        raise LimitViolation(
            f"limits.{spec.key}",
            f"{spec.key} must be between {spec.minimum} and {spec.maximum} {spec.unit}",
        )
    # Keep the JSON integer a whole number and a whole-valued cost as written.
    if spec.kind == "int":
        return int(numeric)
    return numeric if isinstance(raw, float) or numeric != int(numeric) else raw


@dataclass(frozen=True)
class LimitPatch:
    """What one write asked to change: a mode, and/or per-key values.

    A limit key mapped to ``None`` restores its factory value; a key that is
    absent from ``values`` is left untouched.
    """

    mode: str | None
    values: Mapping[str, float | int | None]


def validate_patch(data: Any) -> LimitPatch:
    """Validate a ``PUT /limits`` body into a :class:`LimitPatch`.

    Every unknown top-level field, unknown mode, unknown limit key or invalid
    value raises :class:`LimitViolation` naming it; nothing is saved.
    """
    if not isinstance(data, dict):
        raise LimitViolation("body", "Body must be a JSON object")
    unknown = sorted(set(data) - {"mode", "limits"})
    if unknown:
        raise LimitViolation(unknown[0], f"Unknown field {unknown[0]!r}")
    mode = validate_mode(data["mode"]) if "mode" in data else None
    raw_limits = data.get("limits", {})
    if not isinstance(raw_limits, dict):
        raise LimitViolation("limits", "limits must be an object of limit key to number or null")
    values: dict[str, float | int | None] = {}
    for key, raw in raw_limits.items():
        spec = LIMITS_BY_KEY.get(key)
        if spec is None:
            raise LimitViolation(f"limits.{key}", f"Unknown limit {key!r}")
        values[key] = None if raw is None else validate_value(spec, raw)
    return LimitPatch(mode=mode, values=values)


def limit_entries(saved: Mapping[str, float | int], factory: Mapping[str, float | int]) -> list[dict[str, Any]]:
    """The ``limits`` list of the response, in catalogue order."""
    return [
        {
            "key": spec.key,
            "label": spec.label,
            "unit": spec.unit,
            "value": saved.get(spec.key, factory[spec.key]),
            "default": factory[spec.key],
            "min": spec.minimum,
            "max": spec.maximum,
            "required_in": list(REQUIRED_IN),
        }
        for spec in LIMITS
    ]


def modes_entries() -> list[dict[str, str]]:
    """The ``modes`` list of the response: every mode id and label."""
    return [{"id": mode_id, "label": label} for mode_id, label in MODES]


__all__ = [
    "DEFAULT_MODE",
    "LIMITS",
    "LIMITS_BY_KEY",
    "MODE_ASK_ME",
    "MODE_IDS",
    "MODE_YOLO",
    "MODES",
    "REQUIRED_IN",
    "LimitPatch",
    "LimitSpec",
    "LimitViolation",
    "default_limits",
    "default_mode",
    "factory_values",
    "limit_entries",
    "modes_entries",
    "validate_mode",
    "validate_patch",
    "validate_value",
]
