"""``[pwnagent]`` section in ``~/.pwnproxy/config.toml``: spending brakes (D4, D15).

Unlike :mod:`pwnproxy.ai.triage.config` (which silently falls back on any
problem), an invalid value here is logged at ERROR naming the offending key
and that key alone falls back to its default -- every other key in the
section is still respected. A TOML file that cannot be read or parsed at
all falls back to the full default configuration with one error logged. A
missing file or a missing section is NOT an error: it simply means "use the
defaults", the expected state of a fresh install.

``max_parallel_tasks`` is bounded to 1..3 (D4: a turn dispatches at most
three specialist loops at once); a value outside that range is invalid and
falls back to the default (3) with an error logged, exactly like any other
invalid value.

``max_steps`` is the default LLM step budget for a specialist role with no
entry in the optional ``[pwnagent.max_steps_by_role]`` table; it is never 0
(minimum 1). ``max_steps_by_role`` maps a role-catalog key to an integer
``>= 0`` where ``0`` means "no step limit for this role" (the per-task cost
cap, the request budget, scope and approvals still apply). Built-in role
budgets (:data:`DEFAULT_MAX_STEPS_BY_ROLE`) are merged first and a user entry
overrides only that role; an invalid entry (text, boolean, negative, float)
is logged at ERROR naming ``max_steps_by_role.<role>`` and that role alone
falls back (built-in default when present, else :data:`DEFAULT_MAX_STEPS_IN_LIMIT`).
:func:`resolve_max_steps` is the one pure function that decides a role's
limit.

``max_cost_per_task_usd_by_role`` maps a role-catalog key to a USD cap for one
specialist task (a finite number ``> 0``). Built-in role caps
(:data:`DEFAULT_MAX_COST_PER_TASK_BY_ROLE`) are merged first and a user entry
overrides only that role; an invalid entry is logged at ERROR naming
``max_cost_per_task_usd_by_role.<role>`` and that role alone falls back (its
built-in cap when present, else ``max_cost_per_task_usd``).
:func:`resolve_max_cost_per_task` is the one pure function that decides a
role's cap: a user entry wins as written (even below
``max_cost_per_task_usd``); a factory role with no valid user entry gets the
larger of its built-in cap and ``max_cost_per_task_usd`` (raising the global
cap above 0.30 never silently lowers the reviewer); a role with no entry
uses ``max_cost_per_task_usd``.

``redis_url`` (D16) is the one string key: any string is valid, including
the empty string (the default, meaning "no Redis -- use the in-process
seams"); a non-string value is invalid and falls back to ``""`` like any
other bad value. The URL is validated only as "is a string" here -- whether
Redis answers is the seams' fail-open runtime concern, not config's.

No environment overrides: unlike ``[triage]``/``[ai]`` there is no
``PWNPROXY_PWNAGENT_*`` variable -- the file is the whole surface. The file
is re-read on every call (same as the triage loader), so editing it takes
effect without a restart.
"""

from __future__ import annotations

import logging
import math
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pwnproxy.shared.config_dir import CONFIG_FILE_NAME
from pwnproxy.shared.config_dir import config_dir as shared_config_dir

logger = logging.getLogger(__name__)

#: Built-in per-role step budgets (role key -> steps; ``0`` = no step limit).
#: A user entry in ``[pwnagent.max_steps_by_role]`` overrides only that role.
DEFAULT_MAX_STEPS_BY_ROLE: Mapping[str, int] = {
    "exploit-validator": 0,
    "pentest-discovery": 30,
    "api-audit": 24,
    "web-vulns": 24,
    "auth-tester": 24,
    "pwnproxy": 24,
    "chain-builder": 20,
}

#: Step limit of a role with neither a user entry nor a built-in one. Mirrors
#: :class:`PwnAgentConfig`'s ``max_steps`` default (kept as a plain int so
#: :func:`resolve_max_steps` stays pure and importable on its own).
DEFAULT_MAX_STEPS_IN_LIMIT: int = 20

#: Built-in per-role per-task USD caps (role key -> USD). The ``reviewer``
#: gets twice the 0.15 default: a review that hits the cap without a verdict
#: leaves the candidate unreviewed and the task blocked. A user entry in
#: ``[pwnagent.max_cost_per_task_usd_by_role]`` overrides only that role.
DEFAULT_MAX_COST_PER_TASK_BY_ROLE: Mapping[str, float] = {"reviewer": 0.30}

#: Default per-task USD cap for a role with no user entry. Mirrors
#: :class:`PwnAgentConfig`'s ``max_cost_per_task_usd`` default.
DEFAULT_MAX_COST_PER_TASK_IN_LIMIT: float = 0.15


def _finite_positive(value: Any) -> float | None:
    """*value* as a finite float ``> 0``, or ``None`` when it is not one."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    number = float(value)
    if not math.isfinite(number) or number <= 0:
        return None
    return number


def resolve_max_cost_per_task(
    config: PwnAgentConfig | Mapping[str, Any] | None, role: str
) -> float:
    """The per-task USD cap for *role*: the ONE place that decides it (pure).

    An explicit user entry in ``max_cost_per_task_usd_by_role`` wins as
    written, even when it is below ``max_cost_per_task_usd``. The "larger of
    the two" rule applies only to a FACTORY role (``reviewer``) with no valid
    user entry: :func:`_role_cost_caps` already folds it there. A role with no
    entry at all uses ``max_cost_per_task_usd``.

    Args:
        config: A :class:`PwnAgentConfig`, a mapping with the same two
            attributes (``max_cost_per_task_usd`` and
            ``max_cost_per_task_usd_by_role``), or ``None`` (the built-in
            defaults).
        role: Role-catalog key.

    Returns:
        A finite float ``> 0``.
    """
    by_role: Mapping[str, Any] | None = None
    default: float = DEFAULT_MAX_COST_PER_TASK_IN_LIMIT
    if config is None:
        by_role = DEFAULT_MAX_COST_PER_TASK_BY_ROLE
    elif isinstance(config, PwnAgentConfig):
        by_role = config.max_cost_per_task_usd_by_role
        default = config.max_cost_per_task_usd
    elif isinstance(config, Mapping):
        raw_by_role = config.get("max_cost_per_task_usd_by_role")
        by_role = raw_by_role if isinstance(raw_by_role, Mapping) else None
        raw_default = _finite_positive(config.get("max_cost_per_task_usd"))
        if raw_default is not None:
            default = raw_default
    if by_role is not None:
        entry = _finite_positive(by_role.get(role))
        if entry is not None:
            return entry
    return default


def resolve_max_steps(config: PwnAgentConfig | Mapping[str, Any] | None, role: str) -> int:
    """The step limit for *role*: the ONE place that decides it (pure).

    Args:
        config: A :class:`PwnAgentConfig`, a mapping with the same two
            attributes (``max_steps`` and ``max_steps_by_role``), or ``None``
            (the built-in defaults). A mapping without ``max_steps`` falls back
            to :data:`DEFAULT_MAX_STEPS_IN_LIMIT` and one without
            ``max_steps_by_role`` to :data:`DEFAULT_MAX_STEPS_BY_ROLE`.
        role: Role-catalog key.

    Returns:
        The step limit for *role*: an integer ``>= 1``, or ``0`` for "no step
        limit" (only ever a user entry or a built-in default: ``max_steps``
        itself is never 0).
    """
    by_role: Mapping[str, Any] | None = None
    default: int = DEFAULT_MAX_STEPS_IN_LIMIT
    if config is None:
        by_role = DEFAULT_MAX_STEPS_BY_ROLE
    elif isinstance(config, PwnAgentConfig):
        by_role = config.max_steps_by_role
        default = config.max_steps
    elif isinstance(config, Mapping):
        raw_by_role = config.get("max_steps_by_role")
        by_role = raw_by_role if isinstance(raw_by_role, Mapping) else None
        raw_default = config.get("max_steps")
        if isinstance(raw_default, int) and not isinstance(raw_default, bool) and raw_default >= 1:
            default = raw_default
    if by_role is not None:
        value = by_role.get(role)
        if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
            return value
    return default


@dataclass(frozen=True)
class PwnAgentConfig:
    """pwnagent's spending/step brakes (``[pwnagent]`` in ``config.toml``, D4/D15).

    Attributes:
        max_steps: Default LLM steps one specialist loop may take before it is
            closed as ``partial``. Used for a role with no entry in
            ``max_steps_by_role``; never 0.
        max_steps_by_role: Role key -> step budget merged over
            :data:`DEFAULT_MAX_STEPS_BY_ROLE` (``0`` = no step limit for that
            role). Read through :func:`resolve_max_steps`, never directly.
        max_cost_per_task_usd: USD cap for one specialist task's LLM calls.
            Used for a role with no entry in ``max_cost_per_task_usd_by_role``.
        max_cost_per_task_usd_by_role: Role key -> per-task USD cap merged
            over :data:`DEFAULT_MAX_COST_PER_TASK_BY_ROLE`. Read through
            :func:`resolve_max_cost_per_task`, never directly.
        max_cost_per_turn_usd: USD cap for one whole turn (orchestrator plus
            every specialist loop it dispatched).
        max_cost_per_run_usd: USD cap for one hunt run -- the base tranche;
            each human confirmation of a cost brake question opens another
            tranche of this size (see :mod:`.brake`).
        max_turns_without_human: Consecutive automatic turns (triggers
            ``task_result``/``approval_decided``) allowed since the last
            human signal before the run brake engages (200).
        turn_timeout_s: Wall-clock cap for one turn, in seconds.
        max_parallel_tasks: Specialist loops one turn may run at once
            (1..3).
        redis_url: Optional Redis URL for the D16 seams (``TurnLock`` /
            ``Presence``). ``""`` (the default) means no Redis: the seams
            use their in-process implementations.
        max_external_calls_per_task: Ceiling for external tool calls
            (``web_search`` + MCP, D12/D13), shared per task. Default 10.
        pinned_model_fallback: ``design.md`` D2: when a task's model is pinned
            (role or agent defaults) and that provider fails, ``False`` (the
            default) blocks the task with the reason instead of trying another
            provider; ``True`` allows continuing through the ``[ai]`` fallback
            chain, where each provider uses **its own** configured model, and
            the ledger records ``fallback_from``.
    """

    max_steps: int = DEFAULT_MAX_STEPS_IN_LIMIT
    max_steps_by_role: Mapping[str, int] = field(
        default_factory=lambda: dict(DEFAULT_MAX_STEPS_BY_ROLE)
    )
    max_cost_per_task_usd: float = 0.15
    max_cost_per_task_usd_by_role: Mapping[str, float] = field(
        default_factory=lambda: dict(DEFAULT_MAX_COST_PER_TASK_BY_ROLE)
    )
    max_cost_per_turn_usd: float = 0.50
    max_cost_per_run_usd: float = 5.00
    max_turns_without_human: int = 200
    turn_timeout_s: float = 900.0
    max_parallel_tasks: int = 3
    redis_url: str = ""
    max_external_calls_per_task: int = 10
    pinned_model_fallback: bool = False


def _section(config_dir: Path) -> dict[str, Any]:
    """The raw ``[pwnagent]`` table, or ``{}`` when there is nothing usable.

    A missing file yields ``{}`` silently (defaults are the expected state).
    An unreadable/unparseable file, or a ``pwnagent`` key that is not a
    table, logs one ERROR and also yields ``{}`` -- the caller then applies
    the defaults key by key.
    """
    config_path = config_dir / CONFIG_FILE_NAME
    if not config_path.exists():
        return {}
    try:
        data = tomllib.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        # ValueError covers tomllib.TOMLDecodeError (a subclass) and a
        # UnicodeDecodeError from a non-UTF-8 file.
        logger.error(
            "could not read [pwnagent] configuration from %s (%s); using defaults",
            config_path,
            exc,
        )
        return {}
    section = data.get("pwnagent", {})
    if not isinstance(section, dict):
        logger.error(
            "[pwnagent] section in %s is not a table (got %s); using defaults",
            config_path,
            type(section).__name__,
        )
        return {}
    return section


def _invalid(key: str, raw: Any, default: Any) -> None:
    logger.error(
        "invalid [pwnagent] %s=%r; using default %r",
        key,
        raw,
        default,
    )


def _int_value(key: str, raw: Any, default: int, *, minimum: int, maximum: int | None = None) -> int:
    """A strictly-positive (optionally range-capped) int, or *default*."""
    if raw is None:
        return default
    # bool IS an int subclass -- a TOML `true` must never pass as 1.
    if (
        not isinstance(raw, int)
        or isinstance(raw, bool)
        or raw < minimum
        or (maximum is not None and raw > maximum)
    ):
        _invalid(key, raw, default)
        return default
    return raw


def _float_value(key: str, raw: Any, default: float) -> float:
    """A finite, strictly-positive number, or *default*."""
    if raw is None:
        return default
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        _invalid(key, raw, default)
        return default
    value = float(raw)
    if not math.isfinite(value) or value <= 0:
        _invalid(key, raw, default)
        return default
    return value


def _str_value(key: str, raw: Any, default: str) -> str:
    """Any string as-is (including ``""``), or *default* when ``raw`` is not a string."""
    if raw is None:
        return default
    if not isinstance(raw, str):
        _invalid(key, raw, default)
        return default
    return raw


def _role_step_budgets(raw: Any, default_steps: int) -> dict[str, int]:
    """Merge ``[pwnagent.max_steps_by_role]`` over the built-in role budgets.

    One invalid entry is logged at ERROR naming ``max_steps_by_role.<role>``
    and only that role falls back (its built-in default when there is one,
    else *default_steps*). A table that is not a table is one error and the
    built-in budgets.
    """
    budgets: dict[str, int] = dict(DEFAULT_MAX_STEPS_BY_ROLE)
    if raw is None:
        return budgets
    if not isinstance(raw, dict):
        _invalid("max_steps_by_role", raw, DEFAULT_MAX_STEPS_BY_ROLE)
        return budgets
    for role, value in raw.items():
        builtin = DEFAULT_MAX_STEPS_BY_ROLE.get(str(role), default_steps)
        if (
            not isinstance(value, int)
            or isinstance(value, bool)
            or value < 0
        ):
            _invalid(f"max_steps_by_role.{role}", value, builtin)
            continue
        budgets[str(role)] = value
    return budgets


def _role_cost_caps(raw: Any, default_cost: float) -> dict[str, float]:
    """Merge ``[pwnagent.max_cost_per_task_usd_by_role]`` over the built-in caps.

    A valid user entry wins as written, even when it is below *default_cost*
    (``reviewer = 0.10`` means 0.10). A FACTORY role the user did not set
    validly (no entry, or an invalid one) gets the larger of its built-in cap
    and *default_cost*, so raising ``max_cost_per_task_usd`` above 0.30 never
    silently lowers the reviewer.

    One invalid entry (text, boolean, zero, negative, ``NaN``, infinite) is
    logged at ERROR naming ``max_cost_per_task_usd_by_role.<role>`` and only
    that role falls back to its factory rule (built-in cap when there is one,
    else *default_cost*). A value that is not a table is one error and the
    built-in caps.
    """
    caps: dict[str, float] = {
        str(role): max(cap, default_cost)
        for role, cap in DEFAULT_MAX_COST_PER_TASK_BY_ROLE.items()
    }
    if raw is None:
        return caps
    if not isinstance(raw, dict):
        _invalid("max_cost_per_task_usd_by_role", raw, DEFAULT_MAX_COST_PER_TASK_BY_ROLE)
        return caps
    for role, value in raw.items():
        key = str(role)
        fallback = caps.get(key, default_cost)
        number = _finite_positive(value)
        if number is None:
            _invalid(f"max_cost_per_task_usd_by_role.{role}", value, fallback)
            continue
        caps[key] = number
    return caps


def load_pwnagent_config(config_dir: Path | None = None) -> PwnAgentConfig:
    """Load ``[pwnagent]`` from ``config.toml``, key by key.

    Args:
        config_dir: Folder holding ``config.toml``. ``None`` resolves the
            shared configuration directory (:func:`pwnproxy.shared.config_dir.config_dir`),
            honouring ``PWNPROXY_CONFIG_DIR``.

    Returns:
        The validated configuration. Every invalid value (text, boolean,
        zero, negative, ``NaN``, infinite, ``max_parallel_tasks`` outside
        1..3, an invalid ``max_steps_by_role`` or
        ``max_cost_per_task_usd_by_role`` entry, or a non-string
        ``redis_url``) is replaced by its default and logged at ERROR naming
        the key; valid sibling keys are respected. A missing file/section
        yields the pure defaults; a broken file yields the pure defaults plus
        one error.
    """
    section = _section(config_dir or shared_config_dir())
    defaults = PwnAgentConfig()
    max_steps = _int_value(
        "max_steps", section.get("max_steps"), defaults.max_steps, minimum=1
    )
    max_cost_per_task_usd = _float_value(
        "max_cost_per_task_usd",
        section.get("max_cost_per_task_usd"),
        defaults.max_cost_per_task_usd,
    )
    return PwnAgentConfig(
        max_steps=max_steps,
        max_steps_by_role=_role_step_budgets(section.get("max_steps_by_role"), max_steps),
        max_cost_per_task_usd=max_cost_per_task_usd,
        max_cost_per_task_usd_by_role=_role_cost_caps(
            section.get("max_cost_per_task_usd_by_role"), max_cost_per_task_usd
        ),
        max_cost_per_turn_usd=_float_value(
            "max_cost_per_turn_usd",
            section.get("max_cost_per_turn_usd"),
            defaults.max_cost_per_turn_usd,
        ),
        max_cost_per_run_usd=_float_value(
            "max_cost_per_run_usd",
            section.get("max_cost_per_run_usd"),
            defaults.max_cost_per_run_usd,
        ),
        max_turns_without_human=_int_value(
            "max_turns_without_human",
            section.get("max_turns_without_human"),
            defaults.max_turns_without_human,
            minimum=1,
        ),
        turn_timeout_s=_float_value(
            "turn_timeout_s", section.get("turn_timeout_s"), defaults.turn_timeout_s
        ),
        max_parallel_tasks=_int_value(
            "max_parallel_tasks",
            section.get("max_parallel_tasks"),
            defaults.max_parallel_tasks,
            minimum=1,
            maximum=3,
        ),
        redis_url=_str_value("redis_url", section.get("redis_url"), defaults.redis_url),
        max_external_calls_per_task=_int_value(
            "max_external_calls_per_task",
            section.get("max_external_calls_per_task"),
            defaults.max_external_calls_per_task,
            minimum=1,
        ),
        pinned_model_fallback=_bool_value(
            "pinned_model_fallback",
            section.get("pinned_model_fallback"),
            defaults.pinned_model_fallback,
        ),
    )


def _bool_value(key: str, raw: Any, default: bool) -> bool:
    """A boolean as-is, or *default* (an error logged) when not a boolean."""
    if raw is None:
        return default
    if not isinstance(raw, bool):
        _invalid(key, raw, default)
        return default
    return raw
