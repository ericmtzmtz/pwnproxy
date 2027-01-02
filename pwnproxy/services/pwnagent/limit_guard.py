"""Which of a run's limits is reached right now (pure, read-only).

The catalogue of limits lives in :mod:`pwnproxy.services.pwnagent.run_limits`
and the measurement in :mod:`pwnproxy.services.pwnagent.run_usage`; this
module only compares the two. It never pauses, brakes or mutates anything --
the supervisor that acts on a reached limit lives elsewhere.

Three of the five catalogue limits are enforced against the measured usage:
cost, working duration and model calls, checked in that order (the first one
reached is the one reported). The other two (``requests_per_host``,
``idle_turns``) have no measured figure in :class:`RunUsage`, so they cannot
trip here: ``requests_per_host`` is enforced per request by
:mod:`pwnproxy.services.pwnagent.host_budget` (refused before sending), and
``idle_turns`` by the supervisor.

A run from before the ``run_limits`` column existed carries ``None``: no limit
is known, so nothing ever trips.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from pwnproxy.services.pwnagent.run_usage import RunUsage

#: ``pause.by`` of a pause caused by a reached limit (contract section 1).
PAUSE_BY_LIMIT = "limit"

#: Usage keys judged, in the order they are checked. A key is reached when
#: its measured value is greater than or equal to the limit.
ENFORCED_KEYS: tuple[str, ...] = ("cost_usd", "duration_s", "llm_calls")

#: Short server-side text of the pause, keyed by ``pause.reason`` (which is
#: the limit key that tripped).
_TEXT: dict[str, str] = {
    "cost_usd": "Cost limit reached",
    "duration_s": "Duration limit reached",
    "llm_calls": "Model call limit reached",
}


def format_duration(seconds: float) -> str:
    """``4h 0m`` / ``2m 30s`` style text for a duration limit."""
    total = int(seconds)
    hours, rest = divmod(total, 3600)
    minutes, secs = divmod(rest, 60)
    if hours:
        return f"{hours}h {minutes}m"
    if minutes:
        return f"{minutes}m {secs}s"
    return f"{secs}s"


def _format_amount(key: str, value: float) -> str:
    if key == "cost_usd":
        return f"${float(value):.2f}"
    if key == "duration_s":
        return format_duration(value)
    return str(int(value))


@dataclass(frozen=True)
class LimitReached:
    """One enforced limit that the run's usage has reached."""

    #: The limit key, also the ``pause.reason`` code (``0.4`` part B).
    key: str
    #: Measured value for *key*.
    used: float
    #: The limit it is compared against.
    limit: float

    @property
    def text(self) -> str:
        """Short server-side text of the pause."""
        return _TEXT[self.key]

    @property
    def label_detail(self) -> str:
        """Human-readable detail used in ``state_label``."""
        used_text = _format_amount(self.key, self.used)
        limit_text = _format_amount(self.key, self.limit)
        if self.key == "cost_usd":
            return f"cost limit reached ({used_text} of {limit_text})"
        if self.key == "duration_s":
            return f"duration limit reached ({used_text} of {limit_text})"
        return f"model call limit reached ({used_text} of {limit_text})"

    @property
    def resume_blocked_reason(self) -> str:
        """``resume_blocked_reason`` while this limit is still reached."""
        if self.key == "cost_usd":
            return "Raise the cost limit to continue"
        if self.key == "duration_s":
            return "Raise the duration limit to continue"
        return "Raise the model call limit to continue"


def reached_limit(usage: RunUsage, limits: Mapping[str, Any] | None) -> LimitReached | None:
    """The first enforced limit *usage* has reached, or ``None``.

    ``None`` limits, or a missing/``None`` key inside them, never trip: a run
    with no known limit has no limit. A measured value equal to its limit is
    reached (``used >= limit``).
    """
    if not limits:
        return None
    for key in ENFORCED_KEYS:
        limit = limits.get(key)
        if limit is None:
            continue
        used = getattr(usage, key)
        if float(used) >= float(limit):
            return LimitReached(key=key, used=used, limit=float(limit))
    return None


__all__ = [
    "ENFORCED_KEYS",
    "PAUSE_BY_LIMIT",
    "LimitReached",
    "format_duration",
    "reached_limit",
]
