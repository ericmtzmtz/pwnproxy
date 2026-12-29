"""Per-flow budget envelope with fair per-point slicing.

The point-oriented scanners (xss, ssrf, sqli, command-injection) test every
injection point of a flow one after another, and each point gets a budget
tiered by detection depth (``BudgetChain.BUDGET_MS``: 3000 / 15000 / 30000 ms).
Without an envelope a URL with N parameters could cost up to N x tier.

``FlowBudget`` puts a hard ceiling on the whole flow and slices it fairly:

* ``flow_cap_ms = tier_ms * mult`` is a hard cap for the whole flow;
* every point gets at most ``tier_ms``;
* the time a point did not use stays available for the following points;
* a slice never drops below ``min_slice_ms`` (one fast canary: 100 ms
  inter-request delay + 300 ms RTT allowance); when the remaining time is below
  that floor the point is reported as truncated and is not sent at all.

No wall-clock is used: remaining time comes from ``time.monotonic`` (or an
injected clock, for deterministic tests).
"""
from __future__ import annotations

import math
import time
from collections.abc import Callable
from dataclasses import dataclass

from pwnproxy.shared.scan.params import InjectionPoint

#: Default flow-cap multiplier: ``flow_cap_ms = tier_ms * DEFAULT_FLOW_CAP_MULT``.
DEFAULT_FLOW_CAP_MULT = 3

#: Default minimum slice for one point in milliseconds (one fast canary:
#: 100 ms inter-request delay + 300 ms RTT allowance).
DEFAULT_MIN_SLICE_MS = 400


def _monotonic() -> float:
    """Return monotonic seconds (single indirection point for deterministic tests)."""
    return time.monotonic()


@dataclass(frozen=True)
class PointBudget:
    """Budget slice granted to one injection point.

    Attributes:
        budget_ms: Milliseconds granted to this point (``0.0`` when it does not
            fit in the flow envelope).
        deadline: Absolute monotonic deadline in seconds for this point, or
            ``None`` when the point does not fit and must not be sent.
        truncated: True when the flow cap cut this point short (its slice is
            smaller than ``tier_ms``) or when it does not fit at all.
        fits: True when there is enough envelope left to send the point.
    """

    budget_ms: float
    deadline: float | None
    truncated: bool
    fits: bool


class FlowBudget:
    """Time envelope shared by every injection point of one flow.

    Each call to :meth:`next_point_budget` recomputes the remaining time from
    the monotonic clock and slices the envelope fairly::

        remaining = flow_deadline - now                        # ms
        if remaining < min_slice_ms:  -> does not fit (truncated, not sent)
        reserve = min_slice_ms * (points_left - 1)             # points_left includes this point
        point_budget = min(tier_ms, max(min_slice_ms, remaining - reserve))

    ``max(min_slice_ms, ...)`` keeps a point from getting a negative slice;
    the point is marked truncated whenever its slice is below ``tier_ms``.

    Args:
        tier_ms: Per-point budget in milliseconds for the configured depth
            (3000 / 15000 / 30000), or ``None`` for hunt mode — no flow
            envelope at all (see below).
        n_points: Number of injection points the flow will test.
        mult: Flow-cap multiplier (default 3): ``flow_cap_ms = tier_ms * mult``.
        min_slice_ms: Minimum slice for one point in milliseconds (default 400).
        clock: Optional clock in monotonic seconds; tests inject a fake one for
            determinism. Defaults to ``time.monotonic``.

    Hunt mode (``tier_ms=None``, ``openspec/changes/glass-box-hunt-mode``):
    the flow has no time ceiling — ``flow_cap_ms`` / ``flow_deadline`` are
    ``None``, ``remaining_ms`` is ``math.inf`` and every point gets an
    unlimited slice (``budget_ms=math.inf``, ``deadline=None``,
    ``truncated=False``). The only guard left is ``n_points`` itself.
    """

    def __init__(
        self,
        tier_ms: float | None,
        n_points: int,
        *,
        mult: float = DEFAULT_FLOW_CAP_MULT,
        min_slice_ms: float = DEFAULT_MIN_SLICE_MS,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if tier_ms is not None and tier_ms <= 0:
            raise ValueError("tier_ms must be positive")
        if n_points < 0:
            raise ValueError("n_points must be non-negative")
        if mult <= 0:
            raise ValueError("mult must be positive")
        if min_slice_ms <= 0:
            raise ValueError("min_slice_ms must be positive")
        self.tier_ms = None if tier_ms is None else float(tier_ms)
        self.n_points = n_points
        self.mult = float(mult)
        self.min_slice_ms = float(min_slice_ms)
        self._clock = clock if clock is not None else _monotonic
        self._flow_start = self._clock()
        if self.tier_ms is None:
            # Hunt mode: no envelope, nothing to truncate.
            self.flow_cap_ms = None
            self.flow_deadline = None
        else:
            self.flow_cap_ms = self.tier_ms * self.mult
            self.flow_deadline = self._flow_start + self.flow_cap_ms / 1000.0
        self.points_left = n_points
        self._any_truncated = False

    @property
    def truncated(self) -> bool:
        """True if any point budgeted so far was marked truncated."""
        return self._any_truncated

    @property
    def remaining_ms(self) -> float:
        """Milliseconds left on the flow envelope right now (never negative).

        ``math.inf`` in hunt mode (no envelope to run out of).
        """
        if self.flow_deadline is None:
            return math.inf
        return max(0.0, round((self.flow_deadline - self._clock()) * 1000.0, 3))

    def next_point_budget(self) -> PointBudget:
        """Return the budget slice for the next point in flow order.

        Recomputes the remaining time from the clock on every call, so time a
        previous point did not use is available to the following ones.
        Decrements ``points_left``.

        In hunt mode (``tier_ms=None``) every point gets an unlimited slice
        (``budget_ms=math.inf``, ``deadline=None``, ``truncated=False``) and
        only the ``points_left`` guard applies.

        Returns:
            The :class:`PointBudget` for the next point. ``fits`` is False when
            the remaining time is below ``min_slice_ms`` (the point must not be
            sent); ``truncated`` is True whenever the slice is below
            ``tier_ms`` or the point does not fit.

        Raises:
            RuntimeError: When called more times than ``n_points``.
        """
        if self.points_left <= 0:
            raise RuntimeError("FlowBudget has no points left")
        self.points_left -= 1
        if self.flow_deadline is None:
            return PointBudget(budget_ms=math.inf, deadline=None, truncated=False, fits=True)
        now = self._clock()
        # Millisecond precision rounded to 1 microsecond: keeps floating-point
        # noise from turning an exact min_slice remainder into "does not fit".
        remaining_ms = round((self.flow_deadline - now) * 1000.0, 3)
        if remaining_ms < self.min_slice_ms:
            self._any_truncated = True
            return PointBudget(budget_ms=0.0, deadline=None, truncated=True, fits=False)
        reserve_ms = self.min_slice_ms * self.points_left
        point_budget = min(self.tier_ms, max(self.min_slice_ms, remaining_ms - reserve_ms))
        truncated = point_budget < self.tier_ms
        if truncated:
            self._any_truncated = True
        return PointBudget(
            budget_ms=point_budget,
            deadline=now + point_budget / 1000.0,
            truncated=truncated,
            fits=True,
        )


class FlowBudgetMixin:
    """Flow-envelope truncation bookkeeping shared by the point-oriented scanners.

    The scanners inherit from this mixin and call :meth:`_reset_flow_truncation`
    in ``__init__``. A ``scan_flow`` run leaves the flow's truncation state on
    the instance for the reporting channel (WS event / scan log / task result /
    SARIF):

    - ``_last_truncated``: True when anything in the last flow was cut short by
      the envelope or by the chain budget.
    - ``_last_truncated_points``: ``InjectionPoint.key`` of every point cut
      short — sent with a slice smaller than ``tier_ms``, not sent at all
      because the remaining envelope was below ``min_slice_ms``, or reported in
      the chain's ``truncated_points``.
    - ``_last_flow_budget``: the :class:`FlowBudget` that sliced the last flow.
    """

    _last_truncated: bool = False
    _last_flow_budget: FlowBudget | None = None

    def _reset_flow_truncation(self) -> None:
        """Clear the flow truncation and stage-failure state (also initializes it)."""
        self._last_truncated = False
        self._last_truncated_points: set[tuple] = set()
        self._last_flow_budget = None
        self._last_stage_failures: list[str] = []
        self._last_stages_completed = 0

    def _mark_point_truncated(self, point: InjectionPoint) -> None:
        """Record that ``point`` was cut short (partially tested or not sent)."""
        self._last_truncated = True
        self._last_truncated_points.add(point.key)

    def _accumulate_chain_truncation(self, chain: object) -> None:
        """Merge the chain's ``truncated`` / ``truncated_points`` into the flow state.

        ``BudgetChain`` resets its state at the start of every ``run``; calling
        this right after a point's run keeps what the chain budget cut for the
        whole flow without overwriting the envelope's own marks. Identity and
        container checks keep ``MagicMock`` stubs from looking truncated.
        """
        if getattr(chain, "truncated", False) is True:
            self._last_truncated = True
        points = getattr(chain, "truncated_points", None)
        if isinstance(points, (set, frozenset, list, tuple)) and points:
            self._last_truncated = True
            self._last_truncated_points.update(points)

    def _merge_chain_stage_failures(self, chain: object) -> None:
        """Merge the chain's stage failures/completions into the flow state.

        Called right after each per-point chain run (like
        :meth:`_accumulate_chain_truncation`). ``BudgetChain.run`` resets the
        chain's failure log at the start of every run, so merging after each
        run keeps one entry per failed execution for the whole flow. The
        reporting channel reads ``_last_stage_failures`` /
        ``_last_stages_completed`` (see ``ScannerPlugin`` in core/base.py).
        """
        failures = getattr(chain, "stage_failures", None)
        if isinstance(failures, (list, tuple)) and failures:
            self._last_stage_failures.extend(failures)
        completed = getattr(chain, "stages_executed", 0)
        if type(completed) is int:
            self._last_stages_completed += completed

    def _start_flow_budget(self, tier_ms: float | None, n_points: int) -> FlowBudget:
        """Reset the truncation state and open the flow envelope.

        ``tier_ms=None`` opens a hunt-mode envelope (no time ceiling).
        """
        self._reset_flow_truncation()
        budget = FlowBudget(tier_ms, n_points)
        self._last_flow_budget = budget
        return budget


__all__ = [
    "DEFAULT_FLOW_CAP_MULT",
    "DEFAULT_MIN_SLICE_MS",
    "FlowBudget",
    "FlowBudgetMixin",
    "PointBudget",
]
