"""Detection chain framework for multi-stage vulnerability detection.

Scanners use detection chains to escalate from fast/cheap techniques to
slow/expensive ones. Each stage only runs on injection points not yet
confirmed by a previous stage.

Example:
    class SQLiChain(DetectionChain):
        stages = [
            ErrorBasedStage(),      # Fast: check for SQL errors
            BooleanBlindStage(),    # Medium: boolean-based blind
            TimeBlindStage(),       # Slow: time-based blind
            OOBStage(),             # Slowest: out-of-band callback
        ]
"""
import logging
import time
from collections.abc import AsyncGenerator

from pwnproxy.plugins.core.base import Finding
from pwnproxy.shared.models import Flow
from pwnproxy.shared.scan.params import InjectionPoint
from pwnproxy.shared.scan.stage import (
    HUNT_DEPTH,
    DetectionDepth,
    DetectionStage,
    StageResult,  # noqa: F401  (re-exported for plugins)
)

logger = logging.getLogger(__name__)

_DEPTH_ORDER = {
    DetectionDepth.FAST: 0,
    DetectionDepth.STANDARD: 1,
    DetectionDepth.DEEP: 2,
}


def _depth_order(depth: DetectionDepth) -> int:
    """Numeric order of a depth level (FAST 0, STANDARD 1, DEEP 2)."""
    return _DEPTH_ORDER[depth]


def _is_tiered(stage: DetectionStage) -> bool:
    """True only for stages that opt into per-wave re-runs.

    Identity check on purpose: a ``MagicMock(spec=DetectionStage)`` exposes
    ``tiered`` as a truthy child mock, so plain truthiness would misclassify
    every mocked stage as tiered.
    """
    return getattr(stage, "tiered", False) is True


class DetectionChain:
    """Orchestrates multiple detection stages in order.
    
    Stages run in sequence. Confirmed injection points from earlier
    stages are removed from subsequent stages to avoid redundant testing.
    """
    
    def __init__(
        self,
        stages: list[DetectionStage],
        depth: DetectionDepth = DetectionDepth.FAST,
    ):
        self.stages = sorted(stages, key=lambda s: (getattr(s, "order", 0), id(s)))
        self.depth = depth
    
    async def run(
        self,
        flow: Flow,
        injection_points: list[InjectionPoint],
    ) -> AsyncGenerator[Finding, None]:
        """Run all applicable stages and yield findings.
        
        Args:
            flow: The HTTP flow to test
            injection_points: Initial injection points to test
            
        Yields:
            Finding for each confirmed vulnerability
        """
        # Track which points have been confirmed
        confirmed_keys: set[tuple] = set()
        
        for stage in self.stages:
            # Skip stages that require deeper depth
            if not stage.should_run(self.depth):
                logger.debug(
                    "Skipping stage %s (requires %s, have %s)",
                    stage.__class__.__name__,
                    stage.min_depth.value,
                    self.depth.value,
                )
                continue
            
            try:
                # Filter out already-confirmed injection points
                remaining_points = [
                    p for p in injection_points
                    if p.key not in confirmed_keys
                ]
                
                if not remaining_points:
                    logger.debug("No remaining injection points, stopping chain")
                    break
                
                logger.debug(
                    "Running stage %s on %d injection points",
                    stage.__class__.__name__,
                    len(remaining_points),
                )
                
                result = await stage.execute(flow, remaining_points)
                
                # Yield findings
                for finding in result.findings:
                    yield finding
                
                # Track confirmed points
                confirmed_keys.update(result.confirmed_points)
                
            except Exception as e:
                logger.warning(
                    "Stage %s failed: %s",
                    stage.__class__.__name__,
                    e,
                )
                continue


# Convenience function for creating chains
def create_chain(
    stages: list[DetectionStage],
    depth: str | DetectionDepth = "fast",
) -> DetectionChain:
    """Create a detection chain from stages.
    
    Args:
        stages: List of detection stages
        depth: Detection depth ("fast", "standard", "deep")
        
    Returns:
        Configured DetectionChain
    """
    if isinstance(depth, str):
        depth = DetectionDepth(depth)
    return DetectionChain(stages, depth)


class BudgetChain(DetectionChain):
    """DetectionChain with automatic wave escalation and budget tracking.

    Runs stages in waves by depth level. If a wave produces no findings
    and unconfirmed injection points remain, escalates to the next wave
    as long as the time budget has not been exhausted.

    Injection points confirmed by a stage are excluded from every later
    stage, including the remaining stages of the same wave: the list of
    unconfirmed points is recomputed before each stage runs.

    Stages flagged ``tiered = True`` re-run in every wave from their
    ``min_depth`` up to the chain ceiling, and each wave tells them its depth
    through ``set_deadline(deadline, tier=wave_depth)`` so they use that wave's
    payload tier (cheap payloads first, more only if still unconfirmed).
    Non-tiered stages run only in the wave matching their ``min_depth``.

    When a stage reports a budget cut (``StageResult.truncated`` /
    ``truncated_points``), the chain accumulates it in ``truncated`` /
    ``truncated_points``; ``reset()`` clears that state (and every stage's
    per-run state) at the start of each ``run``.
    """

    BUDGET_MS = {
        DetectionDepth.FAST: 3000,
        DetectionDepth.STANDARD: 15000,
        DetectionDepth.DEEP: 30000,
    }
    # Deprecated alias — keep for backward compat
    WAVE_BUDGET_MS = BUDGET_MS

    def __init__(
        self,
        stages: list[DetectionStage],
        depth: DetectionDepth = DetectionDepth.FAST,
        max_depth: DetectionDepth = DetectionDepth.DEEP,
        budget_ms: int | None = 30000,
    ):
        super().__init__(stages, depth)
        self._max_depth = max_depth
        self._budget_ms = budget_ms
        self.truncated = False
        self.truncated_points: set[tuple] = set()

    def reset(self) -> None:
        """Clear the chain's truncation state and every stage's per-run state."""
        self.truncated = False
        self.truncated_points = set()
        for stage in self.stages:
            stage.reset()

    async def run(
        self,
        flow: Flow,
        injection_points: list[InjectionPoint],
        *,
        deadline: float | None = None,
    ) -> AsyncGenerator[Finding, None]:
        """Run the wave escalation and yield findings.

        Args:
            flow: The HTTP flow to test.
            injection_points: Injection points to test.
            deadline: Optional absolute monotonic deadline; when omitted it is
                ``now + budget_ms / 1000``. When ``budget_ms`` is also ``None``
                (hunt mode) the chain runs **without any time ceiling**: every
                wave executes and stages receive ``deadline=None``.
        """
        confirmed_keys: set[tuple] = set()
        start = time.monotonic()
        # Absolute deadline shared by all stages (start + budget unless the
        # caller supplied one). A stage that supports an intra-stage deadline
        # stops testing once this is exceeded. ``None`` (hunt mode) means no
        # ceiling at all — every comparison below guards against it.
        if deadline is None and self._budget_ms is not None:
            deadline = start + (self._budget_ms / 1000.0)
        self.reset()
        waves_order = [DetectionDepth.FAST, DetectionDepth.STANDARD, DetectionDepth.DEEP]

        for wave_depth in waves_order:
            # Start at configured depth, escalate up to max_depth
            if not self._depth_allows(wave_depth):
                continue

            if deadline is not None and time.monotonic() >= deadline:
                logger.info("BudgetChain: budget exhausted at wave %s", wave_depth.value)
                break

            remaining = [p for p in injection_points if p.key not in confirmed_keys]
            if not remaining:
                break

            wave_stages = [
                s for s in self.stages
                if (_is_tiered(s) and _depth_order(s.min_depth) <= _depth_order(wave_depth))
                or (not _is_tiered(s) and s.min_depth == wave_depth)
            ]
            if not wave_stages:
                continue

            wave_findings = 0
            for stage in wave_stages:
                if deadline is not None and time.monotonic() >= deadline:
                    break
                # Recompute before every stage: a stage earlier in this same
                # wave may have confirmed points since the wave started.
                remaining = [p for p in injection_points if p.key not in confirmed_keys]
                if not remaining:
                    break
                try:
                    stage.set_deadline(deadline, tier=wave_depth)
                    result = await stage.execute(flow, remaining)
                    self.truncated = self.truncated or getattr(result, "truncated", False)
                    self.truncated_points.update(getattr(result, "truncated_points", set()))
                    for finding in result.findings:
                        wave_findings += 1
                        yield finding
                    confirmed_keys.update(result.confirmed_points)
                except Exception as e:
                    logger.warning("BudgetChain: stage %s failed: %s", stage.__class__.__name__, e)

            # If wave found nothing and no points confirmed, escalate
            if wave_findings == 0 and not confirmed_keys:
                logger.debug("BudgetChain: escalating to next wave (%s)", wave_depth.value)

    def _depth_allows(self, wave_depth: DetectionDepth) -> bool:
        return _depth_order(self.depth) <= _depth_order(wave_depth) <= _depth_order(self._max_depth)


def chain_from_depth(stages: list[DetectionStage], depth: str = "fast", budget_ms: int | None = None) -> BudgetChain:
    """Create a BudgetChain from depth string.

    Depth is a ceiling: the chain always starts at FAST and escalates
    toward the requested depth. ``budget_ms`` is a single whole-chain
    budget tiered by the requested depth.

    ``depth="hunt"`` (:data:`~pwnproxy.shared.scan.stage.HUNT_DEPTH`) is the
    manual mode without a time ceiling: the chain runs FAST → STANDARD → DEEP
    with ``budget_ms=None`` by default, so ``run`` gets ``deadline=None`` and
    no wave is cut short.
    """
    if depth == HUNT_DEPTH:
        return BudgetChain(stages, depth=DetectionDepth.FAST, max_depth=DetectionDepth.DEEP, budget_ms=budget_ms)
    if isinstance(depth, str):
        depth = DetectionDepth(depth)
    if budget_ms is None:
        budget_ms = BudgetChain.BUDGET_MS.get(depth, 30000)
    return BudgetChain(stages, depth=DetectionDepth.FAST, max_depth=depth, budget_ms=budget_ms)

