"""Detection stage primitives.

``DetectionStage`` / ``StageResult`` / ``DetectionDepth`` live in ``shared`` so
the concrete stages under ``shared/scan/stages`` can subclass them without
importing the plugin package. ``plugins.core.chain`` re-exports them and keeps
the orchestration pieces (``DetectionChain``, ``BudgetChain``, ``chain_from_depth``).
"""
from __future__ import annotations

import asyncio
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum

import httpx

from pwnproxy.shared.models import Flow
from pwnproxy.shared.scan.finding import Finding
from pwnproxy.shared.scan.params import InjectionPoint


class DetectionDepth(str, Enum):
    """Detection depth controls which stages run."""
    FAST = "fast"           # Error-based only
    STANDARD = "standard"   # Error + boolean + time
    DEEP = "deep"           # All stages including OOB


#: Manual-only depth (``openspec/changes/glass-box-hunt-mode``): runs every
#: wave (FAST → STANDARD → DEEP) with **no** time ceiling per flow or point.
#: Not a :class:`DetectionDepth` member on purpose — the enum keeps its three
#: wave/tier values and every ``DetectionDepth(...)`` conversion stays valid.
HUNT_DEPTH = "hunt"

#: Depths an automatic scan may request (the proxy's live scanning path).
AUTO_SCAN_DEPTHS: tuple[str, ...] = ("fast", "standard", "deep")

#: Depths a manual one-shot scan may request (CLI, ``POST /scan``, MCP):
#: everything in :data:`AUTO_SCAN_DEPTHS` plus :data:`HUNT_DEPTH`.
MANUAL_SCAN_DEPTHS: tuple[str, ...] = ("fast", "standard", "deep", "hunt")


@dataclass
class StageResult:
    """Result from a detection stage execution.

    ``truncated`` is True when the stage stopped before testing everything
    assigned to it because the wave budget ran out; ``truncated_points``
    holds the keys of the injection points that were left untested.

    ``errors`` is an additive list of short error notes the stage itself wants
    reported (stage/class names + exception type + short message — never
    tracebacks or request data). It has a default, so every existing
    positional/keyword construction keeps working.
    """
    findings: list[Finding] = field(default_factory=list)
    confirmed_points: set[tuple] = field(default_factory=set)
    truncated: bool = False
    truncated_points: set[tuple] = field(default_factory=set)
    errors: list[str] = field(default_factory=list)


class DetectionStage(ABC):
    """Base class for detection stages.

    Each stage implements a specific detection technique and returns
    findings for confirmed injection points.
    """

    # Stage ordering - lower runs first
    order: int = 0

    # Minimum depth required to run this stage
    min_depth: DetectionDepth = DetectionDepth.FAST

    # Stages that re-run in every wave from ``min_depth`` up to the chain
    # ceiling, receiving that wave's payload tier via ``set_deadline``.
    tiered: bool = False

    # Payload tier of the current wave. Without a wave (direct execution in
    # tests, legacy callers) it stays DEEP: the full payload list.
    _tier: DetectionDepth = DetectionDepth.DEEP

    @abstractmethod
    async def execute(
        self,
        flow: Flow,
        injection_points: list[InjectionPoint],
    ) -> StageResult:
        """Execute this detection stage on the given injection points.

        Args:
            flow: The HTTP flow to test
            injection_points: Points to test (not yet confirmed)

        Returns:
            StageResult with findings and confirmed injection points
        """

    def should_run(self, depth: DetectionDepth) -> bool:
        """Check if this stage should run at the given depth."""
        depth_order = {
            DetectionDepth.FAST: 0,
            DetectionDepth.STANDARD: 1,
            DetectionDepth.DEEP: 2,
        }
        return depth_order[depth] >= depth_order[self.min_depth]

    def reset(self) -> None:  # noqa: B027  (optional hook: no-op by default)
        """Clear per-run state before a chain run (no-op by default).

        Subclasses that carry state across waves (tried payloads, cached
        contexts, emitted tentative findings) override this. The wave deadline
        and payload tier set by ``set_deadline`` are not touched.
        """

    def set_deadline(self, deadline: float | None, tier: DetectionDepth | None = None) -> None:
        """Receive the absolute intra-stage deadline (monotonic seconds).

        ``BudgetChain`` calls this before each stage runs so stages that test
        many injection points can stop early once the wave budget is spent.
        Stores the deadline on the instance; ``_deadline_exceeded()`` and
        ``_remaining()`` check it.

        Args:
            deadline: Absolute monotonic deadline, or ``None`` for no deadline.
            tier: Payload tier of the current wave; when given it becomes the
                stage's ``_tier``. ``None`` keeps the previous tier.
        """
        self._deadline = deadline  # type: ignore[attr-defined]
        if tier is not None:
            self._tier = tier
        self._budget_starved = False

    def _deadline_exceeded(self) -> bool:
        """Return True if an absolute deadline is set and has passed."""
        deadline = getattr(self, "_deadline", None)
        if deadline is None:
            return False
        return time.monotonic() > deadline

    def _remaining(self) -> float | None:
        """Seconds left before the wave deadline, or ``None`` if none is set."""
        deadline = getattr(self, "_deadline", None)
        if deadline is None:
            return None
        return deadline - time.monotonic()

    def _mark_starved(self) -> None:
        """Record that the wave budget cut this execution short."""
        self._budget_starved = True

    def _is_starved(self) -> bool:
        """True when the wave budget cut this execution short."""
        return bool(getattr(self, "_budget_starved", False))

    async def _replay_budgeted(
        self,
        point: InjectionPoint,
        payload: str,
        *,
        evasion: str = "none",
        floor: float = 0.0,
        default: float = 5.0,
    ) -> httpx.Response | None:
        """Replay one payload bounded by the wave deadline.

        The request timeout is clamped to the remaining budget above ``floor``
        and an outer ``asyncio.wait_for`` enforces the remaining budget as a
        hard ceiling. If less than ``floor`` remains, nothing is sent and the
        stage is marked starved.

        Args:
            point: Injection point the payload goes to.
            payload: Payload string.
            evasion: Evasion level forwarded to the replayer.
            floor: Minimum remaining budget required to send the request.
            default: Per-request timeout used when no deadline is set (or as
                the clamp ceiling when more budget remains).

        Returns:
            The response, or ``None`` on failure or budget cut-off.
        """
        rem = self._remaining()
        if rem is not None and (rem <= 0 or rem < floor):
            self._mark_starved()
            return None
        timeout = default if rem is None else max(floor, min(default, rem))
        outer = (default + 1.0) if rem is None else rem
        try:
            return await asyncio.wait_for(
                self._replayer.replay(point, payload, timeout=timeout, evasion_level=evasion),
                timeout=outer,
            )
        except TimeoutError:
            # With a wave deadline (``rem`` set) the timeout means the budget
            # ran out — the wave is starved. Without one (hunt mode) the
            # single HTTP request timed out on its own: return None for this
            # payload but keep testing the rest.
            if rem is not None:
                self._mark_starved()
            return None

    async def _send_clean_budgeted(
        self,
        point: InjectionPoint,
        *,
        default: float = 10.0,
    ) -> httpx.Response | None:
        """Send the no-payload baseline request bounded by the wave deadline.

        Args:
            point: Injection point whose clean request is sent.
            default: Timeout used when no deadline is set (or as the clamp
                ceiling when more budget remains).

        Returns:
            The clean response, or ``None`` on failure or budget cut-off.
        """
        rem = self._remaining()
        if rem is not None and rem <= 0:
            self._mark_starved()
            return None
        timeout = default if rem is None else max(0.05, min(default, rem))
        outer = rem if rem is not None else default + 1.0
        try:
            return await asyncio.wait_for(
                self._replayer.send_clean(point, timeout=timeout),
                timeout=outer,
            )
        except TimeoutError:
            # Same rule as ``_replay_budgeted``: only a wave-deadline timeout
            # starves the stage; a lone request timeout in hunt mode does not.
            if rem is not None:
                self._mark_starved()
            return None

    async def _sleep_budgeted(self, seconds: float) -> bool:
        """Sleep ``seconds`` only when the wave budget covers it.

        Returns:
            ``True`` after sleeping; ``False`` when the remaining budget is
            exhausted or shorter than the sleep (the stage is marked starved
            and the caller must stop without producing a finding).
        """
        rem = self._remaining()
        if rem is None:
            await asyncio.sleep(seconds)
            return True
        if rem <= 0 or rem < seconds:
            self._mark_starved()
            return False
        await asyncio.sleep(seconds)
        return True


__all__ = [
    "AUTO_SCAN_DEPTHS",
    "HUNT_DEPTH",
    "MANUAL_SCAN_DEPTHS",
    "DetectionDepth",
    "DetectionStage",
    "StageResult",
]
