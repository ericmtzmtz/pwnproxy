"""Support helpers for the detection chains: stage-failure formatting and the
chain factory convenience functions.

The factories live here so :mod:`pwnproxy.plugins.core.chain` stays the single
import surface (it imports this module at the top and re-exports
``create_chain`` / ``chain_from_depth``); they import the chain classes lazily
inside the function bodies to keep the dependency one-directional.

The failure helpers exist because the chains stay resilient when a stage
raises (log + continue), and that silence used to hide the failure from the
glass-box coverage report: a scan whose every stage raised still looked
``ran`` with zero findings. The helpers format those failures into short
single-line entries (no tracebacks, no request data) and push them into the
existing nine-key ``ScanCoverage`` contract.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from pwnproxy.shared.scan.coverage import CoverageAccumulator
from pwnproxy.shared.scan.stage import HUNT_DEPTH, DetectionDepth

if TYPE_CHECKING:
    from pwnproxy.plugins.core.chain import BudgetChain, DetectionChain, DetectionStage

#: Maximum length of a single formatted stage-failure entry.
MAX_FAILURE_CHARS = 200

#: Maximum length of the joined summary handed to the coverage accumulator
#: (which sanitizes/truncates again to the public 160-char contract).
_SUMMARY_MAX_CHARS = 500


def format_stage_failure(stage: object, exc: BaseException, max_chars: int = MAX_FAILURE_CHARS) -> str:
    """Format one exception raised by ``stage`` as a short single-line entry.

    Shape: ``"<StageClass>: <ExcType>: <message>"``, truncated to
    ``max_chars``. Never includes a traceback or request data.
    """
    text = f"{stage.__class__.__name__}: {type(exc).__name__}: {exc}"
    return text[:max_chars]


def summarize_stage_failures(failures: object, max_chars: int = _SUMMARY_MAX_CHARS) -> str:
    """Join stage-failure entries with ``"; "`` and truncate to ``max_chars``.

    Repeated entries collapse to one, keeping the order of first appearance:
    the per-point scanners run the chain once per injection point, so a
    fail-closed stage that self-reports the same note at every point would
    otherwise fill the public 160-char ``error`` with its own repetition and
    hide every other failure of the scan. ``chain.stage_failures`` itself is
    untouched — it still carries one entry per failure.

    Non-list input yields an empty string (defensive: callers read attributes
    off mocks/stubs).
    """
    if not isinstance(failures, (list, tuple)):
        return ""
    unique = list(dict.fromkeys(str(entry) for entry in failures))
    text = "; ".join(unique)
    return text[:max_chars]


def reflect_chain_failures(accumulator: CoverageAccumulator, failures: object, stages_completed: object) -> None:
    """Push a chain's stage failures into a ``CoverageAccumulator``.

    Every applied stage failed (``stages_completed`` zero) ->
    :meth:`~pwnproxy.shared.scan.coverage.CoverageAccumulator.add_failure`
    (coverage ``status="failed"``). At least one stage completed ->
    :meth:`~pwnproxy.shared.scan.coverage.CoverageAccumulator.add_partial_error`
    (coverage stays ``ran`` but reports the ``error`` text). Empty or invalid
    input is a no-op; only the existing nine-key contract is used.
    """
    summary = summarize_stage_failures(failures)
    if not summary:
        return
    completed = stages_completed if type(stages_completed) is int else 0
    if completed > 0:
        accumulator.add_partial_error(summary)
    else:
        accumulator.add_failure(summary)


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
    from pwnproxy.plugins.core.chain import DetectionChain

    if isinstance(depth, str):
        depth = DetectionDepth(depth)
    return DetectionChain(stages, depth)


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
    from pwnproxy.plugins.core.chain import BudgetChain

    if depth == HUNT_DEPTH:
        return BudgetChain(stages, depth=DetectionDepth.FAST, max_depth=DetectionDepth.DEEP, budget_ms=budget_ms)
    if isinstance(depth, str):
        depth = DetectionDepth(depth)
    if budget_ms is None:
        budget_ms = BudgetChain.BUDGET_MS.get(depth, 30000)
    return BudgetChain(stages, depth=DetectionDepth.FAST, max_depth=depth, budget_ms=budget_ms)
