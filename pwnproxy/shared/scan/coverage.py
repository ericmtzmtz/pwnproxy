"""Per-scan coverage model: which injection points the budget truncated.

Lives in ``shared`` because three consumers read it without touching the
plugin layer: the ``scan.coverage`` HookBus event / task result (transport),
the ``scan_log`` rows (services) and the SARIF/CLI summaries (services/apps).
The layering guard only forbids ``shared -> plugins`` imports; this module
imports nothing from the tree except the standard library.

Everything here speaks **words**: a point is identified by its parameter
``name`` and ``location`` ("query", "body", ...), never by the internal
``InjectionPoint.key`` tuple or any id. That is the reporting contract
(``openspec/changes/scan-coverage-channel``): truncation is public feedback
about the scan budget, not internal bookkeeping.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field


@dataclass
class PointCoverage:
    """One injection point as words: parameter name + location.

    Attributes:
        name: Parameter name (e.g. ``"id"``, ``"user-agent"``).
        location: Where the parameter lives (``"query"``, ``"body"``,
            ``"cookie"``, ``"header"``).
        truncated: True when the scan budget cut this point short (partial
            slice) or skipped it entirely (the flow envelope had no room).
    """

    name: str
    location: str
    truncated: bool = False

    def to_dict(self) -> dict:
        """Return the JSON-safe dict for events, task results and SARIF."""
        return {"name": self.name, "location": self.location, "truncated": self.truncated}

    @classmethod
    def from_point_key(cls, key: object, *, truncated: bool = True) -> PointCoverage | None:
        """Map an ``InjectionPoint.key`` tuple to words.

        Args:
            key: The internal point key ``(method, host+path, name, location)``
                produced by :attr:`InjectionPoint.key`. Only positions 2 and 3
                are read; the method/host/path never leave the scanner.
            truncated: Truncation flag recorded for the point.

        Returns:
            The :class:`PointCoverage`, or ``None`` when ``key`` is not a
            well-formed key tuple (defensive: callers may hold mocks or
            legacy shapes).
        """
        if not isinstance(key, (tuple, list)) or len(key) < 4:
            return None
        name, location = key[2], key[3]
        if not isinstance(name, str) or not isinstance(location, str):
            return None
        return cls(name=name, location=location, truncated=truncated)


@dataclass
class ScanCoverage:
    """One scanner's coverage over a whole scan (every flow it ran on).

    Attributes:
        scanner: Plugin name that produced it (e.g. ``"xss"``,
            ``"command-injection"``).
        points_total: Injection points tested across the scan (deduplicated
            per flow, summed across flows).
        points_truncated: How many of those points were cut short or skipped
            by the budget (length of :attr:`points`).
        points: The truncated points, in words, sorted by ``(name, location)``.
        capped: True when the hard flow envelope (``FlowBudget``) cut at least
            once during this scan. Whole-flow scanners (lfi, xxe) have no
            envelope and always report ``False``.
    """

    scanner: str
    points_total: int = 0
    points_truncated: int = 0
    points: list[PointCoverage] = field(default_factory=list)
    capped: bool = False

    def to_dict(self) -> dict:
        """Return the JSON-safe dict shared by every consumer.

        Shape (the reporting contract)::

            {
                "scanner": "xss",
                "points_total": 12,
                "points_truncated": 3,
                "points": [{"name": "id", "location": "query", "truncated": true}],
                "capped": true,
            }
        """
        return {
            "scanner": self.scanner,
            "points_total": self.points_total,
            "points_truncated": self.points_truncated,
            "points": [p.to_dict() for p in self.points],
            "capped": self.capped,
        }


class CoverageAccumulator:
    """Aggregates one scanner's coverage across the flows of one scan.

    Scanner plugins are long-lived singletons, so the accumulator is reset by
    :meth:`take` (read + reset): each scan reports what *its* flows did and
    starts clean afterwards. Duplicate ``(name, location)`` pairs across
    flows collapse into one entry (a point truncated in any flow counts once).
    """

    def __init__(self, scanner: str):
        self.scanner = scanner
        self._points_total = 0
        self._points: dict[tuple[str, str], PointCoverage] = {}
        self._capped = False

    def add_flow(
        self,
        n_points: int,
        truncated_keys: Iterable[object] | None,
        *,
        capped: bool = False,
    ) -> None:
        """Record one finished flow.

        Args:
            n_points: Deduplicated injection points the flow contributed.
            truncated_keys: ``InjectionPoint.key`` tuples of the points the
                budget cut short or skipped (may be empty/None). Malformed
                entries are ignored.
            capped: True when the hard flow envelope cut at least once in
                this flow (point-oriented scanners read it from their
                ``FlowBudget``; sticky across flows).
        """
        self._points_total += max(0, int(n_points))
        for key in truncated_keys or ():
            point = PointCoverage.from_point_key(key)
            if point is None:
                continue
            identity = (point.name, point.location)
            existing = self._points.get(identity)
            if existing is None:
                self._points[identity] = point
            elif point.truncated and not existing.truncated:
                existing.truncated = True
        if capped:
            self._capped = True

    def take(self) -> dict | None:
        """Read the aggregated coverage and reset the accumulator.

        Returns:
            The :meth:`ScanCoverage.to_dict` of everything accumulated since
            the last ``take``, or ``None`` when no point was tested (nothing
            to report — e.g. the scanner never ran or the flows had no
            injectable parameters). The accumulator is empty afterwards.
        """
        if self._points_total == 0:
            self._reset()
            return None
        coverage = ScanCoverage(
            scanner=self.scanner,
            points_total=self._points_total,
            points_truncated=sum(1 for p in self._points.values() if p.truncated),
            points=[
                self._points[identity]
                for identity in sorted(self._points)
            ],
            capped=self._capped,
        )
        self._reset()
        return coverage.to_dict()

    def _reset(self) -> None:
        """Clear every counter (called by :meth:`take`)."""
        self._points_total = 0
        self._points = {}
        self._capped = False


def summarize(coverage_by_scanner: dict[str, dict]) -> tuple[int, int, bool]:
    """Aggregate per-scanner coverage dicts into scan-wide totals.

    Args:
        coverage_by_scanner: ``{scanner_name: ScanCoverage.to_dict()}`` as
            returned by ``PluginLoader.collect_coverage``.

    Returns:
        ``(points_total, points_truncated, capped_any)`` summed across the
        scanners — the numbers the CLI line and SARIF property report.
    """
    total = 0
    truncated = 0
    capped = False
    for entry in coverage_by_scanner.values():
        if not isinstance(entry, dict):
            continue
        total += int(entry.get("points_total", 0))
        truncated += int(entry.get("points_truncated", 0))
        if entry.get("capped") is True:
            capped = True
    return total, truncated, capped


__all__ = [
    "CoverageAccumulator",
    "PointCoverage",
    "ScanCoverage",
    "summarize",
]