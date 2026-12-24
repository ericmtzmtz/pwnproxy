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

The glass-box extension (``openspec/changes/glass-box-hunt-mode``) adds the
per-scanner ``status`` (``ran`` / ``skipped`` / ``failed``), the ``requests_sent``
counter and the ``skip_reason`` / ``error`` texts to the same dict, so a scan
report says *why* a scanner did not test anything instead of staying silent.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field

#: Every value ``ScanCoverage.status`` can take.
VALID_COVERAGE_STATUSES = ("ran", "skipped", "failed")

#: Maximum length of a sanitized coverage error (see :func:`sanitize_coverage_error`).
_MAX_ERROR_CHARS = 160

_WS_RE = re.compile(r"\s+")
#: Windows absolute path (``C:\dir\...`` or ``C:/dir/...``).
_WIN_ABS_PATH_RE = re.compile(r"[A-Za-z]:[\\/][^\s]*")
#: POSIX absolute path with at least two segments (``/etc/passwd``); a bare
#: ``/segment`` inside a URL is left alone.
_POSIX_ABS_PATH_RE = re.compile(r"(?:/[^\s/]+){2,}")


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
        status: ``"ran"`` (the scanner tested at least one flow), ``"skipped"``
            (it never ran because the request had nothing injectable) or
            ``"failed"`` (it raised while running).
        requests_sent: HTTP requests the scanner sent across the scan (both
            payload replays and clean baseline requests).
        skip_reason: Why the scanner skipped (``status == "skipped"``), else
            ``None``.
        error: Sanitized failure text (``status == "failed"``), or — when the
            scanner ran but some detection stages raised while others
            completed — the sanitized summary of those stage failures.
            ``None`` when nothing failed.
    """

    scanner: str
    points_total: int = 0
    points_truncated: int = 0
    points: list[PointCoverage] = field(default_factory=list)
    capped: bool = False
    status: str = "ran"
    requests_sent: int = 0
    skip_reason: str | None = None
    error: str | None = None

    def to_dict(self) -> dict:
        """Return the JSON-safe dict shared by every consumer.

        Shape (the reporting contract)::

            {
                "scanner": "xss",
                "status": "ran",
                "points_total": 12,
                "points_truncated": 3,
                "requests_sent": 40,
                "points": [{"name": "id", "location": "query", "truncated": true}],
                "capped": true,
                "skip_reason": null,
                "error": null,
            }
        """
        return {
            "scanner": self.scanner,
            "status": self.status,
            "points_total": self.points_total,
            "points_truncated": self.points_truncated,
            "requests_sent": self.requests_sent,
            "points": [p.to_dict() for p in self.points],
            "capped": self.capped,
            "skip_reason": self.skip_reason,
            "error": self.error,
        }


def sanitize_coverage_error(raw: str) -> str:
    """Make an exception text safe and small enough for the public report.

    Collapses line breaks and runs of whitespace into single spaces, removes
    Windows/POSIX absolute paths (they leak the scanner's filesystem layout
    and are meaningless to the API client) and truncates to
    :data:`_MAX_ERROR_CHARS` characters.

    Args:
        raw: The raw exception text (``str(exc)``).

    Returns:
        The sanitized single-line text, never longer than 160 characters.
    """
    text = _WS_RE.sub(" ", str(raw)).strip()
    text = _WIN_ABS_PATH_RE.sub("[path]", text)
    text = _POSIX_ABS_PATH_RE.sub("[path]", text)
    return text[:_MAX_ERROR_CHARS]


class CoverageAccumulator:
    """Aggregates one scanner's coverage across the flows of one scan.

    Scanner plugins are long-lived singletons, so the accumulator is reset by
    :meth:`take` (read + reset): each scan reports what *its* flows did and
    starts clean afterwards. Duplicate ``(name, location)`` pairs across
    flows collapse into one entry (a point truncated in any flow counts once).

    Besides the point counters the accumulator tracks *why* a scanner did not
    test anything — :meth:`add_skip` (nothing injectable) and :meth:`add_failure`
    (it raised) — and whether it ran at all (:meth:`add_flow` / :meth:`add_ran`).
    :meth:`take` turns all of that into the ``status`` of the report with the
    precedence ``failed > ran > skipped``: a scanner that tested at least one
    flow reports ``"ran"`` even when a later flow had nothing injectable, and a
    scanner that raised reports ``"failed"`` keeping whatever partial data it
    accumulated before failing.
    """

    def __init__(self, scanner: str):
        self.scanner = scanner
        self._points_total = 0
        self._requests_sent = 0
        self._points: dict[tuple[str, str], PointCoverage] = {}
        self._capped = False
        self._ran = False
        self._skip_reason: str | None = None
        self._error: str | None = None
        self._partial_error: str | None = None

    def add_flow(
        self,
        n_points: int,
        truncated_keys: Iterable[object] = (),
        *,
        capped: bool = False,
        requests_sent: int = 0,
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
            requests_sent: HTTP requests the scanner sent during this flow
                (payload replays + clean baselines). Non-integer values
                (mocks, legacy shapes) contribute nothing.
        """
        reqs = requests_sent if type(requests_sent) is int else 0
        if n_points <= 0 and reqs <= 0:
            return  # no real activity: does not mark the scanner as ran
        self._ran = True
        self._points_total += max(0, int(n_points))
        self._requests_sent += max(0, reqs)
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
        self._capped = self._capped or (capped is True)

    def add_ran(
        self,
        *,
        points_total: int = 0,
        requests_sent: int = 0,
        capped: bool = False,
        truncated_keys: Iterable[object] = (),
    ) -> None:
        """Mark the scanner as ran even when it tested zero points.

        Flow-level scanners (e.g. ``cors``, ``authorization-matrix``) have no
        injection points to count but did run and may have sent requests;
        unlike :meth:`add_flow`, this marks ``_ran`` unconditionally.

        Args:
            points_total: Points tested (usually ``0`` for flow-level scanners).
            requests_sent: HTTP requests sent during the run.
            capped: Whether a budget envelope cut anything (sticky).
            truncated_keys: Point keys cut short by the budget.
        """
        reqs = requests_sent if type(requests_sent) is int else 0
        self._ran = True
        self._points_total += max(0, int(points_total))
        self._requests_sent += max(0, reqs)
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
        self._capped = self._capped or (capped is True)

    def add_skip(self, reason: str) -> None:
        """Record that the scanner skipped a flow because nothing was injectable.

        The first non-empty (stripped) reason wins; later skips do not
        overwrite it.
        """
        if self._skip_reason is not None:
            return
        text = (reason or "").strip()
        if text:
            self._skip_reason = text

    def add_failure(self, error: str) -> None:
        """Record that the scanner failed with ``error`` (sanitized)."""
        self._error = sanitize_coverage_error(error)

    def add_partial_error(self, error: str) -> None:
        """Record degraded work: some stages failed while others completed.

        Unlike :meth:`add_failure` this does **not** force ``failed`` status:
        the sanitized text is reported as ``error`` while the scanner keeps
        its ``ran`` status (precedence ``failed > ran``: a later
        :meth:`add_failure` wins and overrides it).
        """
        text = sanitize_coverage_error(error)
        if text:
            self._partial_error = text

    def take(self) -> dict | None:
        """Read the aggregated coverage and reset the accumulator.

        Returns:
            The :meth:`ScanCoverage.to_dict` of everything accumulated since
            the last ``take``, or ``None`` when the scanner saw no real
            activity (never ran, or every flow had nothing injectable and no
            skip/failure was recorded — nothing to report). The accumulator
            is empty afterwards.

        Status precedence: ``failed`` > ``ran`` > ``skipped``. A failed report
        keeps the partial points/requests accumulated before the failure; a
        skipped report zeroes them (nothing ran).
        """
        if self._error is not None:
            coverage = ScanCoverage(
                scanner=self.scanner,
                points_total=self._points_total,
                points_truncated=sum(1 for p in self._points.values() if p.truncated),
                points=[self._points[identity] for identity in sorted(self._points)],
                capped=self._capped,
                status="failed",
                requests_sent=self._requests_sent,
                error=self._error,
            )
            self._reset()
            return coverage.to_dict()
        if self._ran:
            coverage = ScanCoverage(
                scanner=self.scanner,
                points_total=self._points_total,
                points_truncated=sum(1 for p in self._points.values() if p.truncated),
                points=[self._points[identity] for identity in sorted(self._points)],
                capped=self._capped,
                status="ran",
                requests_sent=self._requests_sent,
                error=self._partial_error,
            )
            self._reset()
            return coverage.to_dict()
        if self._skip_reason is not None:
            coverage = ScanCoverage(
                scanner=self.scanner,
                status="skipped",
                skip_reason=self._skip_reason,
            )
            self._reset()
            return coverage.to_dict()
        self._reset()
        return None

    def _reset(self) -> None:
        """Clear every counter and status flag (called by :meth:`take`)."""
        self._points_total = 0
        self._requests_sent = 0
        self._points = {}
        self._capped = False
        self._ran = False
        self._skip_reason = None
        self._error = None
        self._partial_error = None


@dataclass
class CoverageSummary:
    """Scan-wide aggregation of the per-scanner coverage dicts.

    Attributes:
        ran_count: Scanners whose status is ``"ran"`` (legacy dicts without a
            ``status`` key count as ran).
        skipped_count: Scanners that reported ``"skipped"``.
        failed_count: Scanners that reported ``"failed"``.
        points_total: Injection points tested across all scanners.
        points_truncated: Points cut short by the budget across all scanners.
        requests_sent: HTTP requests sent across all scanners.
        capped_any: True when at least one scanner had its flow envelope cut.
    """

    ran_count: int = 0
    skipped_count: int = 0
    failed_count: int = 0
    points_total: int = 0
    points_truncated: int = 0
    requests_sent: int = 0
    capped_any: bool = False


def summarize_scanners(coverage_by_scanner: dict[str, dict]) -> CoverageSummary:
    """Aggregate per-scanner coverage dicts into a :class:`CoverageSummary`.

    Same input as :func:`summarize` (``{scanner_name: ScanCoverage.to_dict()}``)
    but also counts the ``ran`` / ``skipped`` / ``failed`` statuses and the
    requests sent, so the CLI can tell the user *why* a scanner was silent.

    Args:
        coverage_by_scanner: Coverage dicts as returned by
            ``PluginLoader.collect_coverage``. Non-dict entries are ignored;
            a dict without ``"status"`` (legacy) counts as ``"ran"``.

    Returns:
        The summed :class:`CoverageSummary`.
    """
    summary = CoverageSummary()
    for entry in coverage_by_scanner.values():
        if not isinstance(entry, dict):
            continue
        status = entry.get("status") or "ran"
        if status == "skipped":
            summary.skipped_count += 1
        elif status == "failed":
            summary.failed_count += 1
        else:
            summary.ran_count += 1
        summary.points_total += int(entry.get("points_total", 0))
        summary.points_truncated += int(entry.get("points_truncated", 0))
        requests = entry.get("requests_sent", 0)
        if type(requests) is int:
            summary.requests_sent += requests
        if entry.get("capped") is True:
            summary.capped_any = True
    return summary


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
    "VALID_COVERAGE_STATUSES",
    "CoverageAccumulator",
    "CoverageSummary",
    "PointCoverage",
    "ScanCoverage",
    "sanitize_coverage_error",
    "summarize",
    "summarize_scanners",
]