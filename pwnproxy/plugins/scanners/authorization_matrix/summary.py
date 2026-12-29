"""Counters of one plugin session: what the matrix saw and what it concluded.

The live matrix has no "job" to return a summary for, so the counters live here and
the operator reads them in the log (at the end of the plugin's life). Tests read
them through ``AuthorizationMatrixPlugin.runner.summary``.

Two counts matter beyond the obvious ones:

* ``degraded``: cells shaped like a leak but **without** a seeded marker. They are
  not findings; they are the number that tells the operator whether seeding markers
  is worth it;
* ``omitted_requests``: requests the matrix refused to send because their method can
  change state.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from pwnproxy.plugins.scanners.authorization_matrix.verdicts import LEAK, CellVerdict


@dataclass
class MatrixSummary:
    """What the plugin session did so far.

    Attributes:
        flows_seen: Flows delivered by the core.
        flows_replayed: Flows that produced at least one cell.
        cells: Cells evaluated, whatever their verdict.
        by_verdict: Count per verdict (``leak``/``protected``/``inconclusive``/
            ``not_applicable``).
        by_confidence: Count per confidence (``confirmed``/``inferred``/``tentative``).
        findings: Findings actually emitted (confirmed leaks only).
        degraded: Leak-shaped cells that were **not** reported (no marker).
        static_skipped: Flows skipped as static resources.
        duplicates_skipped: Flows skipped because the same request was already tested.
            A flow dropped because its captured baseline was not usable (``304``,
            ``5xx``, no body) is a ``not_applicable`` cell instead: it never spends
            the URL.
        host_skipped: Flows ignored because no identity declares their host.
        unknown_origin: Flows whose credentials match no stored identity of that host.
        omitted_requests: Requests refused because their method can change state.
        refreshes: Refresh attempts that produced a new credential.
        refresh_failures: Refresh attempts that did not.
        expired: Labels that became expired during this session.
        halted: Whether replaying stopped for lack of a live attacker.
    """

    flows_seen: int = 0
    flows_replayed: int = 0
    cells: int = 0
    by_verdict: Counter[str] = field(default_factory=Counter)
    by_confidence: Counter[str] = field(default_factory=Counter)
    findings: int = 0
    degraded: int = 0
    static_skipped: int = 0
    duplicates_skipped: int = 0
    host_skipped: int = 0
    unknown_origin: int = 0
    omitted_requests: int = 0
    refreshes: int = 0
    refresh_failures: int = 0
    expired: list[str] = field(default_factory=list)
    halted: bool = False

    def record(self, verdict: CellVerdict) -> None:
        """Account one evaluated cell."""
        self.cells += 1
        self.by_verdict[verdict.verdict] += 1
        if verdict.confidence:
            self.by_confidence[verdict.confidence] += 1
        if verdict.verdict == LEAK and not verdict.reported:
            self.degraded += 1
        if verdict.reported:
            self.findings += 1

    def as_dict(self) -> dict[str, Any]:
        """Serialise for the log and for the tests."""
        return {
            "flows_seen": self.flows_seen,
            "flows_replayed": self.flows_replayed,
            "cells": self.cells,
            "by_verdict": dict(sorted(self.by_verdict.items())),
            "by_confidence": dict(sorted(self.by_confidence.items())),
            "findings": self.findings,
            "degraded": self.degraded,
            "static_skipped": self.static_skipped,
            "duplicates_skipped": self.duplicates_skipped,
            "host_skipped": self.host_skipped,
            "unknown_origin": self.unknown_origin,
            "omitted_requests": self.omitted_requests,
            "refreshes": self.refreshes,
            "refresh_failures": self.refresh_failures,
            "expired": sorted(self.expired),
            "halted": self.halted,
        }
