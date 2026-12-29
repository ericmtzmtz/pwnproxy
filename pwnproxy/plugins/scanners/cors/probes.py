"""One probe of one ``Origin``: what a single try observes and how the budget counts.

The detector decides **which** origins to try and puts each one on the wire through
``point_for_flow``; this module owns the two things every try shares:

* :class:`ProbeResult` - the observable of one replay (the status, the ``ACAO`` and
  the credentials flag) and the reflection rule with the exact comparison:
  acceptance is ``2xx`` only, so a fixed header, a wildcard, a different port or a
  ``3xx`` never counts as a reflection;
* :class:`ProbeBudget` - the flow's ceiling: the counter, the refusal and the reset
  between flows. The detector's budget is ``max_requests_per_flow`` and controls are
  counted with the probes, so a flow can never exceed it.
"""

from __future__ import annotations

from dataclasses import dataclass

from pwnproxy.plugins.scanners.cors.verdict import acao_matches_sent_origin, is_accepted


class BudgetReached(Exception):
    """Raised inside a scan when the flow's replay ceiling was hit."""


@dataclass(frozen=True)
class ProbeResult:
    """One probe's observable: the status, the ``ACAO`` and the credentials flag."""

    status: int | None
    acao: str | None
    acac: bool

    def reflected_as(self, origin: str) -> bool:
        """Whether the response was accepted **and** reflected ``origin`` exactly.

        Acceptance is ``2xx`` only: a ``3xx`` proves nothing, the browser follows the
        redirect and the ``ACAO`` that decides is the one of the final response. The
        comparison is exact, so a fixed header, a wildcard or another port never
        counts.
        """
        return is_accepted(self.status) and acao_matches_sent_origin(self.acao, origin)


class ProbeBudget:
    """The replays one flow may spend, counted with its controls.

    Attributes:
        limit: Replays allowed for one flow.
    """

    def __init__(self, limit: int) -> None:
        """Create the budget.

        Args:
            limit: Replays allowed for one flow, controls included.

        Raises:
            ValueError: ``limit`` is not a positive integer.
        """
        if int(limit) < 1:
            raise ValueError(f"a flow budget needs a positive limit, got {limit!r}")
        self._limit = int(limit)
        self._sent = 0

    @property
    def limit(self) -> int:
        """Replays allowed for one flow."""
        return self._limit

    @property
    def sent(self) -> int:
        """Replays spent on the flow being scanned."""
        return self._sent

    def reset(self) -> None:
        """Start a new flow's count from zero."""
        self._sent = 0

    def spend(self) -> None:
        """Count one replay, refusing to start one that does not fit.

        Raises:
            BudgetReached: the flow's ceiling was reached.
        """
        if self._sent >= self._limit:
            raise BudgetReached
        self._sent += 1
