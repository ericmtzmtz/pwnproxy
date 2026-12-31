"""Account real HTTP requests sent by scans in the hunt run's request count.

A specialist's request budget counts *tool calls*: one ``trigger_scan`` costs
one call, however many HTTP requests the scan really sends (one per scanner
point: a small scan sends dozens). ``hunt_events.request_count`` is different:
``hunt_budget`` sums it per ``target_host`` to report how much traffic the run
spent on a host, so it must carry the scan's real ``requests_sent`` from its
coverage, not the call count.

This module turns the raw ``trigger_scan`` / ``get_scan_results`` tool answers
of one step into the number of new requests to add:

- A finished scan counts the sum of ``requests_sent`` across its per-scanner
  coverage entries.
- A scan still running (the tool answered with a timeout payload and no
  coverage) counts one: the call reached the target. When a later read of the
  same scan carries the full coverage, only the difference is added.
- Every scan id is counted ONCE per run: a re-read of the same scan (same or
  another task) adds nothing, so the sum is never double-counted.

The ledger lives in process memory, keyed by run id (a run is one UUID and its
turns all go through the same worker process); it is not persisted, so after a
process restart a re-read of an old scan could be counted again — the same
in-process bookkeeping the worker already keeps for enqueued approvals.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

#: The tools whose answer carries a scan's coverage.
SCAN_ACCOUNTING_TOOLS: frozenset[str] = frozenset({"trigger_scan", "get_scan_results"})

#: Scan states that mean the scan is over (its coverage is final).
_TERMINAL_SCAN_STATUSES: frozenset[str] = frozenset({"completed", "failed", "cancelled"})


@dataclass
class ScanRequestLedger:
    """Per-run ledger of the requests already counted for each scan id."""

    _counted: dict[str, int] = field(default_factory=dict)

    def record(self, scan_id: str, *, requests: int) -> int:
        """Count ``requests`` for *scan_id*; return the NEW requests to add.

        Counts are monotonic per scan id: a lower reading (a partial read, a
        re-read) never subtracts, and a re-read of the same total adds 0.
        """
        previous = self._counted.get(scan_id, 0)
        if requests <= previous:
            return 0
        self._counted[scan_id] = requests
        return requests - previous


#: One ledger per run id for the lifetime of the worker process.
_LEDGERS: dict[str, ScanRequestLedger] = {}


def ledger_for(run_id: str) -> ScanRequestLedger:
    """The ledger of *run_id* (created on first use)."""
    ledger = _LEDGERS.get(run_id)
    if ledger is None:
        ledger = ScanRequestLedger()
        _LEDGERS[run_id] = ledger
    return ledger


def _int(value: Any) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) else 0


@dataclass(frozen=True)
class ScanReading:
    """What one scan tool answer says about the requests it spent."""

    scan_id: str
    requests: int
    host: str | None


def read_scan_output(tool_name: str, raw_content: str) -> ScanReading | None:
    """Parse one ``trigger_scan``/``get_scan_results`` answer, or ``None``.

    ``None`` when the tool is not a scan tool, when the answer is not the JSON
    payload (an ``error: ...`` answer), or when the payload carries no scan id.
    """
    if tool_name not in SCAN_ACCOUNTING_TOOLS:
        return None
    try:
        payload = json.loads(raw_content)
    except (TypeError, ValueError):
        return None
    if not isinstance(payload, dict):
        return None
    scan_id = payload.get("scan_id")
    if not isinstance(scan_id, str) or not scan_id:
        return None
    status = str(payload.get("status") or "").lower()
    coverage = payload.get("coverage")
    total = 0
    has_coverage = isinstance(coverage, dict) and bool(coverage)
    if isinstance(coverage, dict):
        for report in coverage.values():
            if isinstance(report, dict):
                total += _int(report.get("requests_sent"))
    if status in _TERMINAL_SCAN_STATUSES:
        requests = total
    elif has_coverage and total > 0:
        # A running scan that already reported coverage: count what it spent
        # so far (a later read only adds the difference).
        requests = total
    else:
        # Still running with nothing known: the call itself reached the target.
        requests = 1
    host = _host_of(payload.get("url"))
    return ScanReading(scan_id=scan_id, requests=requests, host=host)


def _host_of(url: Any) -> str | None:
    """The bare host of *url* (``None`` when it does not parse or has none)."""
    if not isinstance(url, str) or not url:
        return None
    try:
        host = urlsplit(url).hostname
    except ValueError:
        return None
    return host or None


def scan_request_deltas(
    tool_outputs: tuple[tuple[str, str], ...], ledger: ScanRequestLedger
) -> tuple[int, list[tuple[str, int]]]:
    """Count this step's scan tools against *ledger*.

    Returns ``(scan_calls, host_deltas)``: ``scan_calls`` is how many of these
    outputs were ``trigger_scan`` calls (each spent one *tool call* on the task
    budget, which the caller must not add on top of the real requests), and
    ``host_deltas`` is the new requests per host (scan host, deduped per scan
    id).
    """
    scan_calls = 0
    by_host: dict[str, int] = {}
    for tool_name, raw in tool_outputs:
        if tool_name == "trigger_scan":
            scan_calls += 1
        reading = read_scan_output(tool_name, raw)
        if reading is None:
            continue
        delta = ledger.record(reading.scan_id, requests=reading.requests)
        if delta <= 0:
            continue
        host = reading.host or ""
        if host:
            by_host[host] = by_host.get(host, 0) + delta
        else:
            by_host[""] = by_host.get("", 0) + delta
    return scan_calls, list(by_host.items())


__all__ = [
    "SCAN_ACCOUNTING_TOOLS",
    "ScanReading",
    "ScanRequestLedger",
    "ledger_for",
    "read_scan_output",
    "scan_request_deltas",
]
