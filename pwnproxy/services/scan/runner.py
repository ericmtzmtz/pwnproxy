"""One-shot scan runner shared by the CLI and the REST API.

Sends a single request to a target, wraps the exchange in a :class:`Flow` and
runs every scanner the loader has. It lives under ``services/`` — not in
``apps/terminal/cli/scan.py`` — because ``pwnproxy.transport.rest.tasks`` needs
it and the transport layer must not import the CLI (enforced by
``tests/architecture/test_layering.py``).

The CLI keeps a thin wrapper around this function for the console output; the
runner itself prints nothing so it is safe to call from a background task.

After the run the runner also closes the coverage loop
(``openspec/changes/scan-coverage-channel``): it reads the loaders'
per-scanner coverage (``collect_coverage``, read + reset), hands it to the
caller through ``coverage_out`` and persists one ``scan_log`` row per scanner
that reported coverage (best effort — a logging failure never fails a scan).
"""

from __future__ import annotations

import json
import logging
import time
import uuid
from collections import Counter
from pathlib import Path
from typing import Any

import httpx

from pwnproxy.plugins.core.base import Finding
from pwnproxy.shared.models import Flow

logger = logging.getLogger(__name__)


async def scan_target(
    loader: Any,
    target: str,
    timeout: int,
    extra_headers: dict[str, str] | None = None,
    method: str = "GET",
    body: str | None = None,
    *,
    coverage_out: dict[str, dict] | None = None,
    db_path: str | Path | None = None,
) -> list[Finding]:
    """Request ``target`` once and run every loaded scanner on the flow.

    Args:
        loader: A ``PluginLoader`` with the scanners already loaded.
        target: URL to fetch.
        timeout: HTTP timeout in seconds.
        extra_headers: Headers to send on top of the ``Host`` derivation.
        method: HTTP method (already upper-cased by the caller).
        body: Raw request body; ignored by the caller for GET/HEAD.
        coverage_out: Optional dict filled in place with the scan's coverage
            (``{scanner_name: ScanCoverage.to_dict()}``) so the caller can
            reuse what :meth:`_log_scan_to_db` consumed (read + reset).
        db_path: Override for the ``scan_log`` database (tests point it at a
            temporary file); ``None`` keeps the store default
            (``PWNPROXY_CONFIG_DIR`` or ``~/.pwnproxy/scanner_results.db``).

    Returns:
        Every finding produced by the loaded scanners.

    Raises:
        httpx.HTTPError: the target could not be fetched.
    """
    start = time.monotonic()

    headers = {"host": httpx.URL(target).host or ""}
    if extra_headers:
        headers.update(extra_headers)

    body_bytes = body.encode() if body else None
    async with httpx.AsyncClient(timeout=httpx.Timeout(timeout), follow_redirects=True) as client:
        resp = await client.request(method, target, headers=headers, content=body_bytes)

    flow = Flow(
        id=str(uuid.uuid4()),
        method=method,
        url=target,
        request_headers=headers,
        request_body=body_bytes,
        status_code=resp.status_code,
        response_headers=dict(resp.headers),
        response_body=resp.content,
        duration_ms=(time.monotonic() - start) * 1000,
        tls=target.startswith("https"),
    )

    findings = await loader.run_scan(flow)
    duration_ms = (time.monotonic() - start) * 1000

    # Read + reset the scanners' coverage exactly once per scan; hand the
    # caller the same dict the log writer consumes.
    collect = getattr(loader, "collect_coverage", None)
    coverage = collect() if callable(collect) else {}
    if coverage_out is not None:
        coverage_out.update(coverage)

    await _log_scan_to_db(flow, findings, coverage, duration_ms, db_path)
    return findings


async def _log_scan_to_db(
    flow: Flow,
    findings: list[Finding],
    coverage: dict[str, dict],
    duration_ms: float,
    db_path: str | Path | None,
) -> None:
    """Persist one ``scan_log`` row per scanner that reported coverage.

    Best effort by design (same policy as the findings persistence in
    ``transport/rest/tasks.py``): telemetry must never fail a scan, so any
    storage error is logged as a warning. When no scanner reported coverage
    (nothing ran, or the flows had no injectable points) the database is not
    touched at all — no store, no file, no table.

    The row ``status`` mirrors the coverage ``status``: ``"ran"`` (or absent,
    for legacy dicts) becomes ``"completed"``, ``"skipped"`` and ``"failed"``
    are stored verbatim, together with ``requests_sent`` / ``requests_failed``
    / ``skip_reason`` / ``error`` (glass-box reporting).

    Args:
        flow: The scanned flow (its id/url/method identify the row).
        findings: Findings of the whole run; ``finding_count`` per row is the
            number of findings whose ``scanner`` matches the row's scanner.
        coverage: ``{scanner_name: ScanCoverage.to_dict()}`` from
            ``loader.collect_coverage()``.
        duration_ms: Real elapsed milliseconds of the whole run (one value
            per row: per-scanner timings are not tracked).
        db_path: Database override passed to :class:`ScanLogStore`.
    """
    if not coverage:
        return
    counts = Counter(f.scanner for f in findings if isinstance(getattr(f, "scanner", None), str))
    try:
        from pwnproxy.services.scan.scan_log_store import ScanLogStore

        store = ScanLogStore(str(db_path) if db_path is not None else None)
        try:
            await store.create_table()
            for scanner_name, entry in coverage.items():
                points = entry.get("points") or []
                coverage_status = entry.get("status") or "ran"
                if coverage_status == "skipped":
                    row_status = "skipped"
                elif coverage_status == "failed":
                    row_status = "failed"
                else:  # "ran" or a legacy dict without the key
                    row_status = "completed"
                await store.insert_scan_log(
                    flow_id=flow.id,
                    url=flow.url,
                    method=flow.method,
                    scanner_name=scanner_name,
                    status=row_status,
                    duration_ms=duration_ms,
                    finding_count=counts.get(scanner_name, 0),
                    truncated=int(entry.get("points_truncated", 0)),
                    truncated_points=json.dumps(points) if points else None,
                    requests_sent=int(entry.get("requests_sent", 0) or 0),
                    requests_failed=int(entry.get("requests_failed", 0) or 0),
                    skip_reason=entry.get("skip_reason"),
                    error=entry.get("error"),
                )
        finally:
            await store.dispose()
    except Exception as e:
        logger.warning("Could not write scan_log coverage rows: %s", e)
