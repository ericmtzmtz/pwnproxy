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

Redirects are followed by httpx (``follow_redirects=True``) unless the caller
passes ``target_blocked`` — the scope-gated mode (task 0.2 of
``pwnagent-framework-gaps``). Then every hop is judged before it is sent: the
initial URL, and each redirect's absolute URL with the ``Host`` it will carry.
A refused hop is never sent; the redirect response that points at it becomes
the base of the scan (``blocked_redirect_out`` says which hop was dropped).
"""

from __future__ import annotations

import inspect
import json
import logging
import time
import uuid
from collections import Counter
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

import httpx

from pwnproxy.plugins.core.base import Finding
from pwnproxy.shared.models import Flow
from pwnproxy.shared.send_gate import on_request
from pwnproxy.shared.session_headers import add_session_headers

logger = logging.getLogger(__name__)

#: Scope verdict of one hop: ``(url, host_header) -> reason``; ``None`` allows.
#: Awaitable verdicts are awaited: the REST gate passes an async function (it
#: moves the blocking link-local DNS check off the event loop). A synchronous
#: callable is called directly.
TargetBlocked = Callable[[str, str | None], str | None | Awaitable[str | None]]


async def _judge(
    target_blocked: TargetBlocked, url: str, host_header: str | None
) -> str | None:
    """Call *target_blocked*, awaiting the verdict when it is awaitable."""
    verdict = target_blocked(url, host_header)
    if inspect.isawaitable(verdict):
        return await verdict
    return verdict


async def _send_scoped(
    client: httpx.AsyncClient,
    method: str,
    target: str,
    headers: dict[str, str],
    body_bytes: bytes | None,
    target_blocked: TargetBlocked,
    blocked_redirect_out: dict[str, str] | None,
) -> httpx.Response:
    """Send the initial request and follow redirects one judged hop at a time.

    ``follow_redirects=False`` on the client: each hop is built by httpx
    itself (``Response.next_request``) so method, body, cookies,
    ``Authorization`` and ``Host`` keep the semantics httpx gives them, and
    judged with its absolute URL and the ``Host`` it really carries before it
    is sent.

    * The initial URL is judged right before sending it: the scope may have
      changed since the task row was created. A refusal raises
      :class:`ScopeRefusedError` and nothing is sent.
    * A refused redirect hop is not sent. The redirect response is returned
      and the skipped hop is recorded in ``blocked_redirect_out`` plus a
      warning.
    * The hop cap is httpx's own ``max_redirects`` and raises its
      :class:`httpx.TooManyRedirects` (without sending past the cap).

    Only the final response is returned: the caller keeps the *original*
    request's headers for the :class:`~pwnproxy.shared.models.Flow`, since the
    flow's ``url``, ``method`` and ``request_body`` are the original ones too.
    """
    host_header = _dict_header(headers, "host")
    reason = await _judge(target_blocked, target, host_header)
    if reason is not None:
        raise ScopeRefusedError(target, reason)

    response = await client.request(method, target, headers=headers, content=body_bytes)
    redirects = 0
    while response.has_redirect_location and response.next_request is not None:
        if redirects >= client.max_redirects:
            await response.aclose()
            raise httpx.TooManyRedirects(
                "Exceeded maximum allowed redirects.", request=response.next_request
            )
        redirects += 1
        hop = response.next_request
        hop_url = str(hop.url)
        hop_host = _header_value(hop.headers, "host")
        reason = await _judge(target_blocked, hop_url, hop_host)
        if reason is not None:
            blocked = {"url": hop_url, "reason": reason}
            if blocked_redirect_out is not None:
                blocked_redirect_out.update(blocked)
            logger.warning(
                "Scan of %s: redirect to %s was not followed (%s)", target, hop_url, reason
            )
            return response
        response = await client.send(hop)
    return response


def _header_value(headers: httpx.Headers, name: str) -> str | None:
    """The value *name* carries on the wire, matched case-insensitively.

    ``httpx.Headers.get`` joins repeated values with a comma; the wire carries
    the last one for ``Host`` (and so do the multi-dict lookups downstream),
    so the last match is the one named here.
    """
    value: str | None = None
    for key, item in headers.multi_items():
        if key.lower() == name:
            value = item
    return value


def _dict_header(headers: dict[str, str], name: str) -> str | None:
    """The value *name* has in a plain dict, matched case-insensitively."""
    value: str | None = None
    for key, item in headers.items():
        if key.lower() == name:
            value = item
    return value


class ScopeRefusedError(RuntimeError):
    """The target is refused by the scope gate before any byte is sent."""

    def __init__(self, url: str, reason: str) -> None:
        self.url = url
        self.reason = reason
        super().__init__(f"Target {url} refused: {reason}")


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
    target_blocked: TargetBlocked | None = None,
    blocked_redirect_out: dict[str, str] | None = None,
) -> list[Finding]:
    """Request ``target`` once and run every loaded scanner on the flow.

    Args:
        loader: A ``PluginLoader`` with the scanners already loaded.
        target: URL to fetch.
        timeout: HTTP timeout in seconds.
        extra_headers: Headers to send on top of the ``Host`` derivation.
            A ``Host`` here (any casing) replaces the derived one, so the
            request carries a single ``Host`` header.
        method: HTTP method (already upper-cased by the caller).
        body: Raw request body; ignored by the caller for GET/HEAD.
        coverage_out: Optional dict filled in place with the scan's coverage
            (``{scanner_name: ScanCoverage.to_dict()}``) so the caller can
            reuse what :meth:`_log_scan_to_db` consumed (read + reset).
        db_path: Override for the ``scan_log`` database (tests point it at a
            temporary file); ``None`` keeps the store default
            (``PWNPROXY_CONFIG_DIR`` or ``~/.pwnproxy/scanner_results.db``).
        target_blocked: Scope verdict of one hop, ``(url, host_header)`` ->
            reason or ``None``. Without it redirects are followed by httpx as
            they always were (the CLI path). With it the client uses
            ``follow_redirects=False`` and every hop is judged before it is
            sent (see :func:`_send_scoped`).
        blocked_redirect_out: Filled in place with ``{"url", "reason"}`` when a
            redirect hop was refused (only with *target_blocked*); untouched
            otherwise.

    Returns:
        Every finding produced by the loaded scanners.

    Raises:
        ScopeRefusedError: *target_blocked* refused the initial URL; nothing
            was sent.
        httpx.HTTPError: the target could not be fetched (including
            :class:`httpx.TooManyRedirects` past the hop cap).
    """
    start = time.monotonic()

    headers = {"host": httpx.URL(target).host or ""}
    # The client's ``Host`` (any casing) replaces the derived one: an
    # ``update`` would leave both flavours in the dict and httpx would put
    # two ``Host`` headers on the wire.
    if extra_headers:
        client_has_host = any(key.lower() == "host" for key in extra_headers)
        if client_has_host:
            headers.pop("host", None)
        headers.update(extra_headers)

    body_bytes = body.encode() if body else None
    scoped = target_blocked is not None
    async with httpx.AsyncClient(
        timeout=httpx.Timeout(timeout),
        follow_redirects=not scoped,
        event_hooks={"request": [on_request, add_session_headers]},
    ) as client:
        if target_blocked is not None:
            resp = await _send_scoped(
                client, method, target, headers, body_bytes, target_blocked, blocked_redirect_out
            )
        else:
            resp = await client.request(method, target, headers=headers, content=body_bytes)

    flow = Flow(
        id=str(uuid.uuid4()),
        method=method,
        url=target,
        # The ORIGINAL request's headers: ``url``, ``method`` and
        # ``request_body`` above are the original target's too. A redirect the
        # scan followed changed the wire of a later hop, not this request.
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
