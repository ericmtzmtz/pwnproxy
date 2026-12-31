"""Scan tools: trigger/get/export a scan, plus the shared param builder.

Split out of ``server.py`` following the ``flow_tools.py`` pattern:
``get_client``/``_ok`` are injected so this module never imports ``server``,
and both MCP paths build the ``POST /scan`` params through
:func:`build_scan_params`.
"""

from __future__ import annotations

import json


def build_scan_params(
    url: str,
    scanners: str = "",
    detection_depth: str = "fast",
    evasion_level: str = "none",
    method: str = "GET",
    body: str = "",
    content_type: str = "",
    cookies: str = "",
    headers: dict[str, str] | None = None,
) -> dict[str, str]:
    """Build the ``POST /scan`` query params shared by both MCP paths.

    ``trigger_scan`` (FastMCP) and ``handle_call`` (JSON-RPC) must send the same
    params, so both go through this one builder. Empty optionals are omitted;
    ``method`` is always sent. ``headers`` is serialized as JSON — the shape the
    API expects (an object whose values are strings).
    """
    params = {"url": url, "method": method or "GET"}
    if scanners:
        params["scanners"] = scanners
    if detection_depth:
        params["detection_depth"] = detection_depth
    if evasion_level:
        params["evasion_level"] = evasion_level
    if body:
        params["body"] = body
    if content_type:
        params["content_type"] = content_type
    if cookies:
        params["cookies"] = cookies
    if headers:
        params["headers"] = json.dumps(headers)
    return params


def register_scan_tools(mcp, *, get_client, _ok) -> None:
    """Register the scan tools on a FastMCP instance."""
    @mcp.tool()
    async def trigger_scan(
        url: str,
        scanners: str = "",
        detection_depth: str = "fast",
        evasion_level: str = "none",
        method: str = "GET",
        body: str = "",
        content_type: str = "",
        cookies: str = "",
        headers: dict[str, str] | None = None,
    ) -> str:
        """Trigger a scan on a URL with detection depth and evasion level.

        ``detection_depth``: ``"fast"`` | ``"standard"`` | ``"deep"`` |
        ``"hunt"``. ``"hunt"`` runs every detection stage (FAST → STANDARD →
        DEEP) with no time ceiling per flow or point — the slowest, most
        thorough mode; it can take minutes on large targets. ``evasion_level``:
        ``"none"`` | ``"light"`` | ``"aggressive"``. Optional full POST target:
        ``method``, ``body``, ``content_type``, ``cookies``, ``headers``.
        Answers ``{"scan_id", "task_id", "status": "running"}``; poll
        ``get_scan_results`` with the ``scan_id``.

        Scope rule: the agent token is judged against the live scope on the
        URL and on every ``Host`` header value of ``headers`` — ``409`` when
        the scope is off or has no include rule, ``422`` when the target or a
        ``Host`` is out of scope — before any task row exists and without
        sending anything. Each redirect hop is judged the same way and a
        refused hop is not sent.
        """
        return _ok(
            await get_client().post(
                "/scan",
                params=build_scan_params(
                    url,
                    scanners=scanners,
                    detection_depth=detection_depth,
                    evasion_level=evasion_level,
                    method=method,
                    body=body,
                    content_type=content_type,
                    cookies=cookies,
                    headers=headers,
                ),
            )
        )

    @mcp.tool()
    async def get_scan_results(scan_id: str) -> str:
        """Get scan task results: status, findings and per-scanner coverage.

        The ``coverage`` dict maps each scanner name to its report with
        ``status`` (``"ran"`` / ``"skipped"`` / ``"failed"``), ``points_total``,
        ``points_truncated``, ``requests_sent``, ``requests_failed``,
        ``skip_reason`` (why a scanner had nothing to test) and ``error``
        (why it failed, or how many requests got no response).
        A scanner with ``requests_failed`` > 0 is NOT clean: some or all of
        its requests got no response (network error, timeout, unbuildable), so
        a missing finding proves nothing. A scanner with ``status="ran"`` and
        a non-empty ``error`` is NOT clean either: part of the scanner did not
        run (e.g. the OOB callback server was not up), so read ``error``.
        """
        return _ok(await get_client().get(f"/scan/{scan_id}"))

    @mcp.tool()
    async def export_results(scan_id: str, format: str = "json") -> str:
        return _ok(await get_client().get(f"/export/{scan_id}", params={"format": format}))
