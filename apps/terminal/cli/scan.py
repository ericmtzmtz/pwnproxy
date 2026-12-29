import asyncio
import logging
import time

import typer
from rich.console import Console
from rich.markup import escape

from pwnproxy.plugins.core.base import Finding
from pwnproxy.plugins.core.catalog import build_scan_loader, scan_config
from pwnproxy.plugins.core.loader import PluginLoader
from pwnproxy.services.findings.engine import ExportEngine
from pwnproxy.services.scan.runner import scan_target
from pwnproxy.shared.ports import DEFAULT_CALLBACK_PORT
from pwnproxy.shared.scan.coverage import summarize, summarize_scanners
from pwnproxy.shared.scan.stage import MANUAL_SCAN_DEPTHS

logger = logging.getLogger(__name__)
console = Console()

app = typer.Typer(help="Run standalone security scans")


@app.command()
def url(
    target: str = typer.Argument(..., help="Target URL to scan"),
    scanners: str = typer.Option("", "--scanners", "-s", help="Comma-separated scanner names (default: all active)"),
    timeout: int = typer.Option(60, "--timeout", "-t", help="Scan timeout in seconds"),
    output: str = typer.Option("json", "--output", "-o", help="Output format: json, sarif, html, pdf"),
    output_file: str | None = typer.Option(None, "--output-file", "-f", help="Output file path (default: stdout)"),
    cookies: list[str] | None = typer.Option(None, "--cookie", "-c", help='Cookie header, e.g. "PHPSESSID=abc; security_level=0". Repeatable.'),
    headers: list[str] | None = typer.Option(None, "--header", "-H", help='Extra header, format "Name: Value". Repeatable.'),
    method: str = typer.Option("GET", "--method", "-m", help="HTTP method for the target request (GET, POST, PUT, PATCH)"),
    data: str | None = typer.Option(None, "--data", "-d", help="Raw request body (e.g. XML or JSON payload)"),
    content_type: str | None = typer.Option(None, "--content-type", help="Content-Type header for the body (e.g. text/xml, application/json)"),
    detection_depth: str = typer.Option(
        "fast", "--depth",
        help="Detection depth: fast, standard, deep, hunt (hunt runs every stage with no time ceiling)",
    ),
    evasion_level: str = typer.Option("none", "--evasion", help="Evasion level: none, light, aggressive"),
):
    if detection_depth not in MANUAL_SCAN_DEPTHS:
        console.print(
            f"[red]Invalid --depth '{detection_depth}'.[/red] "
            f"Must be one of: {', '.join(MANUAL_SCAN_DEPTHS)}"
        )
        raise typer.Exit(code=2)

    async def _run():
        _cfg = scan_config(detection_depth, evasion_level)
        loader = await build_scan_loader(set(scanners.split(",")) if scanners else None, config=_cfg)
        extra_headers: dict[str, str] = {}
        if cookies:
            joined = "; ".join(c.strip().rstrip(";") for c in cookies if c and c.strip())
            if joined:
                extra_headers["Cookie"] = joined
        if headers:
            for item in headers:
                if not item or ":" not in item:
                    console.print(
                        "[yellow]Ignoring malformed header (expected \"Name: Value\"):[/yellow] "
                        f"{escape(item)}"
                    )
                    continue
                name, _, value = item.partition(":")
                extra_headers[name.strip()] = value.strip()
        body = data
        req_method = method.upper()
        if body and req_method == "GET":
            console.print("[yellow]Warning: --data ignored with --method GET. Use --method POST (or PUT/PATCH) to send a body.[/yellow]")
            body = None
        if body and content_type:
            extra_headers["Content-Type"] = content_type
        coverage: dict[str, dict] = {}
        findings = await _scan_target(
            loader, target, timeout,
            method=req_method, body=body, extra_headers=extra_headers,
            coverage_out=coverage,
        )  # config is baked into loader; _scan_target no longer takes depth/evasion
        _output_findings(findings, output, output_file, coverage=coverage)
        if findings:
            raise typer.Exit(1)

    try:
        asyncio.run(_run())
    except typer.Exit as e:
        if e.exit_code:
            raise
    except Exception as e:
        # ``escape``: the message may name ``[plugin.activation]``, which Rich
        # would otherwise swallow as markup.
        console.print(f"[red]Scan failed:[/red] {escape(str(e))}")
        if logger.isEnabledFor(logging.DEBUG):
            logger.exception("Scan error")
        raise typer.Exit(2) from e


def _resolve_scanner_config(
    detection_depth: str = "fast",
    evasion_level: str = "none",
    callback_port: int = DEFAULT_CALLBACK_PORT,
) -> dict:
    """Deprecated alias of :func:`pwnproxy.plugins.core.catalog.scan_config`.

    Kept for one release so out-of-tree callers keep working; new code must
    import ``scan_config`` from the catalog. ``callback_port`` is accepted and
    **ignored**: the OOB callback address is a process-wide property of the
    global ``HTTPCallbackServer`` (``pwnproxy start --oob-public-host`` and
    friends), no longer a per-scan setting (openspec ``oob-public-address``).
    It is not forwarded to ``scan_config``, which no longer takes it.
    """
    return scan_config(detection_depth, evasion_level)


async def _build_scan_loader(
    scanners: set[str] | None = None,
    disabled_plugins: list[str] | None = None,
    config: dict | None = None,
) -> PluginLoader:
    """Deprecated alias of :func:`pwnproxy.plugins.core.catalog.build_scan_loader`.

    The scanner registry used to live here as a hardcoded dict; it now comes
    from the plugin catalog (built-ins + installed entry points). Kept for one
    release so out-of-tree callers keep working.
    """
    return await build_scan_loader(scanners, disabled_plugins, config)


async def _scan_target(
    loader: PluginLoader,
    target: str,
    timeout: int,
    extra_headers: dict[str, str] | None = None,
    method: str = "GET",
    body: str | None = None,
    coverage_out: dict[str, dict] | None = None,
) -> list[Finding]:
    """Print the scan banner, delegate to the shared one-shot runner.

    Also reports the run's coverage: when the budget truncated at least one
    injection point, one plain-English line follows the ``Completed`` line
    (never internal keys), and the per-scanner coverage dicts are handed to
    ``coverage_out`` for the SARIF export.
    """
    console.print(f"[cyan]Scanning:[/cyan] {target}")
    start = time.monotonic()
    coverage: dict[str, dict] = {}
    try:
        findings = await scan_target(
            loader, target, timeout,
            extra_headers=extra_headers, method=method, body=body,
            coverage_out=coverage,
        )
    except Exception as exc:
        console.print(f"[red]Request failed:[/red] {escape(str(exc))}")
        raise
    elapsed = time.monotonic() - start
    console.print(f"[cyan]Completed in[/cyan] {elapsed:.1f}s — [bold]{len(findings)}[/bold] finding(s)")
    _print_coverage_note(coverage)
    _print_xss_scope_note(findings)
    if coverage_out is not None:
        coverage_out.update(coverage)
    return findings


def _print_coverage_note(coverage: dict[str, dict]) -> None:
    """Print the glass-box coverage notes after a scan.

    * Budget truncation: ``Coverage: 3 of 12 point(s) truncated by the scan
      budget`` when at least one point was cut (nothing when none was).
    * Incomplete scanners: ``Incomplete: <name> (<error>)`` — one line per
      scanner that ran but could not make one of its checks (``status="ran"``
      with a non-empty ``error``); a missing finding from it proves nothing.
      An empty or whitespace-only ``error`` prints nothing.
    * Skipped scanners: ``Skipped: <name> (<skip_reason>)`` — one line per
      scanner that had nothing injectable to test.
    * Failed scanners: ``Failed: <name> (<error>)`` - one line per scanner
      that raised during the scan (or whose requests all got no response).
    * Lost requests: ``Requests: <sent> sent, <failed> failed`` - only when
      at least one request of the scan got no response; a legacy coverage
      dict without ``requests_failed`` never prints it.

    A clean run where every scanner ran without error (or a legacy dict
    without ``status``) and nothing was truncated prints nothing extra.
    """
    total, truncated, _capped = summarize(coverage)
    if truncated > 0:
        console.print(
            f"Coverage: {truncated} of {total} point(s) truncated by the scan budget"
        )
    summary = summarize_scanners(coverage)
    if summary.requests_failed > 0:
        console.print(
            f"Requests: {summary.requests_sent} sent, {summary.requests_failed} failed"
        )
    for name, entry in coverage.items():
        if not isinstance(entry, dict):
            continue
        status = entry.get("status") or "ran"
        if status == "skipped":
            reason = entry.get("skip_reason") or "no injectable parameters"
            console.print(f"Skipped: {escape(str(name))} ({escape(str(reason))})")
        elif status == "failed":
            error = entry.get("error") or "unknown error"
            console.print(f"Failed: {escape(str(name))} ({escape(str(error))})")
        elif status == "ran":
            error = entry.get("error")
            if error and str(error).strip():
                console.print(f"Incomplete: {escape(str(name))} ({escape(str(error))})")


def _print_xss_scope_note(findings: list[Finding]) -> None:
    """Declare the XSS detector's coverage scope instead of implying absence
    means the surface is XSS-free (task 7.1)."""
    if any(f.technique == "reflected-xss" for f in findings):
        return
    console.print(
        "[dim]Note: no reflected-XSS reported. The XSS scanner only flags exploitable "
        "breakouts (unescaped markup / attribute, JS string, URI, comment, SVG); "
        "absence of a finding does NOT guarantee the surface is XSS-free, only that "
        "no reflectable breakout was confirmed in the declared contexts.[/dim]"
    )


def _output_findings(
    findings: list[Finding],
    fmt: str,
    output_file: str | None,
    coverage: dict | None = None,
) -> None:
    """Write the export; only the SARIF format embeds the coverage property."""
    engine = ExportEngine(findings, coverage=coverage)
    result = engine.write(fmt, output_file)
    if output_file:
        console.print(f"[green]Written:[/green] {output_file}")
    else:
        print(result)
