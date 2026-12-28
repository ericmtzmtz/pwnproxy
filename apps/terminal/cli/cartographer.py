"""``pwnproxy cartographer`` — map the hidden application surface, over the API.

The cartographer parses the JS bundles, extensions and captured traffic of the
active session into a structured app map: hidden endpoints, ghost fields, lazy
chunks, WebSocket routes and trust boundaries. This module is only a client of
that contract, so it decides nothing:

* **It waits for the task it started.** ``run`` posts to ``/cartographer/run``
  and polls ``/tasks/{id}`` until the task reaches a terminal state
  (``completed``, ``failed``, ``cancelled``); ``--no-wait`` prints the
  ``task_id`` and leaves. A failed or cancelled run shows the server's own
  error and exits ``1`` with no traceback.
* **It prints what the server says.** ``map --format json`` prints the API
  body verbatim; ``map --format table`` is the readable projection of that
  same dict — a session without a run says so in words instead of showing
  fake zeros, and a section that carries no entries is skipped, never shown
  as a table of nothing. Internal ids (flow ids, byte offsets) never reach
  the table.
* **The errors are the server's.** ``401``/token ``503`` get the shared
  explanation of :func:`pwnproxy.shared.api_client.auth_error_message`; a
  target-policy ``409`` shows ``TargetBlockedDetail.message`` verbatim; a
  ``422`` prints ``field: message``; everything else keeps the server's
  ``detail``.

The client is :func:`pwnproxy.shared.api_client.create_sync_api_client` with
the ``full`` token, so the human operator *can* pass ``--extension-dir``
(the MCP, which holds ``agent``, deliberately cannot).
"""

from __future__ import annotations

import json
import re
import time
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

import httpx
import typer

from pwnproxy.services.cartographer.schemas import HIDDEN_CATEGORIES
from pwnproxy.shared.api_client import (
    InvalidApiBaseError,
    auth_error_message,
    create_sync_api_client,
)

app = typer.Typer(
    help="Map hidden application surface from JS bundles, extensions, and traffic",
    no_args_is_help=True,
)

#: Seconds the CLI waits for one call (a run may take a while to answer).
TIMEOUT = 30.0

#: Task states that end the polling loop of ``run --wait``.
TERMINAL_STATUSES = frozenset({"completed", "failed", "cancelled"})

#: Message printed when the session has no cartographer run yet. It says the
#: truth in words: a map that was never recorded is not a map of zeros.
NO_RUN_MESSAGE = (
    "No cartographer map recorded for this session yet — "
    "run 'pwnproxy cartographer run' first."
)

#: Width of the summary labels (longest: ``High-risk boundaries:``).
SUMMARY_LABEL_WIDTH = 22


# --------------------------------------------------------------------- plumbing


def _client() -> httpx.Client:
    """Build the API client (``full`` token). Tests replace this factory.

    Raises:
        typer.Exit: ``1`` after printing the reason, when the environment names
            an invalid API base or port (no traceback).
    """
    try:
        return create_sync_api_client(timeout=TIMEOUT)
    except InvalidApiBaseError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(1) from None


def _detail(response: httpx.Response) -> Any:
    """Return the parsed ``detail`` of an error response (``None`` when absent)."""
    try:
        return response.json().get("detail")
    except (ValueError, AttributeError):
        return None


def _no_token_detail() -> str:
    """Return the body the auth middleware sends with its token ``503``.

    Imported here and not at module level: the CLI is a client, and pulling
    FastAPI into every invocation of ``pwnproxy cartographer`` to compare one
    string would be a cost paid by all commands for a rare error.
    """
    from pwnproxy.transport.rest.auth import NO_TOKEN_DETAIL

    return NO_TOKEN_DETAIL


def _safe_text(value: Any) -> str:
    """Server-controlled text rendered safely for the terminal (D19, J2c).

    Hosts, paths, field keys and ``detail`` are controlled by the audited site
    or by an agent that read it: an ``ESC[`` could erase or forge what the
    person deciding reads. Reuses
    :func:`pwnproxy.services.cartographer.discards.clean_detail` (imported here
    so a CLI invocation does not load the service, like
    :func:`_no_token_detail`): control characters, bidi overrides and
    zero-width characters disappear and every whitespace run collapses into
    one ASCII space, so a cell can never split its row into two lines.

    Args:
        value: Any value taken from a server answer (``None`` renders empty).

    Returns:
        The cleaned single-line text.
    """
    from pwnproxy.services.cartographer.discards import clean_detail

    return clean_detail("" if value is None else str(value))


def _error_text(response: httpx.Response) -> str:
    """Return the message to show for a failed response.

    ``401`` always gets the shared explanation of the credential — it is the
    only thing a ``401`` can mean. A ``503`` is ambiguous: the auth middleware
    sends it when the API has no token at all, a route sends it when the
    process has no engine; the token wording is only used when the body is
    really the auth one. A target-policy ``409`` carries
    ``{"reason", "message", "urls"}``: its ``message`` is display-ready and is
    printed verbatim. A ``422`` carries ``{"field", "message"}``: both are
    printed. Anything else keeps the server's ``detail``. The whole message
    goes through :func:`_safe_text` before it reaches the terminal.

    Args:
        response: Response with a ``4xx``/``5xx`` status.

    Returns:
        The message for a rejected credential, ``field: message`` for the
        ``422`` shape, the bare ``message`` for a policy ``409``, and
        otherwise the server's ``detail``.
    """
    detail = _detail(response)
    message = auth_error_message(response)
    if message is not None and not (
        response.status_code == 503 and detail != _no_token_detail()
    ):
        return _safe_text(message)
    if isinstance(detail, dict):
        if detail.get("field") and detail.get("message"):
            return _safe_text(f"{detail['field']}: {detail['message']}")
        if detail.get("message"):
            return _safe_text(detail["message"])
        return _safe_text(json.dumps(detail, default=str))
    if detail:
        return _safe_text(detail)
    return _safe_text(f"{response.status_code} {response.reason_phrase}: {response.text}".strip())


def _call(client: httpx.Client, method: str, path: str, **kwargs: Any) -> Any:
    """Send one request and return its JSON body (``None`` for a ``204``).

    Raises:
        typer.Exit: ``1`` after printing the reason — the server's ``detail``,
            or "cannot reach the API" when there is no answer at all.
    """
    try:
        response = client.request(method, path, **kwargs)
    except httpx.HTTPError as exc:
        address = str(client.base_url).rstrip("/")
        typer.echo(
            _safe_text(
                f"Cannot reach the pwnproxy API at {address} "
                f"({exc.__class__.__name__}: {exc}) — is it running?"
            ),
            err=True,
        )
        raise typer.Exit(1) from None
    if response.status_code >= 400:
        typer.echo(_error_text(response), err=True)
        raise typer.Exit(1)
    if response.status_code == 204:
        return None
    return response.json()


def _check_format(output_format: str) -> None:
    """Reject a ``--format`` the CLI cannot render (no silent default)."""
    if output_format not in {"table", "json"}:
        typer.echo(f"--format must be 'table' or 'json', got {output_format!r}", err=True)
        raise typer.Exit(1)


# ------------------------------------------------------------------ rendering


def _cell(value: Any) -> str:
    """Render one entry value as table text (bools as yes/no, lists joined)."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, list):
        return ", ".join(str(part) for part in value)
    return str(value)


def _short_asset(value: Any, max_len: int = 56) -> str:
    """Readable, bounded projection of a ``source_asset`` value for tables.

    URLs (``http(s)://host/path``) keep ``host/.../<tail>`` — the host plus
    the end of the path — within *max_len*; long relative paths keep
    ``...<tail>``. ``None`` and empty values render as ``"-"``. Pure function:
    the JSON format keeps the server dict verbatim, only tables use this.
    """
    text = "" if value is None else str(value).strip()
    if not text:
        return "-"
    if len(text) <= max_len:
        return text
    match = re.match(r"^https?://([^/]+)(/.*)$", text)
    if match:
        host, path = match.group(1), match.group(2)
        tail_len = max_len - len(host) - len("/...")
        tail = path[-tail_len:] if tail_len > 0 else ""
        return f"{host}/...{tail}"
    return "..." + text[-(max_len - 3):]


def _table(headers: list[str], rows: list[list[str]]) -> list[str]:
    """Render an aligned text table: one header line, then one line per row.

    Every cell goes through :func:`_safe_text` (so ``map`` tables get it too):
    no cell may carry a terminal control sequence or split its row into two
    lines. Widths are computed over the cleaned text.
    """
    safe_rows = [[_safe_text(cell) for cell in row] for row in rows]
    widths = [
        max([len(headers[i])] + [len(row[i]) for row in safe_rows])
        for i in range(len(headers))
    ]
    lines = ["  " + "  ".join(h.ljust(widths[i]) for i, h in enumerate(headers)).rstrip()]
    for row in safe_rows:
        lines.append(
            "  " + "  ".join(cell.ljust(widths[i]) for i, cell in enumerate(row)).rstrip()
        )
    return lines


def _summary_lines(summary: dict[str, Any]) -> list[str]:
    """Render one ``label value`` line per counter the summary actually carries.

    Only the keys present in the dict are printed: a missing counter is
    skipped, never shown as a fake zero.
    """

    def label(text: str) -> str:
        return f"{text:<{SUMMARY_LABEL_WIDTH}}"

    def plain(key: str, text: str) -> str | None:
        value = summary.get(key)
        return None if value is None else f"{label(text)}{value}"

    def grouped(pairs: list[tuple[str, str]], text: str) -> str | None:
        parts = [f"{summary[key]} {word}" for key, word in pairs if summary.get(key) is not None]
        return f"{label(text)}{', '.join(parts)}" if parts else None

    return [
        part
        for part in (
            plain("run_id", "Run:"),
            plain("session_id", "Session:"),
            plain("status", "Status:"),
            plain("llm_status", "LLM:"),
            f"{label('LLM note:')}{_safe_text(summary.get('llm_note'))}"
            if summary.get("llm_note")
            else None,
            grouped(
                [
                    ("bundles_scanned", "scanned"),
                    ("bundles_from_cache", "from cache"),
                    ("bundles_truncated", "truncated"),
                ],
                "Bundles:",
            ),
            plain("static_assets_fetched", "Static fetched:"),
            plain("slices_total", "Slices:"),
            grouped(
                [
                    ("shadow_endpoints_count", "shadow"),
                    ("blocked_endpoints_count", "blocked"),
                    ("observed_endpoints_count", "observed"),
                    ("unconfirmed_endpoints_count", "unconfirmed"),
                ],
                "Endpoints:",
            ),
            grouped(
                [
                    ("unsent_ghost_fields_count", "unsent"),
                    ("blind_write_fields_count", "blind-write"),
                ],
                "Ghost fields:",
            ),
            plain("lazy_chunks_hidden_count", "Lazy chunks hidden:"),
            plain("websockets_count", "WebSockets:"),
            plain("high_risk_boundaries_count", "High-risk boundaries:"),
            plain("traffic_rows_dropped", "Routes left out:"),
        )
        if part is not None
    ]


def _host_cell(entry: dict[str, Any]) -> str:
    """Host cell: the primary host plus ``+N`` other candidates when grouped."""
    host = str(entry.get("host") or "")
    candidates = entry.get("candidate_hosts")
    extra = len(candidates) - 1 if isinstance(candidates, list) and len(candidates) > 1 else 0
    if extra > 0:
        return f"{host or '-'} +{extra}"
    return host or "-"


def _tested_cell(entry: dict[str, Any]) -> str:
    """One row's ``tested`` signal in words, or ``""`` when never probed.

    Reads the server's published shape only (``{tools, count, last_status,
    last_at}``); renders ``tools xN (last status)`` — e.g. ``scan+repeater x7
    (500)``. A response without the field (older server) reads as untested.
    """
    signal = entry.get("tested")
    if not isinstance(signal, dict):
        return ""
    tools = signal.get("tools")
    tool_text = "+".join(str(tool) for tool in tools) if isinstance(tools, list) else "-"
    count = signal.get("count")
    status = signal.get("last_status")
    return f"{tool_text} x{count} ({status})"


def _endpoints_table(entries: list[dict[str, Any]]) -> list[str]:
    headers = ["kind", "risk", "category", "method", "host", "path"]
    # ``access`` appears only when some row carries it (like ``discarded``):
    # an older response without the field must not grow a dead column.
    varies = any(bool(entry.get("access_varies")) for entry in entries)
    if varies:
        headers.append("access")
    marked = any(bool(entry.get("discarded")) for entry in entries)
    if marked:
        headers.append("discarded")
    probed = any(isinstance(entry.get("tested"), dict) for entry in entries)
    if probed:
        headers.append("tested")
    rows = []
    for entry in entries:
        row = [
            _cell(entry.get("kind")),
            _cell(entry.get("risk")),
            _cell(entry.get("category")),
            _cell(entry.get("method")),
            _host_cell(entry),
            _cell(entry.get("path_template")),
        ]
        if varies:
            row.append("varies" if entry.get("access_varies") else "")
        if marked:
            row.append(_cell(bool(entry.get("discarded"))))
        if probed:
            row.append(_tested_cell(entry))
        rows.append(row)
    return _table(headers, rows)


def _hidden_counts_line(category_counts: Any) -> str | None:
    """One line counting the hidden endpoint categories, or ``None``.

    Reads the server's ``category_counts`` only; a response without the dict
    (older server) or with no hidden rows prints nothing — never a fake zero.
    """
    if not isinstance(category_counts, dict):
        return None
    hidden = [
        (name, value)
        for name, value in category_counts.items()
        if name in HIDDEN_CATEGORIES and isinstance(value, int) and value > 0
    ]
    if not hidden:
        return None
    total = sum(value for _, value in hidden)
    breakdown = ", ".join(f"{name} {value}" for name, value in hidden)
    return f"Hidden endpoints: {total} ({breakdown})"


def _positive_count(value: Any) -> int | None:
    """A positive integer counter from the server, else ``None`` (never a fake zero)."""
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        return None
    return value


def _discarded_count_lines(data: dict[str, Any]) -> list[str]:
    """Count lines of the discarded rows and ghost fields (D19, J2c).

    Same rule as :func:`_hidden_counts_line`: a missing counter or ``0``
    prints nothing. The endpoint line adds ``(N new since the decision)``
    when the server reported new rows, or ``(new since the decision:
    unknown)`` when ``discarded_new_count`` is ``null``.
    """
    lines: list[str] = []
    endpoints_count = _positive_count(data.get("discarded_count"))
    if endpoints_count is not None:
        line = f"Discarded endpoints: {endpoints_count}"
        new_value = data.get("discarded_new_count")
        if new_value is None:
            line += " (new since the decision: unknown)"
        elif not isinstance(new_value, bool) and isinstance(new_value, int) and new_value > 0:
            line += f" ({new_value} new since the decision)"
        lines.append(line)
    ghost_count = _positive_count(data.get("discarded_ghost_fields_count"))
    if ghost_count is not None:
        lines.append(f"Discarded ghost fields: {ghost_count}")
    return lines


def _tested_since_phrase(raw: Any) -> str:
    """``(recording since <UTC instant>)`` for a valid ``tested_since``, else ``""``.

    Naive timestamps are read as UTC (the recorder writes them); aware ones
    are converted. Anything that does not parse yields the empty string —
    the count line then stays the bare number, never a broken or fake date.
    """
    if not isinstance(raw, str) or not raw.strip():
        return ""
    try:
        moment = datetime.fromisoformat(raw.strip())
    except ValueError:
        return ""
    if moment.tzinfo is not None:
        moment = moment.astimezone(UTC)
    return f"(recording since {moment:%Y-%m-%d %H:%M} UTC)"


def _tested_lines(data: dict[str, Any]) -> list[str]:
    """Lines about the session's probe record (published ``tested`` signal).

    Same no-fake-zero rule as :func:`_discarded_count_lines`: the count line
    prints only for a positive ``tested_count`` — carrying when the recording
    started when the server published a valid ``tested_since`` — and an
    incomplete record (rows dropped at the per-session cap) says so in words.
    A response without the fields (older server) prints nothing.
    """
    lines: list[str] = []
    tested_count = _positive_count(data.get("tested_count"))
    if tested_count is not None:
        phrase = _tested_since_phrase(data.get("tested_since"))
        separator = " " if phrase else ""
        lines.append(f"Tested endpoints: {tested_count}{separator}{phrase}")
    if data.get("tested_truncated") is True:
        lines.append(
            "Probe record incomplete: new probes were dropped at the "
            "per-session cap."
        )
    return lines


def _ghost_fields_table(entries: list[dict[str, Any]]) -> list[str]:
    headers = ["direction", "risk", "field", "write", "read", "type"]
    marked = any(bool(entry.get("discarded")) for entry in entries)
    if marked:
        headers.append("discarded")
    rows = []
    for entry in entries:
        write = (
            f"{entry.get('write_method', '')} {entry.get('write_host', '')}"
            f"{entry.get('write_path_template', '')}"
        ).strip()
        read = f"{entry.get('read_host', '')}{entry.get('read_path_template', '')}"
        row = [
            _cell(entry.get("direction")),
            _cell(entry.get("classification")),
            _cell(entry.get("field_key")),
            write,
            read,
            _cell(entry.get("inferred_value_type")),
        ]
        if marked:
            row.append(_cell(bool(entry.get("discarded"))))
        rows.append(row)
    return _table(headers, rows)


def _chunks_table(entries: list[dict[str, Any]]) -> list[str]:
    keys = (
        "chunk_url",
        "chunk_label",
        "priority_score",
        "loaded_in_traffic",
        "truncated_in_traffic",
        "sourcemap_status",
    )
    return _table(
        ["url", "label", "priority", "loaded", "truncated", "sourcemap"],
        [[_cell(entry.get(key)) for key in keys] for entry in entries],
    )


def _websockets_table(entries: list[dict[str, Any]]) -> list[str]:
    return _table(["scheme", "url", "auth", "actions", "asset"], [
        [
            _cell(entry.get("scheme")),
            _cell(entry.get("url_template")),
            _cell(entry.get("auth_mode")),
            _cell(entry.get("inband_actions")),
            _short_asset(entry.get("source_asset")),
        ]
        for entry in entries
    ])


def _boundaries_table(entries: list[dict[str, Any]]) -> list[str]:
    rows = [
        [
            _cell(entry.get("boundary_type")),
            _cell(entry.get("risk")),
            _short_asset(entry.get("source_asset")),
            _cell(entry.get("callback_name")),
            _cell(entry.get("callback_resolved_hops")),
            _cell(entry.get("war_exposed")),
            _cell(entry.get("checks_origin")),
            _cell(entry.get("forwards_to_ipc")),
            _cell(entry.get("nullable_strict_equality_risk")),
        ]
        for entry in entries
    ]
    return _table(
        ["type", "risk", "asset", "callback", "hops", "war", "origin-check", "ipc", "null-eq-risk"],
        rows,
    )


#: The five map sections, in display order: (response key, title, renderer).
SECTIONS: list[tuple[str, str, Callable[[list[dict[str, Any]]], list[str]]]] = [
    ("endpoints", "Endpoints", _endpoints_table),
    ("ghost_fields", "Ghost fields", _ghost_fields_table),
    ("chunks", "Chunks", _chunks_table),
    ("websockets", "WebSockets", _websockets_table),
    ("boundaries", "Boundaries", _boundaries_table),
]


def _map_lines(data: dict[str, Any]) -> list[str]:
    """The readable projection of one map response, as output lines.

    A session without a run says so in words (:data:`NO_RUN_MESSAGE`); with a
    run, the summary comes first and only the sections that carry entries are
    printed. Internal ids (sample flow ids, byte offsets) are never rendered.
    """
    if not data.get("has_run"):
        return [NO_RUN_MESSAGE]
    lines: list[str] = []
    summary = data.get("summary")
    if isinstance(summary, dict) and summary:
        lines.extend(_summary_lines(summary))
    else:
        run_id = data.get("run_id")
        if run_id:
            lines.append(f"Run: {run_id}")
    hidden_line = _hidden_counts_line(data.get("category_counts"))
    if hidden_line:
        lines.append(hidden_line)
    lines.extend(_discarded_count_lines(data))
    lines.extend(_tested_lines(data))
    for key, title, render in SECTIONS:
        entries = data.get(key)
        if not entries:
            continue
        if lines:
            lines.append("")
        lines.append(f"{title} ({len(entries)})")
        lines.extend(render(entries))
    if not lines:
        lines.append("No entries recorded for this view.")
    return lines


# ------------------------------------------------------------------- polling


def _wait_for_task(
    client: httpx.Client, task_id: str, poll_interval: float
) -> dict[str, Any]:
    """Poll ``GET /tasks/{task_id}`` until a terminal state; return the task."""
    while True:
        task = _call(client, "GET", f"/tasks/{task_id}")
        if task.get("status") in TERMINAL_STATUSES:
            return task
        time.sleep(poll_interval)


def _print_run_result(
    client: httpx.Client, task: dict[str, Any], output_format: str
) -> None:
    """Print the outcome of a finished run, or its failure, and exit on error."""
    status = task.get("status")
    if status != "completed":
        error = task.get("error")
        typer.echo(
            _safe_text(error) if error else f"Run {status} without a server message.",
            err=True,
        )
        raise typer.Exit(1)
    summary = task.get("result")
    if not isinstance(summary, dict) or not summary:
        # The task carries no result: read the summary from the map endpoint.
        data = _call(client, "GET", "/cartographer/map", params={"section": "summary"})
        summary = data.get("summary") if isinstance(data, dict) else None
    if output_format == "json":
        typer.echo(json.dumps(summary if isinstance(summary, dict) else {}, indent=2))
        return
    if not summary:
        typer.echo("Run completed; no summary was recorded.")
        return
    for line in _summary_lines(summary):
        typer.echo(line)


# ------------------------------------------------------------------ commands


@app.command("run")
def run_cartographer(
    fetch_static_assets: bool = typer.Option(
        False,
        "--fetch-static-assets/--no-fetch-static-assets",
        help="Also fetch the target's JS assets over HTTPS (scope-gated)",
    ),
    use_llm: bool = typer.Option(
        False,
        "--use-llm/--no-use-llm",
        help="Annotate the top slices with the LLM (degrades gracefully)",
    ),
    max_llm_slices: int = typer.Option(
        40, "--max-llm-slices", help="Most slices the LLM pass may annotate"
    ),
    max_static_requests: int = typer.Option(
        35, "--max-static-requests", help="Cap of static asset fetches"
    ),
    extension_dir: str | None = typer.Option(
        None,
        "--extension-dir",
        help="Local extension directory to scan (this CLI holds the full token; the MCP cannot)",
    ),
    wait: bool = typer.Option(True, "--wait/--no-wait", help="Poll the task until it finishes"),
    poll_interval: float = typer.Option(
        0.5, "--poll-interval", hidden=True, help="Seconds between task polls"
    ),
    output_format: str = typer.Option("table", "--format", help="Output format: table or json"),
) -> None:
    """Start a cartographer run over the active session and report its map."""
    _check_format(output_format)
    client = _client()
    try:
        launched = _call(
            client,
            "POST",
            "/cartographer/run",
            json={
                "fetch_static_assets": fetch_static_assets,
                "use_llm": use_llm,
                "max_llm_slices": max_llm_slices,
                "max_static_requests": max_static_requests,
                "extension_dir": extension_dir,
            },
        )
        if not wait:
            if output_format == "json":
                typer.echo(
                    json.dumps(
                        {"task_id": launched.get("task_id"), "status": launched.get("status")},
                        indent=2,
                    )
                )
            else:
                typer.echo(f"Task:    {launched.get('task_id')}")
                typer.echo(f"Status:  {launched.get('status')}")
            return
        task = _wait_for_task(client, launched.get("task_id"), poll_interval)
        _print_run_result(client, task, output_format)
    finally:
        client.close()


@app.command("map")
def show_map(
    section: str = typer.Option(
        "all",
        "--section",
        help="What to read: all, summary, endpoints, ghost_fields, chunks, websockets, boundaries",
    ),
    risk: str | None = typer.Option(None, "--risk", help="Filter by risk: high, medium or low"),
    kind: str | None = typer.Option(
        None,
        "--kind",
        help=(
            "Filter by kind: shadow (in the JS; no response has confirmed it), "
            "blocked (denied every useful response) or observed (seen answering in the traffic)"
        ),
    ),
    host: str | None = typer.Option(None, "--host", help="Filter entries by host (or a candidate host)"),
    category: str | None = typer.Option(
        None,
        "--category",
        help=(
            "Filter by view category: in_scope, related, unknown, third_party, static, "
            "noise, out_of_scope, unconfirmed (explicit category wins over --include-hidden)"
        ),
    ),
    include_hidden: bool = typer.Option(
        False,
        "--include-hidden",
        help=(
            "Include the hidden categories (third_party, static, noise, out_of_scope, "
            "unconfirmed: visible routes nobody confirmed)"
        ),
    ),
    include_discarded: bool = typer.Option(
        False,
        "--include-discarded",
        help="Include rows and ghost fields covered by an active branch discard",
    ),
    limit: int = typer.Option(100, "--limit", help="Maximum rows per section"),
    offset: int = typer.Option(0, "--offset", help="Rows to skip before the page"),
    run_id: str | None = typer.Option(None, "--run-id", help="Read one specific run"),
    tested: str | None = typer.Option(
        None,
        "--tested",
        help=(
            "Filter rows by the probe record: true (answered probes matched the "
            "route) or false (the list of what still lacks a probe)"
        ),
    ),
    output_format: str = typer.Option("table", "--format", help="Output format: table or json"),
) -> None:
    """Print the structured app map recorded for the active session."""
    _check_format(output_format)
    if tested is not None and tested.lower() not in ("true", "false"):
        typer.echo("--tested must be true or false", err=True)
        raise typer.Exit(2)
    params: dict[str, Any] = {"section": section, "limit": limit, "offset": offset}
    if risk:
        params["risk"] = risk
    if kind:
        params["kind"] = kind
    if host:
        params["host"] = host
    if category:
        params["category"] = category
    if include_hidden:
        params["include_hidden"] = "true"
    if include_discarded:
        params["include_discarded"] = "true"
    if run_id:
        params["run_id"] = run_id
    if tested is not None:
        params["tested"] = tested.lower()
    client = _client()
    try:
        data = _call(client, "GET", "/cartographer/map", params=params)
    finally:
        client.close()
    if output_format == "json":
        typer.echo(json.dumps(data, indent=2))
        return
    for line in _map_lines(data):
        typer.echo(line)


# ------------------------------------------------------------------ discards


#: The four status labels of the first table line, in published order.
DISCARD_COUNT_LABELS: tuple[tuple[str, str], ...] = (
    ("proposed", "Proposed"),
    ("active", "Active"),
    ("rejected", "Rejected"),
    ("revoked", "Revoked"),
)

#: Risk levels of the ``risk`` column, in display order.
_RISK_LEVELS: tuple[str, ...] = ("high", "medium", "low")

discards_app = typer.Typer(
    help="List, confirm, reject and revoke branch discards of the active session",
    no_args_is_help=True,
)
app.add_typer(discards_app, name="discards")


def _branch_label(item: dict[str, Any]) -> str:
    """Readable branch of a discard item: host + path prefix (D19, J2c).

    ``(no host)`` when the host is empty, ``<host> (whole host)`` when the
    prefix is empty, else ``host/prefix``.
    """
    host = _safe_text(item.get("host") or "")
    prefix = _safe_text(item.get("path_prefix") or "")
    if not host:
        return f"(no host){prefix}" if prefix else "(no host)"
    if not prefix:
        return f"{host} (whole host)"
    return f"{host}{prefix}"


def _risk_cell(risk_counts: Any) -> str:
    """Risk cell: only the levels that have rows (``high 1, medium 41``)."""
    if not isinstance(risk_counts, dict):
        return "-"
    parts = [
        f"{level} {risk_counts[level]}"
        for level in _RISK_LEVELS
        if not isinstance(risk_counts.get(level), bool)
        and isinstance(risk_counts.get(level), int)
        and risk_counts[level] > 0
    ]
    return ", ".join(parts) if parts else "-"


def _new_cell(item: dict[str, Any]) -> str:
    """``new`` column: ``new_since_count`` for an active row, else ``-``/``unknown``."""
    if item.get("status") != "active":
        return "-"
    value = item.get("new_since_count")
    return "unknown" if value is None else _cell(value)


def _discard_lines(
    data: dict[str, Any],
    *,
    status: str | None = None,
    offset: int = 0,
) -> list[str]:
    """The readable projection of one ``GET /cartographer/discards`` answer.

    First line with the four counts of the session, then the table with one
    row per item and the ``detail`` (when present) whole on its own line under
    its row. With no rows a single sentence, and with more pages the
    pagination hint at the end. Every string goes through :func:`_safe_text`.
    """
    items = data.get("items")
    if not isinstance(items, list) or not items:
        total = data.get("total")
        if isinstance(total, int) and not isinstance(total, bool) and total > 0:
            return [f"No discards on this page ({total} in total)."]
        if status:
            return [f"No {_safe_text(status)} discards."]
        return ["No discards recorded for this session."]
    pairs = [
        (item, [
            _cell(item.get("id")),
            _cell(item.get("status")),
            _branch_label(item),
            _cell(item.get("endpoint_count")),
            _cell(item.get("shared_count")),
            _risk_cell(item.get("risk_counts")),
            _new_cell(item),
            _cell(item.get("reason_label")),
            _cell(item.get("created_by")),
        ])
        for item in items
        if isinstance(item, dict)
    ]
    lines: list[str] = []
    counts = data.get("counts")
    if isinstance(counts, dict):
        lines.append(
            "  ".join(f"{label}: {counts.get(key, 0)}" for key, label in DISCARD_COUNT_LABELS)
        )
    table = _table(
        ["id", "status", "branch", "hides", "shared", "risk", "new", "reason", "by"],
        [row for _, row in pairs],
    )
    lines.append(table[0])
    for index, (item, _) in enumerate(pairs):
        lines.append(table[index + 1])
        detail = _safe_text(item.get("detail") or "")
        if detail:
            lines.append(f"  detail: {detail}")
    total = data.get("total")
    if isinstance(total, int) and not isinstance(total, bool) and offset + len(pairs) < total:
        lines.append(f"Showing {len(pairs)} of {total} - use --offset to see more")
    return lines


def _discard_success_line(action: str, discard_id: int, item: dict[str, Any]) -> str:
    """One success line of confirm/reject/revoke for one id."""
    branch = _branch_label(item)
    if action == "confirm":
        line = (
            f"Confirmed {discard_id}: {branch} - "
            f"hides {_cell(item.get('endpoint_count', 0))} endpoints"
        )
        shared = item.get("shared_count")
        if not isinstance(shared, bool) and isinstance(shared, int) and shared > 0:
            line += f" ({shared} more stay visible under another host)"
        return line
    if action == "reject":
        return f"Rejected {discard_id}: {branch}"
    return f"Revoked {discard_id}: {branch}"


def _discard_request(
    client: httpx.Client,
    method: str,
    path: str,
    **kwargs: Any,
) -> tuple[str, Any]:
    """Send one discard action and classify its answer without exiting.

    Returns ``("ok", item)``, ``("this", message)`` when the error belongs to
    THIS id only (a ``404``, or a ``409`` whose ``detail`` is the conflict
    object) so the loop goes on, or ``("abort", message)`` when every
    remaining id would fail the same way (no connection, token, no session,
    any other status).
    """
    try:
        response = client.request(method, path, **kwargs)
    except httpx.HTTPError as exc:
        address = str(client.base_url).rstrip("/")
        message = (
            f"Cannot reach the pwnproxy API at {address} "
            f"({exc.__class__.__name__}: {exc}) — is it running?"
        )
        return "abort", _safe_text(message)
    if response.status_code >= 400:
        detail = _detail(response)
        message = _safe_text(_error_text(response))
        if response.status_code == 404 or (
            response.status_code == 409 and isinstance(detail, dict)
        ):
            return "this", message
        return "abort", message
    if response.status_code == 204:
        return "ok", {}
    try:
        return "ok", response.json()
    except ValueError:
        return "ok", {}


def _apply_discard_action(action: str, discard_ids: list[int]) -> None:
    """Confirm, reject or revoke the given ids (deduped, in order), one request each."""
    unique_ids = list(dict.fromkeys(discard_ids))
    client = _client()
    failed = False
    try:
        for discard_id in unique_ids:
            if action == "revoke":
                method, path, kwargs = (
                    "POST",
                    f"/cartographer/discards/{discard_id}/revoke",
                    {},
                )
            else:
                method, path, kwargs = (
                    "POST",
                    f"/cartographer/discards/{discard_id}/decision",
                    {"json": {"decision": action}},
                )
            kind, payload = _discard_request(client, method, path, **kwargs)
            if kind == "ok":
                item = payload if isinstance(payload, dict) else {}
                typer.echo(_discard_success_line(action, discard_id, item))
                continue
            failed = True
            typer.echo(f"{discard_id}: {payload}", err=True)
            if kind == "abort":
                break
    finally:
        client.close()
    if failed:
        raise typer.Exit(1)


@discards_app.command("list")
def list_discards(
    status: str = typer.Option(
        "",
        "--status",
        help="Filter by status: proposed, active, rejected or revoked",
    ),
    limit: int = typer.Option(200, "--limit", help="Maximum rows"),
    offset: int = typer.Option(0, "--offset", help="Rows to skip before the page"),
    output_format: str = typer.Option("table", "--format", help="Output format: table or json"),
) -> None:
    """List the session's branch discards with reasons and today's counts."""
    _check_format(output_format)
    params: dict[str, Any] = {"limit": limit, "offset": offset}
    if status:
        params["status"] = status
    client = _client()
    try:
        data = _call(client, "GET", "/cartographer/discards", params=params)
    finally:
        client.close()
    if output_format == "json":
        typer.echo(json.dumps(data, indent=2))
        return
    for line in _discard_lines(data, status=status or None, offset=offset):
        typer.echo(line)


@discards_app.command("confirm")
def confirm_discard(
    discard_ids: list[int] = typer.Argument(..., metavar="ID..."),
) -> None:
    """Confirm proposed discards; they hide from then on."""
    _apply_discard_action("confirm", discard_ids)


@discards_app.command("reject")
def reject_discard(
    discard_ids: list[int] = typer.Argument(..., metavar="ID..."),
) -> None:
    """Reject proposed discards; they stay visible."""
    _apply_discard_action("reject", discard_ids)


@discards_app.command("revoke")
def revoke_discard(
    discard_ids: list[int] = typer.Argument(..., metavar="ID..."),
) -> None:
    """Withdraw a live discard."""
    _apply_discard_action("revoke", discard_ids)


__all__ = ["NO_RUN_MESSAGE", "TERMINAL_STATUSES", "TIMEOUT", "app"]