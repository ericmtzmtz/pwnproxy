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
from typing import Any

import httpx
import typer

from pwnproxy.services.cartographer.schemas import HIDDEN_CATEGORIES
from pwnproxy.shared.api_client import auth_error_message, create_sync_api_client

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
    """Build the API client (``full`` token). Tests replace this factory."""
    return create_sync_api_client(timeout=TIMEOUT)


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


def _error_text(response: httpx.Response) -> str:
    """Return the message to show for a failed response.

    ``401`` always gets the shared explanation of the credential — it is the
    only thing a ``401`` can mean. A ``503`` is ambiguous: the auth middleware
    sends it when the API has no token at all, a route sends it when the
    process has no engine; the token wording is only used when the body is
    really the auth one. A target-policy ``409`` carries
    ``{"reason", "message", "urls"}``: its ``message`` is display-ready and is
    printed verbatim. A ``422`` carries ``{"field", "message"}``: both are
    printed. Anything else keeps the server's ``detail``.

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
        return message
    if isinstance(detail, dict):
        if detail.get("field") and detail.get("message"):
            return f"{detail['field']}: {detail['message']}"
        if detail.get("message"):
            return str(detail["message"])
        return json.dumps(detail, default=str)
    if detail:
        return str(detail)
    return f"{response.status_code} {response.reason_phrase}: {response.text}".strip()


def _call(client: httpx.Client, method: str, path: str, **kwargs: Any) -> Any:
    """Send one request and return its JSON body (``None`` for a ``204``).

    Raises:
        typer.Exit: ``1`` after printing the reason — the server's ``detail``,
            or "cannot reach the API" when there is no answer at all.
    """
    try:
        response = client.request(method, path, **kwargs)
    except httpx.HTTPError as exc:
        typer.echo(
            f"Cannot reach the pwnproxy API ({exc.__class__.__name__}: {exc}) — is it running?",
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
    """Render an aligned text table: one header line, then one line per row."""
    widths = [
        max([len(headers[i])] + [len(row[i]) for row in rows])
        for i in range(len(headers))
    ]
    lines = ["  " + "  ".join(h.ljust(widths[i]) for i, h in enumerate(headers)).rstrip()]
    for row in rows:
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
            plain("llm_note", "LLM note:") if summary.get("llm_note") else None,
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


def _endpoints_table(entries: list[dict[str, Any]]) -> list[str]:
    rows = [
        [
            _cell(entry.get("kind")),
            _cell(entry.get("risk")),
            _cell(entry.get("category")),
            _cell(entry.get("method")),
            _host_cell(entry),
            _cell(entry.get("path_template")),
        ]
        for entry in entries
    ]
    return _table(["kind", "risk", "category", "method", "host", "path"], rows)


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


def _ghost_fields_table(entries: list[dict[str, Any]]) -> list[str]:
    rows = []
    for entry in entries:
        write = (
            f"{entry.get('write_method', '')} {entry.get('write_host', '')}"
            f"{entry.get('write_path_template', '')}"
        ).strip()
        read = f"{entry.get('read_host', '')}{entry.get('read_path_template', '')}"
        rows.append(
            [
                _cell(entry.get("direction")),
                _cell(entry.get("classification")),
                _cell(entry.get("field_key")),
                write,
                read,
                _cell(entry.get("inferred_value_type")),
            ]
        )
    return _table(
        ["direction", "risk", "field", "write", "read", "type"], rows
    )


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
            str(error) if error else f"Run {status} without a server message.", err=True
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
    host: str | None = typer.Option(None, "--host", help="Filter entries by host (or a candidate host)"),
    category: str | None = typer.Option(
        None,
        "--category",
        help=(
            "Filter by view category: in_scope, related, unknown, third_party, static, "
            "noise, out_of_scope (explicit category wins over --include-hidden)"
        ),
    ),
    include_hidden: bool = typer.Option(
        False,
        "--include-hidden",
        help="Include the hidden categories (third_party, static, noise, out_of_scope)",
    ),
    limit: int = typer.Option(100, "--limit", help="Maximum rows per section"),
    offset: int = typer.Option(0, "--offset", help="Rows to skip before the page"),
    run_id: str | None = typer.Option(None, "--run-id", help="Read one specific run"),
    output_format: str = typer.Option("table", "--format", help="Output format: table or json"),
) -> None:
    """Print the structured app map recorded for the active session."""
    _check_format(output_format)
    params: dict[str, Any] = {"section": section, "limit": limit, "offset": offset}
    if risk:
        params["risk"] = risk
    if host:
        params["host"] = host
    if category:
        params["category"] = category
    if include_hidden:
        params["include_hidden"] = "true"
    if run_id:
        params["run_id"] = run_id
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


__all__ = ["NO_RUN_MESSAGE", "TERMINAL_STATUSES", "TIMEOUT", "app"]