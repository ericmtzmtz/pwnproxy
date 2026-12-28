"""CLI for the configuration backups: ``pwnproxy config backups|restore``.

``config.toml`` is copied automatically whenever its content changes (hash
checked at startup, every minute and at shutdown); these commands list those
copies and restore one. Only ``config.toml`` is copied — token files
(``api-token``, ``mcp-token``) are regenerated, never copied.
"""

from __future__ import annotations

import typer
from rich.console import Console
from rich.table import Table

from pwnproxy.services.session.backup import (
    BackupError,
    list_config_copies,
    restore_config,
)

console = Console()
app = typer.Typer(
    help="Back up and restore the pwnproxy configuration (config.toml)",
    no_args_is_help=True,
)


def _format_bytes(size: int) -> str:
    """Human-readable size of a configuration copy."""
    value = float(size)
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024 or unit == "GB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} GB"


@app.command("backups")
def config_backups():
    """List the backup copies of config.toml (newest first)."""
    try:
        copies = list_config_copies()
    except BackupError as exc:
        console.print(f"[red]{exc}[/]")
        raise typer.Exit(1) from exc
    if not copies:
        console.print("[yellow]No configuration backup copies found.[/]")
        return
    table = Table(title=f"Configuration backup copies ({len(copies)})")
    table.add_column("Copy", style="cyan")
    table.add_column("Created (UTC)", style="dim")
    table.add_column("Size", justify="right")
    for copy in copies:
        table.add_row(copy.id, copy.created_at, _format_bytes(copy.total_bytes))
    console.print(table)


@app.command("restore")
def config_restore(
    from_stamp: str | None = typer.Option(
        None, "--from", help="Copy to restore (default: the newest one)"
    ),
):
    """Restore config.toml from a copy (the current one is copied first)."""
    try:
        target = restore_config(from_stamp)
    except (BackupError, ValueError) as exc:
        console.print(f"[red]{exc}[/]")
        raise typer.Exit(1) from exc
    console.print(f"[green]Restored configuration[/] {target}")
    console.print(
        "[yellow]A running pwnproxy must be restarted to read the restored configuration.[/]"
    )
