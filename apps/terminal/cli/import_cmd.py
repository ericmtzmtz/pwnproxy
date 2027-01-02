import json
import logging
from pathlib import Path

import typer
from rich.console import Console

from pwnproxy.services.session.burp_import import BurpScopeError, parse_burp_scope
from pwnproxy.shared.config_dir import config_dir

logger = logging.getLogger(__name__)
console = Console()

app = typer.Typer(help="Import configurations from other tools")


@app.command()
def burp(
    config: str = typer.Argument(..., help="Path to Burp Suite project JSON config file"),
    out: str | None = typer.Option(None, "--out", "-o", help="Output pwnproxy scope config path"),
):
    path = Path(config)
    if not path.exists():
        console.print(f"[red]File not found:[/red] {path}")
        raise typer.Exit(1)

    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        console.print(f"[red]Invalid JSON:[/red] {e}")
        raise typer.Exit(1) from e

    try:
        scope = parse_burp_scope(data)
    except BurpScopeError as e:
        console.print(f"[red]Import refused:[/red] {e}")
        raise typer.Exit(1) from e
    if not scope:
        console.print("[yellow]No scope configuration found in Burp config[/yellow]")
        raise typer.Exit(0)

    _write_scope(scope, out)
    console.print(f"[green]Imported {len(scope['include'])} inclusions, {len(scope['exclude'])} exclusions[/green]")
    skipped = scope.get("skipped", [])
    if skipped:
        console.print(f"[yellow]Skipped {len(skipped)} unreadable inclusion(s):[/yellow]")
        for item in skipped:
            console.print(f"  [yellow]- {item}[/yellow]")
    if out:
        console.print(f"[green]Written to:[/green] {out}")


def _write_scope(scope: dict, out_path: str | None = None) -> None:
    out = Path(out_path) if out_path else config_dir() / "burp_scope.json"

    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(scope, indent=2), encoding="utf-8")
