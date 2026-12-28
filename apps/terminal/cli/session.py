import builtins
import json
import tempfile
from pathlib import Path

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from apps.terminal.cli.session_prompt import _interactive_session_prompt
from pwnproxy.services.session.manager import SessionManager
from pwnproxy.services.session.names import existing_session_path, removable_session_path

console = Console()
app = typer.Typer(help="Manage proxy sessions (save/load proxy state)", no_args_is_help=True)


@app.callback(invoke_without_command=True)
def session_default(ctx: typer.Context):
    if ctx.invoked_subcommand is not None:
        return
    sessions = SessionManager.list()
    if not sessions:
        console.print("[yellow]No sessions found. Start the proxy to create one.[/]")
        return
    for s in sessions:
        console.print(f"  [cyan]{s['name']}[/]")


@app.command()
def pick():
    """Interactively choose which session to work in and record it as the last one.

    Used by the dev scripts (``dev.ps1 -Reload`` / ``dev.sh``) before launching
    the backend with ``--resume-last``: whatever is chosen here is what the
    backend restores, and every hot reload since then re-restores the session
    active at that moment without asking again. Exits 0 when a session was
    chosen or created, 2 when the user chose to quit. Does not open any port.
    """
    import asyncio

    from pwnproxy.services.session.storage import TokenStorage
    from pwnproxy.shared.db import create_engine as create_bootstrap_engine

    async def _run() -> None:
        # Bootstrap engines only exist so SessionManager.create can repoint
        # them to the chosen session; temp files keep them away from real state.
        with tempfile.TemporaryDirectory(prefix="pwnproxy-pick-") as tmp:
            traffic_engine = create_bootstrap_engine(db_path=str(Path(tmp) / "traffic.db"))
            scanner_engine = create_bootstrap_engine(db_path=str(Path(tmp) / "scanner.db"))
            token_storage = TokenStorage(db_path=str(Path(tmp) / "tokens.db"))
            await token_storage.init()
            manager = SessionManager(traffic_engine, scanner_engine, token_storage)
            try:
                chosen = await _interactive_session_prompt(manager)
                if chosen and chosen != "__quit__":
                    # An existing session was picked: load it so it becomes the
                    # recorded last session (create() already did that for new ones).
                    await manager.load(chosen)
            finally:
                for engine in (
                    manager._traffic_engine,
                    manager._scanner_engine,
                    manager._crawler_engine,
                    manager._cartographer_engine,
                    token_storage.engine,
                ):
                    if engine is not None:
                        await engine.dispose()
                if manager.task_store is not None:
                    await manager.task_store.dispose()
            if chosen == "__quit__":
                raise typer.Exit(2)

    asyncio.run(_run())


@app.command()
def list():
    """List all proxy sessions."""
    sessions = SessionManager.list()
    if not sessions:
        console.print("[yellow]No sessions found. Start the proxy to create one.[/]")
        return

    table = Table(title=f"Proxy Sessions ({len(sessions)})")
    table.add_column("Name", style="cyan")
    table.add_column("Created", style="dim")
    table.add_column("Last Modified", style="dim")
    table.add_column("Version")

    for s in sessions:
        created = (s.get("created_at") or "")[:19]
        modified = (s.get("last_modified") or "")[:19]
        table.add_row(
            s["name"],
            created,
            modified,
            str(s.get("version", 1)),
        )

    console.print(table)


@app.command()
def info(name: str = typer.Argument(..., help="Session name")):
    """Show detailed info about a session."""
    try:
        session_path = existing_session_path(name)
    except ValueError as exc:
        console.print(f"[red]{exc}[/]")
        raise typer.Exit(1) from exc
    name = session_path.name

    meta_file = session_path / "session.json"
    meta = {}
    if meta_file.exists():
        meta = json.loads(meta_file.read_text())

    scope_file = session_path / "scope.json"
    scope = {}
    if scope_file.exists():
        scope = json.loads(scope_file.read_text())

    files = builtins.list(session_path.iterdir()) if session_path.exists() else []

    text = (
        f"[bold]Name:[/] {meta.get('name', name)}\n"
        f"[bold]Created:[/] {(meta.get('created_at') or 'unknown')[:19]}\n"
        f"[bold]Last Modified:[/] {(meta.get('last_modified') or 'unknown')[:19]}\n"
        f"[bold]Version:[/] {meta.get('version', 1)}\n"
        f"[bold]Files:[/] {len(files)} ({', '.join(f.name for f in files) if files else 'none'})\n"
        f"[bold]Scope Enabled:[/] {'yes' if scope.get('enabled') else 'no'}\n"
        f"[bold]In Scope:[/] {len(scope.get('in_scope', []))} patterns\n"
        f"[bold]Out of Scope:[/] {len(scope.get('out_of_scope', []))} patterns\n"
    )
    console.print(Panel(text, title=f"Session: {name}"))


@app.command()
def delete(name: str = typer.Argument(..., help="Session name to delete")):
    """Delete a session and all its state files."""
    try:
        session_path = removable_session_path(existing_session_path(name))
    except ValueError as exc:
        console.print(f"[red]{exc}[/]")
        raise typer.Exit(1) from exc

    import shutil
    shutil.rmtree(session_path)
    console.print(f"[green]Deleted session[/] {session_path.name}")


@app.command()
def rename(
    old: str = typer.Argument(..., help="Current session name"),
    new: str = typer.Argument(..., help="New session name"),
):
    """Rename a session."""
    import asyncio
    try:
        asyncio.run(SessionManager.rename(old, new))
        console.print(f"[green]Renamed session[/] {old} -> {new}")
    except ValueError as e:
        console.print(f"[red]{e}[/]")
        raise typer.Exit(1) from e
