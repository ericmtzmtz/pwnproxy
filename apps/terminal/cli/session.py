import builtins
import json
import tempfile
from pathlib import Path

import httpx
import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from apps.terminal.cli.session_prompt import _interactive_session_prompt
from pwnproxy.services.session.backup import (
    REASON_MANUAL,
    BackupError,
    BackupFailedError,
    backup_session,
    list_all_copies,
    list_session_copies,
    restore_session,
)
from pwnproxy.services.session.manager import SessionBusyError, SessionManager
from pwnproxy.services.session.names import existing_session_path, removable_session_path
from pwnproxy.shared.api_client import (
    InvalidApiBaseError,
    auth_error_message,
    create_sync_api_client,
)
from pwnproxy.shared.api_token import SCOPE_FULL, read_token

console = Console()
err_console = Console(stderr=True)
app = typer.Typer(help="Manage proxy sessions (save/load proxy state)", no_args_is_help=True)


def _format_bytes(size: int) -> str:
    """Human-readable size of a backup copy."""
    value = float(size)
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024 or unit == "GB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} GB"


def _backup_target(name: str | None) -> Path:
    """Folder of the session to copy: the named one, else the last session recorded."""
    if name is None:
        import pwnproxy.services.session.manager as manager

        last_file = Path(manager.LAST_SESSION_FILE)
        last = last_file.read_text().strip() if last_file.exists() else ""
        if not last:
            raise ValueError(
                "No session name given and no last session recorded; "
                "run 'pwnproxy session backup <name>'"
            )
        name = last
    return existing_session_path(name)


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
    # stderr: the list output stays clean for machines that parse it.
    from pwnproxy.services.session.legacy_notice import legacy_sessions_notice

    notice = legacy_sessions_notice()
    if notice:
        err_console.print(f"[yellow]{notice}[/]")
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
def delete(
    name: str = typer.Argument(..., help="Session name to delete"),
    no_backup: bool = typer.Option(
        False,
        "--no-backup",
        help=(
            "Delete without the final backup copy (asks for confirmation). "
            "There is no API equivalent: an agent cannot skip the copy."
        ),
    ),
):
    """Delete a session and all its state files, after a final verified backup copy.

    The copy is made first; when it fails nothing is deleted and the command
    exits 1. The folder then MOVES IN ONE STEP to a staging sibling that is
    what gets removed — when another process has the session open (the running
    proxy) the move is refused, NOTHING is deleted and the sentence says so
    (exit 1). ``--no-backup`` is the only way to skip the copy and asks first.
    """
    import asyncio

    try:
        session_path = removable_session_path(existing_session_path(name))
    except ValueError as exc:
        console.print(f"[red]{exc}[/]")
        raise typer.Exit(1) from exc

    if no_backup and not typer.confirm(
        f"Delete session '{session_path.name}' without making a backup copy?"
    ):
        console.print("[yellow]Aborted[/]")
        raise typer.Exit(1)

    try:
        asyncio.run(SessionManager.delete_session(session_path.name, backup=not no_backup))
    except SessionBusyError as exc:
        # Another process (the running proxy, its crawler, an open handle)
        # has the folder open: the move was refused, nothing was deleted.
        console.print(f"[red]{exc}[/]")
        raise typer.Exit(1) from exc
    except (BackupFailedError, ValueError) as exc:
        console.print(f"[red]{exc}[/]")
        raise typer.Exit(1) from exc
    console.print(f"[green]Deleted session[/] {session_path.name}")


@app.command()
def backup(
    name: str | None = typer.Argument(None, help="Session to copy (default: the last session)"),
):
    """Copy a session to the backup folder now (a manual copy is never skipped)."""
    try:
        path = _backup_target(name)
        result = backup_session(path, REASON_MANUAL, session_name=path.name)
    except (ValueError, BackupFailedError) as exc:
        console.print(f"[red]{exc}[/]")
        raise typer.Exit(1) from exc
    copy = result.copy
    if copy is None:
        console.print(f"[yellow]Session {path.name} was not copied[/]")
        return
    console.print(
        f"[green]Backed up session[/] {path.name} [dim]({copy.id})[/] -> {copy.path}"
    )


@app.command()
def backups(
    name: str | None = typer.Argument(
        None, help="Session whose copies to list (default: every session)"
    ),
):
    """List the backup copies of a session, or of every session."""
    try:
        if name is not None:
            copies = list_session_copies(name)
            if not copies:
                console.print(f"[yellow]No backup copies for session[/] {name}")
                return
            table = Table(title=f"Backup copies of {copies[0].session}")
            table.add_column("Copy", style="cyan")
            table.add_column("Created (UTC)", style="dim")
            table.add_column("Reason")
            table.add_column("Size", justify="right")
            table.add_column("Note", style="yellow")
            for copy in copies:
                table.add_row(
                    copy.id,
                    copy.created_at,
                    copy.reason,
                    _format_bytes(copy.total_bytes),
                    copy.protected_reason if copy.protected else "",
                )
            console.print(table)
            return
        all_copies = list_all_copies()
    except BackupError as exc:
        console.print(f"[red]{exc}[/]")
        raise typer.Exit(1) from exc
    if not all_copies:
        console.print("[yellow]No backup copies found.[/]")
        return
    table = Table(title=f"Session backup copies ({len(all_copies)} sessions)")
    table.add_column("Session", style="green")
    table.add_column("Copy", style="cyan")
    table.add_column("Created (UTC)", style="dim")
    table.add_column("Reason")
    table.add_column("Size", justify="right")
    table.add_column("Note", style="yellow")
    for session_name, copies in all_copies.items():
        for copy in copies:
            table.add_row(
                session_name, copy.id, copy.created_at, copy.reason,
                _format_bytes(copy.total_bytes),
                copy.protected_reason if copy.protected else "",
            )
    console.print(table)


@app.command()
def restore(
    name: str = typer.Argument(..., help="Session to restore from its backup copies"),
    from_stamp: str | None = typer.Option(
        None, "--from", help="Copy to restore (default: the newest one)"
    ),
    as_name: str | None = typer.Option(
        None, "--as", help="Restore under a new name when the old one is in use"
    ),
):
    """Restore a session from a backup copy. Never overwrites an existing session."""
    try:
        destination = restore_session(name, stamp=from_stamp, as_name=as_name)
    except (BackupError, ValueError) as exc:
        console.print(f"[red]{exc}[/]")
        raise typer.Exit(1) from exc
    console.print(f"[green]Restored session[/] {destination.name} -> {destination}")


def _consult_api_for_rename(old: str, new: str) -> tuple[str, str | None]:
    """Ask the local API to perform the rename; decide whether to do it locally.

    The API is the only component that can rename the session the running
    proxy has open (it closes the engines and repoints them); renaming the
    folder locally underneath a running proxy leaves every read answering
    empty. The consultation happens only when a full token FILE exists — the
    CLI never reads ``PWNPROXY_API_TOKEN`` (server-side only) — so a machine
    without a configured API renames locally, exactly as before.

    Returns:
        ``(verdict, detail)`` where verdict is:

        * ``"done"`` — the API performed the rename;
        * ``"local"`` — the API is not there (no token file, unreachable) or
          does not know the session: rename the folder locally;
        * ``"error"`` — the API refused for a reason the user must see (a
          task is running, an invalid name, an unusable base URL): *detail*
          carries the sentence. Never fall back to a local rename, which
          would desynchronise the running proxy.
    """
    if not read_token(SCOPE_FULL):
        return ("local", None)
    try:
        client = create_sync_api_client()
    except InvalidApiBaseError as exc:
        # A configured but broken base: reported, never silently renamed
        # against another address.
        return ("error", str(exc))
    try:
        with client:
            response = client.post(
                "/sessions/manage",
                json={"action": "rename", "name": old, "new_name": new},
            )
    except httpx.HTTPError:
        # The API is not answering: nothing to stay in sync with.
        return ("local", None)
    if response.status_code == 200:
        return ("done", None)
    rejection = auth_error_message(response)
    if rejection is not None:
        return ("error", rejection)
    detail = ""
    try:
        body = response.json()
    except ValueError:
        body = None
    if isinstance(body, dict):
        detail = str(body.get("detail", ""))
    if response.status_code == 400 and detail == f"Session '{old}' not found":
        # The API reads the same folders and does not know this session: the
        # local rename fails with the same sentence, said the same way.
        return ("local", None)
    return ("error", f"The API refused the rename ({response.status_code}): {detail}")


@app.command()
def rename(
    old: str = typer.Argument(..., help="Current session name"),
    new: str = typer.Argument(..., help="New session name"),
):
    """Rename a session.

    When the local API answers, the rename goes through it: the running proxy
    follows the session to its new folder (engines, backups and the crawler),
    which is the only way to rename the session the proxy has open. Without a
    reachable API (no token file, connection refused) the folder is renamed
    locally, as before. A refusal — a task still running, an invalid name, a
    broken base URL — is reported and nothing is renamed.
    """
    import asyncio

    verdict, detail = _consult_api_for_rename(old, new)
    if verdict == "error":
        console.print(f"[red]{detail}[/]")
        raise typer.Exit(1)
    if verdict == "local":
        try:
            asyncio.run(SessionManager.rename(old, new))
        except ValueError as exc:
            console.print(f"[red]{exc}[/]")
            raise typer.Exit(1) from exc
        except OSError as exc:
            console.print(f"[red]Could not rename '{old}': {exc}[/]")
            raise typer.Exit(1) from exc
    console.print(f"[green]Renamed session[/] {old} -> {new}")
