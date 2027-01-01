"""CLI for the role catalog as files (task 8.2, design D16).

    pwnproxy agents export <dir> [--force]
    pwnproxy agents import <dir> [--yes]

Export writes one folder per role (``role.md``, ``tools.toml``, ``skills/*.md``)
under ``<dir>``.  Import reads the folders, validates every role with the same
rules the API uses, shows what would change and asks before writing; ``--yes``
skips the question and the non-interactive fallback with no ``--yes`` writes
nothing and exits non-zero.  The database (``agents.db`` under
``config_dir()``) stays the source of truth.
"""

from __future__ import annotations

import asyncio
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import typer
from rich.console import Console
from rich.markup import escape

from pwnproxy.services.agents.role_files import RoleFileError, export_role
from pwnproxy.services.agents.role_import import build_plan, parse_directory
from pwnproxy.services.agents.role_validation import RoleValidationError
from pwnproxy.services.agents.storage import AgentsStorage, default_agents_engine
from pwnproxy.services.pwnagent.api_client import ApiReply
from pwnproxy.services.pwnagent.tools import build_tool_registry

console = Console()
err_console = Console(stderr=True)

app = typer.Typer(help="Export and import agent roles as files", no_args_is_help=True)


class _NamesOnlyApi:
    """``AgentApi`` double that only exists so the registry can be built for
    its tool NAMES (the same stub the REST routes use); never invoked."""

    async def call(
        self,
        method: str,
        path: str,
        *,
        params: Mapping[str, Any] | None = None,
        json: Any | None = None,
    ) -> ApiReply:
        raise AssertionError("tool registry built for names only")


def _known_tools() -> frozenset[str]:
    """The names an imported role may grant: the closed registry plus
    ``web_search`` when a provider is configured (D12/D13).

    ``mcp.*`` tools are not offered here: a role file cannot know whether a
    server is available right now, and the CLI never starts one.  A file that
    grants one is refused as an unknown tool, the same 422 the API would give
    for a name not in the live external surface.  ``web_search`` is known when
    configured, so an ``allow`` on it is refused by the shared ceiling exactly
    as ``PUT /{key}/tools`` refuses it.
    """
    from pwnproxy.services.pwnagent.external_config import load_external_config

    names = set(build_tool_registry(_NamesOnlyApi()))
    if load_external_config().web_search.configured:
        names.add("web_search")
    return frozenset(names)


def _storage() -> AgentsStorage:
    return AgentsStorage(default_agents_engine())


@app.command("export")
def agents_export(
    directory: Path = typer.Argument(..., help="Directory to write the role folders into"),
    force: bool = typer.Option(
        False, "--force", help="Write into a non-empty directory that is not a previous export"
    ),
):
    """Write every role of the catalog as files under DIRECTORY."""
    try:
        written = asyncio.run(_export(directory, force=force))
    except RoleFileError as exc:
        err_console.print(f"[red]{escape(str(exc))}[/]")
        raise typer.Exit(1) from exc
    except Exception as exc:  # noqa: BLE001 - surface a clean CLI failure
        err_console.print(f"[red]{escape(str(exc))}[/]")
        raise typer.Exit(1) from exc
    console.print(f"[green]Exported {len(written)} role folder(s)[/] to {escape(str(directory))}")


async def _export(directory: Path, *, force: bool) -> list[str]:
    storage = _storage()
    contents = await storage.all_role_contents()
    directory.mkdir(parents=True, exist_ok=True)
    if not force:
        existing = [child for child in directory.iterdir() if not child.name.startswith(".")]
        if existing:
            # Only allow overwriting a folder that already looks like an export
            # (every entry is a role folder with role.md) and never touch a
            # foreign file.
            looks_like_export = all(
                child.is_dir()
                and (child / "role.md").is_file()
                for child in existing
            )
            if not looks_like_export:
                raise RoleFileError(
                    f"{directory}: not empty and not a previous export; pass --force to overwrite role folders"
                )
    written: list[str] = []
    for key in sorted(contents):
        role = dict(contents[key])
        role["key"] = key
        export_role(directory, role)
        written.append(key)
    return written


@app.command("import")
def agents_import(
    directory: Path = typer.Argument(..., help="Directory with the role folders to import"),
    yes: bool = typer.Option(False, "--yes", help="Apply without asking for confirmation"),
):
    """Validate, show the difference and write the roles under DIRECTORY."""
    try:
        plan = asyncio.run(_preview(directory))
    except RoleValidationError as exc:
        err_console.print(f"[red]{escape(_message_of(exc.detail))}[/]")
        raise typer.Exit(1) from exc
    except RoleFileError as exc:
        err_console.print(f"[red]{escape(str(exc))}[/]")
        raise typer.Exit(1) from exc

    diff = plan.diff
    if diff.empty:
        console.print("[green]No changes.[/] The database matches the files.")
        if diff.untouched:
            console.print(
                "[dim]Role(s) in the database but not in the folder (untouched):[/] "
                + escape(", ".join(diff.untouched))
            )
        return

    _print_diff(diff)
    if not yes:
        if not sys.stdin.isatty():
            err_console.print(
                "[red]Not a terminal and no --yes: nothing was written.[/]"
            )
            raise typer.Exit(2)
        if not typer.confirm("Apply this import?", default=False):
            console.print("[yellow]Cancelled; nothing was written.[/]")
            raise typer.Exit(1)

    written = asyncio.run(_apply(plan))
    console.print(
        f"[green]Imported {len(written)} role(s)[/]: " + escape(", ".join(written))
    )
    if diff.untouched:
        console.print(
            "[dim]Untouched (in the database, not in the folder):[/] "
            + escape(", ".join(diff.untouched))
        )


def _message_of(detail: object) -> str:
    if isinstance(detail, dict):
        return str(detail.get("message") or detail)
    return str(detail)


async def _preview(directory: Path):
    storage = _storage()
    known = _known_tools()
    file_roles = parse_directory(directory, known_tools=known)
    db_roles = await storage.all_role_contents()
    return build_plan(directory, file_roles, db_roles, known_tools=known)


async def _apply(plan) -> list[str]:
    storage = _storage()
    if plan.diff.empty:
        return []
    contents = {change.key: plan.contents[change.key] for change in plan.diff.changes}
    return await storage.apply_import(contents, created_by="import")


def _print_diff(diff) -> None:
    for change in diff.changes:
        if change.kind == "new":
            console.print(f"[cyan]NEW[/] {escape(change.key)}  [dim]{escape(str(change.path))}[/]")
        else:
            console.print(f"[cyan]CHANGED[/] {escape(change.key)}  [dim]{escape(str(change.path))}[/]")
        if change.fields_changed:
            console.print("  fields: " + escape(", ".join(change.fields_changed)))
        if change.skills_changed:
            console.print("  skills changed")
        if change.tools_changed:
            console.print("  tools: " + escape(", ".join(change.tools_changed)))
        if change.tool_widened:
            console.print(
                "  [yellow]widened permissions:[/] " + escape(", ".join(change.tool_widened))
            )
        if change.enabled_now_on:
            console.print("  [yellow]role turns on[/]")
    if diff.unchanged:
        console.print("[dim]Unchanged:[/] " + escape(", ".join(diff.unchanged)))
    if diff.untouched:
        console.print(
            "[dim]Untouched (in the database, not in the folder):[/] " + escape(", ".join(diff.untouched))
        )
