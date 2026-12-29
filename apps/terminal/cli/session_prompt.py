"""Interactive session chooser shared by ``pwnproxy start`` and ``pwnproxy session pick``.

Kept free of heavy imports so ``session pick`` (used by the dev scripts before
launching the backend) stays light: it only needs ``rich`` and the caller's
SessionManager instance.
"""

from rich.console import Console
from rich.panel import Panel
from rich.prompt import Prompt

console = Console()


async def _ask_new_session_name(session_manager) -> bool:
    """Ask for a new session name until one is created or the name is left blank.

    An invalid name (``SessionManager.create`` raises ``ValueError`` for a name
    that would leave the sessions folder, or for one that already exists) is
    printed in red and the name is asked again: closing the prompt on a typo
    used to end ``pwnproxy start``.

    Returns:
        ``True`` when a session was created and activated, ``False`` when the
        user left the name empty (the caller goes back to the menu).
    """
    while True:
        name = Prompt.ask("Session name").strip()
        if not name:
            return False
        try:
            await session_manager.create(name)
            return True
        except ValueError as exc:
            console.print(f"[red]{exc}[/]")


async def _interactive_session_prompt(session_manager) -> str | None:
    """Ask which session to work in.

    Returns the chosen session name, ``None`` when a new session was just
    created (and activated), or ``"__quit__"`` when the user chose to quit.
    """
    sessions = session_manager.list()
    has_sessions = len(sessions) > 0

    if has_sessions:
        choices = "1"
        prompt_text = "[1] Resume last session"
        last = await session_manager._read_last_session()
        if last and any(s["name"] == last for s in sessions):
            prompt_text += f" [dim]({last})[/]"
        options = "[1] Resume  [2] Browse all sessions  [3] New session  [q] Quit"

        if len(sessions) >= 2:
            choices += "23"
        else:
            options = "[1] Browse all sessions  [2] New session  [q] Quit"
            choices = "12"

        console.print(Panel(prompt_text, title="[bold]Session[/]"))
        answer = Prompt.ask(options, choices=list(choices) + ["q"], default="1")

        if answer == "q":
            return "__quit__"
        if answer == "3" or (answer == "2" and len(sessions) < 2):
            if await _ask_new_session_name(session_manager):
                return None
            return await _interactive_session_prompt(session_manager)
        if answer == "2" and len(sessions) >= 2:
            console.print("\n[bold]Available sessions:[/]")
            for i, s in enumerate(sessions, 1):
                modified = (s.get("last_modified") or "")[:19]
                console.print(f"  {i}. {s['name']} [dim]({modified})[/]")
            num = Prompt.ask(
                "Enter number to load, [n] New session, [q] Quit",
                choices=[str(i) for i in range(1, len(sessions) + 1)] + ["n", "q"],
            )
            if num == "q":
                return "__quit__"
            if num == "n":
                if await _ask_new_session_name(session_manager):
                    return None
                return await _interactive_session_prompt(session_manager)
            idx = int(num) - 1
            return sessions[idx]["name"]
        if last and any(s["name"] == last for s in sessions):
            return last
        return sessions[0]["name"]
    else:
        from pwnproxy.services.session.backup import no_sessions_notice

        notice = no_sessions_notice()
        if notice:
            console.print(f"[yellow]{notice}[/]")
        console.print(Panel("[yellow]No sessions found. Create one to get started.[/]", title="[bold]Session[/]"))
        answer = Prompt.ask("[1] Create a new session  [q] Quit", choices=["1", "q"], default="1")
        if answer == "q":
            return "__quit__"
        if await _ask_new_session_name(session_manager):
            return None
        return await _interactive_session_prompt(session_manager)
