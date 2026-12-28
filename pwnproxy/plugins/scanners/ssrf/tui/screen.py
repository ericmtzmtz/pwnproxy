"""Textual surface for the SSRF scanner.

``SSRFScanner`` is a per-flow detection chain driven by ``SSRFScannerPlugin``:
it owns no findings store, no start/stop lifecycle and no listener. The OOB
callback address is a process-wide setting of the global
``HTTPCallbackServer`` (``pwnproxy start --oob-public-host/--oob-public-port/
--oob-public-scheme``), so this screen is a read-only display of that server:
bind address, advertised callback address, and a warning when the advertised
address does not look reachable from a real remote target.
"""

from textual.app import ComposeResult
from textual.containers import Container, Horizontal
from textual.screen import Screen
from textual.widgets import Header, Static

from pwnproxy.shared.http_server import get_server


class SsrfScannerScreen(Screen[None]):
    """Read-only view of the global OOB callback server."""

    def compose(self) -> ComposeResult:
        yield Header(show_clock=False)
        with Container(id="ssrf-main"):
            with Horizontal(id="ssrf-status-bar"):
                yield Static("", id="ssrf-status-text")
            yield Static("", id="ssrf-detail", classes="detail-panel")

    async def on_mount(self) -> None:
        await self._update_status()

    async def on_screen_resume(self) -> None:
        await self._update_status()

    async def _update_status(self) -> None:
        """Render the bind address, the advertised callback URL and any warning.

        Reads the process-global ``HTTPCallbackServer`` (the only place the OOB
        address is configured); the scanner itself has no callback config.
        """
        server = await get_server()
        if server.is_running:
            advertised = server.get_callback_url("<token>")
            self.query_one("#ssrf-status-text", Static).update(
                f"[bold]SSRF SCANNER[/] Bind: {server.host}:{server.port} "
                f"Advertised: {advertised}"
            )
        else:
            self.query_one("#ssrf-status-text", Static).update(
                "[bold]SSRF SCANNER[/] OOB callback server is not running"
            )

        detail = (
            "SSRF findings are produced per flow by the ssrf plugin "
            "(DetectionChain: simple OOB, redirect, OOB). The callback address "
            "is configured at startup with --oob-public-host/--oob-public-port/"
            "--oob-public-scheme."
        )
        warning = server.looks_unreachable()
        if warning:
            detail = f"[yellow]{warning}[/]\n\n{detail}"
        self.query_one("#ssrf-detail", Static).update(detail)
