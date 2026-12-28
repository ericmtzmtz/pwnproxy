"""The SSRF TUI screen is a read-only display of the global OOB callback server.

It used to be a full config modal (``ConfigScreen``) writing to
``SSRFScanner.configure()`` — an API that never affected anything, because both
OOB stages build their URLs from the process-global ``HTTPCallbackServer``.
The scanner now has no callback config at all and the screen only shows the
bind address, the advertised callback URL and the reachability warning.
"""

import asyncio
from unittest.mock import patch

from textual.app import App
from textual.widgets import Static

from pwnproxy.plugins.scanners.ssrf.tui.screen import SsrfScannerScreen


class _FakeServer:
    """Stands in for the process-global ``HTTPCallbackServer``."""

    def __init__(self, host="127.0.0.1", port=17173, running=True, warning=None,
                 advertised="http://127.0.0.1:17173/<token>"):
        self.host = host
        self.port = port
        self._running = running
        self._warning = warning
        self._advertised = advertised

    @property
    def is_running(self):
        return self._running

    def get_callback_url(self, token):
        return self._advertised.replace("<token>", token)

    def looks_unreachable(self):
        return self._warning


class _Harness(App):
    """Minimal host app: pushes one screen and nothing else."""

    def __init__(self, screen):
        super().__init__()
        self._initial_screen = screen

    def on_mount(self) -> None:
        self.push_screen(self._initial_screen)


def _run_screen(server, *, press: str | None = None):
    """Run ``SsrfScannerScreen`` against ``server``; return (status, detail, screen, has_config_button).

    ``press`` optionally sends a key after the screen has rendered.
    """

    async def _get_server():
        return server

    async def _collect():
        app = _Harness(SsrfScannerScreen())
        with patch(
            "pwnproxy.plugins.scanners.ssrf.tui.screen.get_server",
            new=_get_server,
        ):
            async with app.run_test() as pilot:
                await pilot.pause()
                await pilot.pause()
                has_config_button = len(list(app.screen.query("#btn-config"))) > 0
                if press is not None:
                    await pilot.press(press)
                    await pilot.pause()
                status = str(app.screen.query_one("#ssrf-status-text", Static).content)
                detail = str(app.screen.query_one("#ssrf-detail", Static).content)
                return status, detail, app.screen, has_config_button

    return asyncio.run(_collect())


def test_screen_shows_bind_and_advertised_address():
    server = _FakeServer(
        host="127.0.0.1",
        port=19990,
        advertised="http://203.0.113.7:19990/<token>",
    )
    status, detail, _, _ = _run_screen(server)
    assert "127.0.0.1:19990" in status
    assert "http://203.0.113.7:19990/" in status


def test_screen_shows_the_unreachable_warning_in_yellow():
    server = _FakeServer(warning="Bind host 0.0.0.0 is not publicly reachable")
    _, detail, _, _ = _run_screen(server)
    assert "not publicly reachable" in detail
    assert "[yellow]" in detail


def test_screen_without_warning_has_no_yellow_markup():
    _, detail, _, _ = _run_screen(_FakeServer(warning=None))
    assert "[yellow]" not in detail


def test_screen_says_when_the_server_is_not_running():
    status, _, _, _ = _run_screen(_FakeServer(running=False))
    assert "not running" in status


def test_screen_has_no_config_binding_or_button():
    """The dead config modal is gone: pressing 'c' keeps this screen, no button."""
    _, _, screen_after, has_config_button = _run_screen(_FakeServer(), press="c")
    assert isinstance(screen_after, SsrfScannerScreen)
    assert has_config_button is False
