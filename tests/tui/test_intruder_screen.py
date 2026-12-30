"""The Intruder screen shows the server's reason for a refused launch.

Regression: the screen only recognised ``401``/``503`` (via
``auth_error_message``) and let a ``409``/``422`` scope refusal fall through
to ``raise_for_status``, so the status line showed httpx's generic
``Client error '409 ...'`` instead of the structured ``detail.message`` the
API sent. The expected strings below are that ``detail`` verbatim.
"""

import asyncio
from unittest.mock import patch

import httpx
from textual.app import App
from textual.widgets import Input, Static

from pwnproxy.services.intruder.tui.editor import IntruderEditor
from pwnproxy.services.intruder.tui.screen import IntruderScreen

RAW_REQUEST = "GET /?user=§admin§ HTTP/1.1\r\nHost: example.test\r\n\r\n"

SCOPE_OFF_MESSAGE = "Session scope is off: enable it before launching an attack"
OUT_OF_SCOPE_MESSAGE = "Target out of scope: http://example.test/"


class _FakeClient:
    """Async context manager standing in for the API client; records the POST."""

    def __init__(self, response: httpx.Response) -> None:
        self._response = response
        self.seen: tuple[str, dict] | None = None

    async def __aenter__(self) -> "_FakeClient":
        return self

    async def __aexit__(self, *args: object) -> bool:
        return False

    async def post(self, path: str, json: dict | None = None) -> httpx.Response:
        self.seen = (path, json or {})
        return self._response


class _Harness(App):
    """Minimal host app: pushes one screen and nothing else."""

    def __init__(self, screen: IntruderScreen) -> None:
        super().__init__()
        self._initial_screen = screen

    def on_mount(self) -> None:
        self.push_screen(self._initial_screen)


def _response(status: int, payload: dict) -> httpx.Response:
    return httpx.Response(
        status,
        json=payload,
        request=httpx.Request("POST", "http://127.0.0.1:17171/api/v1/intruder/run"),
    )


def _run_attack(response: httpx.Response, wordlist_path: str) -> tuple[str, tuple[str, dict] | None]:
    """Launch an attack on a real ``IntruderScreen``; return (status line, POST seen)."""
    fake = _FakeClient(response)

    async def _collect() -> tuple[str, tuple[str, dict] | None]:
        app = _Harness(IntruderScreen())
        with patch(
            "pwnproxy.services.intruder.tui.screen.create_api_client",
            new=lambda **kwargs: fake,
        ):
            async with app.run_test() as pilot:
                await pilot.pause()
                screen = app.screen
                assert isinstance(screen, IntruderScreen)
                screen.query_one("#intruder-editor", IntruderEditor).text = RAW_REQUEST
                screen.query_one("#wordlist-path", Input).value = wordlist_path
                await screen.action_start_attack()
                await pilot.pause()
                status = str(screen.query_one("#intruder-status", Static).content)
                return status, fake.seen

    return asyncio.run(_collect())


def test_screen_shows_the_scope_reason_on_409(tmp_path):
    """Scope off (409): the status line is the server's message, not httpx's."""
    wordlist = tmp_path / "words.txt"
    wordlist.write_text("admin\nroot\n", encoding="utf-8")

    status, seen = _run_attack(
        _response(
            409,
            {
                "detail": {
                    "reason": "scope_off",
                    "message": SCOPE_OFF_MESSAGE,
                    "urls": [],
                }
            },
        ),
        str(wordlist),
    )

    assert status == f"[red]{SCOPE_OFF_MESSAGE}[/]"
    assert "Client error" not in status
    assert seen == (
        "/intruder/run",
        {
            "raw_request": RAW_REQUEST,
            "mode": "sniper",
            "wordlist_path": str(wordlist),
            "concurrency": 10,
        },
    )


def test_screen_shows_the_out_of_scope_reason_on_422(tmp_path):
    """Target out of scope (422): same rule — the structured detail, verbatim."""
    wordlist = tmp_path / "words.txt"
    wordlist.write_text("admin\n", encoding="utf-8")

    status, _seen = _run_attack(
        _response(
            422,
            {
                "detail": {
                    "reason": "out_of_scope",
                    "message": OUT_OF_SCOPE_MESSAGE,
                    "urls": ["http://example.test/"],
                }
            },
        ),
        str(wordlist),
    )

    assert status == f"[red]{OUT_OF_SCOPE_MESSAGE}[/]"
    assert "Client error" not in status


def test_screen_still_explains_a_401_in_plain_language(tmp_path):
    """Negative case preserved: a rejected token keeps its actionable sentence."""
    wordlist = tmp_path / "words.txt"
    wordlist.write_text("admin\n", encoding="utf-8")

    status, _seen = _run_attack(
        _response(401, {"detail": "Missing or invalid API token"}), str(wordlist)
    )

    assert "API rejected the token (401)" in status
    assert "pwnproxy api token" in status


def test_screen_reports_a_started_attack_on_200(tmp_path):
    """Negative case: a 200 answer is a launch, not an error line."""
    wordlist = tmp_path / "words.txt"
    wordlist.write_text("admin\nroot\ntest\n", encoding="utf-8")

    status, _seen = _run_attack(
        _response(
            200,
            {"attack_id": "t-1", "task_id": "t-1", "status": "running", "total": 3, "results": []},
        ),
        str(wordlist),
    )

    assert status == "[green]Complete: 0/3 results[/]"
