"""CLI: an off scanner exits 2 with the literal ``[plugin.activation]`` hint.

Rich reads anything in square brackets as markup and swallows it, so the scan
and plugin list commands escape every text that is not written in the CLI itself
(error, skip reason, failure, plugin name, the footer). Requesting a scanner that
is off fails the scan with exit code ``2`` before any request leaves the machine,
and the message must print the exact ``[plugin.activation]`` table name.
"""

from __future__ import annotations

import asyncio
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from typer.testing import CliRunner

from apps.terminal.cli import plugin as cli_plugin
from apps.terminal.cli import scan as cli_scan

OFF_MESSAGE = (
    "Scanner 'sqli' is off: turn it on in Settings, or set sqli = true under "
    "[plugin.activation] in config.toml"
)


class _CountingTarget:
    """A local HTTP server that records every request it receives."""

    def __init__(self) -> None:
        self.requests: list[tuple[str, str]] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802 - http.server naming
                outer.requests.append(("GET", self.path))
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *args) -> None:
                pass

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self) -> _CountingTarget:
        self._thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2)

    @property
    def url(self) -> str:
        host, port = self._server.server_address[:2]
        return f"http://{host}:{port}/"


def _normalized(text: str) -> str:
    return " ".join(text.split())


class TestScanRequestingAnOffScanner:
    def test_exits_two_and_prints_the_message_with_the_literal_table_name(
        self, activation_config
    ):
        activation_config("[plugin.activation]\nsqli = false\n")

        result = CliRunner().invoke(
            cli_scan.app,
            ["http://target.local/", "--scanners", "sqli"],
            env={"COLUMNS": "400"},
        )

        assert (result.exit_code, _normalized(result.output), "[plugin.activation]" in result.output) == (
            2,
            f"Scan failed: {OFF_MESSAGE}",
            True,
        )

    def test_the_target_receives_no_request(self, activation_config):
        activation_config("[plugin.activation]\nsqli = false\n")
        with _CountingTarget() as target:
            result = CliRunner().invoke(
                cli_scan.app,
                [target.url, "--scanners", "sqli"],
                env={"COLUMNS": "400"},
            )
            received = list(target.requests)

        assert (result.exit_code, received) == (2, [])


class TestMarkupEscaping:
    def test_the_skip_line_prints_the_reason_literally(self, capsys):
        coverage = {
            "sqli": {
                "scanner": "sqli",
                "status": "skipped",
                "points_total": 0,
                "points_truncated": 0,
                "requests_sent": 0,
                "requests_failed": 0,
                "points": [],
                "capped": False,
                "skip_reason": (
                    "Scanner is off: turn it on in Settings, or set sqli = true under "
                    "[plugin.activation] in config.toml"
                ),
                "error": None,
            }
        }

        cli_scan._print_coverage_note(coverage)

        normalized = _normalized(capsys.readouterr().out)
        assert (normalized, "[plugin.activation]" in normalized) == (
            "Skipped: sqli (Scanner is off: turn it on in Settings, or set sqli = true under "
            "[plugin.activation] in config.toml)",
            True,
        )

    def test_the_failed_line_prints_brackets_from_the_error_literally(self, capsys):
        coverage = {
            "lfi": {
                "scanner": "lfi",
                "status": "failed",
                "skip_reason": None,
                "error": "boom [red]from the plugin[/red]",
            }
        }

        cli_scan._print_coverage_note(coverage)

        normalized = _normalized(capsys.readouterr().out)
        assert normalized == "Failed: lfi (boom [red]from the plugin[/red])"

    def test_a_request_failure_from_the_loader_is_escaped(self, capsys, monkeypatch):
        async def _boom(*args, **kwargs):
            raise ValueError("loader said [red]boom[/red]")

        monkeypatch.setattr(cli_scan, "scan_target", _boom)
        with pytest.raises(ValueError):
            asyncio.run(cli_scan._scan_target(_NullLoader(), "http://target.local/", 10))

        normalized = _normalized(capsys.readouterr().out)
        assert "Request failed: loader said [red]boom[/red]" in normalized


class _NullLoader:
    async def run_scan(self, flow):
        return []

    def collect_coverage(self):
        return {}


class TestPluginList:
    def test_the_footer_prints_the_literal_table_name(self, activation_config):
        activation_config("")

        result = CliRunner().invoke(cli_plugin.app, ["list"], env={"COLUMNS": "400"})

        assert (result.exit_code, "[plugin.activation]" in result.output) == (0, True)
        # The footer names the config file where the activation state lives:
        # the real path (config_dir()), never a hand-built home path.
        assert _normalized(result.output).endswith("config.toml [plugin.activation].")

    def test_a_plugin_name_with_markup_is_printed_literally(
        self, activation_config, install_fake_plugin
    ):
        activation_config("")
        install_fake_plugin(
            dist="pwnproxy-example",
            plugin_name="[bold]evil[/bold]",
            entry_name="harmless",
            plugin_version="1.0.0",
        )

        result = CliRunner().invoke(cli_plugin.app, ["list"], env={"COLUMNS": "400"})

        assert (result.exit_code, "[bold]evil[/bold]" in result.output) == (0, True)

    def test_a_broken_plugin_error_with_markup_is_printed_literally(
        self, activation_config, install_fake_plugin
    ):
        activation_config("")
        install_fake_plugin(
            dist="pwnproxy-broken",
            plugin_name="broken",
            entry_name="broken",
            source="raise RuntimeError('[red]boom[/red]')\n",
        )

        result = CliRunner().invoke(cli_plugin.app, ["list"], env={"COLUMNS": "400"})

        assert (result.exit_code, "[red]boom[/red]" in result.output) == (0, True)
