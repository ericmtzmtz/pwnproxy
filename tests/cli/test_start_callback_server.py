"""``pwnproxy start`` OOB public-address validation, end to end (D10).

Regression (openspec ``oob-public-address``): ``--oob-public-host
https://abc.ngrok-free.app`` used to be accepted verbatim, so every payload
carried ``http://https://abc.ngrok-free.app/<token>`` and no callback could
ever arrive — a silent false negative. ``start()`` must now reject a value
that cannot form a callback URL before any engine, port or folder is touched
(exit code 2), and must wire valid values into the callback server it builds.

The real ``start`` command runs under ``typer.testing.CliRunner`` with
``--no-restore-session``; ``HTTPCallbackServer.start`` is replaced by a
coroutine that records ``self`` without opening a socket, and
``PluginLoader.start`` raises ``SystemExit(0)`` — that is where the run ends,
so no port is ever bound.
"""

from __future__ import annotations

import logging

import pytest
from typer.testing import CliRunner

import pwnproxy.shared.http_server as http_server
from apps.terminal.cli import app
from pwnproxy.plugins.core.loader import PluginLoader
from pwnproxy.shared.config_dir import config_dir

runner = CliRunner()

#: Never 17170-17173 (the real proxy/API/web/callback ports).
BASE_ARGS = ["--callback-port", "19991"]


@pytest.fixture(autouse=True)
def isolated_root_logging():
    """Keep ``logging.basicConfig(force=True)`` away from pytest's handlers.

    ``start()`` removes every root handler and reconfigures with
    ``force=True``. The fixture saves the handlers and the level, adds a
    ``NullHandler`` before the run (so the removal loop in ``_run()`` has a
    handler to remove even under pytest) and restores both afterwards.
    """
    saved_handlers = logging.root.handlers[:]
    saved_level = logging.root.level
    logging.root.addHandler(logging.NullHandler())
    try:
        yield
    finally:
        logging.root.handlers[:] = saved_handlers
        logging.root.setLevel(saved_level)


def _config_snapshot() -> list[str]:
    cfg = config_dir()
    if not cfg.exists():
        return []
    return sorted(str(p.relative_to(cfg)) for p in cfg.rglob("*"))


def _run_start(
    monkeypatch: pytest.MonkeyPatch,
    args: list[str],
    *,
    server_start_error: Exception | None = None,
):
    """Run the real ``start`` command with the callback/plugin starts faked.

    Started with ``HTTPCallbackServer`` read from the module at call time,
    not imported at the top of this file: ``tests/architecture/test_ports.py``
    does ``importlib.reload`` of the module, which creates a *different* class
    object, and patching a stale one would let the run bind a real socket.

    Returns ``(result, started_servers, plugin_reached)``: the CliRunner
    result, the ``HTTPCallbackServer`` instances the command constructed and
    started (empty when none was), and whether ``PluginLoader.start`` was
    reached (it ends the run with ``SystemExit(0)``).
    """
    started: list[http_server.HTTPCallbackServer] = []
    plugin_reached: list[bool] = []

    async def fake_server_start(self: http_server.HTTPCallbackServer) -> None:
        started.append(self)
        if server_start_error is not None:
            raise server_start_error
        self._running = True

    async def fake_plugin_start(self: PluginLoader, name: str | None = None) -> None:
        plugin_reached.append(True)
        raise SystemExit(0)

    monkeypatch.setattr(http_server.HTTPCallbackServer, "start", fake_server_start)
    monkeypatch.setattr(PluginLoader, "start", fake_plugin_start)
    monkeypatch.setattr(http_server, "_server", None)
    result = runner.invoke(app, ["start", "--no-restore-session", *args])
    return result, started, plugin_reached


def _flat(text: str) -> str:
    """Rich wraps at 80 columns: compare on whitespace-normalized text."""
    return " ".join(text.split())


class TestValidPublicAddress:
    def test_public_options_bind_locally_and_advertise_the_public_address(self, monkeypatch):
        result, started, plugin_reached = _run_start(
            monkeypatch,
            [
                *BASE_ARGS,
                "--oob-public-host", "tunnel.example",
                "--oob-public-port", "8443",
                "--oob-public-scheme", "https",
            ],
        )

        assert result.exit_code == 0
        assert plugin_reached == [True]
        assert len(started) == 1
        server = started[0]
        assert (server.host, server.port) == ("127.0.0.1", 19991)
        assert server.get_callback_url("tok") == "https://tunnel.example:8443/tok"
        # A configured public address silences the unreachable-bind warning.
        assert "OOB callback server binds to" not in _flat(result.output)

    def test_without_public_options_the_bind_url_is_advertised_and_warns_once(self, monkeypatch):
        result, started, plugin_reached = _run_start(monkeypatch, BASE_ARGS)

        assert result.exit_code == 0
        assert plugin_reached == [True]
        assert len(started) == 1
        server = started[0]
        assert server.get_callback_url("tok") == "http://127.0.0.1:19991/tok"
        assert _flat(result.output).count("OOB callback server binds to") == 1

    def test_callback_server_start_failure_is_not_fatal(self, monkeypatch):
        result, started, plugin_reached = _run_start(
            monkeypatch, BASE_ARGS, server_start_error=OSError("port already in use")
        )

        # The failure is logged and the run continues to PluginLoader.start.
        # len(started) == 1 proves the fake start ran (and raised): without
        # it this would also pass with the real server and no OSError at all.
        assert len(started) == 1
        assert result.exit_code == 0
        assert plugin_reached == [True]


class TestRejectedPublicAddress:
    def test_pasted_url_exits_2_naming_the_flags_to_use(self, monkeypatch):
        before = _config_snapshot()
        result, started, plugin_reached = _run_start(
            monkeypatch,
            [*BASE_ARGS, "--oob-public-host", "https://abc.example:8443/x"],
        )

        assert result.exit_code == 2
        assert started == []
        assert plugin_reached == []
        assert http_server._server is None
        assert _config_snapshot() == before
        flat = _flat(result.output)
        assert (
            "--oob-public-host takes only a host name, not 'https://abc.example:8443/x'"
        ) in flat
        assert "--oob-public-scheme https --oob-public-port 8443" in flat

    def test_unknown_scheme_exits_2(self, monkeypatch):
        before = _config_snapshot()
        result, started, plugin_reached = _run_start(
            monkeypatch, [*BASE_ARGS, "--oob-public-scheme", "ftp"]
        )

        assert result.exit_code == 2
        assert started == []
        assert plugin_reached == []
        assert http_server._server is None
        assert _config_snapshot() == before
        assert "--oob-public-scheme must be http or https, not 'ftp'" in _flat(result.output)

    def test_out_of_range_port_exits_2(self, monkeypatch):
        before = _config_snapshot()
        result, started, plugin_reached = _run_start(
            monkeypatch, [*BASE_ARGS, "--oob-public-port", "70000"]
        )

        assert result.exit_code == 2
        assert started == []
        assert plugin_reached == []
        assert http_server._server is None
        assert _config_snapshot() == before