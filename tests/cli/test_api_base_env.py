"""CLI client commands follow the API base the environment names.

``PWNPROXY_API_PORT=9000`` (or ``PUBLIC_API_BASE``) has to reach the real
command: the CLI client is built from the same function as the TUI client, the
request goes to that host and port with the ``full`` token, and a broken
variable is reported naming the variable and its value, exit 1, no traceback.
"""

from __future__ import annotations

import json
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

import httpx
import pytest
from typer.testing import CliRunner

from apps.terminal.cli import app
from apps.terminal.cli import cartographer as cartographer_cli
from apps.terminal.cli import plugin_config as plugin_config_cli
from pwnproxy.shared.api_client import create_sync_api_client
from pwnproxy.shared.api_token import write_token

#: The ``full`` token the CLI must send from a temporary config dir.
FULL_TOKEN = "cli-base-token-4f8a1e"

EMPTY_MAP = {
    "has_run": False,
    "run_id": None,
    "summary": None,
    "endpoints": [],
    "ghost_fields": [],
    "chunks": [],
    "websockets": [],
    "boundaries": [],
}


@pytest.fixture
def cli_env(tmp_path, monkeypatch):
    """A temporary config dir with the full token and no API env overrides."""
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(tmp_path))
    monkeypatch.delenv("PWNPROXY_API_TOKEN", raising=False)
    monkeypatch.delenv("PUBLIC_API_BASE", raising=False)
    monkeypatch.delenv("PWNPROXY_API_PORT", raising=False)
    write_token("full", FULL_TOKEN)
    return monkeypatch


@contextmanager
def local_api(routes: dict[str, object]):
    """Serve ``routes`` (path -> JSON body) on 127.0.0.1, port 0, and record calls."""
    seen: list[dict[str, object]] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802 - http.server contract
            path = urlsplit(self.path).path
            seen.append(
                {
                    "path": path,
                    "authorization": self.headers.get("Authorization"),
                }
            )
            body = json.dumps(routes.get(path, {"detail": "not found"})).encode()
            status = 200 if path in routes else 404
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            """Silence the test server's stderr log."""

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_address[1], seen
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_cartographer_map_reaches_the_api_port_with_its_token(cli_env):
    """The command posts to the port named by ``PWNPROXY_API_PORT``, the same host."""
    with local_api({"/api/v1/cartographer/map": EMPTY_MAP}) as (port, seen):
        cli_env.setenv("PWNPROXY_API_PORT", str(port))

        result = CliRunner().invoke(app, ["cartographer", "map"])

    assert (result.exit_code, result.output) == (
        0,
        "No cartographer map recorded for this session yet — "
        "run 'pwnproxy cartographer run' first.\n",
    )
    assert seen == [
        {
            "path": "/api/v1/cartographer/map",
            "authorization": f"Bearer {FULL_TOKEN}",
        }
    ]


def test_public_api_base_with_trailing_slash_wins_over_the_port(cli_env):
    """``PUBLIC_API_BASE`` is used verbatim (minus trailing ``/``), even with a port set."""
    routes = {
        "/api/v1/plugins/example-checker/schema": {
            "plugin": "example-checker",
            "schema_version": 1,
            "settings": [],
            "collections": [],
            "actions": [],
        }
    }
    with local_api(routes) as (port, seen):
        cli_env.setenv("PWNPROXY_API_PORT", "9000")
        cli_env.setenv("PUBLIC_API_BASE", f"http://127.0.0.1:{port}/api/v1/")

        result = CliRunner().invoke(app, ["plugin", "config", "show", "example-checker"])

    assert result.exit_code == 0
    assert result.output == (
        "Plugin:  example-checker\nConfig:  none declared by the plugin\n"
    )
    assert seen == [
        {
            "path": "/api/v1/plugins/example-checker/schema",
            "authorization": f"Bearer {FULL_TOKEN}",
        }
    ]


@pytest.mark.parametrize(
    ("variable", "value", "message"),
    [
        (
            "PWNPROXY_API_PORT",
            "not-a-port",
            "PWNPROXY_API_PORT='not-a-port' is not a valid port: "
            "expected a whole number from 1 to 65535",
        ),
        (
            "PWNPROXY_API_PORT",
            "70000",
            "PWNPROXY_API_PORT='70000' is not a valid port: "
            "expected a whole number from 1 to 65535",
        ),
        (
            "PUBLIC_API_BASE",
            "ftp://api.example.test/api/v1",
            "PUBLIC_API_BASE='ftp://api.example.test/api/v1' is not a valid API base: "
            "it must start with http:// or https://",
        ),
    ],
)
@pytest.mark.parametrize(
    "command",
    [
        ["cartographer", "map"],
        ["plugin", "config", "show", "example-checker"],
    ],
    ids=["cartographer", "plugin-config"],
)
def test_cli_invalid_base_variable_exits_1_without_traceback(
    cli_env, variable, value, message, command
):
    """A broken variable stops the command with the variable and value, no traceback."""
    cli_env.setenv(variable, value)

    result = CliRunner().invoke(app, command)

    assert (result.exit_code, result.output) == (1, f"{message}\n")
    assert "Traceback" not in result.output


@pytest.mark.parametrize(
    ("module", "args"),
    [
        (cartographer_cli, ["cartographer", "map"]),
        (plugin_config_cli, ["plugin", "config", "show", "example-checker"]),
    ],
    ids=["cartographer", "plugin-config"],
)
def test_cli_connection_error_names_the_address_it_called(cli_env, module, args):
    """“Cannot reach” says which address was called, not just that it failed."""
    cli_env.setenv("PWNPROXY_API_PORT", "9000")

    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("Connection refused", request=request)

    cli_env.setattr(
        module,
        "create_sync_api_client",
        lambda **kwargs: create_sync_api_client(
            transport=httpx.MockTransport(refuse), **kwargs
        ),
    )

    result = CliRunner().invoke(app, args)

    assert result.exit_code == 1
    assert (
        "Cannot reach the pwnproxy API at http://127.0.0.1:9000/api/v1 "
        "(ConnectError: Connection refused) — is it running?"
    ) in result.output
    assert "Traceback" not in result.output
