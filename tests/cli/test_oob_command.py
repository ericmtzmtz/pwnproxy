"""``pwnproxy oob status`` / ``pwnproxy oob tunnel`` — the CLI side of the OOB
public-address hot reconfiguration.

The API is faked with ``httpx.MockTransport`` behind a monkeypatched
``create_sync_api_client`` (the module-level seam, same convention as
``tests/cli/test_session_rename_api.py``): no real network, no running proxy.
"""

from __future__ import annotations

import httpx
import pytest
from typer.testing import CliRunner

from apps.terminal.cli import app as cli_app

runner = CliRunner()

#: A status body as ``GET /oob/status`` answers it: HTTP running on an
#: ephemeral port, no public address yet, DNS server not started.
STATUS_RUNNING = {
    "http": {
        "bind_host": "127.0.0.1",
        "bind_port": 41234,
        "public_host": None,
        "public_port": None,
        "public_scheme": "http",
        "is_running": True,
        "sample_callback_url": "http://127.0.0.1:41234/sample",
    },
    "dns": {
        "bind_host": "0.0.0.0",
        "bind_port": 53,
        "domain": "oob.pwnproxy.local",
        "is_running": False,
    },
}

STATUS_NOT_RUNNING = {
    "http": {
        "bind_host": "0.0.0.0",
        "bind_port": 16378,
        "public_host": None,
        "public_port": None,
        "public_scheme": "http",
        "is_running": False,
        "sample_callback_url": None,
    },
    "dns": {
        "bind_host": "0.0.0.0",
        "bind_port": 53,
        "domain": "oob.pwnproxy.local",
        "is_running": False,
    },
}


def _fake_client(monkeypatch, handler) -> list[httpx.Request]:
    """Point ``create_sync_api_client`` at a MockTransport; return seen requests."""
    seen: list[httpx.Request] = []

    def recording_handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return handler(request)

    def factory(*args, **kwargs):
        return httpx.Client(
            transport=httpx.MockTransport(recording_handler),
            base_url="http://127.0.0.1:17171/api/v1",
        )

    monkeypatch.setattr("apps.terminal.cli.oob.create_sync_api_client", factory)
    return seen


@pytest.fixture(autouse=True)
def wide_console(monkeypatch):
    # The sentences are longer than the default 80 and rich would wrap them,
    # breaking the exact-sentence assertions below.
    monkeypatch.setenv("COLUMNS", "200")


class TestOobStatus:
    def test_prints_bind_and_public_state(self, monkeypatch):
        _fake_client(
            monkeypatch, lambda request: httpx.Response(200, json=STATUS_RUNNING)
        )

        result = runner.invoke(cli_app, ["oob", "status"])

        assert (
            result.exit_code,
            "127.0.0.1:41234 (running)" in result.output,
            "none — advertising the bind address" in result.output,
            "http://127.0.0.1:41234/sample" in result.output,
            "not running" in result.output,
        ) == (0, True, True, True, True)

    def test_unreachable_api_exits_1_without_traceback(self, monkeypatch):
        def refused(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("connection refused", request=request)

        _fake_client(monkeypatch, refused)

        result = runner.invoke(cli_app, ["oob", "status"])

        assert (
            result.exit_code,
            "Cannot reach the pwnproxy API" in result.output,
            "Traceback" not in result.output,
        ) == (1, True, True)


class TestOobTunnel:
    def test_url_flag_is_non_interactive_and_sends_the_put(self, monkeypatch):
        seen = _fake_client(
            monkeypatch,
            lambda request: httpx.Response(
                200,
                json={
                    **STATUS_RUNNING["http"],
                    "public_host": "abc123.ngrok-free.app",
                    "public_port": None,
                    "public_scheme": "https",
                    "sample_callback_url": "https://abc123.ngrok-free.app/sample",
                },
            ),
        )

        result = runner.invoke(
            cli_app, ["oob", "tunnel", "--url", "https://abc123.ngrok-free.app"]
        )

        assert (
            result.exit_code,
            len(seen),
            seen[0].method,
            seen[0].url.path,
            seen[0].content.decode(),
            "Public address set." in result.output,
            "https://abc123.ngrok-free.app/sample" in result.output,
        ) == (
            0,
            1,
            "PUT",
            "/api/v1/oob/public-address",
            '{"host":"abc123.ngrok-free.app","port":null,"scheme":"https"}',
            True,
            True,
        )

    def test_url_flag_carries_an_explicit_port(self, monkeypatch):
        seen = _fake_client(
            monkeypatch,
            lambda request: httpx.Response(200, json=STATUS_RUNNING["http"]),
        )

        result = runner.invoke(
            cli_app, ["oob", "tunnel", "--url", "https://abc.example:8443"]
        )

        assert (
            result.exit_code,
            seen[0].content.decode(),
        ) == (0, '{"host":"abc.example","port":8443,"scheme":"https"}')

    def test_url_flag_rejects_a_non_http_scheme(self, monkeypatch):
        seen = _fake_client(
            monkeypatch,
            lambda request: httpx.Response(500, json={"detail": "must not happen"}),
        )

        result = runner.invoke(cli_app, ["oob", "tunnel", "--url", "ftp://x.example"])

        assert (
            result.exit_code,
            "must be an http or https URL" in result.output,
            seen,
        ) == (1, True, [])

    def test_clear_flag_sends_the_null_host_put(self, monkeypatch):
        seen = _fake_client(
            monkeypatch,
            lambda request: httpx.Response(
                200,
                json={
                    **STATUS_RUNNING["http"],
                    "public_host": None,
                    "public_port": None,
                    "public_scheme": "http",
                },
            ),
        )

        result = runner.invoke(cli_app, ["oob", "tunnel", "--clear"])

        assert (
            result.exit_code,
            seen[0].content.decode(),
            "Public address cleared" in result.output,
        ) == (0, '{"host":null,"port":null,"scheme":"http"}', True)

    def test_server_down_503_is_reported(self, monkeypatch):
        sentence = "Start pwnproxy and its OOB callback server first"
        _fake_client(
            monkeypatch,
            lambda request: httpx.Response(503, json={"detail": sentence}),
        )

        result = runner.invoke(
            cli_app, ["oob", "tunnel", "--url", "https://abc.example"]
        )

        assert (
            result.exit_code,
            sentence in result.output,
            "Traceback" not in result.output,
        ) == (1, True, True)

    def test_without_args_and_server_down_exits_1_without_prompting(
        self, monkeypatch
    ):
        seen = _fake_client(
            monkeypatch, lambda request: httpx.Response(200, json=STATUS_NOT_RUNNING)
        )

        result = runner.invoke(cli_app, ["oob", "tunnel"])

        assert (
            result.exit_code,
            "pwnproxy start" in result.output,
            "Paste the" not in result.output,
            len(seen),
        ) == (1, True, True, 1)

    def test_interactive_blank_input_cancels_without_a_put(self, monkeypatch):
        seen = _fake_client(
            monkeypatch, lambda request: httpx.Response(200, json=STATUS_RUNNING)
        )

        result = runner.invoke(cli_app, ["oob", "tunnel"], input="\n")

        assert (
            result.exit_code,
            "Local OOB callback listening on 127.0.0.1:41234." in result.output,
            "ngrok http 41234" in result.output,
            "Cancelled" in result.output,
            len(seen),
            seen[0].method,
        ) == (0, True, True, True, 1, "GET")

    def test_interactive_pasted_url_sends_the_put(self, monkeypatch):
        seen = _fake_client(
            monkeypatch,
            lambda request: (
                httpx.Response(200, json=STATUS_RUNNING)
                if request.method == "GET"
                else httpx.Response(
                    200,
                    json={
                        **STATUS_RUNNING["http"],
                        "public_host": "xyz.ngrok-free.app",
                        "public_scheme": "https",
                        "sample_callback_url": "https://xyz.ngrok-free.app/sample",
                    },
                )
            ),
        )

        result = runner.invoke(
            cli_app, ["oob", "tunnel"], input="https://xyz.ngrok-free.app\n"
        )

        assert (
            result.exit_code,
            [r.method for r in seen],
            seen[1].content.decode(),
            "https://xyz.ngrok-free.app/sample" in result.output,
        ) == (
            0,
            ["GET", "PUT"],
            '{"host":"xyz.ngrok-free.app","port":null,"scheme":"https"}',
            True,
        )
