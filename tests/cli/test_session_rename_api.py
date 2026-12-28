"""``pwnproxy session rename`` consults the local API before touching folders.

The rename of the session the RUNNING proxy has open can only happen inside
the API process (it closes the engines and repoints them); a local folder
rename underneath a running proxy leaves every read answering empty. So the
CLI asks the API first — but only when a full token FILE exists (the CLI never
reads ``PWNPROXY_API_TOKEN``, server-side only), which keeps this suite and
every machine without a configured API offline:

* no token file → the folder is renamed locally, as before;
* API answers 200 → the API performed the rename, no local folder is touched;
* API answers 409 (a task is running) or another refusal → the sentence is
  reported and NOTHING is renamed locally (a fallback would desynchronise the
  running proxy);
* API answers 400 ``Session '<old>' not found`` → the API reads the same
  folders and does not know the session: the local rename runs and fails (or
  succeeds) with the same sentence;
* the API is unreachable (connection refused) → local rename;
* ``PUBLIC_API_BASE`` is set but unusable → the error names the variable and
  nothing is renamed against another address.

The API is faked with ``httpx.MockTransport`` behind a monkeypatched
``create_sync_api_client`` (the module-level seam, same convention as
``tests/cli/test_plugin_config.py``).
"""

from __future__ import annotations

import httpx
import pytest
from typer.testing import CliRunner

from apps.terminal.cli import app as cli_app

runner = CliRunner()


@pytest.fixture
def workspace(monkeypatch, tmp_path):
    """Sessions root with two folders and a temporary config dir (no token)."""
    root = tmp_path / "sessions"
    root.mkdir()
    for name in ("alpha", "beta"):
        (root / name).mkdir()
        (root / name / "session.json").write_text(f'{{"name": "{name}"}}', encoding="utf-8")
    monkeypatch.setattr("pwnproxy.services.session.manager.SESSIONS_ROOT", root)
    monkeypatch.setattr(
        "pwnproxy.services.session.manager.LAST_SESSION_FILE", root / ".last_session"
    )
    config = tmp_path / ".pwnproxy"
    config.mkdir()
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(config))
    # Wide console: the refusal sentences are longer than the default 80 and
    # rich would wrap them, breaking the exact-sentence assertions below.
    monkeypatch.setenv("COLUMNS", "200")
    return root, config


def _token_file(config) -> None:
    """Write the full-scope token file so the CLI consults the API."""
    (config / "api-token").write_text("test-token-0123456789", encoding="utf-8")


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

    monkeypatch.setattr("apps.terminal.cli.session.create_sync_api_client", factory)
    return seen


class TestRenameConsultsTheApi:
    def test_api_success_renames_there_and_never_locally(self, workspace, monkeypatch):
        root, config = workspace
        _token_file(config)
        seen = _fake_client(monkeypatch, lambda request: httpx.Response(200, json={"status": "ok"}))

        result = runner.invoke(cli_app, ["session", "rename", "alpha", "gamma"])

        assert (
            result.exit_code,
            "Renamed session" in result.output,
            sorted(p.name for p in root.iterdir()),
            len(seen),
            seen[0].url.path,
        ) == (0, True, ["alpha", "beta"], 1, "/api/v1/sessions/manage")

    def test_api_busy_409_reports_and_renames_nothing(self, workspace, monkeypatch):
        root, config = workspace
        _token_file(config)
        sentence = "Cannot rename 'alpha': a task is still running. Wait for it to finish or cancel it first."
        _fake_client(
            monkeypatch,
            lambda request: httpx.Response(409, json={"detail": sentence}),
        )

        result = runner.invoke(cli_app, ["session", "rename", "alpha", "gamma"])

        assert (
            result.exit_code,
            sentence in result.output,
            "Traceback" not in result.output,
            sorted(p.name for p in root.iterdir()),
        ) == (1, True, True, ["alpha", "beta"])

    def test_api_not_found_falls_back_to_the_local_rename(self, workspace, monkeypatch):
        root, config = workspace
        _token_file(config)
        _fake_client(
            monkeypatch,
            lambda request: httpx.Response(400, json={"detail": "Session 'alpha' not found"}),
        )

        result = runner.invoke(cli_app, ["session", "rename", "alpha", "gamma"])

        assert (
            result.exit_code,
            "Renamed session" in result.output,
            sorted(p.name for p in root.iterdir()),
        ) == (0, True, ["beta", "gamma"])

    def test_unreachable_api_falls_back_to_the_local_rename(self, workspace, monkeypatch):
        root, config = workspace
        _token_file(config)

        def refused(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("connection refused", request=request)

        _fake_client(monkeypatch, refused)

        result = runner.invoke(cli_app, ["session", "rename", "alpha", "gamma"])

        assert (
            result.exit_code,
            "Renamed session" in result.output,
            sorted(p.name for p in root.iterdir()),
        ) == (0, True, ["beta", "gamma"])

    def test_no_token_file_renames_locally_without_calling_the_api(
        self, workspace, monkeypatch
    ):
        root, _config = workspace
        seen = _fake_client(
            monkeypatch, lambda request: httpx.Response(500, json={"detail": "must not happen"})
        )

        result = runner.invoke(cli_app, ["session", "rename", "alpha", "gamma"])

        assert (
            result.exit_code,
            "Renamed session" in result.output,
            sorted(p.name for p in root.iterdir()),
            seen,
        ) == (0, True, ["beta", "gamma"], [])

    def test_invalid_api_base_is_reported_and_renames_nothing(self, workspace, monkeypatch):
        root, config = workspace
        _token_file(config)
        monkeypatch.setenv("PUBLIC_API_BASE", "not-a-url")
        # No client factory patch: the REAL ``create_sync_api_client`` raises
        # ``InvalidApiBaseError`` while resolving the base — before any
        # request — and the CLI must report it, never rename against another
        # address.

        result = runner.invoke(cli_app, ["session", "rename", "alpha", "gamma"])

        assert (
            result.exit_code,
            "PUBLIC_API_BASE" in result.output,
            sorted(p.name for p in root.iterdir()),
        ) == (1, True, ["alpha", "beta"])