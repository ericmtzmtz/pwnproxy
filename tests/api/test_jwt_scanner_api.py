"""The jwt scanner over the core's own pipeline, end to end.

Like ``test_pollution_scanners_api.py``, everything here runs through the **real**
pipeline: the plugin is discovered off in the real catalog, turned on through the
real toggle route (it ships disabled), flows are published on the ``flow`` hook
channel the way the proxy does, and the assertions read what the core stored and
what ``GET /api/v1/findings`` publishes - no endpoint, port or screen of the
scanner's own.

Two scenarios are pinned:

* the weak-secret reproduction reaches the findings list with its scanner,
  technique, severity, confidence and evidence - and carries no canary (the
  zero-request half of that technique is pinned in ``tests/scanners``);
* an endpoint verifying the captured signature publishes nothing (the negative
  half): the round runs and the list stays empty.

The target is a local loopback server on a kernel-picked port. Nothing leaves the
loopback. Other built-ins loaded with the loader also see the published flow, so
the assertions filter to ``scanner == "jwt"`` instead of counting the whole list.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import http.server
import json
import threading
from contextlib import asynccontextmanager
from typing import Any

import pytest
from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy.pool import NullPool

from pwnproxy.plugins.core.loader import PluginLoader
from pwnproxy.plugins.scanners.jwt.weak_secrets import WEAK_SECRETS
from pwnproxy.shared.findings.storage import FindingStorage
from pwnproxy.shared.hooks import HookBus
from pwnproxy.shared.models import Flow
from pwnproxy.transport.rest.app import app

#: The route the captured flows point at.
API_PATH = "/api/me"

#: Settings the product publishes. None of them may travel inside a finding.
CONFIGURATION_KEYS = ("depth", "max_requests_per_flow", "weak_secret_check", "discover_public_key")

#: An entry of the embedded list signs the weak-secret token (the finding names
#: its position, never the secret).
WEAK_CHOICE = "changeme"
WEAK_POSITION = WEAK_SECRETS.index(WEAK_CHOICE) + 1
WEAK_TOTAL = len(WEAK_SECRETS)


def b64url(raw: bytes) -> str:
    """Unpadded base64url, the JWT segment form."""
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def hs256_token(secret: str) -> str:
    """A synthetic HS256 token really signed under ``secret`` (test data only)."""
    header = b64url(b'{"alg":"HS256","typ":"JWT"}')
    body = b64url(b'{"sub":"1234","name":"Ana"}')
    signature = hmac.new(secret.encode("utf-8"), f"{header}.{body}".encode(), hashlib.sha256).digest()
    return f"{header}.{body}.{b64url(signature)}"


class Lab:
    """The fake target: one route, two behaviours, every request counted.

    ``strict`` verifies the captured signature (HMAC-SHA256 under ``strict_secret``)
    and answers 401 for anything else; otherwise it answers 200 as a witness.
    """

    def __init__(self, *, strict_secret: str | None = None) -> None:
        self.strict_secret = strict_secret
        self.requests: list[str] = []
        self.tokens: list[str] = []

    def responder(self, token: str | None) -> tuple[int, dict[str, str], bytes]:
        """Answer one request carrying ``token`` (or none), per the lab's mode."""
        body = json.dumps({"status": "ok"}).encode()
        if self.strict_secret is not None and (token is None or not _signature_matches(token, self.strict_secret)):
            return 401, {"Content-Type": "application/json"}, b'{"error":"unauthorized"}'
        return 200, {"Content-Type": "application/json"}, body

    def count(self, path: str) -> int:
        """How many requests reached ``path``."""
        return sum(1 for target in self.requests if target.split("?", 1)[0] == path)


def _signature_matches(token: str, secret: str) -> bool:
    """Whether ``token``'s signature is the HMAC the lab would compute itself."""
    header, body, signature = token.split(".")
    expected = hmac.new(secret.encode("utf-8"), f"{header}.{body}".encode(), hashlib.sha256).digest()
    return hmac.compare_digest(signature, b64url(expected))


class LabServer:
    """A ``ThreadingHTTPServer`` on ``127.0.0.1:0`` dispatching to a :class:`Lab`.

    The kernel picks the port; nothing outside the loopback sees it, and no port
    is opened by the API itself.
    """

    def __init__(self, lab: Lab) -> None:
        self.lab = lab
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            """One GET per connection, answered by the lab."""

            def do_GET(self) -> None:  # noqa: N802 - http.server's spelling
                outer.lab.requests.append(self.path)
                authorization = self.headers.get("authorization", "")
                token = authorization.removeprefix("Bearer ").strip() or None
                if token is not None:
                    outer.lab.tokens.append(token)
                status, headers, body = outer.lab.responder(token)
                self.send_response(status)
                for name, value in headers.items():
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args: Any) -> None:
                """Keep the test output clean."""

        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port: int = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        """The loopback URL the flows point at."""
        return f"http://127.0.0.1:{self.port}"

    def __enter__(self) -> LabServer:
        self._thread.start()
        return self

    def __exit__(self, *_exc: Any) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)


class SessionManagerStub:
    """The one thing the loader and the findings route ask of a session manager."""

    def __init__(self, engine: Any) -> None:
        self._engine = engine
        self.active_name = "jwt-e2e"

    def get_scanner_engine(self) -> Any:
        """Engine ``GET /api/v1/findings`` reads (and the loader saves into)."""
        return self._engine


@asynccontextmanager
async def _harness(monkeypatch, tmp_path):
    """A real loader + the core's API app over an isolated config dir and sqlite.

    ``NullPool`` because two event loops touch the same SQLite file: the test's
    (the plugin's consumer saves the finding) and the one ``TestClient`` runs the
    app in. A pooled connection would reuse a connection created by the other.
    """
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(tmp_path))
    engine = create_async_engine(
        f"sqlite+aiosqlite:///{(tmp_path / 'scanner_results.db').as_posix()}",
        poolclass=NullPool,
    )
    manager = SessionManagerStub(engine)
    loader = PluginLoader(HookBus())
    loader._session_manager = manager  # noqa: SLF001 - the loader's seam for findings
    app.state.session_manager = manager
    app.state.plugin_loader = loader
    app.state.hook_bus = loader.hook_bus
    try:
        # ``start()`` wires the ``finding`` consumer into the storage (and would
        # load every enabled plugin - the journey turns jwt on through the toggle
        # route below).
        await loader.start()
        yield loader, engine
    finally:
        for attribute in ("session_manager", "plugin_loader", "hook_bus"):
            if hasattr(app.state, attribute):
                delattr(app.state, attribute)
        await loader.shutdown()
        await engine.dispose()


def _captured_flow(lab: LabServer, token: str) -> Flow:
    """The flow the proxy would hand the plugin: one captured GET of the route."""
    return Flow(
        id="flow-jwt-1",
        method="GET",
        url=f"{lab.base_url}{API_PATH}",
        request_headers={"authorization": f"Bearer {token}", "accept": "application/json"},
        status_code=200,
        response_headers={"content-type": "application/json"},
        response_body=b'{"status":"ok"}',
    )


async def _stored(engine: Any, expected: int = 1, timeout: float = 15.0) -> list[dict]:
    """Wait until the core's storage holds ``expected`` findings."""
    storage = FindingStorage(engine)

    async def _poll() -> list[dict]:
        while True:
            rows = await storage.list(limit=10)
            if len(rows) >= expected:
                return rows
            await asyncio.sleep(0.05)

    return await asyncio.wait_for(_poll(), timeout=timeout)


def _jwt_items(listing: dict) -> list[dict]:
    """The stored findings the jwt scanner published (others may exist: every
    enabled built-in sees the same flow).
    """
    return [item for item in listing["items"] if item["scanner"] == "jwt"]


@pytest.mark.asyncio
async def test_a_weak_secret_finding_is_listed_by_the_core_without_a_canary(
    tmp_path, monkeypatch, api_client
):
    """The whole journey over the real routes: off in the catalog, ``POST
    /plugins/jwt/toggle`` turns it on, one captured flow carrying a weak-secret
    token reaches ``GET /api/v1/findings`` - and the token, its signature segment
    and the secret travel nowhere.
    """
    lab = Lab()
    token = hs256_token(WEAK_CHOICE)
    signature_segment = token.split(".")[2]
    change = (
        "HMAC signature reproduced byte for byte with embedded-list "
        f"entry {WEAK_POSITION} of {WEAK_TOTAL}"
    )
    async with _harness(monkeypatch, tmp_path) as (loader, engine):
        # The client stays open for the whole journey: ``toggle`` runs the loader
        # on the TestClient's own loop, and the plugin's consumer tasks live
        # there - closing the client would cancel them mid-scan.
        with api_client(app) as client:
            listed = client.get("/api/v1/plugins").json()["plugins"]
            jwt = next(plugin for plugin in listed if plugin["name"] == "jwt")
            assert (jwt["enabled"], jwt["loaded"], jwt["error"]) == (False, False, None)

            toggled = client.post("/api/v1/plugins/jwt/toggle").json()
            assert toggled == {"status": "enabled", "name": "jwt"}
            after = next(p for p in client.get("/api/v1/plugins").json()["plugins"] if p["name"] == "jwt")
            assert (after["enabled"], after["loaded"]) == (True, True)

            with LabServer(lab) as server:
                flow = _captured_flow(server, token)
                loader.hook_bus.publish("flow", flow)
                await _stored(engine)
                listing = client.get("/api/v1/findings").json()

        items = _jwt_items(listing)
        assert len(items) == 1
        item = items[0]
        assert {key: item[key] for key in (
            "url", "method", "param_name", "param_location",
            "technique", "severity", "confidence", "occurrences", "payload",
        )} == {
            "url": flow.url,
            "method": "GET",
            "param_name": "authorization",
            "param_location": "header",
            "technique": "jwt-weak-hmac-secret",
            "severity": "high",
            "confidence": "confirmed",
            "occurrences": 1,
            "payload": change,
        }
        # The whole evidence line is contract text; the position varies with the list.
        assert item["evidence"] == (
            f"token in the 'authorization' header: {change}. "
            "No request was needed: the reproduction is the server's own signature."
        )
        # No canary of any kind crosses over, and no setting travels with it.
        surfaces = json.dumps(listing)
        assert [needle for needle in (token, signature_segment, WEAK_CHOICE) if needle in surfaces] == []
        assert [key for key in CONFIGURATION_KEYS if key in surfaces] == []


@pytest.mark.asyncio
async def test_an_endpoint_verifying_the_captured_signature_publishes_nothing(
    tmp_path, monkeypatch, api_client
):
    """The negative half over the real routes: the strict server rejects every
    forgery, the round runs and the jwt scanner publishes nothing.
    """
    strict_secret = "a-strict-secret-this-test-made-up-0123456789"
    assert strict_secret not in WEAK_SECRETS  # the negative leg stays offline-invisible too
    token = hs256_token(strict_secret)
    lab = Lab(strict_secret=strict_secret)
    async with _harness(monkeypatch, tmp_path) as (loader, _engine):
        with api_client(app) as client:
            toggled = client.post("/api/v1/plugins/jwt/toggle").json()
            assert toggled == {"status": "enabled", "name": "jwt"}

            with LabServer(lab) as server:
                flow = _captured_flow(server, token)
                loader.hook_bus.publish("flow", flow)
                await asyncio.sleep(2.0)  # a firing detector would have published by now
                listing = client.get("/api/v1/findings").json()
                replays = lab.count(API_PATH)
                saw_token = token in lab.tokens

    # The round ran (the captured token reached the target at least as the
    # baseline); a well-behaved server produced nothing.
    assert (_jwt_items(listing), replays >= 1, saw_token) == ([], True, True)
