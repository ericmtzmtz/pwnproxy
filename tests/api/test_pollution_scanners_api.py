"""The two pollution scanners over the core's own pipeline, end to end.

The scanner suites call ``on_flow`` directly or replay against a fake. That proves
the detectors, but not the promise the design makes: *a finding leaves by the core's
normal pipeline and is stored by the core's own storage*, with no endpoint, port or
screen of the scanner's own. So each test here starts the plugin through the real
``PluginLoader`` over the real catalog, turns it on through the real toggle route
(both ship disabled), publishes a captured flow on the ``flow`` channel the way the
proxy does, and asks the core what it stored.

The target is a local loopback server with the two routes a differential needs (a
last-value-wins query parameter and a page whose cache behaviour alternates per
request). No port is opened by the API; nothing leaves the loopback.
"""

from __future__ import annotations

import asyncio
import http.server
import json
import re
import threading
from contextlib import asynccontextmanager
from types import SimpleNamespace
from typing import Any
from urllib.parse import parse_qsl

import pytest
from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy.pool import NullPool

from pwnproxy.plugins.core.loader import PluginLoader
from pwnproxy.shared.findings.storage import FindingStorage
from pwnproxy.shared.hooks import HookBus
from pwnproxy.shared.models import Flow
from pwnproxy.transport.rest.app import app

#: The hpp route: ``id`` resolved last-value-wins, reflected in the body.
HPP_PATH = "/search"
#: The cache route: two different bodies under the same key, alternating.
CACHE_PATH = "/dashboard"
#: The header the cache route reads to pick its behaviour (``alternate`` = diverge).
CACHE_MODE_HEADER = "x-lab-cache"

#: The payload the hpp scanner persists: the shape that was sent, marker included.
#: The marker is the detector's own: ``pp`` plus eight hexadecimal characters.
HPP_PAYLOAD_RE = re.compile(r"id=<value>&id=<value>(?P<marker>pp[0-9a-f]{8})")

#: Settings the product publishes. None of them may travel inside a finding.
CONFIGURATION_KEYS = ("depth", "max_requests_per_flow", "pollute_headers")


class Lab:
    """The fake target: one responder, two routes, every request counted.

    The cache route answers variant ``a`` (``X-Cache: MISS``, ``Age: 0``) and
    variant ``b`` (``X-Cache: HIT``, ``Age: 1``) on alternate requests, so every
    identical pair diverges the same way - the repeating signal the scanner
    reports as a poisoned cache key.
    """

    def __init__(self) -> None:
        self.requests: list[str] = []
        self._cache_seen = 0

    def responder(self, request) -> tuple[int, dict[str, str], bytes]:
        """Answer one recorded request, per route."""
        self.requests.append(request.target)
        path = request.target.split("?", 1)[0]
        if path == HPP_PATH:
            pairs = parse_qsl(request.target.split("?", 1)[1], keep_blank_values=True)
            value = dict(pairs).get("id", "")
            body = json.dumps({"preview": f"item-{value}"}).encode()
            return 200, {"Content-Type": "application/json"}, body
        if path == CACHE_PATH:
            self._cache_seen += 1
            second = self._cache_seen % 2 == 0
            body = json.dumps({"page": "dashboard", "variant": "b" if second else "a"}).encode()
            headers = {
                "Content-Type": "application/json",
                "X-Cache": "HIT" if second else "MISS",
                "Age": "1" if second else "0",
            }
            return 200, headers, body
        return 404, {}, b"not found"

    def count(self, path: str) -> int:
        """How many requests reached ``path`` (query string ignored)."""
        return sum(1 for target in self.requests if target.split("?", 1)[0] == path)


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
                request = SimpleNamespace(target=self.path, headers={})
                status, headers, body = outer.lab.responder(request)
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
        self.active_name = "pollution-e2e"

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
        # load every enabled plugin - there are none yet: the journey turns them
        # on through the toggle route below).
        await loader.start()
        yield loader, engine
    finally:
        for attribute in ("session_manager", "plugin_loader", "hook_bus"):
            if hasattr(app.state, attribute):
                delattr(app.state, attribute)
        await loader.shutdown()
        await engine.dispose()


def _captured_flow(lab: LabServer, target: str, headers: dict[str, str]) -> Flow:
    """The flow the proxy would hand the plugin: one captured GET of ``target``."""
    return Flow(
        id="flow-pollution-1",
        method="GET",
        url=f"{lab.base_url}{target}",
        request_headers=headers,
        status_code=200,
        response_headers={"content-type": "application/json"},
        response_body=b"{}",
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


def _marker_of(payload: str) -> str:
    """The random marker the probe sent, read back from the persisted payload."""
    match = HPP_PAYLOAD_RE.fullmatch(payload)
    assert match is not None, payload
    return match.group("marker")


@pytest.mark.asyncio
async def test_a_disabled_hpp_is_listed_off_and_finds_pollution_once_turned_on(
    tmp_path, monkeypatch, api_client
):
    """The whole journey over the real routes: off in the catalog, ``POST
    /plugins/hpp/toggle`` turns it on, one captured flow reaches
    ``GET /api/v1/findings`` as an HPP finding - and no setting travels with it.
    """
    lab = Lab()
    async with _harness(monkeypatch, tmp_path) as (loader, engine):
        # The client stays open for the whole journey: ``toggle`` runs the loader
        # on the TestClient's own loop, and the plugin's consumer tasks live
        # there - closing the client would cancel them mid-scan.
        with api_client(app) as client:
            listed = client.get("/api/v1/plugins").json()["plugins"]
            hpp = next(plugin for plugin in listed if plugin["name"] == "hpp")
            assert (hpp["enabled"], hpp["loaded"], hpp["error"]) == (False, False, None)

            toggled = client.post("/api/v1/plugins/hpp/toggle").json()
            assert toggled == {"status": "enabled", "name": "hpp"}
            after = next(p for p in client.get("/api/v1/plugins").json()["plugins"] if p["name"] == "hpp")
            assert (after["enabled"], after["loaded"]) == (True, True)

            with LabServer(lab) as server:
                flow = _captured_flow(server, f"{HPP_PATH}?id=7", {"accept": "application/json"})
                loader.hook_bus.publish("flow", flow)
                rows = await _stored(engine)

                listing = client.get("/api/v1/findings").json()
        marker = _marker_of(rows[0]["payload"])

        # The other built-ins loaded with the loader also saw the flow; only hpp
        # duplicates the parameter (control + probe + confirmation, standard round).
        duplicates = [t for t in lab.requests if "id=7&id=7" in t]
        assert len(duplicates) == 3
        assert (listing["total"], listing["page"], listing["per_page"]) == (1, 1, 20)
        item = listing["items"][0]
        assert {key: item[key] for key in (
            "scanner", "url", "method", "param_name", "param_location",
            "technique", "severity", "confidence", "occurrences", "payload",
        )} == {
            "scanner": "hpp",
            "url": flow.url,
            "method": "GET",
            "param_name": "id",
            "param_location": "query",
            "technique": "parameter-pollution",
            "severity": "low",
            "confidence": "inferred",
            "occurrences": 1,
            "payload": f"id=<value>&id=<value>{marker}",
        }
        # The whole evidence line is contract text; only the random marker varies.
        assert item["evidence"] == (
            "Parameter 'id' (query) was sent twice and the response changed: the server "
            f"used the last value. Observed: the response body changed, the marker "
            f"'{marker}' appeared in the body."
        )
        # No product configuration travels inside a finding.
        assert [key for key in CONFIGURATION_KEYS if key in json.dumps(listing)] == []


@pytest.mark.asyncio
async def test_a_disabled_header_pollution_reports_a_poisoned_cache_key_once_turned_on(
    tmp_path, monkeypatch, api_client
):
    """Same journey for the cache signal: four identical replays, two divergent
    pairs, and the finding says a cache key the client controls - ``medium`` /
    ``inferred`` because the divergence repeated.
    """
    lab = Lab()
    async with _harness(monkeypatch, tmp_path) as (loader, engine):
        # The client stays open for the whole journey (see the hpp test above).
        with api_client(app) as client:
            hpp = next(p for p in client.get("/api/v1/plugins").json()["plugins"] if p["name"] == "header-pollution")
            assert (hpp["enabled"], hpp["loaded"], hpp["error"]) == (False, False, None)
            toggled = client.post("/api/v1/plugins/header-pollution/toggle").json()
            assert toggled == {"status": "enabled", "name": "header-pollution"}

            with LabServer(lab) as server:
                # Only a header outside ``pollute_headers``: the cache step is the only signal.
                flow = _captured_flow(
                    server,
                    CACHE_PATH,
                    {"accept": "application/json", CACHE_MODE_HEADER: "alternate"},
                )
                loader.hook_bus.publish("flow", flow)
                await _stored(engine)
                listing = client.get("/api/v1/findings").json()

        assert lab.count(CACHE_PATH) == 4  # pair + repeating pair; 'standard' confirms
        item = listing["items"][0]
        assert {key: item[key] for key in (
            "scanner", "url", "method", "param_name", "param_location",
            "technique", "severity", "confidence", "occurrences", "payload",
        )} == {
            "scanner": "header-pollution",
            "url": flow.url,
            "method": "GET",
            "param_name": "(cache key)",
            "param_location": "header",
            "technique": "web-cache-poisoning",
            "severity": "medium",
            "confidence": "inferred",
            "occurrences": 1,
            "payload": "the captured request, sent twice with no transform",
        }
        assert item["evidence"] == (
            "Two identical replays of the captured request, both served through a cache "
            "(Age: 0, X-Cache: MISS), returned different responses: the response body "
            "changed. The cache key depends on something the client controls."
        )
        assert [key for key in CONFIGURATION_KEYS if key in json.dumps(listing)] == []


@pytest.mark.asyncio
async def test_a_broken_settings_file_is_reported_on_read_and_repaired_by_a_write(
    tmp_path, monkeypatch, api_client
):
    """The operator's way back into a hand-edited file, over the real routes.

    A stored value the load path refuses used to make every write fail too. Now
    ``GET /plugins/hpp/settings`` still shows the error (a ``500``), ``PATCH`` the
    settings repairs the invalid stored key (with a warning) and keeps the valid
    ones, and turning the scanner on afterwards loads it.
    """
    async with _harness(monkeypatch, tmp_path) as (loader, _engine):
        settings_file = tmp_path / "plugin-settings" / "hpp.json"
        settings_file.parent.mkdir(parents=True, exist_ok=True)
        settings_file.write_text(
            json.dumps({"depth": "bogus", "max_requests_per_flow": 5}), encoding="utf-8"
        )

        with api_client(app) as client:
            broken = client.get("/api/v1/plugins/hpp/settings")
            assert (broken.status_code, broken.json()["detail"]) == (
                500,
                "plugin 'hpp' failed",
            )

            repaired = client.patch(
                "/api/v1/plugins/hpp/settings", json={"values": {"depth": "fast"}}
            )
            assert repaired.status_code == 200
            assert repaired.json()["values"] == {
                "depth": {"value": "fast"},
                "max_requests_per_flow": {"value": 5},
            }
            assert json.loads(settings_file.read_text(encoding="utf-8")) == {
                "depth": "fast",
                "max_requests_per_flow": 5,
            }

            # An invalid value from the CLIENT is still refused and writes nothing.
            refused = client.patch(
                "/api/v1/plugins/hpp/settings", json={"values": {"depth": "ultra"}}
            )
            assert (refused.status_code, refused.json()["detail"]) == (
                422,
                {"field": "depth", "message": "value is not one of the declared choices"},
            )
            assert json.loads(settings_file.read_text(encoding="utf-8")) == {
                "depth": "fast",
                "max_requests_per_flow": 5,
            }

            # And the repaired file loads: turning the scanner on succeeds.
            toggled = client.post("/api/v1/plugins/hpp/toggle").json()
            assert toggled == {"status": "enabled", "name": "hpp"}
            after = next(p for p in client.get("/api/v1/plugins").json()["plugins"] if p["name"] == "hpp")
            assert (after["enabled"], after["loaded"], after["error"]) == (True, True, None)
