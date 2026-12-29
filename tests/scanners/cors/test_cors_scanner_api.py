"""End to end: the CORS scanner reaches the core's findings list, carrying no secret.

Everything here runs through the **real** pipeline: the plugin loads through the
real ``PluginLoader`` over the real catalog, flows are published on the ``flow``
hook channel the way the proxy does, and the assertions read what the core stored
and what ``GET /api/v1/findings`` publishes - no endpoint, port or screen of the
product's own.

The three scenarios pinned:

* a reflection finding appears in the core's findings list with its scanner,
  technique, severity, confidence and evidence;
* a run firing the four techniques, with distinct canaries in the ``Cookie``, the
  ``Authorization`` and the response body, leaks none of them into the findings,
  the log or the API;
* any finding's payload is the origin sent, its evidence ends with a ``curl``
  reproduction **without** the credentials, and its ``extra`` carries the
  structured fields without a ``dedup_key``.

A fourth test is the negative half: the allowlist, the fixed wildcard and the
fixed ``ACAO: null`` produce no finding through the same pipeline - while the
controls really run.

The targets are local CORS routes on an ephemeral loopback port, reached as
``localhost`` - not the literal ``127.0.0.1`` - because the domain techniques refuse
literal IPs: a hostname lets all four techniques run against the same server. No
port is opened by the API; nothing leaves the loopback.
"""

from __future__ import annotations

import asyncio
import http.server
import json
import threading
from collections.abc import Callable
from contextlib import asynccontextmanager
from typing import Any
from uuid import uuid4

import pytest
from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy.pool import NullPool

from pwnproxy.plugins.core.config import set_plugin_enabled
from pwnproxy.plugins.core.loader import PluginLoader
from pwnproxy.plugins.scanners.cors import PLUGIN_NAME
from pwnproxy.shared.findings.storage import FindingStorage
from pwnproxy.shared.hooks import HookBus
from pwnproxy.shared.models import Flow
from pwnproxy.transport.rest.app import app

#: The routes the captured flows point at.
REFLECT_ANY_PATH = "/cors/reflect-any"
ALLOWLIST_PATH = "/cors/allowlist"
FIXED_WILDCARD_PATH = "/cors/fixed-wildcard"
ACCEPTS_NULL_PATH = "/cors/accept-null"
FIXED_NULL_PATH = "/cors/fixed-null"
SUFFIX_MATCH_PATH = "/cors/suffix-match"
HOST_PREFIX_PATH = "/cors/host-prefix"
UNANCHORED_SUFFIX_PATH = "/cors/unanchored-suffix"
REFLECT_SAME_BODY_PATH = "/cors/reflect-same-body"
REFLECT_OTHER_BODY_PATH = "/cors/reflect-other-body"

#: The only origin the allowlist route trusts (nobody sends it).
TRUSTED_ORIGIN = "https://trusted.example.test"

#: The body a CORS route answers with when the test does not ask for another.
DEFAULT_BODY = '{"status":"ok"}'

#: Settings the scanner publishes. None of them may travel inside a finding.
CONFIGURATION_KEYS = (
    "depth", "max_requests_per_flow", "check_null_origin", "check_trusted_suffix", "check_untrusted_domain",
)

#: Every column ``GET /api/v1/findings`` publishes for one stored finding, sorted.
#: (``cvss_*`` joined with D18: present-but-unset until a validator scores one.)
FINDING_COLUMNS = sorted((
    "confidence", "cvss_score", "cvss_severity", "cvss_vector", "evidence", "extra", "id",
    "last_seen", "method", "occurrences",
    "param_location", "param_name", "payload", "request_data", "response_data", "scanner",
    "severity", "technique", "timestamp", "triage_method", "triage_reason", "triage_score",
    "triage_verdict", "url",
))


#: What a route answers: ``(status, headers, body)``.
Reply = tuple[int, dict[str, str], str]
Handler = Callable[[dict[str, str]], Reply]


def _request_host(headers: dict[str, str]) -> str:
    """The host of the request's ``Host`` header, without its port, lower-cased."""
    return (headers.get("host") or "").partition(":")[0].lower()


def _origin_host(origin: str) -> str:
    """The authority of an ``Origin`` value, lower-cased (``""`` stays ``""``).

    An origin without a scheme - the literal ``null`` - comes back as itself, so it
    never matches a host comparison.
    """
    _, separator, rest = origin.partition("://")
    return rest.partition("/")[0].lower() if separator else origin.lower()


def reflects_any_origin(body: str = DEFAULT_BODY) -> Handler:
    """Server that reflects **any** ``Origin`` back: the classic misconfiguration.

    Without an ``Origin`` request header there is no ``ACAO``, yet the answer is
    still ``200`` - the control-without-``Origin`` passes.
    """

    def handler(headers: dict[str, str]) -> Reply:
        origin = headers.get("origin")
        if not origin:
            return 200, {}, body
        return 200, {"Access-Control-Allow-Origin": origin}, body

    return handler


def allowlist(trusted: str = TRUSTED_ORIGIN, body: str = DEFAULT_BODY) -> Handler:
    """Server that trusts **one** exact origin and nothing else."""

    def handler(headers: dict[str, str]) -> Reply:
        if headers.get("origin") == trusted:
            return 200, {"Access-Control-Allow-Origin": trusted}, body
        return 200, {}, body

    return handler


def fixed_wildcard(body: str = DEFAULT_BODY) -> Handler:
    """Server whose ``ACAO`` is a **fixed** ``*``, asked or not."""

    def handler(_headers: dict[str, str]) -> Reply:
        return 200, {"Access-Control-Allow-Origin": "*"}, body

    return handler


def accepts_null_origin(body: str = DEFAULT_BODY) -> Handler:
    """Server that reflects **only** ``Origin: null`` (what a sandboxed iframe sends)."""

    def handler(headers: dict[str, str]) -> Reply:
        if headers.get("origin") == "null":
            return 200, {"Access-Control-Allow-Origin": "null"}, body
        return 200, {}, body

    return handler


def fixed_null(body: str = DEFAULT_BODY) -> Handler:
    """Server whose ``ACAO`` is a **fixed** ``null``, asked or not."""

    def handler(_headers: dict[str, str]) -> Reply:
        return 200, {"Access-Control-Allow-Origin": "null"}, body

    return handler


def suffix_match(body: str = DEFAULT_BODY) -> Handler:
    """Server that compares by **anchored suffix**: any subdomain of the target passes."""

    def handler(headers: dict[str, str]) -> Reply:
        origin = headers.get("origin") or ""
        if _origin_host(origin).endswith("." + _request_host(headers)):
            return 200, {"Access-Control-Allow-Origin": origin}, body
        return 200, {}, body

    return handler


def host_prefix(body: str = DEFAULT_BODY) -> Handler:
    """Server that compares by **host prefix**: ``https://<host>...`` passes."""

    def handler(headers: dict[str, str]) -> Reply:
        origin = headers.get("origin") or ""
        if origin.lower().startswith(f"https://{_request_host(headers)}"):
            return 200, {"Access-Control-Allow-Origin": origin}, body
        return 200, {}, body

    return handler


def unanchored_suffix(body: str = DEFAULT_BODY) -> Handler:
    """Server that compares by **unanchored suffix**: ``canario<hex><host>`` passes."""

    def handler(headers: dict[str, str]) -> Reply:
        origin = headers.get("origin") or ""
        hostname = _origin_host(origin)
        host = _request_host(headers)
        if hostname.endswith(host) and not hostname.endswith("." + host):
            return 200, {"Access-Control-Allow-Origin": origin}, body
        return 200, {}, body

    return handler


def reflects_same_without_cookie(body: str = DEFAULT_BODY) -> Handler:
    """Server that reflects any origin but **answers the same without the cookie**."""

    def handler(headers: dict[str, str]) -> Reply:
        headers_out = {"Access-Control-Allow-Credentials": "true"}
        origin = headers.get("origin")
        if origin:
            headers_out["Access-Control-Allow-Origin"] = origin
        return 200, headers_out, body

    return handler


def reflects_other_body_without_session(
    session_body: str = '{"status":"ok","account":"private-account-data-of-the-session"}',
    anonymous_body: str = DEFAULT_BODY,
) -> Handler:
    """Server that reflects any origin but answers **another 200 body** without the session."""

    def handler(headers: dict[str, str]) -> Reply:
        headers_out = {"Access-Control-Allow-Credentials": "true"}
        origin = headers.get("origin")
        if origin:
            headers_out["Access-Control-Allow-Origin"] = origin
        has_session = bool(headers.get("cookie") or headers.get("authorization"))
        return 200, headers_out, session_body if has_session else anonymous_body

    return handler


class Lab:
    """Fake target on an ephemeral loopback port: routes per path, every request counted."""

    def __init__(self) -> None:
        self._routes: dict[str, Handler] = {}
        self.seen: list[str] = []
        outer = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self) -> None:  # noqa: N802 - http.server's spelling
                path = self.path.partition("?")[0]
                outer.seen.append(path)
                headers = {name.lower(): value for name, value in self.headers.items()}
                handler = outer._routes.get(path)
                status, response_headers, body = (
                    handler(headers) if handler is not None else (404, {}, '{"detail":"not found"}')
                )
                payload = body.encode("utf-8")
                self.send_response(status)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(payload)))
                for name, value in response_headers.items():
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *_args: Any) -> None:
                """Keep the test output clean."""

        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self._server.daemon_threads = True
        self.port: int = int(self._server.server_address[1])
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def route(self, path: str, handler: Handler) -> None:
        """Register ``handler`` for one GET path."""
        self._routes[path] = handler

    def count(self, path: str) -> int:
        """How many GET requests hit ``path``."""
        return sum(1 for seen_path in self.seen if seen_path == path)

    def close(self) -> None:
        """Stop the server and free the port."""
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)


@pytest.fixture
def lab():
    """One loopback lab per test."""
    server = Lab()
    try:
        yield server
    finally:
        server.close()


class SessionManagerStub:
    """The one thing the loader and the findings route ask of a session manager."""

    def __init__(self, engine: Any) -> None:
        self._engine = engine
        self.active_name = "cors-e2e"

    def get_scanner_engine(self) -> Any:
        """Engine ``GET /api/v1/findings`` reads (and the loader saves into)."""
        return self._engine


@asynccontextmanager
async def _harness(monkeypatch, tmp_path):
    """A real loader + the core's API app over an isolated config dir and sqlite.

    Only the CORS scanner is activated: the rest of the built-in catalog is loaded
    but idle, so the replay counts the lab observes are the scanner's alone.
    ``NullPool`` because two event loops touch the same SQLite file.
    """
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(tmp_path))
    set_plugin_enabled(PLUGIN_NAME, True)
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
        await loader.start(name=PLUGIN_NAME)
        yield loader, engine
    finally:
        for attribute in ("session_manager", "plugin_loader", "hook_bus"):
            if hasattr(app.state, attribute):
                delattr(app.state, attribute)
        await loader.shutdown()
        await engine.dispose()


async def _stored(engine: Any, expected: int = 1, timeout: float = 30.0) -> list[dict]:
    """Wait until the core's storage holds ``expected`` findings."""
    storage = FindingStorage(engine)

    async def _poll() -> list[dict]:
        while True:
            rows = await storage.list(limit=10)
            if len(rows) >= expected:
                return rows
            await asyncio.sleep(0.1)

    return await asyncio.wait_for(_poll(), timeout=timeout)


async def _settled(lab: Lab, expected: dict[str, int], timeout: float = 30.0) -> None:
    """Wait until every path of ``expected`` has received at least ``expected[path]`` replays."""

    async def _poll() -> None:
        while True:
            if all(lab.count(path) >= count for path, count in expected.items()):
                return
            await asyncio.sleep(0.1)

    await asyncio.wait_for(_poll(), timeout=timeout)


def _comparable(row: dict) -> dict:
    """``row`` without the columns the run cannot pin down (id and the two wall clocks)."""
    return {key: value for key, value in row.items() if key not in ("id", "timestamp", "last_seen")}


def _flow(lab: Lab, path: str, headers: dict[str, str] | None = None) -> Flow:
    """The flow the proxy would hand the plugin: one captured GET of ``path``.

    The URL is built on ``localhost`` so the host of the flow is a hostname and
    the domain techniques run (they refuse literal IPs).
    """
    return Flow(
        id=f"flow-cors-{path.strip('/').replace('/', '-')}",
        method="GET",
        url=f"http://localhost:{lab.port}{path}",
        request_headers=headers or {},
        status_code=200,
        response_headers={"content-type": "application/json"},
        response_body=b'{"status":"ok"}',
    )


def _cors_items(listing: dict) -> list[dict]:
    """The stored findings the cors scanner published."""
    return [item for item in listing["items"] if item["scanner"] == "cors"]


@pytest.mark.asyncio
async def test_a_reflected_origin_finding_is_listed_by_the_core(lab, tmp_path, monkeypatch, api_client):
    """The reflection finding reaches ``GET /api/v1/findings`` with its whole shape.

    An anonymous capture against a server that reflects any origin: the three
    replays (control, canary probe, repeat) publish one ``medium`` finding whose
    payload is the canary, whose evidence names the observation and ends with the
    credential-free reproduction, and whose ``extra`` carries the structured fields.
    """
    lab.route(REFLECT_ANY_PATH, reflects_any_origin())
    flow = _flow(lab, REFLECT_ANY_PATH)

    async with _harness(monkeypatch, tmp_path) as (loader, engine):
        with api_client(app) as client:
            loader.hook_bus.publish("flow", flow)
            await _stored(engine)
            listing = client.get("/api/v1/findings").json()
            replays = lab.count(REFLECT_ANY_PATH)

    row = _cors_items(listing)[0]
    payload = row["payload"]
    expected_evidence = (
        f"sent Origin: {payload}; "
        f"Access-Control-Allow-Origin: {payload}; "
        "Access-Control-Allow-Credentials: not true; "
        "control without Origin: 200; "
        "private-data control: not_run, the capture carried no session. "
        f"Reproduction: curl -H 'Origin: {payload}' {flow.url}"
    )

    assert (
        (listing["total"], listing["page"], listing["per_page"]),
        replays,
        [sorted(item) for item in listing["items"]],
        [_comparable(item) for item in listing["items"]],
        payload.startswith("https://canario-") and payload.endswith(".test"),
        [key for key in CONFIGURATION_KEYS if key in json.dumps(listing)],
    ) == (
        (1, 1, 20),
        3,  # control + canary probe + repeat; the verdict is medium, the control never runs
        [FINDING_COLUMNS],
        [
            {
                "scanner": "cors",
                "url": flow.url,
                "method": "GET",
                "param_name": "Origin",
                "param_location": "header",
                "technique": "cors-origin-reflected",
                "severity": "medium",
                "confidence": "inferred",
                "occurrences": 1,
                "payload": payload,
                "evidence": expected_evidence,
                "extra": {
                    "origin_sent": payload,
                    "acao": payload,
                    "acac": False,
                    "c0": "200",
                    "private_data_control": "not_run",
                },
                "request_data": None,
                "response_data": None,
                "triage_score": None,
                "triage_verdict": None,
                "triage_method": None,
                "triage_reason": None,
                "cvss_vector": None,
                "cvss_score": None,
                "cvss_severity": None,
            }
        ],
        True,
        [],
    )


@pytest.mark.asyncio
async def test_a_run_of_the_four_techniques_leaks_no_canary(
    lab, tmp_path, monkeypatch, api_client, caplog
):
    """Three findings, three canary classes, three surfaces: nothing crosses over.

    The run fires every technique through the real pipeline - A against the server
    that reflects any origin and answers the same without the cookie (the control
    confirms the public answer: **nothing is published**), B against the ``null``-
    only server, C against the anchored-suffix comparison (no credentials flag: a
    chain gadget, **nothing is published**), and D in **both** its shapes: the host
    prefix and the unanchored suffix - with distinct canaries in the ``Cookie``,
    the ``Authorization`` and the response body, and then findings, log and API are
    searched for all three.
    """
    caplog.set_level("DEBUG", logger="pwnproxy")
    cookie_canary = f"cookie-canary-{uuid4().hex}"
    auth_canary = f"auth-canary-{uuid4().hex}"
    body_canary = f"body-canary-{uuid4().hex}"
    note = json.dumps({"status": "ok", "note": body_canary})
    lab.route(REFLECT_SAME_BODY_PATH, reflects_same_without_cookie(note))
    lab.route(ACCEPTS_NULL_PATH, accepts_null_origin(note))
    lab.route(SUFFIX_MATCH_PATH, suffix_match(note))
    lab.route(HOST_PREFIX_PATH, host_prefix(note))
    lab.route(UNANCHORED_SUFFIX_PATH, unanchored_suffix(note))
    credentials = {"cookie": f"session={cookie_canary}", "authorization": f"Bearer {auth_canary}"}
    flows = [
        # A: reflects any origin with the credentials flag; the control gets the same
        # body - a public answer: no finding.
        _flow(lab, REFLECT_SAME_BODY_PATH, credentials),
        # B: reflects only ``Origin: null``.
        _flow(lab, ACCEPTS_NULL_PATH, credentials),
        # C: compares by anchored suffix - the canary subdomain passes, but without
        # the credentials flag it is a chain gadget: no finding.
        _flow(lab, SUFFIX_MATCH_PATH, credentials),
        # D form 1: compares by host prefix - the attacker's domain passes.
        _flow(lab, HOST_PREFIX_PATH, credentials),
        # D form 2: compares by unanchored suffix - the attacker's domain passes.
        _flow(lab, UNANCHORED_SUFFIX_PATH, credentials),
    ]

    async with _harness(monkeypatch, tmp_path) as (loader, engine):
        with api_client(app) as client:
            for flow in flows:
                loader.hook_bus.publish("flow", flow)
            stored = await _stored(engine, expected=3)
            await asyncio.sleep(0.5)  # every round of every fired flow has settled by now
            listing = client.get("/api/v1/findings")
            counts = {path: lab.count(path) for path in (
                REFLECT_SAME_BODY_PATH, ACCEPTS_NULL_PATH, SUFFIX_MATCH_PATH,
                HOST_PREFIX_PATH, UNANCHORED_SUFFIX_PATH,
            )}
    rows = listing.json()["items"]

    needles = {"cookie": cookie_canary, "authorization": auth_canary, "body": body_canary}
    surfaces = {
        "findings": json.dumps(stored, default=str),
        "api": listing.text,
        "log": caplog.text,
    }
    leaked = {surface: [name for name, needle in needles.items() if needle in text] for surface, text in surfaces.items()}

    assert (
        sorted((row["technique"], row["severity"], row["confidence"]) for row in rows),
        sum(row["payload"] == "null" for row in rows),
        all(row["payload"] == "null" or "canario" in row["payload"] for row in rows),
        counts,
        leaked,
    ) == (
        [
            # A (same body without a session) and C (suffix without the credentials
            # flag) publish nothing: the bounty rules dropped both.
            ("cors-null-origin", "medium", "inferred"),
            ("cors-untrusted-domain", "medium", "inferred"),
            ("cors-untrusted-domain", "medium", "inferred"),
        ],
        1,  # B's payload is the literal null; the other two are fresh canaries
        True,
        {
            # A: control + probe + repeat + the private-data control (which proves
            # the public answer and publishes nothing).
            REFLECT_SAME_BODY_PATH: 4,
            # B: control, canary probe, then null, suffix and the two domain shapes.
            ACCEPTS_NULL_PATH: 7,
            # C: control, canary, null, suffix (accepted but never repeated: the
            # cell says it does not publish), prefix and the registrable suffix.
            SUFFIX_MATCH_PATH: 6,
            # D form 1: control, canary, null, suffix, then the prefix shape with its repeat.
            HOST_PREFIX_PATH: 6,
            # D form 2: control, canary, null, suffix, prefix (refused), then the
            # unanchored shape with its repeat.
            UNANCHORED_SUFFIX_PATH: 7,
        },
        {surface: [] for surface in surfaces},
    )


@pytest.mark.asyncio
async def test_the_evidence_carries_a_reproduction_without_credentials(
    lab, tmp_path, monkeypatch, api_client
):
    """The payload is the origin sent and the evidence ends with a credential-free ``curl``.

    The capture carries a session and the server answers **another** body without
    it, so the private-data control runs, the ``high`` stands and the evidence says
    so - with the sent canary as payload and a reproduction line that never carries
    the captured ``Cookie`` nor the ``Authorization``.
    """
    lab.route(REFLECT_OTHER_BODY_PATH, reflects_other_body_without_session())
    flow = _flow(
        lab,
        REFLECT_OTHER_BODY_PATH,
        {"cookie": "session=proof-cookie", "authorization": "Bearer proof-token"},
    )

    async with _harness(monkeypatch, tmp_path) as (loader, engine):
        with api_client(app) as client:
            loader.hook_bus.publish("flow", flow)
            await _stored(engine)
            listing = client.get("/api/v1/findings").json()

    row = _cors_items(listing)[0]
    payload = row["payload"]
    expected_evidence = (
        f"sent Origin: {payload}; "
        f"Access-Control-Allow-Origin: {payload}; "
        "Access-Control-Allow-Credentials: true; "
        "control without Origin: 200; "
        "private-data control: answered with different content without a session. "
        f"Reproduction: curl -H 'Origin: {payload}' {flow.url}"
    )

    assert (
        payload.startswith("https://canario-") and payload.endswith(".test"),
        row["severity"],
        row["evidence"] == expected_evidence,
        "proof-cookie" in row["evidence"] or "proof-token" in row["evidence"],
        "Cookie" in row["evidence"] or "cookie" in row["evidence"],
        "Authorization" in row["evidence"] or "authorization" in row["evidence"],
        "dedup_key" in row["extra"],
        row["extra"],
    ) == (
        True,
        "high",
        True,
        False,
        False,
        False,
        False,
        {
            "origin_sent": payload,
            "acao": payload,
            "acac": True,
            "c0": "200",
            "private_data_control": "other_body",
        },
    )


@pytest.mark.asyncio
async def test_a_correct_allowlist_and_the_static_headers_publish_nothing(
    lab, tmp_path, monkeypatch, api_client
):
    """The negative half: three well-behaved servers, no finding - but the controls really ran.

    The allowlist refuses every canary; the fixed wildcard and the fixed ``ACAO:
    null`` can never equal one. Each endpoint still receives its full control
    round, so the silence is the verdict of the scanner, not of a plugin that
    never woke up.
    """
    lab.route(ALLOWLIST_PATH, allowlist())
    lab.route(FIXED_WILDCARD_PATH, fixed_wildcard())
    lab.route(FIXED_NULL_PATH, fixed_null())
    flows = [_flow(lab, path) for path in (ALLOWLIST_PATH, FIXED_WILDCARD_PATH, FIXED_NULL_PATH)]

    async with _harness(monkeypatch, tmp_path) as (loader, engine):
        with api_client(app) as client:
            for flow in flows:
                loader.hook_bus.publish("flow", flow)
            expected = {ALLOWLIST_PATH: 6, FIXED_WILDCARD_PATH: 6, FIXED_NULL_PATH: 5}
            await _settled(lab, expected)
            await asyncio.sleep(0.5)  # a finding would be stored by now
            listing = client.get("/api/v1/findings").json()
            counts = {path: lab.count(path) for path in expected}

    assert (listing["total"], listing["items"], counts) == (0, [], expected)
