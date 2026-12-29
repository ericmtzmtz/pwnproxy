"""Nothing the operator can inspect carries a credential value or client PII.

One rule: the identity store is the **only** place where a cookie, a token or a
refresh secret lives. Operator messages, the findings the plugin yields (evidence,
``extra``, ``request_data``), the log and the core's audit line may name an identity
by its ``label`` and never by its secret.

The run is the real thing: the identities are registered through the **real** core
API (``POST /api/v1/plugins/authorization-matrix/collections/identities`` with the
suite's token, the same harness as ``tests/api/test_authorization_matrix_config_api.py``),
the plugin loads with those stored identities, replays against the local lab (no real
network, no fixed port), refreshes a stale token through the identity's own recipe
and yields a confirmed finding. Every surface is then searched for the cookie, the
bearer tokens and the refresh secret — *after* asserting the run actually produced a
finding and the refresh a real run performs, because a test that inspects an empty
list proves nothing.

The CLI is out of scope here: the ``pwnproxy identity`` commands (batch 4) are not
part of this branch yet, so the registration is HTTP and the "audit" surface is the
core's log line (``config_service._audit``), not a private audit file.
"""

from __future__ import annotations

import asyncio
import dataclasses
import json
import logging
from pathlib import Path

import pytest

from pwnproxy.plugins.core.base import PluginContext
from pwnproxy.plugins.core.loader import PluginLoader
from pwnproxy.plugins.scanners.authorization_matrix import PLUGIN_NAME
from pwnproxy.plugins.scanners.authorization_matrix.identities.store import IdentityStore
from pwnproxy.plugins.scanners.authorization_matrix.plugin import AuthorizationMatrixPlugin
from pwnproxy.shared.hooks import HookBus
from pwnproxy.shared.models import Flow
from pwnproxy.transport.rest.app import app

from ._matrix_lab import Lab, Reply

pytestmark = pytest.mark.asyncio

BASE = f"/api/v1/plugins/{PLUGIN_NAME}"
COLLECTION = f"{BASE}/collections/identities"
AUDIT_PREFIX = "plugin config changed:"

ANA_COOKIE = "session=8b0e1f6d4c2a-SECRET-COOKIE"
ANA_AUTHORIZATION = "Bearer eyJhbGciOiJIUzI1NiJ9.SECRET-JWT"
BIA_AUTHORIZATION = "Bearer stale-SECRET-TOKEN"
FRESH_AUTHORIZATION = "Bearer fresh-SECRET-TOKEN"
REFRESH_BODY = '{"refresh": "REFRESH-SECRET-BODY"}'
#: The marker is a non-secret field of the published schema (``markers``), so it is
#: kept apart from the PII the target's response carries.
MARKER = "QA-MARKER-7f3a"
CLIENT_PII = "ana.gomez@client-corp.test"

#: Every value that may live only in the identity store (and the target's body).
SECRETS = (
    ANA_COOKIE,
    ANA_AUTHORIZATION,
    BIA_AUTHORIZATION,
    FRESH_AUTHORIZATION,
    "fresh-SECRET-TOKEN",
    "REFRESH-SECRET-BODY",
    CLIENT_PII,
)

#: Surfaces that must not carry the marker either: the seeded marker confirms the
#: leak and never has to leave the flow and the store.
MARKER_FREE_SURFACES = ("findings", "evidence", "request_data", "log", "audit")

LEAK_BODY = json.dumps({"order": "8812", "owner_marker": MARKER, "owner": CLIENT_PII, "total": 100})


@pytest.fixture
def http(isolated_home: Path, api_client):
    """Serve the core API with the real catalog over the isolated config directory."""
    loader = PluginLoader(HookBus())
    asyncio.run(loader.refresh_catalog())
    app.state.plugin_loader = loader
    app.state.hook_bus = HookBus()
    with api_client(app) as client:
        try:
            yield client
        finally:
            asyncio.run(loader.shutdown())
            for attribute in ("plugin_loader", "hook_bus"):
                if hasattr(app.state, attribute):
                    delattr(app.state, attribute)


def _add(http, label: str, host: str, **values) -> str:
    """Register one authenticated identity through the real API and return its response."""
    body = {"label": label, "role_note": "tenant-a user", "hosts": [host], **values}
    created = http.post(COLLECTION, json={"values": body})
    assert created.status_code == 201, created.text
    return created.text


def _register_identities(http, lab: Lab) -> dict[str, str]:
    """ana (owner of the marker) and bia (stale token plus a refresh recipe)."""
    ana = _add(
        http,
        "ana",
        lab.host,
        cookie=ANA_COOKIE,
        authorization=ANA_AUTHORIZATION,
        markers=[MARKER],
    )
    bia = _add(
        http,
        "bia",
        lab.host,
        authorization=BIA_AUTHORIZATION,
        refresh_method="POST",
        refresh_url=lab.url("/token"),
        refresh_body=REFRESH_BODY,
        refresh_extract="token",
    )
    return {"http-add-ana": ana, "http-add-bia": bia}


def _route(lab: Lab) -> None:
    """A's order is readable by whoever holds a fresh bia token, and by nobody else."""
    lab.route("POST", "/token", Reply(200, '{"token": "fresh-SECRET-TOKEN"}'))
    lab.route(
        "GET",
        "/api/orders/8812",
        lambda headers: Reply(200, LEAK_BODY)
        if headers.get("authorization") == FRESH_AUTHORIZATION
        else Reply(401, '{"detail":"denied"}'),
    )


def _flow(lab: Lab) -> Flow:
    """The flow the proxy captured with ana's credentials."""
    return Flow(
        id="flow-1",
        method="GET",
        url=lab.url("/api/orders/8812"),
        request_headers={"cookie": ANA_COOKIE, "authorization": ANA_AUTHORIZATION},
        status_code=200,
        response_headers={"content-type": "application/json"},
        response_body=LEAK_BODY.encode("utf-8"),
    )


async def _run_the_plugin(lab: Lab) -> list:
    """Load the plugin, push ana's flow (bia refreshes and leaks) and unload it."""
    plugin = AuthorizationMatrixPlugin(context=PluginContext(config={}))
    await plugin.on_load()
    try:
        return [finding async for finding in plugin.on_flow(_flow(lab))]
    finally:
        await plugin.on_unload()


def _audit_lines(records: list[logging.LogRecord]) -> list[str]:
    """The core's audit lines as they reached the log, in order."""
    return [
        record.getMessage()
        for record in records
        if record.getMessage().startswith(AUDIT_PREFIX)
    ]


def _surfaces(
    findings: list, log: str, audit: list[str], http_output: dict[str, str]
) -> dict[str, str]:
    """Every operator-visible surface of the run, serialised as one blob each."""
    finding_objects = [dataclasses.asdict(finding) for finding in findings]
    return {
        "findings": json.dumps(finding_objects, default=str),
        "evidence": " ".join(finding.evidence for finding in findings),
        "request_data": json.dumps([finding.request_data for finding in findings], default=str),
        "log": log,
        "audit": "\n".join(audit),
        "http": " ".join(http_output.values()),
    }


async def test_a_finished_run_leaks_no_credential_into_its_evidence(
    lab: Lab, isolated_home, http, caplog
):
    caplog.set_level(logging.DEBUG)
    http_output = _register_identities(http, lab)
    _route(lab)
    findings = await _run_the_plugin(lab)
    after = http.get(COLLECTION)
    surfaces = _surfaces(
        findings, caplog.text, _audit_lines(list(caplog.records)), http_output
    )
    surfaces["http-list"] = after.text

    # The run has to be real before it can be searched: a confirmed finding and the
    # refresh a real run performs. The log carries the core's audit lines for the two
    # registrations (names of the keys only).
    assert (
        len(findings) >= 1,
        [(finding.confidence, finding.extra["pro"]["attacker"]["label"]) for finding in findings],
        lab.count("POST", "/token"),
        len(surfaces["audit"].splitlines()),
        after.status_code,
    ) == (True, [("confirmed", "bia")], 1, 2, 200)
    assert {surface: [secret for secret in SECRETS if secret in text] for surface, text in surfaces.items()} == {
        surface: [] for surface in surfaces
    }
    assert {
        surface: [MARKER] if MARKER in surfaces[surface] else []
        for surface in MARKER_FREE_SURFACES
    } == {surface: [] for surface in MARKER_FREE_SURFACES}
    # Only the store keeps the values: it is where they are meant to live.
    stored = (isolated_home / "identities.db").read_bytes().decode("latin-1")
    assert [
        secret
        for secret in (ANA_COOKIE, ANA_AUTHORIZATION, BIA_AUTHORIZATION, "REFRESH-SECRET-BODY")
        if secret in stored
    ] == [ANA_COOKIE, ANA_AUTHORIZATION, BIA_AUTHORIZATION, "REFRESH-SECRET-BODY"]
    store = IdentityStore(isolated_home / "identities.db")
    try:
        cookie_headers = dict(store.get("ana").credential_headers)  # type: ignore[union-attr]
    finally:
        store.close()
    assert cookie_headers == {"Cookie": ANA_COOKIE, "Authorization": ANA_AUTHORIZATION}
