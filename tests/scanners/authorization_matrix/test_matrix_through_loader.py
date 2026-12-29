"""The matrix end to end through the **real** core loader: the plugin emits, the core stores.

Everything else in this suite calls ``on_flow`` directly. That proves the matrix but
not the product's integration promise: *the finding reaches the session database
through the core's own path and the plugin never touches that database*.

So this file builds a real ``PluginLoader`` on a real ``HookBus``, points a session
manager at a temporary scanner engine, publishes a captured flow on the ``flow``
channel the way the proxy does, and waits for the row the core saves. What is checked
is the stored row and the live event - not the object the plugin returned.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.plugins.core.config import set_plugin_enabled
from pwnproxy.plugins.core.loader import PluginLoader
from pwnproxy.plugins.scanners.authorization_matrix import PLUGIN_NAME
from pwnproxy.plugins.scanners.authorization_matrix.identities.models import TestIdentity
from pwnproxy.plugins.scanners.authorization_matrix.identities.store import IdentityStore
from pwnproxy.shared.findings.storage import FindingStorage
from pwnproxy.shared.hooks import HookBus
from pwnproxy.shared.models import Flow

from ._matrix_lab import Lab, Reply

pytestmark = pytest.mark.asyncio

ANA_COOKIE = "session=ana-SECRET"
BIA_COOKIE = "session=bia-SECRET"
ANA_MARKER = "qa+marker-7f3a@example.test"
SESSION_NAME = "lab-session"


class SessionManagerStub:
    """The only two things the loader asks of a session manager."""

    def __init__(self, engine: Any, name: str) -> None:
        self._engine = engine
        self.active_name = name

    def get_scanner_engine(self) -> Any:
        """Engine where the core stores findings."""
        return self._engine


def _store_identities(home: Path, host: str) -> None:
    """Write the two identities the matrix needs into the product's own store."""
    store = IdentityStore(home / "identities.db")
    try:
        store.add(
            TestIdentity(
                label="ana",
                role_note="tenant-a user",
                credential_headers={"Cookie": ANA_COOKIE},
                seeded_markers=(ANA_MARKER,),
                hosts=(host,),
            )
        )
        store.add(
            TestIdentity(
                label="bia",
                role_note="tenant-b user",
                credential_headers={"Cookie": BIA_COOKIE},
                hosts=(host,),
            )
        )
    finally:
        store.close()


def _lab_target(lab: Lab) -> tuple[str, Flow]:
    """Route the lab so that B reads A's order, and build A's captured flow."""
    body = json.dumps({"order": "8812", "owner": ANA_MARKER})
    lab.route(
        "GET",
        "/api/orders/8812",
        lambda headers: Reply(200, body)
        if headers.get("cookie") == BIA_COOKIE
        else Reply(401, '{"detail":"denied"}'),
    )
    flow = Flow(
        id="flow-1",
        method="GET",
        url=lab.url("/api/orders/8812"),
        request_headers={"cookie": ANA_COOKIE, "accept": "application/json"},
        status_code=200,
        response_headers={"content-type": "application/json"},
        response_body=body.encode(),
    )
    return body, flow


@asynccontextmanager
async def _session(lab: Lab, home: Path) -> AsyncIterator[tuple[PluginLoader, Any]]:
    """Start the plugin through the real loader with a session pointed at ``home``."""
    engine = create_async_engine(f"sqlite+aiosqlite:///{(home.parent / 'scanner_results.db').as_posix()}")
    loader = PluginLoader(HookBus())
    loader._session_manager = SessionManagerStub(engine, SESSION_NAME)
    await loader.start(name=PLUGIN_NAME)
    try:
        yield loader, engine
    finally:
        await loader.shutdown()
        await engine.dispose()


async def _stored_findings(engine: Any, expected: int, *, timeout: float = 30.0) -> list[dict]:
    """Wait until the core has saved ``expected`` findings, or give up."""
    storage = FindingStorage(engine)

    async def _poll() -> list[dict]:
        while True:
            rows = await storage.list(limit=10)
            if len(rows) >= expected:
                return rows
            await asyncio.sleep(0.1)

    return await asyncio.wait_for(_poll(), timeout=timeout)


def _prepare(lab: Lab, home: Path) -> Flow:
    """Identities and activation: everything the loader reads at startup."""
    _, flow = _lab_target(lab)
    _store_identities(home, lab.host)
    set_plugin_enabled(PLUGIN_NAME, True)
    return flow


async def test_a_confirmed_leak_reaches_the_session_database_through_the_core(lab: Lab, isolated_home):
    flow = _prepare(lab, isolated_home)

    async with _session(lab, isolated_home) as (loader, engine):
        loader.hook_bus.publish("flow", flow)
        rows = await _stored_findings(engine, 1)

    assert (
        [
            (
                row["scanner"],
                row["technique"],
                row["param_location"],
                row["confidence"],
                row["severity"],
                row["extra"]["pro"]["schema"],
                row["extra"]["pro"]["attacker"]["label"],
                row["extra"]["pro"]["pii"]["classes"]["email"]["count"],
            )
            for row in rows
        ],
        sorted(path.name for path in isolated_home.iterdir() if path.is_file()),
    ) == (
        # The marker of ana is itself an address, so the cell leaks one email in an
        # unknown environment: 25 + 20 + 10 = 55, capped at ``high`` but ``medium``.
        [("authorization-matrix", "bola", "path", "confirmed", "medium", 2, "bia", 1)],
        ["config.toml", "identities.db"],
    )


async def test_the_core_publishes_the_finding_for_the_live_ui(lab: Lab, isolated_home):
    """The live event the WebSocket relay forwards comes from the core's bus.

    The relay subscribes to the ``finding`` channel, so a second subscriber sees
    exactly what the UI receives when the cell is confirmed.
    """
    flow = _prepare(lab, isolated_home)

    async with _session(lab, isolated_home) as (loader, engine):
        events = loader.hook_bus.register("finding")
        loader.hook_bus.publish("flow", flow)
        event = await asyncio.wait_for(events.get(), timeout=30.0)
        rows = await _stored_findings(engine, 1)

    assert (
        (event.scanner, event.technique, event.confidence),
        [(row["scanner"], row["confidence"]) for row in rows],
    ) == (("authorization-matrix", "bola", "confirmed"), [("authorization-matrix", "confirmed")])


async def test_the_core_triages_the_stored_finding_and_the_product_only_adds_extra(
    lab: Lab, isolated_home, monkeypatch
):
    """``on_saved`` is the hook the core's triage pipeline is attached to.

    The product must leave the core's triage columns alone and put its own severity
    - the score of the M3 rule, not a provisional band - in ``extra["pro"]``.
    """
    flow = _prepare(lab, isolated_home)
    triaged: list[dict] = []

    async def _on_saved(row: dict) -> None:
        triaged.append(row)

    # The core wires a *bound* handler here (the FP-triage pipeline's ``handle``);
    # ``staticmethod`` keeps this test's plain function from being bound as well.
    monkeypatch.setattr(FindingStorage, "on_saved", staticmethod(_on_saved))

    async with _session(lab, isolated_home) as (loader, engine):
        loader.hook_bus.publish("flow", flow)
        rows = await _stored_findings(engine, 1)
        for _ in range(50):
            if triaged:
                break
            await asyncio.sleep(0.1)
    severity = rows[0]["extra"]["pro"]["severity"]

    assert (
        [row["scanner"] for row in triaged],
        rows[0]["triage_verdict"],
        (severity["value"], severity["score"], severity["rule"], sorted(severity["factors"])),
    ) == (
        ["authorization-matrix"],
        None,
        (
            "medium",
            55,
            "impact-score-m3-v1",
            ["ease", "environment", "object_scope", "sensitivity"],
        ),
    )


async def test_the_core_stores_no_credential_in_the_finding_it_saved(lab: Lab, isolated_home):
    flow = _prepare(lab, isolated_home)

    async with _session(lab, isolated_home) as (loader, engine):
        loader.hook_bus.publish("flow", flow)
        rows = await _stored_findings(engine, 1)
    stored = json.dumps(
        [
            {"evidence": row["evidence"], "extra": row["extra"], "request_data": row["request_data"]}
            for row in rows
        ]
    )

    assert [secret for secret in (ANA_COOKIE, BIA_COOKIE, ANA_MARKER) if secret in stored] == []
