"""A configuration write reaches the **live** matrix on the next flow.

The rest of the suite answers the contract on a plugin that is not loaded. This file
proves the half that cannot be proven there: a write made while the plugin **is** loaded
is used by the matrix in the next flow of the same session, without a reload and without
restarting the proxy.

Two writes, one flow each:

* an identity created through the collection is the attacker of the next flow, although
  it did not exist when ``on_load`` ran (the runner rereads the store on every flow), and
* an ``environment`` written through the settings changes the band of the next finding
  (the write replaces ``session.settings``, and the runner scores with the session's
  copy).

The plugin is started by the **real** core loader over the real store in ``isolated_home``;
the target is the loopback lab, so nothing leaves the host. One identity (``ana``) is the
victim of the capture and its seeded marker is what confirms the leak.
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
from pwnproxy.transport.rest.app import app

from ._matrix_lab import Lab, Reply

pytestmark = pytest.mark.asyncio

BASE = f"/api/v1/plugins/{PLUGIN_NAME}"
COLLECTION = f"{BASE}/collections/identities"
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


@asynccontextmanager
async def _session(home: Path) -> AsyncIterator[tuple[PluginLoader, Any]]:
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


def _prepare(lab: Lab, home: Path) -> None:
    """The victim identity, the activation and the lab routes the flows need."""
    store = IdentityStore(home / "identities.db")
    try:
        store.add(
            TestIdentity(
                label="ana",
                role_note="tenant-a user",
                credential_headers={"Cookie": ANA_COOKIE},
                seeded_markers=(ANA_MARKER,),
                hosts=(lab.host,),
            )
        )
    finally:
        store.close()
    set_plugin_enabled(PLUGIN_NAME, True)

    for order in ("8812", "8813"):
        body = json.dumps({"order": order, "owner": ANA_MARKER})

        def _reply(headers: dict[str, str], payload: str = body) -> Reply:
            """Only the attacker created by the write may read A's order."""
            return (
                Reply(200, payload)
                if headers.get("cookie") == BIA_COOKIE
                else Reply(401, '{"detail":"denied"}')
            )

        lab.route("GET", f"/api/orders/{order}", _reply)


def _flow(lab: Lab, order: str) -> Flow:
    """A's captured flow for one order, the way the proxy publishes it."""
    body = json.dumps({"order": order, "owner": ANA_MARKER})
    return Flow(
        id=f"flow-{order}",
        method="GET",
        url=lab.url(f"/api/orders/{order}"),
        request_headers={"cookie": ANA_COOKIE, "accept": "application/json"},
        status_code=200,
        response_headers={"content-type": "application/json"},
        response_body=body.encode(),
    )


def _cell(row: dict) -> tuple[str, str, int, str]:
    """The attacker, band, score and environment factor of a stored finding."""
    severity = row["extra"]["pro"]["severity"]
    return (
        row["extra"]["pro"]["attacker"]["label"],
        severity["value"],
        severity["score"],
        severity["factors"]["environment"]["value"],
    )


async def test_a_new_identity_and_a_new_environment_reach_the_next_flow(lab: Lab, isolated_home):
    _prepare(lab, isolated_home)

    async with _session(isolated_home) as (loader, engine):
        plugin = loader.get_plugin(PLUGIN_NAME)
        listed_before = [item["id"] for item in plugin.collection_list("identities")]
        created = plugin.collection_create(
            "identities",
            {"label": "bia", "role_note": "tenant-b user", "cookie": BIA_COOKIE, "hosts": [lab.host]},
        )
        loader.hook_bus.publish("flow", _flow(lab, "8812"))
        first = await _stored_findings(engine, 1)
        plugin.config_write({"environment": "dev"})
        settings_after = plugin.config_read()["environment"]
        loader.hook_bus.publish("flow", _flow(lab, "8813"))
        second = await _stored_findings(engine, 2)
        reason = (
            loader.get_plugin(PLUGIN_NAME) is plugin,
            plugin.session.settings.environment,
            {row["url"].rsplit("/", 1)[-1]: _cell(row) for row in second},
        )

    assert (
        listed_before,
        created["id"],
        created["cookie__set"],
        _cell(first[0]),
        settings_after,
        reason,
    ) == (
        ["ana"],
        "bia",
        True,
        ("bia", "medium", 55, "unknown"),
        "dev",
        (
            True,
            "dev",
            {
                "8812": ("bia", "medium", 55, "unknown"),
                "8813": ("bia", "low", 22, "dev"),
            },
        ),
    )


async def test_an_environment_written_over_the_api_rescopes_the_next_finding(
    lab: Lab, isolated_home, api_client
):
    """The operator's HTTP write - not the in-process call - reaches the live matrix.

    Same two flows as above, but ``environment`` is written by ``PATCH ./settings`` with
    the API token, which is the channel the Web UI and the CLI use. The plugin instance
    is the one ``on_load`` built before the write: nothing is reloaded.
    """
    _prepare(lab, isolated_home)

    async with _session(isolated_home) as (loader, engine):
        plugin = loader.get_plugin(PLUGIN_NAME)
        app.state.plugin_loader = loader
        app.state.hook_bus = loader.hook_bus
        try:
            with api_client(app) as client:
                created = client.post(
                    COLLECTION,
                    json={
                        "values": {
                            "label": "bia",
                            "role_note": "tenant-b user",
                            "cookie": BIA_COOKIE,
                            "hosts": [lab.host],
                        }
                    },
                )
                loader.hook_bus.publish("flow", _flow(lab, "8812"))
                first = await _stored_findings(engine, 1)
                written = client.patch(f"{BASE}/settings", json={"values": {"environment": "dev"}})
                loader.hook_bus.publish("flow", _flow(lab, "8813"))
                second = await _stored_findings(engine, 2)
        finally:
            for attribute in ("plugin_loader", "hook_bus"):
                if hasattr(app.state, attribute):
                    delattr(app.state, attribute)
        same_instance = loader.get_plugin(PLUGIN_NAME) is plugin
        live_environment = plugin.session.settings.environment
        by_order = {row["url"].rsplit("/", 1)[-1]: _cell(row) for row in second}

    assert (
        created.status_code,
        (created.json()["id"], created.json()["values"]["cookie"]),
        written.status_code,
        written.json()["values"]["environment"],
        _cell(first[0]),
        same_instance,
        live_environment,
        by_order,
    ) == (
        201,
        ("bia", {"set": True}),
        200,
        {"value": "dev"},
        ("bia", "medium", 55, "unknown"),
        True,
        "dev",
        {
            "8812": ("bia", "medium", 55, "unknown"),
            "8813": ("bia", "low", 22, "dev"),
        },
    )
