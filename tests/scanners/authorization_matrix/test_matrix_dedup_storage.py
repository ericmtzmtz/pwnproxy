"""Two cells of one endpoint reach the core's storage as two rows (end to end).

The matrix emits one finding per confirmed cell and the core fingerprints findings: one
row per fingerprint, ``occurrences`` bumped on a repeat (core:
``shared/findings/fingerprint.py``). Every cell of one endpoint shares the fingerprint
inputs - scanner, method, URL, parameter, location, technique - so
``extra["dedup_key"]`` is what keeps two cells of the same request apart.

What is checked here is the **stored row**, through the real ``PluginLoader``, a real
``HookBus`` and a session database in ``tmp_path``: not the object the plugin returned.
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
ENDPOINT = "/rest/track-order/8812"
SESSION_NAME = "dedup-session"


class SessionManagerStub:
    """The only two things the core's loader asks of a session manager."""

    def __init__(self, engine: Any, name: str) -> None:
        self._engine = engine
        self.active_name = name

    def get_scanner_engine(self) -> Any:
        """Engine where the core stores findings."""
        return self._engine


def _store_identities(home: Path, host: str) -> None:
    """Write the identities the matrix needs into the product's own store."""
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


def _lab_target(lab: Lab) -> Flow:
    """A request ana owns that both attackers (bia and anonymous) also get."""
    body = json.dumps({"order": "8812", "owner": ANA_MARKER})
    lab.route("GET", ENDPOINT, Reply(200, body))
    return Flow(
        id="flow-1",
        method="GET",
        url=lab.url(ENDPOINT),
        request_headers={"cookie": ANA_COOKIE, "accept": "application/json"},
        status_code=200,
        response_headers={"content-type": "application/json"},
        response_body=body.encode(),
    )


@asynccontextmanager
async def _session(home: Path) -> AsyncIterator[tuple[PluginLoader, Any]]:
    """Start the plugin through the real loader on the session database of ``home``."""
    engine = create_async_engine(f"sqlite+aiosqlite:///{(home.parent / 'scanner_results.db').as_posix()}")
    loader = PluginLoader(HookBus())
    loader._session_manager = SessionManagerStub(engine, SESSION_NAME)
    await loader.start(name=PLUGIN_NAME)
    try:
        yield loader, engine
    finally:
        await loader.shutdown()
        await engine.dispose()


async def _rows(
    engine: Any, *, expected_rows: int, occurrences: int = 1, timeout: float = 30.0
) -> list[dict]:
    """Wait until the session database holds ``expected_rows`` findings, each ``occurrences``."""
    storage = FindingStorage(engine)

    async def _poll() -> list[dict]:
        while True:
            rows = await storage.list(limit=10)
            if len(rows) == expected_rows and {row["occurrences"] for row in rows} == {occurrences}:
                return rows
            await asyncio.sleep(0.1)

    return await asyncio.wait_for(_poll(), timeout=timeout)


def _prepare(lab: Lab, home: Path) -> Flow:
    """Identities and activation: everything the loader reads at startup."""
    flow = _lab_target(lab)
    _store_identities(home, lab.host)
    set_plugin_enabled(PLUGIN_NAME, True)
    return flow


def _summary(rows: list[dict]) -> list[tuple[str, str, int]]:
    """What the operator sees per row: the cell, its attacker and how often it was seen."""
    return sorted(
        (row["extra"]["dedup_key"], row["extra"]["pro"]["attacker"]["label"], row["occurrences"])
        for row in rows
    )


async def test_two_cells_of_one_endpoint_are_two_rows_and_a_repeat_only_bumps_occurrences(
    lab: Lab, isolated_home
):
    """One row per cell, and a second run of the same cells merges into those two rows.

    The second session is a second run of the same pair of cells on the same database:
    the intake starts empty, the URL is replayed again, and the core must recognise the
    same two logical findings (2 rows, ``occurrences`` 2) instead of storing four.
    """
    flow = _prepare(lab, isolated_home)

    async with _session(isolated_home) as (loader, engine):
        loader.hook_bus.publish("flow", flow)
        first_run = await _rows(engine, expected_rows=2)
    async with _session(isolated_home) as (loader, engine):
        loader.hook_bus.publish("flow", flow)
        second_run = await _rows(engine, expected_rows=2, occurrences=2)

    assert (
        _summary(first_run),
        _summary(second_run),
        len({row["id"] for row in first_run} | {row["id"] for row in second_run}),
    ) == (
        [('cell:["ana", "anonymous"]', "anonymous", 1), ('cell:["ana", "bia"]', "bia", 1)],
        [('cell:["ana", "anonymous"]', "anonymous", 2), ('cell:["ana", "bia"]', "bia", 2)],
        2,
    )
