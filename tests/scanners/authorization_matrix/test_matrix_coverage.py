"""Glass-box coverage of the matrix against a local lab.

A flow the matrix really replays is reported ``ran`` with the real replays it sent,
and a flow it will not replay again keeps the ``ran`` status with the skip reason of
the flow that was skipped - the precedence the core's accumulator defines
(``failed > ran > skipped``).

Everything runs the real plugin (``on_load`` -> ``on_flow`` -> ``on_unload``) against
:mod:`tests.scanners.authorization_matrix._matrix_lab` - the fake target on an
ephemeral loopback port - exactly as ``test_matrix_cells.py`` does. No fixed port, no
real network.
"""

from __future__ import annotations

from contextlib import asynccontextmanager

import pytest

from pwnproxy.plugins.core.base import PluginContext
from pwnproxy.plugins.scanners.authorization_matrix.identities.models import TestIdentity
from pwnproxy.plugins.scanners.authorization_matrix.identities.store import IdentityStore
from pwnproxy.plugins.scanners.authorization_matrix.plugin import AuthorizationMatrixPlugin
from pwnproxy.shared.models import Flow

from ._matrix_lab import Lab, Reply

pytestmark = pytest.mark.asyncio

ANA_COOKIE = "session=ana-SECRET-COOKIE"
BIA_COOKIE = "session=bia-SECRET-COOKIE"


def ana(host: str) -> TestIdentity:
    """Origin identity: tenant A, credentials only for ``host``."""
    return TestIdentity(
        label="ana",
        role_note="tenant-a user",
        credential_headers={"Cookie": ANA_COOKIE},
        hosts=(host,),
    )


def bia(host: str) -> TestIdentity:
    """Attacker identity of the same tenant."""
    return TestIdentity(
        label="bia",
        role_note="tenant-b user",
        credential_headers={"Cookie": BIA_COOKIE},
        hosts=(host,),
    )


def captured(url: str, *, cookie: str, body: str) -> Flow:
    """The flow the proxy would have captured for the origin identity."""
    return Flow(
        id="flow-1",
        method="GET",
        url=url,
        request_headers={"cookie": cookie},
        status_code=200,
        response_headers={"content-type": "application/json"},
        response_body=body.encode("utf-8"),
    )


@pytest.fixture
def matrix(isolated_home):
    """Open the plugin with the given identities, and unload it afterwards."""

    @asynccontextmanager
    async def _matrix(*identities: TestIdentity):
        store = IdentityStore(isolated_home / "identities.db")
        try:
            for identity in identities:
                store.add(identity)
        finally:
            store.close()
        plugin = AuthorizationMatrixPlugin(context=PluginContext(config={}))
        await plugin.on_load()
        try:
            yield plugin
        finally:
            await plugin.on_unload()

    return _matrix


async def test_a_replayed_flow_is_reported_as_ran_with_its_real_replays(lab: Lab, matrix):
    lab.route("GET", "/api/orders/8812", Reply(403, '{"detail":"forbidden"}'))
    flow = captured(lab.url("/api/orders/8812"), cookie=ANA_COOKIE, body='{"owner":"ana"}')

    async with matrix(ana(lab.host), bia(lab.host)) as plugin:
        findings = [finding async for finding in plugin.on_flow(flow)]
        coverage = plugin.take_coverage()

    # The origin flow replays with every other live identity: bia and the anonymous
    # one - one replay each, both denied here, so nothing is confirmed.
    assert (findings, lab.count("GET", "/api/orders/8812")) == ([], 2)
    assert (
        coverage["status"],
        coverage["requests_sent"],
        coverage["capped"],
        coverage["skip_reason"],
        coverage["error"],
    ) == ("ran", 2, False, None, None)


async def test_a_flow_the_matrix_will_not_replay_again_keeps_the_ran_status(lab: Lab, matrix):
    lab.route("GET", "/api/orders/8812", Reply(403, '{"detail":"forbidden"}'))
    flow = captured(lab.url("/api/orders/8812"), cookie=ANA_COOKIE, body='{"owner":"ana"}')

    async with matrix(ana(lab.host), bia(lab.host)) as plugin:
        first = [finding async for finding in plugin.on_flow(flow)]
        second = [finding async for finding in plugin.on_flow(flow)]  # same URL: already replayed
        coverage = plugin.take_coverage()

    assert (first, second) == ([], [])
    # Precedence (the core's contract): the first flow ran, so the scanner reports
    # 'ran' with only its replays; the duplicate skip is recorded but the ran report
    # carries no skip_reason (the core emits it when nothing ran).
    assert (
        coverage["status"],
        coverage["requests_sent"],
        coverage["skip_reason"],
    ) == ("ran", 2, None)
