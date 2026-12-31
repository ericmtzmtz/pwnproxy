"""``run_action`` dispatches the two stateful actions (``plugin.py``, not
``plugin_config.py``).

The identity-management actions already have their seam covered in
``test_plugin_config.py``; this file covers the two probes this plugin owns:
``AuthorizationMatrixPlugin.run_action`` intercepts their names before
delegating to ``PluginConfiguration``, wires the live session's identities
and replayer, and refuses to run them without a session reader with an
active session.

The probes' own orchestration (which routes, which identities, which
findings) is already proven in ``test_stateful_shadow_routes.py`` and
``test_stateful_ghost_fields.py``; this file only proves the **wiring** -- the
plugin really calls the real ``stateful_shadow_routes.probe_shadow_routes``/
``stateful_ghost_fields.probe_ghost_fields`` with the live session's real
identities (the store's built-in anonymous one included), replaying over a
real loopback lab through the real ``IdentityReplayer``, and really
publishes a confirmed finding through ``self.emit_finding`` -- never a mock
of the thing under test.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import asynccontextmanager

import pytest

from pwnproxy.plugins.core.base import PluginContext
from pwnproxy.plugins.core.config_schema import PluginValidationError
from pwnproxy.plugins.scanners.authorization_matrix import messages_stateful as messages
from pwnproxy.plugins.scanners.authorization_matrix.identities.models import TestIdentity
from pwnproxy.plugins.scanners.authorization_matrix.identities.store import IdentityStore
from pwnproxy.plugins.scanners.authorization_matrix.plugin import AuthorizationMatrixPlugin

from ._matrix_lab import Reply
from ._stateful_fakes import FakeSessionReader, endpoint, flow, ghost

pytestmark = pytest.mark.asyncio


def _ana(host: str) -> TestIdentity:
    """One authenticated identity declaring ``host``, like the store would hold."""
    return TestIdentity(label="ana", hosts=(host,), credential_headers={"Cookie": "session=SECRET-DISPATCH-CANARY"})


class _RecordingBus:
    """Fake hook bus: records every ``(topic, payload)`` ``emit_finding`` publishes."""

    def __init__(self) -> None:
        self.published: list[tuple[str, object]] = []

    def publish(self, topic: str, payload: object) -> None:
        self.published.append((topic, payload))


@pytest.fixture
def plugin_with(isolated_home):
    """Open the real plugin with the given reader and identities, closed afterwards.

    Yields ``(plugin, bus)``: ``bus.published`` records every finding
    ``self.emit_finding`` really publishes through the hook bus, proving the
    dispatch wires the plugin's own publishing method, not a stand-in.
    """

    @asynccontextmanager
    async def _open(reader: object, *identities: TestIdentity) -> Iterator[tuple[AuthorizationMatrixPlugin, _RecordingBus]]:
        store = IdentityStore(isolated_home / "identities.db")
        try:
            for identity in identities:
                store.add(identity)
        finally:
            store.close()
        bus = _RecordingBus()
        plugin = AuthorizationMatrixPlugin(context=PluginContext(config={}, session_reader=reader, hook_bus=bus))
        await plugin.on_load()
        try:
            yield plugin, bus
        finally:
            await plugin.on_unload()

    return _open


async def test_probe_shadow_routes_runs_the_real_probe_over_the_live_identities(plugin_with, lab):
    def responder(headers: dict[str, str]) -> Reply:
        if headers.get("cookie"):
            return Reply(status=403, body='{"error": "forbidden"}')
        return Reply(status=200, body='{"reports": 3}')

    lab.route("GET", "/api/admin/reports", responder)
    reader = FakeSessionReader(
        # ``list_recent_flows`` matches the bare hostname (``session_reader.py``'s
        # ``_url_hostname``, port stripped); the real ephemeral port is recovered
        # from the flow's own URL further down and is what the identity scoping
        # (``host_key``) actually matches against -- see ``_ana(lab.host)`` below.
        endpoints=[endpoint(host="127.0.0.1", path_template="/api/admin/reports")],
        flows=[flow(1, lab.url("/api/admin/reports"))],
    )

    async with plugin_with(reader, _ana(lab.host)) as (plugin, bus):
        result = await plugin.run_action("probe_shadow_routes", {})

    assert (result, lab.count("GET", "/api/admin/reports"), [topic for topic, _ in bus.published]) == (
        {"dry_run": False, "routes_probed": 1, "requests_sent": 2, "findings_emitted": 1, "skipped_out_of_scope": 0},
        2,  # anonymous + ana, both safe-method GETs.
        ["finding"],  # self.emit_finding, really published, not a stand-in.
    )


async def test_the_host_and_risk_parameters_reach_the_session_reader(plugin_with, lab):
    reader = FakeSessionReader(endpoints=[endpoint(host=lab.host)], flows=[flow(1, lab.url("/api/thing"))])

    async with plugin_with(reader, _ana(lab.host)) as (plugin, _bus):
        await plugin.run_action("probe_shadow_routes", {"host": lab.host, "risk": "high", "dry_run": True})

    assert reader.endpoint_calls[-1] == {"kind": "shadow", "host": lab.host, "risk": "high", "limit": 200}


async def test_probe_ghost_fields_defaults_to_a_dry_run_and_sends_nothing(plugin_with, lab):
    reader = FakeSessionReader(
        ghosts=[ghost(write_host=lab.host, read_host=lab.host)],
        flows=[flow(1, lab.url("/api/orders"), method="POST", body='{"id": 42}'), flow(2, lab.url("/api/orders/42"))],
    )

    async with plugin_with(reader, _ana(lab.host)) as (plugin, bus):
        result = await plugin.run_action("probe_ghost_fields", {})

    assert (result, lab.seen, bus.published) == (
        {"dry_run": True, "planned_fields": 1, "hosts": [lab.host]},
        [],
        [],
    )


async def test_probe_ghost_fields_with_dry_run_false_really_sends_requests(plugin_with, lab):
    lab.route("GET", "/api/orders/42", Reply(status=200, body='{"id": 42, "note": "old"}'))
    lab.route("POST", "/api/orders", Reply(status=200, body='{"ok": true}'))
    write_flow = flow(1, lab.url("/api/orders"), method="POST", body='{"id": 42, "note": "old"}')
    read_flow = flow(2, lab.url("/api/orders/42"))
    reader = FakeSessionReader(
        ghosts=[ghost(field_key="note", inferred_value_type="string", write_host=lab.host, read_host=lab.host)],
        flows=[write_flow, read_flow],
    )

    async with plugin_with(reader, _ana(lab.host)) as (plugin, bus):
        result = await plugin.run_action("probe_ghost_fields", {"dry_run": False})

    assert (result, bus.published) == (
        # The lab's GET answers the same captured body no matter what was POSTed
        # (it cannot see the request body at all): a 200 that ignores the field,
        # same as test_a_200_that_ignores_the_field_confirms_nothing -- proving
        # the real 4-request cycle ran over the real network, not that this lab
        # can simulate persistence.
        {"dry_run": False, "fields_probed": 1, "requests_sent": 4, "findings_emitted": 0},
        [],
    )


async def test_no_session_reader_refuses_with_the_documented_message(plugin_with, lab):
    async with plugin_with(None, _ana(lab.host)) as (plugin, bus):
        with pytest.raises(PluginValidationError) as raised:
            await plugin.run_action("probe_shadow_routes", {})

    assert (raised.value.field, raised.value.message, lab.seen, bus.published) == (
        "session",
        messages.stateful_session_required(),
        [],
        [],
    )


async def test_a_reader_without_an_active_session_refuses_too(plugin_with, lab):
    reader = FakeSessionReader(has_session=False)

    async with plugin_with(reader, _ana(lab.host)) as (plugin, _bus):
        with pytest.raises(PluginValidationError) as raised:
            await plugin.run_action("probe_ghost_fields", {})

    assert (raised.value.field, raised.value.message) == ("session", messages.stateful_session_required())


async def test_an_identity_action_still_goes_through_plugin_configuration(plugin_with, lab):
    reader = FakeSessionReader()

    async with plugin_with(reader, _ana(lab.host)) as (plugin, _bus):
        result = await plugin.run_action("validate_identities", {})

    assert result == {"ready": True, "identities": 2, "authenticated": 1, "reason": ""}


async def test_an_unknown_action_is_still_refused_through_the_async_wrapper(plugin_with, lab):
    reader = FakeSessionReader()

    async with plugin_with(reader) as (plugin, _bus):
        with pytest.raises(PluginValidationError) as raised:
            await plugin.run_action("send_test", {})

    assert raised.value.field == "identities"
