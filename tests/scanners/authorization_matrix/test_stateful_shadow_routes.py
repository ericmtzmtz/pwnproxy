"""``probe_shadow_routes``: the shadow-route BFLA probe.

Every scenario over the in-memory ``FakeSessionReader``/``RecordingReplayer`` of
``_stateful_fakes``: the points are the real ones ``stateful_sender`` builds (host
rule included, proved against a real loopback lab in ``test_stateful_sender.py``),
so a request to a host nobody declares fails there, not here. This file is about
the probe's own orchestration: which routes get sent, with which identities, and
when a response confirms a finding.
"""

from __future__ import annotations

import json

import pytest

from pwnproxy.plugins.core.config_schema import PluginValidationError
from pwnproxy.plugins.scanners.authorization_matrix import messages_stateful as messages
from pwnproxy.plugins.scanners.authorization_matrix.plugin import AuthorizationMatrixPlugin
from pwnproxy.plugins.scanners.authorization_matrix.stateful_shadow_routes import probe_shadow_routes

from ._stateful_fakes import (
    CANARY,
    HOST,
    OUTSIDE_HOST,
    FakeSessionReader,
    RecordingReplayer,
    endpoint,
    flow,
    identities,
    resp,
)

pytestmark = pytest.mark.asyncio


async def test_the_dry_run_plans_without_sending_anything():
    reader = FakeSessionReader(
        endpoints=[endpoint(path_template="/api/reports/{id}"), endpoint(path_template="/api/flags/:id")],
        flows=[flow(1, f"https://{HOST}/api/reports/42")],
    )
    replayer = RecordingReplayer(lambda point: resp(404, '{"error": "no"}'))
    emitted: list = []

    result = await probe_shadow_routes(
        reader, identities("ana"), replayer, lambda finding: emitted.append(finding) or True, dry_run=True
    )

    assert (result, replayer.calls, emitted) == (
        {"dry_run": True, "planned_routes": 2, "planned_requests": 4, "hosts": [HOST]},
        [],
        [],
    )


async def test_only_safe_methods_are_probed():
    reader = FakeSessionReader(
        endpoints=[
            endpoint(method="GET", path_template="/api/a"),
            endpoint(method="POST", path_template="/api/b"),
            endpoint(method="PUT", path_template="/api/c"),
            endpoint(method="DELETE", path_template="/api/d"),
            endpoint(method="HEAD", path_template="/api/e"),
            endpoint(method="OPTIONS", path_template="/api/f"),
        ],
        flows=[flow(1, f"https://{HOST}/api/a")],
    )
    replayer = RecordingReplayer(lambda point: resp(404, '{"error": "no"}'))

    result = await probe_shadow_routes(reader, identities("ana"), replayer, lambda finding: None, dry_run=False)

    methods = [call[0].method for call in replayer.calls]
    assert (methods, result) == (
        # Three safe routes, each sent with the two identities of the host.
        ["GET", "GET", "HEAD", "HEAD", "OPTIONS", "OPTIONS"],
        {"dry_run": False, "routes_probed": 3, "requests_sent": 6, "findings_emitted": 0, "skipped_out_of_scope": 0},
    )


async def test_an_unknown_method_route_is_probed_as_an_implicit_get():
    """The cartographer marks option-less ``fetch(url)`` calls as ``UNKNOWN``: with
    no body keys the browser means GET, so the route is probed as such; with body
    keys the method is genuinely unknown and the route is left alone."""

    def responder(point):
        if point.path == "/api/secret":
            return resp(200, '{"reports": 3}')
        return resp(403, '{"error": "forbidden"}')

    reader = FakeSessionReader(
        endpoints=[
            endpoint(method="UNKNOWN", path_template="/api/secret"),
            endpoint(method="UNKNOWN", path_template="/api/mutate", body_keys=("note",)),
        ],
        flows=[flow(1, f"https://{HOST}/api/secret"), flow(2, f"https://{HOST}/api/mutate")],
    )
    replayer = RecordingReplayer(responder)
    emitted: list = []

    result = await probe_shadow_routes(
        reader, identities("ana"), replayer, lambda finding: emitted.append(finding) or True, dry_run=False
    )

    assert (
        result,
        [(call[0].method, call[0].path) for call in replayer.calls],
        len(emitted),
    ) == (
        {"dry_run": False, "routes_probed": 1, "requests_sent": 2, "findings_emitted": 1, "skipped_out_of_scope": 0},
        [("GET", "/api/secret"), ("GET", "/api/secret")],  # anonymous + ana; /api/mutate never goes out.
        1,  # the anonymous identity reached it: confirmed.
    )


async def test_hosts_without_an_authenticated_identity_are_skipped():
    reader = FakeSessionReader(
        endpoints=[
            endpoint(host=OUTSIDE_HOST, path_template="/api/p"),
            endpoint(host=HOST, path_template="/api/mine"),
        ],
        flows=[flow(1, f"https://{HOST}/api/mine"), flow(2, f"https://{OUTSIDE_HOST}/api/p")],
    )
    replayer = RecordingReplayer(lambda point: resp(404, '{"error": "no"}'))

    result = await probe_shadow_routes(reader, identities("ana"), replayer, lambda finding: None, dry_run=False)

    hosts_sent = {call[0].host for call in replayer.calls}
    assert (result, hosts_sent) == (
        {"dry_run": False, "routes_probed": 1, "requests_sent": 2, "findings_emitted": 0, "skipped_out_of_scope": 1},
        {HOST},
    )


async def test_anonymous_access_confirms_and_spa_html_is_ignored():
    def responder(point):
        if point.identity is not None and point.identity.is_anonymous:
            if point.path == "/api/admin/reports":
                return resp(200, '{"reports": 3}')
            return resp(200, "<html><body>login</body></html>", content_type="text/html")
        return resp(403, '{"error": "forbidden"}')

    reader = FakeSessionReader(
        endpoints=[
            endpoint(path_template="/api/admin/reports"),
            endpoint(path_template="/api/login"),
        ],
        flows=[flow(1, f"https://{HOST}/api/admin/reports")],
    )
    replayer = RecordingReplayer(responder)
    emitted: list = []

    result = await probe_shadow_routes(
        reader, identities("ana"), replayer, lambda finding: emitted.append(finding) or True, dry_run=False
    )

    assert (
        result,
        [(finding.technique, finding.severity, finding.confidence, finding.param_location) for finding in emitted],
        [CANARY in json.dumps(finding.extra) + finding.evidence for finding in emitted],
    ) == (
        {"dry_run": False, "routes_probed": 2, "requests_sent": 4, "findings_emitted": 1, "skipped_out_of_scope": 0},
        [("shadow-route-bfla", "high", "confirmed", "path")],
        [False],
    )


async def test_the_summary_carries_counts_hosts_and_names_only():
    def responder(point):
        if point.identity is not None and point.identity.is_anonymous:
            return resp(200, '{"reports": 3}')
        return resp(403, '{"error": "forbidden"}')

    reader = FakeSessionReader(
        endpoints=[endpoint(path_template="/api/admin/reports")],
        flows=[flow(1, f"https://{HOST}/api/admin/reports")],
    )
    replayer = RecordingReplayer(responder)

    result = await probe_shadow_routes(reader, identities("ana"), replayer, lambda finding: None, dry_run=False)

    assert (sorted(result), CANARY in json.dumps(result)) == (
        ["dry_run", "findings_emitted", "requests_sent", "routes_probed", "skipped_out_of_scope"],
        False,
    )


async def test_a_confirmed_route_carries_the_full_serialized_response():
    """``response_data`` is the ``serialize_response()`` shape (status, headers,
    body, body_truncated, length) -- the same evidence every other scanner
    stores -- so triage can tell a real BFLA from an SPA shell by the body."""

    def responder(point):
        if point.identity is not None and point.identity.is_anonymous:
            return resp(200, '{"reports": 3}')
        return resp(403, '{"error": "forbidden"}')

    reader = FakeSessionReader(
        endpoints=[endpoint(path_template="/api/admin/reports")],
        flows=[flow(1, f"https://{HOST}/api/admin/reports")],
    )
    replayer = RecordingReplayer(responder)
    emitted: list = []

    await probe_shadow_routes(
        reader, identities("ana"), replayer, lambda finding: emitted.append(finding) or True, dry_run=False
    )

    assert [finding.response_data for finding in emitted] == [
        {
            "status": 200,
            "headers": {"content-type": "application/json", "content-length": "14"},
            "body": '{"reports": 3}',
            "body_truncated": False,
            "length": 14,
        }
    ]


async def test_the_stateful_actions_refuse_without_a_session():
    """The wiring: a never-loaded instance (the kind the catalog builds to read
    configuration, with no context and no open store) refuses in words, before
    touching any session window."""
    plugin = AuthorizationMatrixPlugin()

    with pytest.raises(PluginValidationError) as error:
        await plugin.run_action("probe_shadow_routes", {})

    assert (error.value.field, error.value.message) == ("session", messages.stateful_session_required())
