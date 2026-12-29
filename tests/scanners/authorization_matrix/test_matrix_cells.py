"""The live matrix against a local lab: what it sends, concludes and reports.

Every test here runs the real plugin (``on_load`` -> ``on_flow`` -> ``on_unload``) with
the real identity store in ``isolated_home`` and replays against
``tests.scanners.authorization_matrix._matrix_lab`` - a fake target bound to an
ephemeral loopback port. No fixed port, no real network, no session database of the
operator.

The rules under test are the ones the operator will judge the product by: it never
sends a request that changes state, it never confirms a leak without a seeded marker,
it never expires an identity that can still be recovered, and it never prints a
credential.
"""

from __future__ import annotations

import json
import logging
import socket
import sqlite3
from contextlib import asynccontextmanager

import pytest

from pwnproxy.plugins.core.base import PluginContext
from pwnproxy.plugins.scanners.authorization_matrix.identities.models import TestIdentity
from pwnproxy.plugins.scanners.authorization_matrix.identities.store import IdentityStore
from pwnproxy.plugins.scanners.authorization_matrix.plugin import AuthorizationMatrixPlugin
from pwnproxy.shared.models import Flow

from ._matrix_lab import Lab, Reply

pytestmark = pytest.mark.asyncio

LOGGER_NAME = "pwnproxy.plugins.scanners.authorization_matrix"

ANA_COOKIE = "session=ana-SECRET-COOKIE"
BIA_COOKIE = "session=bia-SECRET-COOKIE"
CARO_COOKIE = "session=caro-SECRET-COOKIE"
ANA_MARKER = "qa+marker-7f3a@example.test"
ANA_SECOND_MARKER = "qa+marker-91bd@example.test"
BIA_TOKEN = "Bearer bia-SECRET-JWT"
FRESH_TOKEN = "Bearer fresh-SECRET"
SECRETS = (ANA_COOKIE, BIA_COOKIE, CARO_COOKIE, "SECRET-JWT", "fresh-SECRET", ANA_MARKER, ANA_SECOND_MARKER)
CLOUDFLARE_PAGE = (
    '<!DOCTYPE html><html lang="en-US"><head><title>Attention Required! | Cloudflare</title></head>'
    '<body><div class="cf-wrapper"><h1>Sorry, you have been blocked</h1>'
    "<p>You are unable to access example.test</p>"
    "<p>Cloudflare Ray ID: 8c1f2a3b4d5e6f70</p>" + (" " * 4500) + "</div></body></html>"
)


def ana(host: str, **overrides) -> TestIdentity:
    """Origin identity: tenant A, owns both markers, credentials only for ``host``."""
    values = {
        "label": "ana",
        "role_note": "tenant-a user",
        "credential_headers": {"Cookie": ANA_COOKIE},
        "seeded_markers": (ANA_MARKER, ANA_SECOND_MARKER),
        "hosts": (host,),
    }
    values.update(overrides)
    return TestIdentity(**values)


def bia(host: str, **overrides) -> TestIdentity:
    """Attacker identity of the same tenant, no refresh recipe by default."""
    values = {
        "label": "bia",
        "role_note": "tenant-b user",
        "credential_headers": {"Cookie": BIA_COOKIE},
        "hosts": (host,),
    }
    values.update(overrides)
    return TestIdentity(**values)


def caro(host: str, **overrides) -> TestIdentity:
    """Second attacker identity, used to prove the per-pair cell count."""
    values = {
        "label": "caro",
        "role_note": "tenant-c user",
        "credential_headers": {"Cookie": CARO_COOKIE},
        "hosts": (host,),
    }
    values.update(overrides)
    return TestIdentity(**values)


def captured(
    url: str,
    *,
    cookie: str | None = None,
    authorization: str | None = None,
    method: str = "GET",
    status: int = 200,
    body: str = "",
    content_type: str = "application/json",
    flow_id: str = "flow-1",
) -> Flow:
    """Build the flow the proxy would have captured for one identity."""
    headers = {"accept": "application/json"}
    if cookie:
        headers["cookie"] = cookie
    if authorization:
        headers["authorization"] = authorization
    return Flow(
        id=flow_id,
        method=method,
        url=url,
        request_headers=headers,
        status_code=status,
        response_headers={"content-type": content_type},
        response_body=body.encode("utf-8"),
    )


def by_credential(answers: dict[str, Reply], default: Reply) -> object:
    """Route handler that answers per ``Cookie``/``Authorization`` value."""

    def handler(headers: dict[str, str]) -> Reply:
        return answers.get(headers.get("cookie") or headers.get("authorization") or "", default)

    return handler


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


async def _run(plugin: AuthorizationMatrixPlugin, flow: Flow) -> list:
    return [finding async for finding in plugin.on_flow(flow)]


def _store_state(home, label: str) -> str:
    store = IdentityStore(home / "identities.db")
    try:
        return store.get(label).state
    finally:
        store.close()


async def test_a_200_that_carries_a_seeded_marker_confirms_the_leak(lab: Lab, matrix, isolated_home):
    body = json.dumps({"order": "8812", "owner": ANA_MARKER, "total": 100})
    lab.route(
        "GET",
        "/api/orders/8812",
        by_credential({BIA_COOKIE: Reply(200, body)}, Reply(401, '{"detail":"denied"}')),
    )
    flow = captured(lab.url("/api/orders/8812"), cookie=ANA_COOKIE, body=body)

    async with matrix(ana(lab.host), bia(lab.host)) as plugin:
        findings = await _run(plugin, flow)
        summary = plugin.runner.summary.as_dict()

    assert (len(findings), findings[0].confidence, findings[0].extra["pro"]["markers"], summary) == (
        1,
        "confirmed",
        {"checked": 2, "matched": 1},
        {
            "flows_seen": 1,
            "flows_replayed": 1,
            "cells": 2,
            "by_verdict": {"leak": 1, "protected": 1},
            "by_confidence": {"confirmed": 1},
            "findings": 1,
            "degraded": 0,
            "static_skipped": 0,
            "duplicates_skipped": 0,
            "host_skipped": 0,
            "unknown_origin": 0,
            "omitted_requests": 0,
            "refreshes": 0,
            "refresh_failures": 0,
            "expired": [],
            "halted": False,
        },
    )


async def test_the_replay_asks_for_a_s_object_not_for_b_s(lab: Lab, matrix):
    body = json.dumps({"order": "1042", "owner": ANA_MARKER})
    lab.route(
        "GET",
        "/api/orders/1042",
        by_credential({BIA_COOKIE: Reply(200, body)}, Reply(404, '{"detail":"no such order"}')),
    )
    flow = captured(lab.url("/api/orders/1042"), cookie=ANA_COOKIE, body=body)

    async with matrix(ana(lab.host), bia(lab.host)) as plugin:
        findings = await _run(plugin, flow)

    assert (
        [entry for entry in lab.seen if entry[2] == BIA_COOKIE],
        findings[0].param_name,
        findings[0].extra["pro"]["object"],
        findings[0].url,
    ) == (
        [("GET", "/api/orders/1042", BIA_COOKIE)],
        "1042",
        {"value": "1042", "location": "path"},
        lab.url("/api/orders/1042"),
    )


async def test_a_low_role_reaching_an_admin_function_is_bfla(lab: Lab, matrix):
    body = json.dumps({"users": [{"email": ANA_MARKER}], "total": 1})
    lab.route(
        "GET",
        "/api/admin/users",
        by_credential({BIA_COOKIE: Reply(200, body)}, Reply(403, '{"detail":"admin only"}')),
    )
    flow = captured(lab.url("/api/admin/users"), cookie=ANA_COOKIE, body=body)

    async with matrix(ana(lab.host, role_note="admin"), bia(lab.host)) as plugin:
        findings = await _run(plugin, flow)

    assert [(finding.technique, finding.param_name, finding.param_location) for finding in findings] == [
        ("bfla", "", "path")
    ]


async def test_one_cell_emits_one_finding_whatever_it_leaks(lab: Lab, matrix):
    body = json.dumps({"email": ANA_MARKER, "phone": ANA_SECOND_MARKER, "total": 100, "note": "x"})
    lab.route(
        "GET",
        "/api/orders/8812",
        by_credential({BIA_COOKIE: Reply(200, body)}, Reply(401, '{"detail":"denied"}')),
    )
    flow = captured(lab.url("/api/orders/8812"), cookie=ANA_COOKIE, body=body)

    async with matrix(ana(lab.host), bia(lab.host)) as plugin:
        findings = await _run(plugin, flow)

    assert (len(findings), findings[0].extra["pro"]["markers"], findings[0].extra["pro"]["verdict"]) == (
        1,
        {"checked": 2, "matched": 2},
        "leak",
    )


async def test_the_same_shape_without_a_marker_is_degraded_and_not_reported(lab: Lab, matrix):
    baseline = json.dumps({"owner": "ana", "total": 100})
    attacker = json.dumps({"owner": "bia", "total": 1})
    lab.route(
        "GET",
        "/api/orders/8812",
        by_credential({BIA_COOKIE: Reply(200, attacker)}, Reply(401, '{"detail":"denied"}')),
    )
    flow = captured(lab.url("/api/orders/8812"), cookie=ANA_COOKIE, body=baseline)

    async with matrix(ana(lab.host), bia(lab.host)) as plugin:
        findings = await _run(plugin, flow)
        summary = plugin.runner.summary.as_dict()

    assert (findings, summary["degraded"], summary["by_confidence"], summary["findings"]) == (
        [],
        1,
        {"inferred": 1},
        0,
    )


async def test_an_html_response_that_matches_the_baseline_is_not_confirmed(lab: Lab, matrix):
    page = "<html><body><h1>Order 8812</h1><p>ana</p></body></html>"
    lab.route(
        "GET",
        "/orders/8812",
        by_credential({BIA_COOKIE: Reply(200, page, content_type="text/html")}, Reply(401, "nope", "text/plain")),
    )
    flow = captured(lab.url("/orders/8812"), cookie=ANA_COOKIE, body=page, content_type="text/html")

    async with matrix(ana(lab.host), bia(lab.host)) as plugin:
        findings = await _run(plugin, flow)
        summary = plugin.runner.summary.as_dict()

    assert (findings, summary["by_confidence"], summary["degraded"]) == ([], {"inferred": 1}, 1)


async def test_an_empty_200_is_tentative_and_not_a_finding(lab: Lab, matrix):
    lab.route(
        "GET",
        "/api/orders/8812",
        by_credential({BIA_COOKIE: Reply(200, "")}, Reply(401, '{"detail":"denied"}')),
    )
    flow = captured(lab.url("/api/orders/8812"), cookie=ANA_COOKIE, body='{"owner":"ana"}')

    async with matrix(ana(lab.host), bia(lab.host)) as plugin:
        findings = await _run(plugin, flow)
        summary = plugin.runner.summary.as_dict()

    assert (findings, summary["by_confidence"], summary["by_verdict"]) == (
        [],
        {"tentative": 1},
        {"not_applicable": 1, "protected": 1},
    )


async def test_a_denied_replay_is_protected_and_never_a_finding(lab: Lab, matrix):
    lab.route("GET", "/api/orders/8812", Reply(403, '{"detail":"forbidden"}'))
    flow = captured(lab.url("/api/orders/8812"), cookie=ANA_COOKIE, body='{"owner":"ana"}')

    async with matrix(ana(lab.host), bia(lab.host)) as plugin:
        findings = await _run(plugin, flow)
        summary = plugin.runner.summary.as_dict()

    assert (findings, summary["by_verdict"], summary["findings"]) == ([], {"protected": 2}, 0)


async def test_a_waf_block_page_leaves_cells_inconclusive_and_does_not_expire_identities(
    lab: Lab, matrix, isolated_home
):
    lab.route(
        "GET",
        "/api/orders/8812",
        Reply(
            403,
            CLOUDFLARE_PAGE,
            content_type="text/html",
            headers={"server": "cloudflare", "cf-ray": "8c1f2a3b4d5e6f70-SJC"},
        ),
    )
    flow = captured(lab.url("/api/orders/8812"), cookie=ANA_COOKIE, body='{"owner":"ana"}')

    async with matrix(ana(lab.host), bia(lab.host)) as plugin:
        findings = await _run(plugin, flow)
        summary = plugin.runner.summary.as_dict()

    assert (
        findings,
        summary["by_verdict"],
        summary["expired"],
        summary["halted"],
        _store_state(isolated_home, "bia"),
    ) == ([], {"inconclusive": 2}, [], False, "active")


async def test_a_json_403_from_the_application_is_still_protected_and_expires_the_attacker(
    lab: Lab, matrix, isolated_home
):
    lab.route("GET", "/api/orders/8812", Reply(403, '{"error":"Unauthorized"}'))
    flow = captured(lab.url("/api/orders/8812"), cookie=ANA_COOKIE, body='{"owner":"ana"}')

    async with matrix(ana(lab.host), bia(lab.host)) as plugin:
        findings = await _run(plugin, flow)
        summary = plugin.runner.summary.as_dict()

    assert (findings, summary["by_verdict"], summary["expired"], _store_state(isolated_home, "bia")) == (
        [],
        {"protected": 2},
        ["bia"],
        "expired",
    )


async def test_a_run_without_leaks_says_so_instead_of_inventing_findings(lab: Lab, matrix, caplog):
    caplog.set_level(logging.INFO, logger=LOGGER_NAME)
    lab.route("GET", "/api/orders/8812", Reply(401, '{"detail":"denied"}'))
    flow = captured(lab.url("/api/orders/8812"), cookie=ANA_COOKIE, body='{"owner":"ana"}')

    async with matrix(ana(lab.host), bia(lab.host), caro(lab.host)) as plugin:
        findings = await _run(plugin, flow)
        summary = plugin.runner.summary.as_dict()

    assert (
        findings,
        summary["by_verdict"],
        summary["findings"],
        summary["degraded"],
        "0 finding(s) emitted" in caplog.text,
    ) == ([], {"protected": 3}, 0, 0, True)


async def test_a_session_that_confirmed_nothing_states_it_in_the_summary(
    lab: Lab, matrix, isolated_home, caplog
):
    """Silence is not a result: the closing summary says "0 findings" out loud."""
    caplog.set_level(logging.INFO, logger=LOGGER_NAME)
    lab.route("GET", "/api/orders/8812", Reply(401, '{"detail":"denied"}'))
    flow = captured(lab.url("/api/orders/8812"), cookie=ANA_COOKIE, body='{"owner":"ana"}')

    async with matrix(ana(lab.host), bia(lab.host)) as plugin:
        await _run(plugin, flow)
        summary = plugin.runner.summary.as_dict()

    assert (
        "0 finding(s) emitted" in caplog.text,
        summary,
    ) == (
        True,
        {
            "flows_seen": 1,
            "flows_replayed": 1,
            "cells": 2,
            "by_verdict": {"protected": 2},
            "by_confidence": {},
            "findings": 0,
            "degraded": 0,
            "static_skipped": 0,
            "duplicates_skipped": 0,
            "host_skipped": 0,
            "unknown_origin": 0,
            "omitted_requests": 0,
            "refreshes": 0,
            "refresh_failures": 0,
            # The attacker has no refresh recipe and was refused: it expired.
            "expired": ["bia"],
            "halted": False,
        },
    )


async def test_no_live_attacker_stops_replaying_with_a_message(lab: Lab, matrix, isolated_home, caplog):
    caplog.set_level(logging.DEBUG, logger=LOGGER_NAME)
    lab.route("GET", "/api/orders/8812", Reply(401, '{"detail":"denied"}'))
    lab.route("GET", "/api/orders/9999", Reply(401, '{"detail":"denied"}'))
    first = captured(lab.url("/api/orders/8812"), body='{"owner":"public"}', flow_id="flow-1")
    second = captured(lab.url("/api/orders/9999"), body='{"owner":"public"}', flow_id="flow-2")

    async with matrix(ana(lab.host)) as plugin:
        await _run(plugin, first)
        after_first = len(lab.seen)
        await _run(plugin, second)
        summary = plugin.runner.summary.as_dict()
        halted = plugin.runner.halted

    assert (
        after_first,
        len(lab.seen),
        summary["halted"],
        halted,
        "stopped replaying" in caplog.text,
    ) == (1, 1, True, True, True)


async def test_a_post_is_counted_and_never_sent(lab: Lab, matrix, isolated_home, caplog):
    caplog.set_level(logging.INFO, logger=LOGGER_NAME)
    lab.route("GET", "/api/orders", Reply(401, '{"detail":"denied"}'))
    lab.route("POST", "/api/orders/8812", Reply(200, '{"deleted":false}'))
    get_flow = captured(lab.url("/api/orders"), cookie=ANA_COOKIE, body='{"items":[]}', flow_id="flow-get")
    posts = [
        captured(lab.url("/api/orders/8812"), cookie=ANA_COOKIE, method="POST", body="{}", flow_id=f"flow-post-{index}")
        for index in range(3)
    ]

    async with matrix(ana(lab.host), bia(lab.host)) as plugin:
        await _run(plugin, get_flow)
        for post in posts:
            await _run(plugin, post)
        summary = plugin.runner.summary.as_dict()
        refusals = plugin.runner.gate.summary()

    assert (
        lab.count("POST", "/api/orders/8812"),
        summary["omitted_requests"],
        refusals,
        caplog.text.count("is not replayed: the live matrix only sends GET, HEAD and OPTIONS"),
        "3 request(s) over 1 endpoint were not replayed" in caplog.text,
    ) == (
        0,
        3,
        {"total": 3, "endpoints": [{"method": "POST", "endpoint": "/api/orders/{id}", "count": 3}]},
        1,
        True,
    )


async def test_a_304_capture_does_not_hide_the_clean_200_of_the_same_url(lab: Lab, matrix):
    lab.route("GET", "/rest/track-order/8812", Reply(401, '{"detail":"denied"}'))
    browser = captured(
        lab.url("/rest/track-order/8812"), cookie=ANA_COOKIE, status=304, body="", flow_id="flow-304"
    )
    clean = captured(
        lab.url("/rest/track-order/8812"), cookie=ANA_COOKIE, body='{"owner":"ana"}', flow_id="flow-200"
    )

    async with matrix(ana(lab.host), bia(lab.host)) as plugin:
        await _run(plugin, browser)
        after_304 = len(lab.seen)
        await _run(plugin, clean)
        summary = plugin.runner.summary.as_dict()

    assert (after_304, len(lab.seen), summary["by_verdict"], summary["duplicates_skipped"]) == (
        0,
        2,
        {"not_applicable": 1, "protected": 2},
        0,
    )


async def test_a_request_already_tested_is_not_replayed_again(lab: Lab, matrix):
    lab.route("GET", "/api/orders/8812", Reply(401, '{"detail":"denied"}'))
    flow = captured(lab.url("/api/orders/8812"), cookie=ANA_COOKIE, body='{"owner":"ana"}')

    async with matrix(ana(lab.host), bia(lab.host)) as plugin:
        await _run(plugin, flow)
        after_first = len(lab.seen)
        await _run(plugin, flow)
        summary = plugin.runner.summary.as_dict()

    assert (len(lab.seen), after_first, summary["duplicates_skipped"]) == (after_first, 2, 1)


async def test_a_flow_with_credentials_of_nobody_is_skipped_and_counted(lab: Lab, matrix):
    lab.route("GET", "/api/orders/8812", Reply(200, '{"owner":"carol"}'))
    flow = captured(lab.url("/api/orders/8812"), cookie="session=carol-unknown", body='{"owner":"carol"}')

    async with matrix(ana(lab.host), bia(lab.host)) as plugin:
        findings = await _run(plugin, flow)
        summary = plugin.runner.summary.as_dict()

    assert (findings, lab.seen, summary["unknown_origin"]) == ([], [], 1)


async def test_a_static_resource_is_not_replayed(lab: Lab, matrix):
    lab.route("GET", "/static/app.js", Reply(200, "console.log(1)", content_type="text/javascript"))
    flow = captured(
        lab.url("/static/app.js"), cookie=ANA_COOKIE, body="console.log(1)", content_type="text/javascript"
    )

    async with matrix(ana(lab.host), bia(lab.host)) as plugin:
        findings = await _run(plugin, flow)
        summary = plugin.runner.summary.as_dict()

    assert (findings, lab.seen, summary["static_skipped"]) == ([], [], 1)


async def test_a_successful_refresh_continues_the_matrix_with_the_new_credential(lab: Lab, matrix, isolated_home):
    body = json.dumps({"order": "8812", "owner": ANA_MARKER})
    lab.route("POST", "/token", Reply(200, '{"token": "fresh-SECRET"}'))
    lab.route(
        "GET",
        "/api/orders/8812",
        by_credential({FRESH_TOKEN: Reply(200, body)}, Reply(401, '{"detail":"stale"}')),
    )
    fresh_bia = TestIdentity(
        label="bia",
        role_note="tenant-b user",
        credential_headers={"Authorization": BIA_TOKEN},
        hosts=(lab.host,),
        refresh_recipe={"method": "POST", "url": lab.url("/token"), "extract": "token"},
    )
    flow = captured(lab.url("/api/orders/8812"), cookie=ANA_COOKIE, body=body)

    async with matrix(ana(lab.host), fresh_bia) as plugin:
        findings = await _run(plugin, flow)
        summary = plugin.runner.summary.as_dict()

    assert (
        len(findings),
        findings[0].extra["pro"]["attacker"]["label"],
        # The stale credential, the refresh that replaced it, then the retry with it.
        [entry[:2] for entry in lab.seen if entry[2] in {BIA_TOKEN, FRESH_TOKEN}],
        lab.count("POST", "/token"),
        summary["refreshes"],
        summary["expired"],
        _store_state(isolated_home, "bia"),
    ) == (
        1,
        "bia",
        [("GET", "/api/orders/8812"), ("POST", "/token"), ("GET", "/api/orders/8812")],
        1,
        1,
        [],
        "active",
    )


async def test_a_failed_refresh_leaves_the_cells_inconclusive_and_the_identity_expired(
    lab: Lab, matrix, isolated_home, caplog
):
    caplog.set_level(logging.INFO, logger=LOGGER_NAME)
    lab.route("POST", "/token", Reply(200, '{"token": "still-stale"}'))
    lab.route("GET", "/api/orders/8812", Reply(401, '{"detail":"stale"}'))
    stale_bia = TestIdentity(
        label="bia",
        role_note="tenant-b user",
        credential_headers={"Authorization": BIA_TOKEN},
        hosts=(lab.host,),
        refresh_recipe={"method": "POST", "url": lab.url("/token"), "extract": "token"},
    )
    flow = captured(lab.url("/api/orders/8812"), cookie=ANA_COOKIE, body='{"owner":"ana"}')

    async with matrix(ana(lab.host), stale_bia) as plugin:
        findings = await _run(plugin, flow)
        summary = plugin.runner.summary.as_dict()

    assert (
        findings,
        summary["by_verdict"],
        summary["by_confidence"],
        summary["refresh_failures"],
        summary["expired"],
        _store_state(isolated_home, "bia"),
        "Identity 'bia' is now expired" in caplog.text,
    ) == (
        [],
        {"inconclusive": 1, "protected": 1},
        {},
        1,
        ["bia"],
        "expired",
        True,
    )


async def test_an_identity_without_a_recipe_is_not_retried(lab: Lab, matrix, isolated_home):
    lab.route("GET", "/api/orders/8812", Reply(401, '{"detail":"denied"}'))
    flow = captured(lab.url("/api/orders/8812"), cookie=ANA_COOKIE, body='{"owner":"ana"}')

    async with matrix(ana(lab.host), bia(lab.host)) as plugin:
        findings = await _run(plugin, flow)
        summary = plugin.runner.summary.as_dict()

    assert (
        findings,
        [entry for entry in lab.seen if entry[2] == BIA_COOKIE],
        lab.count("POST", "/token"),
        summary["expired"],
        summary["refresh_failures"],
        _store_state(isolated_home, "bia"),
    ) == ([], [("GET", "/api/orders/8812", BIA_COOKIE)], 0, ["bia"], 0, "expired")


async def test_every_flow_identity_pair_is_one_cell(lab: Lab, matrix):
    baseline = json.dumps({"owner": "ana", "total": 100})
    attacker = json.dumps({"owner": "other", "total": 1})
    lab.route(
        "GET",
        "/api/orders/8812",
        by_credential({BIA_COOKIE: Reply(200, attacker), CARO_COOKIE: Reply(200, attacker)}, Reply(401, "{}")),
    )
    lab.route(
        "GET",
        "/api/orders/8813",
        by_credential({BIA_COOKIE: Reply(200, attacker), CARO_COOKIE: Reply(200, attacker)}, Reply(401, "{}")),
    )
    flows = [
        captured(lab.url("/api/orders/8812"), cookie=ANA_COOKIE, body=baseline, flow_id="flow-1"),
        captured(lab.url("/api/orders/8813"), cookie=ANA_COOKIE, body=baseline, flow_id="flow-2"),
    ]

    async with matrix(ana(lab.host), bia(lab.host), caro(lab.host)) as plugin:
        findings = [finding for flow in flows for finding in await _run(plugin, flow)]
        summary = plugin.runner.summary.as_dict()

    assert (findings, summary["flows_replayed"], summary["cells"], summary["by_verdict"]) == (
        [],
        2,
        6,
        {"leak": 4, "protected": 2},
    )


async def test_a_run_never_prints_a_credential_or_a_marker(lab: Lab, matrix, isolated_home, caplog):
    caplog.set_level(logging.DEBUG, logger=LOGGER_NAME)
    body = json.dumps({"order": "8812", "owner": ANA_MARKER})
    lab.route(
        "GET",
        "/api/orders/8812",
        by_credential({BIA_COOKIE: Reply(200, body)}, Reply(401, '{"detail":"denied"}')),
    )
    flow = captured(lab.url("/api/orders/8812"), cookie=ANA_COOKIE, body=body)

    async with matrix(ana(lab.host), bia(lab.host)) as plugin:
        findings = await _run(plugin, flow)
    finding = findings[0]
    surfaces = {
        "evidence": finding.evidence,
        "extra": json.dumps(finding.extra),
        "request_data": json.dumps(finding.request_data),
        "log": caplog.text,
    }

    assert {surface: [secret for secret in SECRETS if secret in text] for surface, text in surfaces.items()} == {
        "evidence": [],
        "extra": [],
        "request_data": [],
        "log": [],
    }


async def test_the_matrix_is_idle_with_only_the_anonymous_identity(lab: Lab, matrix, isolated_home, caplog):
    caplog.set_level(logging.INFO, logger=LOGGER_NAME)
    lab.route("GET", "/api/public", Reply(200, "{}"))
    flow = captured(lab.url("/api/public"), body="{}")

    async with matrix() as plugin:
        findings = await _run(plugin, flow)
        summary = plugin.runner.summary.as_dict()

    assert (
        findings,
        lab.seen,
        summary["cells"],
        "The live authorization matrix is idle" in caplog.text,
    ) == ([], [], 0, True)


async def test_without_a_session_the_plugin_opens_no_finding_of_its_own(lab: Lab, matrix, isolated_home):
    """No session selected: the product emits nothing and creates nothing new.

    In the live product the proxy only relays flows of an active session, so this is
    the worst case - a flow arriving anyway. What it must never do is invent a place
    to put findings: its config directory gets the identity store, and nothing else.
    """
    lab.route("GET", "/api/orders/8812", Reply(200, '{"owner":"nobody"}'))
    flow = captured(lab.url("/api/orders/8812"), cookie=ANA_COOKIE, body='{"owner":"nobody"}')

    async with matrix() as plugin:
        findings = await _run(plugin, flow)
        summary = plugin.runner.summary.as_dict()
    written = sorted(path.name for path in isolated_home.iterdir() if path.is_file())

    assert (findings, lab.seen, summary["cells"], summary["findings"], written) == (
        [],
        [],
        0,
        0,
        ["identities.db"],
    )


async def test_the_matrix_keeps_working_when_only_the_target_is_reachable(lab: Lab, matrix, monkeypatch):
    """No internet: nothing outside the target resolves, and the matrix still works.

    Name resolution is the one connection step that is portable across event loops
    (the Windows proactor connects through ``ConnectEx``, not through
    ``socket.connect``), so that is what this test makes fail.

    ``resolved`` ends up empty on purpose: the target is an IP literal, so the matrix
    resolves no name at all - and any hypothetical hostname lookup would have raised.
    """
    body = json.dumps({"order": "8812", "owner": ANA_MARKER})
    lab.route(
        "GET",
        "/api/orders/8812",
        by_credential({BIA_COOKIE: Reply(200, body)}, Reply(401, '{"detail":"denied"}')),
    )
    flow = captured(lab.url("/api/orders/8812"), cookie=ANA_COOKIE, body=body)
    real_getaddrinfo = socket.getaddrinfo
    resolved: list[object] = []

    def _resolve(host: object, *args: object, **kwargs: object):
        resolved.append(host)
        if host not in {"127.0.0.1", "::1", "localhost"}:
            raise socket.gaierror("Name or service not known")
        return real_getaddrinfo(host, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", _resolve)

    async with matrix(ana(lab.host), bia(lab.host)) as plugin:
        findings = await _run(plugin, flow)

    assert (
        [finding.technique for finding in findings],
        resolved,
        lab.count("GET", "/api/orders/8812"),
    ) == (["bola"], [], 2)


async def test_a_flow_to_a_host_no_identity_declares_sends_nothing_to_anyone(
    lab: Lab, matrix, isolated_home, caplog
):
    """The hole this rule closes: a session cookie must not follow a stray flow.

    The second server stands in for a third party (the consultant's webmail, a partner
    API, a CDN that is not a static resource). A captured flow towards it carries ana's
    cookie, and the tempting behaviour - replay it "as the anonymous identity" - would
    put that cookie on the wire towards a host nobody authorized. It stays home.
    """
    caplog.set_level(logging.INFO, logger=LOGGER_NAME)
    body = json.dumps({"order": "8812", "owner": ANA_MARKER})
    lab.route(
        "GET",
        "/api/orders/8812",
        by_credential({BIA_COOKIE: Reply(200, body)}, Reply(401, '{"detail":"denied"}')),
    )
    third_party = Lab()
    try:
        third_party.route("GET", "/webmail/inbox", Reply(200, '{"mail":"private"}'))
        foreign = captured(
            third_party.url("/webmail/inbox"),
            cookie=ANA_COOKIE,
            body='{"mail":"private"}',
            flow_id="flow-foreign",
        )
        own = captured(lab.url("/api/orders/8812"), cookie=ANA_COOKIE, body=body, flow_id="flow-own")

        async with matrix(ana(lab.host), bia(lab.host)) as plugin:
            foreign_findings = await _run(plugin, foreign)
            own_findings = await _run(plugin, own)
            summary = plugin.runner.summary.as_dict()
        third_party_traffic = [(method, path, credential) for method, path, credential in third_party.seen]
    finally:
        third_party.close()

    assert (
        foreign_findings,
        third_party_traffic,
        len(own_findings),
        summary["host_skipped"],
        summary["flows_replayed"],
        "are ignored: no authenticated identity declares that host" in caplog.text,
        ANA_COOKIE in caplog.text,
    ) == ([], [], 1, 1, 1, True, False)


async def test_an_identity_registered_before_hosts_existed_is_ignored_with_a_clear_message(
    lab: Lab, matrix, isolated_home, caplog
):
    """The upgrade path of the store, seen from the matrix: no host, no traffic.

    The row is usable (it loads, its credential is intact) but the matrix never sends
    it anywhere, and the log names the command that completes it.
    """
    caplog.set_level(logging.INFO, logger=LOGGER_NAME)
    lab.route("GET", "/api/orders/8812", Reply(401, '{"detail":"denied"}'))
    flow = captured(lab.url("/api/orders/8812"), cookie=ANA_COOKIE, body='{"owner":"ana"}')

    async with matrix() as plugin:
        _insert_legacy_row(isolated_home)
        findings = await _run(plugin, flow)
        summary = plugin.runner.summary.as_dict()

    assert (findings, lab.seen, summary["host_skipped"], "identity add-host ana" in caplog.text) == ([], [], 1, True)


def _insert_legacy_row(home) -> None:
    """Write an authenticated row with no hosts, as a pre-upgrade install would have."""
    connection = sqlite3.connect(str(home / "identities.db"))
    try:
        connection.execute(
            "INSERT INTO identities (label, role_note, credential_headers, hosts) VALUES (?, ?, ?, '[]')",
            ("ana", "tenant-a user", json.dumps({"Cookie": ANA_COOKIE})),
        )
        connection.commit()
    finally:
        connection.close()
