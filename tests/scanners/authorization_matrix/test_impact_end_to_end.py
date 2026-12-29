"""Impact end to end: a leak with a marker and PII becomes a scored finding, redacted.

The unit tests pin the detector and the scorer separately; this one runs the real
plugin against the local lab - the same path the operator uses - and checks the thing
the client actually cares about: a confirmed leak of personal data comes out with a
severity that can be explained, and **not one raw value** of that data appears in the
finding, the evidence, the request data or the log.

The body leaks four classes at once (an address of ana, a card, a CURP and a phone) in
production, so the score is 25 (sequential object) + 20 (confirmed) + 37 (the pan,
plus breadth) = 82, i.e. ``critical``.
"""

from __future__ import annotations

import dataclasses
import json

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
MARKER = "QA-MARKER-4C1D"

#: The personal data the leak carries. None of these may be printed anywhere.
CLIENT_EMAIL = "ana.gomez@client-corp.test"
CLIENT_CARD = "4111 1111 1111 1111"
CLIENT_CURP = "GOMA880101HDFRRN09"
CLIENT_PHONE = "+52 55 1234 5678"
RAW_PII = (CLIENT_EMAIL, "4111111111111111", CLIENT_CURP, CLIENT_PHONE)

LEAKED_BODY = json.dumps(
    {
        "order": "8812",
        "owner_marker": MARKER,
        "owner": {
            "email": CLIENT_EMAIL,
            "national_id": CLIENT_CURP,
            "phone": CLIENT_PHONE,
        },
        "payment": {"card": CLIENT_CARD},
    }
)

EXPECTED_PII = {
    "total": 4,
    "source": "attacker-response",
    "classes": {
        "email": {"count": 1, "values": ["a***@client-corp.test"]},
        "phone": {"count": 1, "values": ["***-***-78"]},
        "national_id": {"count": 1, "values": ["GO***09"]},
        "pan": {"count": 1, "values": ["4111 **** 1111"]},
    },
}


def _identities(home, host: str) -> None:
    """The origin identity (owner of the marker) and the attacker of another tenant."""
    store = IdentityStore(home / "identities.db")
    try:
        store.add(
            TestIdentity(
                label="ana",
                role_note="tenant-a customer",
                credential_headers={"Cookie": ANA_COOKIE},
                seeded_markers=(MARKER,),
                hosts=(host,),
            )
        )
        store.add(
            TestIdentity(
                label="bia",
                role_note="tenant-b customer",
                credential_headers={"Cookie": BIA_COOKIE},
                hosts=(host,),
            )
        )
    finally:
        store.close()


def _captured(lab: Lab) -> Flow:
    """Route the lab so B reads A's record, and build A's captured flow."""
    lab.route(
        "GET",
        "/api/customers/8812",
        lambda headers: Reply(200, LEAKED_BODY) if headers.get("cookie") == BIA_COOKIE else Reply(401, "{}"),
    )
    return Flow(
        id="flow-impact",
        method="GET",
        url=lab.url("/api/customers/8812"),
        request_headers={"cookie": ANA_COOKIE, "accept": "application/json"},
        status_code=200,
        response_headers={"content-type": "application/json"},
        response_body=LEAKED_BODY.encode("utf-8"),
    )


async def _run(lab: Lab, home, environment: str = "prod") -> list:
    plugin = AuthorizationMatrixPlugin(
        context=PluginContext(config={"environment": environment})
    )
    await plugin.on_load()
    try:
        return [finding async for finding in plugin.on_flow(_captured(lab))]
    finally:
        await plugin.on_unload()


async def test_a_confirmed_leak_of_personal_data_is_scored_and_reported_masked(
    lab: Lab, isolated_home, caplog
):
    caplog.set_level("DEBUG", logger=LOGGER_NAME)
    _identities(isolated_home, lab.host)

    findings = await _run(lab, isolated_home)
    finding = findings[0]
    severity = finding.extra["pro"]["severity"]

    assert (
        len(findings),
        (finding.severity, severity["value"], severity["score"], severity["rule"]),
        severity["factors"],
        finding.extra["pro"]["pii"],
    ) == (
        1,
        ("critical", "critical", 82, "impact-score-m3-v1"),
        {
            "object_scope": {"value": "sequential", "points": 25, "max": 25},
            "ease": {"value": "confirmed", "points": 20, "max": 20},
            "sensitivity": {"value": "pan", "points": 37, "max": 40, "classes": {
                "email": 1,
                "phone": 1,
                "national_id": 1,
                "pan": 1,
            }},
            "environment": {"value": "prod", "weight": 100, "max_severity": "critical"},
        },
        EXPECTED_PII,
    )


async def test_the_finding_keeps_the_counts_and_never_a_value(lab: Lab, isolated_home):
    """The record of a confirmed cell is the finding itself: counts, labels, no value."""
    _identities(isolated_home, lab.host)

    finding = (await _run(lab, isolated_home))[0]
    pro = finding.extra["pro"]
    pii = pro["pii"]
    severity = pro["severity"]

    assert {
        "technique": pro["technique"],
        "endpoint": pro["endpoint"],
        "param_location": finding.param_location,
        "confidence": finding.confidence,
        "severity": finding.severity,
        "severity_score": severity["score"],
        "severity_rule": severity["rule"],
        "pii_total": pii["total"],
        "pii_classes": {name: detail["count"] for name, detail in pii["classes"].items()},
        "origin": pro["origin"]["label"],
        "attacker": pro["attacker"]["label"],
        "schema": pro["schema"],
    } == {
        "technique": "bola",
        "endpoint": "/api/customers/{id}",
        "param_location": "path",
        "confidence": "confirmed",
        "severity": "critical",
        "severity_score": 82,
        "severity_rule": "impact-score-m3-v1",
        "pii_total": 4,
        "pii_classes": {"email": 1, "phone": 1, "national_id": 1, "pan": 1},
        "origin": "ana",
        "attacker": "bia",
        "schema": 2,
    }


async def test_no_surface_of_the_run_carries_the_raw_value_of_any_pii(
    lab: Lab, isolated_home, caplog
):
    caplog.set_level("DEBUG", logger=LOGGER_NAME)
    _identities(isolated_home, lab.host)

    findings = await _run(lab, isolated_home)
    finding = findings[0]
    surfaces = {
        "finding": json.dumps(dataclasses.asdict(finding), default=str),
        "evidence": finding.evidence,
        "request_data": json.dumps(finding.request_data),
        "log": caplog.text,
    }

    assert {
        surface: [raw for raw in RAW_PII if raw in text] for surface, text in surfaces.items()
    } == {
        "finding": [],
        "evidence": [],
        "request_data": [],
        "log": [],
    }


async def test_the_same_cell_scores_the_same_in_a_second_run(lab: Lab, isolated_home):
    _identities(isolated_home, lab.host)

    first = (await _run(lab, isolated_home))[0].extra["pro"]["severity"]
    second = (await _run(lab, isolated_home))[0].extra["pro"]["severity"]

    assert (first, json.dumps(first, sort_keys=True)) == (second, json.dumps(second, sort_keys=True))


async def test_the_environment_decides_the_published_severity_of_the_same_cell(
    lab: Lab, isolated_home
):
    _identities(isolated_home, lab.host)

    production = (await _run(lab, isolated_home, environment="prod"))[0]
    development = (await _run(lab, isolated_home, environment="dev"))[0]

    assert (
        (production.severity, production.extra["pro"]["severity"]["score"]),
        (development.severity, development.extra["pro"]["severity"]["score"]),
    ) == (("critical", 82), ("medium", 33))
