"""The three controls and the verdict: the detector against a scripted target.

Every test drives the **real** detector against :mod:`tests.scanners._fake_replayer`,
so what is observable here is exactly what would go on the wire: which legs of the
round were sent, in which order, how many and which findings came out. The expected
values come from the contract, not from the code: a forged acceptance is published
only where the signature control was rejected; an endpoint that answers without the
token is another defect class and is never reported here; unsafe methods and the
per-flow ceiling stop everything before it can send.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
from dataclasses import asdict
from typing import Any

import pytest

from pwnproxy.plugins.scanners.jwt.config import JwtConfig
from pwnproxy.plugins.scanners.jwt.detector import JwtDetector
from pwnproxy.plugins.scanners.jwt.forge import BASELINE, DROP, ForgePlan
from pwnproxy.shared.models import Flow

from ._fake_replayer import FakeReplayer, Responder, response


def b64url(raw: bytes) -> str:
    """Unpadded base64url, the JWT segment form."""
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def make_token(payload: dict | None = None, secret: bytes = b"unit-test-secret") -> str:
    """A real HS256 token for the tests (never captured from anywhere)."""
    payload = payload if payload is not None else {"sub": "1234", "name": "Ana"}
    head = b64url(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    body = b64url(json.dumps(payload, separators=(",", ":")).encode())
    signature = hmac.new(secret, f"{head}.{body}".encode(), hashlib.sha256).digest()
    return f"{head}.{body}.{b64url(signature)}"


def rs256_token() -> str:
    """A capture-shaped RS256 token: real header/payload, synthetic signature bytes."""
    head = b64url(json.dumps({"alg": "RS256", "typ": "JWT"}, separators=(",", ":")).encode())
    body = b64url(json.dumps({"sub": "1234"}, separators=(",", ":")).encode())
    return f"{head}.{body}.{b64url(bytes(range(64)))}"


def _flow(url: str = "https://app.test/api/me", **overrides: Any) -> Flow:
    values: dict[str, Any] = {"id": "flow-1", "method": "GET", "url": url, "request_headers": {}}
    values.update(overrides)
    return Flow(**values)


def _bearer_flow(token: str, **overrides: Any) -> Flow:
    overrides.setdefault("request_headers", {})["Authorization"] = f"Bearer {token}"
    return _flow(**overrides)


def leg_of(plan: ForgePlan | None) -> str:
    """Which leg of the round a plan belongs to, by its action and technique."""
    assert plan is not None
    if plan.action == BASELINE:
        return "baseline"
    if plan.action == DROP:
        return "without_token"
    return "probe" if plan.technique else "sig_control"


class TokenTarget:
    """A target whose answer depends on which leg of the round arrived.

    A leg not scripted raises: a detector that sends more than the scenario expects
    fails loudly instead of quietly reusing the last status.
    """

    def __init__(self, **statuses: int) -> None:
        self.statuses = statuses
        self.seen: list[str] = []

    def __call__(self, sent: Any) -> Any:
        leg = leg_of(sent.plan)
        self.seen.append(leg)
        if leg not in self.statuses:
            raise AssertionError(f"the target received a '{leg}' replay nobody scripted")
        return response(self.statuses[leg])


class SilentLegTarget:
    """A target that never answers one scripted leg of the round."""

    def __init__(self, silent: str, **statuses: int) -> None:
        self.silent = silent
        self.statuses = statuses

    def __call__(self, sent: Any) -> Any:
        leg = leg_of(sent.plan)
        if leg == self.silent:
            return None
        return response(self.statuses[leg])


def _run(target: Responder, *, limit: int = 16) -> tuple[JwtDetector, FakeReplayer]:
    """A detector wired to a scripted target through the fake replayer."""
    replayer = FakeReplayer(target)
    detector = JwtDetector(replayer, config=JwtConfig(max_requests_per_flow=limit))
    return detector, replayer


async def _scan(detector: JwtDetector, flow: Flow) -> list:
    return [finding async for finding in detector.scan(flow)]


def _fields(finding: Any) -> dict[str, Any]:
    """A finding as a dict without the clock field (a value no test can predict)."""
    return {key: value for key, value in asdict(finding).items() if key != "timestamp"}


@pytest.mark.asyncio
async def test_an_unsigned_token_acceptance_is_published():
    detector, replayer = _run(TokenTarget(baseline=200, without_token=401, sig_control=403, probe=200))

    findings = await _scan(detector, _bearer_flow(make_token()))

    assert len(findings) == 1
    assert _fields(findings[0]) == {
        "scanner": "jwt",
        "url": "https://app.test/api/me",
        "method": "GET",
        "param_name": "authorization",
        "param_location": "header",
        "technique": "jwt-unsigned",
        "severity": "high",
        "confidence": "inferred",
        "payload": 'alg set to "none" with an empty signature',
        "evidence": (
            "token in the 'authorization' header: alg set to \"none\" with an empty "
            "signature. Observed statuses - baseline 200, request without the token "
            "401, altered-signature control 403, forged probe 200."
        ),
        "extra": {},
        "request_data": None,
        "response_data": None,
    }
    assert [leg_of(call.plan) for call in replayer.calls] == [
        "baseline",
        "without_token",
        "sig_control",
        "probe",
    ]
    # The probe really carried the alg=none token: empty third segment.
    assert replayer.calls[-1].plan.token.endswith(".")


@pytest.mark.asyncio
async def test_an_altered_signature_acceptance_is_published_and_stops_the_slot():
    detector, replayer = _run(TokenTarget(baseline=200, without_token=401, sig_control=200))

    findings = await _scan(detector, _bearer_flow(make_token()))

    assert [(f.technique, f.confidence, f.severity) for f in findings] == [
        ("jwt-signature-not-verified", "inferred", "high")
    ]
    assert "forged probe not run" in findings[0].evidence
    # No other technique ran for this slot: exactly the three control legs went out.
    assert [leg_of(call.plan) for call in replayer.calls] == ["baseline", "without_token", "sig_control"]


@pytest.mark.asyncio
async def test_a_rejected_signature_control_publishes_nothing():
    detector, replayer = _run(TokenTarget(baseline=200, without_token=401, sig_control=403, probe=403))

    findings = await _scan(detector, _bearer_flow(make_token()))

    # The round ran to the end (four replays) and a well-behaved server produced nothing.
    assert (findings, [leg_of(call.plan) for call in replayer.calls]) == (
        [],
        ["baseline", "without_token", "sig_control", "probe"],
    )


@pytest.mark.asyncio
async def test_an_endpoint_that_answers_without_the_token_is_not_reported(caplog):
    caplog.set_level(logging.INFO, logger="pwnproxy.plugins.scanners.jwt")
    detector, replayer = _run(TokenTarget(baseline=200, without_token=200))

    findings = await _scan(detector, _bearer_flow(make_token()))

    assert (findings, [leg_of(call.plan) for call in replayer.calls]) == (
        [],
        ["baseline", "without_token"],
    )
    assert "does not sustain its authorization" in caplog.text


@pytest.mark.asyncio
async def test_a_rejected_baseline_skips_the_whole_slot(caplog):
    caplog.set_level(logging.INFO, logger="pwnproxy.plugins.scanners.jwt")
    detector, replayer = _run(TokenTarget(baseline=401))

    findings = await _scan(detector, _bearer_flow(make_token()))

    assert (findings, len(replayer.calls), detector.requests_sent) == ([], 1, 1)
    assert "baseline replay came back 401" in caplog.text


@pytest.mark.asyncio
async def test_a_flow_without_tokens_sends_nothing():
    detector, replayer = _run(TokenTarget())

    findings = await _scan(detector, _flow(request_headers={"Accept": "application/json"}))

    assert (findings, replayer.calls, detector.requests_sent) == ([], [], 0)


@pytest.mark.asyncio
@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE"])
async def test_unsafe_methods_are_never_replayed(method: str, caplog):
    caplog.set_level(logging.INFO, logger="pwnproxy.plugins.scanners.jwt")
    detector, replayer = _run(TokenTarget(baseline=200))

    findings = await _scan(detector, _bearer_flow(make_token(), method=method))

    assert (findings, replayer.calls, detector.requests_sent) == ([], [], 0)
    assert f"method '{method}' is outside the safe set" in caplog.text


@pytest.mark.asyncio
async def test_the_per_flow_request_limit_is_respected(caplog):
    caplog.set_level(logging.INFO, logger="pwnproxy.plugins.scanners.jwt")
    cookies = f"auth={make_token(payload={'sub': 'a'})}; session={make_token(payload={'sub': 'b'})}"
    target = TokenTarget(baseline=200, without_token=401, sig_control=403, probe=403)
    detector, replayer = _run(target, limit=5)

    findings = await _scan(detector, _flow(request_headers={"Cookie": cookies}))

    # Slot one spent four replays; slot two started its baseline (the fifth) and the
    # ceiling stopped the round right there - five sends for a limit of five.
    assert len(replayer.calls) == detector.requests_sent == 5
    assert [(leg_of(call.plan), call.plan.slot.name) for call in replayer.calls] == [
        ("baseline", "auth"),
        ("without_token", "auth"),
        ("sig_control", "auth"),
        ("probe", "auth"),
        ("baseline", "session"),
    ]
    assert findings == []
    assert "reached its limit of 5 replays" in caplog.text


@pytest.mark.asyncio
async def test_a_slot_already_probed_is_not_probed_again():
    detector, replayer = _run(TokenTarget(baseline=200, without_token=401, sig_control=403, probe=403))
    flow = _bearer_flow(make_token())

    first = await _scan(detector, flow)
    reason = detector.skip_reason(flow)
    second = await _scan(detector, flow)

    assert (first, second, reason, len(replayer.calls)) == ([], [], "every token slot of this endpoint was already probed in this plugin session; nothing was sent for this flow", 4)


@pytest.mark.asyncio
async def test_a_rejected_baseline_does_not_remember_the_slot():
    """An expired token is the common case: the round ends at the baseline, the
    slot must stay unremembered (the next flow tests it again) and the reason
    must ride the detector for the coverage report.
    """
    detector, _replayer = _run(TokenTarget(baseline=401))

    findings = await _scan(detector, _bearer_flow(make_token()))

    assert findings == []
    assert len(detector.probes) == 0
    assert detector.tested_any is False
    assert detector.untested_reasons == [
        "the baseline replay came back 401; the token no longer serves this endpoint, slot skipped"
    ]


@pytest.mark.asyncio
async def test_a_control_that_got_no_response_does_not_remember_the_slot():
    for silent in ("without_token", "sig_control"):
        scripted = {"baseline": 200, "without_token": 401, "sig_control": 403, "probe": 403}
        del scripted[silent]
        detector, _replayer = _run(SilentLegTarget(silent, **scripted))

        findings = await _scan(detector, _bearer_flow(make_token()))

        assert findings == []
        assert len(detector.probes) == 0
        assert detector.tested_any is False
        assert detector.untested_reasons == [
            "a control or probe replay got no response; the slot was left inconclusive"
        ]


@pytest.mark.asyncio
async def test_a_conclusive_round_remembers_the_slot():
    detector, _replayer = _run(TokenTarget(baseline=200, without_token=401, sig_control=403, probe=403))

    findings = await _scan(detector, _bearer_flow(make_token()))

    assert findings == []
    assert len(detector.probes) == 1
    assert detector.tested_any is True
    assert detector.untested_reasons == []


@pytest.mark.asyncio
async def test_an_endpoint_answering_without_the_token_remembers_the_slot():
    """Conclusive (the endpoint answered) even though no technique ran: the slot
    stays remembered, but the flow was never tested.
    """
    detector, _replayer = _run(TokenTarget(baseline=200, without_token=200))

    findings = await _scan(detector, _bearer_flow(make_token()))

    assert findings == []
    assert len(detector.probes) == 1
    assert detector.tested_any is False
    assert "answered without the token in 'authorization'" in detector.untested_reasons[0]


@pytest.mark.asyncio
@pytest.mark.parametrize("limit", [1, 2, 3])
async def test_a_cut_from_the_whole_budget_remembers_the_slot(limit: int):
    """The slot started with the flow's whole budget and the ceiling cut it anyway:
    repeating it would cut the same way on every flow, so the slot is remembered -
    the flow exits capped and the next flow of the endpoint sends nothing.
    """
    detector, replayer = _run(
        TokenTarget(baseline=200, without_token=401, sig_control=403, probe=403), limit=limit
    )
    flow = _bearer_flow(make_token())

    findings = await _scan(detector, flow)
    first_capped = detector.capped  # scan() resets it on every flow: read it now
    calls_after_first = len(replayer.calls)
    reason = detector.skip_reason(flow)
    second = await _scan(detector, flow)

    assert findings == []
    assert first_capped is True
    assert calls_after_first == limit  # the round stopped right at the ceiling
    assert len(detector.probes) == 1
    assert reason is not None and "already probed" in reason
    assert second == []
    assert len(replayer.calls) == calls_after_first  # the second flow sent nothing


@pytest.mark.asyncio
async def test_a_cut_after_the_unsigned_probe_keeps_the_finding(caplog):
    """The RS256/alg=none example with four replays per flow: the three controls and
    the probe spend the whole budget, and the confusion search that follows is cut.
    The confirmed ``jwt-unsigned`` is still published (once), the flow exits capped
    and the slot is remembered (it proved something).
    """
    caplog.set_level(logging.INFO, logger="pwnproxy.plugins.scanners.jwt")
    detector, replayer = _run(
        TokenTarget(baseline=200, without_token=401, sig_control=403, probe=200), limit=4
    )

    findings = await _scan(detector, _bearer_flow(rs256_token()))

    assert [f.technique for f in findings] == ["jwt-unsigned"]
    assert (
        "baseline 200, request without the token 401, altered-signature control 403, "
        "forged probe 200" in findings[0].evidence
    )
    assert [leg_of(call.plan) for call in replayer.calls] == [
        "baseline",
        "without_token",
        "sig_control",
        "probe",
    ]
    assert detector.requests_sent == 4
    assert detector.capped is True
    assert len(detector.probes) == 1
    assert "reached its limit of 4 replays" in caplog.text


@pytest.mark.asyncio
async def test_a_cut_that_started_with_spent_budget_does_not_remember_the_slot():
    """Slot one spends the budget; slot two starts with part of it spent and is cut
    before proving anything: the next flow gets the whole budget for slot two, so
    the cut slot is left for it (only slot one is remembered).
    """
    detector, replayer = _run(
        TokenTarget(baseline=200, without_token=401, sig_control=403, probe=403), limit=5
    )
    cookies = f"auth={make_token(payload={'sub': 'a'})}; session={make_token(payload={'sub': 'b'})}"
    flow = _flow(request_headers={"Cookie": cookies})

    first = await _scan(detector, flow)
    first_capped = detector.capped  # scan() resets it on every flow: read it now
    probes_after_first = len(detector.probes)
    calls_after_first = len(replayer.calls)
    await _scan(detector, flow)

    assert first == []
    assert first_capped is True
    assert [call.plan.slot.name for call in replayer.calls[:calls_after_first]] == [
        "auth",
        "auth",
        "auth",
        "auth",
        "session",
    ]
    assert probes_after_first == 1  # only slot one was conclusive
    # The next flow tests the cut slot with the whole budget; slot one is not repeated.
    assert [leg_of(call.plan) for call in replayer.calls[calls_after_first:]] == [
        "baseline",
        "without_token",
        "sig_control",
        "probe",
    ]
    assert {call.plan.slot.name for call in replayer.calls[calls_after_first:]} == {"session"}
    assert len(detector.probes) == 2

