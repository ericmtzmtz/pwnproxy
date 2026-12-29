"""What the plugin reports for one flow: the glass-box coverage of ``on_flow``.

The detector tests pin what goes on the wire; these pin what the **coverage** says
about it - the contract every scanner owes the scan report: a flow with nothing to
test is ``skipped`` with the reason in words, a flow that ran is ``ran`` with the
replays it sent and whether the budget cut it, and a flow that raised is ``failed``
with the error **type** only. The token can ride inside the exception message (it
comes from request data), so the leak half is pinned here too: no surface of the
report - and no log line - may carry it.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
from typing import Any

import pytest

from pwnproxy.plugins.scanners.jwt.config import JwtConfig
from pwnproxy.plugins.scanners.jwt.detector import JwtDetector
from pwnproxy.plugins.scanners.jwt.jwks import JwksCache
from pwnproxy.plugins.scanners.jwt.plugin import JwtPlugin
from pwnproxy.shared.models import Flow
from pwnproxy.shared.scan.probe_memory import ProbeMemory

from ._fake_replayer import FakeReplayer, response

#: A token with a canary inside: if any surface leaks it, the tests see it.
TOKEN = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0In0.3Ur-87qMfK9K5CJF5l5m6n7o8p9q0r1s2t3u4v5w6x7"
CANARY = "3Ur-87qMfK9K5CJF5l5m6n7o8p9q0r1s2t3u4v5w6x7"


def _bearer_flow(token: str = TOKEN, method: str = "GET") -> Flow:
    return Flow(
        id="flow-1",
        method=method,
        url="https://app.test/api/me",
        request_headers={"Authorization": f"Bearer {token}"},
    )


def _hs_token(sub: str) -> str:
    """A synthetic HS256 token with ``sub`` (test data only, never captured)."""
    head = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode("ascii").rstrip("=")
    body = base64.urlsafe_b64encode(
        json.dumps({"sub": sub}, separators=(",", ":")).encode()
    ).decode("ascii").rstrip("=")
    signature = hmac.new(b"unit-test-secret", f"{head}.{body}".encode(), hashlib.sha256).digest()
    sig = base64.urlsafe_b64encode(signature).decode("ascii").rstrip("=")
    return f"{head}.{body}.{sig}"


def _rs_token() -> str:
    """A capture-shaped RS256 token: real header/payload, synthetic signature bytes."""
    head = base64.urlsafe_b64encode(b'{"alg":"RS256","typ":"JWT"}').decode("ascii").rstrip("=")
    body = base64.urlsafe_b64encode(b'{"sub":"1234"}').decode("ascii").rstrip("=")
    signature = base64.urlsafe_b64encode(bytes(range(128))).decode("ascii").rstrip("=")
    return f"{head}.{body}.{signature}"


def _wired(target: Any, *, limit: int = 16) -> tuple[JwtPlugin, FakeReplayer]:
    """A plugin whose detector replays through the fake, memories included."""
    plugin = JwtPlugin()
    replayer = FakeReplayer(target)
    plugin._replayer = replayer  # noqa: SLF001 - the plugin's own seam, as on_load sets it
    plugin._detector = JwtDetector(  # noqa: SLF001
        replayer,
        config=JwtConfig(max_requests_per_flow=limit),
        probes=ProbeMemory(),
        keys=JwksCache(),
    )
    return plugin, replayer


async def _drain(plugin: JwtPlugin, flow: Flow) -> list:
    return [finding async for finding in plugin.on_flow(flow)]


class LegTarget:
    """A target answering per round leg: baseline/without_token/sig_control/probe."""

    def __init__(self, **statuses: int) -> None:
        self.statuses = statuses
        self.requests = 0

    def __call__(self, sent: Any) -> Any:
        self.requests += 1
        plan = sent.plan
        if plan.action == "baseline":
            leg = "baseline"
        elif plan.action == "drop":
            leg = "without_token"
        else:
            leg = "probe" if plan.technique else "sig_control"
        return response(self.statuses[leg])


class SilentLegTarget:
    """A target that never answers one scripted leg of the round."""

    def __init__(self, silent: str, **statuses: int) -> None:
        self.silent = silent
        self.statuses = statuses

    def __call__(self, sent: Any) -> Any:
        plan = sent.plan
        if plan.action == "baseline":
            leg = "baseline"
        elif plan.action == "drop":
            leg = "without_token"
        else:
            leg = "probe" if plan.technique else "sig_control"
        if leg == self.silent:
            return None
        return response(self.statuses[leg])


class SlotLegTarget:
    """A target answering per (slot, leg): the two slots of one flow, different fates."""

    def __init__(self, per_slot: dict[str, dict[str, int | None]]) -> None:
        self.per_slot = per_slot

    def __call__(self, sent: Any) -> Any:
        plan = sent.plan
        if plan.action == "baseline":
            leg = "baseline"
        elif plan.action == "drop":
            leg = "without_token"
        else:
            leg = "probe" if plan.technique else "sig_control"
        status = self.per_slot[plan.slot.name][leg]
        return None if status is None else response(status)


@pytest.mark.asyncio
@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE"])
async def test_an_unsafe_method_is_skipped_with_its_reason_in_words(method: str):
    plugin, replayer = _wired(LegTarget(baseline=200))

    findings = await _drain(plugin, _bearer_flow(method=method))
    coverage = plugin.take_coverage()

    assert (findings, replayer.calls) == ([], [])
    assert (coverage["status"], coverage["skip_reason"]) == (
        "skipped",
        f"method '{method}' is outside the safe set (GET, HEAD, OPTIONS); "
        "the jwt scanner sent nothing for this flow",
    )


@pytest.mark.asyncio
async def test_a_flow_without_tokens_is_skipped_with_its_reason():
    plugin, replayer = _wired(LegTarget())
    plain = Flow(id="flow-2", method="GET", url="https://app.test/api/me", request_headers={})

    findings = await _drain(plugin, plain)
    coverage = plugin.take_coverage()

    assert (findings, replayer.calls) == ([], [])
    assert (coverage["status"], coverage["skip_reason"]) == (
        "skipped",
        "no JWT found in the request; the jwt scanner sent nothing for this flow",
    )


@pytest.mark.asyncio
async def test_a_repeated_flow_of_a_probed_endpoint_is_skipped():
    plugin, replayer = _wired(LegTarget(baseline=200, without_token=401, sig_control=403, probe=403))

    await _drain(plugin, _bearer_flow())
    first = plugin.take_coverage()
    await _drain(plugin, _bearer_flow())
    second = plugin.take_coverage()

    assert (first["status"], first["requests_sent"]) == ("ran", 4)
    assert (second["status"], second["requests_sent"]) == (
        "skipped",
        0,  # a skip zeroes the request counts: nothing ran for this flow
    )
    assert "already probed" in (second["skip_reason"] or "")


@pytest.mark.asyncio
async def test_an_endpoint_that_answers_without_the_token_is_skipped_not_ran():
    """The reason is only known after the two control legs ran, but it belongs in
    the coverage, not only in the log.
    """
    plugin, replayer = _wired(LegTarget(baseline=200, without_token=200))

    findings = await _drain(plugin, _bearer_flow())
    coverage = plugin.take_coverage()

    assert findings == []
    assert len(replayer.calls) == 2
    assert (coverage["status"], coverage["requests_sent"]) == ("skipped", 0)
    assert "answered without the token in 'authorization'" in (coverage["skip_reason"] or "")
    # The round was conclusive (the endpoint answered), so the slot stays remembered:
    # the next flow of the endpoint reports the session skip instead of re-running.
    await _drain(plugin, _bearer_flow())
    again = plugin.take_coverage()
    assert again["status"] == "skipped"
    assert "already probed" in (again["skip_reason"] or "")


@pytest.mark.asyncio
async def test_a_run_is_reported_ran_with_its_replays():
    plugin, _replayer = _wired(LegTarget(baseline=200, without_token=401, sig_control=403, probe=200))

    findings = await _drain(plugin, _bearer_flow())
    coverage = plugin.take_coverage()

    assert [(f.technique, f.confidence) for f in findings] == [("jwt-unsigned", "inferred")]
    assert (coverage["status"], coverage["requests_sent"], coverage["capped"]) == ("ran", 4, False)


@pytest.mark.asyncio
async def test_a_budget_cut_is_reported_capped():
    plugin, _replayer = _wired(
        LegTarget(baseline=200, without_token=401), limit=2
    )

    findings = await _drain(plugin, _bearer_flow())
    coverage = plugin.take_coverage()

    assert findings == []
    assert (coverage["status"], coverage["requests_sent"], coverage["capped"]) == ("ran", 2, True)


@pytest.mark.asyncio
@pytest.mark.parametrize("limit", [1, 2, 3])
async def test_a_budget_cut_from_the_whole_budget_remembers_the_slot(limit: int):
    """The slot started with the flow's whole budget and the ceiling cut it anyway:
    repeating it would cut the same way on every flow, so the cut is ``capped``
    (never a silent skip) and the slot is remembered - the next flow of the same
    endpoint sends nothing and reports the session skip.
    """
    plugin, replayer = _wired(
        LegTarget(baseline=200, without_token=401, sig_control=403, probe=403), limit=limit
    )

    findings = await _drain(plugin, _bearer_flow())
    first = plugin.take_coverage()
    calls_after_first = len(replayer.calls)

    findings = await _drain(plugin, _bearer_flow())
    second = plugin.take_coverage()

    assert findings == []
    assert (first["status"], first["requests_sent"], first["capped"]) == ("ran", limit, True)
    assert second["status"] == "skipped"
    assert "already probed" in (second["skip_reason"] or "")
    assert len(replayer.calls) == calls_after_first  # the second flow sent nothing


@pytest.mark.asyncio
async def test_a_cut_after_a_confirmed_finding_publishes_it_and_exits_capped():
    """The RS256/alg=none example end to end with four replays per flow: the
    ``jwt-unsigned`` proof is published exactly once and the flow exits ``ran``
    capped - the confusion cut that follows must not swallow the finding.
    """
    plugin, replayer = _wired(
        LegTarget(baseline=200, without_token=401, sig_control=403, probe=200), limit=4
    )

    findings = await _drain(plugin, _bearer_flow(_rs_token()))
    coverage = plugin.take_coverage()

    assert [(f.technique, f.confidence) for f in findings] == [("jwt-unsigned", "inferred")]
    assert "forged probe 200" in findings[0].evidence
    assert (coverage["status"], coverage["requests_sent"], coverage["capped"]) == ("ran", 4, True)


@pytest.mark.asyncio
async def test_a_second_slot_cut_by_the_budget_is_retested_and_the_first_is_not_repeated():
    """Slot one completes and is remembered; slot two starts with part of the budget
    spent and is cut without proving anything: the next flow tests slot two with the
    whole budget and skips slot one (already probed) - nothing is sent for it again.
    """
    plugin, replayer = _wired(
        SlotLegTarget(
            {
                "authorization": {
                    "baseline": 200,
                    "without_token": 401,
                    "sig_control": 403,
                    "probe": 403,
                },
                "auth": {"baseline": 200, "without_token": 401, "sig_control": 403, "probe": 403},
            }
        ),
        limit=5,
    )
    flow = Flow(
        id="flow-2",
        method="GET",
        url="https://app.test/api/me",
        request_headers={
            "Authorization": f"Bearer {_hs_token('a')}",
            "Cookie": f"auth={_hs_token('b')}",
        },
    )

    findings = await _drain(plugin, flow)
    first = plugin.take_coverage()
    calls_after_first = len(replayer.calls)
    findings = await _drain(plugin, flow)
    second = plugin.take_coverage()

    assert findings == []
    assert (first["status"], first["requests_sent"], first["capped"]) == ("ran", 5, True)
    assert [call.plan.slot.name for call in replayer.calls[calls_after_first:]] == ["auth"] * 4
    assert (second["status"], second["requests_sent"], second["capped"]) == ("ran", 4, False)


@pytest.mark.asyncio
async def test_an_expired_token_is_skipped_with_its_reason_and_the_next_flow_runs():
    """The baseline rejecting the captured token (an expired token - the common
    case) is not a clean run: the flow exits ``skipped`` with the reason in words
    and no token anywhere, the slot is NOT remembered, and the same endpoint with
    a live token on a vulnerable server is tested normally on the next flow.
    """
    target = LegTarget(baseline=401)
    plugin, _replayer = _wired(target)

    findings = await _drain(plugin, _bearer_flow())
    first = plugin.take_coverage()

    assert findings == []
    assert (first["status"], first["requests_sent"]) == ("skipped", 0)
    assert "baseline replay came back 401" in (first["skip_reason"] or "")
    assert TOKEN not in json.dumps(first, default=str)
    assert CANARY not in json.dumps(first, default=str)

    target.statuses = {"baseline": 200, "without_token": 401, "sig_control": 403, "probe": 200}
    findings = await _drain(plugin, _bearer_flow())
    second = plugin.take_coverage()

    assert [f.technique for f in findings] == ["jwt-unsigned"]
    assert (second["status"], second["capped"]) == ("ran", False)


@pytest.mark.asyncio
@pytest.mark.parametrize("silent", ["baseline", "without_token", "sig_control"])
async def test_a_control_that_got_no_response_skips_the_flow(silent: str):
    """A control leg with no answer is inconclusive, never a ``ran``-clean flow:
    whichever control stayed silent, the flow exits ``skipped`` with the reason
    in words.
    """
    scripted = {"baseline": 200, "without_token": 401, "sig_control": 403, "probe": 403}
    plugin, _replayer = _wired(SilentLegTarget(silent, **scripted))

    findings = await _drain(plugin, _bearer_flow())
    coverage = plugin.take_coverage()

    assert findings == []
    assert coverage["status"] == "skipped"
    assert "got no response" in (coverage["skip_reason"] or "")
    assert "inconclusive" in (coverage["skip_reason"] or "")


@pytest.mark.asyncio
async def test_a_tested_slot_keeps_the_flow_ran_and_the_other_reason_is_not_lost():
    """Two slots, one inconclusive (rejected baseline) and one fully tested: the
    flow is ``ran`` and the reason the other slot ended without being tested
    rides the report's ``error`` instead of disappearing.
    """
    plugin, _replayer = _wired(
        SlotLegTarget(
            {
                "authorization": {"baseline": 401},
                "auth": {"baseline": 200, "without_token": 401, "sig_control": 403, "probe": 403},
            }
        )
    )
    flow = Flow(
        id="flow-2",
        method="GET",
        url="https://app.test/api/me",
        request_headers={
            "Authorization": f"Bearer {_hs_token('a')}",
            "Cookie": f"auth={_hs_token('b')}",
        },
    )

    findings = await _drain(plugin, flow)
    coverage = plugin.take_coverage()

    assert findings == []
    assert (coverage["status"], coverage["requests_sent"]) == ("ran", 5)
    assert "baseline replay came back 401" in (coverage["error"] or "")


@pytest.mark.asyncio
async def test_a_failure_is_reported_with_the_type_only_and_the_token_never_leaks(caplog):
    """The exception text can carry the token: ``on_flow`` never raises, the report
    keeps the type, and no surface - coverage or log - carries the message.
    """

    def explodes(sent: Any) -> Any:
        raise RuntimeError(f"the target choked on {TOKEN}")

    caplog.set_level(logging.DEBUG, logger="pwnproxy.plugins.scanners.jwt")
    plugin, _replayer = _wired(explodes)

    findings = await _drain(plugin, _bearer_flow())
    coverage = plugin.take_coverage()

    assert findings == []
    assert (coverage["status"], coverage["error"]) == ("failed", "RuntimeError")
    assert CANARY not in caplog.text
    assert TOKEN not in caplog.text
    assert CANARY not in json.dumps(coverage, default=str)
