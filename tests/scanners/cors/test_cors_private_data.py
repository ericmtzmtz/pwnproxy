"""The private-data control against a scripted target.

Every test drives the **real** :class:`~pwnproxy.plugins.scanners.cors.detector.CorsDetector`
through :mod:`tests.scanners._fake_replayer`. The control is the one replay whose
payload is a JSON **list** - the accepted origin fixed by ``set-header`` plus one
``drop-header`` per name of :data:`CREDENTIAL_STRIP_HEADERS` - while every probe
carries a single object, so the target answers it separately.

The expected values come from the design, not from the code: the control runs only
for a capture with credentials, ``standard`` depth and a verdict that was going to
be ``high``; a rejection without credentials justifies the ``high``; an equivalent
body (the same bytes, or a length within +-10 %) drops it to ``medium``; another
body keeps it; an anonymous capture caps every technique at ``medium`` and the
evidence says the capture carried no session; and the confidence is ``inferred``
for all four techniques, never ``confirmed``.
"""

from __future__ import annotations

import logging
from typing import Any

import pytest

from pwnproxy.plugins.scanners.cors.config import CorsConfig
from pwnproxy.plugins.scanners.cors.detector import CorsDetector
from pwnproxy.plugins.scanners.cors.replayer import CREDENTIAL_STRIP_HEADERS
from pwnproxy.shared.models import Flow

from .._fake_replayer import FakeReplayer, Responder, response

#: The host of the flows these tests send (never a real target).
HOST = "app.lab.test"

#: The credentials flag header, spelled out for the response scripts.
ACAC = "Access-Control-Allow-Credentials"


def make_flow(url: str = f"https://{HOST}/api/me", **overrides: Any) -> Flow:
    """A captured flow for the tests (never captured from anywhere)."""
    values: dict[str, Any] = {
        "id": "flow-1",
        "method": "GET",
        "url": url,
        "request_headers": {"host": HOST, "accept": "text/html"},
    }
    values.update(overrides)
    return Flow(**values)


def credential_flow(**overrides: Any) -> Flow:
    """A captured flow that carried a session (the control needs it for a ``high``)."""
    overrides.setdefault("request_headers", {})["Cookie"] = "session=abc"
    return make_flow(**overrides)


def acao(origin: str, **headers: str) -> dict[str, str]:
    """Response headers carrying one ``Access-Control-Allow-Origin``."""
    merged = {"Access-Control-Allow-Origin": origin}
    merged.update(headers)
    return merged


def _is_control(sent: Any) -> bool:
    """Whether a recorded replay is the private-data control (a list payload)."""
    return isinstance(sent.payload, list)


def _control_origin(sent: Any) -> str:
    """The origin the control fixed - the accepted one."""
    return str(sent.payload[0].get("value", ""))


def _control_drops(sent: Any) -> tuple[str, ...]:
    """The header names the control drops, in payload order."""
    return tuple(str(plan.get("name", "")) for plan in sent.payload[1:])


def _canary_of(sent: Any) -> str:
    """The origin one probe sent (the probes carry a single object)."""
    return str(sent.payload.get("value", ""))


def _run(target: Responder, **config: Any) -> tuple[CorsDetector, FakeReplayer]:
    """A detector wired to a scripted target through the fake replayer."""
    replayer = FakeReplayer(target)
    return CorsDetector(replayer, config=CorsConfig(**config)), replayer


async def _scan(detector: CorsDetector, flow: Flow) -> list:
    return [finding async for finding in detector.scan(flow)]


def _reflection_target(
    control: tuple[int, str, dict[str, str]], session_body: str = "private dashboard", acac: bool = True
) -> Responder:
    """A target that reflects any canary and answers the control from ``control``."""

    def target(sent: Any) -> Any:
        if _is_control(sent):
            return response(*control)
        origin = _canary_of(sent)
        if not origin:
            return response(200, session_body, {})
        headers = acao(origin)
        if acac:
            headers[ACAC] = "true"
        return response(200, session_body, headers)

    return target


def _suffix_target(acac: bool) -> Responder:
    """A target that accepts only the canary subdomain of the target's own domain."""

    def target(sent: Any) -> Any:
        origin = _canary_of(sent)
        if not origin:
            return response(200, "", {})
        if origin.startswith("https://canario-") and origin.endswith(f".{HOST}"):
            headers = acao(origin)
            if acac:
                headers[ACAC] = "true"
            return response(200, "", headers)
        return response(200, "", {})

    return target


def _target_for(technique: str) -> Responder:
    """A target that accepts only the origin shape of ``technique`` and rejects the control."""

    def target(sent: Any) -> Any:
        if _is_control(sent):
            return response(401, "log in first", {})
        origin = _canary_of(sent)
        if not origin:
            return response(200, "private dashboard", {})
        accept = {
            "cors-origin-reflected": origin.startswith("https://canario-"),
            "cors-null-origin": origin == "null",
            "cors-trusted-suffix": origin.startswith("https://canario-")
            and origin.endswith(f".{HOST}"),
            "cors-untrusted-domain": origin.startswith("https://canario")
            and not origin.startswith("https://canario-")
            and origin.endswith("lab.test"),
        }[technique]
        if not accept:
            return response(200, "", {})
        return response(200, "private dashboard", acao(origin, **{ACAC: "true"}))

    return target


@pytest.mark.asyncio
async def test_a_reflection_with_credentials_over_a_private_endpoint_is_published_high():
    detector, replayer = _run(_reflection_target((401, "log in first", {})))

    findings = await _scan(detector, credential_flow())

    assert [finding.technique for finding in findings] == ["cors-origin-reflected"]
    assert findings[0].severity == "high"
    assert findings[0].confidence == "inferred"
    assert findings[0].extra["private_data_control"] == "rejected"
    assert "rejected the request without the credential headers" in findings[0].evidence
    # One control request: the accepted origin fixed and the whole credential set dropped.
    controls = [sent for sent in replayer.calls if _is_control(sent)]
    assert len(controls) == 1
    assert _control_origin(controls[0]) == _canary_of(replayer.calls[1])
    assert _control_drops(controls[0]) == CREDENTIAL_STRIP_HEADERS
    assert len(replayer.calls) == 4


@pytest.mark.asyncio
async def test_a_reflection_without_the_credentials_flag_is_published_medium():
    detector, replayer = _run(_reflection_target((401, "log in first", {}), acac=False))

    findings = await _scan(detector, credential_flow())

    assert [finding.technique for finding in findings] == ["cors-origin-reflected"]
    assert findings[0].severity == "medium"
    assert findings[0].extra["private_data_control"] == "not_run"
    # The base is medium: the control is never paid.
    assert not any(_is_control(sent) for sent in replayer.calls)
    assert len(replayer.calls) == 3


@pytest.mark.asyncio
async def test_an_endpoint_that_answers_the_same_body_without_a_session_publishes_nothing(caplog):
    """The control confirmed the anonymous answer is public: no finding.

    In bug bounty an ``ACAC: true`` reflection over an endpoint whose anonymous
    answer is identical is informative - there is no authenticated data to
    exfiltrate cross-origin - so the scanner stays silent and the log says why.
    """
    caplog.set_level(logging.INFO, logger="pwnproxy.plugins.scanners.cors")
    detector, replayer = _run(_reflection_target((200, "private dashboard", {})))

    findings = await _scan(detector, credential_flow())

    assert findings == []
    # The control really ran: it is what proves the answer is public.
    controls = [sent for sent in replayer.calls if _is_control(sent)]
    assert (len(controls), len(replayer.calls)) == (1, 4)
    assert "came back same_body" in caplog.text
    assert "no finding was published" in caplog.text


@pytest.mark.asyncio
async def test_a_2xx_with_another_body_without_a_session_keeps_the_high():
    detector, _ = _run(_reflection_target((200, "<h1>log in</h1>", {})))

    findings = await _scan(detector, credential_flow())

    assert findings[0].severity == "high"
    assert findings[0].extra["private_data_control"] == "other_body"
    assert "answered with different content without a session" in findings[0].evidence
    # No sizes nor body in the evidence.
    assert "<h1>log in</h1>" not in findings[0].evidence
    assert "private dashboard" not in findings[0].evidence


@pytest.mark.asyncio
async def test_a_capture_without_credentials_caps_the_severity_at_medium():
    detector, replayer = _run(_reflection_target((401, "log in first", {})))

    findings = await _scan(detector, make_flow())

    assert [finding.technique for finding in findings] == ["cors-origin-reflected"]
    assert findings[0].severity == "medium"
    assert findings[0].extra["private_data_control"] == "not_run"
    assert "the capture carried no session" in findings[0].evidence
    # An anonymous flow cannot sustain the control: it is never sent.
    assert not any(_is_control(sent) for sent in replayer.calls)
    assert len(replayer.calls) == 3


@pytest.mark.asyncio
async def test_a_trusted_suffix_with_credentials_is_published_low():
    """The suffix is a chain gadget, not an isolated vulnerability: ``low``.

    Trusting any subdomain of the target with credentials only matters chained
    with an XSS or a subdomain takeover in another subdomain, so the cell is
    ``low``.
    """
    detector, replayer = _run(_suffix_target(acac=True))

    findings = await _scan(detector, credential_flow())

    assert [finding.technique for finding in findings] == ["cors-trusted-suffix"]
    assert findings[0].severity == "low"
    assert findings[0].confidence == "inferred"
    # The suffix base is low: the control is never paid.
    assert findings[0].extra["private_data_control"] == "not_run"
    assert not any(_is_control(sent) for sent in replayer.calls)


@pytest.mark.asyncio
async def test_a_trusted_suffix_without_credentials_is_not_published(caplog):
    """Trusting the target's own subdomains for anonymous reads has no impact.

    Without ``Access-Control-Allow-Credentials: true`` the scanner neither
    repeats the accepted probe nor publishes it: the log names the technique and
    the chain-gadget reason.
    """
    caplog.set_level(logging.INFO, logger="pwnproxy.plugins.scanners.cors")
    detector, replayer = _run(_suffix_target(acac=False))

    findings = await _scan(detector, credential_flow())

    assert findings == []
    # The accepted suffix probe was not repeated (one probe, no repeat, no control).
    suffix_probes = [
        sent for sent in replayer.calls
        if not _is_control(sent) and _canary_of(sent).startswith("https://canario-")
        and _canary_of(sent).endswith(f".{HOST}")
    ]
    assert (len(suffix_probes), len(replayer.calls)) == (1, 6)
    assert not any(_is_control(sent) for sent in replayer.calls)
    assert "chain gadget with no isolated impact is not published" in caplog.text


@pytest.mark.asyncio
async def test_the_private_data_control_is_omitted_in_fast_mode():
    detector, replayer = _run(_reflection_target((401, "log in first", {})), depth="fast")

    findings = await _scan(detector, credential_flow())

    assert findings[0].severity == "high"
    assert findings[0].extra["private_data_control"] == "not_run"
    assert not any(_is_control(sent) for sent in replayer.calls)
    assert len(replayer.calls) == 3


@pytest.mark.asyncio
async def test_the_private_data_control_runs_in_deep_mode():
    """The core's ``deep`` is validated but runs as ``standard``: the control is not
    omitted and the scan publishes exactly what ``standard`` publishes - the mirror of
    the fast test above.
    """
    replayer = FakeReplayer(_reflection_target((401, "log in first", {})))
    detector = CorsDetector(replayer, config=CorsConfig.from_plugin_config({"depth": "deep"}))

    findings = await _scan(detector, credential_flow())

    controls = [sent for sent in replayer.calls if _is_control(sent)]
    assert (
        [finding.technique for finding in findings],
        findings[0].severity,
        findings[0].extra["private_data_control"],
        len(controls),
        len(replayer.calls),
    ) == (
        ["cors-origin-reflected"],
        "high",
        "rejected",
        1,
        4,
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "technique",
    ["cors-origin-reflected", "cors-null-origin", "cors-trusted-suffix", "cors-untrusted-domain"],
)
async def test_no_finding_ever_carries_confirmed_confidence(technique: str):
    detector, _ = _run(_target_for(technique))

    findings = await _scan(detector, credential_flow())

    assert [finding.technique for finding in findings] == [technique]
    assert all(finding.confidence == "inferred" for finding in findings)


@pytest.mark.asyncio
async def test_a_body_exactly_ten_percent_shorter_counts_as_equivalent():
    # Within the +-10 % tolerance the control proves the public answer: same_body
    # publishes nothing.
    detector, _ = _run(_reflection_target((200, "x" * 90, {}), session_body="x" * 100))

    findings = await _scan(detector, credential_flow())

    assert findings == []


@pytest.mark.asyncio
async def test_a_control_redirected_without_a_session_publishes_nothing(caplog):
    """The anonymous baseline is a ``3xx`` redirect: a public redirect carries no
    private body, so no finding is published (the ``redirect.example-saas.test``
    shape of the gateway session)."""
    caplog.set_level(logging.INFO, logger="pwnproxy.plugins.scanners.cors")
    detector, replayer = _run(_reflection_target((302, "", {})))

    findings = await _scan(detector, credential_flow())

    assert findings == []
    controls = [sent for sent in replayer.calls if _is_control(sent)]
    assert (len(controls), len(replayer.calls)) == (1, 4)
    assert "came back redirect" in caplog.text
    assert "no finding was published" in caplog.text


@pytest.mark.asyncio
async def test_a_control_without_an_answer_lowers_the_severity_one_level_instead_of_discarding():
    """The control's send failed (no response at all): prudence, not discard.

    The finding is published one level lower (``high`` -> ``medium``) and the
    evidence says the control had no answer - the scanner never lets a network
    flake silently kill a ``high``, nor let one inflate it.
    """
    def target(sent: Any) -> Any:
        if _is_control(sent):
            return None  # the network failed on the control
        origin = _canary_of(sent)
        if not origin:
            return response(200, "private dashboard", {})
        return response(200, "private dashboard", acao(origin, **{ACAC: "true"}))

    detector, replayer = _run(target)

    findings = await _scan(detector, credential_flow())

    assert [finding.technique for finding in findings] == ["cors-origin-reflected"]
    assert findings[0].severity == "medium"
    assert findings[0].extra["private_data_control"] == "inconclusive"
    assert "no answer without the credential headers" in findings[0].evidence
    assert len([sent for sent in replayer.calls if _is_control(sent)]) == 1


@pytest.mark.asyncio
async def test_a_body_beyond_ten_percent_does_not_prove_equality():
    detector, _ = _run(_reflection_target((200, "x" * 89, {}), session_body="x" * 100))

    findings = await _scan(detector, credential_flow())

    assert findings[0].extra["private_data_control"] == "other_body"
    assert findings[0].severity == "high"


@pytest.mark.asyncio
async def test_an_empty_session_body_never_proves_equality():
    detector, _ = _run(_reflection_target((200, "", {}), session_body=""))

    findings = await _scan(detector, credential_flow())

    assert findings[0].extra["private_data_control"] == "other_body"
    assert findings[0].severity == "high"
