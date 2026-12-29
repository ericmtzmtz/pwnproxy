"""The detector against a scripted target: controls, techniques, budget.

Every test drives the **real** :class:`~pwnproxy.plugins.scanners.cors.detector.CorsDetector`
against :mod:`tests.scanners._fake_replayer`, so what is observable here is exactly
what would go on the wire: which ``Origin`` values were sent, in which order, how many,
and which findings came out. The expected values come from the design, not from the
code: an acceptance is published only when the control without ``Origin`` came back
``2xx`` and the repeat with a fresh canary reproduced it; a fixed header, a wildcard and
a ``3xx`` publish nothing; unsafe methods and static resources send nothing at all.
"""

from __future__ import annotations

import logging
import re
from dataclasses import asdict
from typing import Any

import pytest

from pwnproxy.plugins.scanners.cors.config import CorsConfig
from pwnproxy.plugins.scanners.cors.detector import CorsDetector
from pwnproxy.plugins.scanners.cors.plugin import CorsPlugin
from pwnproxy.shared.models import Flow

from .._fake_replayer import FakeReplayer, Responder, response

#: The host of the flows these tests send (never a real target).
HOST = "app.lab.test"


@pytest.fixture
def config_dir(tmp_path, monkeypatch):
    """Point the settings store at a throwaway directory for this test."""
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(tmp_path))
    return tmp_path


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
    """A captured flow that carried a session (the private-data control needs it)."""
    overrides.setdefault("request_headers", {})["Cookie"] = "session=abc"
    return make_flow(**overrides)


def session_flow() -> Flow:
    """The captured flow of a private session on a subdomain (the replayer is a fake:
    nothing goes on the wire — the host is synthetic, only the shape matters)."""
    return credential_flow(
        url="https://gateway.example-saas.test/api/me",
        request_headers={"host": "gateway.example-saas.test", "accept": "text/html"},
    )


def acao(origin: str, **headers: str) -> dict[str, str]:
    """Response headers carrying one ``Access-Control-Allow-Origin``."""
    merged = {"Access-Control-Allow-Origin": origin}
    merged.update(headers)
    return merged


class OriginTarget:
    """A target whose answer depends on the ``Origin`` the probe sent.

    The script is a callable from the sent origin to ``(status, headers)``; an origin
    nobody scripted raises, so a detector that sends more than the scenario expects
    fails loudly instead of quietly reusing the last answer.
    """

    def __init__(self, script: dict[str, tuple[int, dict[str, str]]]) -> None:
        self.script = script
        self.seen: list[str] = []

    def __call__(self, sent: Any) -> Any:
        origin = str(sent.payload.get("value", ""))
        self.seen.append(origin)
        if origin not in self.script:
            raise AssertionError(f"the target received an Origin nobody scripted: {origin}")
        status, headers = self.script[origin]
        return response(status, "", headers)


def _run(target: Responder, **config: Any) -> tuple[CorsDetector, FakeReplayer]:
    """A detector wired to a scripted target through the fake replayer."""
    replayer = FakeReplayer(target)
    return CorsDetector(replayer, config=CorsConfig(**config)), replayer


async def _scan(detector: CorsDetector, flow: Flow) -> list:
    return [finding async for finding in detector.scan(flow)]


def _fields(finding: Any) -> dict[str, Any]:
    """A finding as a dict without the clock field (a value no test can predict)."""
    return {key: value for key, value in asdict(finding).items() if key != "timestamp"}


def _canary_of(sent: Any) -> str:
    """The canary origin the detector sent on one recorded replay."""
    return str(sent.payload.get("value", ""))


@pytest.mark.asyncio
async def test_an_arbitrary_origin_reflection_is_published():
    def target(sent: Any) -> Any:
        origin = _canary_of(sent)
        if not origin:
            return response(200, "", {})
        return response(200, "", acao(origin))

    detector, replayer = _run(target)

    findings = await _scan(detector, credential_flow())

    assert len(findings) == 1
    assert _fields(findings[0]) == {
        "scanner": "cors",
        "url": f"https://{HOST}/api/me",
        "method": "GET",
        "param_name": "Origin",
        "param_location": "header",
        "technique": "cors-origin-reflected",
        "severity": "medium",
        "confidence": "inferred",
        "payload": _canary_of(replayer.calls[1]),
        "evidence": (
            f"sent Origin: {_canary_of(replayer.calls[1])}; "
            "Access-Control-Allow-Origin: "
            f"{_canary_of(replayer.calls[1])}; "
            "Access-Control-Allow-Credentials: not true; "
            "control without Origin: 200; "
            "private-data control: not_run. "
            f"Reproduction: curl -H 'Origin: {_canary_of(replayer.calls[1])}' "
            f"https://{HOST}/api/me"
        ),
        "extra": {
            "origin_sent": _canary_of(replayer.calls[1]),
            "acao": _canary_of(replayer.calls[1]),
            "acac": False,
            "c0": "200",
            "private_data_control": "not_run",
        },
        "request_data": None,
        "response_data": None,
    }
    assert len(replayer.calls) == 3
    assert detector.requests_sent == 3


@pytest.mark.asyncio
async def test_a_static_header_is_not_reported(caplog):
    caplog.set_level(logging.INFO, logger="pwnproxy.plugins.scanners.cors")
    fixed = f"https://{HOST}"

    def target(sent: Any) -> Any:
        del sent
        return response(200, "", acao(fixed))

    detector, replayer = _run(target)

    findings = await _scan(detector, make_flow())

    # C0, P1 and the three other-technique probes (null, suffix, prefix, and the
    # unanchored suffix of the registrable domain only): the fixed header never
    # equals a random canary, so nothing is published.
    assert (findings, len(replayer.calls)) == ([], 6)


@pytest.mark.asyncio
async def test_a_static_null_header_is_not_reported(caplog):
    caplog.set_level(logging.INFO, logger="pwnproxy.plugins.scanners.cors")

    def target(sent: Any) -> Any:
        if not _canary_of(sent):
            return response(200, "", acao("null"))
        return response(200, "", {})

    detector, replayer = _run(target)

    findings = await _scan(detector, make_flow())

    assert findings == []
    assert "the header is fixed, cors-null-origin was not published" in caplog.text


@pytest.mark.asyncio
async def test_a_fixed_wildcard_is_not_reported():
    def target(sent: Any) -> Any:
        del sent
        return response(200, "", acao("*", **{"Access-Control-Allow-Credentials": "true"}))

    detector, replayer = _run(target)

    findings = await _scan(detector, credential_flow())

    # C0 plus the three probes of the other techniques (null, suffix, prefix and
    # the registrable-domain suffix without anchor): the wildcard never equals a
    # canary, so nothing is published.
    assert (findings, len(replayer.calls)) == ([], 6)


@pytest.mark.asyncio
async def test_a_correct_allow_list_produces_no_findings():
    def target(sent: Any) -> Any:
        del sent
        return response(200, "", acao("https://trusted.lab.test"))

    detector, replayer = _run(target)

    findings = await _scan(detector, make_flow())

    assert (findings, len(replayer.calls)) == ([], 6)


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [302, 401, 500])
async def test_a_rejection_outside_2xx_is_not_reported(status: int, caplog):
    caplog.set_level(logging.INFO, logger="pwnproxy.plugins.scanners.cors")

    def target(sent: Any) -> Any:
        del sent
        return response(status, "", acao("https://canario-1.test"))

    detector, replayer = _run(target)

    findings = await _scan(detector, make_flow())

    # The control without Origin is the gate: a non-2xx there stops the endpoint.
    assert (findings, len(replayer.calls)) == ([], 1)
    assert "the endpoint is not probed further" in caplog.text


@pytest.mark.asyncio
async def test_an_arbitrary_reflection_does_not_publish_the_other_techniques():
    def target(sent: Any) -> Any:
        origin = _canary_of(sent)
        if not origin:
            return response(200, "", {})
        return response(200, "", acao(origin))

    detector, replayer = _run(target)

    findings = await _scan(detector, make_flow())

    assert [finding.technique for finding in findings] == ["cors-origin-reflected"]
    # C0, P1 and its repeat: no null, suffix or untrusted-domain probe went out.
    assert len(replayer.calls) == 3


@pytest.mark.asyncio
async def test_a_nondeterministic_technique_is_not_published(caplog):
    caplog.set_level(logging.INFO, logger="pwnproxy.plugins.scanners.cors")
    state = {"reflections": 0}

    def target(sent: Any) -> Any:
        origin = _canary_of(sent)
        if not origin:
            return response(200, "", {})
        state["reflections"] += 1
        if state["reflections"] > 1:
            return response(200, "", {})
        return response(200, "", acao(origin))

    detector, replayer = _run(target)

    findings = await _scan(detector, make_flow())

    # P1 reflected, the repeat did not: nothing is published and the log says why.
    assert findings == []
    assert "was not deterministic" in caplog.text


@pytest.mark.asyncio
@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE", "OPTIONS"])
async def test_unsafe_methods_are_never_sent(method: str, caplog):
    caplog.set_level(logging.INFO, logger="pwnproxy.plugins.scanners.cors")

    def target(sent: Any) -> Any:
        raise AssertionError("an unsafe method reached the wire")

    detector, replayer = _run(target)

    findings = await _scan(detector, make_flow(method=method))

    assert (findings, replayer.calls, detector.requests_sent) == ([], [], 0)
    assert "is outside the safe set (GET, HEAD)" in caplog.text


@pytest.mark.asyncio
@pytest.mark.parametrize("path", ["/assets/app.css", "/img/logo.png", "/js/app.js", "/fonts/x.woff2"])
async def test_a_static_resource_is_not_probed(path: str, caplog):
    caplog.set_level(logging.INFO, logger="pwnproxy.plugins.scanners.cors")

    def target(sent: Any) -> Any:
        raise AssertionError("a static resource reached the wire")

    detector, replayer = _run(target)

    findings = await _scan(detector, make_flow(url=f"https://{HOST}{path}"))

    assert (findings, replayer.calls, detector.requests_sent) == ([], [], 0)
    assert "is not probed" in caplog.text


@pytest.mark.asyncio
async def test_an_already_probed_endpoint_is_not_probed_again():
    def target(sent: Any) -> Any:
        origin = _canary_of(sent)
        if not origin:
            return response(200, "", {})
        return response(200, "", acao(origin))

    detector, replayer = _run(target)
    flow = make_flow()

    first = await _scan(detector, flow)
    second = await _scan(detector, flow)

    assert len(first) == 1
    assert (second, len(replayer.calls)) == ([], 3)


@pytest.mark.asyncio
async def test_a_rejected_control_without_origin_does_not_spend_the_endpoint():
    def target(sent: Any) -> Any:
        if not _canary_of(sent):
            return response(401, "", {})
        return response(200, "", acao(_canary_of(sent)))

    detector, replayer = _run(target)
    flow = make_flow()

    first = await _scan(detector, flow)
    second = await _scan(detector, flow)

    assert (first, second, len(replayer.calls)) == ([], [], 2)


@pytest.mark.asyncio
async def test_the_per_flow_request_limit_is_respected(caplog):
    caplog.set_level(logging.INFO, logger="pwnproxy.plugins.scanners.cors")

    def target(sent: Any) -> Any:
        origin = _canary_of(sent)
        if not origin:
            return response(200, "", {})
        return response(200, "", acao(origin))

    detector, replayer = _run(target, max_requests_per_flow=2)

    findings = await _scan(detector, make_flow())

    assert (findings, len(replayer.calls), detector.requests_sent) == ([], 2, 2)
    assert "reached its limit of 2 replays" in caplog.text


@pytest.mark.asyncio
async def test_an_exhausted_budget_does_not_publish_a_half_done_technique(caplog):
    caplog.set_level(logging.INFO, logger="pwnproxy.plugins.scanners.cors")

    def target(sent: Any) -> Any:
        origin = _canary_of(sent)
        if not origin:
            return response(200, "", {})
        return response(200, "", acao(origin))

    # C0 + P1 fit; the repeat does not, so the acceptance is never confirmed.
    detector, replayer = _run(target, max_requests_per_flow=2)

    findings = await _scan(detector, make_flow())

    assert (findings, len(replayer.calls)) == ([], 2)
    assert "reached its limit of 2 replays" in caplog.text


@pytest.mark.asyncio
async def test_a_flow_without_an_accepted_response_triggers_no_more_probes():
    def target(sent: Any) -> Any:
        del sent
        return response(403, "", {})

    detector, replayer = _run(target)

    findings = await _scan(detector, make_flow())

    assert (findings, len(replayer.calls)) == ([], 1)


# --- Requirement 2: null origin, trusted suffix and untrusted domain --------------


def _null_target() -> Responder:
    """A target that accepts only ``Origin: null`` and nothing else."""

    def target(sent: Any) -> Any:
        origin = _canary_of(sent)
        if not origin:
            return response(200, "", {})
        if origin == "null":
            return response(200, "", acao("null"))
        return response(200, "", {})

    return target


def _suffix_target(acac: bool = True) -> Responder:
    """A target that accepts any subdomain of the target's own domain."""

    def target(sent: Any) -> Any:
        origin = _canary_of(sent)
        if not origin:
            return response(200, "", {})
        if origin.startswith("https://canario-") and origin.endswith(f".{HOST}"):
            headers = acao(origin)
            if acac:
                headers["Access-Control-Allow-Credentials"] = "true"
            return response(200, "", headers)
        return response(200, "", {})

    return target


def _domain_target(suffix: str) -> Responder:
    """A target that accepts the unanchored-suffix shape ``canario<hex><suffix>``."""

    def target(sent: Any) -> Any:
        origin = _canary_of(sent)
        if not origin:
            return response(200, "", {})
        if origin.startswith("https://canario") and origin.endswith(suffix):
            return response(200, "", acao(origin))
        return response(200, "", {})

    return target


@pytest.mark.asyncio
async def test_an_accepted_null_origin_is_published():
    detector, replayer = _run(_null_target())

    findings = await _scan(detector, make_flow())

    assert [finding.technique for finding in findings] == ["cors-null-origin"]
    assert (findings[0].payload, findings[0].extra["acao"]) == ("null", "null")
    # C0 (no Origin), P1 (canary), then null twice: the probe and its repeat. The
    # suffix and untrusted-domain probes were rejected by the exact comparison.
    sent_origins = [sent.payload.get("value", "") for sent in replayer.calls]
    assert sent_origins[0] == ""
    assert sent_origins[1] == _canary_of(replayer.calls[1])
    assert sent_origins[2:4] == ["null", "null"]
    # The remaining three are the trusted-suffix and untrusted-domain shapes (the
    # prefix and the registrable-domain suffix without anchor), all rejected by
    # the exact comparison.
    assert len(sent_origins) == 7


@pytest.mark.asyncio
async def test_an_accepted_canary_subdomain_is_published():
    # The suffix is a chain gadget: it publishes only with the credentials flag
    # (and then at ``low``) — without it the scanner stays silent.
    detector, replayer = _run(_suffix_target(acac=True))

    findings = await _scan(detector, make_flow())

    assert [finding.technique for finding in findings] == ["cors-trusted-suffix"]
    assert findings[0].severity == "low"
    assert findings[0].payload.startswith("https://canario-")
    assert findings[0].payload.endswith(f".{HOST}")
    assert findings[0].extra["origin_sent"] == findings[0].payload


@pytest.mark.asyncio
async def test_an_exact_allow_list_rejects_the_canary_subdomain():
    detector, replayer = _run(lambda sent: response(200, "", acao("https://trusted.lab.test")))

    findings = await _scan(detector, make_flow())

    assert (findings, len(replayer.calls)) == ([], 6)


@pytest.mark.asyncio
async def test_a_third_party_origin_with_the_host_as_prefix_is_published():
    def target(sent: Any) -> Any:
        origin = _canary_of(sent)
        if not origin:
            return response(200, "", {})
        # Only the prefix form is accepted: the target's host, then the canary TLD.
        if origin.startswith(f"https://{HOST}.canario-") and origin.endswith(".test"):
            return response(200, "", acao(origin))
        return response(200, "", {})

    detector, replayer = _run(target)

    findings = await _scan(detector, make_flow())

    assert [finding.technique for finding in findings] == ["cors-untrusted-domain"]
    assert findings[0].payload.startswith(f"https://{HOST}.canario-")
    assert findings[0].extra["origin_sent"] == findings[0].payload


@pytest.mark.asyncio
async def test_a_third_party_origin_with_the_domain_as_unanchored_suffix_is_published():
    def target(sent: Any) -> Any:
        origin = _canary_of(sent)
        if not origin:
            return response(200, "", {})
        # Only the unanchored suffix of the registrable domain is accepted: the
        # canary label glued to the domain with no separating dot.
        if origin.startswith("https://canario") and origin.endswith("lab.test"):
            return response(200, "", acao(origin))
        return response(200, "", {})

    detector, replayer = _run(target, check_trusted_suffix=False)

    findings = await _scan(detector, make_flow())

    assert [finding.technique for finding in findings] == ["cors-untrusted-domain"]
    authority = findings[0].payload.split("://")[1]
    assert authority.endswith("lab.test")
    # The canary label is glued straight to the domain: no separating dot between
    # them, which is the shape an unanchored ``endswith`` check lets through.
    assert authority.startswith("canario")
    assert authority[len("canario") :].startswith(".") is False


@pytest.mark.asyncio
async def test_an_exact_allow_list_rejects_the_third_party_origin():
    detector, replayer = _run(lambda sent: response(200, "", acao("https://trusted.lab.test")))

    findings = await _scan(detector, make_flow())

    assert (findings, len(replayer.calls)) == ([], 6)


@pytest.mark.asyncio
async def test_each_test_is_switched_off_by_its_setting():
    detector, replayer = _run(
        _null_target(), check_null_origin=False, check_trusted_suffix=False, check_untrusted_domain=False
    )

    findings = await _scan(detector, make_flow())

    # C0 and P1 only: no null, no suffix and no untrusted-domain request went out.
    assert (findings, [sent.payload.get("value", "") for sent in replayer.calls]) == (
        [],
        ["", _canary_of(replayer.calls[1])],
    )


@pytest.mark.asyncio
async def test_the_domain_tests_are_skipped_for_a_literal_ip_host():
    def target(sent: Any) -> Any:
        origin = _canary_of(sent)
        if not origin:
            return response(200, "", {})
        return response(200, "", {})

    detector, replayer = _run(target)

    findings = await _scan(detector, make_flow(url="https://127.0.0.1:8443/api/me"))

    # The domain techniques were skipped: no subdomain and no third-party shape was
    # built for an IP literal. The target answers nothing to any Origin, so no
    # technique is published either — the point is what was *not* sent: C0, P1 and
    # the null probe with its repeat.
    assert findings == []
    assert all("127.0.0.1" not in sent.payload.get("value", "") for sent in replayer.calls)
    assert len(replayer.calls) == 3


@pytest.mark.asyncio
async def test_a_legitimate_subdomain_wildcard_does_not_trigger_the_untrusted_domain():
    """A wildcard over its own subdomains is not a hole.

    ``gateway.example-saas.test`` reflects any origin ending in
    ``.example-saas.test`` (its legitimate wildcard) and refuses the dotless
    registrable-domain canary. The old code glued the canary to the **full host**
    (``canario<hex>gateway.example-saas.test``), which the wildcard reflects — a
    false ``cors-untrusted-domain`` that cut the loop before the registrable-domain
    form was ever tried. The fix never builds that shape: the only suffix candidate
    is the registrable domain, which this server refuses, so nothing is published.
    """

    def target(sent: Any) -> Any:
        if isinstance(sent.payload, list):  # the private-data control
            return response(200, "", {})
        origin = _canary_of(sent)
        if not origin:
            return response(200, "", {})
        host = origin.partition("://")[2].partition("/")[0]
        if host.endswith(".example-saas.test"):  # the legitimate *.example-saas.test wildcard
            return response(200, "", acao(origin, **{"Access-Control-Allow-Credentials": "true"}))
        return response(200, "", {})

    detector, replayer = _run(target, check_trusted_suffix=False)

    findings = await _scan(detector, session_flow())

    assert [finding.technique for finding in findings] == []
    sent = [str(s.payload.get("value", "")) for s in replayer.calls if isinstance(s.payload, dict)]
    glued_to_full_host = re.compile(r"https://canario[0-9a-f]{8}gateway\.example-saas\.test")
    assert not any(glued_to_full_host.match(origin) for origin in sent)


@pytest.mark.asyncio
async def test_the_unanchored_registrable_suffix_is_published_high_on_a_private_endpoint():
    """The broken regex ``example-saas\\.test$`` (no leading anchor) must still fire.

    It accepts ``https://canario<hex>example-saas.test``: no DNS zone covers that
    name (a ``*.example-saas.test`` wildcard does not match it — there is no dot
    before the registrable domain), so only a loose ``endswith`` reflects it, and an
    attacker can register a domain shaped like it. The control without credentials is
    refused — the endpoint is private — so the finding is ``high``. The payload pins
    the registrable-domain form: the old code stopped at the full-host shape first.
    """

    def target(sent: Any) -> Any:
        if isinstance(sent.payload, list):  # the private-data control
            return response(401, "", {})
        origin = _canary_of(sent)
        if not origin:
            return response(200, "private dashboard", {})
        host = origin.partition("://")[2].partition("/")[0]
        if re.search(r"example-saas\.test$", host):  # the broken, unanchored regex
            return response(200, "private dashboard", acao(origin, **{"Access-Control-Allow-Credentials": "true"}))
        return response(200, "", {})

    detector, replayer = _run(target, check_trusted_suffix=False)

    findings = await _scan(detector, session_flow())

    assert [finding.technique for finding in findings] == ["cors-untrusted-domain"]
    assert findings[0].severity == "high"
    assert findings[0].extra["private_data_control"] == "rejected"
    authority = findings[0].payload.partition("://")[2]
    assert re.fullmatch(r"canario[0-9a-f]{8}example-saas\.test", authority)


# --- Acceptance is 2xx only (design D2 rule 1) ------------------------------------


@pytest.mark.asyncio
async def test_a_redirect_that_reflects_the_canary_publishes_nothing():
    """A ``3xx`` proves nothing: the browser follows the redirect.

    The control without ``Origin`` is accepted, so the endpoint is probed — but the
    reflection probe answers ``302`` with an ``ACAO`` that reflects the canary. That
    is not an acceptance: the ``ACAO`` that decides is the one of the final response,
    so nothing is published.
    """

    def target(sent: Any) -> Any:
        origin = _canary_of(sent)
        if not origin:
            return response(200, "", {})
        return response(302, "", acao(origin))

    detector, replayer = _run(target)

    findings = await _scan(detector, make_flow())

    # C0 accepted, P1 sent (and repeated by the other techniques' path), nothing published.
    assert findings == []
    assert detector.requests_sent > 0


# --- The probe memory is emptied by on_load ----------------------------------------


@pytest.mark.asyncio
async def test_a_reload_probes_every_endpoint_again(config_dir):
    """``on_load`` empties the memory: a previously seen endpoint is probed again."""
    del config_dir

    def target(sent: Any) -> Any:
        origin = _canary_of(sent)
        if not origin:
            return response(200, "", {})
        return response(200, "", acao(origin))

    plugin = CorsPlugin()
    await plugin.on_load()

    def wire() -> FakeReplayer:
        replayer = FakeReplayer(target)
        plugin._replayer = replayer  # noqa: SLF001 - the plugin's own seam, as on_load sets it
        plugin._detector = CorsDetector(  # noqa: SLF001
            replayer, config=plugin._in_force(), probes=plugin.probes  # noqa: SLF001
        )
        return replayer

    replayer = wire()
    flow = make_flow()

    first = [finding async for finding in plugin.on_flow(flow)]
    assert len(first) == 1
    assert len(plugin.probes) == 1

    await plugin.on_load()

    assert len(plugin.probes) == 0
    replayer = wire()
    second = [finding async for finding in plugin.on_flow(flow)]
    assert len(second) == 1
    assert len(replayer.calls) == 3
    await plugin.on_unload()
