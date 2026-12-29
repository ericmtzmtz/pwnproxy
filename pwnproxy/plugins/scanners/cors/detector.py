"""The CORS detector: the controls, the four techniques and the budget.

For every endpoint the detector replays the captured request through the core's
replayer, changing only the ``Origin`` header, in this order: **C0** (no ``Origin``;
not ``2xx`` and the endpoint is not probed), **P1** (a fresh random canary origin),
**the repeat** (``depth=standard``: the accepted probe with a fresh canary, published
only when the acceptance reproduces), the reflection path (when P1 is accepted the
scan ends - the other techniques would add noise) and **the other techniques**
(``null``, trusted suffix, untrusted domain, each with its repeat; the private-data
control runs for whatever would be ``high``).

Limits: only ``GET``/``HEAD`` are ever replayed, static resources are skipped, and
one probe-memory key per endpoint - marked only after an accepted C0, so a rejected
control never spends the endpoint. ``max_requests_per_flow`` cuts the scan short:
only fully verified techniques are published, the half-done ones go to the log.
"""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from typing import Protocol

import httpx

from pwnproxy.plugins.scanners.cors.config import CorsConfig
from pwnproxy.plugins.scanners.cors.finding import build_finding
from pwnproxy.plugins.scanners.cors.messages_cors import (
    Observed,
    accepted_but_not_published,
    baseline_rejected,
    budget_exhausted,
    endpoint_already_probed,
    private_control_not_run,
    private_control_result,
    public_answer_not_published,
    static_null_discards_null_origin,
    static_resource_not_probed,
    technique_not_deterministic,
    unsafe_method,
)
from pwnproxy.plugins.scanners.cors.origins import (
    NULL_ORIGIN,
    canary_origin,
    canary_subdomain,
    is_literal_ip,
    untrusted_domain_origins,
)
from pwnproxy.plugins.scanners.cors.plan import set_header_payload, unchanged_payload
from pwnproxy.plugins.scanners.cors.private_control import (
    capture_has_credentials,
    control_payload,
    control_result,
    control_runs,
)
from pwnproxy.plugins.scanners.cors.probes import BudgetReached, ProbeBudget, ProbeResult
from pwnproxy.plugins.scanners.cors.replayer import point_for_flow
from pwnproxy.plugins.scanners.cors.safety import SAFE_METHODS, is_static_resource
from pwnproxy.plugins.scanners.cors.verdict import (
    PRIVATE_CONTROL_NOT_RUN,
    acao_is_static_null,
    allows_credentials,
    base_severity,
    is_accepted,
    severity_for,
)
from pwnproxy.shared.models import Flow
from pwnproxy.shared.scan.finding import Finding
from pwnproxy.shared.scan.params import InjectionPoint
from pwnproxy.shared.scan.probe_memory import ProbeMemory, probe_key
from pwnproxy.shared.scan.run_depth import runs_as
from pwnproxy.shared.scan.urls import netloc_of, path_of

logger = logging.getLogger(__name__)

#: The response header the reflection is read from.
ACAO_HEADER = "Access-Control-Allow-Origin"


class ReplayClient(Protocol):
    """The slice of the replayer this detector uses (the real one and the fake)."""

    async def replay(self, point: InjectionPoint, payload: str) -> httpx.Response | None: ...


class CorsDetector:
    """One plugin instance's detector; ``probes`` is its memory, owned by the plugin.

    The plugin passes the same :class:`ProbeMemory` across a settings write, so
    changing ``depth`` does not re-probe endpoints already tried.
    """

    def __init__(
        self,
        replayer: ReplayClient,
        *,
        config: CorsConfig | None = None,
        probes: ProbeMemory | None = None,
    ) -> None:
        """Create the detector; ``probes`` is the plugin's memory.

        Args:
            replayer: The core replayer (or a fake in the unit tests).
            config: The run configuration; the documented defaults when omitted.
            probes: Memory of the probes already tried; a fresh, empty one when omitted.
        """
        self._replayer = replayer
        self._config = config or CorsConfig()
        self._budget = ProbeBudget(self._config.max_requests_per_flow)
        self._probes = probes if probes is not None else ProbeMemory()
        self._capped = False

    @property
    def requests_sent(self) -> int:
        """Replays sent for the flow being scanned."""
        return self._budget.sent

    @property
    def capped(self) -> bool:
        """Whether the flow's request budget cut this scan short (glass-box coverage)."""
        return self._capped

    @property
    def probes(self) -> ProbeMemory:
        """The probes this detector already tried (the plugin's memory)."""
        return self._probes

    @property
    def max_requests_per_flow(self) -> int:
        """Replays this detector may send for one flow."""
        return self._config.max_requests_per_flow

    def skip_reason(self, flow: Flow) -> str | None:
        """Why this flow sends nothing, in words, or ``None`` when it will run: the
        method, the static resource, or the endpoint already probed.
        """
        method = flow.method.upper()
        if method not in SAFE_METHODS:
            return unsafe_method(method)
        path = path_of(flow.url)
        if is_static_resource(path):
            return static_resource_not_probed(path)
        if probe_key(flow.url, method, "cors") in self._probes:
            return endpoint_already_probed()
        return None

    async def scan(self, flow: Flow) -> AsyncIterator[Finding]:
        """Test the endpoint of ``flow`` and yield one ``Finding`` per proven acceptance."""
        self._budget.reset()
        self._capped = False
        method = flow.method.upper()
        if method not in SAFE_METHODS:
            logger.info("%s", unsafe_method(method))
            return
        path = path_of(flow.url)
        if is_static_resource(path):
            logger.info("%s", static_resource_not_probed(path))
            return
        if probe_key(flow.url, method, "cors") in self._probes:
            return
        try:
            for finding in await self._scan_endpoint(flow):
                yield finding
        except BudgetReached:
            self._capped = True  # the flow's budget cut the remaining techniques
            logger.info("%s", budget_exhausted(self.max_requests_per_flow))

    async def _scan_endpoint(self, flow: Flow) -> list[Finding]:
        """Run the controls and the techniques of one endpoint, in order."""
        # C0: the control with no Origin at all - the gate of the endpoint.
        c0, _ = await self._send(flow, None)
        if not is_accepted(c0.status):
            logger.info("%s", baseline_rejected(c0.status))
            return []
        # The endpoint is now probed: mark it so a repeated flow spends nothing.
        self._probes.add(probe_key(flow.url, flow.method.upper(), "cors"))
        # The static-null rule: C0 already returning ACAO: null means a fixed header.
        if acao_is_static_null(c0.acao):
            logger.info("%s", static_null_discards_null_origin())
        # P1: a fresh random canary on a TLD that does not exist.
        p1_origin = canary_origin()
        p1, p1_body = await self._send(flow, p1_origin)
        if not p1.reflected_as(p1_origin):
            return await self._other_techniques(flow, c0)
        # The repeat proves the server reflects *any* origin, not this one.
        repeat_origin = canary_origin()
        repeat, _ = await self._send(flow, repeat_origin)
        if not repeat.reflected_as(repeat_origin):
            logger.info("%s", technique_not_deterministic("cors-origin-reflected"))
            return []
        # The reflection path ends here: null, suffix and domain would add noise.
        published = await self._publish(flow, "cors-origin-reflected", p1, p1_origin, c0, p1_body)
        return [published] if published is not None else []

    async def _other_techniques(self, flow: Flow, c0: ProbeResult) -> list[Finding]:
        """``null``, trusted suffix and untrusted domain, each with its own repeat."""
        findings: list[Finding] = []
        if self._config.check_null_origin and not acao_is_static_null(c0.acao):
            finding = await self._technique(flow, "cors-null-origin", NULL_ORIGIN, c0)
            if finding is not None:
                findings.append(finding)
        host = netloc_of(flow.url).partition(":")[0]
        if not host or is_literal_ip(host):
            return findings
        if self._config.check_trusted_suffix:
            finding = await self._technique(
                flow, "cors-trusted-suffix", canary_subdomain(host), c0
            )
            if finding is not None:
                findings.append(finding)
        if self._config.check_untrusted_domain:
            for origin in untrusted_domain_origins(host):
                finding = await self._technique(flow, "cors-untrusted-domain", origin, c0)
                if finding is not None:
                    findings.append(finding)
                    break  # stop at the first accepted shape
        return findings

    async def _technique(
        self, flow: Flow, technique: str, origin: str, c0: ProbeResult
    ) -> Finding | None:
        """Probe one origin and publish it when the acceptance reproduces."""
        probe, probe_body = await self._send(flow, origin)
        if not probe.reflected_as(origin):
            return None
        if base_severity(technique, probe.acac) is None:
            # The matrix says this technique never publishes in this state (the
            # trusted suffix without the credentials flag): spend no repeat on it.
            logger.info("%s", accepted_but_not_published(technique))
            return None
        if runs_as(self._config.depth) != "fast":
            repeat, _ = await self._send(flow, origin)
            if not repeat.reflected_as(origin):
                logger.info("%s", technique_not_deterministic(technique))
                return None
        return await self._publish(flow, technique, probe, origin, c0, probe_body)

    async def _publish(
        self, flow: Flow, technique: str, probe: ProbeResult, origin: str, c0: ProbeResult,
        base_body: bytes | None,
    ) -> Finding | None:
        """Assemble the finding of one accepted technique.

        Returns ``None`` when the verdict publishes nothing: the private-data
        control confirmed the anonymous answer is public (the same body or a
        redirect - no authenticated data to exfiltrate cross-origin), so the log
        says why and no ``Finding`` is yielded.
        """
        has_credentials = capture_has_credentials(flow)
        private_result = await self._private_control(flow, technique, probe, origin, base_body)
        severity = severity_for(
            technique,
            acac=probe.acac,
            capture_has_credentials=has_credentials,
            private_control=private_result,
        )
        if severity is None:
            logger.info("%s", public_answer_not_published(private_result))
            return None
        return build_finding(
            flow,
            Observed(
                technique=technique,
                severity=severity,
                origin_sent=origin,
                acao=probe.acao,
                acac=probe.acac,
                c0=c0.status,
                private_control=private_result,
                capture_has_credentials=has_credentials,
            ),
        )

    async def _private_control(
        self, flow: Flow, technique: str, probe: ProbeResult, origin: str, base_body: bytes | None
    ) -> str:
        """The private-data control: one replay without credentials.

        Runs only when the capture carried credentials, the depth is ``standard``
        and the base cell is ``high``; the payload fixes the accepted origin
        and drops every credential header in one request.
        """
        base = base_severity(technique, probe.acac)
        if not control_runs(runs_as(self._config.depth), capture_has_credentials(flow), base):
            logger.info("%s", private_control_not_run())
            return PRIVATE_CONTROL_NOT_RUN
        self._budget.spend()
        response = await self._replayer.replay(point_for_flow(flow, origin), control_payload(origin))
        result = control_result(response, base_body)
        logger.info("%s", private_control_result(result))
        return result

    async def _send(self, flow: Flow, origin: str | None) -> tuple[ProbeResult, bytes | None]:
        """One planned replay within the budget, summarised as a :class:`ProbeResult`.

        ``origin`` ``None`` sends the control without an ``Origin`` header; the body
        comes back because the private-data control compares it with the session
        probe's. ``BudgetReached`` at the flow's ceiling.
        """
        self._budget.spend()
        payload = unchanged_payload() if origin is None else set_header_payload("Origin", origin)
        response = await self._replayer.replay(point_for_flow(flow, origin or ""), payload)
        if response is None:
            return ProbeResult(None, None, False), None
        probe = ProbeResult(
            response.status_code, response.headers.get(ACAO_HEADER), allows_credentials(response.headers)
        )
        return probe, response.content
