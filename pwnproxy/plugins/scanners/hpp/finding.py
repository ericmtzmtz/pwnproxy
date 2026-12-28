"""The ``Finding`` one deterministic HPP differential becomes.

The finding goes out through the core's normal pipeline - ``yield`` from ``on_flow`` -
so this module does not know about storage, the API or the UI. Its shape is fixed:

* ``scanner="hpp"``, ``technique="parameter-pollution"``;
* ``severity="low"`` and ``confidence="inferred"``, never more: a differential shows how
  the server resolves a duplicate parameter, not that anything exploitable happened. The
  finding must not promise a WAF bypass or a logic bypass; the human triage decides the
  impact;
* ``param_name``/``param_location`` are the real ones of the captured request;
* ``evidence`` is one legible line of **words** naming the parameter, which value won
  and what was observed, with the captured value redacted and no credential anywhere;
* ``request_data`` is left empty on purpose: the replayed request carries the
  operator's own ``Cookie``/``Authorization``, and the product does not persist
  credentials inside a finding.
"""

from __future__ import annotations

from pwnproxy.plugins.scanners.hpp import PLUGIN_NAME, TECHNIQUE
from pwnproxy.shared.models import Flow
from pwnproxy.shared.scan.finding import Finding
from pwnproxy.shared.scan.params import InjectionPoint
from pwnproxy.shared.scan.pollution import messages
from pwnproxy.shared.scan.pollution.observation import WINNER_SECOND, Differential

#: Severity of a differential: a low-confidence observation, not an exploit.
SEVERITY = "low"

#: Confidence of a deterministic differential: inferred, never confirmed.
CONFIDENCE = "inferred"


def evidence_for(point: InjectionPoint, marker: str, differential: Differential) -> str:
    """Build the ``evidence`` line of one finding.

    Args:
        point: The duplicated parameter (name and location are all that is used).
        marker: The random marker of the probe round (ours, not the target's data).
        differential: What changed between control and probe.

    Returns:
        A sentence in words; no captured value, no credential, no promise.
    """
    winner = (
        messages.WINNER_LAST_VALUE
        if differential.winner == WINNER_SECOND
        else messages.WINNER_NOT_OBSERVABLE
    )
    return messages.evidence(
        point.name, point.location, winner, _observations(marker, differential)
    )


def _observations(marker: str, differential: Differential) -> list[str]:
    """The fine-grained observations, in a stable order."""
    observations: list[str] = []
    if differential.status_changed:
        observations.append(
            messages.status_changed(differential.control.status, differential.probe.status)
        )
    if differential.body_changed:
        observations.append(messages.body_changed())
    if differential.probe.marker_in_body:
        observations.append(messages.marker_in_body(marker))
    if differential.probe.marker_in_headers:
        observations.append(messages.marker_in_headers(marker))
    return observations


def build_finding(
    flow: Flow, point: InjectionPoint, marker: str, differential: Differential
) -> Finding:
    """Assemble the finding the plugin yields.

    Args:
        flow: Captured flow the parameter belongs to (URL and method are taken from it).
        point: The parameter that was duplicated.
        marker: The marker of the probe round.
        differential: The confirmed difference.

    Returns:
        The ``Finding`` for the core to store, emit and triage.
    """
    return Finding(
        scanner=PLUGIN_NAME,
        url=flow.url,
        method=flow.method.upper(),
        param_name=point.name,
        param_location=point.location,
        technique=TECHNIQUE,
        severity=SEVERITY,
        confidence=CONFIDENCE,
        payload=messages.duplicated_parameter(point.name, marker),
        evidence=evidence_for(point, marker, differential),
    )
