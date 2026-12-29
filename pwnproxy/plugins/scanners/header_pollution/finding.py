"""The ``Finding`` s one header run becomes.

Both go out through the core's normal pipeline - ``yield`` from ``on_flow`` - so this
module knows nothing about storage, the API or the UI. Their shape is fixed:

* **header pollution**: ``scanner="header-pollution"``, ``technique="header-pollution"``,
  ``severity="low"``, ``confidence="inferred"`` and never more; ``param_name`` is the
  header and ``param_location`` is ``"header"``;
* **cache poisoning**: ``technique="web-cache-poisoning"``, ``severity="medium"`` and
  ``confidence="inferred"`` when two identical replays diverged the same way twice;
  ``severity="low"`` and ``confidence="tentative"`` when the second pair did not repeat
  it (a weak signal is published only as ``tentative``). There is no parameter to name
  in this case, so ``param_name`` says ``(cache key)`` - inventing a header name would
  mislead the triage (see ``messages_header.CACHE_KEY_NAME``);
* ``payload`` and ``evidence`` are words about **our** marker and about what changed; the
  captured header value is redacted and no captured request is reproduced;
* ``request_data`` is left empty on purpose: the replay carries the operator's own
  ``Cookie``/``Authorization`` and the product does not persist credentials in a finding.
"""

from __future__ import annotations

from pwnproxy.plugins.scanners.header_pollution import PLUGIN_NAME
from pwnproxy.plugins.scanners.header_pollution.cache import CacheDivergence
from pwnproxy.plugins.scanners.header_pollution.messages_header import (
    CACHE_KEY_NAME,
    WINNER_LAST_VALUE,
    WINNER_NOT_OBSERVABLE,
    body_changed,
    cache_evidence,
    cache_headers_seen,
    cache_not_repeated,
    duplicated_header,
    evidence,
    identical_replay,
    marker_in_body,
    marker_in_headers,
    status_changed,
)
from pwnproxy.shared.models import Flow
from pwnproxy.shared.scan.finding import Finding
from pwnproxy.shared.scan.pollution.observation import WINNER_SECOND, Differential

#: Technique of a duplicated header that changed the response.
HEADER_TECHNIQUE = "header-pollution"

#: Technique of two different answers to the same request behind a cache.
CACHE_TECHNIQUE = "web-cache-poisoning"

#: Where a header finding points: the header of the captured request.
PARAM_LOCATION = "header"

#: Severity and confidence of a deterministic header differential.
HEADER_SEVERITY = "low"
HEADER_CONFIDENCE = "inferred"

#: Severity and confidence of a cache divergence that repeated.
CACHE_SEVERITY = "medium"
CACHE_CONFIDENCE = "inferred"

#: Severity and confidence of a cache divergence that did **not** repeat (a weak signal).
CACHE_WEAK_SEVERITY = "low"
CACHE_WEAK_CONFIDENCE = "tentative"


def build_header_finding(
    flow: Flow, header: str, marker: str, differential: Differential
) -> Finding:
    """Assemble the finding of one confirmed header differential.

    Args:
        flow: Captured flow the header belongs to (URL and method are taken from it).
        header: The duplicated header, spelled as the operator configured it.
        marker: The marker of the probe round (ours, not the target's data).
        differential: The confirmed difference between control and probe.

    Returns:
        The ``Finding`` for the core to store, emit and triage.
    """
    winner = (
        WINNER_LAST_VALUE
        if differential.winner == WINNER_SECOND
        else WINNER_NOT_OBSERVABLE
    )
    return Finding(
        scanner=PLUGIN_NAME,
        url=flow.url,
        method=flow.method.upper(),
        param_name=header,
        param_location=PARAM_LOCATION,
        technique=HEADER_TECHNIQUE,
        severity=HEADER_SEVERITY,
        confidence=HEADER_CONFIDENCE,
        payload=duplicated_header(header, marker),
        evidence=evidence(header, winner, _observations(marker, differential)),
    )


def build_cache_finding(flow: Flow, divergence: CacheDivergence, *, repeated: bool) -> Finding:
    """Assemble the finding of one cache divergence.

    Args:
        flow: Captured flow whose identical replays diverged.
        divergence: The two answers and their cache headers.
        repeated: Whether a second identical pair diverged the same way. ``False`` makes
            the finding a weak signal (``tentative``/``low``), never a confirmed one.

    Returns:
        The ``Finding`` for the core to store, emit and triage.
    """
    headers = cache_headers_seen(
        divergence.first.age,
        divergence.first.x_cache,
        divergence.first.via,
        *divergence.first.status_cache_headers,
    )
    observations = _cache_observations(divergence)
    evidence_text = cache_evidence(observations, headers)
    if not repeated:
        evidence_text = f"{evidence_text} {cache_not_repeated(headers)}"
    return Finding(
        scanner=PLUGIN_NAME,
        url=flow.url,
        method=flow.method.upper(),
        param_name=CACHE_KEY_NAME,
        param_location=PARAM_LOCATION,
        technique=CACHE_TECHNIQUE,
        severity=CACHE_SEVERITY if repeated else CACHE_WEAK_SEVERITY,
        confidence=CACHE_CONFIDENCE if repeated else CACHE_WEAK_CONFIDENCE,
        payload=identical_replay(),
        evidence=evidence_text,
    )


def _observations(marker: str, differential: Differential) -> list[str]:
    """The fine-grained observations of a header differential, in a stable order."""
    observations: list[str] = []
    if differential.status_changed:
        observations.append(status_changed(differential.control.status, differential.probe.status))
    if differential.body_changed:
        observations.append(body_changed())
    if differential.probe.marker_in_body:
        observations.append(marker_in_body(marker))
    if differential.probe.marker_in_headers:
        observations.append(marker_in_headers(marker))
    return observations


def _cache_observations(divergence: CacheDivergence) -> list[str]:
    """The fine-grained observations of a cache divergence, in a stable order."""
    observations: list[str] = []
    if divergence.status_changed:
        observations.append(status_changed(divergence.first.status, divergence.second.status))
    if divergence.body_changed:
        observations.append(body_changed())
    return observations
