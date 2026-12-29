"""The ``Finding`` one accepted technique becomes.

The finding goes out through the core's normal pipeline - ``yield`` from
``on_flow`` - so this module knows nothing about storage, the API or the UI. Its
shape:

* ``scanner="cors"``, ``param_name="Origin"``, ``param_location="header"`` and
  one of the four techniques of the scanner;
* ``payload`` is **the origin that was sent** - our own random canary, never a
  captured secret - so the report shows what was sent without inventing a value;
* ``severity`` comes from the matrix (``verdict.severity_for``) and ``confidence``
  is always ``inferred``: the misconfiguration is proven by observation, but what
  the endpoint returns decides the impact and a human triage decides that;
* ``evidence`` names the sent origin, the ``ACAO`` received, the
  ``Access-Control-Allow-Credentials`` flag, the control without ``Origin`` and
  the private-data control, plus **one reproduction line without credentials**
  (``curl -H 'Origin: <canary>' <url>``);
* ``extra`` carries the structured fields the report reads - ``origin_sent``,
  ``acao``, ``acac``, ``c0`` and ``private_data_control`` - and **no
  ``dedup_key``**: ``param_name`` + ``technique`` already separate the techniques
  and merging a repeated flow is the correct behaviour (``occurrences``);
* ``request_data`` stays empty: the replay carries the operator's own captured
  request, and the product never persists a credential or a response body inside
  a finding.
"""

from __future__ import annotations

from pwnproxy.plugins.scanners.cors import PLUGIN_NAME, TECHNIQUES
from pwnproxy.plugins.scanners.cors.messages_cors import Observed, evidence_line
from pwnproxy.shared.models import Flow
from pwnproxy.shared.scan.finding import Finding

#: Confidence of all four techniques: never ``confirmed``.
CONFIDENCE = "inferred"


def build_finding(flow: Flow, observed: Observed) -> Finding:
    """Assemble the finding of one accepted technique.

    Args:
        flow: Captured flow the probe replayed (URL and method come from it).
        observed: What the probe observed, with the severity already computed.

    Returns:
        The ``Finding`` for the core to store, emit and triage.

    Raises:
        ValueError: ``technique`` is not one of the four the scanner publishes.
    """
    if observed.technique not in TECHNIQUES:
        raise ValueError(f"unknown cors technique {observed.technique!r}")
    return Finding(
        scanner=PLUGIN_NAME,
        url=flow.url,
        method=flow.method.upper(),
        param_name="Origin",
        param_location="header",
        technique=observed.technique,
        severity=observed.severity,
        confidence=CONFIDENCE,
        payload=observed.origin_sent,
        evidence=evidence_line(flow.url, observed),
        extra={
            "origin_sent": observed.origin_sent,
            "acao": observed.acao,
            "acac": observed.acac,
            "c0": _c0_result(observed.c0),
            "private_data_control": observed.private_control,
        },
    )


def _c0_result(status: int | None) -> str:
    """The control-without-``Origin`` result as the report reads it."""
    return str(status) if status is not None else "no-response"
