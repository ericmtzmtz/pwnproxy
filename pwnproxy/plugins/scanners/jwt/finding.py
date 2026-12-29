"""The ``Finding`` one forged-token acceptance becomes.

The finding goes out through the core's normal pipeline - ``yield`` from ``on_flow`` -
so this module does not know about storage, the API or the UI. Its shape is fixed:

* ``scanner="jwt"`` and one of the four techniques;
* ``severity="high"`` for all four and ``confidence`` per technique: the weak secret
  is ``confirmed`` because the server's signature was **reproduced byte for byte** -
  no differential, an exact replay - and everything else is ``inferred``; nothing is
  ``critical`` because no other person's data is read here;
* ``param_name``/``param_location`` are the real ones of the slot;
* ``payload`` and ``evidence`` are words that never carry the token, its signature,
  the secret or the public key (the secret is named by its position in the embedded
  list, which travels inside the package);
* ``request_data`` stays empty on purpose: the replay carries the operator's own
  ``Cookie``/``Authorization`` and the product does not persist credentials inside a
  finding. No ``dedup_key`` either: ``param_name`` + ``technique`` already separate
  the slots, so a repeated flow merges and adds ``occurrences``.
"""

from __future__ import annotations

from pwnproxy.plugins.scanners.jwt import PLUGIN_NAME
from pwnproxy.plugins.scanners.jwt.messages_jwt import (
    SEVERITY,
    differential_evidence,
    slot_description,
    weak_secret_evidence,
)
from pwnproxy.plugins.scanners.jwt.tokens import TokenSlot
from pwnproxy.shared.models import Flow
from pwnproxy.shared.scan.finding import Finding

#: Confidence of each technique: everything inferred except the exact reproduction
#: of the weak-secret technique, which is confirmed.
CONFIDENCE = {
    "jwt-unsigned": "inferred",
    "jwt-signature-not-verified": "inferred",
    "jwt-weak-hmac-secret": "confirmed",
    "jwt-algorithm-confusion": "inferred",
}


def build_differential_finding(
    flow: Flow,
    slot: TokenSlot,
    technique: str,
    change: str,
    statuses: str,
) -> Finding:
    """Assemble the finding of an observed acceptance (the differential techniques).

    Args:
        flow: Captured flow the token belongs to (URL and method come from it).
        slot: The tested slot; name and location are all the finding takes from it.
        technique: One of :data:`CONFIDENCE`'s keys.
        change: What changed in the token, from :mod:`messages_jwt`.
        statuses: The four control/probe statuses, from :mod:`messages_jwt`.

    Returns:
        The ``Finding`` for the core to store, emit and triage.
    """
    evidence = differential_evidence(slot.location, slot.name, change, statuses)
    return Finding(
        scanner=PLUGIN_NAME,
        url=flow.url,
        method=flow.method.upper(),
        param_name=slot.name,
        param_location=slot.location,
        technique=technique,
        severity=SEVERITY,
        confidence=CONFIDENCE[technique],
        payload=change,
        evidence=evidence,
    )


def build_weak_secret_finding(flow: Flow, slot: TokenSlot, change: str) -> Finding:
    """Assemble the finding of a reproduced signature (the weak-secret technique).

    Args:
        flow: Captured flow the token belongs to.
        slot: The tested slot; the evidence names it, never the secret.
        change: The reproduction line naming ``entry N of M``, from messages.

    Returns:
        The ``Finding`` for the core to store, emit and triage.
    """
    return Finding(
        scanner=PLUGIN_NAME,
        url=flow.url,
        method=flow.method.upper(),
        param_name=slot.name,
        param_location=slot.location,
        technique="jwt-weak-hmac-secret",
        severity=SEVERITY,
        confidence=CONFIDENCE["jwt-weak-hmac-secret"],
        payload=change,
        evidence=weak_secret_evidence(slot.location, slot.name, change),
    )


def describe_slot(slot: TokenSlot) -> str:
    """The slot in words - re-exported for the detector's log lines."""
    return slot_description(slot.location, slot.name)
