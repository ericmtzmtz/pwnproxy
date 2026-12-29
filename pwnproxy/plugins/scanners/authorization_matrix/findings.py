"""Turn a confirmed cell into the one ``Finding`` the core persists.

The product emits findings through the plugin contract - ``yield Finding`` from
``on_flow`` - and the core does the rest: it stores the row in the session's results
database, emits the live event and runs its automatic triage. Nothing here writes a
database or publishes on the bus.

What a finding carries:

* ``scanner="authorization-matrix"`` and ``technique="bola"`` (the object of
  identity A was reached) or ``"bfla"`` (a function the attacker's role should not
  reach);
* ``param_name``/``param_location`` describing the object, with ``"path"`` when the
  identifier lives in a path segment (an extension of the core's
  ``query|body|cookie|header`` that the core stores as free text);
* ``confidence="confirmed"``: only a seeded marker promotes a cell to a finding;
* ``severity``: the M3 impact score mapped to a band
  (``pwnproxy.shared.scan.impact``);
* ``evidence``: one legible line with labels, statuses and counts - never a
  credential, never the marker value;
* ``extra["pro"]``: the versioned breakdown of the cell (``schema`` 2), so a new
  field never breaks a consumer that reads the old ones. Its ``pii`` block holds the
  masked classification of the attacker's response and its ``severity`` block holds
  the four factors, the score and the rule version;
* ``extra["dedup_key"]``: the cell's stable discriminator for the core's fingerprint
  (see :func:`cell_dedup_key`). The core keeps one row per logical finding - scanner,
  method, normalized URL, parameter, location, technique and this key - and every
  cell of the same endpoint shares all the rest, so without it two cells of one
  endpoint would be merged into a single finding;
* ``request_data``: the replayed request with the credential headers **removed**, so
  the finding is safe to export and the report draft can still show what was asked.

Nothing raw comes out of the response: ``shared/scan/impact/pii.py`` returns counts
and masked renderings only, so no personal data value can reach a finding or the log
from here.
"""

from __future__ import annotations

import json
from typing import Any

from pwnproxy.plugins.scanners.authorization_matrix import PLUGIN_NAME, messages_matrix
from pwnproxy.plugins.scanners.authorization_matrix.identities.models import TestIdentity
from pwnproxy.plugins.scanners.authorization_matrix.replay.identity_replayer import (
    without_credentials,
)
from pwnproxy.plugins.scanners.authorization_matrix.verdicts import CellVerdict
from pwnproxy.shared.models import Flow
from pwnproxy.shared.scan.finding import Finding
from pwnproxy.shared.scan.impact import PiiReport, assess, detect
from pwnproxy.shared.scan.params import InjectionPoint

#: Plugin name the core stores in ``Finding.scanner``.
SCANNER_NAME = PLUGIN_NAME

#: Version of the ``extra["pro"]`` schema: 2 added ``pii`` and the scored severity.
PRO_SCHEMA_VERSION = 2

#: Technique when the flow carries an object identifier in its path.
TECHNIQUE_BOLA = "bola"

#: Technique when the access is at function level (no object identifier).
TECHNIQUE_BFLA = "bfla"

#: Where the object identifier lives when the flow has one.
PATH_LOCATION = "path"

#: Prefix of the per-cell key the core's fingerprint reads. It is not meant for reading
#: (the core hashes it): its only job is to be equal for the same cell and different
#: between cells.
CELL_DEDUP_PREFIX = "cell:"


def technique_for(object_value: str) -> str:
    """``bola`` when the flow names an object, ``bfla`` when it names a function."""
    return TECHNIQUE_BOLA if object_value else TECHNIQUE_BFLA


def cell_dedup_key(origin: TestIdentity, attacker: TestIdentity) -> str:
    """Discriminator of one matrix cell for the core's finding fingerprint.

    A cell is the pair ``(flow, A->B)``: the request captured with ``origin``'s
    credentials, replayed with ``attacker``'s. Two cells of the same endpoint share
    everything the core's fingerprint reads - scanner, method, URL, parameter name
    and location, technique - so this key is the only thing that keeps them two
    findings instead of one merged row.

    It carries the two **labels** - the identity reference the evidence and the
    report already use - and nothing else: no credential, no seeded marker, no
    status, no object value, no score, nothing that changes between runs. Labels are
    immutable once the identity exists, so the same cell always yields the same key (a
    repeat bumps ``occurrences`` on that row) and two different cells never do. The
    origin is part of it on purpose: the same flow re-captured by another identity is
    another cell, because the baseline its evidence names is another one.

    The labels go in as a JSON array - ``cell:["ana", "bia"]`` - instead of a joined
    string: labels are free text, and a separator a label could contain would let two
    different cells produce the same key.

    Args:
        origin: Identity whose captured flow is replayed (A).
        attacker: Identity whose credentials are used for the replay (B).

    Returns:
        ``cell:`` followed by the canonical JSON array of both labels.
    """
    return f"{CELL_DEDUP_PREFIX}{json.dumps([origin.label, attacker.label], ensure_ascii=False)}"


def request_data(point: InjectionPoint) -> dict[str, Any]:
    """The replayed request, with the credential headers removed.

    Args:
        point: Point built for the attacker identity (its headers already carry
            that identity's credentials).

    Returns:
        Method, URL and the non-credential headers, plus the body as text.
    """
    return {
        "method": point.method.upper(),
        "url": point.url,
        "headers": without_credentials(dict(point.original_headers)),
        "body": point.original_body,
    }


def build_finding(
    *,
    flow: Flow,
    point: InjectionPoint,
    verdict: CellVerdict,
    technique: str,
    endpoint: str,
    origin: TestIdentity,
    attacker: TestIdentity,
    baseline_status: int,
    attacker_status: int,
    attacker_body: bytes,
    environment: str,
    plugin_version: str,
    refresh: str = "none",
    mutating: bool = False,
) -> Finding:
    """Build the single finding a confirmed cell emits.

    Args:
        flow: Captured flow of the origin identity.
        point: Replay point (method, URL, headers with the attacker credentials).
        verdict: Confirmed cell verdict (``verdict == "leak"``).
        technique: ``bola`` or ``bfla``.
        endpoint: Normalised endpoint of the flow.
        origin: Identity the flow was captured with.
        attacker: Identity that reached the data.
        baseline_status: Status the origin identity received when captured.
        attacker_status: Status the attacker identity received on the replay.
        attacker_body: Body the attacker received; classified for PII here and
            never stored, printed or logged.
        environment: ``prod``/``staging``/``dev``/``unknown`` from the settings.
        plugin_version: Version of this plugin.
        refresh: What the cell did with the attacker's credential (``none`` or
            ``refreshed``); it moves the exploitation-ease factor.
        mutating: Always ``False`` in live mode (only safe methods are replayed);
            carried so the report draft can mark it when batch mode exists.

    Returns:
        A ``Finding`` ready to ``yield``: the core persists it, emits the event and
        runs its triage. ``extra["dedup_key"]`` (:func:`cell_dedup_key`) tells the
        core's fingerprint that this cell is its own logical finding, so the other
        cells of the same endpoint are stored as separate rows.
    """
    difference = verdict.diff
    body_format = difference.body_format if difference is not None else "text"
    report = detect(attacker_body)
    assessment = assess(
        object_value=point.name,
        confidence=verdict.confidence,
        refresh=refresh,
        report=report,
        environment=environment,
    )
    evidence = messages_matrix.matrix_evidence(
        endpoint=endpoint,
        method=flow.method.upper(),
        origin_label=origin.label,
        attacker_label=attacker.label,
        attacker_status=attacker_status,
        baseline_status=baseline_status,
        markers_matched=verdict.markers_matched,
        markers_checked=verdict.markers_checked,
        body_format=body_format,
        body_bytes=len(attacker_body),
    )
    return Finding(
        scanner=SCANNER_NAME,
        url=flow.url,
        method=flow.method.upper(),
        param_name=point.name,
        param_location=PATH_LOCATION,
        technique=technique,
        severity=assessment.severity,
        confidence=verdict.confidence,
        payload="",
        evidence=evidence,
        extra={
            "pro": pro_detail(
                verdict=verdict,
                technique=technique,
                endpoint=endpoint,
                object_value=point.name,
                origin=origin,
                attacker=attacker,
                baseline_status=baseline_status,
                attacker_status=attacker_status,
                attacker_body_bytes=len(attacker_body),
                environment=environment,
                plugin_version=plugin_version,
                report=report,
                severity=assessment.breakdown,
                mutating=mutating,
            ),
            # The core's contract (not part of the ``pro`` schema): one matrix cell is
            # one logical finding. Labels only, so it is stable across runs and safe to
            # store next to the evidence.
            "dedup_key": cell_dedup_key(origin, attacker),
        },
        request_data=request_data(point),
    )


def pro_detail(
    *,
    verdict: CellVerdict,
    technique: str,
    endpoint: str,
    object_value: str,
    origin: TestIdentity,
    attacker: TestIdentity,
    baseline_status: int,
    attacker_status: int,
    attacker_body_bytes: int,
    environment: str,
    plugin_version: str,
    report: PiiReport,
    severity: dict[str, Any],
    mutating: bool,
) -> dict[str, Any]:
    """The versioned cell breakdown under ``Finding.extra["pro"]``."""
    difference = verdict.diff
    return {
        "schema": PRO_SCHEMA_VERSION,
        "plugin_version": plugin_version,
        "verdict": verdict.verdict,
        "confidence": verdict.confidence,
        "kind": verdict.kind,
        "technique": technique,
        "endpoint": endpoint,
        "origin": _identity_detail(origin),
        "attacker": _identity_detail(attacker),
        "object": {"value": object_value, "location": PATH_LOCATION},
        "markers": {"checked": verdict.markers_checked, "matched": verdict.markers_matched},
        "diff": difference.as_dict() if difference is not None else {"format": "text"},
        "response": {
            "baseline_status": baseline_status,
            "attacker_status": attacker_status,
            "attacker_body_bytes": attacker_body_bytes,
        },
        "pii": report.as_dict(),
        "severity": severity,
        "environment": environment,
        "mutating": mutating,
    }


def _identity_detail(identity: TestIdentity) -> dict[str, Any]:
    """Label-level identity detail: no credential can appear here."""
    return {
        "label": identity.label,
        "role_note": identity.role_note,
        "anonymous": identity.is_anonymous,
    }
