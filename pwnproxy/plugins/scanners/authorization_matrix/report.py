"""The session's closing report: what was seen, concluded and refused.

The live matrix has no job to print a summary at the end of, so this is where the
operator gets an explicit answer to "did it find anything?" - zero findings are
**stated**, never implied by silence.

The log line is the session's console: ``messages_matrix.matrix_summary`` with the
counters, and ``messages_matrix.methods_omitted_summary`` when state-changing
requests were refused. Neither carries an endpoint, a label or a credential: the
detail of a finding is in the finding, and the log has to stay safe to hand over.
"""

from __future__ import annotations

import logging

from pwnproxy.plugins.scanners.authorization_matrix import messages_matrix
from pwnproxy.plugins.scanners.authorization_matrix.gating import MethodGate
from pwnproxy.plugins.scanners.authorization_matrix.summary import MatrixSummary

logger = logging.getLogger(__name__)


def close_report(*, summary: MatrixSummary, gate: MethodGate) -> None:
    """Log the session summary and the refused requests.

    Args:
        summary: Counters of the plugin session.
        gate: Counter of the state-changing methods that were not sent.
    """
    counts = summary.as_dict()
    logger.info(
        messages_matrix.matrix_summary(
            flows_seen=counts["flows_seen"],
            flows_replayed=counts["flows_replayed"],
            cells=counts["cells"],
            findings=counts["findings"],
            degraded=counts["degraded"],
            verdicts=counts["by_verdict"],
            unknown_origin=counts["unknown_origin"],
            omitted=counts["omitted_requests"],
            host_skipped=counts["host_skipped"],
            expired=counts["expired"],
        )
    )
    omitted = gate.summary()
    if not omitted["total"]:
        return
    endpoints = omitted["endpoints"]
    logger.info(
        messages_matrix.methods_omitted_summary(
            int(omitted["total"]),
            len(endpoints) if isinstance(endpoints, list) else 0,
        )
    )
