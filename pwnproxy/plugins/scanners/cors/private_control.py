"""The private-data control: when it runs and what its result means.

A ``high`` says "any site can read this user's authenticated response" - true only
when the response *needs* the session. Before publishing a ``high`` the detector
repeats the accepted probe **without** the credential headers; this module owns
that decision and the comparison, as pure functions:

* **when it runs** - the captured request carried credentials, the depth is
  ``standard`` and the verdict was going to be ``high``;
* **the request** - one payload with the accepted origin fixed by ``set-header``
  and one ``drop-header`` per name of
  :data:`~pwnproxy.plugins.scanners.cors.replayer.CREDENTIAL_STRIP_HEADERS`. The
  detector sends it - the single-send-path guard keeps the replay in the detector -
  so nothing here touches the replayer, the network or the log;
* **the result** - ``rejected`` when the answer is ``4xx``/``5xx`` (the endpoint
  needs the session, the ``high`` is justified); ``redirect`` when the anonymous
  baseline is a ``3xx`` redirect (a public redirect has no private body - no
  finding); ``same_body`` when the ``2xx`` body is equivalent to the session
  probe's - the same bytes, the same hash, or a length within +-10 % (the answer is
  public - no finding); ``other_body`` otherwise (the ``high`` stands); and
  ``inconclusive`` when the send produced no response at all (the finding is
  published one level lower, for prudence). An empty session body proves nothing.

The results are the strings of :mod:`pwnproxy.plugins.scanners.cors.verdict`.
"""

from __future__ import annotations

import httpx

from pwnproxy.plugins.scanners.cors.config import DEFAULT_DEPTH
from pwnproxy.plugins.scanners.cors.plan import DropHeader, SetHeader, plan_payload
from pwnproxy.plugins.scanners.cors.replayer import CREDENTIAL_STRIP_HEADERS
from pwnproxy.plugins.scanners.cors.verdict import (
    PRIVATE_CONTROL_INCONCLUSIVE,
    PRIVATE_CONTROL_OTHER_BODY,
    PRIVATE_CONTROL_REDIRECT,
    PRIVATE_CONTROL_REJECTED,
    PRIVATE_CONTROL_SAME_BODY,
    is_accepted,
)
from pwnproxy.shared.models import Flow

#: The length tolerance of the body comparison: +-10 % of the session body.
BODY_LENGTH_TOLERANCE = 0.10


def capture_has_credentials(flow: Flow) -> bool:
    """Whether the captured request carried any credential header.

    An anonymous flow cannot sustain a ``high``: the ceiling is ``medium``.
    """
    captured = {key.lower() for key in flow.request_headers}
    return any(header.lower() in captured for header in CREDENTIAL_STRIP_HEADERS)


def control_runs(depth: str, has_credentials: bool, base_severity: str | None) -> bool:
    """Whether the private-data control runs for a verdict.

    Args:
        depth: The configured depth; only ``standard`` runs the control.
        has_credentials: Whether the capture carried a session.
        base_severity: The base cell the verdict would have without the control
            (``None`` - a technique that never publishes - never runs it).

    Returns:
        ``True`` only for ``standard`` depth, a capture with credentials and a
        ``high`` base: the control costs one request and is only paid when the
        verdict was going to be ``high``.
    """
    return depth == DEFAULT_DEPTH and has_credentials and base_severity == "high"


def control_payload(origin: str) -> str:
    """The one-request payload of the control.

    The accepted origin is fixed with ``set-header`` and every credential header
    of :data:`CREDENTIAL_STRIP_HEADERS` is dropped with its own ``drop-header``,
    all in one JSON list: one request, no credentials on the wire.
    """
    plans: list = [SetHeader(name="Origin", value=origin)]
    plans.extend(DropHeader(name=name) for name in CREDENTIAL_STRIP_HEADERS)
    return plan_payload(plans)


def bodies_equivalent(base: bytes | None, other: bytes | None) -> bool:
    """Whether two bodies are equivalent for the control.

    Equivalent means the same bytes - the same hash - or a length within +-10 % of
    the session body. An empty session body proves nothing: it is never equal.
    """
    if not base:
        return False
    if base == other:
        return True
    if other is None:
        return False
    return abs(len(other) - len(base)) <= BODY_LENGTH_TOLERANCE * len(base)


def control_result(response: httpx.Response | None, base_body: bytes | None) -> str:
    """The result of one control answer against the session body.

    Args:
        response: The control's response, or ``None`` when the send produced none.
        base_body: The body the session probe got back.

    Returns:
        :data:`~pwnproxy.plugins.scanners.cors.verdict.PRIVATE_CONTROL_INCONCLUSIVE`
        when there was no response at all,
        :data:`~pwnproxy.plugins.scanners.cors.verdict.PRIVATE_CONTROL_REDIRECT` for
        a ``3xx`` (the anonymous baseline is a public redirect),
        :data:`~pwnproxy.plugins.scanners.cors.verdict.PRIVATE_CONTROL_REJECTED` for
        ``4xx``/``5xx`` (the endpoint needs the session),
        :data:`~pwnproxy.plugins.scanners.cors.verdict.PRIVATE_CONTROL_SAME_BODY` for
        an equivalent ``2xx`` body, and
        :data:`~pwnproxy.plugins.scanners.cors.verdict.PRIVATE_CONTROL_OTHER_BODY`
        otherwise.
    """
    if response is None:
        return PRIVATE_CONTROL_INCONCLUSIVE
    status = response.status_code
    if 300 <= status < 400:
        return PRIVATE_CONTROL_REDIRECT
    if not is_accepted(status):
        return PRIVATE_CONTROL_REJECTED
    if bodies_equivalent(base_body, response.content):
        return PRIVATE_CONTROL_SAME_BODY
    return PRIVATE_CONTROL_OTHER_BODY
