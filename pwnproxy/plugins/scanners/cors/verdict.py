"""The verdict of one CORS probe: acceptance, ACAO comparison and severity.

Pure functions only - no network, no replayer, no logging: the detector reads the
response and asks these; the log lines of the static rule live in
:mod:`pwnproxy.plugins.scanners.cors.messages_cors`.

Three contracts:

* **Acceptance**: only ``2xx`` counts. A ``3xx`` proves nothing - the browser
  follows the redirect and the ``ACAO`` that decides is the one of the final
  response, so a ``302`` to the login exposes nothing - and a ``4xx``/``5xx`` does
  not either: the header may be set with nothing to read.
* **Comparison**: the ``ACAO`` is normalized to scheme + host + port, in lowercase
  and without a trailing slash, then compared exactly with the sent origin. The
  ``*`` wildcard never matches (browsers ignore it when the request uses
  credentials, and the wildcard alone steals nothing), ``null`` is compared
  literally, and a fixed header can never equal a random canary - which is why the
  static rule needs no extra check for reflection, only for its ``null`` case
  (:func:`acao_is_static_null`).
* **Severity** (tuned for bug bounty): the matrix below by technique and credentials
  flag, with the ``medium`` ceiling when the captured flow carried no session; the
  control results that prove a public anonymous answer
  (:data:`PUBLIC_CONTROL_RESULTS`) publish **nothing**; ``inconclusive`` drops the
  ``high`` one level without discarding; and ``cors-trusted-suffix`` is ``low``
  with credentials and never publishes without them. The detector decides **when**
  the control runs; this module only maps its result. Confidence is ``inferred``
  for all four techniques; it belongs to the finding, not to this module.
"""

from __future__ import annotations

from collections.abc import Mapping

from pwnproxy.plugins.scanners.cors.origins import NULL_ORIGIN

#: The response header that decides whether credentials may be sent.
ACAC_HEADER = "Access-Control-Allow-Credentials"

#: The private-data control did not run: fast depth, or the verdict was not going
#: to be high.
PRIVATE_CONTROL_NOT_RUN = "not_run"

#: Without the credential headers the endpoint rejected the request: the ``high``
#: stands.
PRIVATE_CONTROL_REJECTED = "rejected"

#: Without the credential headers the endpoint answered ``2xx`` with an equivalent
#: body (same hash, or a length within +-10 %): the answer is public, so no finding
#: is published (the bounty rule: nothing authenticated to exfiltrate).
PRIVATE_CONTROL_SAME_BODY = "same_body"

#: Without the credential headers the endpoint answered ``2xx`` with another body:
#: the ``high`` stands and the evidence says so, without sizes nor body.
PRIVATE_CONTROL_OTHER_BODY = "other_body"

#: Without the credential headers the endpoint answered a ``3xx`` redirect: the
#: anonymous baseline is a redirect, not a private body - no finding is published
#: (the bounty rule: a public redirect has no authenticated data to exfiltrate).
PRIVATE_CONTROL_REDIRECT = "redirect"

#: The control's send produced no response at all (the network failed): for prudence
#: the finding is published one level lower, but never discarded.
PRIVATE_CONTROL_INCONCLUSIVE = "inconclusive"

#: The control results that prove the anonymous answer is public: no finding.
PUBLIC_CONTROL_RESULTS = frozenset({PRIVATE_CONTROL_SAME_BODY, PRIVATE_CONTROL_REDIRECT})

#: Severity per technique and credentials flag (tuned for bug bounty).
#: ``None`` means the cell never produces a finding: trusting the target's own
#: subdomains without ``Access-Control-Allow-Credentials`` is a chain gadget with no
#: isolated impact, so ``cors-trusted-suffix`` is published ``low`` **only** with the
#: credentials flag (it needs an XSS or a takeover in another subdomain to matter).
#: The confidence of that matrix is ``inferred`` for all four techniques and belongs
#: to the finding, not to this module.
_SEVERITY_BY_TECHNIQUE: dict[str, dict[bool, str | None]] = {
    "cors-origin-reflected": {True: "high", False: "medium"},
    "cors-null-origin": {True: "high", False: "medium"},
    "cors-trusted-suffix": {True: "low", False: None},
    "cors-untrusted-domain": {True: "high", False: "medium"},
}


def is_accepted(status: int | None) -> bool:
    """Whether a response counts as accepted: only ``2xx``.

    Args:
        status: The status code of the response, or ``None`` when no response
            came back at all.

    Returns:
        ``True`` only for ``200..299``. A ``3xx`` does not count: the browser
        follows the redirect and the ``ACAO`` that decides is the one of the final
        response. A ``4xx``/``5xx`` does not count either: the header may be set
        with nothing to read. ``None`` is never accepted.
    """
    return status is not None and 200 <= status < 300


def normalize_origin(value: str) -> str:
    """An origin as scheme + host + port, in lowercase and without a trailing slash.

    The literal ``null`` - the origin a sandboxed iframe sends - is kept as itself
    and compared literally, never parsed. Anything that is not an origin (the ``*``
    wildcard, a value with a query or a fragment behind the authority) comes back
    stripped and lowered, so it can never equal a canary.

    No ``urllib``: the package imports no network module, and an origin carries
    nothing behind its authority except an optional slash, so the split is by hand.
    """
    text = value.strip()
    if not text:
        return ""
    if text.lower() == NULL_ORIGIN:
        return NULL_ORIGIN
    scheme, separator, rest = text.partition("://")
    if not separator:
        return text.lower()
    authority = rest.partition("/")[0]
    if "?" in authority or "#" in authority:
        return text.lower()
    return f"{scheme.lower()}://{authority.lower()}"


def acao_matches_sent_origin(acao: str | None, sent_origin: str) -> bool:
    """Whether the response's ``Access-Control-Allow-Origin`` is exactly ``sent_origin``.

    The comparison is exact after normalization: the ``*`` wildcard never matches, a
    port that differs is a different origin, and ``null`` is compared literally. A
    fixed header can never equal a random canary, which is the reflection half of the
    static rule.

    Args:
        acao: The raw header value, or ``None`` when the response carried none.
        sent_origin: The origin the probe sent - a canary, ``null`` or one of the
            third-party domain shapes of
            :mod:`pwnproxy.plugins.scanners.cors.origins`.
    """
    if acao is None:
        return False
    return normalize_origin(acao) == normalize_origin(sent_origin)


def allows_credentials(headers: Mapping[str, str]) -> bool:
    """Whether the response says ``Access-Control-Allow-Credentials: true``.

    Only the exact value ``true`` counts (case-insensitive, trimmed): absent,
    ``false``, ``1`` or ``yes`` all mean credentials are not allowed, which keeps
    the severity in the non-credentials column of the matrix. Header names are
    matched case-insensitively, as HTTP requires.

    Args:
        headers: The response headers (``httpx.Headers`` or any mapping).
    """
    for name, value in headers.items():
        if name.lower() == ACAC_HEADER.lower():
            return (value or "").strip().lower() == "true"
    return False


def acao_is_static_null(acao: str | None) -> bool:
    """Whether the control without ``Origin`` already came back with ``ACAO: null``.

    That is the ``null`` half of the static-header rule: a server that answers
    ``null`` without being asked has a fixed header, and a fixed header means there
    is no ``cors-null-origin`` to publish. The detector logs it
    (:func:`pwnproxy.plugins.scanners.cors.messages_cors.static_null_discards_null_origin`)
    and drops the technique.
    """
    return acao is not None and normalize_origin(acao) == NULL_ORIGIN


def base_severity(technique: str, acac: bool) -> str | None:
    """The matrix cell before any adjustment; ``None``: the technique never publishes.

    The detector reads this before repeating an accepted probe: a ``None`` cell
    (``cors-trusted-suffix`` without the credentials flag) spends no repeat and
    publishes nothing, because the verdict can only be "no finding".
    """
    return _SEVERITY_BY_TECHNIQUE[technique][acac]


def severity_for(
    technique: str,
    *,
    acac: bool,
    capture_has_credentials: bool,
    private_control: str = PRIVATE_CONTROL_NOT_RUN,
) -> str | None:
    """The severity one accepted technique publishes, or ``None``.

    Args:
        technique: One of the four techniques of the scanner.
        acac: Whether the response carried ``Access-Control-Allow-Credentials: true``
            (:func:`allows_credentials`).
        capture_has_credentials: Whether the captured flow carried any credential
            header. An anonymous flow cannot sustain a ``high``: the ceiling is
            ``medium`` and the evidence says the capture carried no session.
        private_control: The result of the private-data control, when the detector
            ran it - the detector decides **when**, this function only maps the
            result: :data:`PRIVATE_CONTROL_NOT_RUN`,
            :data:`PRIVATE_CONTROL_REJECTED`, :data:`PRIVATE_CONTROL_SAME_BODY`,
            :data:`PRIVATE_CONTROL_OTHER_BODY`, :data:`PRIVATE_CONTROL_REDIRECT`
            or :data:`PRIVATE_CONTROL_INCONCLUSIVE`.

    Returns:
        ``high``, ``medium``, ``low`` - or ``None`` when the technique publishes
        **nothing** (the detector then logs why and yields no finding):

        * the matrix cell is ``None`` (``cors-trusted-suffix`` without credentials:
          a chain gadget with no isolated impact);
        * the control confirmed the anonymous answer is public
          (:data:`PUBLIC_CONTROL_RESULTS`: the same body or a redirect without a
          session - in bug bounty an ``ACAC: true`` reflection over a response that
          is identical anonymously is informative, there is no authenticated data
          to exfiltrate cross-origin).

        Otherwise only a ``high`` base moves: an anonymous capture caps it at
        ``medium``; ``rejected`` and ``other_body`` keep it; ``inconclusive`` (the
        control's send failed) drops it one level for prudence without discarding;
        ``not_run`` (fast depth) keeps it. The other bases never rise.
    """
    base = _SEVERITY_BY_TECHNIQUE[technique][acac]
    if base is None:
        return None
    if base != "high":
        return base
    if not capture_has_credentials:
        return "medium"
    if private_control in PUBLIC_CONTROL_RESULTS:
        return None
    if private_control == PRIVATE_CONTROL_INCONCLUSIVE:
        return "medium"
    return "high"
