"""The operator-facing texts of the CORS scanner, in one module.

Same rule as the rest of the product: English (the core's language), in words, and
never a credential, a secret, the target's body or its sizes. The evidence of a
finding says **what was observed** - which origin was sent, which ``ACAO`` came
back, the credentials flag, the control without ``Origin`` and the private-data
control - and leaves the impact to the human triage: nothing here is ``critical``.

This module holds text only: no imports from the detectors, so it can be read as
the single list of what the operator will see.
"""

from __future__ import annotations

from dataclasses import dataclass

from pwnproxy.plugins.scanners.cors.verdict import (
    PRIVATE_CONTROL_INCONCLUSIVE,
    PRIVATE_CONTROL_NOT_RUN,
    PRIVATE_CONTROL_OTHER_BODY,
    PRIVATE_CONTROL_REDIRECT,
    PRIVATE_CONTROL_REJECTED,
)


def unsafe_method(method: str) -> str:
    """Why a flow whose method is not safe sends nothing at all."""
    return (
        f"method '{method}' is outside the safe set (GET, HEAD); "
        "the cors scanner sent nothing for this flow"
    )


def static_resource_not_probed(path: str) -> str:
    """Why a static resource is never probed."""
    return f"static resource at '{path}' is not probed; the cors scanner sent nothing for this flow"


def baseline_rejected(status: int | None) -> str:
    """The control without ``Origin`` did not come back accepted."""
    return (
        f"the control without Origin came back {status}; the endpoint is not probed "
        "further, no technique ran"
    )


def budget_exhausted(limit: int) -> str:
    """The flow's request ceiling was reached: nothing more goes out for this flow."""
    return f"the flow reached its limit of {limit} replays; no further replays were sent for it"


def endpoint_already_probed() -> str:
    """Why the scanner sends nothing for an endpoint already probed this session.

    The probe memory marks an endpoint after an accepted control, so a repeated flow of
    the same endpoint spends nothing: the glass-box coverage of the scan reports this
    reason instead of staying silent.
    """
    return (
        "this endpoint was already probed in this plugin session; "
        "the cors scanner sent nothing for this flow"
    )


def technique_not_deterministic(technique: str) -> str:
    """The repeat with a fresh canary did not reproduce the acceptance."""
    return (
        f"{technique} was not deterministic: the repeat with a fresh canary did not "
        "reproduce the acceptance, nothing was published"
    )


def budget_stopped_technique(technique: str) -> str:
    """The flow's budget ran out before the technique could be confirmed."""
    return (
        f"the flow budget ran out before {technique} could be repeated; "
        "the technique was not published"
    )


def private_control_not_run() -> str:
    """The private-data control did not run: fast depth, or not a ``high`` verdict."""
    return "the private-data control was not run (fast depth or the verdict was not high)"


def private_control_result(result: str) -> str:
    """The private-data control result as the log reads it."""
    return f"the private-data control came back {result}"


def public_answer_not_published(result: str) -> str:
    """Why no finding was published: the anonymous answer is public (bounty rule).

    In bug bounty an ``ACAC: true`` reflection over an endpoint whose anonymous
    answer is the same content (or a redirect) is informative: there is no
    authenticated data to exfiltrate cross-origin, so the scanner stays silent.
    """
    if result == PRIVATE_CONTROL_REDIRECT:
        return (
            "the private-data control came back a redirect without a session: "
            "a public redirect carries no private body, no finding was published"
        )
    return (
        "the private-data control confirmed the same public answer without a session: "
        "no authenticated data to exfiltrate, no finding was published"
    )


def accepted_but_not_published(technique: str) -> str:
    """Why an accepted technique published nothing: its cell never publishes.

    ``cors-trusted-suffix`` without ``Access-Control-Allow-Credentials: true``:
    trusting the target's own subdomains for anonymous reads is a chain gadget
    (it needs an XSS or a takeover in another subdomain), not an isolated
    vulnerability - the scanner neither repeats it nor publishes it.
    """
    return (
        f"{technique} was accepted without Access-Control-Allow-Credentials: true; "
        "a chain gadget with no isolated impact is not published"
    )


def static_acao_discards_reflection() -> str:
    """The log line for a fixed ``ACAO`` that can never equal a random canary.

    The exact comparison already discards it for reflection, and the case is noted
    in the log instead of inventing a finding.
    """
    return (
        "the endpoint returned a fixed Access-Control-Allow-Origin without an Origin "
        "header; a random canary can never equal it, cors-origin-reflected was not published"
    )


def static_null_discards_null_origin() -> str:
    """The log line for the control without ``Origin`` already returning ``ACAO: null``.

    The header is fixed, so there is no ``cors-null-origin`` to publish - the
    static-null scenario asks for exactly this note.
    """
    return (
        "the control without Origin already returned Access-Control-Allow-Origin: null; "
        "the header is fixed, cors-null-origin was not published"
    )


# --- Evidence fragments ----------------------------------------------------------


@dataclass(frozen=True)
class Observed:
    """What one probe observed, the fields the evidence and the finding are built from.

    Owned by this module so the evidence text and the finding read the same
    shape; the detector builds one and
    :mod:`pwnproxy.plugins.scanners.cors.finding` consumes it.

    Attributes:
        technique: One of the four techniques of the scanner.
        severity: From ``verdict.severity_for``.
        origin_sent: The ``Origin`` value the probe sent (a canary or ``null``).
        acao: The ``Access-Control-Allow-Origin`` the response carried, or ``None``.
        acac: Whether the response carried ``Access-Control-Allow-Credentials: true``.
        c0: Status of the control without ``Origin`` (``None``: no answer).
        private_control: Result of the private-data control, or ``not_run`` when it
            did not run.
        capture_has_credentials: Whether the captured request carried a session:
            without one the evidence says the capture carried no session, because
            the severity ceiling is ``medium``.
    """

    technique: str
    severity: str
    origin_sent: str
    acao: str | None
    acac: bool
    c0: int | None
    private_control: str
    capture_has_credentials: bool


def reproduction_line(url: str, origin: str) -> str:
    """One ``curl`` line the consultant can paste, without credentials."""
    return f"curl -H 'Origin: {origin}' {url}"


def private_control_evidence(observed: Observed) -> str:
    """What the evidence says about the private-data control.

    In words and without sizes nor body: another content answered without a
    session (the ``high`` stands), a rejection without the credential headers
    (the ``high`` is justified), no answer at all (the severity dropped one
    level), or that the control did not run - and, when the capture itself
    carried no session, that the capture carried no session. The results that
    prove a public answer (``same_body``, ``redirect``) never reach the evidence:
    they publish no finding at all.
    """
    if observed.private_control == PRIVATE_CONTROL_NOT_RUN and not observed.capture_has_credentials:
        return "private-data control: not_run, the capture carried no session"
    if observed.private_control == PRIVATE_CONTROL_OTHER_BODY:
        return "private-data control: answered with different content without a session"
    if observed.private_control == PRIVATE_CONTROL_REJECTED:
        return "private-data control: rejected the request without the credential headers"
    if observed.private_control == PRIVATE_CONTROL_INCONCLUSIVE:
        return "private-data control: no answer without the credential headers, severity lowered one level"
    return "private-data control: not_run"


def evidence_line(url: str, observed: Observed) -> str:
    """One legible evidence line for an accepted technique.

    Names the sent origin, the ``ACAO`` received, the credentials flag, the
    control-without-``Origin`` status and the private-data control, and ends with
    the reproduction line. Never a credential, a body or its size.
    """
    c0 = observed.c0 if observed.c0 is not None else "no-response"
    acac = "true" if observed.acac else "not true"
    parts = [
        f"sent Origin: {observed.origin_sent}",
        f"Access-Control-Allow-Origin: {observed.acao}",
        f"Access-Control-Allow-Credentials: {acac}",
        f"control without Origin: {c0}",
        private_control_evidence(observed),
    ]
    return "; ".join(parts) + f". Reproduction: {reproduction_line(url, observed.origin_sent)}"
