"""The operator-facing texts of the JWT scanner, in one module.

Same rule as the rest of the product: English (the core's language), in words, never
a token, never a signature, never a secret and never a public key. The evidence of a
finding says **what was observed** - which slot was tested, what changed in the
token, and the status of every control and probe - and leaves the impact to the
human triage: nothing here is ``critical`` because no other person's data is read.

This module holds text only: no imports from the detectors, so it can be read as the
single list of what the operator will see.
"""

from __future__ import annotations

#: Severity of all four techniques: high acceptance of a forged token.
SEVERITY = "high"


def unsafe_method(method: str) -> str:
    """Why a flow whose method is not safe sends nothing at all."""
    return (
        f"method '{method}' is outside the safe set (GET, HEAD, OPTIONS); "
        "the jwt scanner sent nothing for this flow"
    )


def no_tokens() -> str:
    """Why the scanner sends nothing for a request without a JWT slot."""
    return "no JWT found in the request; the jwt scanner sent nothing for this flow"


def slots_already_probed() -> str:
    """Why the scanner sends nothing when every token slot was probed this session.

    The probe memory marks ``(origin, path, "jwt", slot, location)`` once a round was
    **conclusive** (it reached the tests, produced a finding, or the endpoint answered
    without the token), so a repeated flow of the same endpoint spends nothing: the
    glass-box coverage of the scan reports this reason instead of staying silent.
    """
    return (
        "every token slot of this endpoint was already probed in this plugin session; "
        "nothing was sent for this flow"
    )


def baseline_rejected(status: int | None) -> str:
    """The captured request is no longer accepted: the slot is skipped."""
    return f"the baseline replay came back {status}; the token no longer serves this endpoint, slot skipped"


def replay_inconclusive() -> str:
    """A replay got no answer at all: the slot cannot be concluded."""
    return "a control or probe replay got no response; the slot was left inconclusive"


def token_shape_lost() -> str:
    """The captured token stopped being a JWT between discovery and the round."""
    return "the token lost its JWT shape before the round; the slot was left inconclusive"


def token_does_not_sustain(slot_name: str) -> str:
    """The endpoint answers even without the token: a defect of another class."""
    return (
        f"the endpoint answered without the token in '{slot_name}'; the token does not "
        "sustain its authorization, nothing is reported here"
    )


def signature_unalterable() -> str:
    """The captured token carries no signature, so the control has nothing to alter."""
    return "the captured token has no signature to alter; the signature control was skipped"


def budget_exhausted(limit: int) -> str:
    """The flow's request ceiling was reached: nothing more goes out for this flow."""
    return f"the flow reached its limit of {limit} replays; no further replays were sent for it"


def jwks_not_published(origin: str) -> str:
    """The confusion technique found no published key on the three known routes."""
    return f"no RSA public key on the same origin ({origin}); algorithm confusion was skipped"


def key_url(source_url: str) -> str:
    """Where the confusion technique got the key from - the one URL evidence may name."""
    return f"the public key came from {source_url}"


# --- Evidence fragments ----------------------------------------------------------


def slot_description(location: str, name: str) -> str:
    """Which slot was tested, in words ("the 'authorization' header")."""
    kinds = {"header": "header", "cookie": "cookie", "body": "field", "query": "query parameter"}
    kind = kinds.get(location, location)
    return f"token in the '{name}' {kind}"


def change_unsigned() -> str:
    """What the ``alg=none`` technique changed in the token."""
    return 'alg set to "none" with an empty signature'


def change_broken_signature() -> str:
    """What the signature control changed in the token."""
    return "signature altered (last byte flipped)"


def change_weak_secret(position: int, total: int) -> str:
    """What the weak-secret technique proved: the position of the entry, never the secret."""
    return f"HMAC signature reproduced byte for byte with embedded-list entry {position} of {total}"


def change_confusion(algorithm: str, source_url: str) -> str:
    """What the confusion technique changed and where the key came from."""
    return (
        f"alg switched from {algorithm} to HS256 signed with the server's own public key; "
        f"{key_url(source_url)}"
    )


def _status_text(status: int | None) -> str:
    """One status rendered: its code, or ``not run`` when that leg never happened."""
    return str(status) if status is not None else "not run"


def statuses_line(
    baseline: int | None,
    without_token: int | None,
    signature_control: int | None,
    probe: int | None,
) -> str:
    """The four statuses the evidence reports, in the order the design lists them."""
    return (
        f"baseline {_status_text(baseline)}, request without the token {_status_text(without_token)}, "
        f"altered-signature control {_status_text(signature_control)}, forged probe {_status_text(probe)}"
    )


def differential_evidence(slot_location: str, slot_name: str, change: str, statuses: str) -> str:
    """One legible line for the differential techniques: slot, change and the four statuses."""
    return f"{slot_description(slot_location, slot_name)}: {change}. Observed statuses - {statuses}."


def weak_secret_evidence(slot_location: str, slot_name: str, change: str) -> str:
    """One legible line for the weak-secret technique: the reproduction, no request."""
    return (
        f"{slot_description(slot_location, slot_name)}: {change}. "
        "No request was needed: the reproduction is the server's own signature."
    )
