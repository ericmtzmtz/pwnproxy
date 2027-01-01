"""Hunt contract: ``HuntStatus`` machine, candidate transitions and vocabularies.

Mirrors the pattern of :mod:`pwnproxy.shared.contracts.job` (``JobState``,
``transition()``) — see D2/D3 in ``openspec/changes/hunt-session-tracking``.
``JobState`` itself is **not** touched: crawler and task jobs keep using it
unchanged; a hunt run is a fully separate, parallel state machine.

Client events (any type, from :data:`CLIENT_EVENT_TYPES`) are pure log
records: posting one never calls :func:`transition`. A run only changes
status through the single mutation point in
:mod:`pwnproxy.services.hunt.service` (creating/deciding an approval,
``POST /close``, or the lazy abandonment sweep).
"""

from __future__ import annotations

import enum

# ── HuntStatus ──────────────────────────────────────────────────────────────


class HuntStatus(str, enum.Enum):
    """Canonical states for a hunt run (D3).

    Terminal states (:data:`TERMINAL_STATES`) never leave once entered: any
    further write on a terminal run is a ``409`` (:class:`InvalidHuntTransition`).
    """

    RUNNING = "running"
    AWAITING_APPROVAL = "awaiting_approval"
    PAUSED = "paused"
    COMPLETED = "completed"
    FAILED = "failed"
    STOPPED_ON_PROOF = "stopped_on_proof"
    ABANDONED = "abandoned"


class HuntRunOrigin(str, enum.Enum):
    """Who opened a hunt run: the server decides, the client only reads it.

    ``PWNAGENT`` is stamped only by ``POST /api/v1/pwnagent/kick``; every
    other run is ``EXTERNAL`` (opened directly through ``POST /runs``).
    """

    PWNAGENT = "pwnagent"
    EXTERNAL = "external"


#: Legal transitions: current state -> set of allowed next states (D3 table).
#: ``running``, ``awaiting_approval`` and ``paused`` are the non-terminal
#: states; only ``running`` can reach ``abandoned`` (D3.1: "Solo running se
#: abandona"). ``paused`` is entered and left only by the
#: ``pwnagent-autonomy`` capability (``pwnagent-autonomy`` change, D1): it
#: never comes back on its own and closes like any other open run.
_LEGAL_TRANSITIONS: dict[HuntStatus, set[HuntStatus]] = {
    HuntStatus.RUNNING: {
        HuntStatus.AWAITING_APPROVAL,
        HuntStatus.PAUSED,
        HuntStatus.COMPLETED,
        HuntStatus.FAILED,
        HuntStatus.STOPPED_ON_PROOF,
        HuntStatus.ABANDONED,
    },
    HuntStatus.AWAITING_APPROVAL: {
        HuntStatus.RUNNING,
        HuntStatus.PAUSED,
        HuntStatus.COMPLETED,
        HuntStatus.FAILED,
        HuntStatus.STOPPED_ON_PROOF,
    },
    HuntStatus.PAUSED: {
        HuntStatus.RUNNING,
        HuntStatus.AWAITING_APPROVAL,
        HuntStatus.COMPLETED,
        HuntStatus.FAILED,
        HuntStatus.STOPPED_ON_PROOF,
    },
    HuntStatus.COMPLETED: set(),
    HuntStatus.FAILED: set(),
    HuntStatus.STOPPED_ON_PROOF: set(),
    HuntStatus.ABANDONED: set(),
}

#: Terminal states: a run here never changes again (D3).
TERMINAL_STATES: frozenset[HuntStatus] = frozenset(
    {
        HuntStatus.COMPLETED,
        HuntStatus.FAILED,
        HuntStatus.STOPPED_ON_PROOF,
        HuntStatus.ABANDONED,
    }
)


class InvalidHuntTransition(Exception):
    """Raised when a hunt run status transition is not allowed (409 in the API)."""


def transition(current: HuntStatus, new_status: HuntStatus) -> HuntStatus:
    """Validate ``current -> new_status`` against the D3 table.

    Pure function: unlike :func:`pwnproxy.shared.contracts.job.transition`,
    it does not mutate a model in place — the hunt service writes ``status``
    and ``ended_at`` itself, in the same transaction as the rest of the
    change (D3: "un único punto de mutación").

    Args:
        current: The run's persisted status.
        new_status: The status the caller wants to write.

    Returns:
        ``new_status``, unchanged, when the transition is legal.

    Raises:
        InvalidHuntTransition: ``current`` is terminal, or ``new_status`` is
            not one of its legal next states.
    """
    allowed = _LEGAL_TRANSITIONS.get(current, set())
    if new_status not in allowed:
        raise InvalidHuntTransition(
            f"Cannot transition from {current.value!r} to {new_status.value!r}"
        )
    return new_status


# ── Event vocabularies (D2, D5) ──────────────────────────────────────────────

#: Event types a CLIENT may POST (``POST /runs/{run_id}/events``). Pure log
#: records: **none of these transitions the run**. ``completed`` is
#: deliberately absent as an event type — the close route covers it and
#: publishes ``run_closed`` instead; ``stopped_on_proof`` stays as a client
#: record (one role stopped at one host) even though it is also a run status
#: a human sets explicitly through ``POST /close``.
CLIENT_EVENT_TYPES: frozenset[str] = frozenset(
    {
        "started",
        "progress",
        "budget_spent",
        "finding_candidate",
        "discarded",
        "stopped_on_proof",
        "error",
    }
)

#: Event types reserved to the SERVER (D5). A client posting one of these (or
#: declaring role ``"system"``) is a ``422`` — see :data:`SYSTEM_ROLE`.
SERVER_EVENT_TYPES: frozenset[str] = frozenset(
    {
        "awaiting_approval",
        "approval_decided",
        "approval_handed_over",
        "chain_proposed",
        "chain_updated",
        "run_closed",
        "run_abandoned",
        # pwnagent-autonomy (contract section 9): a pause/resume that is not
        # requested by a person (a limit or the supervisor) announces itself
        # to the notification channels. Person-requested pauses emit nothing.
        "run_paused",
        "run_resumed",
    }
)

#: Roles a CLIENT event may declare (D2). ``SYSTEM_ROLE`` is reserved to the
#: server's own events and is intentionally not a member of this set.
CLIENT_ROLES: frozenset[str] = frozenset(
    {
        "orchestrator",
        "discovery",
        "checker",
        "scorer",
        "chain_builder",
        "impact",
        "reporter",
    }
)

#: Role reserved to events the SERVER inserts itself (D2, D5).
SYSTEM_ROLE: str = "system"


# ── Approval vocabulary (D2, D4) ─────────────────────────────────────────────

#: Approval request statuses. ``cancelled`` is reached only when the run
#: closes or is abandoned while the request is ``pending`` (D3, D3.1).
APPROVAL_STATUSES: frozenset[str] = frozenset(
    {"pending", "approved", "rejected", "cancelled"}
)


# ── Chain-candidate vocabulary (D2, D7) ──────────────────────────────────────

#: Chain-candidate statuses (D2).
CANDIDATE_STATUSES: frozenset[str] = frozenset(
    {"proposed", "testing", "confirmed", "rejected"}
)

#: Legal candidate transitions (D7 contract notes): ``proposed -> testing``,
#: ``proposed -> rejected``, ``testing -> confirmed``, ``testing -> rejected``.
#: Anything else — ``proposed -> confirmed`` directly, repeating the same
#: status, or leaving ``confirmed``/``rejected`` — is illegal (-> 409).
CANDIDATE_TRANSITIONS: dict[str, frozenset[str]] = {
    "proposed": frozenset({"testing", "rejected"}),
    "testing": frozenset({"confirmed", "rejected"}),
    "confirmed": frozenset(),
    "rejected": frozenset(),
}

#: Triage verdicts a candidate may carry (annotation, never a transition):
#: recorded by the ``triage-finder`` role BEFORE confirmation is attempted.
TRIAGE_VERDICTS: frozenset[str] = frozenset({"will_pay", "gray_area", "likely_na"})

#: Verdicts that allow the ``testing -> confirmed`` transition (D18): a
#: candidate without a verdict, or judged ``likely_na``, may not be confirmed.
CONFIRMABLE_TRIAGE_VERDICTS: frozenset[str] = frozenset({"will_pay", "gray_area"})


class InvalidCandidateTransition(Exception):
    """Raised when a chain-candidate status transition is not allowed (409)."""


def transition_candidate(current: str, new_status: str) -> str:
    """Validate a chain-candidate ``current -> new_status`` (D7 contract notes).

    Args:
        current: The candidate's persisted status.
        new_status: The status the caller wants to write.

    Returns:
        ``new_status``, unchanged, when the transition is legal.

    Raises:
        InvalidCandidateTransition: ``new_status`` is not a legal next state
            for ``current`` (includes repeating the same status and leaving
            a terminal one).
    """
    allowed = CANDIDATE_TRANSITIONS.get(current, frozenset())
    if new_status not in allowed:
        raise InvalidCandidateTransition(
            f"Cannot transition candidate from {current!r} to {new_status!r}"
        )
    return new_status
