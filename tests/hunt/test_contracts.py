"""Contract tests for :mod:`pwnproxy.services.hunt.contracts` (D2, D3, task 1.4).

The expected transition tables are copied verbatim from
``openspec/changes/hunt-session-tracking/design.md`` D3 (run status) and D7
contract notes (chain candidate) rather than imported from the module under
test, so a change to ``_LEGAL_TRANSITIONS``/``CANDIDATE_TRANSITIONS`` that
silently drifts from the spec turns these red instead of tautologically
agreeing with itself.
"""

from __future__ import annotations

import itertools

import pytest

from pwnproxy.services.hunt.contracts import (
    APPROVAL_STATUSES,
    CANDIDATE_STATUSES,
    CLIENT_EVENT_TYPES,
    CLIENT_ROLES,
    SERVER_EVENT_TYPES,
    SYSTEM_ROLE,
    TERMINAL_STATES,
    HuntStatus,
    InvalidCandidateTransition,
    InvalidHuntTransition,
    transition,
    transition_candidate,
)

# D3 table, copied from design.md (not imported): current -> legal next states.
# `paused` added by pwnagent-autonomy (spec: hunt-session-tracking "Máquina de
# estados propia"): entered/left only by the pwnagent-autonomy capability,
# never terminal, never abandoned by inactivity, closable like any open run.
_EXPECTED_RUN_TRANSITIONS: dict[HuntStatus, frozenset[HuntStatus]] = {
    HuntStatus.RUNNING: frozenset(
        {
            HuntStatus.AWAITING_APPROVAL,
            HuntStatus.PAUSED,
            HuntStatus.COMPLETED,
            HuntStatus.FAILED,
            HuntStatus.STOPPED_ON_PROOF,
            HuntStatus.ABANDONED,
        }
    ),
    HuntStatus.AWAITING_APPROVAL: frozenset(
        {
            HuntStatus.RUNNING,
            HuntStatus.PAUSED,
            HuntStatus.COMPLETED,
            HuntStatus.FAILED,
            HuntStatus.STOPPED_ON_PROOF,
        }
    ),
    HuntStatus.PAUSED: frozenset(
        {
            HuntStatus.RUNNING,
            HuntStatus.AWAITING_APPROVAL,
            HuntStatus.COMPLETED,
            HuntStatus.FAILED,
            HuntStatus.STOPPED_ON_PROOF,
        }
    ),
    HuntStatus.COMPLETED: frozenset(),
    HuntStatus.FAILED: frozenset(),
    HuntStatus.STOPPED_ON_PROOF: frozenset(),
    HuntStatus.ABANDONED: frozenset(),
}

# D7 contract notes, copied verbatim (not imported).
_EXPECTED_CANDIDATE_TRANSITIONS: dict[str, frozenset[str]] = {
    "proposed": frozenset({"testing", "rejected"}),
    "testing": frozenset({"confirmed", "rejected"}),
    "confirmed": frozenset(),
    "rejected": frozenset(),
}


class TestRunStatusTransitionMatrix:
    """Every (current, next) pair of ``HuntStatus`` against the D3 table."""

    @pytest.mark.parametrize(
        ("current", "next_status"),
        [
            (current, next_status)
            for current, next_status in itertools.product(HuntStatus, HuntStatus)
            if next_status in _EXPECTED_RUN_TRANSITIONS[current]
        ],
    )
    def test_legal_transition_returns_the_new_status_unchanged(self, current, next_status):
        assert transition(current, next_status) == next_status

    @pytest.mark.parametrize(
        ("current", "next_status"),
        [
            (current, next_status)
            for current, next_status in itertools.product(HuntStatus, HuntStatus)
            if next_status not in _EXPECTED_RUN_TRANSITIONS[current]
        ],
    )
    def test_illegal_transition_raises(self, current, next_status):
        with pytest.raises(InvalidHuntTransition):
            transition(current, next_status)

    def test_only_running_reaches_abandoned(self):
        """D3.1: 'Solo running se abandona' — awaiting_approval never does."""
        assert transition(HuntStatus.RUNNING, HuntStatus.ABANDONED) == HuntStatus.ABANDONED
        with pytest.raises(InvalidHuntTransition):
            transition(HuntStatus.AWAITING_APPROVAL, HuntStatus.ABANDONED)

    def test_terminal_states_match_the_zero_targets_rows(self):
        """TERMINAL_STATES is exactly the set of states with no legal next state."""
        zero_target_states = {
            status for status, targets in _EXPECTED_RUN_TRANSITIONS.items() if not targets
        }
        assert frozenset(zero_target_states) == TERMINAL_STATES

    @pytest.mark.parametrize("terminal", sorted(TERMINAL_STATES, key=lambda s: s.value))
    def test_every_terminal_state_rejects_every_target(self, terminal):
        for target in HuntStatus:
            with pytest.raises(InvalidHuntTransition):
                transition(terminal, target)


class TestCandidateStatusTransitionMatrix:
    """Every (current, next) pair of candidate status against the D7 table."""

    # sorted(): CANDIDATE_STATUSES is a frozenset, whose iteration order
    # depends on the process hash seed. Without sorting, each xdist worker
    # collects these parameters in a different order and pytest aborts with
    # "Different tests were collected between gw0 and gw1".
    @pytest.mark.parametrize(
        ("current", "next_status"),
        [
            (current, next_status)
            for current, next_status in itertools.product(
                sorted(CANDIDATE_STATUSES), sorted(CANDIDATE_STATUSES)
            )
            if next_status in _EXPECTED_CANDIDATE_TRANSITIONS[current]
        ],
    )
    def test_legal_transition_returns_the_new_status_unchanged(self, current, next_status):
        assert transition_candidate(current, next_status) == next_status

    @pytest.mark.parametrize(
        ("current", "next_status"),
        [
            (current, next_status)
            for current, next_status in itertools.product(
                sorted(CANDIDATE_STATUSES), sorted(CANDIDATE_STATUSES)
            )
            if next_status not in _EXPECTED_CANDIDATE_TRANSITIONS[current]
        ],
    )
    def test_illegal_transition_raises(self, current, next_status):
        with pytest.raises(InvalidCandidateTransition):
            transition_candidate(current, next_status)

    def test_proposed_to_confirmed_direct_is_illegal(self):
        """Explicitly named in task 1.4: skipping ``testing`` must be a 409."""
        with pytest.raises(InvalidCandidateTransition):
            transition_candidate("proposed", "confirmed")

    def test_confirmed_and_rejected_are_immutable(self):
        for terminal in ("confirmed", "rejected"):
            for target in CANDIDATE_STATUSES:
                with pytest.raises(InvalidCandidateTransition):
                    transition_candidate(terminal, target)

    def test_unknown_status_value_is_illegal(self):
        """``transition_candidate`` itself rejects an unknown status (service
        does not need its own membership pre-check, see service.py docstring)."""
        with pytest.raises(InvalidCandidateTransition):
            transition_candidate("proposed", "not-a-real-status")
        with pytest.raises(InvalidCandidateTransition):
            transition_candidate("not-a-real-status", "testing")


class TestVocabularies:
    def test_client_event_types(self):
        assert frozenset(
            {
                "started",
                "progress",
                "budget_spent",
                "finding_candidate",
                "discarded",
                "stopped_on_proof",
                "error",
            }
        ) == CLIENT_EVENT_TYPES

    def test_server_event_types(self):
        assert frozenset(
            {
                "awaiting_approval",
                "approval_decided",
                "approval_handed_over",
                "chain_proposed",
                "chain_updated",
                "run_closed",
                "run_abandoned",
                "run_paused",
                "run_resumed",
            }
        ) == SERVER_EVENT_TYPES

    def test_client_and_server_event_types_are_disjoint(self):
        """A client posting a reserved type must be rejected (422) — this only
        holds if the two vocabularies never overlap."""
        assert CLIENT_EVENT_TYPES.isdisjoint(SERVER_EVENT_TYPES)

    def test_client_roles(self):
        assert frozenset(
            {
                "orchestrator",
                "discovery",
                "checker",
                "scorer",
                "chain_builder",
                "impact",
                "reporter",
            }
        ) == CLIENT_ROLES

    def test_system_role_is_reserved_and_not_a_client_role(self):
        assert SYSTEM_ROLE == "system"
        assert SYSTEM_ROLE not in CLIENT_ROLES

    def test_approval_statuses(self):
        assert frozenset({"pending", "approved", "rejected", "cancelled"}) == APPROVAL_STATUSES

    def test_candidate_statuses(self):
        assert frozenset({"proposed", "testing", "confirmed", "rejected"}) == CANDIDATE_STATUSES
