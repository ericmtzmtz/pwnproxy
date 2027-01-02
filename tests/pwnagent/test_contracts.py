"""Contract tests for :mod:`pwnproxy.services.pwnagent.contracts` (D1, D3, task 2.1).

The expected task transition table and the role-mapping table are copied
verbatim from ``openspec/changes/pwnagent/design.md`` (D1, D3) rather than
imported from the module under test, so a change to
``_LEGAL_TASK_TRANSITIONS``/``ROLE_TO_HUNT_ROLE`` that silently drifts from
the spec turns these red instead of tautologically agreeing with itself.
"""

from __future__ import annotations

import itertools

import pytest

from pwnproxy.services.hunt.contracts import CLIENT_EVENT_TYPES, CLIENT_ROLES
from pwnproxy.services.pwnagent.contracts import (
    ACTION_NAMES,
    PWNAGENT_EVENT_TYPES,
    ROLE_TO_HUNT_ROLE,
    TERMINAL_TASK_STATES,
    TERMINAL_TURN_STATES,
    InvalidTaskTransition,
    MessageKind,
    TaskStatus,
    TriggerType,
    TurnState,
    role_to_hunt_role,
    transition_task,
)

# D3 table, copied from design.md (not imported): current -> legal next states.
_EXPECTED_TASK_TRANSITIONS: dict[TaskStatus, frozenset[TaskStatus]] = {
    TaskStatus.PROPOSED: frozenset({TaskStatus.IN_PROGRESS, TaskStatus.DISCARDED}),
    TaskStatus.IN_PROGRESS: frozenset(
        {
            TaskStatus.AWAITING_HUMAN,
            TaskStatus.BLOCKED,
            TaskStatus.DONE,
            TaskStatus.DISCARDED,
        }
    ),
    TaskStatus.AWAITING_HUMAN: frozenset({TaskStatus.IN_PROGRESS, TaskStatus.DISCARDED}),
    TaskStatus.BLOCKED: frozenset(
        {TaskStatus.PROPOSED, TaskStatus.IN_PROGRESS, TaskStatus.DISCARDED}
    ),
    TaskStatus.DONE: frozenset(),
    TaskStatus.DISCARDED: frozenset(),
}

# D1 table, copied verbatim (not imported).
_EXPECTED_ROLE_MAPPING: dict[str, str] = {
    "orchestrator": "orchestrator",
    "pwnproxy": "discovery",
    "pentest-discovery": "discovery",
    "api-audit": "checker",
    "web-vulns": "checker",
    "chain-builder": "chain_builder",
    "exploit-validator": "impact",
    "triage-finder": "scorer",
    "pentest-report": "reporter",
    "taxonomy-planner": "scorer",
    "surface-cleaner": "discovery",
}


class TestTaskStatusTransitionMatrix:
    """Every (current, next) pair of ``TaskStatus`` against the D3 table."""

    @pytest.mark.parametrize(
        ("current", "next_status"),
        [
            (current, next_status)
            for current, next_status in itertools.product(TaskStatus, TaskStatus)
            if next_status in _EXPECTED_TASK_TRANSITIONS[current]
        ],
    )
    def test_legal_transition_returns_the_new_status_unchanged(self, current, next_status):
        assert transition_task(current, next_status) == next_status

    @pytest.mark.parametrize(
        ("current", "next_status"),
        [
            (current, next_status)
            for current, next_status in itertools.product(TaskStatus, TaskStatus)
            if next_status not in _EXPECTED_TASK_TRANSITIONS[current]
        ],
    )
    def test_illegal_transition_raises(self, current, next_status):
        with pytest.raises(InvalidTaskTransition):
            transition_task(current, next_status)

    def test_proposed_to_done_direct_is_illegal(self):
        """Explicitly named in task 2.1: skipping in_progress must be a 409."""
        with pytest.raises(InvalidTaskTransition):
            transition_task(TaskStatus.PROPOSED, TaskStatus.DONE)

    def test_terminal_states_match_the_zero_targets_rows(self):
        """TERMINAL_TASK_STATES is exactly the set of states with no legal next state."""
        zero_target_states = {
            status for status, targets in _EXPECTED_TASK_TRANSITIONS.items() if not targets
        }
        assert frozenset(zero_target_states) == TERMINAL_TASK_STATES

    @pytest.mark.parametrize("terminal", sorted(TERMINAL_TASK_STATES, key=lambda s: s.value))
    def test_every_terminal_state_rejects_every_target(self, terminal):
        for target in TaskStatus:
            with pytest.raises(InvalidTaskTransition):
                transition_task(terminal, target)

    def test_blocked_can_return_to_proposed(self):
        """D3: ``blocked`` is the one status that can go backwards."""
        assert transition_task(TaskStatus.BLOCKED, TaskStatus.PROPOSED) == TaskStatus.PROPOSED


class TestTurnAndMessageVocabularies:
    """TurnState/TriggerType/MessageKind are plain vocabularies (D4, D3/D9):
    no transition validator of their own -- the service drives each turn
    write directly (see contracts.py's module docstring for why)."""

    def test_turn_state_members(self):
        assert {member.value for member in TurnState} == {
            "queued",
            "running",
            "done",
            "failed",
            "cancelled",
        }

    def test_terminal_turn_states(self):
        assert (
            frozenset({TurnState.DONE, TurnState.FAILED, TurnState.CANCELLED})
            == TERMINAL_TURN_STATES
        )

    def test_trigger_type_members(self):
        assert {member.value for member in TriggerType} == {
            "kickoff",
            "human_message",
            "approval_decided",
            "task_result",
            "manual",
            # D9/D11 (lot 6): automatic triggers, never human signals.
            "scheduled",
            "external_message",
            # The run supervisor woke the orchestrator: automatic too.
            "supervisor",
        }

    def test_automatic_triggers_is_the_brake_list(self):
        """Point 7: one list, complete, used by ``brake.py``."""
        from pwnproxy.services.pwnagent.contracts import AUTOMATIC_TRIGGERS

        assert frozenset(
            {"task_result", "approval_decided", "scheduled", "external_message", "supervisor"}
        ) == AUTOMATIC_TRIGGERS
        # No human signal is automatic.
        assert AUTOMATIC_TRIGGERS.isdisjoint({"kickoff", "manual", "human_message"})
        assert {m.value for m in TriggerType} >= AUTOMATIC_TRIGGERS

    def test_message_kind_members(self):
        assert {member.value for member in MessageKind} == {
            "text",
            "question",
            "card",
            "progress",
            "system",
        }


class TestActionVocabulary:
    def test_action_names(self):
        assert (
            frozenset(
                {
                    "create_task",
                    "dispatch_task",
                    "relaunch_task",
                    "ask_human",
                    "present",
                    "update_candidate",
                    "close_task",
                    "note",
                    "reply",
                    "suggest_stop",
                    "finish_run",
                }
            )
            == ACTION_NAMES
        )


class TestEventTypeVocabulary:
    """D1, verbatim: "pwnagent escribe solo tipos del vocabulario cliente ya
    definido (``started``, ``progress``, ``budget_spent``,
    ``finding_candidate``, ``discarded``, ``error``)" -- a proper subset of
    hunt's own, wider ``CLIENT_EVENT_TYPES`` (which also has
    ``stopped_on_proof``, an outcome only hunt's own run-level status
    machine produces)."""

    def test_matches_d1_verbatim(self):
        assert (
            frozenset(
                {"started", "progress", "budget_spent", "finding_candidate", "discarded", "error"}
            )
            == PWNAGENT_EVENT_TYPES
        )

    def test_is_a_proper_subset_of_hunt_client_event_types(self):
        assert PWNAGENT_EVENT_TYPES < CLIENT_EVENT_TYPES

    def test_stopped_on_proof_is_intentionally_excluded(self):
        """A hunt run-level outcome, never a pwnagent mutation's own event."""
        assert "stopped_on_proof" in CLIENT_EVENT_TYPES
        assert "stopped_on_proof" not in PWNAGENT_EVENT_TYPES


class TestRoleMapping:
    """D1: the strict raw dict and the fallback-safe accessor coexist on
    purpose -- see ``role_to_hunt_role``'s own docstring for the full
    divergence-resolution rationale (design.md D1 vs. tasks.md task 2.3)."""

    def test_table_matches_design_verbatim(self):
        assert ROLE_TO_HUNT_ROLE == _EXPECTED_ROLE_MAPPING

    def test_pwnproxy_scope_is_intentionally_absent(self):
        assert "pwnproxy-scope" not in ROLE_TO_HUNT_ROLE

    def test_every_mapped_value_is_a_valid_hunt_client_role(self):
        """Whatever pwnagent maps a role to must be something hunt's own
        ``add_client_event`` is prepared to accept."""
        assert set(ROLE_TO_HUNT_ROLE.values()) <= CLIENT_ROLES

    @pytest.mark.parametrize(("key", "expected"), list(_EXPECTED_ROLE_MAPPING.items()))
    def test_known_key_maps_through_both_paths(self, key, expected):
        assert ROLE_TO_HUNT_ROLE[key] == expected
        assert role_to_hunt_role(key) == expected

    def test_direct_indexing_of_unknown_key_raises_key_error(self):
        """The raw table is strict: a caller can assert its exact membership
        instead of a mapping that quietly answers anything."""
        with pytest.raises(KeyError):
            _ = ROLE_TO_HUNT_ROLE["pwnproxy-scope"]

    def test_accessor_falls_back_to_orchestrator_for_an_unknown_key(self):
        """D1, verbatim: an unknown role key is written with ``orchestrator``
        as the functional role -- never rejected at this layer."""
        assert role_to_hunt_role("pwnproxy-scope") == "orchestrator"
        assert role_to_hunt_role("not-a-real-subagent") == "orchestrator"
