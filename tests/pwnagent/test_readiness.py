"""Pure tests of :mod:`pwnproxy.services.pwnagent.readiness`.

The statuses and sentences come from the code that consumes each role:

- the orchestrator turn uses the ``orchestrator`` row with NO ``enabled``
  check (``orchestrator.run_orchestrator_turn``): a disabled row reports
  ``disabled`` with a sentence stating it is still used (design D9: state
  AND consequence), and a missing row is ``missing`` (generic instructions,
  default model).
- a review is born ``blocked`` (``verification.REVIEWER_MISSING_SUMMARY``)
  unless the ``reviewer`` row exists AND is enabled, so a disabled reviewer
  is ``disabled`` and a missing one is ``missing``; both say reviews stay
  blocked.
"""

from __future__ import annotations

from types import SimpleNamespace

from pwnproxy.services.pwnagent.readiness import ROLES, readiness_report
from pwnproxy.services.pwnagent.verification import REVIEWER_MISSING_SUMMARY

ORCHESTRATOR_MISSING = {"key": "orchestrator", "status": "missing", "text": "Runs use generic instructions and the default model"}
ORCHESTRATOR_OK = {"key": "orchestrator", "status": "ok", "text": None}
ORCHESTRATOR_DISABLED = {
    "key": "orchestrator",
    "status": "disabled",
    "text": "The orchestrator is disabled but runs still use it",
}
REVIEWER_OK = {"key": "reviewer", "status": "ok", "text": None}
REVIEWER_MISSING = {
    "key": "reviewer",
    "status": "missing",
    "text": "Reviews stay blocked until an enabled reviewer role exists",
}
REVIEWER_DISABLED = {
    "key": "reviewer",
    "status": "disabled",
    "text": "Reviews stay blocked until the reviewer role is enabled",
}


def _role(enabled: bool = True) -> SimpleNamespace:
    """A minimal ``AgentRecord`` double: the report reads only ``enabled``."""
    return SimpleNamespace(enabled=enabled)


def test_the_two_roles_are_published_in_order():
    assert ROLES == ("orchestrator", "reviewer")


def test_an_unknown_count_of_records_is_a_caller_bug():
    for wrong in ([_role()], [_role(), _role(), _role()], []):
        try:
            readiness_report(wrong)
        except ValueError as exc:
            assert str(exc) == f"readiness expects 2 role records, got {len(wrong)}"
        else:  # pragma: no cover - the raise above must happen
            raise AssertionError("readiness_report accepted the wrong count")


class TestOrchestratorStatus:
    def test_present_and_enabled_is_ok(self):
        assert readiness_report([_role(True), _role(True)]) == [ORCHESTRATOR_OK, REVIEWER_OK]

    def test_absent_is_missing_with_the_generic_instructions_sentence(self):
        assert readiness_report([None, _role(True)]) == [ORCHESTRATOR_MISSING, REVIEWER_OK]

    def test_disabled_is_disabled_with_the_still_used_sentence(self):
        # run_orchestrator_turn calls get_agent("orchestrator") and never looks
        # at `enabled`: the state is reported as disabled (D9) and the sentence
        # says the turn still uses it, prompt, skills and model included.
        assert readiness_report([_role(False), _role(True)]) == [ORCHESTRATOR_DISABLED, REVIEWER_OK]


class TestReviewerStatus:
    def test_present_and_enabled_is_ok(self):
        assert readiness_report([_role(True), _role(True)]) == [ORCHESTRATOR_OK, REVIEWER_OK]

    def test_absent_is_missing(self):
        assert readiness_report([_role(True), None]) == [ORCHESTRATOR_OK, REVIEWER_MISSING]

    def test_disabled_is_disabled(self):
        assert readiness_report([_role(True), _role(False)]) == [ORCHESTRATOR_OK, REVIEWER_DISABLED]

    def test_both_non_ok_sentences_say_reviews_stay_blocked(self):
        # create_review_task leaves a review with no enabled reviewer blocked
        # with REVIEWER_MISSING_SUMMARY; readiness says the same consequence.
        assert (REVIEWER_MISSING_SUMMARY.startswith("Blocked:"), "reviewer" in REVIEWER_MISSING_SUMMARY) == (True, True)
        assert (REVIEWER_MISSING["text"].startswith("Reviews stay blocked"), REVIEWER_DISABLED["text"].startswith("Reviews stay blocked")) == (True, True)


class TestBothRows:
    def test_both_missing_reports_both_rows_in_order(self):
        assert readiness_report([None, None]) == [ORCHESTRATOR_MISSING, REVIEWER_MISSING]

    def test_both_odd_reports_disabled_reviewer_and_missing_orchestrator(self):
        assert readiness_report([None, _role(False)]) == [ORCHESTRATOR_MISSING, REVIEWER_DISABLED]
