"""Pure tests of :mod:`pwnproxy.services.pwnagent.run_finish`.

The expected blockers are written from the contract, never from the code:
the code order is ``tasks_open``, ``tasks_blocked``, ``reviews_pending``,
``approvals_open``, ``questions_open``, ``coverage_gaps``; ``ids`` keeps the
input order and is capped at 10 while ``count`` is the real total; an unknown
task status counts as open; coverage ``None`` or ``available`` false never
blocks. The review rule reused is
:func:`pwnproxy.services.pwnagent.verification.should_create_review`.
"""

from __future__ import annotations

import pytest

from pwnproxy.services.pwnagent.run_finish import (
    APPROVALS_OPEN_CODE,
    APPROVALS_OPEN_TEXT,
    COVERAGE_GAPS_CODE,
    COVERAGE_GAPS_TEXT,
    QUESTIONS_OPEN_CODE,
    QUESTIONS_OPEN_TEXT,
    REVIEWS_PENDING_CODE,
    REVIEWS_PENDING_TEXT,
    TASKS_BLOCKED_CODE,
    TASKS_BLOCKED_TEXT,
    TASKS_OPEN_CODE,
    TASKS_OPEN_TEXT,
    FinishBlocker,
    finish_blockers,
    finish_refusal_text,
)


def _task(task_id: str, status: str, **extra: object) -> dict[str, object]:
    """A serialized board item with only the keys the rule reads."""
    return {
        "id": task_id,
        "status": status,
        "kind": "work",
        "result": None,
        "review_requested": False,
        "review": None,
        **extra,
    }


def test_nothing_pending_gives_no_blocker():
    blockers = finish_blockers(
        tasks=[], open_approvals=[], open_questions=[], coverage=None
    )
    assert blockers == ()
    assert finish_refusal_text(blockers) == ""


@pytest.mark.parametrize(
    ("case", "blocker"),
    [
        (
            {
                "tasks": [_task("t-1", "proposed")],
                "open_approvals": [],
                "open_questions": [],
                "coverage": None,
            },
            FinishBlocker(
                code=TASKS_OPEN_CODE, text=TASKS_OPEN_TEXT, count=1, ids=("t-1",)
            ),
        ),
        (
            {
                "tasks": [_task("t-2", "blocked")],
                "open_approvals": [],
                "open_questions": [],
                "coverage": None,
            },
            FinishBlocker(
                code=TASKS_BLOCKED_CODE, text=TASKS_BLOCKED_TEXT, count=1, ids=("t-2",)
            ),
        ),
        (
            {
                "tasks": [_task("t-3", "done", result="candidate")],
                "open_approvals": [],
                "open_questions": [],
                "coverage": None,
            },
            FinishBlocker(
                code=REVIEWS_PENDING_CODE,
                text=REVIEWS_PENDING_TEXT,
                count=1,
                ids=("t-3",),
            ),
        ),
        (
            {
                "tasks": [],
                "open_approvals": [{"id": "a-1", "status": "pending"}],
                "open_questions": [],
                "coverage": None,
            },
            FinishBlocker(
                code=APPROVALS_OPEN_CODE,
                text=APPROVALS_OPEN_TEXT,
                count=1,
                ids=("a-1",),
            ),
        ),
        (
            {
                "tasks": [],
                "open_approvals": [],
                "open_questions": [{"id": "q-1"}],
                "coverage": None,
            },
            FinishBlocker(
                code=QUESTIONS_OPEN_CODE,
                text=QUESTIONS_OPEN_TEXT,
                count=1,
                ids=("q-1",),
            ),
        ),
        (
            {
                "tasks": [],
                "open_approvals": [],
                "open_questions": [],
                "coverage": {
                    "run_id": "r-1",
                    "available": True,
                    "reason": None,
                    "hosts": {"covered": 1, "total": 3, "percent": 33.3},
                    "gaps": [
                        {"host": "api.shop.test", "reason": "No finished task"},
                        {"host": "shop.test", "reason": "No finished task"},
                    ],
                    "gaps_total": 2,
                },
            },
            FinishBlocker(
                code=COVERAGE_GAPS_CODE,
                text=COVERAGE_GAPS_TEXT,
                count=2,
                ids=("api.shop.test", "shop.test"),
            ),
        ),
    ],
    ids=[
        "tasks_open",
        "tasks_blocked",
        "reviews_pending",
        "approvals_open",
        "questions_open",
        "coverage_gaps",
    ],
)
def test_each_code_alone(case, blocker):
    assert (
        finish_blockers(
            tasks=case["tasks"],
            open_approvals=case["open_approvals"],
            open_questions=case["open_questions"],
            coverage=case["coverage"],
        )
        == (blocker,)
    )


def test_all_blockers_come_in_the_fixed_order():
    tasks = [
        _task("t-open", "in_progress", title="Model wrote this title"),
        _task("t-blocked", "blocked"),
        _task("t-review", "done", result="clean", review_requested=True),
    ]
    coverage = {
        "run_id": "r-1",
        "available": True,
        "reason": None,
        "hosts": {"covered": 0, "total": 1, "percent": 0.0},
        "gaps": [{"host": "api.shop.test", "reason": "No finished task"}],
        "gaps_total": 1,
    }
    assert finish_blockers(
        tasks=tasks,
        open_approvals=[{"id": "a-1"}, {"id": "a-2"}],
        open_questions=[{"id": "q-1"}, {"id": "q-2"}, {"id": "q-3"}],
        coverage=coverage,
    ) == (
        FinishBlocker(
            code=TASKS_OPEN_CODE, text=TASKS_OPEN_TEXT, count=1, ids=("t-open",)
        ),
        FinishBlocker(
            code=TASKS_BLOCKED_CODE,
            text=TASKS_BLOCKED_TEXT,
            count=1,
            ids=("t-blocked",),
        ),
        FinishBlocker(
            code=REVIEWS_PENDING_CODE,
            text=REVIEWS_PENDING_TEXT,
            count=1,
            ids=("t-review",),
        ),
        FinishBlocker(
            code=APPROVALS_OPEN_CODE,
            text=APPROVALS_OPEN_TEXT,
            count=2,
            ids=("a-1", "a-2"),
        ),
        FinishBlocker(
            code=QUESTIONS_OPEN_CODE,
            text=QUESTIONS_OPEN_TEXT,
            count=3,
            ids=("q-1", "q-2", "q-3"),
        ),
        FinishBlocker(
            code=COVERAGE_GAPS_CODE,
            text=COVERAGE_GAPS_TEXT,
            count=1,
            ids=("api.shop.test",),
        ),
    )
    assert finish_refusal_text(
        finish_blockers(
            tasks=tasks,
            open_approvals=[{"id": "a-1"}, {"id": "a-2"}],
            open_questions=[{"id": "q-1"}, {"id": "q-2"}, {"id": "q-3"}],
            coverage=coverage,
        )
    ) == (
        f"Cannot finish the run: {TASKS_OPEN_TEXT} (1); {TASKS_BLOCKED_TEXT} (1); "
        f"{REVIEWS_PENDING_TEXT} (1); {APPROVALS_OPEN_TEXT} (2); "
        f"{QUESTIONS_OPEN_TEXT} (3); {COVERAGE_GAPS_TEXT} (1)"
    )
    # No blocker sentence ever carries the task's model-written title.
    for blocker in finish_blockers(
        tasks=tasks,
        open_approvals=[],
        open_questions=[],
        coverage=None,
    ):
        assert "Model wrote this title" not in blocker.text


def test_twelve_blocked_tasks_keep_the_real_count_and_ten_ids():
    tasks = [_task(f"b-{index}", "blocked") for index in range(12)]
    assert finish_blockers(
        tasks=tasks, open_approvals=[], open_questions=[], coverage=None
    ) == (
        FinishBlocker(
            code=TASKS_BLOCKED_CODE,
            text=TASKS_BLOCKED_TEXT,
            count=12,
            ids=tuple(f"b-{index}" for index in range(10)),
        ),
    )


def test_unknown_status_counts_as_open():
    assert finish_blockers(
        tasks=[_task("t-unknown", "some_new_status")],
        open_approvals=[],
        open_questions=[],
        coverage=None,
    ) == (
        FinishBlocker(
            code=TASKS_OPEN_CODE, text=TASKS_OPEN_TEXT, count=1, ids=("t-unknown",)
        ),
    )


def test_coverage_none_or_unavailable_does_not_block():
    unavailable = {
        "run_id": "r-1",
        "available": False,
        "reason": "No application map for this session",
        "hosts": None,
        "gaps": None,
        "gaps_total": None,
    }
    assert finish_blockers(
        tasks=[], open_approvals=[], open_questions=[], coverage=unavailable
    ) == ()
    assert finish_blockers(
        tasks=[], open_approvals=[], open_questions=[], coverage=None
    ) == ()
