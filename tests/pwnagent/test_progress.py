"""Progress marks (``pwnproxy.services.pwnagent.run_progress``): the code decides.

Rules under test:
- a ``done`` task with evidence (a live candidate close, or confirmed evidence
  inside the task's own window) counts; anything else does not;
- a coverage ``host|class`` pair of tested work counts;
- a chain candidate counts as ``id:status``, so a new one or a status change is
  progress;
- a finished review counts as ``id:verdict``;
- messages, newly created tasks and tasks closed without evidence never count;
- losing keys is never progress; ``before=None`` needs a non-empty mark;
- a mark survives a JSON round trip, and ``collect_progress`` reads real rows.

Pure rules use hand-built dicts (the shapes the service publishes). The
``collect_progress`` case uses temporary SQLite databases under ``tmp_path``,
never ``~/.pwnproxy``. No network, no LLM.
"""

from __future__ import annotations

import pytest
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.services.hunt.service import HuntService
from pwnproxy.services.hunt.storage import HuntStorage
from pwnproxy.services.pwnagent.run_progress import (
    ProgressMark,
    collect_progress,
    compute_progress,
    made_progress,
)
from pwnproxy.services.pwnagent.service import PwnAgentService
from pwnproxy.services.pwnagent.storage import PwnAgentStorage
from pwnproxy.services.session.manager import ScopeConfig

SCOPE = ScopeConfig({"in_scope": ["api.example.com"], "out_of_scope": [], "enabled": True})

COVERED = {
    "run_id": "r-1",
    "available": True,
    "reason": None,
    "hosts": {"covered": 1, "total": 1, "percent": 100.0},
    "gaps": [],
    "gaps_total": 0,
}


def _task(**overrides) -> dict:
    """A task item in the shape ``PwnAgentService.list_tasks`` publishes."""
    base = {
        "id": "t-1",
        "run_id": "r-1",
        "title": "IDOR on /api/BasketItems/5",
        "request": "GET /api/BasketItems/5",
        "host": "api.example.com",
        "role": "api-audit",
        "kind": "work",
        "status": "done",
        "result": None,
        "candidate_id": None,
        "criteria_result": None,
        "verdict": None,
        "created_at": "2026-12-31T16:00:00+00:00",
        "closed_at": "2026-12-31T16:05:00+00:00",
    }
    base.update(overrides)
    return base


def _candidate(candidate_id: int, status: str) -> dict:
    return {"id": candidate_id, "status": status}


def _finding(url: str = "https://api.example.com/api/BasketItems/5") -> dict:
    return {
        "method": "GET",
        "url": url,
        "confidence": "confirmed",
        "triage_verdict": None,
        "timestamp": "2026-12-31T16:02:00+00:00",
    }


# ── one test per rule that counts ────────────────────────────────────────────


class TestRulesThatCount:
    def test_evidenced_task_counts(self):
        mark = compute_progress(
            tasks=[_task()],
            candidates=[],
            coverage=None,
            finding_evidence=[_finding()],
        )
        assert mark.evidence_tasks == ("t-1",)

    def test_coverage_line_counts(self):
        mark = compute_progress(tasks=[_task()], candidates=[], coverage=COVERED)
        assert mark.coverage == ("api.example.com|GET /api/BasketItems/{id}|access_control",)

    def test_same_class_on_second_route_is_progress(self):
        first = compute_progress(tasks=[_task()], candidates=[], coverage=COVERED)
        second_task = _task(
            id="t-2",
            title="IDOR on /api/Orders/5",
            request="GET /api/Orders/5",
        )
        second = compute_progress(tasks=[_task(), second_task], candidates=[], coverage=COVERED)
        assert made_progress(first, second) is True

    def test_same_route_with_another_object_id_is_not_progress(self):
        first = compute_progress(tasks=[_task()], candidates=[], coverage=COVERED)
        other = _task(id="t-2", title="IDOR on /api/BasketItems/6", request="GET /api/BasketItems/6")
        second = compute_progress(tasks=[_task(), other], candidates=[], coverage=COVERED)
        assert second.coverage == first.coverage
        assert made_progress(first, second) is False

    def test_new_candidate_counts(self):
        mark = compute_progress(
            tasks=[], candidates=[_candidate(7, "proposed")], coverage=None
        )
        assert mark.candidates == ("7:proposed",)

    def test_finished_review_counts(self):
        review = _task(id="rev-1", kind="review", role="reviewer", verdict="upheld")
        mark = compute_progress(tasks=[review], candidates=[], coverage=None)
        assert mark.reviews == ("rev-1:upheld",)


# ── everything that does NOT count ───────────────────────────────────────────


@pytest.mark.parametrize(
    "case",
    [
        "message",
        "new_proposed_task",
        "done_task_without_evidence",
        "done_task_claiming_candidate_without_link",
        "discarded_task",
        "review_without_verdict",
    ],
)
def test_what_does_not_count(case):
    if case == "message":
        mark = compute_progress(tasks=[], candidates=[], coverage=None)
    elif case == "new_proposed_task":
        mark = compute_progress(
            tasks=[_task(status="proposed", closed_at=None)], candidates=[], coverage=None
        )
    elif case == "done_task_without_evidence":
        mark = compute_progress(tasks=[_task()], candidates=[], coverage=None)
    elif case == "done_task_claiming_candidate_without_link":
        mark = compute_progress(
            tasks=[_task(result="candidate", candidate_id=None)], candidates=[], coverage=None
        )
    elif case == "discarded_task":
        mark = compute_progress(
            tasks=[_task(status="discarded")], candidates=[], coverage=None
        )
    else:
        review = _task(id="rev-1", kind="review", role="reviewer", verdict=None)
        mark = compute_progress(tasks=[review], candidates=[], coverage=None)
    assert (mark.evidence_tasks, mark.coverage, mark.candidates, mark.reviews) == (
        (),
        (),
        (),
        (),
    )


# ── candidate status change, losing keys, JSON ───────────────────────────────


def test_candidate_status_change_is_progress():
    before = compute_progress(
        tasks=[], candidates=[_candidate(7, "proposed")], coverage=None
    )
    after = compute_progress(
        tasks=[], candidates=[_candidate(7, "confirmed")], coverage=None
    )
    assert made_progress(before, after) is True
    # The old status key is gone and the new one is present: still a change
    # (a reviewed candidate confirmed must count), the mark set is not equal.
    assert made_progress(after, before) is True


def test_losing_keys_is_not_progress():
    before = compute_progress(
        tasks=[_task()], candidates=[], coverage=None, finding_evidence=[_finding()]
    )
    after = compute_progress(
        tasks=[_task()], candidates=[], coverage=None
    )
    assert before.evidence_tasks == ("t-1",)
    assert after.evidence_tasks == ()
    assert made_progress(before, after) is False
    assert made_progress(None, after) is False
    assert made_progress(None, before) is True


def test_json_round_trip():
    mark = compute_progress(
        tasks=[_task(), _task(id="rev-1", kind="review", verdict="upheld")],
        candidates=[_candidate(7, "proposed")],
        coverage=COVERED,
        finding_evidence=[_finding()],
    )
    restored = ProgressMark.from_json(mark.to_json())
    assert (restored.evidence_tasks, restored.coverage, restored.candidates, restored.reviews) == (
        ("t-1",),
        ("api.example.com|GET /api/BasketItems/{id}|access_control",),
        ("7:proposed",),
        ("rev-1:upheld",),
    )
    assert restored == mark


# ── real database reader ─────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_collect_progress_reads_real_rows(tmp_path):
    engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'hunt.db').as_posix()}")
    await HuntStorage(engine).create_table()
    await PwnAgentStorage(engine).create_table()
    try:
        service = PwnAgentService(engine)
        hunt = HuntService(engine)
        run_id = (await hunt.create_run()).item["id"]
        endpoint = {"method": "GET", "host": "api.example.com", "route_template": "/api/x"}
        candidate = (
            await hunt.create_candidate(
                run_id,
                shared_key="k1",
                write_endpoint=endpoint,
                read_endpoint=endpoint,
                hypothesis="a shared key",
            )
        ).item
        task = (
            await service.create_task(
                run_id,
                title="IDOR on /api/x",
                role="api-audit",
                created_by="person-1",
                request="GET /api/x",
                host="api.example.com",
            )
        ).item
        await service.patch_task(task["id"], status="in_progress")
        await service.patch_task(
            task["id"], status="done", result="candidate", candidate_id=candidate["id"]
        )

        mark = await collect_progress(
            service, None, SCOPE, run_id=run_id, hunt=hunt
        )
        assert mark == ProgressMark(
            evidence_tasks=(task["id"],),
            coverage=(),
            candidates=(f"{candidate['id']}:proposed",),
            reviews=(),
        )
    finally:
        await engine.dispose()
