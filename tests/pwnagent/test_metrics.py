"""Roles metrics of one pwnagent run (tasks.md 8.3, design D17, board contract §5).

Pure arithmetic over plain task dicts (the shape ``GET /board`` publishes)
plus the fold of run-scoped ledger rows. No database, no network, no LLM.

Rules exercised here (one exact assert over the whole object each):

- the seven ``tasks`` categories are exclusive and sum to ``total``;
- a review row never counts in ``tasks``;
- a closed task with no ``result`` is ``unknown``;
- ``reviewed``/``refuted`` belong to the AUTHOR of the reviewed task, never to
  the ``reviewer`` row, and only a closed review counts;
- ``reviewed: 0`` answers ``refuted_percent: null``;
- partial cost (some calls uncosted) keeps the known total and counts the
  unknown calls;
- every call uncosted answers ``cost: null`` (never ``0``);
- no cost mapping at all answers both cost fields ``null``;
- ``useful`` excludes an approved lead whose review was ``refuted``;
- an approved lead counts for the role that PROPOSED it, while the work on it
  counts for the role that WORKS it;
- a role that proposed nothing publishes the five counters as zeros, never
  ``null``.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.ai.llm.models import LLMResponse
from pwnproxy.ai.llm.usage import UsageLedger
from pwnproxy.services.pwnagent.metrics import (
    RoleCost,
    collect_role_metrics,
    compute_role_metrics,
    sum_role_costs,
    task_category,
)

_ZERO_LEADS = {"proposed": 0, "approved": 0, "discarded": 0, "pending": 0, "useful": 0}

_ZERO_TASKS = {
    "total": 0,
    "open": 0,
    "candidate": 0,
    "clean": 0,
    "partial": 0,
    "blocked": 0,
    "discarded": 0,
    "unknown": 0,
}


def _tasks(**counts: int) -> dict[str, int]:
    merged = dict(_ZERO_TASKS)
    merged.update(counts)
    return merged


def _role(role: str, **overrides: object) -> dict:
    """One published role object: every field explicit (no missing keys)."""
    entry: dict[str, object] = {
        "role": role,
        "tasks": dict(_ZERO_TASKS),
        "cost": None,
        "cost_unknown_calls": None,
        "reviewed": 0,
        "refuted": 0,
        "refuted_percent": None,
        "proposals": dict(_ZERO_LEADS),
    }
    entry.update(overrides)
    return entry


def _task(task_id: str, **overrides: object) -> dict:
    row: dict[str, object] = {
        "id": task_id,
        "role": "api-audit",
        "status": "done",
        "result": None,
        "kind": "work",
        "parent_id": None,
        "verdict": None,
        "proposal": None,
        "proposal_decision": None,
    }
    row.update(overrides)
    return row


def _leads(proposed: int, approved: int, discarded: int, pending: int, useful: int) -> dict:
    return {
        "proposed": proposed,
        "approved": approved,
        "discarded": discarded,
        "pending": pending,
        "useful": useful,
    }


class TestTaskCategories:
    def test_categories_are_exclusive_and_sum_to_total(self):
        tasks = [
            _task("t1", status="proposed"),
            _task("t2", status="in_progress"),
            _task("t3", status="awaiting_human"),
            _task("t4", status="done", result="candidate"),
            _task("t5", status="done", result="clean"),
            _task("t6", status="done", result="partial"),
            _task("t7", status="done", result="blocked"),
            _task("t8", status="discarded"),
            _task("t9", status="done", result=None),  # closed, no result recorded
        ]
        result = compute_role_metrics(run_id="r-1", tasks=tasks)
        assert result == {
            "run_id": "r-1",
            "roles": [
                _role(
                    "api-audit",
                    tasks=_tasks(
                        total=9,
                        open=3,
                        candidate=1,
                        clean=1,
                        partial=1,
                        blocked=1,
                        discarded=1,
                        unknown=1,
                    ),
                )
            ],
        }
        for entry in result["roles"]:
            categories = entry["tasks"]
            assert (
                categories["open"]
                + categories["candidate"]
                + categories["clean"]
                + categories["partial"]
                + categories["blocked"]
                + categories["discarded"]
                + categories["unknown"]
            ) == categories["total"]

    def test_a_review_row_never_counts_in_tasks(self):
        tasks = [
            _task("w1", status="done", result="candidate"),
            _task("r1", role="reviewer", status="done", kind="review", parent_id="w1"),
        ]
        result = compute_role_metrics(run_id="r-1", tasks=tasks)
        assert result == {
            "run_id": "r-1",
            "roles": [
                _role(
                    "api-audit",
                    tasks=_tasks(total=1, candidate=1),
                )
            ],
        }

    def test_closed_without_result_is_unknown_never_a_result_bucket(self):
        assert task_category("done", None) == "unknown"
        assert task_category("blocked", None) == "unknown"
        assert task_category("done", "candidate") == "candidate"
        assert task_category("discarded", "candidate") == "discarded"
        assert task_category("in_progress", "candidate") == "open"


class TestReviewsAttribution:
    def test_reviewed_and_refuted_belong_to_the_author_not_the_reviewer(self):
        tasks = [
            _task("w1", status="done", result="candidate"),
            _task("w2", status="done", result="candidate"),
            _task(
                "r1",
                role="reviewer",
                status="done",
                kind="review",
                parent_id="w1",
                verdict="refuted",
            ),
            _task(
                "r2",
                role="reviewer",
                status="done",
                kind="review",
                parent_id="w2",
                verdict="upheld",
            ),
        ]
        result = compute_role_metrics(run_id="r-1", tasks=tasks)
        assert result == {
            "run_id": "r-1",
            "roles": [
                _role(
                    "api-audit",
                    tasks=_tasks(total=2, candidate=2),
                    reviewed=2,
                    refuted=1,
                    refuted_percent=50.0,
                )
            ],
        }

    def test_only_a_closed_review_counts(self):
        tasks = [
            _task("w1", status="done", result="candidate"),
            _task("w2", status="done", result="candidate"),
            _task(
                "r1",
                role="reviewer",
                status="done",
                kind="review",
                parent_id="w1",
                verdict="refuted",
            ),
            # still open (proposed), no verdict yet: does not count
            _task("r2", role="reviewer", status="proposed", kind="review", parent_id="w2"),
            # done without a verdict: not a closed review either
            _task("r3", role="reviewer", status="done", kind="review", parent_id="w2"),
        ]
        result = compute_role_metrics(run_id="r-1", tasks=tasks)
        assert result == {
            "run_id": "r-1",
            "roles": [
                _role(
                    "api-audit",
                    tasks=_tasks(total=2, candidate=2),
                    reviewed=1,
                    refuted=1,
                    refuted_percent=100.0,
                )
            ],
        }

    def test_zero_reviewed_answers_a_null_percentage_never_zero(self):
        result = compute_role_metrics(run_id="r-1", tasks=[_task("w1", result="clean")])
        assert result == {
            "run_id": "r-1",
            "roles": [
                _role(
                    "api-audit",
                    tasks=_tasks(total=1, clean=1),
                    reviewed=0,
                    refuted=0,
                    refuted_percent=None,
                )
            ],
        }


class TestCost:
    def test_partial_cost_keeps_the_known_total_and_counts_unknown_calls(self):
        tasks = [_task("w1", result="candidate")]
        costs = {"api-audit": RoleCost(known_usd=0.42, unknown_calls=3)}
        result = compute_role_metrics(run_id="r-1", tasks=tasks, costs=costs)
        assert result == {
            "run_id": "r-1",
            "roles": [
                _role(
                    "api-audit",
                    tasks=_tasks(total=1, candidate=1),
                    cost=0.42,
                    cost_unknown_calls=3,
                )
            ],
        }

    def test_all_cost_unknown_answers_cost_null_never_zero(self):
        assert sum_role_costs(
            [
                {"agent": "api-audit", "cost_usd": None},
                {"agent": "api-audit", "cost_usd": None},
            ]
        ) == {"api-audit": RoleCost(known_usd=None, unknown_calls=2)}
        tasks = [_task("w1", result="clean")]
        result = compute_role_metrics(
            run_id="r-1",
            tasks=tasks,
            costs={"api-audit": RoleCost(known_usd=None, unknown_calls=2)},
        )
        assert result == {
            "run_id": "r-1",
            "roles": [
                _role(
                    "api-audit",
                    tasks=_tasks(total=1, clean=1),
                    cost=None,
                    cost_unknown_calls=2,
                )
            ],
        }

    def test_no_cost_mapping_leaves_both_cost_fields_null(self):
        result = compute_role_metrics(run_id="r-1", tasks=[_task("w1", result="clean")])
        assert result == {
            "run_id": "r-1",
            "roles": [
                _role(
                    "api-audit",
                    tasks=_tasks(total=1, clean=1),
                    cost=None,
                    cost_unknown_calls=None,
                )
            ],
        }

    def test_a_role_without_cost_entry_answers_null_not_zero(self):
        tasks = [
            _task("w1", role="api-audit", result="clean"),
            _task("w2", role="web-vulns", result="candidate"),
        ]
        costs = {"api-audit": RoleCost(known_usd=0.5, unknown_calls=0)}
        result = compute_role_metrics(run_id="r-1", tasks=tasks, costs=costs)
        assert result == {
            "run_id": "r-1",
            "roles": [
                _role(
                    "api-audit",
                    tasks=_tasks(total=1, clean=1),
                    cost=0.5,
                    cost_unknown_calls=0,
                ),
                _role(
                    "web-vulns",
                    tasks=_tasks(total=1, candidate=1),
                    cost=None,
                    cost_unknown_calls=None,
                ),
            ],
        }

    def test_sum_role_costs_adds_priced_rows_and_ignores_unattributed_ones(self):
        totals = sum_role_costs(
            [
                {"agent": "api-audit", "cost_usd": 0.1},
                {"agent": "api-audit", "cost_usd": 0.2},
                {"agent": "api-audit", "cost_usd": None},
                {"agent": "web-vulns", "cost_usd": None},
                {"agent": None, "cost_usd": 9.9},
            ]
        )
        assert totals == {
            "api-audit": RoleCost(known_usd=0.30000000000000004, unknown_calls=1),
            "web-vulns": RoleCost(known_usd=None, unknown_calls=1),
        }


class TestProposals:
    def test_useful_excludes_a_refuted_candidate_lead(self):
        tasks = [
            _task("o1", role="api-audit", status="in_progress"),
            _task(
                "l1",
                role="web-vulns",
                status="done",
                result="candidate",
                parent_id="o1",
                proposal={"by_role": "api-audit", "reason": "lead", "evidence": []},
                proposal_decision='{"dispatched": true, "closed_result": "candidate"}',
            ),
            _task(
                "r1",
                role="reviewer",
                status="done",
                kind="review",
                parent_id="l1",
                verdict="refuted",
            ),
        ]
        result = compute_role_metrics(run_id="r-1", tasks=tasks)
        assert result == {
            "run_id": "r-1",
            "roles": [
                _role(
                    "api-audit",
                    tasks=_tasks(total=1, open=1),
                    proposals=_leads(1, 1, 0, 0, 0),
                ),
                _role(
                    "web-vulns",
                    tasks=_tasks(total=1, candidate=1),
                    reviewed=1,
                    refuted=1,
                    refuted_percent=100.0,
                ),
            ],
        }

    def test_approved_lead_counts_for_the_proposer_and_work_for_the_worker(self):
        tasks = [
            _task(
                "l1",
                role="web-vulns",
                status="done",
                result="candidate",
                parent_id="o1",
                proposal={"by_role": "api-audit", "reason": "lead", "evidence": []},
                proposal_decision='{"dispatched": true}',
            ),
            _task("w2", role="web-vulns", status="discarded"),
        ]
        result = compute_role_metrics(run_id="r-1", tasks=tasks)
        assert result == {
            "run_id": "r-1",
            "roles": [
                _role(
                    "api-audit",
                    proposals=_leads(1, 1, 0, 0, 1),
                ),
                _role(
                    "web-vulns",
                    tasks=_tasks(total=2, candidate=1, discarded=1),
                ),
            ],
        }

    def test_a_role_with_no_proposals_answers_the_zerocounters_never_null(self):
        result = compute_role_metrics(run_id="r-1", tasks=[_task("w1", result="clean")])
        assert result == {
            "run_id": "r-1",
            "roles": [
                _role(
                    "api-audit",
                    tasks=_tasks(total=1, clean=1),
                )
            ],
        }
        for entry in result["roles"]:
            assert entry["proposals"] == {
                "proposed": 0,
                "approved": 0,
                "discarded": 0,
                "pending": 0,
                "useful": 0,
            }


class TestCollectRoleMetricsCost:
    """``collect_role_metrics`` reads the ledger by run id (real temp SQLite)."""

    @staticmethod
    async def _ledger(engine) -> UsageLedger:
        return UsageLedger(engine)

    @staticmethod
    async def _ok(ledger: UsageLedger, *, agent: str, run_id: str, cost: float | None) -> None:
        await ledger.record_ok(
            LLMResponse(text="ok", provider="p", model="m", cost_usd=cost),
            agent=agent,
            run_id=run_id,
        )

    @pytest.mark.asyncio
    async def test_two_runs_of_the_same_role_each_see_only_their_own_cost(self, tmp_path):
        ledger_engine = create_async_engine(
            f"sqlite+aiosqlite:///{(tmp_path / 'usage.db').as_posix()}"
        )
        ledger = UsageLedger(ledger_engine)
        await self._ok(ledger, agent="api-audit", run_id="r-1", cost=0.5)
        await self._ok(ledger, agent="api-audit", run_id="r-2", cost=2.25)
        service = _FakeService({"r-1": [_task("w1", result="clean")], "r-2": [_task("w2", result="clean")]})

        first = await collect_role_metrics(service, run_id="r-1", ledger=ledger)
        second = await collect_role_metrics(service, run_id="r-2", ledger=ledger)

        assert (
            first["run_id"],
            [(r["role"], r["cost"], r["cost_unknown_calls"]) for r in first["roles"]],
        ) == ("r-1", [("api-audit", 0.5, 0)])
        assert (
            second["run_id"],
            [(r["role"], r["cost"], r["cost_unknown_calls"]) for r in second["roles"]],
        ) == ("r-2", [("api-audit", 2.25, 0)])
        await ledger_engine.dispose()

    @pytest.mark.asyncio
    async def test_one_priced_and_one_unpriced_call_keeps_the_known_cost(self, tmp_path):
        ledger_engine = create_async_engine(
            f"sqlite+aiosqlite:///{(tmp_path / 'usage.db').as_posix()}"
        )
        ledger = UsageLedger(ledger_engine)
        await self._ok(ledger, agent="api-audit", run_id="r-1", cost=0.25)
        await self._ok(ledger, agent="api-audit", run_id="r-1", cost=None)
        service = _FakeService({"r-1": [_task("w1", result="clean")]})

        result = await collect_role_metrics(service, run_id="r-1", ledger=ledger)

        assert result == {
            "run_id": "r-1",
            "roles": [
                _role(
                    "api-audit",
                    tasks=_tasks(total=1, clean=1),
                    cost=0.25,
                    cost_unknown_calls=1,
                )
            ],
        }
        await ledger_engine.dispose()

    @pytest.mark.asyncio
    async def test_an_older_run_without_ledger_rows_answers_both_null(self, tmp_path):
        ledger_engine = create_async_engine(
            f"sqlite+aiosqlite:///{(tmp_path / 'usage.db').as_posix()}"
        )
        ledger = UsageLedger(ledger_engine)
        await self._ok(ledger, agent="api-audit", run_id="r-new", cost=0.5)
        service = _FakeService({"r-old": [_task("w1", result="clean")]})

        result = await collect_role_metrics(service, run_id="r-old", ledger=ledger)

        assert result == {
            "run_id": "r-old",
            "roles": [
                _role(
                    "api-audit",
                    tasks=_tasks(total=1, clean=1),
                    cost=None,
                    cost_unknown_calls=None,
                )
            ],
        }
        await ledger_engine.dispose()

    @pytest.mark.asyncio
    async def test_a_ledger_that_cannot_be_read_answers_null_and_never_raises(self):
        service = _FakeService({"r-1": [_task("w1", result="clean")]})

        class _BrokenLedger:
            async def rows_for_run(self, _run_id: str):
                raise OSError("ai_usage.db is unreadable")

        result = await collect_role_metrics(service, run_id="r-1", ledger=_BrokenLedger())

        assert result == {
            "run_id": "r-1",
            "roles": [
                _role(
                    "api-audit",
                    tasks=_tasks(total=1, clean=1),
                    cost=None,
                    cost_unknown_calls=None,
                )
            ],
        }


class _FakeService:
    """Minimal ``PwnAgentService`` published shape: ``list_tasks(run_id)``."""

    def __init__(self, by_run: dict[str, list[dict]]) -> None:
        self._by_run = by_run

    async def list_tasks(self, run_id: str) -> SimpleNamespace:
        return SimpleNamespace(item={"tasks": self._by_run.get(run_id, [])})
