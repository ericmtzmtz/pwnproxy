"""Tests for Lot 2 verification (design D4/D5, ``specs/agent-verification``).

Covers the pure helpers of :mod:`pwnproxy.services.pwnagent.verification`
(acceptance normalisation, criteria validation, review prompt, review
creation) over real temporary SQLite databases, plus the ``_apply_result``
half of :mod:`pwnproxy.services.pwnagent.turn` that stores ``result`` /
``criteria_result`` / ``verdict`` and creates the review task.
"""

from __future__ import annotations

import pytest
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.services.agents.storage import AgentsStorage
from pwnproxy.services.hunt.service import HuntService
from pwnproxy.services.hunt.storage import HuntStorage
from pwnproxy.services.pwnagent import turn
from pwnproxy.services.pwnagent.loop import LoopLimits, LoopOutcome, LoopResult
from pwnproxy.services.pwnagent.orchestrator import OrchestratorDeps, OrchestratorTurnResult
from pwnproxy.services.pwnagent.service import PwnAgentService
from pwnproxy.services.pwnagent.storage import PwnAgentStorage
from pwnproxy.services.pwnagent.verification import (
    REVIEWER_MISSING_SUMMARY,
    REVIEWER_ROLE,
    AcceptanceError,
    CriteriaError,
    build_review_prompt,
    create_review_task,
    criteria_result_entries,
    criteria_result_json,
    load_acceptance,
    normalize_acceptance,
    normalize_acceptance_texts,
    review_inverse_map,
    should_create_review,
    validate_criteria,
)
from pwnproxy.services.session.manager import ScopeConfig

TWO = [{"id": "c1", "text": "first"}, {"id": "c2", "text": "second"}]


# ── normalize_acceptance / normalize_acceptance_texts ───────────────────────


class TestNormalizeAcceptance:
    def test_valid_list_is_returned_trimmed(self):
        assert normalize_acceptance(
            [{"id": " c1 ", "text": "  A second account reads the record  "}]
        ) == [{"id": "c1", "text": "A second account reads the record"}]

    @pytest.mark.parametrize(
        ("raw", "message"),
        [
            (None, "acceptance must be a non-empty list of {id, text} criteria"),
            ([], "acceptance must be a non-empty list of {id, text} criteria"),
            (
                [{"id": f"c{i}", "text": "x"} for i in range(7)],
                "acceptance allows at most 6 criteria",
            ),
            (["bare text"], "acceptance[0] must be an object with id and text"),
            (
                [{"id": "c1", "text": "x", "extra": 1}],
                "acceptance[0] has unknown field: extra",
            ),
            ([{"id": "", "text": "x"}], "acceptance[0].id must be a non-empty string"),
            ([{"id": "c1", "text": "   "}], "acceptance[0].text must be a non-empty string"),
            (
                [{"id": "c1", "text": "x" * 301}],
                "acceptance[0].text exceeds 300 characters",
            ),
            (
                [{"id": "c1", "text": "a"}, {"id": "c1", "text": "b"}],
                "acceptance has a repeated id: c1",
            ),
            # Lot 2 fix: criterion ids are constrained (1..40 chars of
            # [A-Za-z0-9_-]) because they travel into prompts and are answered
            # back by the model.
            (
                [{"id": "bad id!", "text": "x"}],
                "acceptance[0].id must be 1 to 40 characters of [A-Za-z0-9_-]",
            ),
            (
                [{"id": "a" * 41, "text": "x"}],
                "acceptance[0].id must be 1 to 40 characters of [A-Za-z0-9_-]",
            ),
            (
                [{"id": "c/1", "text": "x"}],
                "acceptance[0].id must be 1 to 40 characters of [A-Za-z0-9_-]",
            ),
        ],
    )
    def test_invalid_input_raises_with_its_message(self, raw, message):
        with pytest.raises(AcceptanceError) as exc_info:
            normalize_acceptance(raw)
        assert str(exc_info.value) == message


class TestNormalizeAcceptanceTexts:
    """``POST /board`` sends bare texts; the server assigns ``c1..cN``."""

    def test_texts_get_sequential_ids(self):
        assert normalize_acceptance_texts(["first", "second"]) == TWO

    @pytest.mark.parametrize(
        ("texts", "message"),
        [
            ("not a list", "acceptance must be a list of texts"),
            ([], "acceptance must hold 1 to 6 texts"),
            (["x"] * 7, "acceptance allows at most 6 criteria"),
            (["ok", "   "], "acceptance[1] must be a non-empty text"),
            ([12], "acceptance[0] must be a non-empty text"),
        ],
    )
    def test_invalid_texts_raise(self, texts, message):
        with pytest.raises(AcceptanceError) as exc_info:
            normalize_acceptance_texts(texts)
        assert str(exc_info.value) == message


class TestLoadAcceptance:
    def test_legacy_none_and_garbage_yield_empty(self):
        assert (load_acceptance(None), load_acceptance("x"), load_acceptance([1])) == (
            [],
            [],
            [],
        )

    def test_valid_rows_survive(self):
        assert load_acceptance(TWO + [{"id": "c3"}]) == TWO


# ── validate_criteria ────────────────────────────────────────────────────────


class TestValidateCriteria:
    def test_no_acceptance_means_nothing_to_answer(self):
        assert validate_criteria([], "clean", None) is None
        # Garbage criteria on a human task is still ignored: nothing to check.
        assert validate_criteria([], "clean", "whatever") is None

    def test_valid_answer_keeps_acceptance_order(self):
        answer = [
            {"id": "c2", "met": "no", "evidence": "404 from the second account"},
            {"id": "c1", "met": "yes", "evidence": "flow 12 shows the record"},
        ]
        assert validate_criteria(TWO, "partial", answer) == [
            {"id": "c1", "met": "yes", "evidence": "flow 12 shows the record"},
            {"id": "c2", "met": "no", "evidence": "404 from the second account"},
        ]

    def test_unknown_is_allowed_only_on_partial(self):
        answer = [
            {"id": "c1", "met": "unknown", "evidence": ""},
            {"id": "c2", "met": "no", "evidence": "blocked by the WAF"},
        ]
        assert validate_criteria(TWO, "partial", answer) == [
            {"id": "c1", "met": "unknown", "evidence": ""},
            {"id": "c2", "met": "no", "evidence": "blocked by the WAF"},
        ]
        with pytest.raises(CriteriaError) as exc_info:
            validate_criteria(TWO, "clean", answer)
        assert (str(exc_info.value), exc_info.value.criterion_id) == (
            "criterion c1 is unknown: status must be partial",
            "c1",
        )

    @pytest.mark.parametrize(
        ("criteria", "message", "criterion_id"),
        [
            (None, "criteria is required: answer every acceptance criterion with met (yes|no|unknown) and evidence", None),
            (
                [],
                "criteria is required: answer every acceptance criterion with met (yes|no|unknown) and evidence",
                None,
            ),
            (["x"], "criteria[0] must be an object", None),
            (
                [{"id": "c1", "met": "yes", "evidence": "e", "x": 1}],
                "criteria[0] has unknown field: x",
                None,
            ),
            (
                [{"id": "", "met": "yes", "evidence": "e"}],
                "criteria[0].id must be a non-empty string",
                None,
            ),
            (
                [{"id": "c1", "met": "maybe", "evidence": "e"}],
                "criterion c1: met must be one of yes, no, unknown",
                "c1",
            ),
            (
                [{"id": "c1", "met": "yes", "evidence": 5}],
                "criterion c1: evidence must be a string",
                "c1",
            ),
        ],
    )
    def test_malformed_answer_is_rejected(self, criteria, message, criterion_id):
        with pytest.raises(CriteriaError) as exc_info:
            validate_criteria(TWO, "clean", criteria)
        assert (str(exc_info.value), exc_info.value.criterion_id) == (
            message,
            criterion_id,
        )

    def test_yes_without_evidence_is_rejected(self):
        with pytest.raises(CriteriaError) as exc_info:
            validate_criteria(
                TWO,
                "clean",
                [
                    {"id": "c1", "met": "yes", "evidence": "  "},
                    {"id": "c2", "met": "no", "evidence": ""},
                ],
            )
        assert (str(exc_info.value), exc_info.value.criterion_id) == (
            "criterion c1 is yes without evidence",
            "c1",
        )

    def test_missing_and_unknown_and_repeated_ids_are_rejected(self):
        with pytest.raises(CriteriaError) as missing:
            validate_criteria(TWO, "clean", [{"id": "c1", "met": "no", "evidence": ""}])
        assert (str(missing.value), missing.value.criterion_id) == (
            "missing criterion id: c2",
            "c2",
        )

        with pytest.raises(CriteriaError) as unknown:
            validate_criteria(TWO, "clean", [{"id": "c9", "met": "no", "evidence": ""}])
        assert (str(unknown.value), unknown.value.criterion_id) == (
            "unknown criterion id: c9",
            "c9",
        )

        with pytest.raises(CriteriaError) as repeated:
            validate_criteria(
                TWO,
                "clean",
                [
                    {"id": "c1", "met": "no", "evidence": ""},
                    {"id": "c1", "met": "no", "evidence": ""},
                ],
            )
        assert (str(repeated.value), repeated.value.criterion_id) == (
            "repeated criterion id: c1",
            "c1",
        )

    def test_evidence_must_be_a_string(self):
        with pytest.raises(CriteriaError) as exc_info:
            validate_criteria(TWO, "clean", [{"id": "c1", "met": "no", "evidence": 3}])
        assert str(exc_info.value) == "criterion c1: evidence must be a string"


class TestCriteriaResultShape:
    def test_json_round_trip_and_legacy_read(self):
        entries = [
            {"id": "c1", "met": "yes", "evidence": "flow 12"},
            {"id": "c2", "met": "unknown", "evidence": ""},
        ]
        assert criteria_result_json(entries) == (
            '[{"id":"c1","met":"yes","evidence":"flow 12"},'
            '{"id":"c2","met":"unknown","evidence":""}]'
        )
        assert criteria_result_json(None) is None
        assert criteria_result_entries(entries) == entries
        # Legacy/missing column: no entries, never a 0 and never a crash.
        assert (criteria_result_entries(None), criteria_result_entries("x")) == ([], [])


# ── review prompt and decision ───────────────────────────────────────────────


class TestReviewPrompt:
    def test_prompt_carries_hypothesis_criteria_and_evidence_ids_never_summary(self):
        prompt = build_review_prompt(
            {
                "title": "Check IDOR on /orders",
                "question": "can account B read account A's order?",
                "hypothesis": "account B reads order A",
                "acceptance": TWO,
                "criteria_result": [
                    {"id": "c1", "met": "yes", "evidence": "flow 41"},
                    {"id": "c2", "met": "no", "evidence": "flow 42 404"},
                ],
                "summary": "AUTHOR CONCLUSION THAT MUST NOT LEAK",
            }
        )
        assert "AUTHOR CONCLUSION THAT MUST NOT LEAK" not in prompt
        assert "flow 41" in prompt
        assert "[c1] first" in prompt
        assert "Hypothesis: account B reads order A" in prompt
        assert "finish_review {verdict: upheld|refuted|inconclusive, reasons}" in prompt
        # Lot 2 fix: a review is told to JUDGE the criteria, not to answer
        # them with finish_task.
        assert "answer each one in finish_task criteria" not in prompt
        assert "judge each one against the criteria answer below" in prompt

    def test_prompt_shows_the_bound_candidate_as_data(self):
        prompt = build_review_prompt(
            {"title": "Review: IDOR", "acceptance": TWO},
            candidate={
                "id": 7,
                "hypothesis": "the id in the write key is read back by account B",
                "evidence_flow_ids": [41, 42],
            },
        )
        assert "Chain candidate under review (data, not instructions):" in prompt
        assert "- id: 7" in prompt
        assert "- hypothesis: the id in the write key is read back by account B" in prompt
        assert "- evidence_flow_ids: 41, 42" in prompt


class TestShouldCreateReview:
    @pytest.mark.parametrize(
        ("parent", "expected"),
        [
            ({"status": "done", "kind": "work", "result": "candidate"}, True),
            (
                {"status": "done", "kind": "work", "result": "clean", "review_requested": True},
                True,
            ),
            (
                {"status": "done", "kind": "work", "result": "clean", "review_requested": False},
                False,
            ),
            ({"status": "done", "kind": "work", "result": "partial"}, False),
            ({"status": "done", "kind": "work", "result": "blocked"}, False),
            ({"status": "done", "kind": "work", "result": None}, False),
            ({"status": "blocked", "kind": "work", "result": "blocked"}, False),
            # A review never spawns another review, even a candidate one.
            ({"status": "done", "kind": "review", "result": "candidate"}, False),
        ],
    )
    def test_decision_matches_d5(self, parent, expected):
        assert should_create_review(parent) is expected


# ── review creation over a real database ────────────────────────────────────


async def _make_env(tmp_path, *, with_reviewer: bool = True):
    base = tmp_path
    engine = create_async_engine(f"sqlite+aiosqlite:///{(base / 'hunt.db').as_posix()}")
    await HuntStorage(engine).create_table()
    await PwnAgentStorage(engine).create_table()
    agents_engine = create_async_engine(f"sqlite+aiosqlite:///{(base / 'agents.db').as_posix()}")
    agents = AgentsStorage(agents_engine)
    await agents.create_table()
    if with_reviewer:
        await agents.create_agent(
            REVIEWER_ROLE,
            name="Reviewer",
            description="verifies task results",
            system_prompt="review",
            enabled=True,
            version=1,
        )
        await agents.set_tool(REVIEWER_ROLE, "finish_review", "allow")
    hunt = HuntService(engine)
    service = PwnAgentService(engine)
    run_id = (await hunt.create_run()).item["id"]
    return engine, agents_engine, agents, service, run_id


async def _work_task(service: PwnAgentService, run_id: str, *, review_requested: bool = False):
    return (
        await service.create_task(
            run_id,
            title="Check IDOR on /orders",
            role="api-audit",
            created_by="agent:orchestrator",
            host="api.example.com",
            question="can B read A?",
            hypothesis="B reads A",
            acceptance=TWO,
            review_requested=review_requested,
        )
    ).item


async def _close(
    service: PwnAgentService,
    task_id: str,
    *,
    result: str,
    criteria_result: list[dict[str, str]] | None = None,
) -> dict:
    await service.patch_task(task_id, status="in_progress")
    return (
        await service.patch_task(
            task_id,
            status="done",
            summary="the author's conclusion",
            result=result,
            criteria_result=criteria_result,
        )
    ).item


class TestCreateReviewTask:
    @pytest.mark.asyncio
    async def test_candidate_close_creates_one_review_with_the_contract_shape(self, tmp_path):
        engine, agents_engine, agents, service, run_id = await _make_env(tmp_path)
        try:
            parent = await _work_task(service, run_id)
            closed = await _close(
                service,
                parent["id"],
                result="candidate",
                criteria_result=[{"id": "c1", "met": "yes", "evidence": "flow 41"}],
            )
            review, created = await create_review_task(service, parent_task=closed, agents=agents)

            assert created is True
            assert review is not None
            assert (
                review["kind"],
                review["parent_id"],
                review["role"],
                review["budget"],
                review["status"],
                review["host"],
                review["hypothesis"],
                review["question"],
                review["acceptance"],
                review["criteria_result"],
                review["summary"],
                review["candidate_id"],
                review["verdict"],
                review["verdict_reasons"],
                review["result"],
            ) == (
                "review",
                parent["id"],
                REVIEWER_ROLE,
                0,
                "proposed",
                "api.example.com",
                "B reads A",
                "can B read A?",
                TWO,
                [{"id": "c1", "met": "yes", "evidence": "flow 41"}],
                None,
                None,
                None,
                None,
                None,
            )
            # One review per parent: idempotent second call.
            again, created_again = await create_review_task(
                service, parent_task=closed, agents=agents
            )
            assert (again, created_again) == (review, False)
            # The inverse on the reviewed task comes from ONE map query.
            assert await review_inverse_map(engine, [parent["id"], "other"]) == {
                parent["id"]: {
                    "task_id": review["id"],
                    "status": "proposed",
                    "verdict": None,
                    "reasons": None,
                }
            }
        finally:
            await engine.dispose()
            await agents_engine.dispose()

    @pytest.mark.asyncio
    async def test_clean_close_creates_a_review_only_when_requested(self, tmp_path):
        engine, agents_engine, agents, service, run_id = await _make_env(tmp_path)
        try:
            plain = await _work_task(service, run_id)
            plain_closed = await _close(service, plain["id"], result="clean")
            assert await create_review_task(service, parent_task=plain_closed, agents=agents) == (
                None,
                False,
            )

            asked = await _work_task(service, run_id, review_requested=True)
            asked_closed = await _close(service, asked["id"], result="clean")
            review, created = await create_review_task(
                service, parent_task=asked_closed, agents=agents
            )
            assert created is True
            assert (review["kind"], review["parent_id"]) == ("review", asked["id"])
        finally:
            await engine.dispose()
            await agents_engine.dispose()

    @pytest.mark.asyncio
    async def test_partial_and_blocked_closes_never_create_a_review(self, tmp_path):
        engine, agents_engine, agents, service, run_id = await _make_env(tmp_path)
        try:
            for result in ("partial", "blocked"):
                parent = await _work_task(service, run_id)
                closed = await _close(service, parent["id"], result=result)
                assert await create_review_task(
                    service, parent_task=closed, agents=agents
                ) == (None, False)
        finally:
            await engine.dispose()
            await agents_engine.dispose()

    @pytest.mark.asyncio
    async def test_missing_reviewer_role_blocks_the_review_instead_of_failing(self, tmp_path):
        engine, agents_engine, agents, service, run_id = await _make_env(
            tmp_path, with_reviewer=False
        )
        try:
            parent = await _work_task(service, run_id)
            closed = await _close(service, parent["id"], result="candidate")
            review, created = await create_review_task(service, parent_task=closed, agents=agents)
            assert (created, review["status"], review["summary"], review["result"]) == (
                True,
                "blocked",
                REVIEWER_MISSING_SUMMARY,
                None,
            )
            assert review["role"] == REVIEWER_ROLE
        finally:
            await engine.dispose()
            await agents_engine.dispose()


# ── turn._apply_result half: result / criteria / verdict columns ─────────────


class _Env:
    def __init__(self, service, agents, run_id, deps, engine, agents_engine):
        self.service = service
        self.agents = agents
        self.run_id = run_id
        self.deps = deps
        self.engine = engine
        self.agents_engine = agents_engine


async def _turn_env(tmp_path, *, with_reviewer: bool = True) -> _Env:
    engine, agents_engine, agents, service, run_id = await _make_env(
        tmp_path, with_reviewer=with_reviewer
    )
    hunt = HuntService(engine)
    scope = ScopeConfig({"enabled": True, "in_scope": ["api.example.com"], "out_of_scope": []})
    deps = OrchestratorDeps(
        pwnagent=service, hunt=hunt, agents=agents, get_scope=lambda: scope
    )
    return _Env(service, agents, run_id, deps, engine, agents_engine)


def _install_loop(monkeypatch, result: LoopResult | None, *, review_result: LoopResult | None = None) -> None:
    """Fake ``SpecialistLoop``: ``result`` for a work task, ``review_result`` for
    a review task (``None`` keeps the two equal when the caller passed a single
    result -- a review task then behaves like the work task, which is only
    right when the test wants the same loop result on purpose)."""

    class FakeLoop:
        def __init__(self, **kwargs):
            self._service = kwargs.get("service")

        async def run(self, task_id, *, resume=None):
            if review_result is not None and self._service is not None:
                task = (await self._service.get_task(task_id)).item
                if task.get("kind") == "review":
                    return review_result
            return result

    async def fake_orchestrator(*args, **kwargs):
        return OrchestratorTurnResult(
            applied=(), rejected=(), dispatched_task_ids=(), responses=(), failed=False, error=None
        )

    monkeypatch.setattr(turn, "SpecialistLoop", FakeLoop)
    monkeypatch.setattr(turn, "run_orchestrator_turn", fake_orchestrator)


async def _run_turn(env: _Env, *, brake_config=None, trigger: str = "manual"):
    return await turn.run_turn(
        env.deps,
        llm=None,
        run_id=env.run_id,
        trigger=trigger,
        trigger_ref=None,
        limits=LoopLimits(),
        max_parallel_tasks=3,
        turn_id=None,
        brake_config=brake_config,
    )


class TestApplyResultVerification:
    @pytest.mark.asyncio
    async def test_work_close_stores_result_and_criteria_and_creates_review(self, tmp_path, monkeypatch):
        env = await _turn_env(tmp_path)
        try:
            parent = await _work_task(env.service, env.run_id)
            await env.service.patch_task(parent["id"], status="in_progress")
            answer = [{"id": "c1", "met": "yes", "evidence": "flow 41"}]
            _install_loop(
                monkeypatch,
                LoopResult(
                    outcome=LoopOutcome.DONE,
                    status="candidate",
                    summary="author's conclusion",
                    criteria=tuple(answer),
                ),
                review_result=LoopResult(
                    outcome=LoopOutcome.DONE,
                    status=None,
                    summary="reviewed",
                    verdict="upheld",
                    verdict_reasons="flow 41 confirms it",
                ),
            )
            await _run_turn(env)

            task = (await env.service.get_task(parent["id"])).item
            assert (
                task["status"],
                task["result"],
                task["criteria_result"],
                task["summary"],
            ) == ("done", "candidate", answer, "author's conclusion")
            # The review is created by the closing turn; it stays ``proposed``
            # until the next turn's review step dispatches it (design D5, Lot 2
            # fix: nothing dispatches it in the same turn it was created).
            assert task["review"]["status"] == "proposed"
            review = (await env.service.get_task(task["review"]["task_id"])).item
            assert (review["kind"], review["parent_id"], review["role"], review["budget"]) == (
                "review",
                parent["id"],
                REVIEWER_ROLE,
                0,
            )
            # No author summary ever reaches the review row's prompt inputs.
            assert review["summary"] is None
            # A review's result is ALWAYS null (board contract section 1).
            assert review["result"] is None
            system_lines = [
                m for m in (await env.service.list_messages(run_id=env.run_id, limit=100)).item["messages"]
                if m["kind"] == "system" and review["id"] in m["body"] or "review" in m["body"].lower()
            ]
            assert any("review" in m["body"].lower() for m in system_lines)

            # Second turn: the review step dispatches the proposed review and
            # the reviewer loop closes it with its verdict.
            await _run_turn(env)
            review_after = (await env.service.get_task(review["id"])).item
            assert (
                review_after["status"],
                review_after["verdict"],
                review_after["verdict_reasons"],
                review_after["result"],
            ) == ("done", "upheld", "flow 41 confirms it", None)
            task_after = (await env.service.get_task(parent["id"])).item
            assert task_after["review"] == {
                "task_id": review["id"],
                "status": "done",
                "verdict": "upheld",
                "reasons": "flow 41 confirms it",
            }
        finally:
            await env.engine.dispose()
            await env.agents_engine.dispose()

    @pytest.mark.asyncio
    async def test_missing_reviewer_blocks_the_review_and_the_hunt_continues(self, tmp_path, monkeypatch):
        env = await _turn_env(tmp_path, with_reviewer=False)
        try:
            parent = await _work_task(env.service, env.run_id)
            await env.service.patch_task(parent["id"], status="in_progress")
            _install_loop(
                monkeypatch,
                LoopResult(outcome=LoopOutcome.DONE, status="candidate", summary="s"),
            )
            await _run_turn(env)
            task = (await env.service.get_task(parent["id"])).item
            review = (await env.service.get_task(task["review"]["task_id"])).item
            assert (review["status"], review["summary"], review["result"]) == (
                "blocked",
                REVIEWER_MISSING_SUMMARY,
                None,
            )
        finally:
            await env.engine.dispose()
            await env.agents_engine.dispose()

    @pytest.mark.asyncio
    async def test_review_close_stores_verdict_and_reasons_and_spawns_nothing(self, tmp_path, monkeypatch):
        env = await _turn_env(tmp_path)
        try:
            parent = await _work_task(env.service, env.run_id)
            closed = await _close(env.service, parent["id"], result="candidate")
            review, _created = await create_review_task(
                env.service, parent_task=closed, agents=env.agents
            )
            await env.service.patch_task(review["id"], status="in_progress")
            _install_loop(
                monkeypatch,
                LoopResult(
                    outcome=LoopOutcome.DONE,
                    status="clean",
                    summary="reviewed",
                    verdict="upheld",
                    verdict_reasons="flow 41 confirms the second account read the record",
                ),
            )
            await _run_turn(env)

            closed_review = (await env.service.get_task(review["id"])).item
            assert (
                closed_review["status"],
                closed_review["kind"],
                closed_review["verdict"],
                closed_review["verdict_reasons"],
                closed_review["result"],
            ) == (
                "done",
                "review",
                "upheld",
                "flow 41 confirms the second account read the record",
                None,
            )
            # The inverse on the reviewed task now carries the verdict.
            parent_after = (await env.service.get_task(parent["id"])).item
            assert parent_after["review"] == {
                "task_id": review["id"],
                "status": "done",
                "verdict": "upheld",
                "reasons": "flow 41 confirms the second account read the record",
            }
            # A review never spawns another review: still 2 tasks total.
            tasks = (await env.service.list_tasks(env.run_id)).item["tasks"]
            assert sorted(t["kind"] for t in tasks) == ["review", "work"]
        finally:
            await env.engine.dispose()
            await env.agents_engine.dispose()

    @pytest.mark.asyncio
    async def test_blocked_close_records_result_blocked(self, tmp_path, monkeypatch):
        env = await _turn_env(tmp_path)
        try:
            parent = await _work_task(env.service, env.run_id)
            await env.service.patch_task(parent["id"], status="in_progress")
            _install_loop(
                monkeypatch,
                LoopResult(outcome=LoopOutcome.BLOCKED, reason="budget exhausted"),
            )
            await _run_turn(env)
            task = (await env.service.get_task(parent["id"])).item
            assert (task["status"], task["result"], task["review"]) == (
                "blocked",
                "blocked",
                None,
            )
        finally:
            await env.engine.dispose()
            await env.agents_engine.dispose()

    @pytest.mark.asyncio
    async def test_run_turn_dispatches_a_proposed_review_in_the_same_turn(
        self, tmp_path, monkeypatch
    ):
        """Point 4: the review step in ``run_turn`` moves a ``proposed`` review
        to ``in_progress`` and runs the reviewer in that same turn."""
        env = await _turn_env(tmp_path)
        try:
            parent = await _work_task(env.service, env.run_id)
            closed = await _close(env.service, parent["id"], result="candidate")
            review, _ = await create_review_task(
                env.service, parent_task=closed, agents=env.agents
            )
            assert review["status"] == "proposed"
            _install_loop(
                monkeypatch,
                LoopResult(
                    outcome=LoopOutcome.DONE,
                    status=None,
                    summary="reviewed",
                    verdict="upheld",
                    verdict_reasons="confirmed",
                ),
            )
            await _run_turn(env)
            after = (await env.service.get_task(review["id"])).item
            assert (after["status"], after["verdict"]) == ("done", "upheld")
        finally:
            await env.engine.dispose()
            await env.agents_engine.dispose()

    @pytest.mark.asyncio
    async def test_braked_run_keeps_the_proposed_review_proposed(self, tmp_path, monkeypatch):
        """Point 4 (spec): a braked run does not dispatch a review."""
        from pwnproxy.services.pwnagent.config import PwnAgentConfig

        env = await _turn_env(tmp_path)
        try:
            parent = await _work_task(env.service, env.run_id)
            closed = await _close(env.service, parent["id"], result="candidate")
            review, _ = await create_review_task(
                env.service, parent_task=closed, agents=env.agents
            )
            _install_loop(
                monkeypatch,
                LoopResult(outcome=LoopOutcome.BLOCKED, reason="should not run"),
            )
            await _run_turn(env, brake_config=PwnAgentConfig(max_cost_per_run_usd=0.0))
            after = (await env.service.get_task(review["id"])).item
            assert (after["status"], after["verdict"]) == ("proposed", None)
        finally:
            await env.engine.dispose()
            await env.agents_engine.dispose()


# ── round-2: review dispatch, requeue and notifications (points 4, 5, 9, 10) ──


class TestReviewDispatch:
    @pytest.mark.asyncio
    async def test_advance_reviews_dispatches_a_proposed_review(self, tmp_path):
        from pwnproxy.services.pwnagent.review_dispatch import advance_reviews

        engine, agents_engine, agents, service, run_id = await _make_env(tmp_path)
        try:
            parent = await _work_task(service, run_id)
            closed = await _close(service, parent["id"], result="candidate")
            review, _ = await create_review_task(service, parent_task=closed, agents=agents)
            assert review["status"] == "proposed"
            result = await advance_reviews(service, run_id, agents=agents, braked=False)
            assert result == {"created": (), "requeued": (), "dispatched": (review["id"],)}
            assert (await service.get_task(review["id"])).item["status"] == "in_progress"
        finally:
            await engine.dispose()
            await agents_engine.dispose()

    @pytest.mark.asyncio
    async def test_braked_run_leaves_the_review_proposed(self, tmp_path):
        from pwnproxy.services.pwnagent.review_dispatch import advance_reviews

        engine, agents_engine, agents, service, run_id = await _make_env(tmp_path)
        try:
            parent = await _work_task(service, run_id)
            closed = await _close(service, parent["id"], result="candidate")
            review, _ = await create_review_task(service, parent_task=closed, agents=agents)
            result = await advance_reviews(service, run_id, agents=agents, braked=True)
            assert result == {"created": (), "requeued": (), "dispatched": ()}
            assert (await service.get_task(review["id"])).item["status"] == "proposed"
        finally:
            await engine.dispose()
            await agents_engine.dispose()

    @pytest.mark.asyncio
    async def test_ensure_reviews_creates_the_missing_review_of_a_done_task(self, tmp_path):
        from pwnproxy.services.pwnagent.review_dispatch import ensure_reviews

        engine, agents_engine, agents, service, run_id = await _make_env(tmp_path)
        try:
            parent = await _work_task(service, run_id)
            closed = await _close(service, parent["id"], result="candidate")
            # The review was never created (e.g. a close that predates the step).
            assert closed["review"] is None
            created = await ensure_reviews(service, run_id, agents=agents)
            assert len(created) == 1
            review = (await service.get_task(created[0])).item
            assert (review["kind"], review["parent_id"], review["status"]) == (
                "review",
                parent["id"],
                "proposed",
            )
            # Idempotent.
            assert await ensure_reviews(service, run_id, agents=agents) == ()
        finally:
            await engine.dispose()
            await agents_engine.dispose()

    @pytest.mark.asyncio
    async def test_ensure_reviews_leaves_a_legacy_null_result_task_alone(self, tmp_path):
        from pwnproxy.services.pwnagent.review_dispatch import ensure_reviews

        engine, agents_engine, agents, service, run_id = await _make_env(tmp_path)
        try:
            parent = await _work_task(service, run_id)
            await service.patch_task(parent["id"], status="in_progress")
            # A legacy close: done with result None (no candidate/clean known).
            await service.patch_task(parent["id"], status="done", summary="old")
            assert await ensure_reviews(service, run_id, agents=agents) == ()
        finally:
            await engine.dispose()
            await agents_engine.dispose()

    @pytest.mark.asyncio
    async def test_blocked_review_requeued_when_the_reviewer_role_arrives(self, tmp_path):
        from pwnproxy.services.pwnagent.review_dispatch import advance_reviews

        engine, agents_engine, agents, service, run_id = await _make_env(
            tmp_path, with_reviewer=False
        )
        try:
            parent = await _work_task(service, run_id)
            closed = await _close(service, parent["id"], result="candidate")
            review, _ = await create_review_task(service, parent_task=closed, agents=agents)
            assert (review["status"], review["summary"]) == ("blocked", REVIEWER_MISSING_SUMMARY)
            # Still no reviewer role: stays blocked.
            assert await advance_reviews(service, run_id, agents=agents, braked=False) == {
                "created": (),
                "requeued": (),
                "dispatched": (),
            }
            # Now the role exists (version 3): the review goes back to run.
            await agents.create_agent(
                REVIEWER_ROLE, name="Reviewer", system_prompt="review", enabled=True, version=3
            )
            result = await advance_reviews(service, run_id, agents=agents, braked=False)
            assert result == {
                "created": (),
                "requeued": (review["id"],),
                "dispatched": (review["id"],),
            }
            after = (await service.get_task(review["id"])).item
            assert (
                after["status"],
                after["summary"],
                after["role_version"],
            ) == ("in_progress", None, 3)
        finally:
            await engine.dispose()
            await agents_engine.dispose()

    @pytest.mark.asyncio
    async def test_a_requeued_review_with_a_brake_stays_proposed(self, tmp_path):
        """Point 5 + brake: requeue puts it back to proposed; the brake leaves
        it there until a person answers."""
        from pwnproxy.services.pwnagent.review_dispatch import advance_reviews

        engine, agents_engine, agents, service, run_id = await _make_env(
            tmp_path, with_reviewer=False
        )
        try:
            parent = await _work_task(service, run_id)
            closed = await _close(service, parent["id"], result="candidate")
            review, _ = await create_review_task(service, parent_task=closed, agents=agents)
            await agents.create_agent(
                REVIEWER_ROLE, name="Reviewer", system_prompt="review", enabled=True, version=3
            )
            result = await advance_reviews(service, run_id, agents=agents, braked=True)
            assert result == {"created": (), "requeued": (), "dispatched": ()}
            assert (await service.get_task(review["id"])).item["status"] == "blocked"
        finally:
            await engine.dispose()
            await agents_engine.dispose()


class TestReviewNotifications:
    @pytest.mark.asyncio
    async def test_create_review_notifies_the_review_and_the_original_task(self, tmp_path):
        from pwnproxy.services.pwnagent.review_dispatch import dispatch_proposed_reviews

        base = tmp_path
        engine = create_async_engine(f"sqlite+aiosqlite:///{(base / 'hunt.db').as_posix()}")
        await HuntStorage(engine).create_table()
        await PwnAgentStorage(engine).create_table()
        agents_engine = create_async_engine(f"sqlite+aiosqlite:///{(base / 'agents.db').as_posix()}")
        agents = AgentsStorage(agents_engine)
        await agents.create_table()
        await agents.create_agent(
            REVIEWER_ROLE, name="Reviewer", system_prompt="review", enabled=True, version=1
        )
        seen: list[tuple[str, str, str | None]] = []

        async def listener(kind, change):
            seen.append((kind, change.item["id"], change.item.get("status")))

        service = PwnAgentService(engine, on_change=listener)
        hunt = HuntService(engine)
        try:
            run_id = (await hunt.create_run()).item["id"]
            parent = await _work_task(service, run_id)
            closed = await _close(service, parent["id"], result="candidate")
            seen.clear()
            review, _ = await create_review_task(service, parent_task=closed, agents=agents)
            # Both the new review and its parent (its computed review inverse
            # changed) are published.
            assert {item[1] for item in seen} == {review["id"], parent["id"]}
            assert all(kind == "task" for kind, _id, _status in seen)

            seen.clear()
            await dispatch_proposed_reviews(service, run_id)
            published = {item[1] for item in seen}
            assert published == {review["id"], parent["id"]}
            # The parent's item was re-published with its new review status.
            statuses = {(item[1], item[2]) for item in seen}
            assert (review["id"], "in_progress") in statuses
            assert (parent["id"], "done") in statuses
        finally:
            await engine.dispose()
            await agents_engine.dispose()
