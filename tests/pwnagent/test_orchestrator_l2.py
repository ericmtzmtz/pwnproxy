"""Orchestrator and coverage tests for Lot 2 (design D4/D5/D6).

- 2.2: ``create_task`` without ``acceptance`` is rejected and no task is
  created; the accepted criteria travel to the task row.
- 2.7: ``update_candidate`` to ``confirmed`` needs an ``upheld`` review of a
  task bound to that ``candidate_id``; the rejection lands in ``hunt_events``
  and the candidate is untouched; a review of another candidate (or a
  refuted review) is refused.
- 2.8: :mod:`pwnproxy.services.pwnagent.coverage` (pure arithmetic plus the
  map read), the digest's coverage section and the gaps in the second
  consecutive ``suggest_stop`` question.
"""

from __future__ import annotations

import json

import pytest
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.ai.llm.models import LLMResponse
from pwnproxy.ai.llm.testing import FakeLLMClient
from pwnproxy.services.agents.seeds import seed_default_agents
from pwnproxy.services.agents.storage import AgentsStorage
from pwnproxy.services.cartographer.schemas import CartographerRunSummary, EndpointEntry
from pwnproxy.services.cartographer.storage import CartographerStorage
from pwnproxy.services.hunt.service import HuntService
from pwnproxy.services.hunt.storage import HuntStorage
from pwnproxy.services.pwnagent.brake import record_suggest_stop
from pwnproxy.services.pwnagent.coverage import (
    GAP_REASON_NO_FINISHED_TASK,
    GAPS_LIMIT,
    NO_IN_SCOPE_HOSTS_REASON,
    NO_MAP_REASON,
    MapHost,
    compute_coverage,
    done_work_hosts,
    read_map_hosts,
)
from pwnproxy.services.pwnagent.orchestrator import (
    DIGEST_MAX_BYTES,
    AppliedAction,
    DigestInputs,
    OrchestratorDeps,
    OrchestratorTurnResult,
    RejectedAction,
    build_digest,
    collect_digest_inputs,
    run_orchestrator_turn,
)
from pwnproxy.services.pwnagent.service import PwnAgentService
from pwnproxy.services.pwnagent.storage import PwnAgentStorage
from pwnproxy.services.session.manager import ScopeConfig

_ACC = [{"id": "c1", "text": "the answer is recorded"}]
SCOPE = ScopeConfig({"enabled": True, "in_scope": ["*.example.com"], "out_of_scope": []})


def _actions_payload(actions: list) -> str:
    return json.dumps({"actions": actions})


class _Env:
    def __init__(self, service, hunt, agents, run_id, deps, engines, scope):
        self.service = service
        self.hunt = hunt
        self.agents = agents
        self.run_id = run_id
        self.deps = deps
        self.engines = engines
        self.scope = scope

    async def close(self) -> None:
        for engine in self.engines:
            await engine.dispose()

    async def make_run(self) -> str:
        return (await self.hunt.create_run()).item["id"]


async def _make_env(tmp_path, *, cartographer: CartographerStorage | None = None) -> _Env:
    engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'hunt.db').as_posix()}")
    await HuntStorage(engine).create_table()
    await PwnAgentStorage(engine).create_table()
    agents_engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'agents.db').as_posix()}")
    agents = AgentsStorage(agents_engine)
    await agents.create_table()
    await seed_default_agents(agents)
    hunt = HuntService(engine)
    service = PwnAgentService(engine)
    scope = SCOPE
    deps = OrchestratorDeps(
        pwnagent=service,
        hunt=hunt,
        agents=agents,
        get_scope=lambda: scope,
        get_cartographer=(lambda: cartographer) if cartographer is not None else None,
    )
    env = _Env(service, hunt, agents, "", deps, (engine, agents_engine), scope)
    env.run_id = await env.make_run()
    return env


def _llm_for(actions: list) -> tuple[FakeLLMClient, str]:
    reply = _actions_payload(actions)
    return FakeLLMClient([reply]), reply


async def _turn(env: _Env, llm: FakeLLMClient, run_id: str) -> OrchestratorTurnResult:
    return await run_orchestrator_turn(
        env.deps, llm, run_id=run_id, trigger="manual", trigger_ref=None, max_parallel_tasks=3
    )


def _expected_result(reply: str, applied=(), rejected=(), dispatched=(), failed=False, error=None):
    return OrchestratorTurnResult(
        applied=tuple(applied),
        rejected=tuple(rejected),
        dispatched_task_ids=tuple(dispatched),
        responses=(LLMResponse(text=reply, provider="fake", model="fake-1"),),
        failed=failed,
        error=error,
    )


async def _db_tasks(env: _Env, run_id: str) -> list[dict]:
    return (await env.service.list_tasks(run_id)).item["tasks"]


async def _db_messages(env: _Env, run_id: str) -> list[dict]:
    return (await env.service.list_messages(run_id=run_id, limit=500)).item["messages"]


class TestCreateTaskAcceptance:
    @pytest.mark.asyncio
    async def test_missing_acceptance_is_rejected_and_no_task_is_created(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            llm, reply = _llm_for(
                [{"action": "create_task", "role": "api-audit", "title": "t", "host": "a.example.com"}]
            )
            result = await _turn(env, llm, env.run_id)
            assert result == _expected_result(
                reply,
                rejected=(
                    RejectedAction(0, "create_task", "acceptance is required: 1 to 6 {id, text} criteria"),
                ),
                failed=True,
                error="all actions rejected",
            )
            assert await _db_tasks(env, env.run_id) == []
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_acceptance_is_stored_with_server_ids_and_review_flag(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            llm, reply = _llm_for(
                [
                    {
                        "action": "create_task",
                        "role": "api-audit",
                        "title": "t",
                        "host": "a.example.com",
                        "acceptance": [{"id": "c1", "text": "first"}, {"id": "c2", "text": "second"}],
                        "review": True,
                    }
                ]
            )
            result = await _turn(env, llm, env.run_id)
            tasks = await _db_tasks(env, env.run_id)
            assert result == _expected_result(
                reply, applied=(AppliedAction(0, "create_task", tasks[0]["id"]),)
            )
            assert (tasks[0]["acceptance"], tasks[0]["review_requested"], tasks[0]["kind"]) == (
                [{"id": "c1", "text": "first"}, {"id": "c2", "text": "second"}],
                True,
                "work",
            )
        finally:
            await env.close()

    @pytest.mark.parametrize(
        ("acceptance", "fragment"),
        [
            ([], "acceptance is required"),
            (["bare"], "invalid acceptance"),
            ([{"id": "c1", "text": "x"}, {"id": "c1", "text": "y"}], "invalid acceptance"),
            ([{"id": "c1", "text": "x" * 301}], "invalid acceptance"),
        ],
    )
    @pytest.mark.asyncio
    async def test_invalid_acceptance_is_rejected(self, tmp_path, acceptance, fragment):
        env = await _make_env(tmp_path)
        try:
            llm, reply = _llm_for(
                [
                    {
                        "action": "create_task",
                        "role": "api-audit",
                        "title": "t",
                        "acceptance": acceptance,
                    }
                ]
            )
            result = await _turn(env, llm, env.run_id)
            assert len(result.rejected) == 1
            assert result.rejected[0].action == "create_task"
            assert fragment in result.rejected[0].reason
            assert await _db_tasks(env, env.run_id) == []
        finally:
            await env.close()


class TestCreateTaskCandidateAndReviewer:
    @pytest.mark.asyncio
    async def test_create_task_with_a_known_candidate_binds_it(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            candidate = (
                await env.hunt.create_candidate(
                    env.run_id,
                    shared_key="k",
                    write_endpoint={
                        "method": "POST",
                        "host": "api.example.com",
                        "route_template": "/a",
                    },
                    read_endpoint={"method": "GET", "host": "api.example.com", "route_template": "/a"},
                    hypothesis="h",
                    evidence_flow_ids=[7],
                )
            ).item
            llm, reply = _llm_for(
                [
                    {
                        "action": "create_task",
                        "role": "api-audit",
                        "title": "probe",
                        "host": "api.example.com",
                        "acceptance": _ACC,
                        "candidate_id": candidate["id"],
                    }
                ]
            )
            result = await _turn(env, llm, env.run_id)
            tasks = await _db_tasks(env, env.run_id)
            assert result == _expected_result(
                reply, applied=(AppliedAction(0, "create_task", tasks[0]["id"]),)
            )
            assert tasks[0]["candidate_id"] == str(candidate["id"])
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_create_task_with_an_unknown_candidate_is_rejected(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            llm, reply = _llm_for(
                [
                    {
                        "action": "create_task",
                        "role": "api-audit",
                        "title": "probe",
                        "host": "api.example.com",
                        "acceptance": _ACC,
                        "candidate_id": 999,
                    }
                ]
            )
            result = await _turn(env, llm, env.run_id)
            assert result == _expected_result(
                reply,
                rejected=(RejectedAction(0, "create_task", "unknown candidate"),),
                failed=True,
                error="all actions rejected",
            )
            assert await _db_tasks(env, env.run_id) == []
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_reviewer_role_is_not_assignable_by_the_orchestrator(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            # The native reviewer role exists and is enabled: the rejection is
            # the attribution rule, not "unknown or disabled role".
            await env.agents.create_agent(
                "reviewer", name="Reviewer", system_prompt="You review.", model=None
            )
            llm, reply = _llm_for(
                [
                    {
                        "action": "create_task",
                        "role": "reviewer",
                        "title": "review it",
                        "host": "api.example.com",
                        "acceptance": _ACC,
                    }
                ]
            )
            result = await _turn(env, llm, env.run_id)
            assert result == _expected_result(
                reply,
                rejected=(
                    RejectedAction(
                        0,
                        "create_task",
                        "role reviewer is not assignable: reviews are created by code",
                    ),
                ),
                failed=True,
                error="all actions rejected",
            )
            assert await _db_tasks(env, env.run_id) == []
        finally:
            await env.close()


async def _candidate(env: _Env, run_id: str) -> dict:
    """A ``testing`` candidate that clears every D18/D20 gate to confirm."""
    endpoint = {"method": "POST", "host": "api.example.com", "route_template": "/a"}
    candidate = (
        await env.hunt.create_candidate(
            run_id,
            shared_key="k",
            write_endpoint=endpoint,
            read_endpoint=endpoint,
            hypothesis="h",
            evidence_flow_ids=[7],
        )
    ).item
    await env.hunt.update_candidate(
        run_id, candidate["id"], status="testing", outcome_finding_id="F-1"
    )
    await env.hunt.triage_candidate(run_id, candidate["id"], verdict="will_pay")
    return (await env.hunt.list_candidates(run_id)).item["candidates"][0]


async def _review_task(env: _Env, run_id: str, candidate_id: int, *, verdict: str) -> str:
    """A done review task bound to *candidate_id* with *verdict*."""
    parent = (
        await env.service.create_task(
            run_id,
            title="work",
            role="api-audit",
            created_by="agent:orchestrator",
            host="api.example.com",
            acceptance=_ACC,
            candidate_id=str(candidate_id),
        )
    ).item
    review = (
        await env.service.create_task(
            run_id,
            title="Review: work",
            role="reviewer",
            created_by="agent:verification",
            host="api.example.com",
            acceptance=_ACC,
            kind="review",
            parent_id=parent["id"],
            candidate_id=str(candidate_id),
        )
    ).item
    await env.service.patch_task(review["id"], status="in_progress")
    await env.service.patch_task(
        review["id"], status="done", summary="r", verdict=verdict, verdict_reasons="reasons"
    )
    await env.service.patch_task(parent["id"], status="discarded", summary="replaced")
    return review["id"]


class TestUpdateCandidateGate:
    @pytest.mark.asyncio
    async def test_confirmed_without_any_review_is_rejected_and_recorded(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            candidate = await _candidate(env, env.run_id)
            llm, reply = _llm_for(
                [
                    {
                        "action": "update_candidate",
                        "candidate_id": candidate["id"],
                        "status": "confirmed",
                    }
                ]
            )
            result = await _turn(env, llm, env.run_id)
            assert result == _expected_result(
                reply,
                rejected=(
                    RejectedAction(
                        0,
                        "update_candidate",
                        f"confirmation needs an upheld review for candidate {candidate['id']} (no review exists)",
                    ),
                ),
                failed=True,
                error="all actions rejected",
            )
            stored = (await env.hunt.list_candidates(env.run_id)).item["candidates"][0]
            assert stored["status"] == "testing"
            events = (await env.hunt.list_events(run_id=env.run_id, limit=500)).item["events"]
            details = [
                e["payload"]["detail"]
                for e in events
                if isinstance(e.get("payload"), dict) and "detail" in e["payload"]
            ]
            assert any(
                f"confirmation needs an upheld review for candidate {candidate['id']}" in d
                for d in details
            )
        finally:
            await env.close()

    @pytest.mark.parametrize("verdict", ["refuted", "inconclusive"])
    @pytest.mark.asyncio
    async def test_confirmed_with_a_non_upheld_review_is_rejected(self, tmp_path, verdict):
        env = await _make_env(tmp_path)
        try:
            candidate = await _candidate(env, env.run_id)
            await _review_task(env, env.run_id, candidate["id"], verdict=verdict)
            llm, reply = _llm_for(
                [
                    {
                        "action": "update_candidate",
                        "candidate_id": candidate["id"],
                        "status": "confirmed",
                    }
                ]
            )
            result = await _turn(env, llm, env.run_id)
            assert result.rejected == (
                RejectedAction(
                    0,
                    "update_candidate",
                    f"confirmation needs an upheld review for candidate {candidate['id']} "
                    "(refuted/inconclusive)",
                ),
            )
            stored = (await env.hunt.list_candidates(env.run_id)).item["candidates"][0]
            assert stored["status"] == "testing"
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_confirmed_with_an_upheld_review_of_another_candidate_is_rejected(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            candidate = await _candidate(env, env.run_id)
            other = (
                await env.hunt.create_candidate(
                    env.run_id,
                    shared_key="k2",
                    write_endpoint={"method": "POST", "host": "api.example.com", "route_template": "/b"},
                    read_endpoint={"method": "GET", "host": "api.example.com", "route_template": "/b"},
                    hypothesis="h2",
                )
            ).item
            await _review_task(env, env.run_id, other["id"], verdict="upheld")
            llm, reply = _llm_for(
                [
                    {
                        "action": "update_candidate",
                        "candidate_id": candidate["id"],
                        "status": "confirmed",
                    }
                ]
            )
            result = await _turn(env, llm, env.run_id)
            assert result.rejected == (
                RejectedAction(
                    0,
                    "update_candidate",
                    f"confirmation needs an upheld review for candidate {candidate['id']} (no review exists)",
                ),
            )
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_confirmed_with_an_upheld_review_is_applied(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            candidate = await _candidate(env, env.run_id)
            await _review_task(env, env.run_id, candidate["id"], verdict="upheld")
            llm, reply = _llm_for(
                [
                    {
                        "action": "update_candidate",
                        "candidate_id": candidate["id"],
                        "status": "confirmed",
                    }
                ]
            )
            result = await _turn(env, llm, env.run_id)
            assert result == _expected_result(
                reply,
                applied=(AppliedAction(0, "update_candidate", str(candidate["id"])),),
            )
            stored = (await env.hunt.list_candidates(env.run_id)).item["candidates"][0]
            assert stored["status"] == "confirmed"
        finally:
            await env.close()


# ── 2.8 coverage ────────────────────────────────────────────────────────────


class TestComputeCoverage:
    def test_covered_hosts_percent_and_gaps(self):
        hosts = [
            MapHost("api.example.com"),
            MapHost("shop.example.com"),
            MapHost("other.example.com"),
        ]
        result = compute_coverage(
            run_id="r-1",
            hosts_in_map=hosts,
            scope=ScopeConfig({"enabled": True, "in_scope": ["*.example.com"], "out_of_scope": []}),
            done_work_hosts={"api.example.com"},
        )
        assert result == {
            "run_id": "r-1",
            "available": True,
            "reason": None,
            "hosts": {"covered": 1, "total": 3, "percent": 33.3},
            "gaps": [
                {"host": "shop.example.com", "reason": GAP_REASON_NO_FINISHED_TASK},
                {"host": "other.example.com", "reason": GAP_REASON_NO_FINISHED_TASK},
            ],
            "gaps_total": 2,
        }

    def test_gaps_are_capped_at_ten_and_totals_keep_all(self):
        hosts = [MapHost(f"h{i:02d}.example.com") for i in range(14)]
        result = compute_coverage(
            run_id="r-1",
            hosts_in_map=hosts,
            scope=ScopeConfig({"enabled": True, "in_scope": ["*.example.com"], "out_of_scope": []}),
            done_work_hosts=set(),
        )
        assert (
            len(result["gaps"]),
            result["gaps_total"],
            result["hosts"],
            GAPS_LIMIT,
        ) == (10, 14, {"covered": 0, "total": 14, "percent": 0.0}, 10)

    def test_out_of_scope_and_discarded_hosts_do_not_count(self):
        hosts = [
            MapHost("api.example.com"),
            MapHost("evil.org"),
            MapHost("blocked.example.com", discarded=True),
        ]
        result = compute_coverage(
            run_id="r-1",
            hosts_in_map=hosts,
            scope=ScopeConfig(
                {
                    "enabled": True,
                    "in_scope": ["*.example.com"],
                    "out_of_scope": ["blocked.example.com"],
                }
            ),
            done_work_hosts={"api.example.com", "evil.org"},
        )
        assert result == {
            "run_id": "r-1",
            "available": True,
            "reason": None,
            "hosts": {"covered": 1, "total": 1, "percent": 100.0},
            "gaps": [],
            "gaps_total": 0,
        }

    def test_scope_off_counts_no_host(self):
        result = compute_coverage(
            run_id="r-1",
            hosts_in_map=[MapHost("api.example.com")],
            scope=ScopeConfig({"enabled": False, "in_scope": []}),
            done_work_hosts={"api.example.com"},
        )
        assert result == {
            "run_id": "r-1",
            "available": False,
            "reason": NO_IN_SCOPE_HOSTS_REASON,
            "hosts": None,
            "gaps": None,
            "gaps_total": None,
        }

    def test_no_map_is_not_available_never_zero_percent(self):
        assert compute_coverage(
            run_id="r-1",
            hosts_in_map=None,
            scope=SCOPE,
            done_work_hosts=set(),
        ) == {
            "run_id": "r-1",
            "available": False,
            "reason": NO_MAP_REASON,
            "hosts": None,
            "gaps": None,
            "gaps_total": None,
        }

    def test_map_without_in_scope_hosts_has_its_own_reason(self):
        result = compute_coverage(
            run_id="r-1",
            hosts_in_map=[MapHost("evil.org")],
            scope=ScopeConfig({"enabled": True, "in_scope": ["*.example.com"], "out_of_scope": []}),
            done_work_hosts=set(),
        )
        assert (
            result["available"],
            result["reason"],
            result["hosts"],
            result["gaps"],
            result["gaps_total"],
        ) == (False, NO_IN_SCOPE_HOSTS_REASON, None, None, None)

    # Lot 2 fix: hosts are compared normalized on BOTH sides -- an upper-case
    # map host, a default port, a trailing dot on the task side all count as
    # the same host.
    @pytest.mark.parametrize(
        ("map_host", "task_host"),
        [
            ("API.shop.example.com", "api.shop.example.com"),
            ("api.shop.example.com", "API.shop.example.com"),
            ("api.shop.example.com:443", "api.shop.example.com"),
            ("api.shop.example.com", "api.shop.example.com:443"),
            ("api.shop.example.com:80", "api.shop.example.com"),
            ("api.shop.example.com", "api.shop.example.com:80"),
            ("api.shop.example.com:8443", "api.shop.example.com:8443"),
        ],
    )
    def test_hosts_compare_normalized(self, map_host, task_host):
        result = compute_coverage(
            run_id="r-1",
            hosts_in_map=[MapHost(map_host)],
            scope=ScopeConfig({"enabled": True, "in_scope": ["*.example.com"], "out_of_scope": []}),
            done_work_hosts={task_host},
        )
        assert result == {
            "run_id": "r-1",
            "available": True,
            "reason": None,
            "hosts": {"covered": 1, "total": 1, "percent": 100.0},
            "gaps": [],
            "gaps_total": 0,
        }

    def test_duplicate_hosts_in_the_map_count_once(self):
        hosts = [MapHost("api.example.com"), MapHost("API.example.com:443")]
        result = compute_coverage(
            run_id="r-1",
            hosts_in_map=hosts,
            scope=ScopeConfig({"enabled": True, "in_scope": ["*.example.com"], "out_of_scope": []}),
            done_work_hosts={"api.example.com"},
        )
        assert result["hosts"] == {"covered": 1, "total": 1, "percent": 100.0}
        assert (result["gaps"], result["gaps_total"]) == ([], 0)


class TestDoneWorkHosts:
    def test_counts_only_done_work_tasks_with_a_host(self):
        tasks = [
            {"kind": "work", "status": "done", "host": "api.example.com:443"},
            {"kind": "work", "status": "done", "host": "API.example.com"},
            {"kind": "work", "status": "done", "host": None},
            {"kind": "work", "status": "in_progress", "host": "open.example.com"},
            {"kind": "review", "status": "done", "host": "review.example.com"},
        ]
        assert done_work_hosts(tasks) == {"api.example.com"}


async def _make_cartographer(tmp_path):
    tmp_path.mkdir(parents=True, exist_ok=True)
    engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'cartographer.db').as_posix()}")
    storage = CartographerStorage(engine)
    await storage.create_table()
    return storage, engine


def _endpoint_row(host: str, path: str, category: str = "in_scope", kind: str = "shadow"):
    return EndpointEntry(
        kind=kind,
        method="GET",
        host=host,
        path_template=path,
        category=category,
        risk="low",
    )


def _summary(run_id: str = "run-1", **overrides) -> CartographerRunSummary:
    data = {
        "run_id": run_id,
        "session_id": "demo",
        "status": "completed",
        "llm_status": "ok",
        "llm_note": "",
        "started_at": "2026-12-30T00:00:00+00:00",
        "finished_at": "2026-12-30T00:05:00+00:00",
        "bundles_scanned": 1,
        "shadow_endpoints_count": 0,
    }
    data.update(overrides)
    return CartographerRunSummary(**data)


class _FakeTreeStorage:
    """Fake cartographer storage exercising get_tree pagination and errors."""

    def __init__(self, pages: dict[str | None, list[dict]], *, total: int, error: Exception | None = None):
        self.pages = pages
        self.total = total
        self.error = error
        self.calls: list[tuple[str | None, int, int]] = []

    async def get_tree(self, *, node: str | None = None, limit: int = 100, offset: int = 0):
        self.calls.append((node, limit, offset))
        if node is None:
            return {"has_run": True, "children": [{"id": "cat-1", "kind": "category"}]}
        if self.error is not None:
            raise self.error
        return {
            "children": self.pages.get(node, [])[offset : offset + limit],
            "total_children": self.total,
        }


class TestReadMapHostsPagination:
    @pytest.mark.asyncio
    async def test_reads_every_page_of_a_large_category(self):
        # _TREE_PAGE is 1000: build 1005 hosts in one category and check the
        # second page is read with the right offset.
        all_hosts = [{"id": f"h{i}", "host": f"h{i:04d}.example.com"} for i in range(1005)]
        storage = _FakeTreeStorage({None: [], "cat-1": all_hosts}, total=1005)
        hosts = await read_map_hosts(storage)
        assert len(hosts or []) == 1005
        offsets = [offset for node, _limit, offset in storage.calls if node == "cat-1"]
        assert offsets == [0, 1000]

    @pytest.mark.asyncio
    async def test_only_a_missing_category_node_is_skipped_not_any_error(self):
        from pwnproxy.services.cartographer.tree import NodeNotFound

        storage = _FakeTreeStorage({}, total=0, error=NodeNotFound("gone"))
        assert await read_map_hosts(storage) == []
        storage = _FakeTreeStorage({}, total=0, error=RuntimeError("db broke"))
        with pytest.raises(RuntimeError, match="db broke"):
            await read_map_hosts(storage)


class TestReadMapHosts:
    @pytest.mark.asyncio
    async def test_no_run_is_none(self, tmp_path):
        storage, engine = await _make_cartographer(tmp_path)
        try:
            assert await read_map_hosts(storage) is None
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_hosts_come_from_the_tree_with_active_discard_flag(self, tmp_path):
        storage, engine = await _make_cartographer(tmp_path)
        try:
            await storage.save_run(
                _summary("c-1"),
                endpoints=[
                    _endpoint_row("api.example.com", "/a"),
                    _endpoint_row("api.example.com", "/b"),
                    _endpoint_row("shop.example.com", "/x"),
                ],
            )
            hosts = await read_map_hosts(storage)
            assert sorted((h.host, h.discarded) for h in hosts or []) == [
                ("api.example.com", False),
                ("shop.example.com", False),
            ]
        finally:
            await engine.dispose()


class TestCoverageDigest:
    @pytest.mark.asyncio
    async def test_digest_carries_coverage_totals_and_gaps(self, tmp_path):
        cart, cart_engine = await _make_cartographer(tmp_path / "cart")
        (tmp_path / "cart").mkdir(parents=True, exist_ok=True)
        env = await _make_env(tmp_path, cartographer=cart)
        try:
            await cart.save_run(
                _summary("c-1"),
                endpoints=[
                    _endpoint_row("api.example.com", "/a"),
                    _endpoint_row("shop.example.com", "/x"),
                ],
            )
            await env.service.create_task(
                env.run_id,
                title="probe",
                role="api-audit",
                created_by="agent:orchestrator",
                host="api.example.com",
                acceptance=_ACC,
            )
            task = (await _db_tasks(env, env.run_id))[0]
            await env.service.patch_task(task["id"], status="in_progress")
            await env.service.patch_task(
                task["id"],
                status="done",
                summary="s",
                result="clean",
                criteria_result=[{"id": "c1", "met": "yes", "evidence": "flow 1"}],
            )
            inputs = await collect_digest_inputs(
                env.deps, run_id=env.run_id, trigger="manual", trigger_ref=None, max_parallel_tasks=3
            )
            digest = json.loads(build_digest(inputs))
            assert digest["coverage"] == {
                "run_id": env.run_id,
                "available": True,
                "reason": None,
                "hosts": {"covered": 1, "total": 2, "percent": 50.0},
                "gaps": [{"host": "shop.example.com", "reason": GAP_REASON_NO_FINISHED_TASK}],
                "gaps_total": 1,
            }
        finally:
            await env.close()
            await cart_engine.dispose()

    @pytest.mark.asyncio
    async def test_digest_without_map_carries_available_false(self, tmp_path):
        cart, cart_engine = await _make_cartographer(tmp_path)
        env = await _make_env(tmp_path, cartographer=cart)
        try:
            inputs = await collect_digest_inputs(
                env.deps, run_id=env.run_id, trigger="manual", trigger_ref=None, max_parallel_tasks=3
            )
            digest = json.loads(build_digest(inputs))
            assert digest["coverage"] == {
                "run_id": env.run_id,
                "available": False,
                "reason": NO_MAP_REASON,
                "hosts": None,
                "gaps": None,
                "gaps_total": None,
            }
        finally:
            await env.close()
            await cart_engine.dispose()

    def test_pure_digest_without_coverage_renders_no_section(self):
        inputs = DigestInputs(
            run_id="run-1",
            run_status="running",
            started_at="2026-12-29T00:00:00+00:00",
            scope_in=("*.example.com",),
            scope_out=(),
            trigger_type="manual",
            trigger_ref=None,
            trigger_text=None,
            tasks=(),
            pending_approvals=(),
            messages=(),
            candidates=(),
            budget={"run_id": "run-1", "budget": None, "hosts": [], "total_spent": 0},
        )
        assert "coverage" not in json.loads(build_digest(inputs))

    def test_gaps_shrink_before_the_totals_when_over_the_digest_cap(self):
        gaps = [{"host": f"h{i:02d}-" + "x" * 40 + ".example.com", "reason": GAP_REASON_NO_FINISHED_TASK} for i in range(10)]
        coverage = {
            "run_id": "run-1",
            "available": True,
            "reason": None,
            "hosts": {"covered": 1, "total": 11, "percent": 9.1},
            "gaps": gaps,
            "gaps_total": 10,
        }
        tasks = tuple(
            {
                "id": f"{i:08d}-0000-4000-8000-000000000000",
                "status": "proposed",
                "role": "api-audit",
                "host": "api.example.com",
                "title": f"task-{i}-" + "t" * 90,
                "summary": "s" * 200,
                "priority": 10 + i,
            }
            for i in range(5)
        )
        messages = tuple(
            {"author": "person-1", "kind": "text", "body": f"m{i:02d}:" + "y" * 290} for i in range(20)
        )
        inputs = DigestInputs(
            run_id="run-1",
            run_status="running",
            started_at="2026-12-29T00:00:00+00:00",
            scope_in=tuple(f"in-{i:03d}-" + "x" * 60 for i in range(200)),
            scope_out=(),
            trigger_type="manual",
            trigger_ref=None,
            trigger_text=None,
            tasks=tasks,
            pending_approvals=(),
            messages=messages,
            candidates=(),
            budget={"run_id": "run-1", "budget": None, "hosts": [], "total_spent": 0},
            coverage=coverage,
        )
        text = build_digest(inputs)
        parsed = json.loads(text)
        assert len(text.encode("utf-8")) <= DIGEST_MAX_BYTES
        assert parsed["coverage"]["hosts"] == {"covered": 1, "total": 11, "percent": 9.1}
        assert parsed["coverage"]["gaps_total"] == 10
        assert len(parsed["coverage"]["gaps"]) <= len(gaps)

    def test_gaps_are_trimmed_before_any_task_or_candidate_row_is_lost(self):
        """Lot 2 fix (D6): gaps shrink first once the messages cannot shrink.

        Build a digest where, before the fix, 5 open tasks and 2 candidates
        would have been dropped while 10 gap examples still fit. Now the gaps
        are sacrificed first: every task and candidate survives.
        """
        gaps = [
            {"host": f"g{i:02d}-" + "x" * 400 + ".example.com", "reason": GAP_REASON_NO_FINISHED_TASK}
            for i in range(10)
        ]
        coverage = {
            "run_id": "run-1",
            "available": True,
            "reason": None,
            "hosts": {"covered": 0, "total": 10, "percent": 0.0},
            "gaps": gaps,
            "gaps_total": 10,
        }
        tasks = tuple(
            {
                "id": f"{i:08d}-0000-4000-8000-000000000000",
                "status": "in_progress",
                "role": "api-audit",
                "host": "api.example.com",
                "title": f"task-{i}-" + "t" * 40,
                "priority": 10 + i,
            }
            for i in range(3)
        )
        candidates = tuple(
            {"id": i + 1, "status": "testing", "hypothesis": "c" * 120} for i in range(2)
        )
        messages = tuple(
            {"author": "person-1", "kind": "text", "body": f"m{i:02d}:" + "y" * 290} for i in range(5)
        )
        # Baseline inputs without coverage (under the cap, with all rows).
        base = DigestInputs(
            run_id="run-1",
            run_status="running",
            started_at="2026-12-29T00:00:00+00:00",
            scope_in=(),
            scope_out=(),
            trigger_type="manual",
            trigger_ref=None,
            trigger_text=None,
            tasks=tasks,
            pending_approvals=(),
            messages=messages,
            candidates=candidates,
            budget={"run_id": "run-1", "budget": None, "hosts": [], "total_spent": 0},
        )
        base_size = len(build_digest(base).encode("utf-8"))
        # With coverage the gaps push it over the cap; only the gaps shrink:
        # every open task and candidate survives.
        assert base_size < DIGEST_MAX_BYTES
        inputs = DigestInputs(
            run_id=base.run_id,
            run_status=base.run_status,
            started_at=base.started_at,
            scope_in=base.scope_in,
            scope_out=base.scope_out,
            trigger_type=base.trigger_type,
            trigger_ref=base.trigger_ref,
            trigger_text=base.trigger_text,
            tasks=base.tasks,
            pending_approvals=base.pending_approvals,
            messages=base.messages,
            candidates=base.candidates,
            budget=base.budget,
            coverage=coverage,
        )
        text = build_digest(inputs)
        parsed = json.loads(text)
        assert len(text.encode("utf-8")) <= DIGEST_MAX_BYTES
        assert len(parsed["tasks"]) == 3
        assert len(parsed["candidates"]) == 2
        assert parsed["coverage"]["gaps_total"] == 10
        assert len(parsed["coverage"]["gaps"]) < 10

    def test_digest_task_rows_carry_only_the_valued_lote2_fields(self):
        """Lot 2 fix (board contract section 1 / point 6): a review task is
        marked ``kind: review``, a task with a result/candidate shows them and
        the computed ``review`` inverse shows as ``{status, verdict}``; a plain
        work task without any carries none of them."""
        tasks = (
            {
                "id": "00000001-0000-4000-8000-000000000000",
                "status": "in_progress",
                "kind": "work",
                "role": "api-audit",
                "host": "api.example.com",
                "title": "work",
                "priority": 50,
            },
            {
                "id": "00000002-0000-4000-8000-000000000000",
                "status": "done",
                "kind": "work",
                "role": "api-audit",
                "host": "api.example.com",
                "title": "done work",
                "priority": 50,
                "result": "candidate",
                "candidate_id": "7",
                "review": {
                    "task_id": "00000003-0000-4000-8000-000000000000",
                    "status": "done",
                    "verdict": "upheld",
                    "reasons": "fine",
                },
            },
            {
                "id": "00000003-0000-4000-8000-000000000000",
                "status": "done",
                "kind": "review",
                "role": "reviewer",
                "host": "api.example.com",
                "title": "Review: done work",
                "priority": 50,
                "result": None,
                "verdict": "upheld",
            },
        )
        inputs = DigestInputs(
            run_id="run-1",
            run_status="running",
            started_at="2026-12-29T00:00:00+00:00",
            scope_in=(),
            scope_out=(),
            trigger_type="manual",
            trigger_ref=None,
            trigger_text=None,
            tasks=tasks,
            pending_approvals=(),
            messages=(),
            candidates=(),
            budget={"run_id": "run-1", "budget": None, "hosts": [], "total_spent": 0},
        )
        rows = json.loads(build_digest(inputs))["tasks"]
        by_id = {row["id"]: row for row in rows}
        plain = by_id["00000001"]
        assert {"kind", "result", "candidate_id", "review"}.isdisjoint(plain)
        covered = by_id["00000002"]
        assert (covered["result"], covered["candidate_id"], covered["review"]) == (
            "candidate",
            "7",
            {"status": "done", "verdict": "upheld"},
        )
        assert "kind" not in covered
        review_row = by_id["00000003"]
        assert (review_row["kind"], "result" in review_row) == ("review", False)


class TestSuggestStopGaps:
    @pytest.mark.asyncio
    async def test_second_consecutive_suggestion_lists_the_gap_hosts(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            first = await record_suggest_stop(env.service, env.run_id, "first")
            assert first.consecutive is False
            second = await record_suggest_stop(
                env.service,
                env.run_id,
                "second",
                gaps=[{"host": "shop.example.com", "reason": GAP_REASON_NO_FINISHED_TASK}],
            )
            assert second.consecutive is True
            messages = await _db_messages(env, env.run_id)
            question = next(m for m in messages if m["kind"] == "question")
            assert question["payload"] == {"brake": "suggest_stop"}
            assert 'First suggestion: "first".' in question["body"]
            assert 'Second suggestion: "second".' in question["body"]
            assert (
                "Reply to this question to continue the run."
                " Hosts without finished work: shop.example.com."
            ) in question["body"]
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_second_suggestion_without_gaps_keeps_the_plain_body(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            await record_suggest_stop(env.service, env.run_id, "first")
            await record_suggest_stop(env.service, env.run_id, "second")
            messages = await _db_messages(env, env.run_id)
            question = next(m for m in messages if m["kind"] == "question")
            assert "Hosts without finished work" not in question["body"]
        finally:
            await env.close()
