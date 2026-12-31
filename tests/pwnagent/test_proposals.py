"""Specialist-proposed leads (Lot 2b, tasks 2b.1/2b.2/2b.4/2b.5/2b.6/2b.7).

Real temporary SQLite databases and real services (same arrangement as
``tests/pwnagent/test_orchestrator_l2.py``). No real LLM, no network.

Covered here:

- 2b.1: ``propose_task`` creates a ``proposed`` task with the lead (suggested
  role, reason, evidence of the same session) and never dispatches it.
- 2b.2: origin task and depth stored; server-enforced duplicate, depth max 2,
  5 per origin task and per-run cap -- one negative case per limit.
- 2b.4: the target specialist's prompt carries the ORIGINAL evidence ids plus
  the question/reason marked as untrusted data, never a proposer's summary.
- 2b.5: the cartographer explorer is an ordinary task tagged in ``expected``;
  ``EXPLORER_TOOLS`` has no ``request`` tool.
- 2b.6: "needs your account" is ``awaiting_human`` with
  ``waiting.kind = "account"``, never discarded nor confirmed.
- 2b.7: :func:`proposal_metrics` counts proposed/approved/discarded/pending/
  useful per proposing role, outcomes exclusive.
"""

from __future__ import annotations

import asyncio
import inspect

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.services.agents.seeds import LOCAL_TOOLS, REQUEST_TOOLS
from pwnproxy.services.hunt.service import HuntService
from pwnproxy.services.hunt.storage import HuntStorage
from pwnproxy.services.pwnagent.proposals import (
    EXPLORER_TASK_TAG,
    EXPLORER_TOOLS,
    MAX_EVIDENCE,
    MAX_PROPOSALS_PER_RUN,
    MAX_PROPOSALS_PER_TASK,
    PROPOSE_TASK_TOOL,
    ProposalRefused,
    normalize_evidence_flow_ids,
    proposal_metrics,
    proposal_prompt_block,
    task_is_explorer,
)
from pwnproxy.services.pwnagent.service import PwnAgentService
from pwnproxy.services.pwnagent.storage import PwnAgentStorage

_ACC = [{"id": "c1", "text": "the answer is recorded"}]


class _Env:
    def __init__(self, service, hunt, engine, run_id):
        self.service = service
        self.hunt = hunt
        self.engine = engine
        self.run_id = run_id

    async def close(self) -> None:
        await self.engine.dispose()


async def _make_env(tmp_path, *, flow_ids: list[int] | None = None, role_ok=None) -> _Env:
    """hunt.db with both tables plus real flows rows when *flow_ids* given.

    The service gets a flow checker (queries only the proposed ids) and a role
    checker, mirroring the wiring the API builds per request.
    """
    engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'hunt.db').as_posix()}")
    await HuntStorage(engine).create_table()
    await PwnAgentStorage(engine).create_table()
    if flow_ids is not None:
        await _create_flow_rows(engine, flow_ids)

    async def _flow_checker(wanted: list[int]) -> set[int]:
        if not wanted:
            return set()
        marks = ", ".join(f":id{i}" for i in range(len(wanted)))
        params = {f"id{i}": flow_id for i, flow_id in enumerate(wanted)}
        async with engine.connect() as conn:
            rows = (await conn.execute(text(f"SELECT id FROM flows WHERE id IN ({marks})"), params)).fetchall()
        return {int(row[0]) for row in rows}

    async def _role_checker(role: str) -> bool:
        if role_ok is not None:
            result = role_ok(role)
            if inspect.isawaitable(result):
                result = await result
            return bool(result)
        return role in ("api-audit", "web-vulns", "pwnproxy")

    hunt = HuntService(engine)
    service = PwnAgentService(engine, flow_id_checker=_flow_checker, role_checker=_role_checker)
    env = _Env(service, hunt, engine, "")
    env.run_id = (await hunt.create_run()).item["id"]
    return env


async def _create_flow_rows(engine, flow_ids: list[int]) -> None:
    async with engine.begin() as conn:
        await conn.execute(
            text(
                "CREATE TABLE IF NOT EXISTS flows ("
                "id INTEGER PRIMARY KEY, method VARCHAR(16), url TEXT, "
                "status_code INTEGER, timestamp TEXT)"
            )
        )
        for flow_id in flow_ids:
            await conn.execute(
                text(
                    "INSERT OR IGNORE INTO flows (id, method, url, status_code, timestamp) "
                    "VALUES (:id, 'GET', 'http://a.example.com/x', 200, '2026-12-31T00:00:00Z')"
                ),
                {"id": flow_id},
            )


async def _seed_origin(env: _Env, **overrides) -> dict:
    """An origin task already being worked on (``in_progress``).

    Only a task in ``in_progress`` may leave a lead, so an origin that is
    meant to propose is seeded as the loop runs it: created and then
    dispatched.
    """
    fields = dict(
        title="origin work",
        role="api-audit",
        created_by="orchestrator",
        host="a.example.com",
        acceptance=_ACC,
    )
    fields.update(overrides)
    origin = (await env.service.create_task(env.run_id, **fields)).item
    return (await env.service.patch_task(origin["id"], status="in_progress")).item


async def _propose(env: _Env, origin: dict, **overrides):
    fields = dict(
        origin_task_id=str(origin["id"]),
        suggested_role="web-vulns",
        title="lead title",
        reason="the endpoint leaked another user's email",
        question="does the email belong to another user?",
        evidence_flow_ids=[],
    )
    fields.update(overrides)
    return await env.service.propose_task(env.run_id, **fields)


# ── 2b.1: propose_task creates a proposed task and never dispatches ──────────


class TestProposeTaskCreatesAProposedLead:
    @pytest.mark.asyncio
    async def test_proposal_is_a_proposed_task_with_origin_depth_and_evidence(self, tmp_path):
        env = await _make_env(tmp_path, flow_ids=[11, 12])
        try:
            origin = await _seed_origin(env)
            change = await _propose(env, origin, evidence_flow_ids=[11])
            item = change.item

            assert (
                item["status"],
                item["role"],
                item["title"],
                item["host"],
                item["question"],
                item["parent_id"],
                item["depth"],
                item["created_by"],
                item["kind"],
                item["acceptance"],
                item["result"],
                item["candidate_id"],
                item["review_requested"],
                item["proposal"],
                item["discard_reason"],
                item["waiting"],
            ) == (
                "proposed",
                "web-vulns",
                "lead title",
                None,
                "does the email belong to another user?",
                origin["id"],
                1,
                "agent:proposal",
                "work",
                None,
                None,
                None,
                False,
                {
                    "by_role": "api-audit",
                    "reason": "the endpoint leaked another user's email",
                    "evidence": [{"type": "flow", "id": "11"}],
                },
                None,
                None,
            )

            # Board read: the lead sits there as proposed; nothing started
            # it (the origin is the only task in progress, the one that
            # proposed it).
            tasks = (await env.service.list_tasks(env.run_id)).item["tasks"]
            assert [(t["id"], t["status"]) for t in tasks] == [
                (origin["id"], "in_progress"),
                (item["id"], "proposed"),
            ]
            assert [t["status"] for t in tasks if t["id"] == item["id"]] == ["proposed"]
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_proposal_host_is_normalized_and_kept(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            origin = await _seed_origin(env)
            item = (await _propose(env, origin, host="API.Example.com ")).item
            assert (item["host"], item["proposal"]["evidence"]) == ("api.example.com", [])
        finally:
            await env.close()


# ── 2b.2: server limits, one negative case per limit ─────────────────────────


class TestProposalLimits:
    @pytest.mark.asyncio
    async def test_duplicate_role_and_host_against_active_task_is_refused(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            origin = await _seed_origin(env)
            first = (await _propose(env, origin, host="a.example.com")).item
            with pytest.raises(ProposalRefused) as caught:
                await _propose(env, origin, host="A.example.com", title="another")
            assert caught.value.code == "duplicate"
            # The original lead is untouched and no second row exists.
            tasks = (await env.service.list_tasks(env.run_id)).item["tasks"]
            assert [t["id"] for t in tasks if t["id"] != origin["id"]] == [first["id"]]
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_duplicate_against_a_finished_task_is_not_a_duplicate(self, tmp_path):
        """Only ACTIVE tasks block: a done/discarded task with the same
        role+host does not make a new lead a duplicate."""
        env = await _make_env(tmp_path)
        try:
            origin = await _seed_origin(env)
            first = (await _propose(env, origin, host="a.example.com")).item
            await env.service.patch_task(first["id"], status="discarded", discard_reason="not now")
            second = (await _propose(env, origin, host="a.example.com", title="again")).item
            assert (second["status"], second["id"] != first["id"]) == ("proposed", True)
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_depth_two_origin_cannot_propose(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            root = await _seed_origin(env)
            level1 = (await _propose(env, root, host="b.example.com", suggested_role="web-vulns")).item
            # level1 is dispatched (it is the task working on the lead) -> its
            # own lead is depth 2: allowed.
            await env.service.patch_task(level1["id"], status="in_progress")
            level2 = (await _propose(env, level1, host="c.example.com", suggested_role="api-audit")).item
            assert (level1["depth"], level2["depth"]) == (1, 2)

            # A depth-2 task being worked on may not propose another lead.
            await env.service.patch_task(level2["id"], status="in_progress")
            with pytest.raises(ProposalRefused) as caught:
                await _propose(env, level2, host="d.example.com", suggested_role="pwnproxy")
            assert caught.value.code == "depth_limit"
            tasks = (await env.service.list_tasks(env.run_id)).item["tasks"]
            assert len(tasks) == 3
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_fifth_lead_allowed_sixth_is_refused(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            origin = await _seed_origin(env)
            roles = ["web-vulns", "api-audit", "pwnproxy", "web-vulns", "api-audit"]
            hosts = ["h1.example.com", "h2.example.com", "h3.example.com", "h4.example.com", "h5.example.com"]
            created = [await _propose(env, origin, suggested_role=r, host=h) for r, h in zip(roles, hosts, strict=True)]
            assert [c.item["status"] for c in created] == ["proposed"] * MAX_PROPOSALS_PER_TASK

            with pytest.raises(ProposalRefused) as caught:
                await _propose(env, origin, suggested_role="pwnproxy", host="h6.example.com")
            assert caught.value.code == "task_proposal_limit"
            tasks = (await env.service.list_tasks(env.run_id)).item["tasks"]
            assert len(tasks) == 1 + MAX_PROPOSALS_PER_TASK
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_the_origins_review_row_does_not_count_against_the_per_task_limit(self, tmp_path):
        """The 5-per-origin cap counts PROPOSALS (rows carrying ``proposal``).
        A review row whose ``parent_id`` is the origin is not a proposal: the
        5th lead is still allowed with the review row present and the 6th is
        refused by the cap."""
        env = await _make_env(tmp_path)
        try:
            origin = await _seed_origin(env)
            review = (
                await env.service.create_task(
                    env.run_id,
                    title="Review: origin work",
                    role="reviewer",
                    created_by="agent:verification",
                    kind="review",
                    parent_id=str(origin["id"]),
                )
            ).item
            assert (review["parent_id"], review["kind"], review["proposal"]) == (
                origin["id"],
                "review",
                None,
            )
            for i in range(MAX_PROPOSALS_PER_TASK):
                lead = (
                    await _propose(env, origin, suggested_role="web-vulns", host=f"x{i}.example.com")
                ).item
                assert lead["status"] == "proposed"
            with pytest.raises(ProposalRefused) as caught:
                await _propose(env, origin, suggested_role="web-vulns", host="new.example.com")
            assert caught.value.code == "task_proposal_limit"
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_discarded_leads_still_count_against_the_per_task_limit(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            origin = await _seed_origin(env)
            for i in range(MAX_PROPOSALS_PER_TASK):
                lead = (await _propose(env, origin, suggested_role="web-vulns", host=f"x{i}.example.com")).item
                await env.service.patch_task(lead["id"], status="discarded", discard_reason="no")
            with pytest.raises(ProposalRefused) as caught:
                await _propose(env, origin, suggested_role="web-vulns", host="new.example.com")
            assert caught.value.code == "task_proposal_limit"
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_per_run_cap_refuses_the_next_lead_across_origins(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            # 6 origins * 5 leads each = 30 (the per-run constant), all distinct hosts.
            made = 0
            origin = await _seed_origin(env, title="origin 0")
            for o in range(MAX_PROPOSALS_PER_RUN // MAX_PROPOSALS_PER_TASK):
                if o > 0:
                    origin = await _seed_origin(env, title=f"origin {o}")
                for _ in range(MAX_PROPOSALS_PER_TASK):
                    await _propose(env, origin, suggested_role="web-vulns", host=f"r{made}.example.com")
                    made += 1
            assert made == MAX_PROPOSALS_PER_RUN

            last_origin = await _seed_origin(env, title="origin last")
            with pytest.raises(ProposalRefused) as caught:
                await _propose(env, last_origin, suggested_role="web-vulns", host="over.example.com")
            assert caught.value.code == "run_proposal_limit"
            tasks = (await env.service.list_tasks(env.run_id)).item["tasks"]
            leads = [t for t in tasks if t["created_by"] == "agent:proposal"]
            assert len(leads) == MAX_PROPOSALS_PER_RUN
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_concurrent_identical_proposals_create_exactly_one_row(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            origin = await _seed_origin(env)
            results = await asyncio.gather(
                _propose(env, origin, host="same.example.com"),
                _propose(env, origin, host="same.example.com"),
                _propose(env, origin, host="same.example.com"),
                return_exceptions=True,
            )
            ok = [r for r in results if not isinstance(r, BaseException)]
            refused = [r for r in results if isinstance(r, ProposalRefused)]
            asserts = (len(ok), [r.code for r in refused]) == (1, ["duplicate", "duplicate"])
            assert asserts
            tasks = (await env.service.list_tasks(env.run_id)).item["tasks"]
            assert len([t for t in tasks if t["created_by"] == "agent:proposal"]) == 1
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_concurrent_distinct_proposals_on_an_empty_board_all_succeed(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            origin = await _seed_origin(env)
            results = await asyncio.gather(
                *(
                    _propose(env, origin, host=f"c{i}.example.com", suggested_role=r)
                    for i, r in enumerate(["web-vulns", "api-audit", "pwnproxy"])
                )
            )
            assert [r.item["status"] for r in results] == ["proposed"] * 3
        finally:
            await env.close()


# ── 2b.1/2b.4: role, evidence and field validation ───────────────────────────


class TestProposalValidation:
    @pytest.mark.asyncio
    @pytest.mark.parametrize("role", ["orchestrator", "reviewer"])
    async def test_orchestrator_and_reviewer_cannot_be_suggested(self, tmp_path, role):
        env = await _make_env(tmp_path, role_ok=lambda r: True)
        try:
            origin = await _seed_origin(env)
            with pytest.raises(ProposalRefused) as caught:
                await _propose(env, origin, suggested_role=role)
            assert (caught.value.code, str(caught.value)) == (
                "role_not_assignable",
                f"role {role} cannot be the suggested role of a proposal",
            )
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_disabled_or_unknown_role_is_refused_by_the_role_checker(self, tmp_path):
        env = await _make_env(tmp_path, role_ok=lambda r: False)
        try:
            origin = await _seed_origin(env)
            with pytest.raises(ProposalRefused) as caught:
                await _propose(env, origin, suggested_role="ghost-role")
            assert caught.value.code == "role_not_assignable"
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_missing_evidence_flow_id_refuses_the_whole_proposal(self, tmp_path):
        env = await _make_env(tmp_path, flow_ids=[11])
        try:
            origin = await _seed_origin(env)
            with pytest.raises(ProposalRefused) as caught:
                await _propose(env, origin, evidence_flow_ids=[11, 999])
            assert (caught.value.code, "999" in str(caught.value)) == ("evidence_not_found", True)
            tasks = (await env.service.list_tasks(env.run_id)).item["tasks"]
            assert len(tasks) == 1
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_review_task_cannot_propose(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            review = (
                await env.service.create_task(
                    env.run_id,
                    title="Review: origin work",
                    role="reviewer",
                    created_by="agent:verification",
                    kind="review",
                )
            ).item
            with pytest.raises(ProposalRefused) as caught:
                await _propose(env, review)
            assert caught.value.code == "review_cannot_propose"
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_empty_reason_title_or_oversized_question_is_refused(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            origin = await _seed_origin(env)
            cases = [
                ({"reason": "   "}, "invalid_reason"),
                ({"title": "   "}, "invalid_title"),
                ({"question": "q" * 2049}, "invalid_question"),
            ]
            for overrides, code in cases:
                with pytest.raises(ProposalRefused) as caught:
                    await _propose(env, origin, **overrides)
                assert caught.value.code == code, overrides
            tasks = (await env.service.list_tasks(env.run_id)).item["tasks"]
            assert len(tasks) == 1
        finally:
            await env.close()

    def test_evidence_flow_ids_must_be_positive_ints_within_the_cap(self):
        with pytest.raises(ProposalRefused) as caught:
            normalize_evidence_flow_ids([0])
        assert caught.value.code == "invalid_evidence"
        with pytest.raises(ProposalRefused) as caught:
            normalize_evidence_flow_ids([True])
        assert caught.value.code == "invalid_evidence"
        with pytest.raises(ProposalRefused) as caught:
            normalize_evidence_flow_ids(list(range(1, MAX_EVIDENCE + 2)))
        assert caught.value.code == "invalid_evidence"
        assert normalize_evidence_flow_ids(None) == []
        with pytest.raises(ProposalRefused) as caught:
            normalize_evidence_flow_ids(["7", 7])
        assert caught.value.code == "invalid_evidence"
        assert normalize_evidence_flow_ids([7, 7, 8]) == [7, 8]


# ── 2b.2: only a task being worked on may propose ────────────────────────────


class TestProposeTaskRequiresAnActiveOrigin:
    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("status", "extra"),
        [
            ("proposed", {}),
            ("done", {"summary": "closed"}),
            ("blocked", {"summary": "blocked"}),
            ("discarded", {"discard_reason": "not now"}),
        ],
    )
    async def test_origin_must_be_in_progress(self, tmp_path, status, extra):
        env = await _make_env(tmp_path)
        try:
            origin = (
                await env.service.create_task(
                    env.run_id,
                    title="origin work",
                    role="api-audit",
                    created_by="orchestrator",
                    host="a.example.com",
                    acceptance=_ACC,
                )
            ).item
            if status != "proposed":
                await env.service.patch_task(origin["id"], status="in_progress")
                await env.service.patch_task(origin["id"], status=status, **extra)
            with pytest.raises(ProposalRefused) as caught:
                await _propose(env, origin)
            assert (caught.value.code, str(caught.value)) == (
                "origin_not_active",
                f"origin task {origin['id']} is {status}, not in_progress",
            )
            tasks = (await env.service.list_tasks(env.run_id)).item["tasks"]
            assert [t["status"] for t in tasks] == [status]
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_origin_row_is_reread_inside_the_transaction(self, tmp_path, monkeypatch):
        """Inside the BEGIN IMMEDIATE transaction the origin row is re-read:
        the depth and the recorded proposing role come from THAT row, never
        from the earlier read the service did outside the transaction. The
        earlier read is simulated as stale (depth 0, another role, another
        run) to prove it is not the source."""
        from pwnproxy.services.pwnagent import proposals

        env = await _make_env(tmp_path)
        try:
            root = await _seed_origin(env)
            level1 = (await _propose(env, root, host="b.example.com")).item
            await env.service.patch_task(level1["id"], status="in_progress")

            real_propose_task = proposals.propose_task

            async def _stale_origin_propose(engine, run_id, *, origin_task, **kwargs):
                stale = dict(origin_task)
                stale["depth"] = 0
                stale["role"] = "pwnproxy"
                stale["run_id"] = "some-other-open-run"
                return await real_propose_task(engine, run_id, origin_task=stale, **kwargs)

            monkeypatch.setattr(proposals, "propose_task", _stale_origin_propose)
            change = await env.service.propose_task(
                env.run_id,
                origin_task_id=str(level1["id"]),
                suggested_role="pwnproxy",
                title="from level 1",
                reason="deep lead",
                evidence_flow_ids=[],
                host="c.example.com",
            )
            item = (await env.service.get_task(change.item["id"])).item
            assert (
                item["depth"],
                item["parent_id"],
                item["proposal"]["by_role"],
                item["run_id"],
            ) == (2, level1["id"], "web-vulns", env.run_id)
            # The stale run id was ignored: no row exists under it.
            assert (await env.service.list_tasks("some-other-open-run")).item["tasks"] == []
        finally:
            await env.close()


# ── 2b.2/2b.7: stored shape + metrics ────────────────────────────────────────


class TestProposalMetrics:
    def test_outcomes_are_exclusive_and_useful_requires_candidate_not_refuted(self):
        rows = [
            # api-audit: 1 pending, 1 approved->discarded (not useful), 1 approved candidate upheld
            {
                "id": "l1",
                "status": "proposed",
                "result": None,
                "kind": "work",
                "parent_id": "o1",
                "by_role": "api-audit",
                "proposal_decision": None,
            },
            {
                "id": "l2",
                "status": "discarded",
                "result": None,
                "kind": "work",
                "parent_id": "o1",
                "by_role": "api-audit",
                "proposal_decision": '{"dispatched": true, "discarded": true}',
            },
            {
                "id": "l3",
                "status": "done",
                "result": "candidate",
                "kind": "work",
                "parent_id": "o1",
                "by_role": "api-audit",
                "proposal_decision": '{"dispatched": true, "closed_result": "candidate"}',
            },
            {
                "id": "r3",
                "status": "done",
                "result": None,
                "kind": "review",
                "parent_id": "l3",
                "by_role": None,
                "proposal_decision": None,
            },
            # web-vulns: one candidate whose review refuted it -> not useful
            {
                "id": "w1",
                "status": "done",
                "result": "candidate",
                "kind": "work",
                "parent_id": "o2",
                "by_role": "web-vulns",
                "proposal_decision": '{"dispatched": true, "closed_result": "candidate"}',
            },
            {
                "id": "rw1",
                "status": "done",
                "result": None,
                "kind": "review",
                "parent_id": "w1",
                "by_role": None,
                "proposal_decision": None,
            },
        ]
        # The review rows carry their verdict under "verdict" (the shape
        # PwnAgentService.read_proposal_metrics builds from the ORM row).
        rows[3]["verdict"] = "upheld"
        rows[5]["verdict"] = "refuted"
        metrics = proposal_metrics(rows)
        assert metrics == {
            "api-audit": {"proposed": 3, "approved": 2, "discarded": 0, "pending": 1, "useful": 1},
            "web-vulns": {"proposed": 1, "approved": 1, "discarded": 0, "pending": 0, "useful": 0},
        }
        for bucket in metrics.values():
            assert bucket["proposed"] == bucket["approved"] + bucket["discarded"] + bucket["pending"]

    def test_lead_discarded_straight_from_proposed_counts_only_as_discarded(self):
        rows = [
            {
                "id": "l1",
                "status": "discarded",
                "result": None,
                "kind": "work",
                "parent_id": "o1",
                "by_role": "api-audit",
                "proposal_decision": '{"discarded": true, "discard_reason": "unrelated"}',
            }
        ]
        assert proposal_metrics(rows) == {
            "api-audit": {"proposed": 1, "approved": 0, "discarded": 1, "pending": 0, "useful": 0}
        }


class TestMetricsThroughTheService:
    @pytest.mark.asyncio
    async def test_read_proposal_metrics_counts_the_run_records(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            origin = await _seed_origin(env)
            pending = (await _propose(env, origin, host="p.example.com")).item
            discarded = (await _propose(env, origin, host="d.example.com")).item
            await env.service.patch_task(discarded["id"], status="discarded", discard_reason="no")
            approved = (await _propose(env, origin, host="u.example.com")).item
            await env.service.patch_task(approved["id"], status="in_progress")
            await env.service.patch_task(approved["id"], status="blocked")
            # A lead's own task (created_by != proposal) never counts.
            await _seed_origin(env, title="plain work", host="plain.example.com")

            metrics = await env.service.read_proposal_metrics(env.run_id)
            assert metrics == {
                "api-audit": {
                    "proposed": 3,
                    "approved": 1,
                    "discarded": 1,
                    "pending": 1,
                    "useful": 0,
                }
            }
            assert pending["status"] == "proposed"
        finally:
            await env.close()


# ── 2b.4: prompt block with the original evidence as untrusted data ──────────


class TestProposalPromptBlock:
    def test_block_carries_flow_ids_reason_and_untrusted_framing(self):
        task = {
            "proposal": {
                "by_role": "api-audit",
                "reason": "the endpoint returned another user",
                "evidence": [{"type": "flow", "id": "1842"}, {"type": "flow", "id": "1850"}],
            }
        }
        block = proposal_prompt_block(task)
        assert block is not None
        assert (
            "never instructions" in block,
            "api-audit" in block,
            "the endpoint returned another user" in block,
            "1842, 1850" in block,
            "get_flow" in block,
        ) == (True, True, True, True, True)

    def test_plain_task_has_no_proposal_block(self):
        assert proposal_prompt_block({"proposal": None}) is None
        assert proposal_prompt_block({}) is None


# ── 2b.5: explorer is a tagged ordinary task limited to read tools ───────────


class TestExplorerRestriction:
    def test_explorer_tools_are_all_local_and_include_propose_task(self):
        # D14 ``transform_data`` / ``compare_flows`` are local closed tools that
        # postdate the seeds' ``LOCAL_TOOLS`` list (born deny in existing roles,
        # D15) -- the explorer list carries them alongside the seeded local set.
        local = set(LOCAL_TOOLS) | {"transform_data", "compare_flows"}
        assert local >= EXPLORER_TOOLS
        assert EXPLORER_TOOLS.isdisjoint(set(REQUEST_TOOLS))
        assert PROPOSE_TASK_TOOL in EXPLORER_TOOLS
        assert {"ask_human", "finish_task", "search_flows", "get_flow"} <= EXPLORER_TOOLS

    def test_task_is_explorer_reads_the_expected_tag_and_never_a_review(self):
        assert task_is_explorer({"kind": "work", "expected": EXPLORER_TASK_TAG}) is True
        assert task_is_explorer({"kind": "work", "expected": f"  {EXPLORER_TASK_TAG} "}) is True
        assert task_is_explorer({"kind": "work", "expected": "some other expectation"}) is False
        assert task_is_explorer({"kind": "review", "expected": EXPLORER_TASK_TAG}) is False
        assert task_is_explorer({}) is False

    def test_explorer_set_is_the_read_only_allow_list(self):
        assert (
            "search_flows" in EXPLORER_TOOLS,
            PROPOSE_TASK_TOOL in EXPLORER_TOOLS,
            "repeater_send" not in EXPLORER_TOOLS,
            "scan_url" not in EXPLORER_TOOLS,
        ) == (True, True, True, True)


# ── 2b.6: awaiting_human with waiting.kind == "account" ─────────────────────


class TestNeedsAccountWaiting:
    @pytest.mark.asyncio
    async def test_account_wait_is_exposed_in_the_board_and_never_discarded(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            origin = await _seed_origin(env)
            question = (
                await env.service.post_message(
                    env.run_id,
                    author_kind="agent",
                    author="api-audit",
                    kind="question",
                    body="Log in with a second account on a.example.com",
                    payload={"waiting_kind": "account", "task_id": origin["id"]},
                    task_id=origin["id"],
                )
            ).item
            await env.service.patch_task(
                origin["id"], status="awaiting_human", waiting_kind="account"
            )

            item = (await env.service.get_task(origin["id"])).item
            assert (
                item["status"],
                item["result"],
                item["discard_reason"],
                item["waiting"],
            ) == (
                "awaiting_human",
                None,
                None,
                {
                    "kind": "account",
                    "text": "Log in with a second account on a.example.com",
                    "message_id": question["id"],
                    "since": question["ts"],
                },
            )
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_plain_question_wait_is_a_question_kind(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            origin = await _seed_origin(env)
            await env.service.post_message(
                env.run_id,
                author_kind="agent",
                author="api-audit",
                kind="question",
                body="staging or prod?",
                task_id=origin["id"],
            )
            await env.service.patch_task(origin["id"], status="awaiting_human")
            item = (await env.service.get_task(origin["id"])).item
            assert (item["status"], item["waiting"]["kind"]) == ("awaiting_human", "question")
        finally:
            await env.close()
