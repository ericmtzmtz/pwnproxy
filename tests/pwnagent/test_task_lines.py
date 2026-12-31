"""Repeat cutoff (design D11): investigation lines, guard, reopen and digest.

Real temporary SQLite databases and real services (same arrangement as
``tests/pwnagent/test_orchestrator.py``), with the LLM replaced by
:class:`~pwnproxy.ai.llm.testing.FakeLLMClient`. No test calls a real LLM or
the network.

Rules under test:
- line = method + normalized route + failure class + host, inside one run;
- exhausted after 3 finished tasks in a row without new evidence; the 4th is
  refused by the orchestrator guard (``_create_task``);
- confirmed line: exactly one validation (``exploit-validator``) + one report
  (``pentest-report``) task, then refused;
- reopen once by citing evidence later than the exhaustion;
- human-created tasks are never blocked; an undetermined line is never
  blocked nor shown in the digest;
- digest ``lines`` section is sanitized and bounded.
"""

from __future__ import annotations

import json

import pytest
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.ai.llm.testing import FakeLLMClient
from pwnproxy.services.agents.storage import AgentsStorage
from pwnproxy.services.hunt.service import HuntService
from pwnproxy.services.hunt.storage import HuntStorage
from pwnproxy.services.pwnagent.orchestrator import (
    OrchestratorDeps,
    build_digest,
    collect_digest_inputs,
    run_orchestrator_turn,
)
from pwnproxy.services.pwnagent.service import PwnAgentService
from pwnproxy.services.pwnagent.storage import PwnAgentStorage
from pwnproxy.services.pwnagent.task_lines import (
    EXHAUSTED_AFTER,
    LINE_DIGEST_ROWS,
    LineState,
    creation_verdict,
    digest_section,
    line_of,
    line_states,
    reopen_verdict,
)
from pwnproxy.services.session.manager import ScopeConfig

SCOPE = ScopeConfig({"in_scope": ["*.example.com"], "out_of_scope": [], "enabled": True})


class _Env:
    def __init__(self, pwnagent, hunt, agents_store, hunt_engine, agents_engine):
        self.pwnagent = pwnagent
        self.hunt = hunt
        self.agents_store = agents_store
        self.hunt_engine = hunt_engine
        self.agents_engine = agents_engine
        self.deps = OrchestratorDeps(
            pwnagent=pwnagent, hunt=hunt, agents=agents_store, get_scope=lambda: SCOPE
        )

    async def close(self) -> None:
        await self.hunt_engine.dispose()
        await self.agents_engine.dispose()

    async def make_run(self, **kwargs) -> str:
        return (await self.hunt.create_run(**kwargs)).item["id"]


async def _seed_agents(storage: AgentsStorage) -> None:
    await storage.create_agent(
        "orchestrator", name="Orchestrator", description="coords", system_prompt="P", enabled=True, version=1
    )
    await storage.create_agent("api-audit", name="API Audit", description="apis", enabled=True, version=7)
    await storage.create_agent("web-vulns", name="Web Vulns", description="web", enabled=True, version=2)
    await storage.create_agent(
        "exploit-validator", name="Exploit Validator", description="validates", enabled=True, version=1
    )
    await storage.create_agent("pentest-report", name="Report", description="reports", enabled=True, version=1)


async def _make_env(tmp_path) -> _Env:
    hunt_engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'hunt.db').as_posix()}")
    await HuntStorage(hunt_engine).create_table()
    await PwnAgentStorage(hunt_engine).create_table()
    agents_engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'agents.db').as_posix()}")
    agents_store = AgentsStorage(agents_engine)
    await agents_store.create_table()
    await _seed_agents(agents_store)
    return _Env(
        PwnAgentService(hunt_engine), HuntService(hunt_engine), agents_store, hunt_engine, agents_engine
    )


_ACCEPT = [{"id": "c1", "text": "evidence of the bug"}]


def _create_action(role: str, title: str, **extra) -> dict:
    """A valid lot-2 ``create_task`` item (acceptance is mandatory)."""
    item = {"action": "create_task", "role": role, "title": title, "acceptance": _ACCEPT}
    item.update(extra)
    return item


def _actions_payload(actions: list) -> str:
    return json.dumps({"actions": actions})


async def _done_task(env: _Env, run_id: str, *, title: str, request: str, host: str = "api.example.com", role: str = "api-audit") -> dict:
    task = (
        await env.pwnagent.create_task(run_id, title=title, role=role, host=host, request=request, created_by="person-1")
    ).item
    await env.pwnagent.patch_task(task["id"], status="in_progress")
    return (await env.pwnagent.patch_task(task["id"], status="done", summary="no luck")).item


def _task(
    *,
    title: str,
    request: str,
    host: str = "api.example.com",
    role: str = "api-audit",
    status: str = "done",
    task_id: str | None = None,
    created_at: str | None = None,
    closed_at: str | None = None,
) -> dict:
    return {
        "id": task_id or "00000000-0000-0000-0000-00000000",
        "title": title,
        "request": request,
        "host": host,
        "role": role,
        "status": status,
        "created_at": created_at or "2026-01-01T00:00:00+00:00",
        "closed_at": closed_at,
    }


def _finding(method: str, url: str, *, confidence: str = "confirmed", triage_verdict: str | None = None,
             timestamp: str = "2026-01-01T00:01:00+00:00") -> dict:
    """A finding item dated inside the run (``timestamp`` comparable ISO)."""
    return {
        "method": method,
        "url": url,
        "confidence": confidence,
        "triage_verdict": triage_verdict,
        "timestamp": timestamp,
    }


# ── pure: line computation ───────────────────────────────────────────────────


class TestLineOf:
    def test_line_is_method_route_class_host_with_identifiers_collapsed(self):
        a = _task(title="IDOR on /api/BasketItems/5 of another user", request="GET /api/BasketItems/5")
        b = _task(title="IDOR on /api/BasketItems/7 of another user", request="GET /api/BasketItems/7")
        assert line_of(a) == line_of(b)
        assert line_of(a) == ("GET", "api.example.com", "/api/BasketItems/{id}", "access_control")

    def test_other_method_is_another_line(self):
        get = _task(title="IDOR on /api/BasketItems/5", request="GET /api/BasketItems/5")
        post = _task(title="IDOR on /api/BasketItems/5", request="POST /api/BasketItems/5")
        assert line_of(get) != line_of(post)

    def test_other_class_is_another_line(self):
        idor = _task(title="IDOR on /api/BasketItems/5", request="GET /api/BasketItems/5")
        sqli = _task(title="SQLi on /api/BasketItems/5", request="GET /api/BasketItems/5")
        assert line_of(idor) != line_of(sqli)
        assert line_of(idor)[3] == "access_control"
        assert line_of(sqli)[3] == "injection"

    def test_other_host_is_another_line(self):
        a = _task(title="IDOR on /api/x", request="GET /api/x", host="api.example.com")
        b = _task(title="IDOR on /api/x", request="GET /api/x", host="web.example.com")
        assert line_of(a) != line_of(b)

    def test_query_string_is_ignored(self):
        a = _task(title="IDOR on /api/x?foo=1", request="GET /api/x?foo=1")
        b = _task(title="IDOR on /api/x", request="GET /api/x")
        assert line_of(a) == line_of(b)

    def test_undetermined_line_returns_none(self):
        no_route = _task(title="Check the login flow", request="look around")
        no_method = _task(title="IDOR on /api/x", request="investigate /api/x")
        no_class = _task(title="Look at /api/health", request="GET /api/health")
        assert line_of(no_route) is None
        assert line_of(no_method) is None
        assert line_of(no_class) is None


# ── pure: state derivation ───────────────────────────────────────────────────


class TestLineStates:
    def test_exhausted_after_three_finished_without_evidence(self):
        tasks = [
            _task(task_id=f"t{i}", title=f"IDOR on /api/BasketItems/{i}", request=f"GET /api/BasketItems/{i}",
                  closed_at=f"2026-01-01T00:0{i}:00+00:00")
            for i in range(1, 4)
        ]
        states = line_states(tasks)
        key = line_of(tasks[0])
        assert states[key].unproductive == EXHAUSTED_AFTER
        assert states[key].exhausted is True
        assert states[key].confirmed is False
        assert states[key].exhaustion_stamp == "2026-01-01T00:03:00+00:00"

    def test_two_tasks_not_exhausted(self):
        tasks = [
            _task(task_id=f"t{i}", title=f"IDOR on /api/BasketItems/{i}", request=f"GET /api/BasketItems/{i}")
            for i in range(1, 3)
        ]
        states = line_states(tasks)
        assert states[line_of(tasks[0])].exhausted is False

    def test_evidence_resets_the_counter(self):
        tasks = [
            _task(task_id="t1", title="IDOR on /api/BasketItems/1", request="GET /api/BasketItems/1",
                  created_at="2026-01-01T00:00:00+00:00", closed_at="2026-01-01T00:01:00+00:00"),
            _task(task_id="t2", title="IDOR on /api/BasketItems/2", request="GET /api/BasketItems/2",
                  created_at="2026-01-01T00:01:00+00:00", closed_at="2026-01-01T00:02:00+00:00"),
            _task(task_id="t3", title="IDOR on /api/BasketItems/3", request="GET /api/BasketItems/3",
                  created_at="2026-01-01T00:02:00+00:00", closed_at="2026-01-01T00:03:00+00:00"),
        ]
        # A finding created inside t3's own window: t3 produced new evidence,
        # so the trailing run of unproductive attempts resets to 0.
        findings = [_finding("GET", "http://api.example.com/api/BasketItems/3",
                             timestamp="2026-01-01T00:02:30+00:00")]
        states = line_states(tasks, findings=findings)
        state = states[line_of(tasks[0])]
        assert (state.confirmed, state.unproductive, state.exhausted) == (True, 0, False)
        assert state.evidenced == ("t3",)

    def test_discarded_or_proposed_tasks_do_not_count(self):
        tasks = [
            _task(task_id="t1", title="IDOR on /api/x", request="GET /api/x", status="done"),
            _task(task_id="t2", title="IDOR on /api/x", request="GET /api/x", status="done"),
            _task(task_id="t3", title="IDOR on /api/x", request="GET /api/x", status="discarded"),
            _task(task_id="t4", title="IDOR on /api/x", request="GET /api/x", status="proposed"),
        ]
        state = line_states(tasks)[line_of(tasks[0])]
        assert (state.tasks, state.unproductive, state.exhausted) == (("t1", "t2"), 2, False)


# ── pure: the one decision ───────────────────────────────────────────────────


class TestCreationVerdict:
    def test_third_unproductive_allowed_fourth_rejected(self):
        # Third finished task: guard would already have created 3 tasks; the
        # verdict for the 4th must refuse.
        tasks = [
            _task(task_id=f"t{i}", title=f"IDOR on /api/BasketItems/{i}", request=f"GET /api/BasketItems/{i}",
                  closed_at=f"2026-01-01T00:0{i}:00+00:00")
            for i in range(1, 4)
        ]
        allowed, reason, key = creation_verdict(
            tasks, role="api-audit", title="IDOR on /api/BasketItems/8", host="api.example.com",
            hypothesis=None, request="GET /api/BasketItems/8", expected=None,
        )
        assert (allowed, key) == (False, ("GET", "api.example.com", "/api/BasketItems/{id}", "access_control"))
        assert "line exhausted" in reason

    def test_undetermined_line_is_allowed(self):
        tasks = [
            _task(task_id=f"t{i}", title=f"Look around {i}", request=f"browse {i}")
            for i in range(1, 4)
        ]
        allowed, reason, key = creation_verdict(
            tasks, role="api-audit", title="Look around", host="api.example.com",
            hypothesis=None, request="browse", expected=None,
        )
        assert (allowed, reason, key) == (True, None, None)

    def test_confirmed_line_one_validation_one_report_then_refused(self):
        tasks = [
            _task(task_id="t1", title="IDOR on /api/BasketItems/1", request="GET /api/BasketItems/1",
                  created_at="2026-01-01T00:00:00+00:00", closed_at="2026-01-01T00:01:00+00:00")
        ]
        findings = [_finding("GET", "http://api.example.com/api/BasketItems/1",
                             timestamp="2026-01-01T00:00:30+00:00")]
        base = dict(
            title="Validate IDOR on /api/BasketItems/1", host="api.example.com",
            hypothesis=None, request="GET /api/BasketItems/1", expected=None,
            findings=findings,
        )
        ok_val, _, _ = creation_verdict(tasks, role="exploit-validator", **base)
        assert ok_val is True
        # Add the validation task as done? A validation task doesn't count as
        # an attempt; whether it's done, the line allows one validation.
        tasks_with_val = tasks + [
            _task(task_id="v1", title="Validate IDOR on /api/BasketItems/1", request="GET /api/BasketItems/1",
                  role="exploit-validator")
        ]
        refused_val, reason_val, _ = creation_verdict(tasks_with_val, role="exploit-validator", **base)
        assert refused_val is False
        assert "line confirmed" in reason_val
        # Report not yet used: allowed; after one report task: refused.
        ok_rep, _, _ = creation_verdict(tasks_with_val, role="pentest-report", **base)
        assert ok_rep is True
        tasks_with_rep = tasks_with_val + [
            _task(task_id="r1", title="Report IDOR on /api/BasketItems/1", request="GET /api/BasketItems/1",
                  role="pentest-report")
        ]
        refused_rep, reason_rep, _ = creation_verdict(tasks_with_rep, role="pentest-report", **base)
        assert refused_rep is False
        assert "line confirmed" in reason_rep
        # Another testing role: refused on a confirmed line.
        refused_other, _, _ = creation_verdict(tasks_with_rep, role="api-audit", **base)
        assert refused_other is False

    def test_same_route_other_class_allowed(self):
        tasks = [
            _task(task_id=f"t{i}", title=f"IDOR on /api/BasketItems/{i}", request=f"GET /api/BasketItems/{i}")
            for i in range(1, 4)
        ]
        allowed, _, key = creation_verdict(
            tasks, role="api-audit", title="SQLi on /api/BasketItems/1", host="api.example.com",
            hypothesis=None, request="GET /api/BasketItems/1", expected=None,
        )
        assert (allowed, key[3]) == (True, "injection")

    def test_other_method_allowed(self):
        tasks = [
            _task(task_id=f"t{i}", title=f"IDOR on /api/BasketItems/{i}", request=f"GET /api/BasketItems/{i}")
            for i in range(1, 4)
        ]
        allowed, _, key = creation_verdict(
            tasks, role="api-audit", title="IDOR on /api/BasketItems/1", host="api.example.com",
            hypothesis=None, request="POST /api/BasketItems/1", expected=None,
        )
        assert (allowed, key[0]) == (True, "POST")


# ── pure: reopen ─────────────────────────────────────────────────────────────


class TestReopenVerdict:
    def _exhausted_state(self):
        tasks = [
            _task(task_id=f"t{i}", title=f"IDOR on /api/BasketItems/{i}", request=f"GET /api/BasketItems/{i}",
                  closed_at=f"2026-01-01T00:0{i}:00+00:00")
            for i in range(1, 4)
        ]
        return tasks, line_states(tasks)[line_of(tasks[0])]

    def test_reopen_with_later_evidence_allowed_once(self):
        tasks, state = self._exhausted_state()
        later = _task(task_id="t9", title="SQLi on /api/orders/1", request="GET /api/orders/1",
                      created_at="2026-01-01T01:59:00+00:00",
                      closed_at="2026-01-01T02:00:00+00:00")
        findings = [_finding("GET", "http://api.example.com/api/orders/1",
                             timestamp="2026-01-01T01:59:30+00:00")]
        ok, reason = reopen_verdict(
            state, citing_task_ids=["t9"], run_tasks=[*tasks, later],
            run_findings=findings, run_candidates=[],
        )
        assert (ok, reason) == (True, None)

    def test_reopen_with_old_evidence_refused(self):
        tasks, state = self._exhausted_state()
        findings = [{
            "method": "GET", "url": "http://api.example.com/api/BasketItems/3",
            "confidence": "confirmed", "triage_verdict": None,
        }]
        ok, reason = reopen_verdict(
            state, citing_task_ids=["t3"], run_tasks=tasks,
            run_findings=findings, run_candidates=[],
        )
        assert ok is False
        assert "no evidence later" in reason

    def test_reopen_without_evidence_refused(self):
        tasks, state = self._exhausted_state()
        later = _task(task_id="t9", title="IDOR on /api/x", request="GET /api/x",
                      closed_at="2026-01-01T02:00:00+00:00")
        ok, reason = reopen_verdict(
            state, citing_task_ids=["t9"], run_tasks=[*tasks, later],
            run_findings=[], run_candidates=[],
        )
        assert ok is False
        assert "no evidence later" in reason

    def test_reopen_with_foreign_or_unknown_task_refused(self):
        tasks, state = self._exhausted_state()
        ok, reason = reopen_verdict(
            state, citing_task_ids=["nope"], run_tasks=tasks,
            run_findings=[], run_candidates=[],
        )
        assert ok is False
        assert "unknown task of this run" in reason

    def test_second_reopen_refused(self):
        tasks, state = self._exhausted_state()
        # A reopened state: the reopen row exists.
        reopened_state = LineState(
            key=state.key, tasks=state.tasks, unproductive=state.unproductive,
            evidenced=state.evidenced, validation=state.validation, report=state.report,
            reopened=True, exhaustion_stamp=state.exhaustion_stamp,
        )
        later = _task(task_id="t9", title="SQLi on /api/orders/1", request="GET /api/orders/1",
                      closed_at="2026-01-01T02:00:00+00:00")
        findings = [{
            "method": "GET", "url": "http://api.example.com/api/orders/1",
            "confidence": "confirmed", "triage_verdict": None,
        }]
        ok, reason = reopen_verdict(
            reopened_state, citing_task_ids=["t9"], run_tasks=[*tasks, later],
            run_findings=findings, run_candidates=[],
        )
        assert ok is False
        assert "already reopened once" in reason

    def test_reopen_needs_non_empty_ids(self):
        _, state = self._exhausted_state()
        ok, reason = reopen_verdict(
            state, citing_task_ids=[], run_tasks=[], run_findings=[], run_candidates=[],
        )
        assert ok is False
        assert "reopen_evidence_task_ids" in reason


# ── pure: digest section ─────────────────────────────────────────────────────


class TestDigestSection:
    def test_section_shows_only_closed_lines_and_is_sanitized(self):
        # A route is target-controlled text: hidden/bidi marks become visible
        # markers and the text is cut. ``line_key_text`` is the one sanitizer
        # the digest row goes through.
        from pwnproxy.services.pwnagent.task_lines import line_key_text

        hostile_key = ("GET", "api.example.com", "/api/\u202e\u200b" + "x" * 200, "access_control")
        text = line_key_text(hostile_key)
        assert "[U+202E]" in text
        assert "[U+200B]" in text
        assert "\u202e" not in text
        assert "\u200b" not in text
        assert len(text) == 120
        tasks = [
            _task(task_id=f"t{i}", title=f"IDOR on /api/BasketItems/{i}",
                  request=f"GET /api/BasketItems/{i}",
                  closed_at=f"2026-01-01T00:0{i}:00+00:00")
            for i in range(1, 4)
        ]
        section = digest_section(line_states(tasks))
        row = section["closed"][0]
        assert row == {
            "line": "GET api.example.com /api/BasketItems/{id} access_control",
            "tasks": ["t1", "t2", "t3"],
            "state": "exhausted",
        }

    def test_open_line_is_not_shown(self):
        tasks = [
            _task(task_id=f"t{i}", title=f"IDOR on /api/x/{i}", request=f"GET /api/x/{i}")
            for i in range(1, 3)
        ]
        section = digest_section(line_states(tasks))
        assert section == {"closed": []}

    def test_unproductive_line_digest_is_bounded(self):
        tasks = [
            _task(task_id=f"t{i}", title=f"IDOR on /api/BasketItems/{i}", request=f"GET /api/BasketItems/{i}",
                  closed_at=f"2026-01-01T00:0{i}:00+00:00")
            for i in range(1, 4)
        ]
        # Add a lot of distinct closed lines (distinct route prefix per line):
        # LINE_DIGEST_ROWS - 1 extra plus the IDOR one = 10 closed lines, 4
        # omitted beyond the row cap.
        for i in range(LINE_DIGEST_ROWS + 3):
            for j in range(1, 4):
                tasks.append(
                    _task(task_id=f"x{i}-{j}", title=f"SQLi on /api/site{i}/orders/{j}",
                          request=f"GET /api/site{i}/orders/{j}",
                          closed_at=f"2026-01-01T01:{i:02d}:00+00:00")
                )
        section = digest_section(line_states(tasks))
        assert len(section["closed"]) == LINE_DIGEST_ROWS
        assert section["omitted"] == 4


# ── integration: the orchestrator guard end to end ───────────────────────────


class TestOrchestratorGuard:
    @pytest.mark.asyncio
    async def test_third_unproductive_task_allowed_fourth_rejected(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            # Three finished tasks on the same line, created by a human.
            for i in range(1, 4):
                await _done_task(
                    env, run_id, title=f"IDOR on /api/BasketItems/{i}", request=f"GET /api/BasketItems/{i}"
                )
            llm = FakeLLMClient([
                _actions_payload([_create_action(
                    "api-audit",
                    "IDOR on /api/BasketItems/9",
                    host="api.example.com",
                    request="GET /api/BasketItems/9",
                )])
            ])
            result = await run_orchestrator_turn(
                env.deps, llm, run_id=run_id, trigger="manual", trigger_ref=None, max_parallel_tasks=3
            )
            assert result.applied == ()
            assert len(result.rejected) == 1
            assert "line exhausted" in result.rejected[0].reason
            assert result.failed is True
            assert result.error == "all actions rejected"
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_two_creations_in_one_turn_use_updated_task_list(self, tmp_path):
        # Confirmed line: one validation task allowed. Two exploit-validator
        # creations in ONE turn — the second must be refused because the guard
        # reads ctx.tasks (which already includes the first creation).
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            await _done_task(env, run_id, title="IDOR on /api/BasketItems/1", request="GET /api/BasketItems/1")

            from pwnproxy.shared.findings.storage import FindingStorage
            from pwnproxy.shared.scan.finding import Finding

            finding_db = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'findings.db').as_posix()}")
            store = FindingStorage(finding_db)
            await store.create_table()
            await store.save(Finding(
                scanner="xss", url="http://api.example.com/api/BasketItems/1", method="GET",
                param_name="q", param_location="query", technique="t", severity="high",
                confidence="confirmed", payload="<script>", evidence="reflected",
            ))

            async def _list_findings(limit):
                return await store.digest_rows(limit)

            deps = OrchestratorDeps(
                pwnagent=env.pwnagent, hunt=env.hunt, agents=env.agents_store,
                get_scope=lambda: SCOPE, list_findings=_list_findings,
                list_finding_evidence=store.evidence_rows,
            )
            llm = FakeLLMClient([
                _actions_payload([
                    _create_action("exploit-validator",
                     "Validate IDOR on /api/BasketItems/1", host="api.example.com",
                     request="GET /api/BasketItems/1"),
                    _create_action("pentest-report",
                     "Report IDOR on /api/BasketItems/1", host="api.example.com",
                     request="GET /api/BasketItems/1"),
                    _create_action("api-audit",
                     "IDOR on /api/BasketItems/1 again", host="api.example.com",
                     request="GET /api/BasketItems/1"),
                ])
            ])
            # Action 3 is a second testing attempt on the confirmed line; by
            # the time it runs, ctx.tasks includes actions 1 and 2 (in-turn
            # state), so the confirmed rule refuses anything beyond one
            # validation and one report.
            result = await run_orchestrator_turn(
                deps, llm, run_id=run_id, trigger="manual", trigger_ref=None, max_parallel_tasks=3
            )
            assert [a.action for a in result.applied] == ["create_task", "create_task"]
            assert len(result.rejected) == 1
            assert "line confirmed" in result.rejected[0].reason
            await finding_db.dispose()
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_human_created_task_on_exhausted_line_is_allowed(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            for i in range(1, 4):
                await _done_task(
                    env, run_id, title=f"IDOR on /api/BasketItems/{i}", request=f"GET /api/BasketItems/{i}"
                )
            # A human task on the exhausted line goes straight through the service.
            human = await env.pwnagent.create_task(
                run_id, title="IDOR on /api/BasketItems/8", role="api-audit", host="api.example.com",
                request="GET /api/BasketItems/8", created_by="person-1",
            )
            assert human.item["title"] == "IDOR on /api/BasketItems/8"
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_other_run_tasks_do_not_count(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_a = await env.make_run()
            run_b = await env.make_run()
            for i in range(1, 4):
                await _done_task(
                    env, run_b, title=f"IDOR on /api/BasketItems/{i}", request=f"GET /api/BasketItems/{i}"
                )
            llm = FakeLLMClient([
                _actions_payload([_create_action(
                    "api-audit", "IDOR on /api/BasketItems/9",
                    host="api.example.com", request="GET /api/BasketItems/9",
                )])
            ])
            result = await run_orchestrator_turn(
                env.deps, llm, run_id=run_a, trigger="manual", trigger_ref=None, max_parallel_tasks=3
            )
            assert len(result.applied) == 1
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_undetermined_task_is_allowed_by_the_guard(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            for i in range(1, 4):
                await _done_task(
                    env, run_id, title=f"IDOR on /api/BasketItems/{i}", request=f"GET /api/BasketItems/{i}"
                )
            llm = FakeLLMClient([
                _actions_payload([_create_action(
                    "api-audit", "Look around",
                    host="api.example.com", request="browse the app",
                )])
            ])
            result = await run_orchestrator_turn(
                env.deps, llm, run_id=run_id, trigger="manual", trigger_ref=None, max_parallel_tasks=3
            )
            assert len(result.applied) == 1
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_confirmed_line_accepts_validation_and_report_then_refuses(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            # One finished task on the line, plus a confirmed finding.
            await _done_task(
                env, run_id, title="IDOR on /api/BasketItems/1", request="GET /api/BasketItems/1"
            )
            from pwnproxy.shared.findings.storage import FindingStorage
            from pwnproxy.shared.scan.finding import Finding

            finding_db = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'findings.db').as_posix()}")
            store = FindingStorage(finding_db)
            await store.create_table()
            await store.save(Finding(
                scanner="xss", url="http://api.example.com/api/BasketItems/1", method="GET",
                param_name="q", param_location="query", technique="t", severity="high",
                confidence="confirmed", payload="<script>", evidence="reflected",
            ))

            class _FindingReader:
                async def list_findings(self, limit):
                    return (await store.digest_rows(limit))

            deps = OrchestratorDeps(
                pwnagent=env.pwnagent, hunt=env.hunt, agents=env.agents_store,
                get_scope=lambda: SCOPE, list_findings=_FindingReader().list_findings,
                list_finding_evidence=store.evidence_rows,
            )
            llm = FakeLLMClient([
                _actions_payload([
                    _create_action("exploit-validator",
                     "Validate IDOR on /api/BasketItems/1", host="api.example.com",
                     request="GET /api/BasketItems/1"),
                    _create_action("pentest-report",
                     "Report IDOR on /api/BasketItems/1", host="api.example.com",
                     request="GET /api/BasketItems/1"),
                    _create_action("api-audit",
                     "IDOR on /api/BasketItems/1 again", host="api.example.com",
                     request="GET /api/BasketItems/1"),
                ])
            ])
            result = await run_orchestrator_turn(
                deps, llm, run_id=run_id, trigger="manual", trigger_ref=None, max_parallel_tasks=3
            )
            assert [a.action for a in result.applied] == ["create_task", "create_task"]
            assert len(result.rejected) == 1
            assert "line confirmed" in result.rejected[0].reason
            await finding_db.dispose()
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_digest_lines_section_is_present_and_sanitized(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            for i in range(1, 4):
                await _done_task(
                    env, run_id, title=f"IDOR on /api/BasketItems/{i}", request=f"GET /api/BasketItems/{i}"
                )
            inputs = await collect_digest_inputs(
                env.deps, run_id=run_id, trigger="manual", trigger_ref=None, max_parallel_tasks=3
            )
            digest = json.loads(build_digest(inputs))
            assert "lines" in digest
            row = digest["lines"]["closed"][0]
            assert row["state"] == "exhausted"
            assert row["line"] == "GET api.example.com /api/BasketItems/{id} access_control"
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_reopen_once_with_later_evidence_reaches_the_guard(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            for i in range(1, 4):
                await _done_task(
                    env, run_id, title=f"IDOR on /api/BasketItems/{i}", request=f"GET /api/BasketItems/{i}"
                )
            # Evidence arrived after the exhaustion on another line (a later
            # done task on a fresh route plus a confirmed finding for it).
            await _done_task(env, run_id, title="SQLi on /api/orders/1", request="GET /api/orders/1")
            from pwnproxy.shared.findings.storage import FindingStorage
            from pwnproxy.shared.scan.finding import Finding

            finding_db = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'findings.db').as_posix()}")
            store = FindingStorage(finding_db)
            await store.create_table()
            await store.save(Finding(
                scanner="sqli", url="http://api.example.com/api/orders/1", method="GET",
                param_name="q", param_location="query", technique="t", severity="high",
                confidence="confirmed", payload="'", evidence="error",
            ))

            async def _list_findings(limit):
                return await store.digest_rows(limit)

            deps = OrchestratorDeps(
                pwnagent=env.pwnagent, hunt=env.hunt, agents=env.agents_store,
                get_scope=lambda: SCOPE, list_findings=_list_findings,
                list_finding_evidence=store.evidence_rows,
            )
            tasks = (await env.pwnagent.list_tasks(run_id)).item["tasks"]
            sql_task = next(t for t in tasks if "orders/1" in t["title"])
            llm = FakeLLMClient([
                _actions_payload([_create_action(
                    "api-audit",
                    "IDOR on /api/BasketItems/4 again", host="api.example.com",
                    request="GET /api/BasketItems/4",
                    reopen_evidence_task_ids=[sql_task["id"]],
                )])
            ])
            result = await run_orchestrator_turn(
                deps, llm, run_id=run_id, trigger="manual", trigger_ref=None, max_parallel_tasks=3
            )
            assert len(result.applied) == 1
            assert result.rejected == ()
            reopens = await env.pwnagent.list_line_reopens(run_id)
            assert len(reopens) == 1
            assert reopens[0]["evidence_task_ids"] == [sql_task["id"]]
            # Close the reopened task so it is not an open duplicate later.
            reopened_task = result.applied[0].ref
            await env.pwnagent.patch_task(reopened_task, status="in_progress")
            await env.pwnagent.patch_task(reopened_task, status="done")
            # One reopen is used: after 3 more unproductive done tasks on the
            # line it is exhausted again and a second reopen is refused.
            for i in range(4, 7):
                await _done_task(
                    env, run_id, title=f"IDOR on /api/BasketItems/{i}", request=f"GET /api/BasketItems/{i}"
                )
            llm2 = FakeLLMClient([
                _actions_payload([_create_action(
                    "api-audit",
                    "IDOR on /api/BasketItems/7 again", host="api.example.com",
                    request="GET /api/BasketItems/7",
                    reopen_evidence_task_ids=[sql_task["id"]],
                )])
            ])
            result2 = await run_orchestrator_turn(
                deps, llm2, run_id=run_id, trigger="manual", trigger_ref=None, max_parallel_tasks=3
            )
            assert result2.applied == ()
            assert len(result2.rejected) == 1
            assert "line exhausted" in result2.rejected[0].reason
            await finding_db.dispose()
        finally:
            await env.close()


# ── parsing: method and route from task text ─────────────────────────────────


class TestExtractRequest:
    """Defect 6: a path glued inside a word or a URL is never a route, and a
    lowercase prose word is never the method. Each row asserts the exact
    ``(method, host, route)`` or ``None`` (undetermined -> no line)."""

    @pytest.mark.parametrize(
        ("title", "req", "host", "expected"),
        [
            # A path glued inside a word (``IDOR/BOLA``) is not a route.
            (
                "IDOR/BOLA in /api/BasketItems/1", "GET /api/BasketItems/1", "api.example.com",
                ("GET", "api.example.com", "/api/BasketItems/1"),
            ),
            # ``GET/HEAD`` is not a method followed by a route.
            ("GET/HEAD probe on /api/x", "", "api.example.com", None),
            # An absolute URL is parsed: its host wins over the task's host,
            # the path only is the route (never its ``//host`` authority).
            (
                "Fetch GET https://other.example.com:3000/api/x", "", "api.example.com",
                ("GET", "other.example.com:3000", "/api/x"),
            ),
            # An absolute URL with no method: undetermined (no line).
            ("Fetch https://other.example.com:3000/api/x", "", "api.example.com", None),
            # A lowercase prose word is never the method.
            ("IDOR on /api/BasketItems/5", "get the basket and look", "api.example.com", None),
            # Two different routes in one field: ambiguous -> no line.
            ("Probar dos rutas /api/a y /api/b", "", "api.example.com", None),
            # Ambiguous field, but a method keyword is directly followed by one
            # route: ``POST /api/a`` wins.
            (
                "Probar dos rutas /api/a y /api/b", "POST /api/a", "api.example.com",
                ("POST", "api.example.com", "/api/a"),
            ),
            # A method keyword inside the title right before the route.
            ("Auditar POST /api/Users/", "", "api.example.com", ("POST", "api.example.com", "/api/Users/")),
            # ``registro`` is a word, not a path token.
            ("Revisar flujos de registro", "usa /api/Users", "api.example.com", None),
            # Real run text (anonymized): ``…`` before the path is not needed.
            (
                "Confirmar IDOR de lectura en /rest/basket/40 con sesión 26",
                "GET /rest/basket/40 con la sesión 26", "juice.example.test:3000",
                ("GET", "juice.example.test:3000", "/rest/basket/40"),
            ),
            # Real run text (anonymized).
            (
                "Check authorization on GET /api/Cards, /api/Addresss and /api/BasketItems",
                "GET /api/Cards", "juice.example.test:3000",
                ("GET", "juice.example.test:3000", "/api/Cards"),
            ),
        ],
    )
    def test_extract_request(self, title, req, host, expected):
        from pwnproxy.services.pwnagent.task_lines import _extract_request

        task = {"title": title, "request": req, "host": host}
        assert _extract_request(task) == expected


class TestParsingAnonymizedRealTasks:
    """Defect 6 table: real-run task texts (hosts anonymized to
    ``example.test``) must not produce a false method nor a false route."""

    @pytest.mark.parametrize(
        ("title", "req", "expected_method_route"),
        [
            ("Revisar autorización de carrito y pedidos en example.test:3000 (flows 1–44)",
             "Solo lectura de los flows 1–44 sobre /rest/basket", None),
            ("Mapear la aplicación Juice Shop en example.test:3000",
             "Revisar el mapa y los flows", None),
            ("Probar SQLi en GET /rest/products/search?q=",
             "GET /rest/products/search?q= ", ("GET", "/rest/products/search")),
            ("Borrar la cesta ajena con DELETE /rest/basket/6",
             "DELETE /rest/basket/6", ("DELETE", "/rest/basket/6")),
            # Two method+route pairs that disagree -> ambiguous -> no line.
            ("Revisar autorización de GET /rest/basket/{id} y GET /api/Users/{id}",
             "Solo lectura de los flows", None),
            ("Capturar el IDOR de GET /rest/basket/6 con sesión B",
             "Enviar GET /rest/basket/6", ("GET", "/rest/basket/6")),
            ("Usar la cookie de /rest/user/login y mover el carrito",
             "no usar /registro", None),
        ],
    )
    def test_method_and_route(self, title, req, expected_method_route):
        from pwnproxy.services.pwnagent.task_lines import _extract_request

        task = {"title": title, "request": req, "host": "example.test:3000"}
        extracted = _extract_request(task)
        if expected_method_route is None:
            assert extracted is None
        else:
            assert extracted is not None
            assert (extracted[0], extracted[2].split("?")[0]) == expected_method_route


# ── defects 1–5: confirmed, evidence, validation, report ─────────────────────


class TestConfirmedAndEvidenceRules:
    """Defects 1–5 with exact expectations."""

    def _three_unproductive(self):
        return [
            _task(task_id=f"t{i}", title=f"IDOR on /api/BasketItems/{i}", request=f"GET /api/BasketItems/{i}",
                  created_at=f"2026-01-01T00:0{i}:00+00:00", closed_at=f"2026-01-01T00:0{i}:30+00:00")
            for i in range(1, 4)
        ]

    def test_lead_with_flows_does_not_confirm_the_line(self):
        # Defect 1: a proposed/testing candidate (a lead, even with
        # evidence_flow_ids) never closes the line.
        tasks = self._three_unproductive()
        candidates = [{
            "status": "testing",
            "evidence_flow_ids": [1, 2, 3],
            "write_endpoint": {"method": "GET", "host": "api.example.com",
                               "route_template": "/api/BasketItems/{id}"},
            "read_endpoint": {"method": "GET", "host": "api.example.com",
                              "route_template": "/api/BasketItems/{id}"},
        }]
        state = line_states(tasks, candidates=candidates)[line_of(tasks[0])]
        assert (state.confirmed, state.exhausted) == (False, True)

    def test_rejected_or_discarded_candidate_never_confirms(self):
        # Defect 1: a rejected/discarded candidate never closes the line.
        tasks = self._three_unproductive()
        for status in ("rejected", "discarded"):
            candidates = [{
                "status": status,
                "evidence_flow_ids": [1, 2, 3],
                "write_endpoint": {"method": "GET", "host": "api.example.com",
                                   "route_template": "/api/BasketItems/{id}"},
            }]
            state = line_states(tasks, candidates=candidates)[line_of(tasks[0])]
            assert state.confirmed is False

    def test_confirmed_candidate_confirms_the_line(self):
        tasks = self._three_unproductive()
        candidates = [{
            "status": "confirmed",
            "updated_at": "2026-01-01T00:01:15+00:00",
            "write_endpoint": {"method": "GET", "host": "api.example.com",
                               "route_template": "/api/BasketItems/{id}"},
        }]
        state = line_states(tasks, candidates=candidates)[line_of(tasks[0])]
        assert state.confirmed is True

    def test_evidence_created_before_the_task_does_not_reset(self):
        # Defect 2: evidence that predates the task (outside its window) is
        # not *new* evidence of that task; the counter stays.
        tasks = self._three_unproductive()
        findings = [_finding("GET", "http://api.example.com/api/BasketItems/1",
                             timestamp="2025-12-31T23:00:00+00:00")]
        # 23:00 is before the run's first task (run_start = 00:01): it is not
        # even evidence of this run.
        state = line_states(tasks, findings=findings)[line_of(tasks[0])]
        assert (state.confirmed, state.unproductive, state.exhausted) == (False, 3, True)

    def test_finding_dated_before_the_run_does_not_confirm(self):
        # Defect 2 (finding from an earlier run): a finding stored before the
        # run's first task never confirms the line of this run.
        tasks = self._three_unproductive()
        findings = [_finding("GET", "http://api.example.com/api/BasketItems/2",
                             timestamp="2025-12-31T23:00:00+00:00")]
        states = line_states(tasks, findings=findings)
        assert states[line_of(tasks[0])].confirmed is False

    def test_evidence_inside_a_task_window_resets(self):
        # Defect 2 (positive): a finding created inside task t2's window
        # resets the counter on t2; only the trailing unproductive run counts.
        tasks = [
            _task(task_id="t1", title="IDOR on /api/BasketItems/1", request="GET /api/BasketItems/1",
                  created_at="2026-01-01T00:00:00+00:00", closed_at="2026-01-01T00:00:30+00:00"),
            _task(task_id="t2", title="IDOR on /api/BasketItems/2", request="GET /api/BasketItems/2",
                  created_at="2026-01-01T00:01:00+00:00", closed_at="2026-01-01T00:01:30+00:00"),
            _task(task_id="t3", title="IDOR on /api/BasketItems/3", request="GET /api/BasketItems/3",
                  created_at="2026-01-01T00:02:00+00:00", closed_at="2026-01-01T00:02:30+00:00"),
            _task(task_id="t4", title="IDOR on /api/BasketItems/4", request="GET /api/BasketItems/4",
                  created_at="2026-01-01T00:03:00+00:00", closed_at="2026-01-01T00:03:30+00:00"),
        ]
        findings = [_finding("GET", "http://api.example.com/api/BasketItems/2",
                             timestamp="2026-01-01T00:01:10+00:00")]
        state = line_states(tasks, findings=findings)[line_of(tasks[0])]
        assert (state.confirmed, state.evidenced, state.unproductive, state.exhausted) == (
            True, ("t2",), 2, False,
        )

    def test_validator_that_creates_finding_confirms_the_line(self):
        # Defect 3: ``confirmed`` depends on the finding, not on the role of
        # the counting task. A line that reached 3 unproductive attempts, then
        # a done exploit-validator whose window has the finding: confirmed.
        tasks = self._three_unproductive()
        validator = _task(task_id="v1", title="Validate IDOR on /api/BasketItems/1",
                          request="GET /api/BasketItems/1", role="exploit-validator",
                          created_at="2026-01-01T00:04:00+00:00",
                          closed_at="2026-01-01T00:05:00+00:00")
        tasks.append(validator)
        findings = [_finding("GET", "http://api.example.com/api/BasketItems/1",
                             timestamp="2026-01-01T00:04:30+00:00")]
        state = line_states(tasks, findings=findings)[line_of(tasks[0])]
        # The line is confirmed because of the finding, not the role: the
        # exploit-validator task was allowed by the exhausted line rule (its
        # first validation is free, not an attempt) and the finding dated in
        # its window confirms the line that no api-audit task could confirm.
        assert state.confirmed is True
        assert state.validation is True

    def test_exhausted_line_accepts_first_validation_then_refuses_second(self):
        # Defect 4: an exhausted line that has not used its validation accepts
        # ONE exploit-validator task; a second one is refused.
        tasks = self._three_unproductive()
        base = dict(
            title="Validate IDOR on /api/BasketItems/1", host="api.example.com",
            hypothesis=None, request="GET /api/BasketItems/1", expected=None,
        )
        first_ok, _, _ = creation_verdict(tasks, role="exploit-validator", **base)
        assert first_ok is True
        tasks_after = tasks + [
            _task(task_id="v1", title="Validate IDOR on /api/BasketItems/1",
                  request="GET /api/BasketItems/1", role="exploit-validator",
                  created_at="2026-01-01T00:04:00+00:00",
                  closed_at="2026-01-01T00:05:00+00:00")
        ]
        second_ok, reason, _ = creation_verdict(tasks_after, role="exploit-validator", **base)
        assert second_ok is False
        assert "line exhausted" in reason

    def test_repeated_validators_on_unconfirmed_line_exhaust(self):
        # Defect 5: the FIRST validation is free; later ones count as ordinary
        # attempts. Three validators after the free one exhaust the line.
        tasks = self._three_unproductive()
        validation = _task(task_id="v0", title="Validate IDOR on /api/BasketItems/1",
                           request="GET /api/BasketItems/1", role="exploit-validator",
                           created_at="2026-01-01T00:04:00+00:00",
                           closed_at="2026-01-01T00:05:00+00:00")
        tasks.append(validation)
        # The free validation is NOT a counting attempt.
        state = line_states(tasks)[line_of(tasks[0])]
        assert (state.validation, state.unproductive, "v0" in state.tasks) == (True, 3, False)
        # Now three more validators: they count as attempts -> exhausts.
        for i in range(1, 4):
            tasks.append(
                _task(task_id=f"v{i}", title="Validate IDOR on /api/BasketItems/1",
                      request="GET /api/BasketItems/1", role="exploit-validator",
                      created_at=f"2026-01-01T00:0{5 + i}:00+00:00",
                      closed_at=f"2026-01-01T00:0{5 + i}:30+00:00")
            )
        state = line_states(tasks)[line_of(tasks[0])]
        assert (state.unproductive, state.exhausted) == (6, True)
        refused, reason, _ = creation_verdict(
            tasks, role="exploit-validator", title="Validate IDOR on /api/BasketItems/1",
            host="api.example.com", hypothesis=None, request="GET /api/BasketItems/1",
            expected=None,
        )
        assert refused is False
        assert "line exhausted" in reason

    def test_report_on_unconfirmed_line_counts_after_first(self):
        # Defect 5: a report task on a line with no confirmed finding counts as
        # an attempt after the first.
        tasks = self._three_unproductive()
        first_report = _task(task_id="r0", title="Report IDOR on /api/BasketItems/1",
                             request="GET /api/BasketItems/1", role="pentest-report",
                             created_at="2026-01-01T00:04:00+00:00",
                             closed_at="2026-01-01T00:05:00+00:00")
        tasks.append(first_report)
        state = line_states(tasks)[line_of(tasks[0])]
        assert (state.report, "r0" in state.tasks, state.exhausted) == (True, False, True)
        second_report = _task(task_id="r1", title="Report IDOR on /api/BasketItems/1",
                              request="GET /api/BasketItems/1", role="pentest-report",
                              created_at="2026-01-01T00:06:00+00:00",
                              closed_at="2026-01-01T00:06:30+00:00")
        tasks.append(second_report)
        state = line_states(tasks)[line_of(tasks[0])]
        assert (state.report, "r1" in state.tasks, state.unproductive) == (True, True, 4)


class TestStoredKeyStability:
    """Defect 7: ``hunt_line_reopens.line_key`` must not collide after the
    120-character display cut: the stored key is an uncut canonical digest."""

    def test_long_routes_do_not_collide(self):
        from pwnproxy.services.pwnagent.task_lines import line_key_digest, line_key_text

        prefix = "/api/" + "x" * 130
        a = ("GET", "api.example.com", prefix + "/one", "access_control")
        b = ("GET", "api.example.com", prefix + "/two", "access_control")
        assert line_key_text(a) == line_key_text(b)  # display text collides
        assert line_key_digest(a) != line_key_digest(b)  # stored key does not

    def test_equivalent_keys_digest_the_same(self):
        from pwnproxy.services.pwnagent.task_lines import line_key_digest

        a = ("GET", "api.example.com", "/rest/basket/{id}", "access_control")
        b = ("GET", "api.example.com", "/rest/basket/{id}", "access_control")
        assert line_key_digest(a) == line_key_digest(b)
        assert len(line_key_digest(a)) == 64


# ── lot 2 (31-dic-2026): proposals bypass, review rows, candidate evidence ──


class TestProposalDispatchBypass:
    """Change 2: a ``propose_task`` lead bypasses the creation guard and the
    dispatch runs the SAME ONE decision with the task itself excluded."""

    @pytest.mark.asyncio
    async def test_lead_proposed_then_dispatched_gets_the_same_verdict(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            for i in range(1, 4):
                await _done_task(
                    env, run_id, title=f"IDOR on /api/BasketItems/{i}",
                    request=f"GET /api/BasketItems/{i}",
                )
            # A lead made by a specialist (never through _create_task): the
            # agent:proposal proposed row on the exhausted line.
            lead = (
                await env.pwnagent.create_task(
                    run_id, role="api-audit", title="IDOR on /api/BasketItems/9",
                    host="api.example.com", request="GET /api/BasketItems/9",
                    created_by="agent:proposal",
                )
            ).item
            assert lead["status"] == "proposed"
            llm = FakeLLMClient([
                _actions_payload([{"action": "dispatch_task", "task_id": lead["id"][:8]}])
            ])
            result = await run_orchestrator_turn(
                env.deps, llm, run_id=run_id, trigger="manual", trigger_ref=None,
                max_parallel_tasks=3,
            )
            assert result.applied == ()
            assert len(result.rejected) == 1
            rejected = result.rejected[0]
            assert rejected.action == "dispatch_task"
            assert "line exhausted" in rejected.reason
            assert "Discard" in rejected.reason and "close_task" in rejected.reason
            # The refused dispatch leaves the lead proposed (nothing mutated).
            still = (await env.pwnagent.get_task(lead["id"])).item
            assert still["status"] == "proposed"
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_lead_on_fresh_line_is_dispatched(self, tmp_path):
        """The dispatch check accepts a lead whose line is not exhausted."""
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            lead = (
                await env.pwnagent.create_task(
                    run_id, role="api-audit", title="IDOR on /api/BasketItems/9",
                    host="api.example.com", request="GET /api/BasketItems/9",
                    created_by="agent:proposal",
                )
            ).item
            llm = FakeLLMClient([
                _actions_payload([{"action": "dispatch_task", "task_id": lead["id"][:8]}])
            ])
            result = await run_orchestrator_turn(
                env.deps, llm, run_id=run_id, trigger="manual", trigger_ref=None,
                max_parallel_tasks=3,
            )
            assert result.rejected == ()
            assert len(result.applied) == 1
            assert result.applied[0].action == "dispatch_task"
            assert result.applied[0].ref == lead["id"]
            dispatched = (await env.pwnagent.get_task(lead["id"])).item
            assert dispatched["status"] == "in_progress"
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_human_created_proposed_task_never_blocked_at_dispatch(self, tmp_path):
        """A person's proposed task is never blocked by the cutoff."""
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            for i in range(1, 4):
                await _done_task(
                    env, run_id, title=f"IDOR on /api/BasketItems/{i}",
                    request=f"GET /api/BasketItems/{i}",
                )
            task = (
                await env.pwnagent.create_task(
                    run_id, role="api-audit", title="IDOR on /api/BasketItems/9",
                    host="api.example.com", request="GET /api/BasketItems/9",
                    created_by="person-1",
                )
            ).item
            llm = FakeLLMClient([
                _actions_payload([{"action": "dispatch_task", "task_id": task["id"][:8]}])
            ])
            result = await run_orchestrator_turn(
                env.deps, llm, run_id=run_id, trigger="manual", trigger_ref=None,
                max_parallel_tasks=3,
            )
            assert result.rejected == ()
            assert len(result.applied) == 1
            assert (await env.pwnagent.get_task(task["id"])).item["status"] == "in_progress"
        finally:
            await env.close()


class TestReviewRowsNeverCount:
    """Change 3: ``kind="review"`` rows are never attempts, never consume the
    validation/report quota, never blocked."""

    def test_review_row_not_counted_as_attempt(self):
        base = [
            _task(task_id="t1", title="IDOR on /api/BasketItems/1",
                  request="GET /api/BasketItems/1", closed_at="2026-01-01T00:01:00+00:00")
        ]
        review = {
            **_task(task_id="rv1", title="Review IDOR on /api/BasketItems/1",
                    request="GET /api/BasketItems/1", role="api-audit",
                    created_at="2026-01-01T00:02:00+00:00",
                    closed_at="2026-01-01T00:03:00+00:00"),
            "kind": "review",
        }
        key = line_of(base[0])
        state = line_states([*base, review])[key]
        assert (state.tasks, state.unproductive, state.exhausted) == (("t1",), 1, False)

    def test_review_row_does_not_consume_validation_quota(self):
        tasks = [
            _task(task_id=f"t{i}", title=f"IDOR on /api/BasketItems/{i}",
                  request=f"GET /api/BasketItems/{i}",
                  created_at=f"2026-01-01T00:0{i}:00+00:00",
                  closed_at=f"2026-01-01T00:0{i}:30+00:00")
            for i in range(1, 4)
        ]
        findings = [_finding("GET", "http://api.example.com/api/BasketItems/1",
                             timestamp="2026-01-01T00:01:10+00:00")]
        review = {
            **_task(task_id="rv1", title="Review IDOR on /api/BasketItems/1",
                    request="GET /api/BasketItems/1", role="exploit-validator",
                    created_at="2026-01-01T00:04:00+00:00",
                    closed_at="2026-01-01T00:05:00+00:00"),
            "kind": "review",
        }
        state = line_states([*tasks, review], findings=findings)[line_of(tasks[0])]
        assert (state.validation, state.report) == (False, False)
        allowed, reason, _ = creation_verdict(
            [*tasks, review], role="exploit-validator",
            title="Validate IDOR on /api/BasketItems/1", host="api.example.com",
            hypothesis=None, request="GET /api/BasketItems/1", expected=None,
            findings=findings,
        )
        assert (allowed, reason) == (True, None)

    def test_review_row_never_blocked_even_on_confirmed_line(self):
        from pwnproxy.services.pwnagent.task_lines import line_states as _ls

        tasks = [
            _task(task_id="t1", title="IDOR on /api/BasketItems/1",
                  request="GET /api/BasketItems/1",
                  created_at="2026-01-01T00:00:00+00:00",
                  closed_at="2026-01-01T00:01:00+00:00")
        ]
        findings = [_finding("GET", "http://api.example.com/api/BasketItems/1",
                             timestamp="2026-01-01T00:00:30+00:00")]
        # A confirmed line accepts one validation and one report; a review
        # row is not an attempt and not blocked (never enters line_states).
        review = {
            **_task(task_id="rv1", title="Review IDOR on /api/BasketItems/1",
                    request="GET /api/BasketItems/1", role="exploit-validator"),
            "kind": "review",
        }
        states = _ls([*tasks, review], findings=findings)
        assert states[line_of(tasks[0])].validation is False
        assert line_of(review) is not None  # still parseable, just skipped


class TestCandidateCloseEvidence:
    """Change 4: a task closed with ``result == "candidate"`` and a live
    ``candidate_id`` is new evidence for its line (explicit link, no
    timestamps); a plain claim without ``candidate_id`` is not."""

    def _candidates(self, status: str = "testing", cid: int = 7) -> list[dict]:
        return [{
            "id": cid, "run_id": "r1", "status": status,
            "method": "GET", "url": "http://api.example.com/api/BasketItems/{id}",
            "host": "api.example.com", "failure_class": "access_control",
        }]

    def test_task_candidate_close_is_evidence_for_its_line(self):
        from pwnproxy.services.pwnagent.task_lines import _task_new_evidence

        key = ("GET", "api.example.com", "/api/BasketItems/{id}", "access_control")
        task = {
            "id": "t1",
            "title": "IDOR on /api/BasketItems/1",
            "request": "GET /api/BasketItems/1",
            "host": "api.example.com",
            "role": "api-audit",
            "status": "done",
            "result": "candidate",
            "candidate_id": 7,
            # No timestamps: the explicit candidate_id link is enough.
        }
        assert _task_new_evidence(task, key, findings=[], candidates=self._candidates()) is True

    def test_plain_candidate_claim_without_id_is_not_evidence(self):
        from pwnproxy.services.pwnagent.task_lines import _task_new_evidence

        key = ("GET", "api.example.com", "/api/BasketItems/{id}", "access_control")
        task = {
            "id": "t1",
            "title": "IDOR on /api/BasketItems/1",
            "request": "GET /api/BasketItems/1",
            "host": "api.example.com",
            "role": "api-audit",
            "status": "done",
            "result": "candidate",
            "candidate_id": None,
            "created_at": "2026-01-01T00:00:00+00:00",
            "closed_at": "2026-01-01T00:01:00+00:00",
        }
        assert _task_new_evidence(task, key, findings=[], candidates=self._candidates()) is False

    def test_candidate_id_of_another_run_or_rejected_is_not_evidence(self):
        from pwnproxy.services.pwnagent.task_lines import _task_new_evidence

        key = ("GET", "api.example.com", "/api/BasketItems/{id}", "access_control")
        task = {
            "id": "t1", "title": "IDOR on /api/BasketItems/1",
            "request": "GET /api/BasketItems/1", "host": "api.example.com",
            "role": "api-audit", "status": "done", "result": "candidate",
            "candidate_id": 7,
        }
        # Unknown id (not in this run's candidates).
        assert _task_new_evidence(task, key, findings=[], candidates=[]) is False
        # Rejected candidate.
        rejected = self._candidates(status="rejected")
        assert _task_new_evidence(task, key, findings=[], candidates=rejected) is False

    def test_candidate_close_resets_the_unproductive_streak(self):
        key = ("GET", "api.example.com", "/api/BasketItems/{id}", "access_control")
        tasks = [
            _task(task_id=f"t{i}", title=f"IDOR on /api/BasketItems/{i}",
                  request=f"GET /api/BasketItems/{i}",
                  created_at=f"2026-01-01T00:0{i}:00+00:00",
                  closed_at=f"2026-01-01T00:0{i}:30+00:00")
            for i in range(1, 3)
        ]
        candidate_task = {
            **_task(task_id="t3", title="IDOR on /api/BasketItems/5",
                    request="GET /api/BasketItems/5",
                    created_at="2026-01-01T00:03:00+00:00",
                    closed_at="2026-01-01T00:04:00+00:00"),
            "result": "candidate", "candidate_id": 7,
        }
        state = line_states(
            [*tasks, candidate_task], candidates=self._candidates()
        )[key]
        assert (state.unproductive, state.exhausted, "t3" in state.evidenced) == (0, False, True)


class TestRegexWorstCases:
    """Change 5: the line regexes stay linear on 2048-char worst cases."""

    def test_worst_cases_stay_fast(self):
        import time

        from pwnproxy.services.pwnagent.task_lines import (
            _BARE_PATH_RE,
            _METHOD_RE,
            _URL_RE,
            _extract_request,
        )

        cases = {
            "a-run": "a" * 2048,
            "slashes": "/" * 2048,
            "methods": ("GET " * 500)[:2048],
            "a.+-": ("a.+-" * 512)[:2048],
            "scheme-run": "a" * 2000 + "+" * 48,
        }
        for label, text in cases.items():
            for name, rx in (("URL", _URL_RE), ("METHOD", _METHOD_RE), ("BARE", _BARE_PATH_RE)):
                start = time.perf_counter()
                list(rx.finditer(text))
                elapsed = time.perf_counter() - start
                # Generous bound: the quadratic bug took ~9 ms per call on this
                # input and grows with the input; a 1 s ceiling never flakes in
                # CI while still catching a runaway (e.g. exponential) regex.
                assert elapsed < 1.0, f"{label}/{name} took {elapsed:.3f}s"
            start = time.perf_counter()
            _extract_request({"title": text, "request": text, "host": "h.test"})
            assert time.perf_counter() - start < 1.0, f"{label}/extract too slow"

    def test_long_scheme_run_is_not_a_url(self):
        from pwnproxy.services.pwnagent.task_lines import _URL_RE

        # A 2000-char run of scheme characters before "://" is not a URL.
        assert _URL_RE.search("a" * 2000 + "://x") is None
        # A real scheme (bounded to 16 chars: first letter + {0,15}) still is.
        assert _URL_RE.search("https://api.example.com/x") is not None


class TestDigestByteCapWithAdditiveSections:
    """Change 6: the digest byte cap holds with coverage + identities + lines
    rendered together; the trimming order is documented on ``build_digest``."""

    def test_digest_fits_with_coverage_identities_and_lines(self):
        """The byte cap holds with every additive section rendered together.

        Before the fix the trimming loop could not shrink ``session_identities``
        or the ``lines`` section: with coverage + identities + closed lines
        plus bulky messages the loop exhausted the classic rows and either
        overshot the cap or spun. Now identities and lines shrink (counted in
        ``omitted``) before a finding row is lost.
        """
        from pwnproxy.services.pwnagent.orchestrator import (
            DIGEST_MAX_BYTES,
            DigestInputs,
            build_digest,
        )

        tasks = tuple(
            {
                "id": f"{n:04d}{i:04d}-0000-4000-8000-000000000000",
                "status": "done",
                "role": "api-audit",
                "host": "api.example.com",
                "title": f"IDOR on /api/BasketItems{n}/{i}",
                "request": f"GET /api/BasketItems{n}/{i}",
                "created_at": "2026-01-01T00:00:00+00:00",
                "closed_at": "2026-01-01T00:01:00+00:00",
                "summary": "no luck",
            }
            for n in range(8)
            for i in range(1, 4)
        )
        identities = tuple(
            {"origin": f"http://juice{o}.test:3000", "label": f"user{i}@juice.test",
             "flows": 2, "latest_flow_id": 100 + i, "expired": False}
            for o in range(3) for i in range(10)
        )
        coverage = {
            "run_id": "run-1",
            "available": True,
            "reason": None,
            "hosts": {"covered": 1, "total": 20, "percent": 5.0},
            "gaps_total": 19,
            "gaps": [
                {"host": f"g{i:02d}-" + "x" * 60 + ".example.com", "reason": "no-finished-task"}
                for i in range(19)
            ],
        }
        messages = tuple(
            {"author": "person-1", "kind": "text", "body": f"m{i:02d}:" + "y" * 290}
            for i in range(20)
        )
        inputs = DigestInputs(
            run_id="run-1",
            run_status="running",
            started_at="2026-12-29T00:00:00+00:00",
            scope_in=tuple(f"in-{i:03d}-" + "x" * 30 for i in range(40)),
            scope_out=(),
            trigger_type="manual",
            trigger_ref=None,
            trigger_text=None,
            tasks=tasks,
            pending_approvals=(),
            messages=messages,
            candidates=(),
            budget={"run_id": "run-1", "budget": None, "hosts": [], "total_spent": 0},
            identities=identities,
            coverage=coverage,
        )
        text = build_digest(inputs)
        parsed = json.loads(text)
        assert len(text.encode("utf-8")) <= DIGEST_MAX_BYTES
        # The additive sections survive the trim (at least the coverage totals).
        assert parsed["coverage"]["hosts"] == {"covered": 1, "total": 20, "percent": 5.0}
        assert parsed["coverage"]["gaps_total"] == 19
