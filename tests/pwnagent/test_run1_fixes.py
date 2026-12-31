"""Regression tests for the six defects of PwnAgent's first real run (F1-F6).

Each defect is proven with a test that fails against the code before the fix:

- F1: an approval already decided is executed once, never re-asked by a second
  scan of the same turn (or after a restart with the task ``in_progress``).
- F2: ``ask_human`` on a task already waiting on a person (an approval pause
  or an open question) is rejected before posting, and a later question with
  no ``approval_id`` never hides the approval link.
- F3: ``list_findings``/``get_scan_results`` publish the response status and a
  bounded body excerpt centered on the evidence, without headers or secrets.
- F4: the hunt request count adds the scan coverage's real ``requests_sent``,
  not one per ``trigger_scan`` call, deduped per scan id across the run.
- F5: the run's goal (first human message) reaches the digest as ``run.goal``,
  survives trimming, and reaches the specialist prompt.
- F6: a scan that failed on an unknown scanner answers naming the scanners
  the server's plugin catalog says are available.

Real temporary SQLite stores and real services; the LLM is ``FakeLLMClient``
(or a scripted double), and tool API calls go through an in-memory ``FakeApi``.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field

import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from pwnproxy.ai.llm.models import LLMResponse, LLMToolCall
from pwnproxy.ai.llm.testing import FakeLLMClient
from pwnproxy.services.agents.storage import AgentsStorage
from pwnproxy.services.hunt.service import HuntService
from pwnproxy.services.hunt.storage import HuntStorage
from pwnproxy.services.pwnagent import turn
from pwnproxy.services.pwnagent.api_client import ApiReply
from pwnproxy.services.pwnagent.loop import (
    LoopLimits,
    LoopOutcome,
    LoopProgress,
    LoopResult,
    ResumeInput,
    SpecialistLoop,
)
from pwnproxy.services.pwnagent.orchestrator import (
    DIGEST_MAX_BYTES,
    DigestInputs,
    OrchestratorDeps,
    OrchestratorTurnResult,
    RejectedAction,
    build_digest,
    collect_digest_inputs,
    run_orchestrator_turn,
)
from pwnproxy.services.pwnagent.resume import scan_tasks_to_run
from pwnproxy.services.pwnagent.service import PwnAgentService
from pwnproxy.services.pwnagent.storage import PwnAgentStorage
from pwnproxy.services.pwnagent.tool_contract import ToolContext, ToolDefinition
from pwnproxy.services.pwnagent.tools import build_tool_registry
from pwnproxy.services.session.manager import ScopeConfig

ROLE = "api-audit"
SCOPE = ScopeConfig({"in_scope": ["*.example.com"], "out_of_scope": [], "enabled": True})
CTX = ToolContext(run_id="run-1", task_id="agent-task-1", role=ROLE)


@dataclass
class _Env:
    """One temporary hunt.db + agents.db with real services on top."""

    pwnagent: PwnAgentService
    hunt: HuntService
    agents: AgentsStorage
    run_id: str
    engines: tuple[AsyncEngine, ...] = field(default=())

    async def dispose(self) -> None:
        for engine in self.engines:
            await engine.dispose()

    @property
    def deps(self) -> OrchestratorDeps:
        return OrchestratorDeps(
            pwnagent=self.pwnagent, hunt=self.hunt, agents=self.agents, get_scope=lambda: SCOPE
        )


async def _make_env(tmp_path, *, subdir: str = "env") -> _Env:
    base = tmp_path / subdir
    base.mkdir(parents=True, exist_ok=True)
    hunt_engine = create_async_engine(f"sqlite+aiosqlite:///{(base / 'hunt.db').as_posix()}")
    await HuntStorage(hunt_engine).create_table()
    await PwnAgentStorage(hunt_engine).create_table()
    agents_engine = create_async_engine(f"sqlite+aiosqlite:///{(base / 'agents.db').as_posix()}")
    agents = AgentsStorage(agents_engine)
    await agents.create_table()
    await agents.create_agent(
        "orchestrator",
        name="Orchestrator",
        description="coordinates the run",
        system_prompt="ORCHESTRATOR-PROMPT-MARKER",
        enabled=True,
        version=1,
    )
    await agents.create_agent(
        ROLE, name="API Audit", description="checks APIs", model="fake/model-1", enabled=True, version=1
    )
    hunt = HuntService(hunt_engine)
    pwnagent = PwnAgentService(hunt_engine)
    run_id = (await hunt.create_run()).item["id"]
    return _Env(
        pwnagent=pwnagent, hunt=hunt, agents=agents, run_id=run_id, engines=(hunt_engine, agents_engine)
    )


@pytest_asyncio.fixture
async def make_env(tmp_path):
    created: list[_Env] = []

    async def factory(**kwargs) -> _Env:
        env = await _make_env(tmp_path, **kwargs)
        created.append(env)
        return env

    yield factory
    for env in created:
        await env.dispose()


async def _task(env: _Env, *, host: str | None = "example.com", title: str = "t") -> str:
    change = await env.pwnagent.create_task(
        env.run_id, title=title, role=ROLE, created_by="agent:orchestrator", host=host, question="can I?"
    )
    return change.item["id"]


async def _in_progress(env: _Env, task_id: str, *, pending: dict | None = None) -> None:
    await env.pwnagent.patch_task(task_id, status="in_progress")
    if pending is not None:
        await env.pwnagent.patch_task(task_id, agent_state={"pending": pending})


def _approval_pending(*, started: bool = False) -> dict:
    pending = {
        "kind": "approval",
        "call": {"id": "c1", "name": "repeater_send", "arguments": {"url": "https://example.com/a"}},
    }
    if started:
        pending["started"] = True
    return pending


async def _question(env: _Env, task_id: str | None, *, payload: dict | None = None, body="what?") -> int:
    change = await env.pwnagent.post_message(
        env.run_id,
        author_kind="agent",
        author=ROLE,
        kind="question",
        body=body,
        payload=payload,
        task_id=task_id,
    )
    return change.item["id"]


async def _awaiting_approval(env: _Env, task_id: str) -> int:
    """Park *task_id* awaiting_human on an approval pause linked to a fresh approval."""
    await _in_progress(env, task_id, pending=_approval_pending())
    approval = await env.hunt.create_approval(env.run_id, action={"method": "repeater_send"})
    await _question(env, task_id, payload={"approval_id": approval.item["id"], "task_id": task_id})
    await env.pwnagent.patch_task(task_id, status="awaiting_human")
    return approval.item["id"]


async def _messages(env: _Env) -> list[dict]:
    return (await env.pwnagent.list_messages(run_id=env.run_id, limit=1000)).item["messages"]


# ── F1: a decided approval is executed once, never re-asked ───────────────────


class TestF1DecidedApproval:
    @pytest.mark.asyncio
    async def test_in_progress_approval_pause_with_decided_approval_resumes_approved(self, make_env):
        """A restart with the task left ``in_progress`` on its approval pause."""
        env = await make_env()
        task_id = await _task(env)
        await _in_progress(env, task_id, pending=_approval_pending())
        approval = await env.hunt.create_approval(env.run_id, action={"method": "repeater_send"})
        await _question(env, task_id, payload={"approval_id": approval.item["id"], "task_id": task_id})
        await env.hunt.decide_approval(
            approval.item["id"], decision="approved", decided_by="tester", decision_reason="go"
        )

        runs = await scan_tasks_to_run(env.pwnagent, env.hunt, run_id=env.run_id)

        assert [(t.task_id, t.resume) for t in runs] == [
            (task_id, ResumeInput(kind="approved", text="go"))
        ]
        assert (await env.pwnagent.get_task(task_id)).item["status"] == "in_progress"

    @pytest.mark.asyncio
    async def test_in_progress_approval_pause_with_rejected_approval_resumes_rejected(self, make_env):
        env = await make_env()
        task_id = await _task(env)
        await _in_progress(env, task_id, pending=_approval_pending())
        approval = await env.hunt.create_approval(env.run_id, action={"method": "repeater_send"})
        await _question(env, task_id, payload={"approval_id": approval.item["id"], "task_id": task_id})
        await env.hunt.decide_approval(
            approval.item["id"], decision="rejected", decided_by="tester", decision_reason="too risky"
        )

        runs = await scan_tasks_to_run(env.pwnagent, env.hunt, run_id=env.run_id)

        assert [(t.task_id, t.resume) for t in runs] == [
            (task_id, ResumeInput(kind="rejected", text="too risky"))
        ]

    @pytest.mark.asyncio
    async def test_in_progress_approval_pause_still_pending_parks_awaiting_human(self, make_env):
        """An approval still pending goes back to waiting without a new approval."""
        env = await make_env()
        task_id = await _task(env)
        await _in_progress(env, task_id, pending=_approval_pending())
        approval = await env.hunt.create_approval(env.run_id, action={"method": "repeater_send"})
        await _question(env, task_id, payload={"approval_id": approval.item["id"], "task_id": task_id})

        runs = await scan_tasks_to_run(env.pwnagent, env.hunt, run_id=env.run_id)

        assert runs == ()
        assert (await env.pwnagent.get_task(task_id)).item["status"] == "awaiting_human"
        approvals = (await env.hunt.list_approvals(env.run_id)).item["approvals"]
        assert [a["id"] for a in approvals] == [approval.item["id"]]

    @pytest.mark.asyncio
    async def test_in_progress_approval_pause_started_is_plain_continuation(self, make_env):
        """A started pending call is answered by the loop itself, never re-sent."""
        env = await make_env()
        task_id = await _task(env)
        await _in_progress(env, task_id, pending=_approval_pending(started=True))
        approval = await env.hunt.create_approval(env.run_id, action={"method": "repeater_send"})
        await _question(env, task_id, payload={"approval_id": approval.item["id"], "task_id": task_id})
        await env.hunt.decide_approval(approval.item["id"], decision="approved", decided_by="tester")

        runs = await scan_tasks_to_run(env.pwnagent, env.hunt, run_id=env.run_id)

        assert [(t.task_id, t.resume) for t in runs] == [(task_id, None)]
        assert (await env.pwnagent.get_task(task_id)).item["status"] == "in_progress"

    @pytest.mark.asyncio
    async def test_turn_rescan_keeps_the_approval_resume_of_the_first_scan(self, make_env, monkeypatch):
        """The real defect: run_turn scans, runs the orchestrator, rescans.

        The first scan finds the ``awaiting_human`` task with its approval
        already decided, patches it ``in_progress`` and derives ``approved``;
        the second scan sees it ``in_progress`` with the same saved pending.
        The loop must still receive ``approved`` once, never a plain
        continuation that re-asks for approval.
        """
        env = await make_env()
        task_id = await _task(env)
        approval_id = await _awaiting_approval(env, task_id)
        await env.hunt.decide_approval(
            approval_id, decision="approved", decided_by="tester", decision_reason="go"
        )

        loop_runs: list[tuple[str, ResumeInput | None]] = []

        class RecordingLoop:
            def __init__(self, **kwargs):
                self._on_progress = kwargs.get("on_progress")

            async def run(self, inner_task_id: str, *, resume: ResumeInput | None = None) -> LoopResult:
                loop_runs.append((inner_task_id, resume))
                return LoopResult(outcome=LoopOutcome.DONE, status="clean", summary="ok")

        async def fake_orchestrator(deps, llm, *, run_id, trigger, trigger_ref, max_parallel_tasks):
            return OrchestratorTurnResult(
                applied=(),
                rejected=(),
                dispatched_task_ids=(),
                responses=(),
                failed=False,
                error=None,
            )

        monkeypatch.setattr(turn, "SpecialistLoop", RecordingLoop)
        monkeypatch.setattr(turn, "run_orchestrator_turn", fake_orchestrator)

        result = await turn.run_turn(
            env.deps,
            FakeLLMClient([]),
            run_id=env.run_id,
            trigger="manual",
            trigger_ref=None,
            limits=LoopLimits(),
            max_parallel_tasks=3,
        )

        assert result.failed is False
        assert loop_runs == [(task_id, ResumeInput(kind="approved", text="go"))]
        # No new approval was created: only the original one exists.
        approvals = (await env.hunt.list_approvals(env.run_id)).item["approvals"]
        assert [a["id"] for a in approvals] == [approval_id]


# ── F2: ask_human never overwrites a waiting task, link survives ─────────────


def _progress(
    *, task_id: str, tools: tuple[str, ...], request_calls: int, tool_outputs: tuple[tuple[str, str], ...] = ()
) -> LoopProgress:
    """A ``LoopProgress`` with the step's scan outputs when the field exists.

    ``tool_outputs`` is new with the F4 fix: building the progress without
    the field on the pre-fix tree lets the F4 test fail on its real claim
    (the hunt count lands 1 instead of the scan's real ``requests_sent``)
    rather than on a constructor signature.
    """
    base = LoopProgress(task_id=task_id, role=ROLE, step=1, tools=tools, request_calls=request_calls)
    if tool_outputs and hasattr(base, "tool_outputs"):
        return LoopProgress(
            task_id=task_id,
            role=ROLE,
            step=1,
            tools=tools,
            request_calls=request_calls,
            tool_outputs=tool_outputs,
        )
    return base


def _fenced_response(actions: list) -> LLMResponse:
    return LLMResponse(
        text=json.dumps({"actions": actions}), provider="fake", model="fake-1"
    )


class TestF2AskHumanGuard:
    @pytest.mark.asyncio
    async def test_ask_human_on_task_paused_for_approval_is_rejected_and_posts_nothing(self, make_env):
        env = await make_env()
        task_id = await _task(env)
        await _awaiting_approval(env, task_id)
        before = await _messages(env)
        llm = FakeLLMClient(
            [_fenced_response([{"action": "ask_human", "question": "which user?", "task_id": task_id}])]
        )

        result = await run_orchestrator_turn(
            env.deps, llm, run_id=env.run_id, trigger="manual", trigger_ref=None, max_parallel_tasks=3
        )

        assert result == OrchestratorTurnResult(
            applied=(),
            rejected=(RejectedAction(0, "ask_human", "task is already waiting on a person"),),
            dispatched_task_ids=(),
            responses=(
                LLMResponse(
                    text=json.dumps(
                        {"actions": [{"action": "ask_human", "question": "which user?", "task_id": task_id}]}
                    ),
                    provider="fake",
                    model="fake-1",
                ),
            ),
            failed=True,
            error="all actions rejected",
        )
        after = await _messages(env)
        assert after == before
        task = (await env.pwnagent.get_task(task_id)).item
        assert (task["status"], task["agent_state"]["pending"]["kind"]) == ("awaiting_human", "approval")

    @pytest.mark.asyncio
    async def test_ask_human_on_task_awaiting_human_is_rejected_without_posting(self, make_env):
        env = await make_env()
        task_id = await _task(env)
        await _in_progress(env, task_id, pending={"kind": "human", "call": {"id": "c1", "name": "ask_human", "arguments": {}}})
        await _question(env, task_id)
        await env.pwnagent.patch_task(task_id, status="awaiting_human")
        before = await _messages(env)
        llm = FakeLLMClient(
            [_fenced_response([{"action": "ask_human", "question": "again?", "task_id": task_id}])]
        )

        result = await run_orchestrator_turn(
            env.deps, llm, run_id=env.run_id, trigger="manual", trigger_ref=None, max_parallel_tasks=3
        )

        assert [(r.action, r.reason) for r in result.rejected] == [
            ("ask_human", "task is already waiting on a person")
        ]
        assert result.applied == ()
        assert await _messages(env) == before

    @pytest.mark.asyncio
    async def test_later_question_without_approval_id_does_not_hide_the_link(self, make_env):
        """The approval link must survive a newer question on the same task."""
        env = await make_env()
        task_id = await _task(env)
        approval_id = await _awaiting_approval(env, task_id)
        # A newer question on the same task carrying no approval id (what the
        # old ask_human posted before it was guarded).
        await _question(env, task_id, payload={"task_id": task_id}, body="which account?")
        await env.hunt.decide_approval(
            approval_id, decision="approved", decided_by="tester", decision_reason="go"
        )

        runs = await scan_tasks_to_run(env.pwnagent, env.hunt, run_id=env.run_id)

        assert [(t.task_id, t.resume) for t in runs] == [
            (task_id, ResumeInput(kind="approved", text="go"))
        ]


# ── F3: response status + bounded excerpt on findings ────────────────────────


class _FakeApi:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str, dict | None, object]] = []
        self._queues: dict[tuple[str, str], list[ApiReply]] = {}

    def queue(self, method: str, path_prefix: str, *replies: ApiReply) -> _FakeApi:
        self._queues.setdefault((method, path_prefix), []).extend(replies)
        return self

    async def call(self, method, path, *, params=None, json=None) -> ApiReply:
        self.calls.append((method, path, dict(params) if params else None, json))
        for (queued_method, prefix), replies in self._queues.items():
            if queued_method == method and path.startswith(prefix) and replies:
                return replies.pop(0)
        raise AssertionError(f"unexpected API call: {method} {path}")


async def _no_sleep(_seconds: float) -> None:
    return None


def _registry(api: _FakeApi, **kwargs):
    kwargs.setdefault("wait_s", 0)
    kwargs.setdefault("sleep", _no_sleep)
    return build_tool_registry(api, **kwargs)


async def _run_tool(registry, name: str, **kwargs):
    definition = registry[name]
    assert definition.handler is not None
    return await definition.handler(CTX, definition.args_model(**kwargs))


SQL_ERROR = "SQLITE_ERROR: incomplete input"
_NEEDLE_AT = 1500
_LONG_BODY = ("a" * _NEEDLE_AT) + "SELECT * FROM Users WHERE email = '" + SQL_ERROR + "' " + ("b" * 1500)
_RESPONSE_DATA = {
    "status": 500,
    "headers": {"set-cookie": "session=SECRET-COOKIE", "authorization": "Bearer SECRET-TOKEN"},
    "body": _LONG_BODY,
    "body_truncated": False,
    "length": len(_LONG_BODY),
}


class TestF3ResponseExcerpt:
    @staticmethod
    def _excerpt_module():
        from pwnproxy.services.pwnagent import response_excerpt as module

        return module

    def test_excerpt_is_centered_on_the_evidence_and_bounded(self):
        module = self._excerpt_module()
        out = module.response_excerpt(_RESPONSE_DATA, SQL_ERROR)

        assert out is not None
        assert out["status"] == 500
        assert SQL_ERROR in out["excerpt"]
        assert len(out["excerpt"]) <= module.MAX_EXCERPT_CHARS + 6
        assert out["excerpt"].startswith("...")
        assert out["excerpt"].endswith("...")

    def test_excerpt_without_evidence_starts_at_the_beginning(self):
        module = self._excerpt_module()
        out = module.response_excerpt(
            {"status": 200, "headers": {}, "body": "x" * 1000, "body_truncated": False, "length": 1000},
            "not in body",
        )

        assert out is not None
        assert len(out["excerpt"]) <= module.MAX_EXCERPT_CHARS + 3
        assert out["excerpt"].startswith("x" * 100)
        assert out["excerpt"].endswith("...")

    def test_short_body_is_returned_whole_without_ellipsis(self):
        module = self._excerpt_module()
        out = module.response_excerpt({"status": 500, "body": "boom: short", "headers": {}}, "boom")

        assert out == {"status": 500, "excerpt": "boom: short"}

    def test_none_response_data_projects_nothing(self):
        module = self._excerpt_module()
        assert module.response_excerpt(None) is None
        assert module.response_excerpt({"status": None, "body": None}) is None

    def test_response_excerpt_never_publishes_headers_or_the_request(self):
        module = self._excerpt_module()
        assert set(module.response_excerpt(_RESPONSE_DATA, SQL_ERROR) or {}) == {"status", "excerpt"}

    @pytest.mark.asyncio
    async def test_list_findings_row_carries_response_status_and_excerpt_no_secrets(self):
        api = _FakeApi().queue(
            "GET",
            "/api/v1/findings",
            ApiReply(
                200,
                {
                    "items": [
                        {
                            "id": 4,
                            "scanner": "sqli",
                            "url": "http://h.example/?q=1",
                            "method": "GET",
                            "param_name": "q",
                            "param_location": "query",
                            "technique": "error_based",
                            "severity": "high",
                            "confidence": "confirmed",
                            "payload": "'",
                            "evidence": SQL_ERROR,
                            "timestamp": "2026-12-31T00:00:00+00:00",
                            "request_data": {
                                "headers": {"authorization": "Bearer SECRET-TOKEN", "cookie": "session=SECRET-COOKIE"}
                            },
                            "response_data": _RESPONSE_DATA,
                        },
                        {
                            "id": 5,
                            "scanner": "xss",
                            "url": "http://h.example/?q=2",
                            "method": "GET",
                            "param_name": "q",
                            "param_location": "query",
                            "technique": "reflected",
                            "severity": "low",
                            "confidence": "tentative",
                            "payload": "<b>",
                            "evidence": "reflected",
                            "timestamp": "2026-12-31T00:00:00+00:00",
                        },
                    ],
                    "total": 2,
                    "page": 1,
                    "per_page": 50,
                },
            ),
        )

        result = await _run_tool(_registry(api), "list_findings")

        assert result.ok is True
        assert "SECRET-TOKEN" not in result.content
        assert "SECRET-COOKIE" not in result.content
        payload = json.loads(result.content)
        row = payload["items"][0]
        assert row["response"]["status"] == 500
        assert SQL_ERROR in row["response"]["excerpt"]
        module = self._excerpt_module()
        assert len(row["response"]["excerpt"]) <= module.MAX_EXCERPT_CHARS + 6
        assert "headers" not in row["response"]
        assert "response_data" not in row
        assert "request_data" not in row
        # A row with no response_data keeps its exact shape (no response key).
        assert "response" not in payload["items"][1]

    @pytest.mark.asyncio
    async def test_get_scan_results_rows_carry_response_status_and_excerpt(self):
        api = _FakeApi().queue(
            "GET",
            "/api/v1/scan/",
            ApiReply(
                200,
                {
                    "status": "completed",
                    "url": "http://h.example/",
                    "findings_count": 1,
                    "findings": [
                        {
                            "scanner": "sqli",
                            "url": "http://h.example/a",
                            "method": "GET",
                            "param_name": "q",
                            "param_location": "query",
                            "technique": "t",
                            "severity": "high",
                            "confidence": "confirmed",
                            "payload": "'",
                            "evidence": SQL_ERROR,
                            "response_data": _RESPONSE_DATA,
                        }
                    ],
                    "coverage": {},
                    "error": None,
                },
            ),
        )

        result = await _run_tool(_registry(api), "get_scan_results", scan_id="scan-1")

        assert result.ok is True
        assert "SECRET-TOKEN" not in result.content
        payload = json.loads(result.content)
        response = payload["findings"][0]["response"]
        assert response["status"] == 500
        assert SQL_ERROR in response["excerpt"]
        assert set(response) == {"status", "excerpt"}


# ── F4: real requests in the hunt count, deduped per scan id ─────────────────


def _scan_payload(scan_id: str, requests_sent: int, *, url: str = "http://h.example/", status="completed"):
    return {
        "scan_id": scan_id,
        "status": status,
        "url": url,
        "findings_count": 0,
        "findings": [],
        "coverage": {
            "xss": {"status": "ran", "requests_sent": requests_sent - 5, "requests_failed": 0},
            "sqli": {"status": "ran", "requests_sent": 5, "requests_failed": 0},
        },
        "error": None,
    }


def _accounting():
    """The new request-accounting module, imported lazily.

    Lazy so this test module also imports cleanly against the pre-fix tree,
    where the module did not exist yet (those tests fail on the import there).
    """
    from pwnproxy.services.pwnagent import scan_accounting as module

    return module


class TestF4ScanAccounting:
    def test_completed_scan_counts_the_sum_of_requests_sent(self):
        reading = _accounting().read_scan_output("trigger_scan", json.dumps(_scan_payload("scan-1", 95)))

        assert reading is not None
        assert (reading.scan_id, reading.requests, reading.host) == ("scan-1", 95, "h.example")

    def test_timeout_payload_counts_one(self):
        raw = json.dumps(
            {"scan_id": "scan-2", "task_id": "scan-2", "status": "running", "follow_up": {}}
        )

        reading = _accounting().read_scan_output("trigger_scan", raw)

        assert reading is not None
        assert (reading.scan_id, reading.requests, reading.host) == ("scan-2", 1, None)

    def test_reread_does_not_double_count_and_adjusts_a_timed_out_scan(self):
        accounting = _accounting()
        ledger = accounting.ScanRequestLedger()
        timeout = json.dumps({"scan_id": "scan-3", "status": "running"})
        completed = json.dumps(_scan_payload("scan-3", 95))

        first = accounting.scan_request_deltas((("trigger_scan", timeout),), ledger)
        later = accounting.scan_request_deltas((("get_scan_results", completed),), ledger)
        again = accounting.scan_request_deltas((("get_scan_results", completed),), ledger)

        assert first == (1, [("", 1)])
        assert later == (0, [("h.example", 94)])
        assert again == (0, [])

    def test_two_scans_add_up_and_other_tools_are_not_scan_calls(self):
        accounting = _accounting()
        ledger = accounting.ScanRequestLedger()
        outputs = (
            ("trigger_scan", json.dumps(_scan_payload("s1", 40))),
            ("get_scan_results", json.dumps(_scan_payload("s2", 10, url="http://other.example/x"))),
        )

        assert accounting.scan_request_deltas(outputs, ledger) == (
            1,
            [("h.example", 40), ("other.example", 10)],
        )

    def test_non_scan_tool_and_error_answer_are_ignored(self):
        accounting = _accounting()
        ledger = accounting.ScanRequestLedger()

        assert accounting.read_scan_output("list_findings", "{}") is None
        assert accounting.read_scan_output("trigger_scan", "error: boom") is None
        assert accounting.scan_request_deltas((("replay_flow", "{}"),), ledger) == (0, [])

    @pytest.mark.asyncio
    async def test_turn_reports_real_requests_and_dedups_across_tasks(self, make_env, monkeypatch):
        """One trigger_scan of 95 requests reports 95, and a re-read adds nothing."""
        env = await make_env()
        task_a = await _task(env)
        task_b = await _task(env)
        await _in_progress(env, task_a)
        await _in_progress(env, task_b)
        scan_raw = json.dumps(_scan_payload("scan-9", 95))

        events: list[dict] = []
        real_add = env.hunt.add_client_event

        async def recording_add(run_id, **kwargs):
            events.append(kwargs)
            return await real_add(run_id, **kwargs)

        monkeypatch.setattr(env.hunt, "add_client_event", recording_add)

        class RecordingLoop:
            def __init__(self, **kwargs):
                self._on_progress = kwargs.get("on_progress")

            async def run(self, inner_task_id: str, *, resume: ResumeInput | None = None) -> LoopResult:
                if inner_task_id == task_a:
                    progress = _progress(
                        task_id=task_a,
                        tools=("trigger_scan",),
                        request_calls=1,
                        tool_outputs=(("trigger_scan", scan_raw),),
                    )
                else:
                    # get_scan_results is a local tool: it does not spend a
                    # request call (request_calls stays 0) and its re-read of
                    # the same scan must add nothing.
                    progress = _progress(
                        task_id=task_b,
                        tools=("get_scan_results",),
                        request_calls=0,
                        tool_outputs=(("get_scan_results", scan_raw),),
                    )
                if self._on_progress is not None:
                    await self._on_progress(progress)
                return LoopResult(outcome=LoopOutcome.DONE, status="clean", summary="ok")

        async def fake_orchestrator(deps, llm, *, run_id, trigger, trigger_ref, max_parallel_tasks):
            return OrchestratorTurnResult(
                applied=(), rejected=(), dispatched_task_ids=(), responses=(), failed=False, error=None
            )

        monkeypatch.setattr(turn, "SpecialistLoop", RecordingLoop)
        monkeypatch.setattr(turn, "run_orchestrator_turn", fake_orchestrator)

        await turn.run_turn(
            env.deps,
            FakeLLMClient([]),
            run_id=env.run_id,
            trigger="manual",
            trigger_ref=None,
            limits=LoopLimits(),
            max_parallel_tasks=3,
        )

        counted = [e for e in events if e.get("request_count", 0) > 0]
        # 95 in total, reported on the scan's own host, never 1 per call.
        assert sum(e["request_count"] for e in counted) == 95
        assert {e["target_host"] for e in counted} == {"h.example"}

    @pytest.mark.asyncio
    async def test_turn_still_counts_other_request_calls_as_one(self, make_env, monkeypatch):
        env = await make_env()
        task_id = await _task(env)
        await _in_progress(env, task_id)
        events: list[dict] = []
        real_add = env.hunt.add_client_event

        async def recording_add(run_id, **kwargs):
            events.append(kwargs)
            return await real_add(run_id, **kwargs)

        monkeypatch.setattr(env.hunt, "add_client_event", recording_add)

        class RecordingLoop:
            def __init__(self, **kwargs):
                self._on_progress = kwargs.get("on_progress")

            async def run(self, inner_task_id: str, *, resume: ResumeInput | None = None) -> LoopResult:
                progress = LoopProgress(
                    task_id=task_id, role=ROLE, step=1, tools=("replay_flow",), request_calls=1
                )
                if self._on_progress is not None:
                    await self._on_progress(progress)
                return LoopResult(outcome=LoopOutcome.DONE, status="clean", summary="ok")

        async def fake_orchestrator(deps, llm, *, run_id, trigger, trigger_ref, max_parallel_tasks):
            return OrchestratorTurnResult(
                applied=(), rejected=(), dispatched_task_ids=(), responses=(), failed=False, error=None
            )

        monkeypatch.setattr(turn, "SpecialistLoop", RecordingLoop)
        monkeypatch.setattr(turn, "run_orchestrator_turn", fake_orchestrator)

        await turn.run_turn(
            env.deps,
            FakeLLMClient([]),
            run_id=env.run_id,
            trigger="manual",
            trigger_ref=None,
            limits=LoopLimits(),
            max_parallel_tasks=3,
        )

        assert [(e["target_host"], e["request_count"]) for e in events if e.get("request_count")] == [
            ("example.com", 1)
        ]


# ── F5: the run goal reaches the digest and the specialist ───────────────────


def _pure_inputs(**overrides) -> DigestInputs:
    base = {
        "run_id": "run-1",
        "run_status": "running",
        "started_at": "2026-12-29T00:00:00+00:00",
        "scope_in": ("*.example.com",),
        "scope_out": (),
        "trigger_type": "manual",
        "trigger_ref": None,
        "trigger_text": None,
        "tasks": (),
        "pending_approvals": (),
        "messages": (),
        "candidates": (),
        "budget": {"run_id": "run-1", "budget": None, "hosts": [], "total_spent": 0},
    }
    base.update(overrides)
    return DigestInputs(**base)


class TestF5RunGoal:
    def test_goal_is_rendered_in_run_and_survives_a_full_digest(self):
        goal = ("Do not run brute force or user enumeration. " * 10) + "RESTRICTION-END"
        messages = tuple(
            {"author": "person-1", "kind": "text", "body": f"m{i:02d}:" + "y" * 290} for i in range(20)
        )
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
        inputs = _pure_inputs(goal=goal, messages=messages, tasks=tasks)

        text = build_digest(inputs)
        parsed = json.loads(text)

        assert parsed["run"]["goal"] == goal
        assert "RESTRICTION-END" in parsed["run"]["goal"]
        assert len(text.encode("utf-8")) <= DIGEST_MAX_BYTES

    def test_a_goal_longer_than_the_cap_is_cut_with_a_marker(self):
        goal = "G" * 5000
        parsed = json.loads(build_digest(_pure_inputs(goal=goal)))

        from pwnproxy.services.pwnagent import orchestrator as orchestrator_module

        rendered = parsed["run"]["goal"]
        assert rendered.startswith("G" * 100)
        assert rendered.endswith("bytes]")
        assert "truncated" in rendered
        assert len(rendered.encode("utf-8")) <= orchestrator_module.DIGEST_GOAL_MAX_BYTES

    def test_without_a_goal_the_run_row_keeps_its_exact_shape(self):
        parsed = json.loads(build_digest(_pure_inputs()))

        assert sorted(parsed["run"].keys()) == ["id", "started_at", "status"]

    @pytest.mark.asyncio
    async def test_collect_reads_the_first_human_message_even_past_the_window(self, make_env):
        env = await make_env()
        goal = "Scope is juice.test only. No brute force."
        await env.pwnagent.post_message(
            env.run_id, author_kind="human", author="person-1", kind="text", body=goal
        )
        for i in range(25):
            await env.pwnagent.post_message(
                env.run_id, author_kind="agent", author=ROLE, kind="progress", body=f"p{i}"
            )
            await env.pwnagent.post_message(
                env.run_id, author_kind="human", author="person-1", kind="text", body=f"later message {i}"
            )

        inputs = await collect_digest_inputs(
            env.deps, run_id=env.run_id, trigger="manual", trigger_ref=None, max_parallel_tasks=3
        )
        parsed = json.loads(build_digest(inputs))

        assert parsed["run"]["goal"] == goal
        assert goal not in [row["body"] for row in parsed["messages"]]

    @pytest.mark.asyncio
    async def test_collect_without_human_messages_has_no_goal(self, make_env):
        env = await make_env()
        inputs = await collect_digest_inputs(
            env.deps, run_id=env.run_id, trigger="manual", trigger_ref=None, max_parallel_tasks=3
        )

        assert inputs.goal is None
        assert "goal" not in json.loads(build_digest(inputs))["run"]

    @pytest.mark.asyncio
    async def test_specialist_prompt_carries_the_run_goal(self, make_env):
        env = await make_env()
        goal = "Juice Shop only. No brute force, no user enumeration."
        await env.pwnagent.post_message(
            env.run_id, author_kind="human", author="person-1", kind="text", body=goal
        )
        task_id = await _task(env)
        await _in_progress(env, task_id)
        await env.agents.set_tool(ROLE, "finish_task", "allow")

        from pwnproxy.services.pwnagent.tool_contract import FinishTaskArgs

        registry = {
            "finish_task": ToolDefinition(
                name="finish_task", description="close", tool_class="local", args_model=FinishTaskArgs
            )
        }
        fake = FakeLLMClient(
            [
                LLMResponse(
                    text="",
                    provider="fake",
                    model="fake-1",
                    tool_calls=[
                        LLMToolCall(
                            id="c1",
                            name="finish_task",
                            arguments={"status": "clean", "summary": "ok", "evidence": [], "requests": []},
                        )
                    ],
                )
            ]
        )
        loop = SpecialistLoop(
            service=env.pwnagent,
            agents=env.agents,
            get_scope=lambda: SCOPE,
            llm=fake,
            registry=registry,
            limits=LoopLimits(),
        )

        result = await loop.run(task_id)

        assert result.outcome is LoopOutcome.DONE
        system = fake.calls[0].messages[0].content
        assert f"- run goal (owner rules, set by the person who started the run): {goal}" in system
        assert "The run goal above binds this task" in system

    def test_rules_guidance_states_the_goal_restriction_binds(self):
        from pwnproxy.services.pwnagent.orchestrator import _RULES_GUIDANCE

        assert "run.goal" in _RULES_GUIDANCE
        assert "never create a task that contradicts a restriction it states" in _RULES_GUIDANCE


# ── F6: unknown scanner names the available scanners from the server ─────────


class TestF6UnknownScanner:
    @pytest.mark.asyncio
    async def test_unknown_scanner_answer_lists_the_servers_available_scanners(self):
        api = _FakeApi()
        api.queue(
            "POST",
            "/api/v1/scan",
            ApiReply(200, {"scan_id": "scan-x", "task_id": "scan-x", "status": "running"}),
        )
        api.queue(
            "GET",
            "/api/v1/scan/",
            ApiReply(
                200,
                {
                    "status": "failed",
                    "url": "http://h.example/",
                    "findings_count": 0,
                    "findings": [],
                    "coverage": {},
                    "error": "Unknown scanner: auth",
                },
            ),
        )
        api.queue(
            "GET",
            "/api/v1/plugins",
            ApiReply(
                200,
                {
                    "plugins": [
                        {"name": "zsqli", "enabled": True, "loaded": True},
                        {"name": "xss", "enabled": True, "loaded": True},
                        {"name": "off-one", "enabled": False, "loaded": True},
                        {"name": "broken-one", "enabled": True, "loaded": False},
                    ],
                    "error": None,
                },
            ),
        )
        registry = build_tool_registry(api, wait_s=10, poll_s=1, sleep=_no_sleep)

        result = await _run_tool(registry, "trigger_scan", url="http://h.example/", scanners="auth")

        assert result.ok is False
        payload = json.loads(result.content)
        assert payload == {
            "status": 400,
            "detail": {
                "scan_id": "scan-x",
                "error": "Unknown scanner: auth",
                "available_scanners": ["xss", "zsqli"],
            },
        }

    @pytest.mark.asyncio
    async def test_get_scan_results_on_a_failed_scan_also_names_the_scanners(self):
        api = _FakeApi()
        api.queue(
            "GET",
            "/api/v1/scan/",
            ApiReply(
                200,
                {
                    "status": "failed",
                    "url": "http://h.example/",
                    "findings_count": 0,
                    "findings": [],
                    "coverage": {},
                    "error": "Unknown scanner: auth",
                },
            ),
        )
        api.queue(
            "GET",
            "/api/v1/plugins",
            ApiReply(200, {"plugins": [{"name": "sqli", "enabled": True, "loaded": True}]}),
        )
        registry = build_tool_registry(api, wait_s=0, poll_s=1, sleep=_no_sleep)

        result = await _run_tool(registry, "get_scan_results", scan_id="scan-x")

        assert result.ok is False
        assert json.loads(result.content)["detail"]["available_scanners"] == ["sqli"]

    @pytest.mark.asyncio
    async def test_a_scan_failing_for_another_reason_is_not_rewritten(self):
        api = _FakeApi()
        api.queue(
            "POST",
            "/api/v1/scan",
            ApiReply(200, {"scan_id": "scan-y", "task_id": "scan-y", "status": "running"}),
        )
        api.queue(
            "GET",
            "/api/v1/scan/",
            ApiReply(
                200,
                {
                    "status": "failed",
                    "url": "http://h.example/",
                    "findings_count": 0,
                    "findings": [],
                    "coverage": {},
                    "error": "boom",
                },
            ),
        )
        registry = build_tool_registry(api, wait_s=10, poll_s=1, sleep=_no_sleep)

        result = await _run_tool(registry, "trigger_scan", url="http://h.example/", scanners="auth")

        assert result.ok is True
        assert json.loads(result.content)["error"] == "boom"


# ── F7: add_finding tells the model where request_data/response_data come from ──


class TestF7AddFindingDescribesReplayPayload:
    def test_add_finding_spec_tells_the_model_to_paste_replay_flow_answer(self):
        registry = build_tool_registry(_FakeApi(), wait_s=0, poll_s=1, sleep=_no_sleep)

        spec = registry["add_finding"].spec()
        properties = spec.parameters["properties"]
        excerpt = (
            spec.description + " " + json.dumps(properties["response_data"])
        ).lower()

        assert "replay_flow" in excerpt
        assert "repeater_send" in excerpt
        assert "flow_id" in excerpt

    def test_replay_flow_spec_points_at_add_finding_response_data(self):
        registry = build_tool_registry(_FakeApi(), wait_s=0, poll_s=1, sleep=_no_sleep)

        spec = registry["replay_flow"].spec()
        lowered = spec.description.lower()

        assert "add_finding" in lowered
        assert "response_data" in lowered
        assert "flow_id" in lowered
